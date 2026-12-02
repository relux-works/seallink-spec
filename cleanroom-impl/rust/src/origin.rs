//! Authenticated origin and binding spines (SPEC-04).
mod rebind;
mod slots;
use crate::{ledger, wire, Decision};
use serde_json::{json, Value};
use std::collections::HashSet;

type R<T> = Result<T, String>;
const UNKNOWN: &str = "ORIGIN_UNVERIFIED";
const INVALID: &str = "ORIGIN_BINDING_INVALID";
const MISSING: &str = "ORIGIN_STATUS_INCOMPLETE";
const DENIED: &str = "RECOVERY_FORBIDDEN";
const UNFINISHED: &str = "unimplemented origin verification: ";
pub struct Status {
    pub binding: Value,
    pub oid: String,
    pub ward: bool,
    pub rebind: String,
    pub recovery: String,
    pub active_recovery_seal: Value,
    pub burned: bool,
    pub slots: Value,
    pub slot_records: Value,
    pub slot_seals: Value,
    pub roster: Value,
}
fn object_id(v: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(v.get("payload").unwrap_or(v))))
}
fn pin_same(a: &Value, b: &Value) -> bool {
    a["name"].is_string()
        && a["name"] == b["name"]
        && a["registration"].is_object()
        && a["registration"] == b["registration"]
}
fn op(v: &Value) -> Value {
    json!({"txid":v["txid"],"vout":v["vout"]})
}
fn input_spends(i: &Value, p: &Value) -> bool {
    i["prev_txid"] == p["txid"] && i["prev_vout"] == p["vout"]
}
fn spends(t: &Value, p: &Value) -> bool {
    t["inputs"]
        .as_array()
        .is_some_and(|a| a.iter().any(|i| input_spends(i, p)))
}
fn on_network(p: &Value, c: &Value) -> R<()> {
    if p["network"] != c["network"] || p["genesis"] != c["genesis"] {
        return Err("CHAIN_MISMATCH".into());
    }
    Ok(())
}
fn script(p: &Value) -> R<String> {
    Ok(wire::hex(&ledger::compile(p)?.0))
}
fn depth(c: &Value, h: u64, min: u64) -> R<()> {
    if c["tip_height"]
        .as_u64()
        .and_then(|t| t.checked_sub(h))
        .is_none_or(|n| n + 1 < min)
    {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    Ok(())
}
fn frame(c: &Value, t: &Value, action: &str, hash: &str) -> R<u64> {
    let h = t["confirmed_height"].as_u64().ok_or(MISSING)?;
    ledger::witness(c, t)?;
    ledger::funding(c, t, h, &[])?;
    let (_, f) = ledger::anchor_frame(t)?;
    if f["action"] != action || f["commitment"] != hash {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    Ok(h)
}
fn seal_output<'a>(c: &'a Value, s: &Value, at: u64) -> R<&'a Value> {
    let t = &c["txs"][s["txid"].as_str().ok_or(MISSING)?];
    let h = t["confirmed_height"]
        .as_u64()
        .filter(|h| *h <= at)
        .ok_or(MISSING)?;
    let out = t["outputs"]
        .get(s["vout"].as_u64().ok_or(MISSING)?.to_string())
        .ok_or(MISSING)?;
    if out["script_pubkey_hex"] != script(&s["script_policy"])? {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    }
    ledger::witness(c, t)?;
    ledger::funding(c, t, h, &[])?;
    Ok(out)
}
fn spender<'a>(c: &'a Value, p: &Value, at: u64) -> R<Option<(&'a str, &'a Value)>> {
    let mut spend = None;
    for (id, t) in c["txs"].as_object().ok_or(MISSING)? {
        if (!t["confirmed_height"].is_u64() && t["in_mempool"] != true && t["mempool"] != true)
            || !spends(t, p)
        {
            continue;
        }
        if t["confirmed_height"].as_u64().is_none() {
            if at == c["tip_height"].as_u64().unwrap_or(0) {
                return Err(MISSING.into());
            }
            continue;
        }
        if t["confirmed_height"].as_u64().is_some_and(|h| h <= at)
            && spend.replace((id.as_str(), t)).is_some()
        {
            return Err(MISSING.into());
        }
    }
    let out = &c["txs"][p["txid"].as_str().ok_or(MISSING)?]["outputs"]
        [p["vout"].as_u64().ok_or(MISSING)?.to_string()];
    if at == c["tip_height"].as_u64().unwrap_or(0) {
        if out["absent_from_utxo"] == true && spend.is_none() {
            return Err(MISSING.into());
        }
        if out.get("spent_by_txid").is_some() && spend.map(|x| x.0) != out["spent_by_txid"].as_str()
        {
            return Err(MISSING.into());
        }
    }
    Ok(spend)
}

#[derive(Clone)]
struct Update<'a> {
    row: &'a Value,
    h: u64,
    value: Value,
    spk: String,
    self_auth: bool,
}
struct Line<'a> {
    name: String,
    registration: Value,
    updates: Vec<Update<'a>>,
    first_error: Option<u64>,
}
impl<'a> Line<'a> {
    fn at(&self, h: u64) -> R<&Update<'a>> {
        if self.first_error.is_some_and(|n| n <= h) {
            return Err(MISSING.into());
        }
        self.updates
            .iter()
            .rev()
            .find(|u| u.h <= h)
            .ok_or(INVALID.into())
    }
}
fn find_line<'a>(c: &'a Value, reg: &Value) -> R<(&'a str, &'a Value)> {
    if !reg["txid"].is_string() || !reg["vout"].is_u64() {
        return Err(INVALID.into());
    }
    for (name, line) in c["names"].as_object().ok_or(MISSING)? {
        if line["registration"] == *reg {
            return Ok((name, line));
        }
    }
    for (name, lines) in c["name_registrations"].as_object().into_iter().flatten() {
        if let Some(line) = lines
            .as_array()
            .and_then(|a| a.iter().find(|l| l["registration"] == *reg))
        {
            return Ok((name, line));
        }
    }
    Err(MISSING.into())
}
fn lineage<'a>(c: &'a Value, reg: &Value, max: u64) -> R<Line<'a>> {
    let (name, line) = find_line(c, reg)?;
    let mut rows: Vec<Update> = vec![];
    let mut first_error = line["first_error_height"].as_u64();
    let source = line["updates"].as_array().ok_or(MISSING)?;
    if line["history_truncated"] == true && first_error.is_none() {
        return Err(MISSING.into());
    }
    let mut used = HashSet::new();
    for row in source {
        let h = row["confirmed_height"].as_u64().ok_or(MISSING)?;
        if first_error.is_some_and(|n| h >= n) {
            break;
        }
        let read = || -> R<Update> {
            if rows.len() as u64 >= max
                || !used.insert((
                    row["txid"].as_str().ok_or(MISSING)?,
                    row["vout"].as_u64().ok_or(MISSING)?,
                ))
            {
                return Err(MISSING.into());
            }
            let parsed = ledger::parse_name(&wire::decode(
                row["output_script_hex"].as_str().ok_or(MISSING)?,
            )?)?;
            let spk = script(&row["owner_policy"])?;
            if parsed["op"] != row["op"]
                || parsed["name"] != name
                || parsed["trailing_script_pubkey"] != spk
            {
                return Err(MISSING.into());
            }
            let raw = parsed["value"].as_str().ok_or(MISSING)?;
            if raw.len() > 520 {
                return Err(MISSING.into());
            }
            let value = if raw.is_empty() {
                json!({})
            } else {
                wire::parse(raw.as_bytes())?
            };
            if !crate::constraints::validate_schema("schemas/name-value.schema.json", &value)? {
                return Err(MISSING.into());
            }
            // Malformed namespace frames affect only this registration at and after this height.
            rebind::name_frame(row)?;
            let authored = if let Some(prev) = rows.last() {
                let pi = &row["prev_input"];
                let wit = &pi["sighash_bytes"];
                if row["op"] != "NAME_UPDATE"
                    || op(pi) != op(prev.row)
                    || h < prev.h
                    || pi["witness_policy"] != prev.row["owner_policy"]
                {
                    return Err(MISSING.into());
                }
                spk == prev.spk
                    && wit
                        .as_array()
                        .is_some_and(|a| !a.is_empty() && a.iter().all(|s| s.as_u64() == Some(1)))
            } else {
                if op(row) != *reg || row["op"] != "NAME_FIRSTUPDATE" {
                    return Err(INVALID.into());
                }
                row["firstupdate_self_funded"] == true
            };
            Ok(Update {
                row,
                h,
                value,
                spk,
                self_auth: authored,
            })
        };
        let mut read = read;
        match read() {
            Ok(v) => rows.push(v),
            Err(_) => {
                first_error = Some(h);
                break;
            }
        }
    }
    Ok(Line {
        name: name.into(),
        registration: reg.clone(),
        updates: rows,
        first_error,
    })
}

fn authority(c: &Value, env: &Value, pin: &Value, h: u64, mods: &[&str]) -> R<()> {
    let i = json!({"chain":c,"envelope":env,"issuer_pin":pin,"role":"cred","anchor_height":h});
    crate::name::issuer(&i, env, "cred", h, mods).map_err(|e| {
        if e.starts_with("NAME_") {
            UNKNOWN.into()
        } else if e.starts_with("incomplete:") {
            format!("{UNFINISHED}{e}")
        } else {
            e
        }
    })
}
fn check_status(c: &Value, b: &Value, at: u64, min: u64, mods: &[&str]) -> R<Option<u64>> {
    let p = &b["origin"]["payload"];
    let oid = object_id(p);
    let mut seal = p["status_seal"].clone();
    let mut cap = None;
    for _ in 0..=256 {
        seal_output(c, &seal, at)?;
        let Some((id, t)) = spender(c, &seal, at)? else {
            return Ok(cap);
        };
        let h = t["confirmed_height"].as_u64().ok_or(MISSING)?;
        depth(c, h, min)?;
        ledger::witness(c, t)?;
        ledger::funding(c, t, h, &[])?;
        let (_, f) = ledger::anchor_frame(t).map_err(|_| MISSING)?;
        let kind = ["end_record", "capacity_record"]
            .iter()
            .find(|k| {
                b[**k].is_object()
                    && f["action"] == "0x09"
                    && f["commitment"] == wire::hex(&wire::sha(&wire::jcs(&b[**k])))
            })
            .ok_or(MISSING)?;
        let env = &b[*kind];
        let record = &env["payload"];
        on_network(record, c)?;
        wire::validate(env, mods).map_err(|_| MISSING)?;
        let designated = if *kind == "end_record" {
            p.get("end_authority")
        } else {
            None
        }
        .or_else(|| p.get("capacity_authority"))
        .unwrap_or(&p["issuer"]);
        if !pin_same(&record["issuer"], designated)
            || record["origin_id"] != oid
            || record["status_prev_outpoint"] != op(&seal)
        {
            return Err(MISSING.into());
        }
        authority(c, env, &record["issuer"], h, mods).map_err(|e| {
            if e == "WIRE_SIGNATURE" || e == UNKNOWN {
                MISSING.into()
            } else {
                e
            }
        })?;
        if *kind == "end_record" {
            return Err("SUBJECT_ENDED".into());
        }
        if cap.replace(h).is_some() {
            return Err(MISSING.into());
        }
        seal = json!({"txid":id,"vout":record["next_status_vout"],"script_policy":record["next_status_policy"]});
    }
    Err(MISSING.into())
}

pub fn verify(i: &Value, mods: &[&str]) -> R<Status> {
    let c = &i["chain"];
    let b = &i["origin_bundle"];
    let env = &b["origin"];
    let p = &env["payload"];
    if p["type"] != "seallink-origin/1" {
        return Err(UNKNOWN.into());
    }
    wire::validate(env, mods)?;
    on_network(p, c)?;
    ledger::observe(i)?;
    if let Some(seed) = i.get("journal") {
        crate::trace::continuity(
            seed,
            c["network"].as_str().ok_or(MISSING)?,
            c["genesis"].as_str().ok_or(MISSING)?,
        )?;
    }
    let at = i["at_height"]
        .as_u64()
        .unwrap_or(c["tip_height"].as_u64().ok_or(MISSING)?);
    let min = i["operator_min_depth"].as_u64().unwrap_or(1).max(1);
    let max = i["max_history_steps"].as_u64().unwrap_or(4096);
    if !i["trusted_origin_issuer_pins"]
        .as_array()
        .is_some_and(|pins| pins.iter().any(|pin| pin_same(pin, &p["issuer"])))
    {
        return Err(UNKNOWN.into());
    }
    let oid = object_id(p);
    let o = &c["txs"][b["origin_anchor_txid"].as_str().ok_or(UNKNOWN)?];
    let ho = frame(c, o, "0x09", &wire::hex(&wire::sha(&wire::jcs(env)))).map_err(|e| {
        if e == "CHAIN_FRAME_INVALID" || e == MISSING {
            UNKNOWN.into()
        } else {
            e
        }
    })?;
    if ho > at {
        return Err(UNKNOWN.into());
    }
    depth(c, ho, min)?;
    authority(c, env, &p["issuer"], ho, mods)?;
    if i["journal"]["closures"]
        .get(format!("origin:{oid}"))
        .is_some()
    {
        return Err("SUBJECT_ENDED".into());
    }
    let binding = &b["name_binding"];
    if binding["type"] != "seallink-name-binding/1" {
        return Err(INVALID.into());
    }
    wire::validate(binding, mods)?;
    on_network(binding, c)?;
    let bs = &p["binding_seal"];
    seal_output(c, bs, at).map_err(|e| if e == MISSING { INVALID.into() } else { e })?;
    let (id, t) = spender(c, bs, at)?.ok_or(INVALID)?;
    if b["name_binding_txid"] != id {
        return Err(INVALID.into());
    }
    let hb = frame(c, t, "0x0c", &object_id(binding)).map_err(|e| {
        if e == "CHAIN_FRAME_INVALID" {
            INVALID.into()
        } else {
            e
        }
    })?;
    depth(c, hb, min)?;
    let initial = lineage(c, &binding["registration"], max).map_err(|_| INVALID)?;
    let fu = initial.updates.first().ok_or(INVALID)?;
    if ho >= fu.h
        || fu.h > hb
        || binding["binding_mode"] != "initial"
        || binding["seq"] != 1
        || binding["origin_id"] != oid
        || !fu.self_auth
        || fu.value["link"]["origin"] != oid
        || binding["name"] != initial.name
        || binding["name"] != p["claims"]["intended_name"]
        || binding["owner_policy"] != fu.row["owner_policy"]
        || binding["owner_policy"] != p["claims"]["intended_owner_policy"]
    {
        return Err(INVALID.into());
    }
    let cap = check_status(c, b, at, min, mods)?;
    let gp = p.get("guardian_policy");
    let mut majority = None;
    if let Some(commit) = p["claims"].get("majority_commitment") {
        let m = b["opened_majority_unix"].as_u64().ok_or(MISSING)?;
        let salt =
            wire::decode(b["majority_salt_hex"].as_str().ok_or(MISSING)?).map_err(|_| UNKNOWN)?;
        if salt.len() != 32
            || commit
                != &wire::hex(&wire::h_tag(
                    "seallink-clause/1",
                    &[salt, wire::jcs(&json!({"majority_unix":m}))].concat(),
                ))
        {
            return Err(UNKNOWN.into());
        }
        majority = Some(m);
    }
    let mut result = rebind::walk(i, initial, hb, at, max, cap, majority, mods)?;
    result.oid = oid;
    if let Some(card) = b.get("card") {
        if card["kind"] != p["origin_class"] || card["name"] != result.binding["name"] {
            return Err(UNKNOWN.into());
        }
    }
    if gp.is_some() && result.ward {
        if let Some(m) = majority {
            let iv = &c["credible_utc_interval"];
            let point = i["at_time"].as_u64();
            let low = point
                .or_else(|| iv.get(0).and_then(Value::as_u64))
                .ok_or("GUARDIAN_TIME_BOUNDARY")?;
            let high = point
                .or_else(|| iv.get(1).and_then(Value::as_u64))
                .ok_or("GUARDIAN_TIME_BOUNDARY")?;
            if low < m && (high >= m || c["tip_median_time_past"].as_u64().is_none_or(|t| t >= m)) {
                return Err("GUARDIAN_TIME_BOUNDARY".into());
            }
            if low >= m {
                return Err("GUARDIAN_TRANSFER_PENDING".into());
            }
        }
        if cap.is_some() {
            return Err("GUARDIAN_TRANSFER_PENDING".into());
        }
        (
            result.roster,
            result.slots,
            result.slot_records,
            result.slot_seals,
        ) = slots::verify(i, at, mods)?;
    }
    Ok(result)
}
pub fn run(runner: &str, i: &Value, mods: &[&str]) -> Option<Decision> {
    if runner != "origin_status" {
        return None;
    }
    Some(match verify(i, mods) {
        Ok(v) => {
            let checks = [
                ("expect_active_name", v.binding["name"].clone()),
                ("expect_rebind_outcome", json!(v.rebind)),
                ("expect_recovery_outcome", json!(v.recovery)),
                ("expect_recovery_burned", json!(v.burned)),
            ];
            if i["expect_slot_states"]
                .as_object()
                .is_some_and(|m| m.iter().any(|(n, state)| v.slots.get(n) != Some(state)))
            {
                return Some(Decision::unsupported(format!(
                    "origin slot assertion observed {}",
                    v.slots
                )));
            }
            if let Some((k, got)) = checks
                .iter()
                .find(|(k, got)| i.get(*k).is_some_and(|x| x != got))
            {
                Decision::unsupported(format!("origin assertion {k} observed {got}"))
            } else {
                Decision::verdict(if v.ward {
                    "ADMIT_WARD"
                } else {
                    "ADMIT_AUTONOMOUS"
                })
            }
        }
        Err(e) if e.starts_with(UNFINISHED) => Decision::unsupported(e),
        Err(e) => Decision::refuse(e),
    })
}
