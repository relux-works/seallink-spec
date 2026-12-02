//! Chain-derived name history, role pins and manifest evidence (SPEC-02/03).
use crate::{auth, constraints, ledger, wire, Decision};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

const HIST: &str = "NAME_HISTORY_UNAVAILABLE";
const SCRIPT: &str = "CHAIN_SCRIPT_UNSUPPORTED";
const BAD: &str = "NAME_VALUE_INVALID";
const MAIN: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
static ALIASES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str::<Value>(include_str!("../../../schemas/name-value.schema.json")).unwrap()
        ["propertyNames"]["not"]["enum"]
        .clone()
});
fn hash(v: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(v)))
}
fn role_hash(role: &Value) -> Option<String> {
    if let Some(pk) = role.as_str() {
        Some(hash(&json!({"m":1,"pks":[pk]})))
    } else {
        role["p"].as_str().map(str::to_owned)
    }
}
fn keys<'a>(policy: &'a Value) -> impl Iterator<Item = &'a str> {
    policy
        .get("pk")
        .and_then(Value::as_str)
        .into_iter()
        .chain(
            policy["pks"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        )
        .map(|k| if k.len() == 66 { &k[2..] } else { k })
}
pub(crate) fn disjoint(value: &Value, owner: &Value, manifest: &Value) -> Result<(), String> {
    let mut seen: HashSet<&str> = keys(owner).collect();
    let mut pins = HashMap::new();
    for k in [
        value["nostr"]
            .as_str()
            .or(value["nostr"]["names"]["_"].as_str()),
        manifest["service"]["receipt_key"].as_str(),
    ]
    .into_iter()
    .flatten()
    {
        if !seen.insert(k) {
            return Err(BAD.into());
        }
    }
    for role in ["cred", "grant", "notary", "release"] {
        let raw = &value["link"][role];
        if raw.is_null() {
            continue;
        }
        let h = role_hash(raw).ok_or(BAD)?;
        if pins.insert(h, role).is_some() {
            return Err(BAD.into());
        }
        if let Some(k) = raw.as_str() {
            if !seen.insert(k) {
                return Err(BAD.into());
            }
        }
    }
    for role in ["cred", "grant", "notary", "release"] {
        let raw = &value["link"][role];
        let Some(h) = raw["p"].as_str() else { continue };
        if seen.iter().any(|k| hash(&json!({"m":1,"pks":[k]})) == h) {
            return Err(BAD.into());
        }
        let full = &manifest["role_policies"][role];
        if !full.is_null() {
            if hash(full) != h {
                return Err("WIRE_SIGNATURE".into());
            }
            for k in keys(full) {
                if !seen.insert(k) {
                    return Err(BAD.into());
                }
            }
        }
    }
    Ok(())
}

fn parsed_update(update: &Value, name: &str) -> Result<Value, String> {
    if update["owner_policy"]["kind"] == "unknown_unspent_spk"
        || update["prev_input"]["witness_policy"]["kind"] == "unknown_unspent_spk"
    {
        return Err(HIST.into());
    }
    let script =
        wire::decode(update["output_script_hex"].as_str().ok_or(SCRIPT)?).map_err(|_| SCRIPT)?;
    let parsed = ledger::parse_name(&script)?;
    if parsed["name"] != name
        || parsed["op"] != update["op"]
        || parsed["trailing_script_pubkey"]
            != wire::hex(&ledger::compile(&update["owner_policy"])?.0)
    {
        return Err(SCRIPT.into());
    }
    let raw = parsed["value"].as_str().ok_or(BAD)?;
    if raw.len() > 520 {
        return Err(BAD.into());
    }
    let value = if raw.is_empty() {
        json!({})
    } else {
        wire::parse(raw.as_bytes())
            .map_err(|code| if code == "WIRE_DUPLICATE" { code } else { BAD })?
    };
    if ALIASES
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .any(|k| value.get(k).is_some())
    {
        return Err("WIRE_DUPLICATE".into());
    }
    if !constraints::validate_schema("schemas/name-value.schema.json", &value)? {
        return Err(BAD.into());
    }
    disjoint(&value, &update["owner_policy"], &Value::Null)?;
    Ok(value)
}
fn signed_update(prev: &Value, u: &Value) -> Result<bool, String> {
    let p = &u["prev_input"];
    if u["op"] != "NAME_UPDATE" || p["txid"] != prev["txid"] || p["vout"] != prev["vout"] {
        return Err(HIST.into());
    }
    if p["witness_policy"]["kind"] == "unknown_unspent_spk"
        || prev["owner_policy"]["kind"] == "unknown_unspent_spk"
    {
        return Err(HIST.into());
    }
    let sighashes = p["sighash_bytes"].as_array().ok_or(HIST)?;
    Ok(!sighashes.is_empty()
        && sighashes.iter().all(|v| v.as_u64() == Some(1))
        && p["witness_policy"] == prev["owner_policy"])
}
fn frames(update: &Value) -> Result<Vec<Value>, String> {
    let mut scripts = Vec::new();
    if let Some(a) = update["opreturns"].as_array() {
        for o in a {
            scripts.push((
                o["script_pubkey_hex"]
                    .as_str()
                    .ok_or("CHAIN_FRAME_INVALID")?,
                o["value_sat"].as_u64(),
            ));
        }
    } else if let Some(s) = update["opreturn_hex"].as_str() {
        scripts.push((s, Some(0)));
    }
    let mut out = Vec::new();
    for (hex, amount) in scripts {
        if let Some(f) =
            ledger::decode_frame(&wire::decode(hex).map_err(|_| "CHAIN_FRAME_INVALID")?)?
        {
            if !out.is_empty()
                || amount != Some(0)
                || f["h_c"].as_u64() > update["confirmed_height"].as_u64()
            {
                return Err("CHAIN_FRAME_INVALID".into());
            }
            out.push(f);
        }
    }
    Ok(out)
}
fn lineage<'a>(ch: &'a Value, n: &str, reg: &Value, h: Option<u64>) -> Result<&'a Value, String> {
    let live = &ch["names"][n];
    if reg.is_null() || (!live.is_null() && live["registration"] == *reg) {
        return (!live.is_null())
            .then_some(live)
            .ok_or("NAME_NOT_FOUND".into());
    }
    if let Some(a) = ch["name_registrations"][n].as_array() {
        if let Some(l) = a.iter().find(|x| x["registration"] == *reg) {
            if h.is_some() || live.is_null() {
                return Ok(l);
            }
        }
    }
    Err(if live.is_null() {
        "NAME_NOT_FOUND"
    } else {
        "NAME_OWNER_MISMATCH"
    }
    .into())
}
struct Walk {
    head: Value,
    history: Vec<Value>,
}
fn walk(
    ch: &Value,
    n: &str,
    reg: &Value,
    owner: &Value,
    at: Option<u64>,
    need_writer: bool,
    max: u64,
) -> Result<Walk, String> {
    let lin = lineage(ch, n, reg, at)?;
    let height = at.or_else(|| ch["tip_height"].as_u64()).ok_or(HIST)?;
    let error_at = lin["first_error_height"].as_u64();
    if lin["history_truncated"] == true || error_at.is_some_and(|e| height >= e) {
        return Err(HIST.into());
    }
    let rows = lin["updates"].as_array().ok_or(HIST)?;
    if rows.is_empty() || rows.len() as u64 > max {
        return Err(HIST.into());
    }
    let last_idx = rows
        .iter()
        .rposition(|u| u["confirmed_height"].as_u64().is_some_and(|h| h <= height))
        .ok_or(HIST)?;
    let mut history = Vec::new();
    let mut origins = HashSet::new();
    let mut broken = Vec::new();
    for (idx, u) in rows.iter().enumerate() {
        let h = u["confirmed_height"].as_u64().ok_or(HIST)?;
        let potential_break = u["opreturn_hex"]
            .as_str()
            .is_some_and(|v| v.starts_with("6a05534c4e4b0b"))
            || u["opreturns"].as_array().is_some_and(|a| {
                a.iter().any(|o| {
                    o["script_pubkey_hex"]
                        .as_str()
                        .is_some_and(|v| v.starts_with("6a05534c4e4b0b"))
                })
            });
        if h > height && !potential_break {
            continue;
        }
        if ch["blocks"][u["block_hash"].as_str().ok_or(HIST)?].as_u64() != Some(h) {
            return Err(HIST.into());
        }
        let t = &ch["txs"][u["txid"].as_str().ok_or(HIST)?];
        if !t.is_null()
            && (t["block_hash"] != u["block_hash"]
                || t["confirmed_height"] != u["confirmed_height"])
        {
            return Err("CHAIN_UNHEALTHY".into());
        }
        if let Some(o) = u["vout"]
            .as_u64()
            .and_then(|v| t["outputs"].get(v.to_string()))
            .and_then(|o| o["script_pubkey_hex"].as_str())
        {
            if u["output_script_hex"] != o {
                return Err("CHAIN_UNHEALTHY".into());
            }
        }
        let v = parsed_update(u, n).map_err(|code| {
            if code == SCRIPT && idx < last_idx {
                HIST.to_owned()
            } else {
                code
            }
        })?;
        let signed = if idx == 0 {
            if u["op"] != "NAME_FIRSTUPDATE"
                || u["txid"] != lin["registration"]["txid"]
                || u["vout"] != lin["registration"]["vout"]
            {
                return Err(HIST.into());
            }
            u["firstupdate_self_funded"].as_bool() == Some(true)
        } else {
            if u["confirmed_height"].as_u64() < rows[idx - 1]["confirmed_height"].as_u64() {
                return Err(HIST.into());
            }
            signed_update(&rows[idx - 1], u)?
        };
        let writer = signed && (idx == 0 || rows[idx - 1]["owner_policy"] == u["owner_policy"]);
        if writer {
            for frame in frames(u)? {
                if frame["action"] == "0x0b" {
                    let reg_h = rows[0]["confirmed_height"].as_u64().ok_or(HIST)?;
                    let cutoff = frame["h_c"].as_u64().ok_or("CHAIN_FRAME_INVALID")?;
                    if cutoff < reg_h {
                        if h <= height {
                            return Err("CHAIN_FRAME_INVALID".into());
                        }
                        continue;
                    }
                    let mut frame = frame;
                    frame["name_input"] = if idx > 0 {
                        json!({"txid":rows[idx-1]["txid"],"vout":rows[idx-1]["vout"]})
                    } else if let Some(prev) = u.get("prev_input") {
                        json!({"txid":prev["txid"],"vout":prev["vout"]})
                    } else {
                        ledger::witness(ch, t).map_err(|_| HIST)?;
                        let mut names =
                            t["inputs"]
                                .as_array()
                                .ok_or(HIST)?
                                .iter()
                                .filter_map(|input| {
                                    let id = input["prev_txid"].as_str()?;
                                    let ix = input["prev_vout"].as_u64()?;
                                    let spk = ch["txs"][id]["outputs"][ix.to_string()]
                                        ["script_pubkey_hex"]
                                        .as_str()
                                        .or_else(|| input["prevout_script_pubkey_hex"].as_str())?;
                                    let old = ledger::parse_name(&wire::decode(spk).ok()?).ok()?;
                                    (old["op"] == "NAME_NEW"
                                        && ledger::compile(&u["owner_policy"]).ok().is_some_and(
                                            |(bytes, _)| {
                                                old["trailing_script_pubkey"] == wire::hex(&bytes)
                                            },
                                        ))
                                    .then(|| json!({"txid":id,"vout":ix}))
                                });
                        let found = names.next().ok_or(HIST)?;
                        if names.next().is_some() {
                            return Err(HIST.into());
                        }
                        found
                    };
                    broken.push(frame);
                } else if h <= height
                    && (frame["action"] == "0x13"
                        || frame["criticality"] == "critical_forward_only"
                        || frame["action"]
                            .as_str()
                            .is_some_and(|v| ("0x15"..="0x1f").contains(&v)))
                {
                    return Err("ORIGIN_STATUS_INCOMPLETE".into());
                }
            }
            if h <= height {
                if let Some(o) = v["link"]["origin"].as_str() {
                    origins.insert(o.to_owned());
                }
            }
        }
        if h <= height {
            let mut item = u.clone();
            item["value"] = v;
            item["writer_verified"] = json!(writer);
            history.push(item);
        }
    }
    if origins.len() > 1 {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    let mut head = history.last().ok_or(HIST)?.clone();
    let d = match ch["network"].as_str() {
        Some("main") => 36000,
        Some("regtest") => 30,
        _ => return Err("CHAIN_MISMATCH".into()),
    };
    if height
        >= head["confirmed_height"]
            .as_u64()
            .ok_or(HIST)?
            .saturating_add(d)
        || lin["expires_at_height"]
            .as_u64()
            .is_some_and(|x| height >= x)
    {
        return Err("NAME_EXPIRED".into());
    }
    if !owner.is_null() {
        ledger::compile(owner)?;
        if head["owner_policy"] != *owner {
            return Err("NAME_OWNER_MISMATCH".into());
        }
    }
    if need_writer && head["writer_verified"] != true {
        return Err("NAME_WRITER_UNVERIFIED".into());
    }
    head["registration"] = lin["registration"].clone();
    head["name"] = json!(n);
    head["breaks"] = json!(broken);
    if let Some(o) = origins.into_iter().next() {
        head["historical_origin"] = json!(o);
    }
    Ok(Walk { head, history })
}
pub fn resolve(
    ch: &Value,
    n: &str,
    reg: &Value,
    owner: &Value,
    at: Option<u64>,
    require_writer: bool,
) -> Result<Value, String> {
    Ok(walk(ch, n, reg, owner, at, require_writer, 4096)?.head)
}

pub fn manifest(
    ch: &Value,
    head: &Value,
    presented: &Value,
    modules: &[&str],
) -> Result<Value, String> {
    let pin = &head["value"]["m"];
    let h = pin["h"].as_str().ok_or("MANIFEST_UNAVAILABLE")?;
    let name = head["name"].as_str().ok_or(HIST)?;
    let m = if presented["type"] == "seallink-manifest/1" {
        Some(presented)
    } else {
        presented
            .get(name)
            .or_else(|| presented.get(h))
            .or_else(|| ch["manifests"].get(h))
    }
    .ok_or("MANIFEST_UNAVAILABLE")?;
    wire::validate(m, modules)?;
    if hash(m) != h || m["seq"] != pin["s"] || m["owner"] != name || m["network"] != ch["network"] {
        return Err("MANIFEST_MISMATCH".into());
    }
    disjoint(&head["value"], &head["owner_policy"], m)?;
    Ok(m.clone())
}

fn role_at(
    w: &Walk,
    role: &str,
    presented: &Value,
    start: Option<u64>,
    lin: &Value,
    live: bool,
) -> Result<String, String> {
    let raw = &w.head["value"]["link"][role];
    let digest = role_hash(raw).ok_or("NAME_ROLE_CHANGED")?;
    if let Some(s) = start {
        let base = w
            .history
            .iter()
            .rposition(|u| u["confirmed_height"].as_u64().is_some_and(|h| h <= s))
            .unwrap_or(0);
        for u in &w.history[base..] {
            if u["owner_policy"] != w.head["owner_policy"] {
                return Err("NAME_OWNER_MISMATCH".into());
            }
            if u["writer_verified"] == true
                && role_hash(&u["value"]["link"][role]).as_ref() != Some(&digest)
            {
                return Err("NAME_ROLE_CHANGED".into());
            }
        }
    }
    if live {
        let mut prev = w.history.last().ok_or(HIST)?;
        for u in lin["mempool_updates"].as_array().into_iter().flatten() {
            if u["unparseable"] == true {
                return Err(HIST.into());
            }
            let value = parsed_update(u, w.head["name"].as_str().ok_or(HIST)?)?;
            if signed_update(prev, u)? {
                if u["owner_policy"] != w.head["owner_policy"] {
                    return Err("NAME_OWNER_MISMATCH".into());
                }
                if role_hash(&value["link"][role]).as_ref() != Some(&digest) {
                    return Err("NAME_ROLE_CHANGED".into());
                }
            }
            prev = u;
        }
    }
    if (raw.is_object() || !presented.is_null()) && hash(presented) != digest {
        return Err("WIRE_SIGNATURE".into());
    }
    Ok(digest)
}
/// Match a confirmed, owner-authored 0x0b to the complete CredentialBreak preimage.
pub fn check_break(
    head: &Value,
    genesis: &Value,
    role: &str,
    policy: &Value,
    at: u64,
) -> Result<(), String> {
    for frame in head["breaks"].as_array().into_iter().flatten() {
        let cutoff = frame["h_c"].as_u64().ok_or("CHAIN_FRAME_INVALID")?;
        if at < cutoff {
            continue;
        }
        let value = json!({"type":"seallink-credential-break/1","genesis":genesis,
            "issuer":{"name":head["name"],"registration":head["registration"]},
            "role":role,"compromised_policy":policy,"name_input":frame["name_input"],"h_c":cutoff});
        if frame["commitment"]
            == wire::hex(&wire::h_tag(
                "seallink-credential-break/1",
                &wire::jcs(&value),
            ))
        {
            return Err("CRED_ISSUER_CLOSED".into());
        }
    }
    Ok(())
}
pub fn issuer(i: &Value, env: &Value, role: &str, h: u64, modules: &[&str]) -> Result<(), String> {
    let p = &env["payload"];
    let pin = i.get("issuer_pin").unwrap_or(&p["issuer"]);
    let n = pin["name"].as_str().ok_or("ORIGIN_UNVERIFIED")?;
    let ch = &i["chain"];
    let w = walk(
        ch,
        n,
        &pin["registration"],
        &pin["owner_policy"],
        Some(h),
        true,
        4096,
    )?;
    if i["require_custody_chain"] == true
        && w.history
            .iter()
            .skip(1)
            .any(|u| u["writer_verified"] != true)
    {
        return Err("NAME_WRITER_UNVERIFIED".into());
    }
    if let Some(oid) = w.head["historical_origin"].as_str() {
        let bundle = i["origin_bundles_by_oid"]
            .get(oid)
            .or(i.get("issuer_origin_bundle"))
            .or(i.get("origin_bundle"))
            .or(i["bundle"].get("origin_bundle"))
            .ok_or("ORIGIN_UNVERIFIED")?;
        if p["type"] == "seallink-origin/1" {
            return Err(
                "incomplete: recursive authority for an origin-certified origin issuer".into(),
            );
        }
        let mut q = i.clone();
        q["origin_bundle"] = bundle.clone();
        q["at_height"] = json!(h);
        let status = crate::origin::verify(&q, modules)?;
        if status.oid != oid
            || status.binding["name"] != n
            || status.binding["registration"] != pin["registration"]
            || status.binding["owner_policy"] != pin["owner_policy"]
        {
            return Err("ORIGIN_BINDING_INVALID".into());
        }
        if status.ward {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
        }
    }
    let policy = &env["signatures"]["policy"];
    if !pin["role_policy"].is_null() && pin["role_policy"] != *policy {
        return Err("WIRE_SIGNATURE".into());
    }
    check_break(&w.head, &ch["genesis"], role, policy, h)?;
    let live_grant = p["type"] == "seallink-grant/1" && role == "grant";
    let start = if live_grant {
        p["recent_block"]
            .as_str()
            .and_then(|k| ch["blocks"][k].as_u64())
    } else {
        None
    };
    role_at(
        &w,
        role,
        policy,
        start,
        lineage(ch, n, &pin["registration"], Some(h))?,
        live_grant,
    )?;
    auth::signature_set(env).map_err(|_| "WIRE_SIGNATURE".into())
}
pub fn decision(result: Result<(), String>) -> Decision {
    match result {
        Ok(()) => Decision::admit(),
        Err(e) if e.starts_with("incomplete:") => Decision::unsupported(e),
        Err(e) => Decision::refuse(e),
    }
}
pub fn run_name(i: &Value, mods: &[&str]) -> Result<(), String> {
    let ch = &i["chain"];
    ledger::active_chain(ch)?;
    let n = i["name"].as_str().ok_or("NAME_NOT_FOUND")?;
    let at = i["at_height"].as_u64();
    let reg = &i["expected_registration"];
    let w = walk(
        ch,
        n,
        reg,
        &i["expected_owner_policy"],
        at,
        i["require_writer"].as_bool().unwrap_or(true),
        i["max_history_steps"].as_u64().unwrap_or(4096),
    )?;
    if let Some(role) = i["check_role"].as_str() {
        role_at(
            &w,
            role,
            &i["presented_role_policy"],
            i["recent_block_height"].as_u64(),
            lineage(ch, n, reg, at)?,
            at.is_none(),
        )?;
    }
    if i["check_manifest"] == true {
        let m = manifest(ch, &w.head, &i["manifests"], mods)?;
        if let Some(j) = i.get("journal") {
            crate::trace::continuity(
                j,
                ch["network"].as_str().unwrap_or("main"),
                ch["genesis"].as_str().unwrap_or(MAIN),
            )?;
            let key = format!(
                "{}:{}",
                w.head["registration"]["txid"].as_str().ok_or(HIST)?,
                w.head["registration"]["vout"].as_u64().ok_or(HIST)?
            );
            for old in j["manifest_heads"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|x| x["name"] == n && x["reg_key"] == key)
            {
                for (kind, watermark) in old["removed_sets"].as_object().into_iter().flatten() {
                    if m["sets"][kind]["seq"]
                        .as_u64()
                        .is_some_and(|x| Some(x) <= watermark.as_u64())
                    {
                        return Err("MANIFEST_ROLLBACK".into());
                    }
                }
            }
            let (mut journal, mut witness) = crate::trace::Journal::from_seed(
                j,
                ch["network"].as_str().ok_or("CHAIN_MISMATCH")?,
                ch["genesis"].as_str().ok_or("CHAIN_MISMATCH")?,
            )?;
            let active = journal
                .manifest(n, &w.head["registration"])
                .and_then(|v| v["anchoring_txid"].as_str())
                .is_some_and(|id| w.history.iter().any(|u| u["txid"] == id));
            let body = json!({"name":n,"registration":w.head["registration"],"seq":m["seq"],"sets":m.get("sets").cloned().unwrap_or_else(||json!({})),"manifest_sha256":w.head["value"]["m"]["h"],"anchoring_txid":w.head["txid"]});
            journal.record_manifest(&mut witness, body, active)?;
        }
    }
    Ok(())
}
