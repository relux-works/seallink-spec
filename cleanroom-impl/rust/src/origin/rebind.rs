use super::*;
use std::collections::BTreeSet;

struct Offer {
    candidate: String,
    reg: Value,
    consent: Value,
    spk: String,
    offer_h: u64,
    release_h: u64,
    delay: u64,
}
struct Recovery {
    candidate: String,
    binding: Option<Value>,
    release_h: u64,
}
enum Pending {
    Voluntary(Offer),
    Recovery(Recovery),
}
impl Pending {
    fn deadline(&self) -> u64 {
        match self {
            Self::Voluntary(x) => x.release_h,
            Self::Recovery(x) => x.release_h,
        }
    }
    fn id(&self) -> &str {
        match self {
            Self::Voluntary(x) => &x.candidate,
            Self::Recovery(x) => &x.candidate,
        }
    }
}
pub(super) fn name_frame(row: &Value) -> R<Option<Value>> {
    let shortcut = row["opreturn_hex"]
        .as_str()
        .map(|s| ledger::decode_frame(&wire::decode(s)?))
        .transpose()?
        .flatten();
    if row.get("opreturns").is_none() {
        return Ok(shortcut);
    }
    let mut found = None;
    for o in row["opreturns"].as_array().into_iter().flatten() {
        let Some(s) = o["script_pubkey_hex"].as_str() else {
            continue;
        };
        if let Some(f) = ledger::decode_frame(&wire::decode(s)?)? {
            if o["value_sat"].as_u64() != Some(0) || found.replace(f).is_some() {
                return Err("CHAIN_FRAME_INVALID".into());
            }
        }
    }
    if shortcut.as_ref().is_some_and(|f| Some(f) != found.as_ref()) {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    Ok(found)
}
fn validated_name_update(c: &Value, u: &Update, prev: &Update) -> R<bool> {
    if !u.self_auth || u.row["op"] != "NAME_UPDATE" {
        return Ok(false);
    }
    let tx = &c["txs"][u.row["txid"].as_str().ok_or(MISSING)?];
    if tx["confirmed_height"].as_u64() != Some(u.h)
        || tx["block_hash"] != u.row["block_hash"]
        || tx["version"] != 0x7100
        || !spends(tx, &op(prev.row))
    {
        return Ok(false);
    }
    let name_out = &tx["outputs"][u.row["vout"].as_u64().ok_or(MISSING)?.to_string()];
    if name_out["script_pubkey_hex"] != u.row["output_script_hex"] {
        return Ok(false);
    }
    Ok(ledger::witness(c, tx).is_ok() && ledger::funding(c, tx, u.h, &[]).is_ok())
}
fn validate_offer(
    c: &Value,
    f: &Value,
    u: &Update,
    prev: &Update,
    seen: &HashSet<Vec<u8>>,
    min: u64,
    max: u64,
) -> R<Option<Offer>> {
    if u.value != json!({}) || !validated_name_update(c, u, prev)? {
        return Ok(None);
    }
    let reg = json!({"txid":f["b2_reg_txid"],"vout":f["b2_reg_vout"]});
    let delay = f["delay_blocks"].as_u64().ok_or(INVALID)?;
    if !(min..=35000).contains(&delay) || seen.contains(&wire::jcs(&reg)) {
        return Ok(None);
    }
    if find_line(c, &reg).is_err() {
        return Ok(None);
    }
    let b2 = lineage(c, &reg, max)?;
    let owner = b2.at(u.h)?;
    let expiry = if c["network"] == "regtest" { 30 } else { 36000 };
    if u.h - owner.h >= expiry {
        return Ok(None);
    }
    let tx = &c["txs"][u.row["txid"].as_str().ok_or(MISSING)?];
    if ledger::anchor_frame(tx)?.1 != *f {
        return Ok(None);
    }
    for (idx, update) in b2
        .updates
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, q)| q.h < u.h)
    {
        let source = &b2.updates[idx - 1];
        if update.spk != owner.spk || !validated_name_update(c, update, source)? {
            continue;
        }
        for input in tx["inputs"].as_array().ok_or(INVALID)? {
            if input["prev_txid"] != update.row["txid"] || input["prev_vout"] == update.row["vout"]
            {
                continue;
            }
            let vout = input["prev_vout"].as_u64().ok_or(INVALID)?;
            let out =
                &c["txs"][update.row["txid"].as_str().ok_or(MISSING)?]["outputs"][vout.to_string()];
            if out["script_pubkey_hex"] != owner.spk {
                continue;
            }
            let consent = json!({"txid":input["prev_txid"],"vout":vout});
            return Ok(Some(Offer {
                reg,
                candidate: f["commitment"].as_str().ok_or(INVALID)?.to_string(),
                consent,
                offer_h: update.h,
                spk: owner.spk.clone(),
                release_h: u.h + delay,
                delay,
            }));
        }
    }
    Ok(None)
}
fn invariant(line: &Line, offer: &Offer, oid: &str, expiry: u64) -> R<bool> {
    line.at(offer.release_h)?;
    let mut tail = offer.offer_h;
    for u in line
        .updates
        .iter()
        .filter(|u| u.h >= offer.offer_h && u.h <= offer.release_h)
    {
        if u.h - tail >= expiry || u.spk != offer.spk || !u.self_auth {
            return Ok(false);
        }
        if let Some(pin) = u.value["link"].get("origin") {
            if u.h != offer.release_h || pin != oid {
                return Ok(false);
            }
        }
        tail = u.h;
    }
    Ok(offer.release_h - tail < expiry)
}
fn cancellation(c: &Value, line: &Line, h: u64, commit: &str) -> R<bool> {
    line.at(h)?;
    for (idx, u) in line
        .updates
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, u)| u.h == h && u.self_auth && u.row["op"] == "NAME_UPDATE")
    {
        if let Some(f) = name_frame(u.row)? {
            let tx = &c["txs"][u.row["txid"].as_str().ok_or(MISSING)?];
            if f["action"] == "0x10"
                && f["commitment"] == commit
                && validated_name_update(c, u, &line.updates[idx - 1])?
                && ledger::anchor_frame(tx).is_ok_and(|(_, indexed)| indexed == f)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
fn ancestry(binding: &Value, oid: &str, seq: u64, prev: &str, reg: &Value, c: &Value) -> bool {
    binding["origin_id"] == oid
        && binding["seq"].as_u64() == Some(seq + 1)
        && binding["supersedes_binding_id"] == prev
        && binding["registration"] == *reg
        && binding["network"] == c["network"]
        && binding["genesis"] == c["genesis"]
}
fn add_events(line: &Line, after: u64, at: u64, heights: &mut BTreeSet<u64>) -> R<()> {
    for u in line.updates.iter().filter(|u| u.h >= after && u.h <= at) {
        if name_frame(u.row)
            .ok()
            .flatten()
            .is_some_and(|f| f["action"] == "0x10" || f["action"] == "0x13")
        {
            heights.insert(u.h);
        }
    }
    Ok(())
}
fn recovery_candidate<'a>(b: &'a Value, key: &str, commit: &str) -> R<Option<&'a Value>> {
    let Some(arr) = b.get(key) else {
        return Ok(None);
    };
    Ok(arr
        .as_array()
        .ok_or(MISSING)?
        .iter()
        .find(|r| object_id(r) == commit))
}
fn add_activation(line: &Line, h: u64, at: u64, oid: &str, heights: &mut BTreeSet<u64>) {
    if let Some(u) = line
        .updates
        .iter()
        .find(|u| u.h > h && u.h <= at && u.self_auth && u.value["link"]["origin"] == oid)
    {
        heights.insert(u.h);
    }
}

fn xcoords(v: &Value, keys: &mut HashSet<String>) {
    match v {
        Value::String(s) if s.len() == 66 && (s.starts_with("02") || s.starts_with("03")) => {
            keys.insert(s[2..].into());
        }
        Value::Object(m) => {
            for inner in m.values() {
                xcoords(inner, keys);
            }
        }
        Value::Array(a) => {
            for inner in a {
                xcoords(inner, keys);
            }
        }
        _ => {}
    }
}
fn historical_keys(
    line: &Line,
    cap: Option<u64>,
    majority: Option<u64>,
    before: u64,
    out: &mut HashSet<String>,
) {
    for u in line.updates.iter().filter(|u| {
        u.h <= before
            && cap.is_none_or(|h| u.h < h)
            && majority.is_none_or(|m| u.row["block_time"].as_u64().is_none_or(|t| t < m))
    }) {
        xcoords(&u.row["owner_policy"], out);
    }
}
fn disjoint(p: &Value, old: &HashSet<String>) -> bool {
    let mut keys = HashSet::new();
    xcoords(p, &mut keys);
    !keys.is_empty() && keys.is_disjoint(old)
}
// A cooperative handover requires two distinct transactions, including a self-update by the recipient.
fn handover(line: &Line, cap_h: u64, target: &Value, old: &HashSet<String>) -> Option<u64> {
    if !disjoint(target, old) {
        return None;
    }
    let mut transferred = false;
    for pair in line.updates.windows(2).filter(|pair| pair[1].h >= cap_h) {
        let prev = &pair[0];
        let u = &pair[1];
        if &u.row["owner_policy"] != target {
            transferred = false;
            continue;
        }
        if transferred && u.self_auth {
            return Some(u.h);
        }
        if &prev.row["owner_policy"] != target
            && u.row["prev_input"]["sighash_bytes"]
                .as_array()
                .is_some_and(|a| !a.is_empty() && a.iter().all(|v| v == 1))
        {
            transferred = true;
        }
    }
    None
}
pub(super) fn walk<'a>(
    i: &'a Value,
    mut active: Line<'a>,
    hb: u64,
    at: u64,
    max: u64,
    cap: Option<u64>,
    majority: Option<u64>,
    mods: &[&str],
) -> R<Status> {
    let b = &i["origin_bundle"];
    let c = &i["chain"];
    let p = &b["origin"]["payload"];
    let oid = object_id(p);
    let nr = &p["name_recovery"];
    let guarded = p.get("guardian_policy").is_some();
    let mut binding = Some(b["name_binding"].clone());
    let mut id = object_id(&b["name_binding"]);
    let mut seq = 1;
    let mut seen = HashSet::from([wire::jcs(&active.registration)]);
    let mut rebind = "";
    let mut recovery = "";
    let mut burned = false;
    let mut awaiting = false;
    let mut invalid = false;
    let mut activated = None;
    let mut pending: Option<Pending> = None;
    let mut aborted = HashSet::new();
    let expiry = if c["network"] == "regtest" { 30 } else { 36000 };
    let mut events = BTreeSet::new();
    let mut old_keys = HashSet::new();
    xcoords(&p["claims"]["intended_owner_policy"], &mut old_keys);
    historical_keys(&active, cap, majority, at, &mut old_keys);
    let mut emancipation_height = if guarded {
        cap.and_then(|h| {
            handover(
                &active,
                h,
                &b["capacity_record"]["payload"]["subject_new_owner_policy"],
                &old_keys,
            )
        })
    } else {
        Some(0)
    };
    if let Some(h) = emancipation_height.filter(|h| *h > hb && *h <= at) {
        events.insert(h);
    }
    if let Some(h) = cap.filter(|h| *h > hb && *h <= at) {
        events.insert(h);
    }
    add_events(&active, hb, at, &mut events)?;
    let mut rec_spend = None;
    let mut rec_seal = nr["recovery_seal"].clone();
    if nr["mode"] == "dual_party_delayed" {
        seal_output(c, &rec_seal, at)?;
        rec_spend = spender(c, &rec_seal, at)?;
        if let Some((_, t)) = rec_spend {
            events.insert(t["confirmed_height"].as_u64().ok_or(MISSING)?);
        }
    } else if b["recovery_bindings"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
    {
        return Err(DENIED.into());
    }
    let budget = i["max_automaton_steps"].as_u64().unwrap_or(1024).min(1024);
    let mut steps = 0;
    while let Some(h) = events.pop_first() {
        if h < hb {
            return Err(MISSING.into());
        }
        if h > at {
            break;
        }
        active.at(h.saturating_sub(1).max(hb))?;
        let mut transition = cap == Some(h) || emancipation_height == Some(h);
        if pending.as_ref().is_some_and(|x| x.deadline() == h) {
            transition = true;
            match pending.take().unwrap() {
                Pending::Voluntary(v) => {
                    let line = lineage(c, &v.reg, max)?;
                    if !invariant(&line, &v, &oid, expiry)? {
                        rebind = "aborted_b2_invalid";
                        aborted.insert(v.candidate);
                    } else {
                        let candidate =
                            recovery_candidate(b, "voluntary_rebind_bindings", &v.candidate)?;
                        invalid = candidate.is_some_and(|r| {
                            wire::validate(r, mods).is_err()
                                || !ancestry(r, &oid, seq, &id, &v.reg, c)
                                || r["name"] != line.name
                                || r["binding_mode"] != "voluntary"
                                || r["consent_outpoint"] != v.consent
                                || r["delay_blocks"].as_u64() != Some(v.delay)
                                || script(&r["owner_policy"]).ok().as_deref() != Some(&v.spk)
                        });
                        binding = candidate.cloned();
                        id = v.candidate;
                        seq += 1;
                        seen.insert(wire::jcs(&v.reg));
                        active = line;
                        rebind = "promoted";
                        awaiting = true;
                        activated = None;
                        add_events(&active, h + 1, at, &mut events)?;
                        add_activation(&active, h, at, &oid, &mut events);
                    }
                }
                Pending::Recovery(r) => {
                    let Some(target) = r.binding else {
                        return Err(MISSING.into());
                    };
                    let new_line = lineage(c, &target["registration"], max)?;
                    if guarded && emancipation_height.is_none_or(|eh| eh > h) {
                        emancipation_height = None;
                        let reached = if cap.is_some_and(|ch| h >= ch) {
                            true
                        } else if let Some(m) = majority {
                            c["block_times"][h.to_string()]
                                .as_u64()
                                .ok_or("GUARDIAN_TIME_BOUNDARY")?
                                >= m
                        } else {
                            false
                        };
                        if reached && disjoint(&target["owner_policy"], &old_keys) {
                            emancipation_height = new_line
                                .updates
                                .iter()
                                .find(|u| {
                                    u.row["op"] == "NAME_UPDATE"
                                        && u.self_auth
                                        && u.row["owner_policy"] == target["owner_policy"]
                                })
                                .map(|u| u.h.max(h));
                        } else if !reached {
                            historical_keys(&new_line, cap, majority, at, &mut old_keys);
                        }
                        if let Some(eh) = emancipation_height.filter(|eh| *eh > h && *eh <= at) {
                            events.insert(eh);
                        }
                    }
                    active = new_line;
                    id = r.candidate;
                    seq += 1;
                    seen.insert(wire::jcs(&target["registration"]));
                    binding = Some(target);
                    awaiting = false;
                    invalid = false;
                    activated = None;
                    recovery = "promoted";
                    add_events(&active, h + 1, at, &mut events)?;
                }
            }
        }
        // Phase 1 for later heights and Phase 2b for an activation in the maturity block.
        if awaiting
            && active.updates.iter().any(|u| {
                u.h == h
                    && u.row["op"] == "NAME_UPDATE"
                    && u.self_auth
                    && u.value["link"]["origin"] == oid
            })
        {
            transition = true;
            awaiting = false;
            activated = Some(h);
        }
        let locked = guarded
            && emancipation_height.is_none_or(|eh| eh >= h)
            && (cap.is_some_and(|ch| h >= ch)
                || majority.is_some_and(|m| {
                    active
                        .updates
                        .iter()
                        .find(|u| u.h == h)
                        .and_then(|u| u.row["block_time"].as_u64())
                        .is_none_or(|t| t >= m)
                }));
        let cancel = |pending: &Pending, active: &Line| -> R<bool> {
            if locked {
                return Ok(false);
            }
            if cancellation(c, active, h, pending.id())? {
                return Ok(true);
            }
            if let Pending::Voluntary(v) = pending {
                return cancellation(c, &lineage(c, &v.reg, max)?, h, pending.id());
            }
            Ok(false)
        };
        if let Some(q) = &pending {
            if cancel(q, &active)? {
                transition = true;
                aborted.insert(q.id().to_owned());
                match q {
                    Pending::Voluntary(_) => rebind = "cancelled_restored",
                    Pending::Recovery(_) => recovery = "cancelled_restored",
                };
                pending = None;
            }
        }
        if let Some((txid, t)) =
            rec_spend.filter(|(_, t)| t["confirmed_height"].as_u64() == Some(h))
        {
            transition = true;
            rec_spend = None;
            let inspect = || -> R<(Value, Recovery)> {
                if matches!(pending, Some(Pending::Recovery(_))) {
                    return Err("burn".into());
                }
                let pol = &rec_seal["script_policy"];
                if ledger::witness(c, t).is_err() || ledger::funding(c, t, h, &[]).is_err() {
                    return Err("burn".into());
                }
                let (_, f) = ledger::anchor_frame(t).map_err(|_| "burn")?;
                if f["action"] != "0x0c" {
                    return Err("burn".into());
                }
                let hash = f["commitment"].as_str().ok_or("burn")?;
                let candidate = recovery_candidate(b, "recovery_bindings", hash)?;
                let vout = if let Some(r) = candidate {
                    let line = lineage(c, &r["registration"], max)?;
                    let first = line.updates.first().ok_or(MISSING)?;
                    line.at(h)
                        .map_err(|e| if e == INVALID { "burn".into() } else { e })?;
                    if wire::validate(r, mods).is_err()
                        || !ancestry(r, &oid, seq, &id, &line.registration, c)
                        || r["binding_mode"] != "recovery"
                        || seen.contains(&wire::jcs(&line.registration))
                        || r["name"] != line.name
                        || r["next_recovery_policy"] != *pol
                        || first.h > h
                        || !first.self_auth
                        || first.value["link"]["origin"] != oid
                        || r["owner_policy"] != first.row["owner_policy"]
                    {
                        return Err("burn".into());
                    }
                    let v = r["next_recovery_vout"].as_u64().ok_or("burn")?;
                    if t["outputs"][v.to_string()]["script_pubkey_hex"] != script(pol)? {
                        return Err("burn".into());
                    }
                    v
                } else {
                    let spk = script(pol)?;
                    let mut candidates = t["outputs"]
                        .as_object()
                        .ok_or(MISSING)?
                        .iter()
                        .filter(|(_, v)| v["script_pubkey_hex"] == spk);
                    let (first, _) = candidates.next().ok_or(MISSING)?;
                    if candidates.next().is_some() {
                        return Err(MISSING.into());
                    }
                    first.parse::<u64>().map_err(|_| MISSING)?
                };
                Ok((
                    json!({"txid":txid,"vout":vout,"script_policy":pol}),
                    Recovery {
                        candidate: hash.into(),
                        binding: candidate.cloned(),
                        release_h: h + nr["delay_blocks"].as_u64().ok_or(MISSING)?,
                    },
                ))
            };
            match inspect() {
                Ok((next, r)) => {
                    if matches!(pending, Some(Pending::Voluntary(_))) {
                        rebind = "intercepted_by_0x0c";
                    }
                    events.insert(r.release_h);
                    pending = Some(Pending::Recovery(r));
                    recovery = "pending";
                    rec_seal = next;
                    rec_spend = spender(c, &rec_seal, at)?;
                    if let Some((_, t)) = rec_spend {
                        let next_h = t["confirmed_height"].as_u64().ok_or(MISSING)?;
                        if next_h <= h {
                            return Err(MISSING.into());
                        }
                        events.insert(next_h);
                    }
                }
                Err(e) if e == "burn" => {
                    burned = true;
                    recovery = "burned";
                }
                Err(e) => return Err(e),
            }
        }
        for (idx, u) in active.updates.iter().enumerate().filter(|(_, u)| u.h == h) {
            let Some(f) = name_frame(u.row)? else {
                continue;
            };
            if f["action"] != "0x13" {
                continue;
            }
            if emancipation_height.is_none_or(|eh| eh > h)
                || pending.is_some()
                || awaiting
                || invalid
                || idx == 0
            {
                continue;
            }
            let min = 144.max(nr["delay_blocks"].as_u64().unwrap_or(0));
            if let Some(v) = validate_offer(c, &f, u, &active.updates[idx - 1], &seen, min, max)? {
                transition = true;
                let target = lineage(c, &v.reg, max)?;
                add_events(&target, h + 1, v.release_h.min(at), &mut events)?;
                events.insert(v.release_h);
                pending = Some(Pending::Voluntary(v));
                rebind = "pending";
            } else {
                rebind = "rejected";
            }
        }
        if let Some(q) = &pending {
            if cancel(q, &active)? {
                transition = true;
                aborted.insert(q.id().to_owned());
                match q {
                    Pending::Voluntary(_) => rebind = "cancelled_restored",
                    Pending::Recovery(_) => recovery = "cancelled_restored",
                };
                pending = None;
            }
        }
        if transition && h > hb {
            steps += 1;
            if steps > budget {
                return Err(MISSING.into());
            }
        }
    }
    if matches!(&pending,Some(Pending::Recovery(r)) if r.binding.is_none()) {
        return Err(MISSING.into());
    }
    if pending.is_some() {
        return Err(DENIED.into());
    }
    let Some(mut binding) = binding else {
        return Err(MISSING.into());
    };
    if awaiting || invalid {
        return Err(INVALID.into());
    }
    if let Some(request) = i["assert_binding_id"].as_str() {
        if request != id {
            return Err(if burned || aborted.contains(request) {
                DENIED
            } else {
                INVALID
            }
            .into());
        }
    }
    let tail = active.at(at)?;
    if !tail.self_auth || at - tail.h >= expiry {
        return Err(INVALID.into());
    }
    if let Some(from) = activated {
        if active
            .updates
            .iter()
            .filter(|u| u.h >= from && u.h <= at)
            .any(|u| !u.self_auth || u.value["link"]["origin"] != oid)
        {
            return Err(INVALID.into());
        }
    }
    binding["owner_policy"] = tail.row["owner_policy"].clone();
    Ok(Status {
        binding,
        oid,
        ward: guarded && emancipation_height.is_none_or(|h| h > at),
        rebind: rebind.into(),
        recovery: recovery.into(),
        active_recovery_seal: if burned { Value::Null } else { rec_seal },
        burned,
        slots: json!({}),
        slot_records: json!({}),
        slot_seals: json!({}),
        roster: Value::Null,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    #[test]
    fn indexed_offer_and_rebind_consent_precede_maturity() {
        // Build a consistent pair of Namecoin name transactions from the vector's declared name lineage.
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/security-conformance.json");
        let vectors: Value =
            serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(path).unwrap()))
                .unwrap();
        let i = &vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "d18-dec2-0x13-same-height-phase2b-activation-admit")
            .unwrap()["inputs"];
        let b = &i["origin_bundle"];
        let mut c = i["chain"].clone();
        let binding = &b["name_binding"];
        let target = &b["voluntary_rebind_bindings"][0];
        let a = c["names"][binding["name"].as_str().unwrap()]["updates"]
            .as_array()
            .unwrap()
            .clone();
        let d = c["names"][target["name"].as_str().unwrap()]["updates"]
            .as_array()
            .unwrap()
            .clone();
        let txid = |u: &Value| u["txid"].as_str().unwrap().to_owned();
        let set_name_output = |tx: &mut Value, u: &Value| {
            tx["confirmed_height"] = u["confirmed_height"].clone();
            tx["block_hash"] = u["block_hash"].clone();
            tx["block_time"] = u["block_time"].clone();
            tx["outputs"][u["vout"].as_u64().unwrap().to_string()] =
                json!({"script_pubkey_hex":u["output_script_hex"]});
        };
        for q in [&a[1], &a[2], &d[0], &d[1]] {
            set_name_output(&mut c["txs"][txid(q)], q);
        }
        let t13 = &mut c["txs"][txid(&a[2])];
        let mut b2_in = t13["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["prev_txid"] == txid(&d[1]))
            .unwrap()
            .clone();
        let a_in = t13["inputs"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|u| u["prev_txid"] == txid(&a[1]))
            .unwrap();
        a_in["prevout_script_pubkey_hex"] = a[1]["output_script_hex"].clone();
        b2_in["prev_txid"] = d[0]["txid"].clone();
        b2_in["prev_vout"] = d[0]["vout"].clone();
        b2_in["prevout_script_pubkey_hex"] = d[0]["output_script_hex"].clone();
        c["txs"][txid(&d[1])]["inputs"]
            .as_array_mut()
            .unwrap()
            .push(b2_in);
        let check = |chain: &Value| {
            let old = lineage(chain, &binding["registration"], 4096).unwrap();
            let u = &old.updates[2];
            let f = name_frame(u.row).unwrap().unwrap();
            validate_offer(chain, &f, u, &old.updates[1], &HashSet::new(), 144, 4096).unwrap()
        };
        let offer = check(&c).expect("verified on-chain offer");
        assert_eq!(offer.consent, target["consent_outpoint"]);
        let new = lineage(&c, &offer.reg, 4096).unwrap();
        assert!(invariant(&new, &offer, target["origin_id"].as_str().unwrap(), 36000).unwrap());
        let transition = |view: &Value, at: u64| {
            let old = lineage(&view["chain"], &binding["registration"], 4096)?;
            let hb = view["chain"]["txs"][b["name_binding_txid"].as_str().unwrap()]
                ["confirmed_height"]
                .as_u64()
                .unwrap();
            walk(view, old, hb, at, 4096, None, None, &[])
                .map(|state| state.binding["name"].clone())
        };
        let mut view = i.clone();
        view["chain"] = c.clone();
        assert_eq!(transition(&view, offer.release_h - 1), Err(DENIED.into()));
        assert_eq!(
            transition(&view, offer.release_h),
            Ok(target["name"].clone())
        );
        let saved = view["origin_bundle"]
            .as_object_mut()
            .unwrap()
            .remove("voluntary_rebind_bindings")
            .unwrap();
        assert_eq!(transition(&view, offer.release_h), Err(MISSING.into()));
        view["origin_bundle"]["voluntary_rebind_bindings"] = saved;
        let name = target["name"].as_str().unwrap();
        view["chain"]["names"][name]["updates"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert_eq!(transition(&view, offer.release_h), Err(INVALID.into()));
        // A matching payment script cannot establish a transfer of the registered name.
        c["txs"][txid(&d[1])]["inputs"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(check(&c).is_none());
    }
}
