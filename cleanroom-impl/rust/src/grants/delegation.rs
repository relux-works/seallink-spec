//! Depth-2 authorization and row allocation (SPEC-06 §3).
use super::*;
use crate::{constraints, ledger};
use std::collections::BTreeMap;

const WIDER: &str = "GRANT_CHILD_WIDER";
const ROW: &str = "GRANT_ROW_INVALID";
type Key = [String; 4];
type Amounts = BTreeMap<Key, u64>;
fn ceilings(lines: &Value) -> R<Amounts> {
    let mut caps = Amounts::new();
    for q in list(lines) {
        let key = ["kind", "resource", "unit", "window"].map(|k| st(&q[k]).to_owned());
        let n = st(&q["max"]).parse().map_err(|_| refusal(WIDER))?;
        if caps.insert(key, n).is_some() {
            return Err(refusal(WIDER));
        }
    }
    Ok(caps)
}

fn budgets(p: &Value) -> R<Amounts> {
    let mut totals = Amounts::new();
    let pool = ceilings(&p["delegate"]["pools"])?;
    for cap in list(&p["capabilities"]) {
        for (k, v) in ceilings(&cap["quotas"])? {
            if pool.get(&k).is_some_and(|n| *n > v) {
                return Err(refusal(WIDER));
            }
        }
    }
    for g in list(&p["delegate"]["groups"]) {
        let count = list(&g["ranges"])
            .iter()
            .try_fold(0u64, |n, r| n.checked_add(nums(&r["count"])))
            .ok_or_else(|| refusal(WIDER))?;
        for cap in list(&g["template"]["capabilities"]) {
            for (key, per_row) in ceilings(&cap["quotas"])? {
                let max = pool.get(&key).ok_or_else(|| refusal(WIDER))?;
                let t = totals.entry(key).or_default();
                *t = per_row
                    .checked_mul(count)
                    .and_then(|v| t.checked_add(v))
                    .filter(|v| v <= max)
                    .ok_or_else(|| refusal(WIDER))?;
            }
        }
    }
    Ok(totals)
}
pub(crate) fn allocation(p: &Value) -> R<Value> {
    let mut out = json!({});
    for (key, total) in budgets(p)? {
        // Display only. Protocol accounting above always keys on the full tuple.
        out[key.join("|")] = json!(total);
    }
    check_ranges(p)?;
    Ok(out)
}
fn check_ranges(p: &Value) -> R<()> {
    let mut intervals: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
    let s = &p["revocation"]["seal"];
    if s.is_object() {
        let v = s["vout"]
            .as_u64()
            .filter(|idx| *idx < u32::MAX as u64)
            .ok_or_else(|| refusal(ROW))?;
        intervals
            .entry(st(&s["txid"]))
            .or_default()
            .push((v, v + 2));
    }
    for g in list(&p["delegate"]["groups"]) {
        for r in list(&g["ranges"]) {
            for (id, first) in [("txid", "first"), ("stop_txid", "stop_first")] {
                if let Some(txid) = r.get(id) {
                    let a = r[first].as_u64().ok_or_else(|| refusal(ROW))?;
                    let b = a
                        .checked_add(nums(&r["count"]))
                        .filter(|v| *v > a && *v <= 1u64 << 32)
                        .ok_or_else(|| refusal(ROW))?;
                    intervals.entry(st(txid)).or_default().push((a, b));
                }
            }
        }
    }
    for ranges in intervals.values_mut() {
        ranges.sort_unstable();
        if ranges.windows(2).any(|r| r[0].1 > r[1].0) {
            return Err(refusal(ROW));
        }
    }
    Ok(())
}
fn group_range(p: &Value, ordinal: u64) -> Option<(&Value, &Value, u64)> {
    let mut n = ordinal.checked_sub(1)?;
    for g in list(&p["delegate"]["groups"]) {
        for r in list(&g["ranges"]) {
            let count = r["count"].as_u64()?;
            if n < count {
                return Some((g, r, n));
            }
            n -= count;
        }
    }
    None
}
pub(super) fn group(p: &Value, ordinal: u64) -> Option<&Value> {
    group_range(p, ordinal).map(|(g, _, _)| g)
}
pub(super) fn narrows(child: &Value, parent: &Value) -> bool {
    if child["action"] != parent["action"] || child["target"] != parent["target"] {
        return false;
    }
    if let Some(predicates) = parent["where"].as_object() {
        if !predicates
            .iter()
            .all(|(k, p)| constraints::narrows(&child["where"][k], p))
        {
            return false;
        }
    }
    let (Ok(child_q), Ok(parent_q)) = (ceilings(&child["quotas"]), ceilings(&parent["quotas"]))
    else {
        return false;
    };
    parent_q
        .iter()
        .all(|(k, max)| child_q.get(k).is_some_and(|n| n <= max))
        && child_q.keys().all(|k| parent_q.contains_key(k))
}
fn presence(v: &Value) -> u8 {
    match v.as_str() {
        Some("uv") => 3,
        Some("up") => 2,
        _ => 0,
    }
}
fn member(i: &Value, rule: &Value, recipient: &Value, seed: &mut Value) -> R<()> {
    let bundle = &i["bundle"];
    let mut opts = i.clone();
    opts["manifests"] = bundle["manifests"].clone();
    opts["origin_bundles_by_oid"] = bundle["origin_bundles_by_oid"].clone();
    let mut failure = refusal(WIDER);
    for pin in list(&rule["operators"]) {
        let owner = st(&pin["name"]);
        let proof = bundle
            .get("member_proof")
            .filter(|p| p["head"]["owner"] == owner)
            .or_else(|| {
                bundle["member_proofs"]
                    .as_object()
                    .and_then(|m| m.values().find(|p| p["head"]["owner"] == owner))
            });
        let Some(proof) = proof else {
            continue;
        };
        let entry = &proof["entry"];
        if entry["name"] != recipient["name"]
            || entry["registration"] != recipient["registration"]
            || check(ledger::compile(&entry["owner_policy"]))?.0
                != check(ledger::compile(&recipient["owner_policy"]))?.0
        {
            continue;
        }
        let verified = (|| {
            let who = check(crate::identity::resolve(
                &opts,
                owner,
                &pin["registration"],
                &pin["owner_policy"],
                None,
            ))?;
            if who.origin.is_some() {
                crate::origin::actor(&opts, pin, who.origin.as_deref(), None, false)?;
            }
            let manifest = check(crate::identity::manifest(&opts, &who, &Value::Null, seed))?;
            opts["journal"] = seed.clone();
            check(crate::identity::set(
                &opts, "members", proof, &who, &manifest,
            ))
        })();
        match verified {
            Ok(()) => return Ok(()),
            Err(e) => failure = e,
        }
    }
    Err(failure)
}
fn notary(i: &Value, p: &Value, c: &Value, t: &Value, seed: &Value) -> R<()> {
    let b = &i["bundle"];
    let mut failure = refusal("NOTARY_REQUIRED");
    let child_id = oid(c);
    let parent_id = oid(p);
    for act in list(&b["notary_acts"]).iter().chain(b.get("notary_act")) {
        let payload = &act["payload"];
        let details = &payload["details"];
        let signer = &payload["notary"];
        if payload["act_kind"] != "child-within-parent"
            || details["parent_grant_id"] != parent_id
            || details["child_grant_id"] != child_id
            || details["ordinal"] != c["parent"]["ordinal"]
            || signer["name"] != t["notary_name"]
        {
            continue;
        }
        let Some(pin) = list(&p["delegate"]["notaries"])
            .iter()
            .find(|n| n["name"] == signer["name"] && n["registration"] == signer["registration"])
        else {
            continue;
        };
        if check(ledger::compile(&pin["owner_policy"]))?.0
            != check(ledger::compile(&signer["owner_policy"]))?.0
        {
            continue;
        }
        let mut opts = i.clone();
        opts["notary"] = act.clone();
        opts["journal"] = seed.clone();
        opts["log_ctx"] = b["notary_log_ctx"].clone();
        opts["origin_bundles_by_oid"] = b["origin_bundles_by_oid"].clone();
        if let Some(id) = b.get("notary_anchor_txid") {
            opts["anchor_txid"] = id.clone();
        } else {
            let addr = oid(act);
            let candidates = i["chain"]["txs"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.iter())
                .filter(|(_, tx)| {
                    ledger::frame_in(tx)
                        .ok()
                        .flatten()
                        .is_some_and(|f| f["action"] == "0x04" && f["commitment"] == addr)
                })
                .map(|(id, _)| id)
                .collect::<Vec<_>>();
            if candidates.len() != 1 {
                continue;
            }
            opts["anchor_txid"] = json!(candidates[0]);
        }
        let actual = crate::artifacts::run("notary_act", &opts)
            .ok_or_else(|| pending("notary act verifier"))?;
        match actual {
            Outcome::Admit if payload["lifecycle"] == "log_tracked" => {
                return Err(pending("delegation notary log-head persistence"))
            }
            Outcome::Admit => return Ok(()),
            e => failure = e,
        }
    }
    Err(failure)
}
fn recipient(rule: &Value, r: &Value, i: &Value, seed: &mut Value) -> R<()> {
    let good = match st(&rule["mode"]) {
        "exact_key" => {
            r["mode"] == "key"
                && r["alg"].as_str().unwrap_or("bip340") == rule["alg"].as_str().unwrap_or("bip340")
                && r["key"] == rule["key"]
                && r["rp_id"] == rule["rp_id"]
                && presence(&r["presence"]) >= presence(&rule["presence"])
        }
        "exact_name" => {
            r["mode"] == "name"
                && r["name"] == rule["name"]
                && r["registration"] == rule["registration"]
                && check(ledger::compile(&r["owner_policy"]))?.0
                    == check(ledger::compile(&rule["owner_policy"]))?.0
                && presence(&r["min_presence"]) >= presence(&rule["min_presence"])
        }
        "member_class"
            if r["mode"] == "name"
                && presence(&r["min_presence"]) >= presence(&rule["min_presence"]) =>
        {
            return member(i, rule, r, seed);
        }
        _ => false,
    };
    if good {
        Ok(())
    } else {
        Err(refusal(WIDER))
    }
}
pub(super) fn verify(
    i: &Value,
    root: &Value,
    child: &Value,
    path: &Value,
    seed: &mut Value,
) -> R<()> {
    let p = &root["payload"];
    let c = &child["payload"];
    let d = &p["delegate"];
    if !d.is_object()
        || p.get("parent").is_some()
        || c.get("delegate").is_some()
        || c["parent"]["grant_id"] != oid(p)
        || c["revocation"]["mode"] != "seal"
    {
        return Err(refusal("GRANT_NOT_DELEGABLE"));
    }
    budgets(p)?;
    check_ranges(p)?;
    let (g, r, offset) =
        group_range(p, nums(&c["parent"]["ordinal"])).ok_or_else(|| refusal(ROW))?;
    let t = &g["template"];
    let chain = &i["chain"];
    let a = &chain["txs"][st(&path["issuance_txid"])];
    let coin = &chain["txs"][st(&r["txid"])];
    let idx = nums(&r["first"]) + offset;
    let spk = check(ledger::compile(&r["script_policy"]))?.0;
    let coin_h = coin["confirmed_height"]
        .as_u64()
        .ok_or_else(|| refusal(ROW))?;
    let recent = chain["blocks"][st(&p["recent_block"])]
        .as_u64()
        .ok_or_else(|| refusal("CHAIN_RECENCY_INVALID"))?;
    if r["script_policy"]["kind"] != "key"
        || coin_h > recent
        || coin["outputs"][idx.to_string()]["script_pubkey_hex"] != wire::hex(&spk)
        || !list(&a["inputs"])
            .iter()
            .any(|x| x["prev_txid"] == r["txid"] && x["prev_vout"] == idx)
        || check(ledger::frame_in(a))?.is_none_or(|f| f["action"] != "0x01")
    {
        return Err(refusal(ROW));
    }
    if t["notary_mode"] != "none" {
        if !list(&d["notaries"])
            .iter()
            .any(|n| n["name"] == t["notary_name"])
        {
            return Err(refusal("NOTARY_REQUIRED"));
        }
        if t["notary_mode"] == "optional_stop" || r.get("stop_txid").is_some() {
            let stop = json!({"txid":r["stop_txid"],"vout":nums(&r["stop_first"])+offset,"script_policy":r["stop_script_policy"]});
            match ledger::seal(
                chain,
                &stop,
                nums(&p["min_depth"])
                    .max(nums(&i["operator_min_depth"]))
                    .max(1),
            ) {
                Ok(()) => {}
                Err("SEAL_SPENT") => return Err(refusal("GRANT_ROW_STOPPED")),
                Err(e) => return Err(refusal(e)),
            }
        }
        if t["notary_mode"] == "required_act" {
            notary(i, p, c, t, seed)?;
        }
    }
    let sigpol = &child["signatures"]["policy"];
    if sigpol["m"] != 1
        || sigpol["pks"] != json!([d["key"]])
        || sigpol["alg"].as_str().unwrap_or("bip340") != "bip340"
    {
        return Err(refusal("WIRE_SIGNATURE"));
    }
    check(wire::verify_envelope(child, None, &[], None))?;
    let pol = &c["revocation"]["seal"]["script_policy"];
    let issuer =
        if c["revocation"]["kind"] == "single_use" && pol["template"] == "single_use_1_of_2" {
            &pol["keys"]["issuer"]
        } else if pol["kind"] == "key" {
            &pol["pk"]
        } else {
            &Value::Null
        };
    if issuer != &d["child_seal_key"]
        || c["genesis"] != p["genesis"]
        || c["network"] != p["network"]
        || c["contract_id"] != p["contract_id"]
        || c["executor"] != t["executor"]
        || nums(&c["not_before_height"]) < nums(&p["not_before_height"])
        || nums(&c["not_after_height"]) > nums(&p["not_after_height"])
        || c["min_depth"].as_u64().unwrap_or(1) < p["min_depth"].as_u64().unwrap_or(1)
        || p["not_after_unix"]
            .as_u64()
            .is_some_and(|n| c["not_after_unix"].as_u64().is_none_or(|v| v > n))
        || !list(&c["capabilities"])
            .iter()
            .all(|cap| list(&t["capabilities"]).iter().any(|par| narrows(cap, par)))
    {
        return Err(refusal(WIDER));
    }
    recipient(&t["recipient_rule"], &c["recipient"], i, seed)
}
