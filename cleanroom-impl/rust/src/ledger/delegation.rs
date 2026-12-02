//! Group allocations (R8.5), outpoint ownership (R8.6), and mechanical child narrowing.
use super::*;
use crate::{constraints::predicates, name, wire};
use std::collections::BTreeMap;

const WIDE: &str = "GRANT_CHILD_WIDER";
const ROW: &str = "GRANT_ROW_INVALID";
const NORIGHT: &str = "GRANT_NOT_DELEGABLE";
type Outcome<T> = Result<T, String>;
type QuotaKey = [String; 4];
type Budget = BTreeMap<QuotaKey, u64>;

fn quota(q: &Value) -> Outcome<(QuotaKey, u64)> {
    let field = |n: &str| q[n].as_str().map(str::to_string).ok_or(WIDE);
    Ok((
        [
            field("kind")?,
            field("resource")?,
            field("unit")?,
            field("window")?,
        ],
        q["max"]
            .as_str()
            .ok_or(WIDE)?
            .parse::<u64>()
            .map_err(|_| WIDE)?,
    ))
}
fn add(map: &mut Budget, key: QuotaKey, amount: u64) -> Outcome<()> {
    let total = map.entry(key).or_default();
    *total = total.checked_add(amount).ok_or(WIDE)?;
    Ok(())
}
fn row_caps(caps: &Value) -> Outcome<Budget> {
    let mut sums = Budget::new();
    for c in caps.as_array().ok_or(WIDE)? {
        for q in c["quotas"].as_array().into_iter().flatten() {
            let (k, v) = quota(q)?;
            add(&mut sums, k, v)?
        }
    }
    Ok(sums)
}
pub fn delegation_budget(parent: &Value) -> Outcome<()> {
    let d = &parent["delegate"];
    let root = row_caps(&parent["capabilities"])?;
    let mut pools = Budget::new();
    for q in d["pools"].as_array().into_iter().flatten() {
        let (k, v) = quota(q)?;
        if root.get(&k).is_some_and(|cap| v > *cap) {
            return Err(WIDE.into());
        }
        if pools.insert(k, v).is_some() {
            return Err("WIRE_CONSTRAINT".into());
        }
    }
    let mut total = Budget::new();
    for group in d["groups"].as_array().ok_or(ROW)? {
        let rows = group["ranges"]
            .as_array()
            .ok_or(ROW)?
            .iter()
            .try_fold(0u64, |n, r| {
                n.checked_add(r["count"].as_u64().ok_or(ROW)?).ok_or(WIDE)
            })?;
        for (key, cap) in row_caps(&group["template"]["capabilities"])? {
            add(&mut total, key, cap.checked_mul(rows).ok_or(WIDE)?)?;
        }
    }
    if total
        .iter()
        .any(|(key, amount)| pools.get(key).is_none_or(|v| amount > v))
    {
        return Err(WIDE.into());
    }
    Ok(())
}
/// Check all allocations as half-open intervals. Memory is proportional to signed ranges, not coins.
pub fn delegation_ranges(parent: &Value) -> Outcome<()> {
    let mut intervals: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
    let seal = &parent["revocation"]["seal"];
    let v = seal["vout"]
        .as_u64()
        .filter(|n| *n < (u32::MAX as u64))
        .ok_or(ROW)?;
    intervals
        .entry(seal["txid"].as_str().ok_or(ROW)?)
        .or_default()
        .push((v, v + 2));
    for group in parent["delegate"]["groups"].as_array().ok_or(ROW)? {
        for range in group["ranges"].as_array().ok_or(ROW)? {
            let count = range["count"]
                .as_u64()
                .filter(|v| (1..=2048).contains(v))
                .ok_or(ROW)?;
            for (id_key, vout_key) in [("txid", "first"), ("stop_txid", "stop_first")] {
                if id_key == "stop_txid" && range.get(id_key).is_none() {
                    continue;
                }
                let first = range[vout_key].as_u64().ok_or(ROW)?;
                let end = first
                    .checked_add(count)
                    .filter(|x| *x <= 1u64 << 32)
                    .ok_or(ROW)?;
                intervals
                    .entry(range[id_key].as_str().ok_or(ROW)?)
                    .or_default()
                    .push((first, end));
            }
        }
    }
    for ranges in intervals.values_mut() {
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[1].0 < pair[0].1) {
            return Err(ROW.into());
        }
    }
    Ok(())
}
fn row_at(parent: &Value, ordinal: u64) -> Outcome<(&Value, &Value, u64)> {
    let mut skip = ordinal.checked_sub(1).ok_or(ROW)?;
    for group in parent["delegate"]["groups"].as_array().ok_or(ROW)? {
        for range in group["ranges"].as_array().ok_or(ROW)? {
            let count = range["count"].as_u64().ok_or(ROW)?;
            if skip < count {
                return Ok((&group["template"], range, skip));
            }
            skip -= count
        }
    }
    Err(ROW.into())
}
pub fn capability_within(child: &Value, parent: &Value) -> Outcome<bool> {
    if child["action"] != parent["action"] || child["target"] != parent["target"] {
        return Ok(false);
    }
    for (k, bound) in parent["where"].as_object().into_iter().flatten() {
        if !child["where"]
            .get(k)
            .is_some_and(|p| predicates::narrows(p, bound))
        {
            return Ok(false);
        }
    }
    let mut signed = Budget::new();
    let mut narrowed = Budget::new();
    for (cap, map) in [(child, &mut narrowed), (parent, &mut signed)] {
        for q in cap["quotas"].as_array().into_iter().flatten() {
            let (k, v) = quota(q)?;
            map.insert(k, v);
        }
    }
    // Every binding parent window must survive; independently added windows are
    // checked by the closed quota schema at wire ingress (SPEC-01 §6).
    Ok(signed
        .iter()
        .all(|(k, bound)| narrowed.get(k).is_some_and(|v| v <= bound)))
}
fn level(v: &Value) -> Outcome<u8> {
    match v.as_str() {
        Some("up") => Ok(2),
        Some("uv") => Ok(3),
        None if v.is_null() => Ok(0),
        _ => Err(WIDE.into()),
    }
}
fn status(d: Decision) -> Outcome<()> {
    match d {
        Decision::Verdict(v, None) if v == "ADMIT" => Ok(()),
        Decision::Verdict(_, Some(e)) => Err(e),
        Decision::Incomplete(e) => Err(format!("incomplete: {e}")),
        _ => Err(WIDE.into()),
    }
}
fn member(i: &Value, r: &Value, rule: &Value, mods: &[&str]) -> Outcome<()> {
    let b = &i["bundle"];
    let ch = &i["chain"];
    let list = rule["operators"].as_array().ok_or(WIDE)?;
    for operator in list {
        let n = operator["name"].as_str().ok_or(WIDE)?;
        let manifest_head = match name::resolve(
            ch,
            n,
            &operator["registration"],
            &operator["owner_policy"],
            None,
            true,
        ) {
            Ok(h) => h,
            Err(_) => continue,
        };
        let hash = manifest_head["value"]["m"]["h"].as_str().unwrap_or("");
        let Some(m) = b["manifests"]
            .get(hash)
            .or(ch["manifests"].get(hash))
            .or(b["manifests"].get(n))
        else {
            continue;
        };
        let mut candidates = Vec::new();
        if let Some(v) = b.get("member_proof") {
            candidates.push(v)
        }
        if let Some(map) = b["member_proofs"].as_object() {
            candidates.extend(map.values())
        }
        for proof in candidates {
            if proof["entry"]["owner"] != n || proof["entry"]["name"] != r["name"] {
                continue;
            }
            let mut req = i.clone();
            req["operator_name"] = json!(n);
            req["expected_registration"] = operator["registration"].clone();
            req["expected_owner_policy"] = operator["owner_policy"].clone();
            req["operator_manifest"] = m.clone();
            req["member_pin"] = r.clone();
            req["member_proof"] = proof.clone();
            for key in ["origin_bundle", "origin_bundles_by_oid", "manifests"] {
                if let Some(v) = b.get(key) {
                    req[key] = v.clone()
                }
            }
            let result = crate::auth::run("member_entry_proof", &req, mods)
                .ok_or("incomplete: membership proof")?;
            match status(result) {
                Ok(()) => return Ok(()),
                Err(e) if e.starts_with("incomplete:") => return Err(e),
                _ => (),
            }
        }
    }
    Err(WIDE.into())
}
fn recipient(i: &Value, r: &Value, rule: &Value, mods: &[&str]) -> Outcome<()> {
    match rule["mode"].as_str() {
        Some("exact_key") => {
            if r["mode"] != "key"
                || r["key"] != rule["key"]
                || r["alg"].as_str().unwrap_or("bip340") != rule["alg"].as_str().unwrap_or("bip340")
                || r["rp_id"] != rule["rp_id"]
                || level(&r["presence"])? < level(&rule["presence"])?
            {
                return Err(WIDE.into());
            }
        }
        Some("exact_name" | "member_class") => {
            if r["mode"] != "name" || level(&r["min_presence"])? < level(&rule["min_presence"])? {
                return Err(WIDE.into());
            }
            if rule["mode"] == "exact_name" {
                if !super::contracts::pin_matches(r, rule) {
                    return Err(WIDE.into());
                }
            } else {
                member(i, r, rule, mods)?
            }
        }
        _ => return Err(WIDE.into()),
    }
    Ok(())
}
/// Verify SPEC-06 §4 Step 9 and return the row outpoint and capabilities for later anchor and quota checks.
pub fn delegated_row(
    i: &Value,
    root: &Value,
    child: &Value,
    path: &Value,
    mods: &[&str],
) -> Outcome<(String, u64, Value)> {
    let p = &root["payload"];
    let cp = &child["payload"];
    let d = &p["delegate"];
    let ch = &i["chain"];
    let root_id = hex(&Sha256::digest(wire::jcs(p)));
    if d.is_null()
        || cp["parent"]["grant_id"] != root_id
        || cp.get("delegate").is_some()
        || cp["revocation"]["mode"] != "seal"
    {
        return Err(NORIGHT.into());
    }
    delegation_budget(p)?;
    delegation_ranges(p)?;
    let ordinal = cp["parent"]["ordinal"].as_u64().ok_or(ROW)?;
    let (tpl, range, offset) = row_at(p, ordinal)?;
    let txid = range["txid"].as_str().ok_or(ROW)?;
    let vout = range["first"].as_u64().ok_or(ROW)? + offset;
    let tx = ch["txs"].get(txid).ok_or(ROW)?;
    let rh = chain::height(ch, tx).map_err(|_| ROW)?;
    let recent = ch["blocks"]
        .get(p["recent_block"].as_str().ok_or(ROW)?)
        .and_then(Value::as_u64)
        .ok_or(ROW)?;
    if rh > recent
        || range["script_policy"]["kind"] != "key"
        || compile(&range["script_policy"]).map_err(|_| ROW)?.0
            != bytes(&tx["outputs"][vout.to_string()]["script_pubkey_hex"], ROW)?
    {
        return Err(ROW.into());
    }
    let a = ch["txs"]
        .get(path["issuance_txid"].as_str().ok_or(ROW)?)
        .ok_or(ROW)?;
    let (_, frame) = anchor_frame(a)?;
    if frame["action"] != "0x01" {
        return Err(FRAME.into());
    }
    if !a["inputs"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|v| v["prev_txid"] == txid && v["prev_vout"] == vout)
    {
        return Err(ROW.into());
    }
    if let Some(stop) = range.get("stop_txid") {
        let sv = range["stop_first"].as_u64().ok_or(ROW)? + offset;
        let seal = json!({"txid":stop,"vout":sv,"script_policy":range["stop_script_policy"]});
        let st = ch["txs"]
            .get(stop.as_str().ok_or(ROW)?)
            .ok_or("SEAL_UNAVAILABLE")?;
        if chain::height(ch, st).map_err(|_| "SEAL_UNAVAILABLE")? > recent
            || range["stop_script_policy"]["kind"] != "key"
        {
            return Err(ROW.into());
        }
        let depth = p["min_depth"]
            .as_u64()
            .unwrap_or(1)
            .max(i["operator_min_depth"].as_u64().unwrap_or(1))
            .max(
                i["executor_cfg"]["operator_min_depth"]
                    .as_u64()
                    .unwrap_or(1),
            );
        match chain::live_seal(ch, &seal, depth, false, None, &Value::Null, &Value::Null) {
            Err("SEAL_SPENT") => return Err("GRANT_ROW_STOPPED".into()),
            other => other?,
        }
    }
    if tpl["notary_mode"] == "required_act" {
        let b = &i["bundle"];
        let mut req = i.clone();
        req["notary_act"] = b.get("notary_act").ok_or("NOTARY_REQUIRED")?.clone();
        req["notary"] = req["notary_act"].clone();
        req["anchor_txid"] = b["notary_anchor_txid"].clone();
        if let Some(ctx) = b.get("notary_log_ctx") {
            req["log_ctx"] = ctx.clone()
        }
        req["expected_child_binding"] = json!({"parent_grant_id":root_id,"child_grant_id":hex(&Sha256::digest(wire::jcs(cp))),"ordinal":ordinal});
        req["expected_notary_name"] = tpl["notary_name"].clone();
        req["allowed_notaries"] = d["notaries"].clone();
        match status(crate::decide("notary_act", &req, mods)) {
            Err(e)
                if e.starts_with("incomplete:")
                    || e.starts_with("CHAIN_")
                    || e.starts_with("JOURNAL_")
                    || matches!(
                        e.as_str(),
                        "LOG_COMPROMISED"
                            | "LOG_ENTRY_REVOKED"
                            | "CRED_REVOKED_FOR_CAUSE"
                            | "CRED_ISSUER_CLOSED"
                            | "SEAL_SPENT"
                    ) =>
            {
                return Err(e)
            }
            Err(_) => return Err("NOTARY_REQUIRED".into()),
            _ => (),
        }
    }
    if child["signatures"]["policy"] != json!({"m":1,"pks":[d["key"]]}) {
        return Err("WIRE_SIGNATURE".into());
    }
    let rev = &cp["revocation"];
    let pol = &rev["seal"]["script_policy"];
    let controlled = match rev["kind"].as_str() {
        Some("revocable") => pol["kind"] == "key" && pol["pk"] == d["child_seal_key"],
        Some("single_use") => {
            pol["template"] == "single_use_1_of_2" && pol["keys"]["issuer"] == d["child_seal_key"]
        }
        _ => false,
    };
    if !controlled
        || cp["genesis"] != p["genesis"]
        || cp["contract_id"] != p["contract_id"]
        || cp["executor"] != tpl["executor"]
        || cp["not_before_height"].as_u64() < p["not_before_height"].as_u64()
        || cp["not_after_height"].as_u64() > p["not_after_height"].as_u64()
        || cp["min_depth"].as_u64().unwrap_or(1) < p["min_depth"].as_u64().unwrap_or(1)
        || p["not_after_unix"]
            .as_u64()
            .is_some_and(|t| cp["not_after_unix"].as_u64().is_none_or(|v| v > t))
    {
        return Err(WIDE.into());
    }
    for c in cp["capabilities"].as_array().ok_or(WIDE)? {
        let mut matched = false;
        for template_cap in tpl["capabilities"].as_array().ok_or(WIDE)? {
            if capability_within(c, template_cap)? {
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(WIDE.into());
        }
    }
    recipient(i, &cp["recipient"], &tpl["recipient_rule"], mods)?;
    Ok((txid.to_owned(), vout, tpl["capabilities"].clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn quota(max: &str) -> Value {
        json!({"kind":"seallink/count","resource":"r","unit":"calls","window":"term","max":max})
    }
    fn parent() -> Value {
        let tx = "01".repeat(32);
        json!({"revocation":{"seal":{"txid":tx,"vout":0}},
            "capabilities":[{"quotas":[quota("8")]}],
            "delegate":{"pools":[quota("8")],"groups":[{"template":{"capabilities":[{"quotas":[quota("2")]}]},
                "ranges":[{"txid":tx,"first":2,"count":4}]}]}})
    }
    #[test]
    fn aggregate_uses_all_rows_and_checked_integer_arithmetic() {
        let mut p = parent();
        delegation_budget(&p).unwrap();
        delegation_ranges(&p).unwrap();
        p["delegate"]["groups"][0]["ranges"][0]["count"] = json!(5);
        assert_eq!(delegation_budget(&p), Err(WIDE.into()));
        p["delegate"]["groups"][0]["template"]["capabilities"][0]["quotas"][0] =
            quota("18446744073709551615");
        assert_eq!(delegation_budget(&p), Err(WIDE.into()));
    }
    #[test]
    fn row_ranges_stop_ranges_and_linkage_are_disjoint() {
        let mut p = parent();
        let r = &mut p["delegate"]["groups"][0]["ranges"][0];
        r["stop_txid"] = r["txid"].clone();
        r["stop_first"] = json!(6);
        delegation_ranges(&p).unwrap();
        p["delegate"]["groups"][0]["ranges"][0]["stop_first"] = json!(5);
        assert_eq!(delegation_ranges(&p), Err(ROW.into()));
        p["delegate"]["groups"][0]["ranges"][0]["stop_first"] = json!(1);
        assert_eq!(delegation_ranges(&p), Err(ROW.into()));
    }
    #[test]
    fn additional_quota_windows_do_not_replace_parent_limits() {
        let cap = json!({"action":"x","target":"y","quotas":[quota("8")]});
        let mut c = cap.clone();
        let mut additional = quota("1");
        additional["window"] = json!("blocks:1");
        c["quotas"] = json!([additional, quota("2")]);
        assert!(capability_within(&c, &cap).unwrap());
        c["quotas"] = json!([additional]);
        assert!(!capability_within(&c, &cap).unwrap());
    }
}
