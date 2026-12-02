//! The shared contract and framework checks for service-gated grants (SPEC-05 §2).
use super::*;
use std::collections::HashSet;
const TERMS: &str = "CONTRACT_TERMS_MISMATCH";
fn window(inner: &Value, outer: &Value) -> bool {
    outer["not_before_height"]
        .as_u64()
        .is_none_or(|n| inner["not_before_height"].as_u64().is_some_and(|x| x >= n))
        && outer["not_after_height"]
            .as_u64()
            .is_none_or(|n| inner["not_after_height"].as_u64().is_some_and(|x| x <= n))
}
fn parties(c: &Value, g: &Value) -> R<()> {
    let mut seen = HashSet::new();
    let pin = |p: &Value| json!([p["name"], p["registration"]]);
    let eq = |party: &Value, actor: &Value, policy: &Value| -> bool {
        if let Some(p) = party.get("name_pin") {
            pin(p) == pin(actor)
                && ledger::compile(&p["owner_policy"])
                    .ok()
                    .zip(ledger::compile(&actor["owner_policy"]).ok())
                    .is_some_and(|(p, a)| p.0 == a.0)
        } else {
            party.get("signing_policy") == Some(policy)
        }
    };
    let recipient = &g["recipient"];
    let rp = match recipient["mode"].as_str() {
        Some("key") if recipient.get("alg").is_none() => json!({"m":1,"pks":[recipient["key"]]}),
        Some("group") => recipient["policy"].clone(),
        _ => Value::Null,
    };
    let mut issuer = None;
    let mut receiver = None;
    for p in c["parties"].as_array().ok_or(TERMS)? {
        let identity = p
            .get("ward_origin_id")
            .cloned()
            .or_else(|| p.get("name_pin").map(pin))
            .unwrap_or_else(|| p["signing_policy"].clone());
        if !seen.insert(wire::jcs(&identity)) {
            return Err(TERMS.into());
        }
        if eq(p, &g["issuer"], &g["issuer"]["role_policy"]) {
            issuer = p["party_id"].as_str()
        }
        if eq(p, recipient, &rp) {
            receiver = p["party_id"].as_str()
        }
    }
    if issuer.is_none() || receiver.is_none() || issuer == receiver {
        return Err(TERMS.into());
    }
    Ok(())
}

pub(super) fn check(
    i: &Value,
    g: &Value,
    ctx: &Value,
    j: &Journal,
    m: &[&str],
    assents: bool,
    expiration: Option<u64>,
) -> R<()> {
    let Some(cid) = g.get("contract_id") else {
        return Ok(());
    };
    let primary = ctx
        .get("contract")
        .or(i.get("contract_env"))
        .ok_or("CONTRACT_NOT_PRESENTED")?;
    if *cid != id(primary) {
        return Err("CONTRACT_ID_MISMATCH".into());
    }
    let mut stack = vec![(primary, cid, "contract_assents")];
    if let Some(fid) = primary.get("framework_id") {
        let framework = ctx
            .get("framework_contract")
            .or(i.get("framework_contract_env"))
            .ok_or("CONTRACT_NOT_PRESENTED")?;
        if id(framework) != *fid {
            return Err("CONTRACT_ID_MISMATCH".into());
        }
        if framework.get("framework_id").is_some()
            || !window(&primary["window"], &framework["window"])
        {
            return Err(TERMS.into());
        }
        stack.push((framework, fid, "framework_assents"));
    }
    let ch = &i["chain"];
    let now = ch["rebracket_tip"]["now"]
        .as_u64()
        .or(ch["now"].as_u64())
        .ok_or("CHAIN_CLOCK_ERROR")?;
    let runtime = &i["executor_cfg"]["runtime_config_sha256"];
    for (c, cid, ak) in &stack {
        wire::validate(c, m)?;
        if c["type"] != "seallink-contract/1"
            || c["network"] != ch["network"]
            || c["genesis"] != ch["genesis"]
        {
            return Err("CHAIN_MISMATCH".into());
        }
        if j.is_closed(&json!({"subject_kind":"contract","subject_id":cid})) {
            return Err("SEAL_SPENT".into());
        }
        if !window(g, &c["window"]) {
            return Err(TERMS.into());
        }
        if let Some(limit) = c["window"]["not_after_unix"].as_u64() {
            if now >= limit {
                return Err("GRANT_WINDOW_CLOSED".into());
            }
            if expiration.is_some_and(|t| t > limit) {
                return Err("SESSION_INVALID".into());
            }
        }
        if c.get("config_sha256").is_some_and(|v| *v != *runtime) {
            return Err("CONTRACT_CONFIG_MISMATCH".into());
        }
        if assents {
            let mut sub = i.clone();
            sub["contract"] = (*c).clone();
            sub["assents"] = ctx[*ak].clone();
            for k in [
                "contract_anchor_txid",
                "anchor_height",
                "anchor_time",
                "assent_anchors",
                "origin_bundle",
                "origin_bundles_by_oid",
            ] {
                if let Some(v) = ctx.get(k) {
                    sub[k] = v.clone()
                }
            }
            match crate::decide("contract_assents", &sub, m) {
                Decision::Verdict(v, None) if v == "ADMIT" => {}
                Decision::Verdict(_, Some(code)) => return Err(code),
                Decision::Incomplete(s) => return Err(format!("incomplete: {s}")),
                _ => return Err("CONTRACT_ASSENT_INVALID".into()),
            }
        }
        let seal = c.get("seal").ok_or("CONTRACT_SEAL_MISSING")?;
        let mut opt = i.clone();
        opt["seal"] = seal.clone();
        ledger::evaluate_seal(&opt, false)?;
        parties(c, g)?;
        let indices = c["machine_clause_indices"].as_array().into_iter().flatten();
        let mut offered = Vec::new();
        for idx in indices {
            let n = idx.as_u64().ok_or(TERMS)?;
            let d = ctx["disclosed_clauses"]
                .get(n.to_string())
                .or_else(|| i["disclosed_clauses"].get(n.to_string()))
                .ok_or(TERMS)?;
            let clause = &d["clause"];
            if !constraints::validate_schema(
                "schemas/contract.schema.json#/$defs/ClauseObject",
                clause,
            )? {
                return Err(TERMS.into());
            }
            let mut salt = wire::decode(str_field(d, "salt_hex", TERMS)?)?;
            if salt.len() != 32 {
                return Err(TERMS.into());
            }
            salt.extend(wire::jcs(clause));
            if c["clause_commitments"][n as usize]
                != wire::hex(&wire::h_tag("seallink-clause/1", &salt))
            {
                return Err(TERMS.into());
            }
            let terms = clause.get("machine_terms").ok_or(TERMS)?;
            if !window(g, terms) {
                return Err(TERMS.into());
            }
            if terms.get("config_sha256").is_some_and(|v| *v != *runtime) {
                return Err("CONTRACT_CONFIG_MISMATCH".into());
            }
            offered.extend(terms["capabilities"].as_array().ok_or(TERMS)?);
        }
        if !offered.is_empty() {
            for cap in g["capabilities"].as_array().ok_or(TERMS)? {
                let mut allowed = false;
                for parent in &offered {
                    allowed |= ledger::capability_within(cap, parent)?;
                }
                if !allowed {
                    return Err(TERMS.into());
                }
            }
        }
    }
    Ok(())
}
