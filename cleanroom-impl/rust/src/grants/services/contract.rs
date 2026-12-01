//! Shared SPEC-06 §4 step 8 and SPEC-05 §§2.1–2.3.
use super::*;
use std::collections::HashSet;
const TERMS: &str = "CONTRACT_TERMS_MISMATCH";
const CONFIG: &str = "CONTRACT_CONFIG_MISMATCH";
fn nested(inner: &Value, outer: &Value) -> bool {
    nums(&inner["not_before_height"]) >= nums(&outer["not_before_height"])
        && outer["not_after_height"]
            .as_u64()
            .is_none_or(|hi| inner["not_after_height"].as_u64().is_some_and(|n| n <= hi))
}
fn binds(party: &Value, actor: &Value, policy: &Value) -> bool {
    if let Some(n) = party.get("name_pin") {
        n["name"] == actor["name"]
            && n["registration"] == actor["registration"]
            && ledger::compile(&actor["owner_policy"]).is_ok_and(|(script, _)| {
                ledger::compile(&n["owner_policy"]).is_ok_and(|x| x.0 == script)
            })
    } else {
        policy.is_object() && party.get("signing_policy") == Some(policy)
    }
}
fn participants(c: &Value, g: &Value) -> R<()> {
    let p = &g["payload"];
    let r = &p["recipient"];
    let rp = match r["mode"].as_str() {
        Some("key") if r.get("alg").is_none() => json!({"m":1,"pks":[r["key"]]}),
        Some("group") if r["threshold"].get("alg").is_none() => r["threshold"].clone(),
        _ => Value::Null,
    };
    let ip = &g["signatures"]["policy"];
    let parties = list(&c["parties"]);
    let mut claims = HashSet::new();
    let mut wards = HashSet::new();
    for party in parties {
        let id = if let Some(pin) = party.get("name_pin") {
            json!([pin["name"], pin["registration"]])
        } else {
            party["signing_policy"].clone()
        };
        if !claims.insert(wire::jcs(&id))
            || party["ward_origin_id"]
                .as_str()
                .is_some_and(|id| !wards.insert(id))
        {
            return Err(refusal(TERMS));
        }
    }
    if !parties.iter().enumerate().any(|(x, a)| {
        binds(a, &p["issuer"], ip)
            && parties
                .iter()
                .enumerate()
                .any(|(y, b)| x != y && binds(b, r, &rp))
    }) {
        return Err(refusal(TERMS));
    }
    Ok(())
}
fn narrowed(child: &Value, parent: &Value) -> bool {
    child["action"] == parent["action"]
        && child["target"] == parent["target"]
        && parent["where"]
            .as_object()
            .into_iter()
            .flatten()
            .all(|(k, p)| crate::constraints::narrows(&child["where"][k], p))
        && list(&parent["quotas"]).iter().all(|p| {
            list(&child["quotas"]).iter().any(|c| {
                ["kind", "resource", "unit", "window"]
                    .iter()
                    .all(|k| p[k] == c[k])
                    && st(&c["max"])
                        .parse::<u64>()
                        .is_ok_and(|m| st(&p["max"]).parse::<u64>().is_ok_and(|n| m <= n))
            })
        })
}
fn machinery(i: &Value, c: &Value, g: &Value, disclosed: &Value) -> R<()> {
    let p = &g["payload"];
    let mut caps = Vec::new();
    for index in list(&c["machine_clause_indices"]) {
        let n = nums(index) as usize;
        let proof = &disclosed[n.to_string()];
        let clause = &proof["clause"];
        let mut m = wire::unhex(st(&proof["salt_hex"]))
            .filter(|s| s.len() == 32)
            .ok_or_else(|| refusal(TERMS))?;
        let bytes = wire::jcs(clause);
        wire::parse_clause(&bytes).map_err(|_| refusal(TERMS))?;
        m.extend(bytes);
        if c["clause_commitments"][n] != wire::hex(&wire::tagged("seallink-clause/1", &m)) {
            return Err(refusal(TERMS));
        }
        let terms = &clause["machine_terms"];
        if !terms.is_object() || !nested(p, terms) {
            return Err(refusal(TERMS));
        }
        if terms
            .get("config_sha256")
            .is_some_and(|v| v != &c["config_sha256"])
        {
            return Err(refusal(CONFIG));
        }
        caps.extend(list(&terms["capabilities"]));
    }
    if !list(&c["machine_clause_indices"]).is_empty()
        && list(&p["capabilities"])
            .iter()
            .any(|cap| !caps.iter().any(|max| narrowed(cap, max)))
    {
        return Err(refusal(TERMS));
    }
    let runtime = i["executor_cfg"]
        .get("runtime_config_sha256")
        .or_else(|| i["policy"].get("runtime_config_sha256"))
        .or_else(|| i.get("runtime_config_sha256"));
    if c.get("config_sha256").is_some_and(|v| runtime != Some(v)) {
        return Err(refusal(CONFIG));
    }
    Ok(())
}
fn read(v: &Value, cid: &str, i: &Value) -> R<Value> {
    let c = if let Some(raw) = v.as_str() {
        check(wire::parse(raw.as_bytes(), 1_048_576))?
    } else {
        v.clone()
    };
    check(wire::validate(&c, Some("seallink-contract/1"), i))?;
    pin_chain(&c, i)?;
    if oid(&c) != cid {
        return Err(refusal("CONTRACT_ID_MISMATCH"));
    }
    Ok(c)
}
pub(crate) fn verify(
    i: &Value,
    j: &Journal,
    g: &Value,
    path: &Value,
    bundle: &Value,
    check_assents: bool,
) -> R<()> {
    let p = &g["payload"];
    let Some(cid) = p["contract_id"].as_str() else {
        return Ok(());
    };
    let wanted = |key: &str, alias: &str, id: &str| -> R<Value> {
        if j.state["closures"].get(id).is_some() {
            return Err(refusal("SEAL_SPENT"));
        }
        let v = bundle
            .get(key)
            .or_else(|| bundle.get(alias))
            .filter(|v| !v.is_null())
            .ok_or_else(|| refusal("CONTRACT_NOT_PRESENTED"))?;
        read(v, id, i)
    };
    let c = wanted("contract", "contract_env", cid)?;
    let mut docs = vec![(c, false)];
    if let Some(fid) = docs[0].0["framework_id"].as_str() {
        let f = wanted("framework_contract", "framework_contract_env", fid)?;
        if f.get("framework_id").is_some() {
            return Err(refusal(TERMS));
        }
        docs.push((f, true));
    }
    let depth = 1
        .max(nums(&i["operator_min_depth"]))
        .max(nums(&p["min_depth"]));
    let now = i["chain"]["rebracket_tip"]["now"]
        .as_u64()
        .unwrap_or(nums(&i["chain"]["now"]));
    let mut ctx = i.clone();
    for k in ["assent_anchors", "origin_bundle", "origin_bundles_by_oid"] {
        if let Some(v) = bundle.get(k) {
            ctx[k] = v.clone()
        }
    }
    // Before an assent relies on a historical decision, prove its recorded anchor.
    let anchor = if check_assents {
        let h = super::super::admission::anchor(i, g, path, depth)?;
        let time = i["chain"]["txs"][st(&path["issuance_txid"])]["block_time"]
            .as_u64()
            .ok_or_else(|| refusal("CHAIN_FRAME_INVALID"))?;
        Some((h, time))
    } else {
        None
    };
    for (c, framework) in &docs {
        if let Some((h, time)) = anchor {
            let as_key = if *framework {
                "framework_assents"
            } else {
                "contract_assents"
            };
            let assents = bundle
                .get(as_key)
                .or_else(|| (!*framework).then(|| bundle.get("assents")).flatten())
                .unwrap_or(&Value::Null);
            crate::origin::grant_contract_assents(&ctx, c, assents, h, time)?;
        }
        let s = c
            .get("seal")
            .ok_or_else(|| refusal("CONTRACT_SEAL_MISSING"))?;
        let tx = &i["chain"]["txs"][st(&s["txid"])];
        let out = &tx["outputs"][nums(&s["vout"]).to_string()];
        let spk = ledger::compile(&s["script_policy"])
            .map_err(|_| refusal("CONTRACT_SEAL_MISSING"))?
            .0;
        if tx.is_null() || out.is_null() || out["script_pubkey_hex"] != wire::hex(&spk) {
            return Err(refusal("CONTRACT_SEAL_MISSING"));
        }
        check(ledger::seal(&i["chain"], s, depth))?;
        let w = &c["window"];
        if !nested(p, w) || (*framework && !nested(&docs[0].0["window"], w)) {
            return Err(refusal(TERMS));
        }
        if w["not_after_unix"].as_u64().is_some_and(|t| t <= now) {
            return Err(refusal("GRANT_WINDOW_CLOSED"));
        }
        participants(c, g)?;
        machinery(
            i,
            c,
            g,
            &bundle[if *framework {
                "framework_disclosed_clauses"
            } else {
                "disclosed_clauses"
            }],
        )?;
    }
    Ok(())
}
