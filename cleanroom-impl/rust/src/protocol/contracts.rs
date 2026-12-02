use super::*;
const TERMS: &str = "CONTRACT_TERMS_MISMATCH";
const ASSENT: &str = "CONTRACT_ASSENT_INVALID";
fn same_actor(a: &Value, b: &Value) -> bool {
    a["name"].is_string()
        && a["name"] == b["name"]
        && a["registration"] == b["registration"]
        && ledger::compile(&a["owner_policy"])
            .ok()
            .zip(ledger::compile(&b["owner_policy"]).ok())
            .is_some_and(|(x, y)| x.0 == y.0)
}
pub(super) fn unique_parties(c: &Value) -> Result<(), String> {
    let mut seen = HashSet::new();
    for p in c["parties"].as_array().ok_or(TERMS)? {
        let identity = if let Some(pin) = p.get("name_pin") {
            json!(["name", pin["name"], pin["registration"]])
        } else if let Some(oid) = p.get("ward_origin_id") {
            json!(["ward", oid])
        } else {
            json!(["policy", p["signing_policy"]])
        };
        if !seen.insert(id(&identity)) {
            return Err(TERMS.into());
        }
    }
    Ok(())
}
fn participants(c: &Value, root: &Value) -> Result<(), String> {
    unique_parties(c)?;
    let parties = c["parties"].as_array().ok_or(TERMS)?;
    let issuer = &root["issuer"];
    let r = &root["recipient"];
    let mut issuers = Vec::new();
    let mut recipients = Vec::new();
    for (idx, p) in parties.iter().enumerate() {
        if same_actor(issuer, &p["name_pin"])
            || (!issuer["role_policy"].is_null()
                && p.get("name_pin").is_none()
                && issuer["role_policy"] == p["signing_policy"])
        {
            issuers.push(idx);
        }
        let matched = match r["mode"].as_str() {
            Some("name") => same_actor(r, &p["name_pin"]),
            Some("key") => {
                r["alg"].as_str().unwrap_or("bip340") == "bip340"
                    && p["signing_policy"] == json!({"m":1,"pks":[r["key"]]})
            }
            Some("group") => r["threshold"] == p["signing_policy"],
            _ => false,
        };
        if matched {
            recipients.push(idx);
        }
    }
    if issuers.iter().any(|i| recipients.iter().any(|r| i != r)) {
        Ok(())
    } else {
        Err(TERMS.into())
    }
}
fn terms(i: &Value, c: &Value, g: &Value, opened: &Value) -> Result<(), String> {
    let mut caps = Vec::new();
    let ix = c["machine_clause_indices"].as_array();
    let mut config_ok = true;
    for index in ix.into_iter().flatten() {
        let n = index.as_u64().ok_or(TERMS)?;
        let o = &opened[n.to_string()];
        let cl = &o["clause"];
        let mt = &cl["machine_terms"];
        if mt.is_null()
            || !constraints::validate_schema(
                "schemas/contract.schema.json#/$defs/ClauseObject",
                cl,
            )?
        {
            return Err(TERMS.into());
        }
        let mut bytes = wire::decode(o["salt_hex"].as_str().ok_or(TERMS)?).map_err(|_| TERMS)?;
        if bytes.len() != 32 {
            return Err(TERMS.into());
        }
        bytes.extend(wire::jcs(cl));
        if c["clause_commitments"][n as usize]
            != wire::hex(&wire::h_tag("seallink-clause/1", &bytes))
        {
            return Err(TERMS.into());
        }
        if mt["not_before_height"]
            .as_u64()
            .is_some_and(|v| g["not_before_height"].as_u64().is_none_or(|h| h < v))
            || mt["not_after_height"]
                .as_u64()
                .is_some_and(|v| g["not_after_height"].as_u64().is_none_or(|h| h > v))
        {
            return Err(TERMS.into());
        }
        config_ok &= mt
            .get("config_sha256")
            .is_none_or(|v| *v == c["config_sha256"]);
        caps.extend(mt["capabilities"].as_array().ok_or(TERMS)?.iter());
    }
    if ix.is_some_and(|a| !a.is_empty()) {
        for child in g["capabilities"].as_array().ok_or(TERMS)? {
            let mut found = false;
            for parent in &caps {
                found |= ledger::capability_within(child, parent)?;
            }
            if !found {
                return Err(TERMS.into());
            }
        }
    }
    let win = &c["window"];
    let now = i["chain"]["rebracket_tip"]["now"]
        .as_u64()
        .or(i["chain"]["now"].as_u64())
        .ok_or("CHAIN_CLOCK_ERROR")?;
    if win["not_before_height"]
        .as_u64()
        .is_some_and(|h| g["not_before_height"].as_u64().is_none_or(|v| v < h))
        || win["not_after_height"]
            .as_u64()
            .is_some_and(|h| g["not_after_height"].as_u64().is_none_or(|v| v > h))
        || win["not_after_unix"]
            .as_u64()
            .is_some_and(|h| now >= h || g["not_after_unix"].as_u64().is_none_or(|v| v > h))
    {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    if !config_ok
        || c.get("config_sha256").is_some_and(|v| {
            i["executor_cfg"]
                .get("runtime_config_sha256")
                .or(i["bundle"].get("runtime_config_sha256"))
                != Some(v)
        })
    {
        return Err("CONTRACT_CONFIG_MISMATCH".into());
    }
    Ok(())
}
pub(super) fn bind(
    i: &Value,
    root: &Value,
    leaf: &Value,
    path: &Value,
    j: &trace::Journal,
    m: &[&str],
) -> Result<(), String> {
    let b = &i["bundle"];
    let cid = leaf
        .get("contract_id")
        .or(root.get("contract_id"))
        .ok_or("CONTRACT_NOT_PRESENTED")?;
    let mut todo = vec![(
        cid,
        "contract",
        "contract_assents",
        "disclosed_clauses",
        "contract_anchor_txid",
    )];
    if let Some(fid) = b["contract"].get("framework_id") {
        todo.push((
            fid,
            "framework_contract",
            "framework_assents",
            "framework_disclosed_clauses",
            "framework_anchor_txid",
        ));
    }
    for (expected, k, _, _, _) in &todo {
        if j.is_closed(&json!({"subject_kind":"contract","subject_id":expected})) {
            return Err("SEAL_SPENT".into());
        }
        let c = b.get(*k).ok_or("CONTRACT_NOT_PRESENTED")?;
        if id(c) != **expected {
            return Err("CONTRACT_ID_MISMATCH".into());
        }
    }
    for (_, k, as_key, opened, anchor) in todo {
        let c = &b[k];
        let assents = b[as_key].as_array().ok_or(ASSENT)?;
        let mut ids = HashSet::new();
        for a in assents {
            let mut req = i.clone();
            req["contract"] = c.clone();
            req["assent"] = a.clone();
            if let Some(o) = b.get("origin_bundle") {
                req["origin_bundle"] = o.clone();
            }
            if let Some(o) = b.get("origin_bundles_by_oid") {
                req["origin_bundles_by_oid"] = o.clone();
            }
            if let Some(t) = b.get(anchor) {
                req["contract_anchor_txid"] = t.clone();
            } else if let Some(t) = path["issuance_txid"].as_str() {
                let tx = &i["chain"]["txs"][t];
                req["anchor_height"] = tx["confirmed_height"].clone();
                req["anchor_time"] = tx["block_time"].clone();
            }
            assent(&req, m)?;
            if !ids.insert(a["payload"]["party_id"].as_str().ok_or(ASSENT)?) {
                return Err(ASSENT.into());
            }
        }
        if c["parties"].as_array().is_none_or(|a| a.len() != ids.len()) {
            return Err(ASSENT.into());
        }
        let seal = c.get("seal").ok_or("CONTRACT_SEAL_MISSING")?;
        let mut probe = i.clone();
        probe["seal"] = seal.clone();
        ledger::evaluate_seal(&probe, false).map_err(|e| {
            if e == "CHAIN_SCRIPT_UNSUPPORTED" {
                "CONTRACT_SEAL_MISSING"
            } else {
                e
            }
        })?;
        if i["chain"]["txs"][seal["txid"].as_str().ok_or("CONTRACT_SEAL_MISSING")?]["block_time"]
            .as_u64()
            .is_some_and(|v| {
                assents
                    .iter()
                    .any(|a| a["payload"]["issued_at"].as_u64().is_some_and(|t| t < v))
            })
        {
            return Err("CONTRACT_SEAL_MISSING".into());
        }
        participants(c, root)?;
        terms(i, c, leaf, &b[opened])?;
    }
    Ok(())
}
