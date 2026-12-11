use super::*;
use crate::{ledger, origin, wire};
const TERMS: &str = "CONTRACT_TERMS_MISMATCH";
const CONFIG: &str = "CONTRACT_CONFIG_MISMATCH";

fn nested(outer: &Value, inner: &Value) -> bool {
    outer["not_before_height"]
        .as_u64()
        .is_none_or(|lo| inner["not_before_height"].as_u64().is_some_and(|n| n >= lo))
        && outer["not_after_height"]
            .as_u64()
            .is_none_or(|hi| inner["not_after_height"].as_u64().is_some_and(|n| n <= hi))
}
fn same_pin(a: &Value, b: &Value) -> bool {
    a["name"] == b["name"]
        && !a["name"].is_null()
        && a["registration"] == b["registration"]
        && ledger::compile(&a["owner_policy"])
            .ok()
            .zip(ledger::compile(&b["owner_policy"]).ok())
            .is_some_and(|(x, y)| x.0 == y.0)
}
fn participants(i: &Value, j: &Journal, grant: &Value, c: &Value) -> Check {
    let issuer = &grant["issuer"];
    let r = &grant["recipient"];
    let is_issuer = |p: &Value| {
        same_pin(&p["name_pin"], issuer)
            || p.get("name_pin").is_none()
                && p["signing_policy"] == issuer["role_policy"]
                && !issuer["role_policy"].is_null()
    };
    let is_recipient = |p: &Value| match r["mode"].as_str() {
        Some("name") => same_pin(&p["name_pin"], r),
        Some("key") => {
            r["alg"].as_str().unwrap_or("bip340") == "bip340"
                && p["signing_policy"] == json!({"m":1,"pks":[r["key"]]})
        }
        Some("group") => p["signing_policy"] == r["threshold"],
        _ => false,
    };
    let mut ps = origin::contract_parties(c)?.to_vec();
    if ps.iter().any(|p| p.get("ward_origin_id").is_some()) {
        let mut live = i.clone();
        let fields = live.as_object_mut().ok_or(TERMS)?;
        fields.remove("at_height");
        fields.remove("at_time");
        for key in ["origin_bundle", "origin_bundles_by_oid"] {
            if let Some(value) = i["bundle"].get(key) {
                live[key] = value.clone();
            }
        }
        live["journal"] = j.domain_seed();
        for party in &mut ps {
            if let Some(id) = party["ward_origin_id"].as_str() {
                let (_, pin) = origin::current_ward_pin(&live, id)?;
                party["name_pin"] = pin;
            }
        }
    }
    if !ps.iter().any(|a| {
        is_issuer(a)
            && ps
                .iter()
                .any(|b| a["party_id"] != b["party_id"] && is_recipient(b))
    }) {
        return Err(TERMS.into());
    }
    Ok(())
}
fn terms(grant: &Value, c: &Value, disclosures: &Value, i: &Value) -> Check {
    if let Some(config) = c.get("config_sha256") {
        let runtime = i["executor_cfg"]
            .get("runtime_config_sha256")
            .or_else(|| i["bundle"].get("runtime_config_sha256"));
        if runtime != Some(config) {
            return Err(CONFIG.into());
        }
    }
    let indices = arr(&c["machine_clause_indices"]);
    let mut allowed = vec![];
    for n in indices {
        let index = n.as_u64().ok_or(TERMS)? as usize;
        let d = &disclosures[index.to_string()];
        let clause = &d["clause"];
        let mut bytes = hex::decode(d["salt_hex"].as_str().ok_or(TERMS)?).map_err(|_| TERMS)?;
        if bytes.len() != 32 {
            return Err(TERMS.into());
        }
        let encoded = jcs(clause);
        wire::verify(&encoded, &json!({"allow_untyped":true,"max_bytes":65536}))
            .map_err(|_| TERMS)?;
        bytes.extend(encoded);
        if c["clause_commitments"][index] != hex::encode(tagged("seallink-clause/1", &bytes)) {
            return Err(TERMS.into());
        }
        let rules = clause.get("machine_terms").ok_or(TERMS)?;
        if rules
            .get("config_sha256")
            .is_some_and(|v| v != &c["config_sha256"])
        {
            return Err(CONFIG.into());
        }
        if nested(rules, grant) {
            allowed.extend_from_slice(arr(&rules["capabilities"]));
        }
    }
    if !indices.is_empty() {
        let delegate = &grant["delegate"];
        let templates = arr(&delegate["groups"])
            .iter()
            .flat_map(|g| arr(&g["template"]["capabilities"]));
        if arr(&grant["capabilities"])
            .iter()
            .chain(templates)
            .any(|cap| {
                !allowed
                    .iter()
                    .any(|a| crate::services::cap_narrows(cap, a, &i["executor_cfg"]))
            })
        {
            return Err(TERMS.into());
        }
        if !delegate.is_null() {
            ledger::delegation::budget_with_profile(delegate, &allowed, &i["executor_cfg"])
                .map_err(|_| TERMS)?;
        }
    }
    Ok(())
}
fn presented<'a>(i: &'a Value, j: &Journal, key: &str, id: &Value) -> Check<&'a Value> {
    let subject = json!({"subject_kind":"contract","subject_id":id});
    if j.closures.contains_key(&format!("contract:{}", need(id)?))
        || j.closures.contains_key(&object_id(&subject))
    {
        return Err("SEAL_SPENT".into());
    }
    let c = i["bundle"].get(key).ok_or("CONTRACT_NOT_PRESENTED")?;
    if object_id(c) != id.as_str().ok_or("CONTRACT_ID_MISMATCH")? {
        return Err("CONTRACT_ID_MISMATCH".into());
    }
    Ok(c)
}
fn verify_assents(i: &Value, j: &Journal, grant: &Value, c: &Value, framework: bool) -> Check {
    let mut ctx = i.clone();
    let b = &i["bundle"];
    let (k, ak) = if framework {
        ("framework_assents", "framework_anchor_txid")
    } else {
        ("contract_assents", "contract_anchor_txid")
    };
    ctx["contract"] = c.clone();
    ctx["assents"] = b[k].clone();
    ctx["journal"] = j.domain_seed();
    for key in ["origin_bundle", "origin_bundles_by_oid", "manifests"] {
        if let Some(v) = b.get(key) {
            ctx[key] = v.clone()
        }
    }
    if let Some(anchors) = b.get(if framework {
        "framework_assent_anchors"
    } else {
        "assent_anchors"
    }) {
        ctx["assent_anchors"] = anchors.clone();
    }
    if let Some(anchor) = b.get(ak) {
        ctx["contract_anchor_txid"] = anchor.clone()
    } else if framework && b.get("contract_anchor_txid").is_some() {
        // The fallback transaction commits the child, whose framework_id binds the framework.
        let (tx, height) = origin::anchored(
            i,
            &b["contract_anchor_txid"],
            "0x07",
            &object_id(&b["contract"]),
            "CHAIN_FRAME_INVALID",
        )?;
        ctx["anchor_height"] = height.into();
        ctx["anchor_time"] = tx["block_time"]
            .as_u64()
            .ok_or("CHAIN_FRAME_INVALID")?
            .into();
    } else if grant["revocation"]["mode"] != "window_only" {
        // SPEC-05 §2.3: a sealed grant's confirmed issuance commits its contract_id.
        // Never elevate a transport-supplied height or an unrelated confirmed transaction.
        let gid = object_id(grant);
        let all = &b["grants"];
        let env = all
            .as_array()
            .into_iter()
            .flatten()
            .chain(all.as_object().into_iter().flat_map(|m| m.values()))
            .find(|e| object_id(&e["payload"]) == gid)
            .ok_or("CONTRACT_NOT_PRESENTED")?;
        let proof = arr(&i["invocation"]["payload"]["proof_path"])
            .iter()
            .find(|r| r["grant_id"] == gid)
            .ok_or("CHAIN_FRAME_INVALID")?;
        let tid = proof["issuance_txid"]
            .as_str()
            .ok_or("CHAIN_FRAME_INVALID")?;
        let chain = &i["chain"];
        let tx = &chain["txs"][tid];
        let f = ledger::frame_from_tx(tx)?;
        let prep = json!({"type":"seallink-issuance/1","genesis":grant["genesis"],"grant_id":gid,"grant_content_addr":object_id(env),"contract_id":grant["contract_id"]});
        let digest = hex::encode(crate::primitives::signing_digest(&prep));
        let committed = (f["action"] == "0x01" && f["commitment"] == digest)
            || (f["action"] == "0x02"
                && proof["batch_proof"]["leaf_digest"] == digest
                && ledger::batch_verify(
                    &proof["batch_proof"],
                    f["commitment"].as_str().unwrap_or(""),
                ));
        let h = tx["confirmed_height"]
            .as_u64()
            .ok_or("CHAIN_DEPTH_INSUFFICIENT")?;
        if !committed
            || !tx["block_hash"]
                .as_str()
                .is_some_and(|k| chain["blocks"][k] == h)
            || chain["tip_height"].as_u64().is_none_or(|t| t < h)
        {
            return Err("CHAIN_FRAME_INVALID".into());
        }
        ledger::witness_profile(chain, tx)?;
        ctx["anchor_height"] = h.into();
        ctx["anchor_time"] = tx["block_time"]
            .as_u64()
            .ok_or("CHAIN_FRAME_INVALID")?
            .into();
    }
    origin::run("contract_assents", &ctx)?;
    Ok(())
}
fn verify_seal(i: &Value, j: &mut Journal, grant: &Value, c: &Value) -> Check {
    let mut ctx = i.clone();
    let seal = c.get("seal").ok_or("CONTRACT_SEAL_MISSING")?;
    let txid = seal["txid"].as_str().ok_or("CONTRACT_SEAL_MISSING")?;
    let out = ledger::output(
        &i["chain"]["txs"][txid],
        seal["vout"].as_u64().ok_or("CONTRACT_SEAL_MISSING")?,
    )
    .ok_or("CONTRACT_SEAL_MISSING")?;
    if out["script_pubkey_hex"] != hex::encode(ledger::compile(&seal["script_policy"])?.0) {
        return Err("CONTRACT_SEAL_MISSING".into());
    }
    ctx["seal"] = seal.clone();
    ctx["required_depth"] = json!(grant["min_depth"]
        .as_u64()
        .unwrap_or(1)
        .max(i["operator_min_depth"].as_u64().unwrap_or(1)));
    if let Err(e) = ledger::run("seal", &ctx) {
        if e == "SEAL_SPENT" {
            j.record_closure(&json!({"subject":{"subject_kind":"contract","subject_id":object_id(c)},"cause":"SEAL_SPENT","observed_at":i["chain"]["now"],"observed_height":i["chain"]["tip_height"]}))?;
        }
        return Err(e);
    }
    Ok(())
}
fn verify_terms(i: &Value, j: &Journal, grant: &Value, c: &Value, disclosures: &Value) -> Check {
    participants(i, j, grant, c)?;
    if !nested(&c["window"], grant) {
        return Err(TERMS.into());
    }
    if c["window"]["not_after_unix"]
        .as_u64()
        .is_some_and(|t| i["chain"]["now"].as_u64().is_some_and(|h| h >= t))
    {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    terms(grant, c, disclosures, i)
}
pub(super) fn check(i: &Value, j: &mut Journal, grant: &Value) -> Check {
    check_backing(i, j, grant, true)
}
pub(super) fn check_backing(
    i: &Value,
    j: &mut Journal,
    grant: &Value,
    require_assents: bool,
) -> Check {
    let c = presented(i, j, "contract", &grant["contract_id"])?;
    let fw = c
        .get("framework_id")
        .map(|id| presented(i, j, "framework_contract", id))
        .transpose()?;
    if require_assents {
        verify_assents(i, j, grant, c, false)?;
        if let Some(f) = fw {
            verify_assents(i, j, grant, f, true)?;
        }
    }
    verify_seal(i, j, grant, c)?;
    if let Some(f) = fw {
        verify_seal(i, j, grant, f)?;
    }
    if fw.is_some_and(|f| f.get("framework_id").is_some() || !nested(&f["window"], &c["window"])) {
        return Err(TERMS.into());
    }
    verify_terms(i, j, grant, c, &i["bundle"]["disclosed_clauses"])?;
    if let Some(f) = fw {
        // A single disclosed preimage can open identical commitments in both
        // documents. Each framework clause is still hashed against its own pin.
        let bundle = &i["bundle"];
        let disclosed = bundle
            .get("framework_disclosed_clauses")
            .unwrap_or(&bundle["disclosed_clauses"]);
        verify_terms(i, j, grant, f, disclosed)?
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_party_tracks_live_binding_for_both_grant_actors() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-cases.json");
        let suite: Value =
            serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(path).unwrap()))
                .unwrap();
        let i = &arr(&suite["cases"])
            .iter()
            .find(|case| {
                case["id"] == "d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit"
            })
            .unwrap()["inputs"];
        let original = &i["origin_bundle"]["name_binding"];
        let oid = original["origin_id"].as_str().unwrap();
        let (status, current) = origin::current_ward_pin(i, oid).unwrap();
        assert_eq!(status, "ADMIT_AUTONOMOUS");
        assert_ne!(current["registration"], original["registration"]);
        let other_key = "42".repeat(32);
        let other_policy = json!({"m":1,"pks":[other_key]});
        let parties = json!({"parties":[
            {"party_id":"origin","ward_origin_id":oid,"name_pin": {
                "name":original["name"],"registration":original["registration"],"owner_policy":original["owner_policy"]}},
            {"party_id":"counterparty","signing_policy":other_policy}]});
        let journal = Journal::from_seed(&json!({"journal_id":"23".repeat(32)}), i).unwrap();
        let mut grant = json!({"issuer":current,"recipient":{"mode":"key","key":other_key}});
        assert_eq!(participants(i, &journal, &grant, &parties), Ok(()));
        grant["issuer"] = original.clone();
        assert_eq!(
            participants(i, &journal, &grant, &parties),
            Err(TERMS.into())
        );
        grant["issuer"] = json!({"role_policy":other_policy});
        grant["recipient"] = current;
        grant["recipient"]["mode"] = "name".into();
        assert_eq!(participants(i, &journal, &grant, &parties), Ok(()));
        grant["recipient"] = original.clone();
        grant["recipient"]["mode"] = "name".into();
        assert_eq!(
            participants(i, &journal, &grant, &parties),
            Err(TERMS.into())
        );
    }
}
