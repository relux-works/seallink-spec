//! Depth-two grant row selection and authorization (SPEC-06 §3 and §4 step 9).
use super::{Check, Journal};
use crate::{
    identity, ledger, logs,
    primitives::{check_set, object_id, signing_digest},
    services::cap_narrows,
};
use serde_json::{json, Value};

const ROW: &str = "GRANT_ROW_INVALID";
const WIDE: &str = "GRANT_CHILD_WIDER";
const STOP: &str = "GRANT_ROW_STOPPED";
const NO: &str = "GRANT_NOT_DELEGABLE";
fn items(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}

pub(super) struct Row<'a> {
    pub template: &'a Value,
    pub range: &'a Value,
    pub txid: &'a str,
    pub vout: u64,
    pub offset: u64,
}

pub(super) fn row<'a>(parent: &'a Value, child: &Value) -> Check<Row<'a>> {
    let p = &parent["payload"];
    let c = &child["payload"];
    if p.get("parent").is_some()
        || c.get("delegate").is_some()
        || p.get("delegate").is_none()
        || c["parent"]["grant_id"] != object_id(p)
        || p["revocation"]["mode"] != "seal"
        || c["revocation"]["mode"] != "seal"
    {
        return Err(NO.into());
    }
    let mut offset = c["parent"]["ordinal"]
        .as_u64()
        .and_then(|v| v.checked_sub(1))
        .ok_or(ROW)?;
    for g in items(&p["delegate"]["groups"]) {
        for r in items(&g["ranges"]) {
            let count = r["count"].as_u64().ok_or(ROW)?;
            if offset < count {
                let first = r["first"].as_u64().ok_or(ROW)?;
                let vout = first
                    .checked_add(offset)
                    .filter(|n| *n <= u32::MAX as u64)
                    .ok_or(ROW)?;
                return Ok(Row {
                    template: &g["template"],
                    range: r,
                    txid: r["txid"].as_str().ok_or(ROW)?,
                    vout,
                    offset,
                });
            }
            offset -= count;
        }
    }
    Err(ROW.into())
}

fn active(c: &Value, tx: &Value) -> Option<u64> {
    let h = tx["confirmed_height"].as_u64()?;
    (h <= c["tip_height"].as_u64()? && c["blocks"][tx["block_hash"].as_str()?].as_u64() == Some(h))
        .then_some(h)
}
fn coin<'a>(
    chain: &'a Value,
    id: &str,
    v: u64,
    policy: &Value,
    err: &str,
) -> Check<(u64, &'a Value)> {
    let tx = &chain["txs"][id];
    let h = active(chain, tx).ok_or(err)?;
    let output = ledger::output(tx, v).ok_or(err)?;
    if policy["kind"] != "key"
        || output["script_pubkey_hex"] != hex::encode(ledger::compile(policy).map_err(|_| err)?.0)
    {
        return Err(err.into());
    }
    Ok((h, output))
}

fn selected_stop(i: &Value, p: &Value, c: &Value, r: &Row<'_>, j: &mut Journal) -> Check {
    let Some(id) = r.range["stop_txid"].as_str() else {
        if r.template["notary_mode"] == "optional_stop" {
            return Err("SEAL_UNAVAILABLE".into());
        }
        return Ok(());
    };
    let chain = &i["chain"];
    let n = r.range["stop_first"]
        .as_u64()
        .and_then(|v| v.checked_add(r.offset))
        .ok_or(ROW)?;
    let (height, out) = coin(
        chain,
        id,
        n,
        &r.range["stop_script_policy"],
        "SEAL_UNAVAILABLE",
    )?;
    let h = chain["tip_height"].as_u64().ok_or("SEAL_UNAVAILABLE")?;
    let min_depth = i["operator_min_depth"]
        .as_u64()
        .or_else(|| i["executor_cfg"]["operator_min_depth"].as_u64())
        .unwrap_or(1)
        .max(p["min_depth"].as_u64().unwrap_or(1));
    if h - height + 1 < min_depth {
        return Err("SEAL_UNAVAILABLE".into());
    }
    let spent = chain["txs"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .any(|t| {
            (active(chain, t).is_some() || t["in_mempool"] == true || t["mempool"] == true)
                && items(&t["inputs"])
                    .iter()
                    .any(|input| input["prev_txid"] == id && input["prev_vout"] == n)
        });
    if !spent && out["absent_from_utxo"] != true {
        if out.get("spent_by_txid").is_some() {
            return Err("SEAL_UNAVAILABLE".into());
        }
        // SPEC-06 §3 binds this dedicated stop_coin key in the signed parent.
        // Its live UTXO and compiled policy are checked above.
        return Ok(());
    }
    let body = json!({"subject":{"subject_kind":"row","grant_id":object_id(p),"ordinal":c["parent"]["ordinal"]},
        "cause":STOP,"observed_at":chain["now"],"observed_height":chain["tip_height"]});
    match i["write_race"].as_str() {
        Some("fence") => return Err("JOURNAL_FENCED".into()),
        Some("drift") => return Err("JOURNAL_LOST".into()),
        Some("oversized_entry" | "value_err") => return Err("WIRE_SIZE".into()),
        _ => {}
    }
    j.record_closure(&body)?;
    Err(STOP.into())
}
fn strength(v: &Value) -> Option<u8> {
    if v.is_null() {
        return Some(0);
    }
    match v.as_str()? {
        "up" => Some(2),
        "uv" => Some(3),
        _ => None,
    }
}
fn named_pin(v: &Value) -> Value {
    json!({"name":v["name"],"owner_policy":v["owner_policy"],"registration":v["registration"]})
}

fn recipient(i: &Value, rule: &Value, r: &Value, existing_session: bool) -> Check<Option<Value>> {
    let mode = rule["mode"].as_str().ok_or(WIDE)?;
    let presence = if mode == "exact_key" {
        "presence"
    } else {
        "min_presence"
    };
    let child_level = strength(&r[presence]).ok_or(WIDE)?;
    if child_level < strength(&rule[presence]).ok_or(WIDE)? {
        return Err(WIDE.into());
    }
    match mode {
        "exact_key"
            if r["mode"] == "key" && ["alg", "key", "rp_id"].iter().all(|k| r[k] == rule[k]) =>
        {
            Ok(None)
        }
        "exact_name"
            if r["mode"] == "name"
                && r["name"] == rule["name"]
                && r["registration"] == rule["registration"]
                && ledger::compile(&r["owner_policy"])?.0
                    == ledger::compile(&rule["owner_policy"])?.0 =>
        {
            Ok(None)
        }
        // A bearer request reuses the authenticated session's immutable grant ID.
        // SPEC-06 §5 binds member-class lifetime to the persisted seal or a one-hour session.
        "member_class" if r["mode"] == "name" && existing_session => Ok(None),
        "member_class" if r["mode"] == "name" => {
            let b = &i["bundle"];
            let proofs = &b["member_proofs"];
            for operator in items(&rule["operators"]) {
                let name = operator["name"].as_str().ok_or(WIDE)?;
                if proofs.as_object().is_none_or(|m| m.is_empty())
                    && b.get("member_proof").is_none()
                {
                    continue;
                }
                let mut q = i.clone();
                q["operator_name"] = name.into();
                q["member_pin"] = named_pin(r);
                for key in ["manifests", "origin_bundle", "origin_bundles_by_oid"] {
                    if let Some(v) = b.get(key) {
                        q[key] = v.clone()
                    }
                }
                let resolved =
                    identity::resolve_pin(&q, &operator["name"], operator, &Value::Null, true)?;
                q["operator_manifest"] = resolved.manifest.ok_or("MANIFEST_UNAVAILABLE")?;
                let head = q["operator_manifest"]["sets"]["members"]["sha256"].as_str();
                let proof = head
                    .and_then(|h| proofs.get(h))
                    .or_else(|| proofs.get(name))
                    .or_else(|| b.get("member_proof"));
                let Some(proof) = proof else { continue };
                q["member_proof"] = proof.clone();
                match identity::run("member_entry_proof", &q) {
                    Ok("ADMIT") => return Ok(proof["entry"].get("seal").cloned()),
                    Err(e) if e == "MANIFEST_MISMATCH" => continue,
                    Err(e) => return Err(e),
                    Ok(_) => return Err(WIDE.into()),
                }
            }
            Err(WIDE.into())
        }
        _ => Err(WIDE.into()),
    }
}
fn validate_scope(
    i: &Value,
    p: &Value,
    c: &Value,
    t: &Value,
    existing_session: bool,
) -> Check<Option<Value>> {
    let delegate = &p["delegate"];
    let seal = &c["revocation"]["seal"]["script_policy"];
    let issuer_key = match (c["revocation"]["kind"].as_str(), seal["kind"].as_str()) {
        (Some("single_use"), Some("branch")) if seal["template"] == "single_use_1_of_2" => {
            &seal["keys"]["issuer"]
        }
        (Some("revocable"), Some("key")) => &seal["pk"],
        _ => return Err(WIDE.into()),
    };
    if issuer_key != &delegate["child_seal_key"]
        || c["genesis"] != p["genesis"]
        || c["contract_id"] != p["contract_id"]
        || c["executor"] != t["executor"]
        || c["not_before_height"].as_u64() < p["not_before_height"].as_u64()
        || c["not_after_height"].as_u64() > p["not_after_height"].as_u64()
        || c["min_depth"].as_u64().unwrap_or(1) < p["min_depth"].as_u64().unwrap_or(1)
        || p["not_after_unix"]
            .as_u64()
            .is_some_and(|end| c["not_after_unix"].as_u64().is_none_or(|h| h > end))
    {
        return Err(WIDE.into());
    }
    for cap in items(&c["capabilities"]) {
        if !items(&t["capabilities"])
            .iter()
            .any(|parent| cap_narrows(cap, parent))
        {
            return Err(WIDE.into());
        }
    }
    recipient(i, &t["recipient_rule"], &c["recipient"], existing_session)
}
fn notary(i: &Value, p: &Value, c: &Value, r: &Row<'_>, journal: &mut Journal) -> Check {
    if r.template["notary_mode"] != "required_act" {
        return Ok(());
    }
    let b = if i["bundle"].is_object() {
        &i["bundle"]
    } else {
        i
    };
    let act = b
        .get("notary_act")
        .filter(|envelope| envelope["payload"]["type"] == "seallink-notary/1")
        .ok_or("NOTARY_REQUIRED")?;
    let mut q = i.clone();
    q["notary"] = act.clone();
    q["expected_child_binding"] = json!({"parent_grant_id":object_id(p),"child_grant_id":object_id(c),"ordinal":c["parent"]["ordinal"]});
    q["expected_notary_name"] = r.template["notary_name"].clone();
    q["allowed_notaries"] = p["delegate"]["notaries"].clone();
    if !q["allowed_notaries"].is_array() {
        return Err("NOTARY_REQUIRED".into());
    }
    for (src, dst) in [
        ("notary_anchor_txid", "anchor_txid"),
        ("notary_log_ctx", "log_ctx"),
        ("origin_bundle", "origin_bundle"),
        ("manifests", "manifests"),
    ] {
        if let Some(val) = b.get(src) {
            q[dst] = val.clone()
        }
    }
    if let Some(anchor) = i["executor_cfg"].get("trusted_epoch_anchor") {
        q["trusted_epoch_anchor"] = anchor.clone();
    }
    let action = i["invocation"]["payload"]["action"].as_str();
    if let Some(profile) = action.and_then(|a| {
        i["executor_cfg"]["action_profiles"]
            .get(a)
            .or_else(|| super::admission::profile(&json!(a)))
    }) {
        q["risk_class"] = profile["risk_class"].clone();
    }
    logs::run_in_journal("notary_act", &q, journal).map(drop)
}
pub(super) fn authenticate(parent: &Value, child: &Value) -> Check {
    let p = &parent["payload"];
    let c = &child["payload"];
    if p["delegate"].is_null()
        || !p["parent"].is_null()
        || !c["delegate"].is_null()
        || c["parent"]["grant_id"] != object_id(p)
    {
        return Err(NO.into());
    }
    let policy = json!({"m":1,"pks":[p["delegate"]["key"]]});
    if child["signatures"]["policy"] != policy
        || !check_set(&child["signatures"], &signing_digest(c), &Value::Null)
    {
        return Err("WIRE_SIGNATURE".into());
    }
    Ok(())
}

pub(super) fn session_row(
    i: &Value,
    parent: &Value,
    child: &Value,
    j: &mut Journal,
    require_anchor: bool,
    existing_session: bool,
) -> Check<Option<Value>> {
    let p = &parent["payload"];
    let c = &child["payload"];
    ledger::delegation::allocations(p)?;
    let r = row(parent, child)?;
    let chain = &i["chain"];
    let (row_h, _) = coin(chain, r.txid, r.vout, &r.range["script_policy"], ROW)?;
    let recent = chain["blocks"][p["recent_block"].as_str().ok_or(ROW)?]
        .as_u64()
        .ok_or(ROW)?;
    if row_h > recent {
        return Err(ROW.into());
    }
    if require_anchor {
        let ca = object_id(c);
        let proof = items(&i["invocation"]["payload"]["proof_path"])
            .iter()
            .find(|proof| proof["grant_id"] == ca)
            .ok_or(ROW)?;
        let tx = &chain["txs"][proof["issuance_txid"].as_str().ok_or(ROW)?];
        if active(chain, tx).is_none()
            || !items(&tx["inputs"])
                .iter()
                .any(|input| input["prev_txid"] == r.txid && input["prev_vout"] == r.vout)
        {
            return Err(ROW.into());
        }
        if ledger::frame_from_tx(tx)?["action"] != "0x01" {
            return Err("CHAIN_FRAME_INVALID".into());
        }
    }
    selected_stop(i, p, c, &r, j)?;
    notary(i, p, c, &r, j).map_err(|error| {
        if !existing_session {
            return error;
        }
        let code = if error == "WIRE_SIGNATURE" {
            "NOTARY_REQUIRED"
        } else {
            error.as_str()
        };
        format!("notary:{code}")
    })?;
    validate_scope(i, p, c, r.template, existing_session)
}
pub(super) fn check(i: &Value, parent: &Value, child: &Value, j: &mut Journal) -> Check {
    authenticate(parent, child)?;
    session_row(i, parent, child, j, true, false).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_class_open_returns_only_the_authenticated_entry_seal() {
        let file =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-cases.json");
        let suite: Value =
            serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(file).unwrap()))
                .unwrap();
        let i = &suite["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == "d7-b06-member-class-valid-members-list-admit")
            .unwrap()["inputs"];
        let root = &i["bundle"]["grants"][0];
        let child = &i["bundle"]["grants"][1];
        let template = row(root, child).unwrap().template;
        let proof = i["bundle"]["member_proofs"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        let verify = |input| {
            recipient(
                input,
                &template["recipient_rule"],
                &child["payload"]["recipient"],
                false,
            )
        };
        assert_eq!(verify(i).unwrap(), Some(proof["entry"]["seal"].clone()));
        let mut missing = i.clone();
        missing["bundle"]
            .as_object_mut()
            .unwrap()
            .remove("member_proofs");
        assert!(verify(&missing).is_err());
    }

    #[test]
    fn authenticated_trace_row_and_ordered_boundaries() {
        let trace: Value = serde_json::from_str(include_str!(
            "../../tests/data/trace-03-delegation-pool-single-use.json"
        ))
        .unwrap();
        let parent = &trace["parent_grant"]["object"];
        let child = &trace["child_1_single_use"]["object"];
        let mut i = json!({"chain":trace["initial_chain_state"],"invocation":trace["child_1_trace"]["invocation"]["object"],"executor_cfg":trace["station_a_config"]});
        i["journal"] = json!({"journal_id":trace["station_a_journal_id"]});
        let mut j = Journal::from_seed(&i["journal"], &i).unwrap();
        let chosen = row(parent, child).unwrap();
        assert_eq!(chosen.vout, 0);
        assert_eq!(
            chosen.txid,
            parent["payload"]["delegate"]["groups"][0]["ranges"][0]["txid"]
                .as_str()
                .unwrap()
        );
        check(&i, parent, child, &mut j).unwrap();

        let anchor = i["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut no_row_spend = i.clone();
        no_row_spend["chain"]["txs"][&anchor]["inputs"]
            .as_array_mut()
            .unwrap()
            .retain(|v| v["prev_txid"] != chosen.txid);
        assert_eq!(
            check(&no_row_spend, parent, child, &mut j).unwrap_err(),
            ROW
        );
        let mut changed = child.clone();
        changed["signatures"]["policy"] = parent["signatures"]["policy"].clone();
        assert_eq!(
            check(&i, parent, &changed, &mut j).unwrap_err(),
            "WIRE_SIGNATURE"
        );
        assert_eq!(j.pos, 0);
    }
}
