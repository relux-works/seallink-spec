use super::{digest, patch, steps, str_at, Journal, Witness};
use crate::{auth, constraints, ledger, name, wire};
use serde_json::{json, Value};

fn require(ok: bool, code: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(code.into())
    }
}
fn sig(env: &Value, policy: &Value) -> Result<(), String> {
    require(env["signatures"]["policy"] == *policy, "WIRE_SIGNATURE")?;
    auth::signature_set(env)?;
    Ok(())
}

fn anchor(chain: &Value, grant: &Value, reference: &Value) -> Result<(), String> {
    let g = &grant["payload"];
    let seal = &g["revocation"]["seal"];
    let seal_id = str_at(seal, "txid")?;
    let linkage = seal["vout"]
        .as_u64()
        .ok_or("CHAIN_TX_CONSTRUCTION")?
        .checked_add(1)
        .ok_or("CHAIN_TX_CONSTRUCTION")?;
    let tx = chain["txs"]
        .get(str_at(reference, "issuance_txid")?)
        .ok_or("CHAIN_FRAME_INVALID")?;
    let height = tx["confirmed_height"]
        .as_u64()
        .ok_or("CHAIN_DEPTH_INSUFFICIENT")?;
    let (_, frame) = ledger::anchor_frame(tx)?;
    let preimage = json!({"type":"seallink-issuance/1","genesis":g["genesis"],"grant_id":digest(g),"grant_content_addr":digest(grant)});
    require(
        frame["action"] == "0x01"
            && frame["commitment"]
                == wire::hex(&wire::h_tag("seallink-issuance/1", &wire::jcs(&preimage))),
        "CHAIN_FRAME_INVALID",
    )?;
    ledger::witness(chain, tx)?;
    let input = tx["inputs"].as_array().ok_or("CHAIN_TX_CONSTRUCTION")?;
    require(
        input
            .iter()
            .filter(|s| s["prev_txid"] == seal_id && s["prev_vout"] == linkage)
            .count()
            == 1
            && !input
                .iter()
                .any(|s| s["prev_txid"] == seal_id && s["prev_vout"] == seal["vout"]),
        "CHAIN_TX_CONSTRUCTION",
    )?;
    ledger::funding(chain, tx, height, &[(seal_id, linkage)])?;
    let depth = g["min_depth"].as_u64().unwrap_or(1).max(1);
    let not_before = g["not_before_height"]
        .as_u64()
        .ok_or("GRANT_WINDOW_CLOSED")?;
    let recent = chain["blocks"][str_at(g, "recent_block")?]
        .as_u64()
        .ok_or("CHAIN_RECENCY_INVALID")?;
    require(
        height >= recent && height - recent <= 432 && recent <= not_before,
        "CHAIN_RECENCY_INVALID",
    )?;
    let tip = chain["tip_height"]
        .as_u64()
        .ok_or("CHAIN_OBSERVATION_VOID")?;
    require(
        tip.checked_sub(height).is_some_and(|n| n + 1 >= depth),
        "CHAIN_DEPTH_INSUFFICIENT",
    )?;
    require(
        tip >= not_before
            && tip
                < g["not_after_height"]
                    .as_u64()
                    .ok_or("GRANT_WINDOW_CLOSED")?,
        "GRANT_WINDOW_CLOSED",
    )?;
    ledger::evaluate_seal(
        &json!({"chain":chain,"seal":seal,"required_depth":depth}),
        false,
    )?;
    Ok(())
}
fn actor_policy(pin: &Value) -> Value {
    json!({"m":1,"pks":[pin]})
}
fn admit(
    doc: &Value,
    c: &Value,
    s: &Value,
    j: &mut Journal,
    w: &mut Witness,
) -> Result<(), String> {
    let cfg = &doc["executor_config"];
    let inv = &s["invocation"]["object"];
    let p = &inv["payload"];
    let grant = &doc["grant"]["object"];
    let g = &grant["payload"];
    let id = digest(g);
    wire::validate(inv, &[])?;
    let now = c["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?;
    require(
        p["iat"].as_u64().is_some_and(|t| t <= now) && p["exp"].as_u64().is_some_and(|t| t > now),
        "INVOKE_TIME_INVALID",
    )?;
    require(
        p["executor"]["name"] == cfg["name"] && p["executor"]["key"] == cfg["key"],
        "INVOKE_WRONG_EXECUTOR",
    )?;
    wire::validate(grant, &[])?;
    for obj in [g, p] {
        require(
            obj["genesis"] == c["genesis"] && obj["network"] == c["network"],
            "CHAIN_MISMATCH",
        )?;
    }
    require(
        p["proof_path"].as_array().is_some_and(|xs| xs.len() == 1)
            && p["proof_path"][0]["grant_id"] == id,
        "GRANT_NOT_PRESENTED",
    )?;
    ledger::observe(&json!({"chain":c,"risk_class":2}))?;
    let recipient = &g["recipient"];
    require(recipient["mode"] == "name", "missing name-mode recipient")?;
    let (m, body, u) = steps::manifest_body(c, recipient, &c["manifests"])?;
    require(
        u.get("historical_origin").is_none(),
        "origin-bound recipient requires a verified origin",
    )?;
    let proof = &doc["ledger_state"]["recipient_auth_proof"];
    let head = &proof["head"];
    let entry = &proof["entry"];
    wire::validate(head, &[])?;
    wire::validate(entry, &[])?;
    require(
        head["set_kind"] == "auth"
            && head["owner"] == m["owner"]
            && entry["owner"] == m["owner"]
            && entry["network"] == m["network"]
            && head["network"] == m["network"]
            && head["seq"] == m["sets"]["auth"]["seq"]
            && digest(head) == m["sets"]["auth"]["sha256"]
            && wire::set_proof(
                entry,
                &proof["proof"]["steps"],
                16,
                str_at(head, "merkle_root")?,
            ),
        "AUTH_KEY_UNPINNED",
    )?;
    ledger::evaluate_seal(&json!({"chain":c,"seal":entry["seal"]}), false)?;
    sig(inv, &actor_policy(&entry["key"]))?;
    steps::record(j, w, c, body)?;
    if j.cached(&digest(p))?.is_some() {
        return Err("cached receipt where fresh invocation required".into());
    }
    if j.seen_nonce(&id, str_at(p, "nonce")?) {
        return Err("INVOKE_REPLAY".into());
    }
    require(
        !j.is_closed(&json!({"subject_kind":"grant","subject_id":id})),
        "GRANT_CLOSED",
    )?;
    let issuer = &g["issuer"];
    let (owner, owner_body, owner_update) = steps::manifest_body(c, issuer, &c["manifests"])?;
    require(
        owner_update.get("historical_origin").is_none(),
        "issuer origin evidence required",
    )?;
    let role = &issuer["role_policy"];
    let onchain = &owner_update["value"]["link"]["grant"];
    require(
        (role["m"] == 1
            && role["pks"].as_array().is_some_and(|a| a.len() == 1)
            && role["pks"][0] == *onchain)
            || onchain["p"] == digest(role),
        "WIRE_SIGNATURE",
    )?;
    let anchor_id = str_at(&p["proof_path"][0], "issuance_txid")?;
    let anchor_height = c["txs"][anchor_id]["confirmed_height"]
        .as_u64()
        .ok_or("CHAIN_DEPTH_INSUFFICIENT")?;
    name::issuer(&json!({"chain":c}), grant, "grant", anchor_height, &[])?;
    sig(grant, role)?;
    anchor(c, grant, &p["proof_path"][0])?;
    let actor = str_at(issuer, "name")?;
    let target = str_at(p, "target")?;
    let label = target
        .strip_prefix(&format!("mailbox:{actor}:"))
        .ok_or("GRANT_TARGET_UNAUTHORIZED")?;
    require(
        g["executor_ref"]["provider_of"] == actor
            && g["executor_ref"]["service_type"] == "mail"
            && g["executor_ref"]["label"] == label,
        "SERVICE_PROVIDER_UNBOUND",
    )?;
    let hosted = &cfg["mailbox_bindings"][target];
    require(
        hosted["name"] == issuer["name"]
            && hosted["registration"] == issuer["registration"]
            && hosted["owner_policy"] == issuer["owner_policy"],
        "GRANT_TARGET_UNAUTHORIZED",
    )?;
    let provider = owner["providers"]
        .as_array()
        .and_then(|providers| {
            providers
                .iter()
                .find(|v| v["label"] == label && v["service_type"] == "mail")
        })
        .ok_or("SERVICE_PROVIDER_UNBOUND")?;
    require(
        provider["provider"] == cfg["pin"],
        "SERVICE_PROVIDER_UNBOUND",
    )?;
    steps::record(j, w, c, owner_body)?;
    let (service, host_body, _) = steps::manifest_body(c, &provider["provider"], &c["manifests"])?;
    require(
        service["service"]["receipt_key"] == cfg["key"]
            && service["service"]["service_type"] == "mail",
        "SERVICE_PROVIDER_UNBOUND",
    )?;
    steps::record(j, w, c, host_body)?;
    require(
        p["action"] == "mail/read"
            && cfg["actions"]
                .as_array()
                .is_some_and(|a| a.contains(&p["action"]))
            && service["service"]["actions"]
                .as_array()
                .is_some_and(|a| a.contains(&p["action"])),
        "INVOKE_ACTION_DENIED",
    )?;
    let cap = g["capabilities"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|v| v["action"] == p["action"] && v["target"] == p["target"])
        })
        .ok_or("INVOKE_ACTION_DENIED")?;
    require(
        cap.get("quotas").is_none()
            && grant.get("terms_text").is_none()
            && g.get("delegate").is_none(),
        "GRANT_EXECUTOR_REF_FORBIDDEN",
    )?;
    let args = &p["arguments"];
    require(
        constraints::validate_schema("schemas/profile-mail.schema.json#/$defs/MailReadArgs", args)?,
        "WIRE_MEMBER",
    )?;
    for (k, v) in cap["where"].as_object().into_iter().flatten() {
        let actual = &args[k];
        let success = match v
            .as_object()
            .and_then(|obj| obj.keys().next())
            .map(|x| x.as_str())
        {
            Some("in") => v["in"].as_array().is_some_and(|a| a.contains(actual)),
            Some("eq") => v["eq"] == *actual,
            _ => false,
        };
        require(success, "INVOKE_CONSTRAINT_FAILED")?;
    }
    let meta = &s["actual_message_meta"];
    require(meta["folder"] == args["folder"], "INVOKE_CONSTRAINT_FAILED")?;
    let bytes = wire::decode(str_at(&doc["ledger_state"], "mime_bytes_hex")?)?;
    require(
        meta["size_bytes"] == bytes.len().to_string(),
        "INVOKE_CONSTRAINT_FAILED",
    )?;
    // The vector supplies a static local observer. Read its current bracket, seals and name pins again.
    ledger::observe(&json!({"chain":c,"risk_class":2}))?;
    for checked in [&entry["seal"], &g["revocation"]["seal"]] {
        ledger::evaluate_seal(&json!({"chain":c,"seal":checked}), false)?;
    }
    for checked in [recipient, issuer, &provider["provider"]] {
        steps::manifest_body(c, checked, &c["manifests"])?;
    }
    Ok(())
}

fn write(
    j: &mut Journal,
    w: &mut Witness,
    kind: &str,
    body: Value,
    golden: &Value,
) -> Result<(), String> {
    let before = w.head.clone();
    let entry = j.append(w, kind, body)?;
    require(
        golden["c_before"] == before
            && golden["c_after"] == w.head
            && golden["entry"]["object"] == entry,
        &format!(
            "computed {kind} journal head {} from {before} differs from fixture",
            w.head
        ),
    )
}
pub(super) fn execute(doc: &Value) -> Result<(), String> {
    let mut chain = doc["initial_chain_state"].clone();
    let (mut journal, mut w) = Journal::from_seed(
        &doc["initial_journal_state"],
        str_at(&chain, "network")?,
        str_at(&chain, "genesis")?,
    )?;
    let cfg = &doc["executor_config"];
    let grant = &doc["grant"]["object"]["payload"];
    for step in doc["steps"].as_array().ok_or("missing steps")? {
        if let Some(p) = step.get("chain_patch") {
            patch(&mut chain, p);
        }
        if step.get("invocation").is_none() {
            let seal = &grant["revocation"]["seal"];
            let outcome = ledger::evaluate_seal(&json!({"chain":chain,"seal":seal}), false);
            require(
                outcome.as_ref().err().copied() == step["expected_seal_refusal"].as_str()
                    && outcome == Err("SEAL_SPENT"),
                "incorrect seal verdict",
            )?;
            let id = str_at(seal, "txid")?;
            let vout = seal["vout"].as_u64().ok_or("bad vout")?.to_string();
            let spend = &chain["txs"][id]["outputs"][vout]["spent_by_txid"];
            require(*spend == step["spend_txid"], "spend hint mismatch")?;
            write(
                &mut journal,
                &mut w,
                "closure",
                json!({"subject":{"subject_kind":"grant","subject_id":digest(grant)},"cause":"SEAL_SPENT","observed_at":chain["now"],"observed_height":chain["tip_height"],"spend_txid":spend}),
                &step["journal_write"],
            )?;
            continue;
        }
        let result = admit(doc, &chain, step, &mut journal, &mut w);
        let verdict = if result.is_ok() { "ADMIT" } else { "REFUSE" };
        require(
            step["expected_verdict"] == verdict
                && step["expected_refusal"].as_str() == result.as_ref().err().map(String::as_str),
            &format!(
                "step {} produced {verdict} {:?}",
                step["step"],
                result.err()
            ),
        )?;
        let inv = &step["invocation"]["object"]["payload"];
        let rec = &step["receipt"]["object"];
        let rp = &rec["payload"];
        wire::validate(rec, &[])?;
        sig(rec, &actor_policy(&cfg["key"]))?;
        require(
            rp["invocation_id"] == digest(inv)
                && rp["grant_id"] == digest(grant)
                && rp["action"] == inv["action"]
                && rp["executor_name"] == cfg["name"]
                && rp["genesis"] == chain["genesis"]
                && rp["network"] == chain["network"]
                && rp["tip_hash"] == chain["tip_hash"]
                && rp["tip_height"] == chain["tip_height"]
                && rp["recorded_at"] == chain["now"],
            "receipt pins differ",
        )?;
        if verdict == "REFUSE" {
            require(
                rp["outcome"] == "refused" && rp["refusal_code"] == step["expected_refusal"],
                "receipt refusal differs",
            )?;
            continue;
        }
        let result = &step["result_object"]["object"];
        let mime = wire::decode(str_at(&doc["ledger_state"], "mime_bytes_hex")?)?;
        require(
            rp["outcome"] == "executed"
                && rp["result_sha256"] == digest(result)
                && result["mime_sha256"] == wire::hex(&wire::sha(&mime))
                && result["message_id"] == inv["arguments"]["message_id"]
                && result["folder"] == inv["arguments"]["folder"]
                && result["sender_domain"] == step["actual_message_meta"]["sender_domain"]
                && result["size_bytes"] == mime.len().to_string(),
            "mail result or MIME differs",
        )?;
        require(
            constraints::validate_schema(
                "schemas/profile-mail.schema.json#/$defs/MailReadResult",
                result,
            )?,
            "invalid result",
        )?;
        write(
            &mut journal,
            &mut w,
            "reservation",
            json!({"action":inv["action"],"expires_at":inv["exp"],"grant_id":digest(grant),"invocation_id":digest(inv),"nonce":inv["nonce"],"recorded_at":chain["now"],"reservations":[]}),
            &step["journal_write"],
        )?;
        journal.persist_receipt(rec);
        write(
            &mut journal,
            &mut w,
            "settlement",
            json!({"grant_id":digest(grant),"invocation_id":digest(inv),"outcome":rp["outcome"],"receipt_sha256":digest(rec),"recorded_at":rp["recorded_at"],"settlements":[]}),
            &step["settlement_journal_write"],
        )?;
    }
    Ok(())
}
