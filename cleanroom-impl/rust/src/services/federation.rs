use super::*;

fn screen_peer(p: &Value, peer: &Value, pol: &Value) -> R<()> {
    let id = peer["peer_id"].as_str().ok_or(FED)?;
    if !pol["trusted_peers"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v == id))
    {
        return Err(FED.into());
    }
    let recipient = &p["recipient"];
    let bound = match recipient["mode"].as_str() {
        Some("name") => recipient["name"] == id,
        Some("key") => {
            let mut expected = json!({"m":1,"pks":[recipient["key"]]});
            for k in ["alg", "rp_id"] {
                if let Some(v) = recipient.get(k) {
                    expected[k] = v.clone()
                }
            }
            pol["trusted_peer_keys"][id] == expected
        }
        Some("group") => pol["trusted_peer_keys"][id] == recipient["policy"],
        _ => false,
    };
    if !bound {
        return Err(FED.into());
    }
    Ok(())
}

fn screening(p: &Value, i: &Value, mods: &[&str]) -> R<()> {
    let peer = &i["peer_ctx"];
    if !p["capabilities"].as_array().is_some_and(|caps| {
        !caps.is_empty()
            && caps.iter().all(|c| {
                c["quotas"].as_array().is_some_and(|q| !q.is_empty())
                    && ACTIONS["actions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|a| a["action"] == c["action"] && a["external_mutation"] == false)
            })
    }) {
        return Err(FED.into());
    }
    if let Some(credential) = peer.get("credential") {
        let mut input = i.clone();
        input["credential"] = credential.clone();
        if let Some(tx) = peer.get("credential_anchor_txid") {
            input["anchor_txid"] = tx.clone();
        }
        let subject = &credential["payload"]["subject"];
        if subject["mode"] != "name" || subject["name_pin"]["name"] != peer["peer_id"] {
            return Err(FED.into());
        }
        match crate::protocol::run("credential", &input, mods) {
            Some(Decision::Verdict(v, None)) if v == "ADMIT" => (),
            Some(Decision::Verdict(_, Some(code))) => return Err(code),
            Some(Decision::Incomplete(reason)) => return Err(format!("incomplete: {reason}")),
            _ => return Err(FED.into()),
        }
    }
    Ok(())
}

fn disclosure(i: &Value, p: &Value, j: &mut Journal, w: &mut Witness, mods: &[&str]) -> R<()> {
    let ctx = &i["peer_ctx"];
    let cmd = &ctx["approval_command"];
    let v = &cmd["payload"];
    let args = &v["arguments"];
    let n = &p["recipient"]["name"];
    if p["recipient"]["mode"] != "name"
        || !n.is_string()
        || ctx["fields_sha256"].is_null()
        || v["command"] != "approve-pii-disclosure"
        || v["level"] != 2
        || args["grant_id"] != id(p)
        || args["recipient_name"] != *n
        || args["fields_sha256"] != ctx["fields_sha256"]
        || args["route_mode"] != "direct"
        || !ctx["route_hops"]
            .as_array()
            .is_some_and(|a| a.len() == 1 && a[0]["actor"] == *n && a[0]["role"] == "counterparty")
    {
        return Err(FED.into());
    }
    if ctx.get("manifests").is_some_and(|v| !v.is_object()) {
        return Err(FED.into());
    }
    let src = &p["issuer"];
    let dest = &p["executor"]["name"];
    if v["owner"] != src["name"] || v["target_executor"] != *dest {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    if ctx.get("manifests").is_none() {
        return Err("MANIFEST_UNAVAILABLE".into());
    }
    if ctx.get("device_proof").is_none() {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    let mut command = i.clone();
    command["command"] = cmd.clone();
    command["device_proof"] = ctx["device_proof"].clone();
    command["manifests"] = ctx["manifests"].clone();
    command["trust_root_pin"] = json!({"name":src["name"],"registration":src["registration"],"owner_policy":src["owner_policy"]});
    command["expected_target_executor"] = dest.clone();
    let record = pin(&i["chain"], src)?;
    // Phase 2 requires an explicitly supplied confirmed holder manifest.
    let manifests = &ctx["manifests"];
    let m = manifests
        .get(src["name"].as_str().ok_or(FED)?)
        .or_else(|| {
            record["value"]["m"]["h"]
                .as_str()
                .and_then(|h| manifests.get(h))
        })
        .ok_or("MANIFEST_UNAVAILABLE")?;
    command["owner_manifest"] = m.clone();
    let mut next = j.clone();
    let mut witness = w.clone();
    match crate::auth::run_with_journal("owner_command", &command, mods, &mut next, &mut witness) {
        Some(Decision::Verdict(ref v, None)) if v == "ADMIT" => {
            *j = next;
            *w = witness;
            Ok(())
        }
        Some(Decision::Verdict(_, Some(code))) => Err(code),
        Some(Decision::Incomplete(s)) => Err(format!("incomplete: {s}")),
        _ => Err("DEVICE_UNAUTHORIZED".into()),
    }
}

pub(super) fn verify(i: &Value, mods: &[&str], j: &mut Journal, w: &mut Witness) -> R<()> {
    let policy = &i["policy"];
    let ctx = &i["peer_ctx"];
    let env = &i["grant"];
    let ch = &i["chain"];
    let p = &env["payload"];
    let src = &p["issuer"];
    let phase = ctx["phase"].as_str().ok_or(FED)?;
    if !policy.is_object() || !matches!(phase, "pii_disclosure" | "screening") {
        return Err(FED.into());
    }
    wire::validate(env, mods)?;
    if p["type"] != "seallink-grant/1" {
        return Err("WIRE_TYPE".into());
    }
    if p["genesis"] != ch["genesis"] || p["network"] != ch["network"] {
        return Err("CHAIN_MISMATCH".into());
    }
    ledger::observe(i)?;
    if !p["executor"].is_object() {
        return Err(FED.into());
    }
    if policy
        .get("local_executor_name")
        .is_some_and(|n| p["executor"]["name"] != *n)
    {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    if j.is_closed(&json!({"subject_kind":"grant","subject_id":id(p)})) {
        return Err("GRANT_CLOSED".into());
    }
    let h = ch["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
    let issuer = pin(ch, src)?;
    if ctx.get("origin_bundle").is_some()
        && issuer.get("historical_origin").is_none()
        && issuer["value"]["link"].get("origin").is_none()
    {
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    if policy
        .get("local_executor")
        .is_some_and(|pin| *pin != p["executor"])
    {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }

    let r = ch["blocks"]
        .get(p["recent_block"].as_str().ok_or("CHAIN_RECENCY_INVALID")?)
        .and_then(Value::as_u64)
        .ok_or("CHAIN_RECENCY_INVALID")?;
    let checked_now = accounting_time(ch, &i["journal"])?;
    if h < p["not_before_height"].as_u64().ok_or(FED)?
        || h >= p["not_after_height"].as_u64().ok_or(FED)?
        || r > p["not_before_height"].as_u64().unwrap()
        || p["not_after_unix"]
            .as_u64()
            .is_some_and(|t| checked_now >= t)
    {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    let status = gate_origin(i, &issuer, src, phase == "pii_disclosure", mods)?;
    if let Some(ward) = status.as_ref().filter(|s| s.ward) {
        authorize_ward_grant(i, env, ward, mods)?;
    } else {
        if env.get("guardian_approvals").is_some() {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        let role = &env["signatures"]["policy"];
        let mut resolve = i.clone();
        resolve["name"] = src["name"].clone();
        resolve["expected_registration"] = src["registration"].clone();
        resolve["expected_owner_policy"] = src["owner_policy"].clone();
        resolve["check_role"] = json!("grant");
        resolve["recent_block_height"] = json!(r);
        resolve["presented_role_policy"] = role.clone();

        let digest = sha(role);
        if let Some(cause) = j.role_closure(
            src["name"].as_str().ok_or("NAME_NOT_FOUND")?,
            &src["registration"],
            "grant",
            &digest,
            h,
            r,
        ) {
            return Err(cause.to_owned());
        }
        name::check_break(&issuer, &ch["genesis"], "grant", role, h)?;
        name::run_name(&resolve, mods)?;
        if src.get("role_policy").is_some_and(|policy| policy != role) {
            return Err("WIRE_SIGNATURE".into());
        }
    }
    let rev = &p["revocation"];
    if rev["mode"] != "seal" || rev["kind"] == "single_use" {
        return Err(FED.into());
    }
    let seal = &rev["seal"];
    if j.is_closed(
        &json!({"subject_kind":"seal","outpoint":{"txid":seal["txid"],"vout":seal["vout"]}}),
    ) {
        return Err("SEAL_SPENT".into());
    }
    if let Some(ah) = ctx["issuance_txid"]
        .as_str()
        .and_then(|t| ch["txs"][t]["confirmed_height"].as_u64())
    {
        if ah <= r {
            return Err("CHAIN_RECENCY_INVALID".into());
        }
    }
    contract::check(i, p, ctx, j, mods, true, None)?;
    let mut seali = i.clone();
    seali["seal"] = seal.clone();
    ledger::evaluate_seal(&seali, false)?;
    // Evaluate Phase-2 approval transactionally. The nonce and manifest head
    // become visible only after all grant and routing checks have succeeded.
    let mut candidate = j.clone();
    let mut external = w.clone();
    if phase == "pii_disclosure" {
        disclosure(i, p, &mut candidate, &mut external, mods)?;
    }

    if phase == "screening" {
        screen_peer(p, ctx, policy)?;
    }
    let anchor = ctx["issuance_txid"].as_str().ok_or("CHAIN_FRAME_INVALID")?;
    if ch["txs"].get(anchor).is_none() {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    if phase == "screening" {
        screening(p, i, mods)?;
    }
    let named = p["recipient"]["mode"] == "name";

    if named {
        let recipient = pin(ch, &p["recipient"])?;
        gate_origin(i, &recipient, &p["recipient"], true, mods)?;
    }

    let mut path = json!({"grant_id":id(p),"issuance_txid":ctx["issuance_txid"]});
    if let Some(b) = ctx.get("batch_proof") {
        path["batch_proof"] = b.clone();
    }
    ledger::grant_anchor(i, env, src, &path, None)?;
    if phase == "pii_disclosure" {
        *j = candidate;
        *w = external;
    }
    Ok(())
}
