use crate::chain::{
    canonical_eq, check_0x0b_breaks, check_chain_observation, evaluate_seal, get_ledger_profile,
    name_pin_eq, resolve_manifest, resolve_name, resolve_recent_block_height, resolve_role_policy,
    tx_confirmed_height, tx_spends_outpoint, ResolveNameOpts, VerifierConfig,
};
use crate::constraints::parse_canonical_uint64_str as parse_uint64_str;
use crate::contracts::{
    check_contract_windows, check_origin_for_resolved_name, find_origin_bundle_for_oid,
    verify_contract_assents, verify_grant_contract_participants, verify_log_checkpoint,
    verify_machine_clauses_for_grant, verify_notary_act, verify_release, verify_smt_denial_status,
    VerifyLogCheckpointOpts, VerifyNotaryActOpts, VerifyReleaseOpts,
};
use crate::crypto::{
    artifact_target_id, decode_hex32, decode_hex_strict, hash160, object_id, sha256, sha256_hex,
    sha256d, signing_digest, verify_bip340_signature_set, verify_secp256k1_bip66_der,
};
use crate::grants::{
    check_capability_where_and_profile, check_required_quotas_present, compute_quota_reserve,
    lookup_action_meta, resolve_r86_delegation_row, verify_grant_direct_recipient_sigs,
    verify_grant_executor_binding, verify_grant_issuance_anchor, verify_grant_named_recipient,
    verify_owner_command, verify_statement, verify_target_authority, VerifyOwnerCommandOpts,
    VerifyStatementOpts,
};
use crate::jcs::jcs_encode;
use crate::journal::{compute_bucket_id, quota_key, FencedJournal};
use crate::ledger::{
    bip143_sighash, block_work, compile_script_policy, compute_namecoin_next_bits,
    fold_bitcoin_merkle_branch, parse_name_output, parse_raw_tx, verify_namecoin_header_pow,
    OpReturnDecoded, ParsedNameOutput,
};
use crate::origin::{
    verify_guardian_approvals, verify_issuer_role_at_height, verify_origin_and_status,
    OriginStatusOpts,
};
use crate::schemas::{
    check_name_disjointness, parse_name_value, verify_wire_object, REGISTRIES,
};
use num_bigint::BigUint;
use num_traits::Zero;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

fn require_module(cfg: &VerifierConfig, module: &str) -> Result<(), String> {
    if !cfg.enabled_modules.contains(module) {
        return Err("ACTION_UNSUPPORTED".to_string());
    }
    Ok(())
}

// ============================================================================
// 1. Optional Module: `bearer-sessions` (SPEC-06 §5)
// ============================================================================

pub fn verify_session_open(
    session_open: &Value,
    bundle: &Value,
    executor_cfg: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    supplied_bearer_token: Option<&str>,
) -> Result<(String, Option<String>), String> {
    require_module(cfg, "bearer-sessions")?;
    verify_wire_object(
        session_open,
        Some("seallink-session-open/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;

    let (tip_h, decision_now) = check_chain_observation(chain, cfg, 1)?;
    journal.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
    journal.check_continuity()?;

    let sp = &session_open["payload"];
    if sp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || sp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let exec_name = executor_cfg["name"].as_str().unwrap_or("");
    let exec_key = executor_cfg["key"].as_str().unwrap_or("");
    if sp["executor"]["name"].as_str() != Some(exec_name)
        || sp["executor"]["key"].as_str() != Some(exec_key)
    {
        return Err("GRANT_EXECUTOR_MISMATCH".to_string());
    }

    let iat = sp["iat"].as_u64().unwrap();
    let exp = sp["exp"].as_u64().unwrap();
    if decision_now < iat || decision_now >= exp {
        return Err("SESSION_INVALID".to_string());
    }

    let nonce = sp["nonce"].as_str().unwrap();
    if journal
        .used_nonces
        .contains_key(&("session-open".to_string(), nonce.to_string()))
    {
        return Err("INVOKE_REPLAY".to_string());
    }

    let op = sp["op"].as_str().unwrap();
    if op == "open" {
        if let Some(tok) = supplied_bearer_token {
            if decode_hex32(tok).is_none() {
                return Err("SESSION_INVALID".to_string());
            }
        }
    }
    let slot_binding = sp["slot_binding"].as_str().unwrap();
    let pp = sp["proof_path"]
        .as_array()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;
    if pp.is_empty() || pp.len() > 2 {
        return Err("SESSION_INVALID".to_string());
    }

    // Load presented grants from bundle (array OR map)
    let mut grants_by_id: HashMap<String, Value> = HashMap::new();
    match bundle.get("grants") {
        Some(Value::Array(arr)) => {
            for g in arr {
                verify_wire_object(
                    g,
                    Some("seallink-grant/1"),
                    &cfg.enabled_modules,
                    &cfg.allowed_fido2_origins,
                )?;
                let gp = &g["payload"];
                if gp["network"].as_str() != Some(cfg.pinned_network.as_str())
                    || gp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
                {
                    return Err("CHAIN_MISMATCH".to_string());
                }
                grants_by_id.insert(object_id(g).map_err(|e| e.to_string())?, g.clone());
            }
        }
        Some(Value::Object(map)) => {
            for g in map.values() {
                verify_wire_object(
                    g,
                    Some("seallink-grant/1"),
                    &cfg.enabled_modules,
                    &cfg.allowed_fido2_origins,
                )?;
                let gp = &g["payload"];
                if gp["network"].as_str() != Some(cfg.pinned_network.as_str())
                    || gp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
                {
                    return Err("CHAIN_MISMATCH".to_string());
                }
                grants_by_id.insert(object_id(g).map_err(|e| e.to_string())?, g.clone());
            }
        }
        _ => return Err("SESSION_INVALID".to_string()),
    }
    let root_gid = pp[0]["grant_id"]
        .as_str()
        .ok_or_else(|| "SESSION_INVALID".to_string())?;
    let root_grant = grants_by_id
        .get(root_gid)
        .cloned()
        .ok_or_else(|| "SESSION_INVALID".to_string())?;
    let is_delegated = pp.len() == 2;
    let (leaf_gid, leaf_grant) = if is_delegated {
        let cgid = pp[1]["grant_id"]
            .as_str()
            .ok_or_else(|| "SESSION_INVALID".to_string())?;
        let cg = grants_by_id
            .get(cgid)
            .cloned()
            .ok_or_else(|| "SESSION_INVALID".to_string())?;
        (cgid.to_string(), cg)
    } else {
        (root_gid.to_string(), root_grant.clone())
    };

    let origin_bundle = bundle.get("origin_bundle");
    let origin_bundles_by_oid: Option<HashMap<String, Value>> = bundle
        .get("origin_bundles_by_oid")
        .and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect());

    if op == "close" {
        let sid = sp["session_id"]
            .as_str()
            .ok_or_else(|| "SESSION_INVALID".to_string())?;
        let Some(existing) = journal.sessions.get(sid).cloned() else {
            return Err("SESSION_INVALID".to_string());
        };
        if existing.grant_id != leaf_gid || existing.slot_binding != slot_binding {
            return Err("SESSION_INVALID".to_string());
        }
        // Signed by EITHER recipient OR autonomous root issuer (link.grant)!
        let recipient_ok = verify_session_signer_is_recipient(
            &leaf_grant["payload"]["recipient"],
            session_open,
            bundle,
            chain,
            cfg,
            journal,
            origin_bundle,
            origin_bundles_by_oid.as_ref(),
        )
        .is_ok();
        if !recipient_ok {
            // Check autonomous root issuer link.grant
            let rp = &root_grant["payload"];
            if rp.get("guardian_context").is_some() {
                return Err("WIRE_SIGNATURE".to_string());
            }
            let r_issuer = rp
                .get("issuer")
                .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
            let r_name = r_issuer["name"].as_str().unwrap_or("");
            let empty_roles = HashMap::new();
            let empty_keys = Vec::new();
            let ropts = ResolveNameOpts {
                expected_registration: r_issuer.get("registration"),
                expected_owner_policy: r_issuer.get("owner_policy"),
                at_height: None,
                recent_block_height: None,
                require_writer: true,
                require_history: true,
                allow_unresolved_0x13: true,
                disclosed_role_policies: &empty_roles,
                disclosed_bip340_keys: &empty_keys,
            };
            let resolved = resolve_name(r_name, chain, cfg, &ropts)?;
            check_origin_for_resolved_name(
                &resolved,
                origin_bundle,
                origin_bundles_by_oid.as_ref(),
                true,
                false,
                None,
                chain,
                cfg,
                Some(journal),
            )?;
            let sigs = &session_open["signatures"];
            if sigs["policy"].get("alg").is_some() {
                return Err("WIRE_SIGNATURE".to_string());
            }
            let (gpol, _) = resolve_role_policy(
                &resolved,
                "grant",
                Some(&sigs["policy"]),
                None,
                chain,
                Some(journal),
            )?;
            if !canonical_eq(&sigs["policy"], &gpol) {
                return Err("WIRE_SIGNATURE".to_string());
            }
            let dig = signing_digest(session_open).map_err(|_| "WIRE_SIGNATURE".to_string())?;
            verify_bip340_signature_set(sigs, &dig).map_err(|e| e.to_string())?;
        }

        journal.append(
            "session-state",
            json!({
                "session_id": sid,
                "grant_id": existing.grant_id,
                "slot_binding": existing.slot_binding,
                "op": "close",
                "nonce": nonce,
                "expires_at": existing.expires_at,
                "recorded_at": decision_now,
            }),
        )?;
        return Ok((sid.to_string(), None));
    }

    // op == "open" or "extend": full backing grant chain verification!
    let lp = &leaf_grant["payload"];
    let rp = &root_grant["payload"];

    // 0. Check chain/genesis match & root grant non-child FIRST (before SESSION_INVALID!)
    if rp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || rp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
        || lp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || lp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }
    if rp.get("parent").is_some() {
        return Err("GRANT_NOT_DELEGABLE".to_string());
    }

    // 1. Forbid single_use, window_only, and any action with allows_bearer_session == false;
    //    enforce executor actions, mechanical terms_text, and requires_contract!
    if lp["revocation"]["mode"].as_str() != Some("seal")
        || lp["revocation"]["kind"].as_str() == Some("single_use")
        || rp["revocation"]["mode"].as_str() != Some("seal")
        || rp["revocation"]["kind"].as_str() == Some("single_use")
    {
        return Err("SESSION_INVALID".to_string());
    }
    let leaf_caps = lp["capabilities"]
        .as_array()
        .ok_or_else(|| "SESSION_INVALID".to_string())?;
    for cap in leaf_caps {
        let act = cap["action"].as_str().unwrap_or("");
        let Some(meta) = lookup_action_meta(act, Some(executor_cfg)) else {
            return Err("SESSION_INVALID".to_string());
        };
        if !meta.allows_bearer_session {
            return Err("SESSION_INVALID".to_string());
        }
        if let Some(exec_actions) = executor_cfg.get("actions").and_then(|v| v.as_array()) {
            if !exec_actions.iter().any(|a| a.as_str() == Some(act)) {
                return Err("INVOKE_ACTION_DENIED".to_string());
            }
        }
        if meta.mechanical && lp.get("terms_text").is_some() {
            return Err("GRANT_TEXT_FORBIDDEN".to_string());
        }
        if meta.requires_contract && lp.get("contract_id").is_none() {
            return Err("GRANT_CONTRACT_REQUIRED".to_string());
        }
    }

    // 2. Verify recipient signature on session_open
    verify_session_signer_is_recipient(
        &lp["recipient"],
        session_open,
        bundle,
        chain,
        cfg,
        journal,
        origin_bundle,
        origin_bundles_by_oid.as_ref(),
    )?;

    // 3. Verify backing grant chain (closures, issuer, origin/ward, contract, delegation, seals, executor)
    let (root_recent_h, max_not_after_unix) = verify_backing_grant_live(
        &root_grant,
        &leaf_grant,
        Some(pp),
        bundle.get("contract"),
        bundle.get("framework_contract"),
        bundle.get("contract_assents"),
        bundle.get("contract_anchor_txid").and_then(|v| v.as_str()),
        bundle.get("disclosed_clauses"),
        bundle.get("manifests"),
        origin_bundle,
        origin_bundles_by_oid.as_ref(),
        Some(executor_cfg),
        chain,
        cfg,
        journal,
        tip_h,
        decision_now,
        true,
    )?;

    // 4. Expiry bounds: exp <= now + 3600 AND exp <= active not_after_unix
    if exp > decision_now.saturating_add(3600) {
        return Err("SESSION_INVALID".to_string());
    }
    if let Some(nau) = max_not_after_unix {
        if exp > nau {
            return Err("SESSION_INVALID".to_string());
        }
    }

    // 5. Session quotas must be <= backing grant quotas AND cover every required_quotas!
    let sess_quotas = sp["quotas"]
        .as_array()
        .ok_or_else(|| "SESSION_INVALID".to_string())?;
    let mut grant_q_caps: HashMap<String, u128> = HashMap::new();
    for cap in leaf_caps {
        if let Some(qs) = cap.get("quotas").and_then(|v| v.as_array()) {
            for q in qs {
                let qk = quota_key(
                    q["kind"].as_str().unwrap_or(""),
                    q["resource"].as_str().unwrap_or(""),
                    q["unit"].as_str().unwrap_or(""),
                    q["window"].as_str().unwrap_or(""),
                );
                let qmax = parse_uint64_str(q["max"].as_str().unwrap_or(""))
                    .ok_or_else(|| "SESSION_INVALID".to_string())? as u128;
                grant_q_caps.insert(qk, qmax);
            }
        }
    }
    let mut sess_q_map: HashMap<String, u128> = HashMap::new();
    for sq in sess_quotas {
        let qk = quota_key(
            sq["kind"].as_str().unwrap_or(""),
            sq["resource"].as_str().unwrap_or(""),
            sq["unit"].as_str().unwrap_or(""),
            sq["window"].as_str().unwrap_or(""),
        );
        let smax = parse_uint64_str(sq["max"].as_str().unwrap_or(""))
            .ok_or_else(|| "SESSION_INVALID".to_string())? as u128;
        let Some(&gmax) = grant_q_caps.get(&qk) else {
            return Err("SESSION_INVALID".to_string());
        };
        if smax > gmax {
            return Err("SESSION_INVALID".to_string());
        }
        sess_q_map.insert(qk, smax);
    }

    // Check every required_quotas for every capability in backing grant is present on BOTH capability and session.quotas!
    for cap in leaf_caps {
        let act = cap["action"].as_str().unwrap_or("");
        let tgt = cap["target"].as_str().unwrap_or("");
        if let Some(meta) = lookup_action_meta(act, Some(executor_cfg)) {
            check_required_quotas_present(&meta, tgt, cap)?;
            for (rk, rres_tmpl, runit) in &meta.required_quotas {
                let exp_res = if rres_tmpl == "{target}" {
                    tgt
                } else {
                    rres_tmpl.as_str()
                };
                let found_in_sess = sess_quotas.iter().any(|sq| {
                    sq["kind"].as_str() == Some(rk.as_str())
                        && sq["resource"].as_str() == Some(exp_res)
                        && sq["unit"].as_str() == Some(runit.as_str())
                });
                if !found_in_sess {
                    return Err("QUOTA_EXCEEDED".to_string());
                }
            }
        }
    }

    if op == "extend" {
        let sid = sp["session_id"]
            .as_str()
            .ok_or_else(|| "SESSION_INVALID".to_string())?;
        let Some(existing) = journal.sessions.get(sid).cloned() else {
            return Err("SESSION_INVALID".to_string());
        };
        if existing.closed
            || existing.grant_id != leaf_gid
            || existing.slot_binding != slot_binding
        {
            return Err("SESSION_INVALID".to_string());
        }
        // Strictly non-widening quotas relative to existing session
        let mut old_map: HashMap<String, u128> = HashMap::new();
        for oq in &existing.quotas {
            let qk = quota_key(
                oq["kind"].as_str().unwrap_or(""),
                oq["resource"].as_str().unwrap_or(""),
                oq["unit"].as_str().unwrap_or(""),
                oq["window"].as_str().unwrap_or(""),
            );
            if let Some(m) = oq["max"].as_str().and_then(parse_uint64_str) {
                old_map.insert(qk, m as u128);
            }
        }
        for (qk, new_max) in &sess_q_map {
            match old_map.get(qk) {
                Some(&old_max) if *new_max <= old_max => {}
                _ => return Err("SESSION_INVALID".to_string()),
            }
        }
        let mut body = json!({
            "session_id": sid,
            "grant_id": leaf_gid,
            "slot_binding": slot_binding,
            "op": "extend",
            "nonce": nonce,
            "expires_at": exp,
            "token_sha256": existing.token_sha256,
            "quotas": sess_quotas,
            "proof_path": pp,
            "recorded_at": decision_now,
        });
        if let Some(rrh) = root_recent_h {
            body["root_recent_height"] = json!(rrh);
        }
        journal.append("session-state", body)?;
        Ok((sid.to_string(), None))
    } else {
        // op == "open": use supplied_bearer_token if provided (already validated 64 lowercase hex), else CSPRNG
        let token_hex = if let Some(tok) = supplied_bearer_token {
            tok.to_string()
        } else {
            let mut raw_tok = [0u8; 32];
            getrandom::getrandom(&mut raw_tok).map_err(|_| "SESSION_INVALID".to_string())?;
            hex::encode(raw_tok)
        };
        let token_sha256 = sha256_hex(token_hex.as_bytes());
        let sid = object_id(session_open).map_err(|e| e.to_string())?;

        let mut body = json!({
            "session_id": sid,
            "grant_id": leaf_gid,
            "slot_binding": slot_binding,
            "op": "open",
            "nonce": nonce,
            "expires_at": exp,
            "token_sha256": token_sha256,
            "quotas": sess_quotas,
            "proof_path": pp,
            "recorded_at": decision_now,
        });
        if let Some(rrh) = root_recent_h {
            body["root_recent_height"] = json!(rrh);
        }
        journal.append("session-state", body)?;
        Ok((sid, Some(token_hex)))
    }
}

fn verify_session_signer_is_recipient(
    recipient: &Value,
    session_open: &Value,
    bundle: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    origin_bundle: Option<&Value>,
    origin_bundles_by_oid: Option<&HashMap<String, Value>>,
) -> Result<(), String> {
    match recipient["mode"].as_str().unwrap_or("") {
        "key" | "group" => {
            verify_grant_direct_recipient_sigs(recipient, session_open, &cfg.allowed_fido2_origins)
        }
        "name" => verify_grant_named_recipient(
            recipient,
            session_open,
            bundle.get("recipient_auth_proof"),
            bundle.get("recipient_manifest"),
            bundle.get("manifests"),
            chain,
            cfg,
            Some(journal),
            origin_bundle,
            origin_bundles_by_oid,
        ),
        _ => Err("WIRE_SIGNATURE".to_string()),
    }
}

/// Shared live backing-grant verification used by `verify_session_open` & `verify_bearer_session`.
/// Returns `(root_recent_height, min_not_after_unix_across_chain)`.
#[allow(clippy::too_many_arguments)]
fn verify_backing_grant_live(
    root_grant: &Value,
    leaf_grant: &Value,
    proof_path: Option<&[Value]>,
    contract_env: Option<&Value>,
    framework_env: Option<&Value>,
    contract_assents: Option<&Value>,
    contract_anchor_txid: Option<&str>,
    disclosed_clauses: Option<&Value>,
    manifests: Option<&Value>,
    origin_bundle: Option<&Value>,
    origin_bundles_by_oid: Option<&HashMap<String, Value>>,
    executor_cfg: Option<&Value>,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    tip_h: u64,
    decision_now: u64,
    check_assents_if_contract: bool,
) -> Result<(Option<u64>, Option<u64>), String> {
    let rp = &root_grant["payload"];
    let lp = &leaf_grant["payload"];
    let root_gid = object_id(root_grant).map_err(|e| e.to_string())?;
    let leaf_gid = object_id(leaf_grant).map_err(|e| e.to_string())?;
    let is_delegated = root_gid != leaf_gid;

    if rp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || rp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
        || lp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || lp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    // Closures
    for gid in if is_delegated {
        vec![root_gid.as_str(), leaf_gid.as_str()]
    } else {
        vec![root_gid.as_str()]
    } {
        if journal.check_grant_closure(gid).is_some() {
            return Err("GRANT_CLOSED".to_string());
        }
    }
    if is_delegated {
        if let Some(ord) = lp
            .get("parent")
            .and_then(|p| p.get("ordinal"))
            .and_then(|v| v.as_u64())
        {
            if journal.closed_rows.contains_key(&(root_gid.clone(), ord)) {
                return Err("GRANT_ROW_STOPPED".to_string());
            }
        }
    }

    // Root issuer & origin/ward
    let root_issuer = rp
        .get("issuer")
        .ok_or_else(|| "SESSION_INVALID".to_string())?;
    let root_issuer_name = root_issuer["name"].as_str().unwrap();
    let root_recent_h = if rp.get("recent_block").is_some() {
        Some(resolve_recent_block_height(rp, chain)?)
    } else {
        None
    };
    let mut disc_roles = HashMap::new();
    if let Some(irp) = root_issuer.get("role_policy") {
        disc_roles.insert("grant".to_string(), irp.clone());
    }
    let empty_keys = Vec::new();
    let r_opts = ResolveNameOpts {
        expected_registration: root_issuer.get("registration"),
        expected_owner_policy: root_issuer.get("owner_policy"),
        at_height: None,
        recent_block_height: root_recent_h,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: origin_bundle.is_some() || origin_bundles_by_oid.is_some(),
        disclosed_role_policies: &disc_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let root_resolved = resolve_name(root_issuer_name, chain, cfg, &r_opts)?;

    if root_grant.get("guardian_approvals").is_some() || rp.get("guardian_context").is_some() {
        let gctx = rp
            .get("guardian_context")
            .ok_or_else(|| "WARD_AUTONOMOUS_FORBIDDEN".to_string())?;
        let oid = gctx["origin_id"]
            .as_str()
            .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
        let Some(ob) = find_origin_bundle_for_oid(oid, origin_bundle, origin_bundles_by_oid) else {
            return Err("ORIGIN_UNVERIFIED".to_string());
        };
        let st = verify_origin_and_status(ob, chain, cfg, &OriginStatusOpts::default(), Some(journal))?;
        if st.active_name != root_resolved.name || st.active_registration != root_resolved.registration {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
        verify_guardian_approvals(
            root_grant,
            &st,
            chain,
            cfg,
            None,
            Some(decision_now),
            root_recent_h,
            Some(journal),
        )?;
    } else {
        check_origin_for_resolved_name(
            &root_resolved,
            origin_bundle,
            origin_bundles_by_oid,
            true,
            false,
            None,
            chain,
            cfg,
            Some(journal),
        )?;
        let presented_rp = root_issuer
            .get("role_policy")
            .ok_or_else(|| "WARD_AUTONOMOUS_FORBIDDEN".to_string())?;
        let (grant_pol, p_hash) = resolve_role_policy(
            &root_resolved,
            "grant",
            Some(presented_rp),
            root_recent_h,
            chain,
            Some(journal),
        )?;
        journal.check_role_closure(
            &root_resolved.name,
            &root_resolved.reg_txid,
            root_resolved.reg_vout,
            "grant",
            &p_hash,
            Some(tip_h),
            root_recent_h,
        )?;
        check_0x0b_breaks(
            &root_resolved,
            tip_h,
            "grant",
            &grant_pol,
            &p_hash,
            &cfg.pinned_genesis,
            Some(journal),
            chain,
        )?;
        let sigs = root_grant
            .get("signatures")
            .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        if !canonical_eq(&sigs["policy"], &grant_pol) {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let dig = signing_digest(root_grant).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        verify_bip340_signature_set(sigs, &dig).map_err(|e| e.to_string())?;
    }

    // Track tightest not_after_unix across leaf/root/contract/framework
    let mut min_not_after_unix: Option<u64> = None;
    let mut observe_nau = |v: Option<u64>| -> Result<(), String> {
        if let Some(nau) = v {
            if decision_now >= nau {
                return Err("GRANT_WINDOW_CLOSED".to_string());
            }
            min_not_after_unix = Some(match min_not_after_unix {
                Some(cur) => cur.min(nau),
                None => nau,
            });
        }
        Ok(())
    };

    // Height & calendar windows + seals + anchors
    for (idx, g) in if is_delegated {
        vec![(0usize, root_grant), (1usize, leaf_grant)]
    } else {
        vec![(0usize, leaf_grant)]
    } {
        let gp = &g["payload"];
        let nb = gp["not_before_height"].as_u64().unwrap();
        let na = gp["not_after_height"].as_u64().unwrap();
        if tip_h < nb || tip_h >= na {
            return Err("GRANT_WINDOW_CLOSED".to_string());
        }
        if idx == 0 && na > root_resolved.expires_at_height {
            return Err("GRANT_WINDOW_CLOSED".to_string());
        }
        observe_nau(gp.get("not_after_unix").and_then(|v| v.as_u64()))?;
        let req_depth = gp
            .get("min_depth")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .max(cfg.operator_min_depth);
        let seal = gp["revocation"]
            .get("seal")
            .ok_or_else(|| "SESSION_INVALID".to_string())?;
        let gid = object_id(g).map_err(|e| e.to_string())?;
        if let Err(e) = evaluate_seal(seal, chain, cfg, req_depth, Some(journal)) {
            if e == "SEAL_SPENT" {
                let subj = json!({"subject_kind": "grant", "subject_id": gid});
                journal.record_closure(subj, "SEAL_SPENT", decision_now, None, None)?;
            }
            return Err(e);
        }
        if let Some(pp_arr) = proof_path {
            if let Some(ppe) = pp_arr.get(idx) {
                let row_coin = if idx == 1 {
                    let ord = gp["parent"]["ordinal"].as_u64().unwrap_or(0);
                    let row = resolve_r86_delegation_row(rp, ord, chain)?;
                    // Check stop coin if present
                    if let Some((ref stx, svo)) = row.stop_outpoint {
                        let is_spent = chain
                            .get("txs")
                            .and_then(|m| m.get(stx))
                            .and_then(|t| t.get("outputs"))
                            .and_then(|o| o.get(&svo.to_string()))
                            .and_then(|out| out.get("spent_by_txid"))
                            .is_some();
                        if is_spent {
                            let subj = json!({"subject_kind": "row", "grant_id": root_gid, "ordinal": ord});
                            journal.record_closure(subj, "GRANT_ROW_STOPPED", decision_now, None, None)?;
                            return Err("GRANT_ROW_STOPPED".to_string());
                        }
                    }
                    Some(row.row_outpoint)
                } else {
                    None
                };
                if ppe.get("issuance_txid").is_some() {
                    verify_grant_issuance_anchor(g, ppe, idx == 1, row_coin.as_ref(), chain, cfg)?;
                }
            }
        }
    }

    // Contract & framework verification
    if let Some(cid) = lp.get("contract_id").and_then(|v| v.as_str()) {
        let Some(c) = contract_env else {
            return Err("SESSION_INVALID".to_string());
        };
        verify_wire_object(c, Some("seallink-contract/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
        if object_id(c).map_err(|e| e.to_string())? != cid {
            return Err("CONTRACT_ID_MISMATCH".to_string());
        }
        if journal.check_contract_closure(cid).is_some() {
            return Err("SEAL_SPENT".to_string());
        }
        if let Some(c_seal) = c.get("seal") {
            if let Err(e) = evaluate_seal(c_seal, chain, cfg, cfg.operator_min_depth, Some(journal)) {
                if e == "SEAL_SPENT" {
                    let subj = json!({"subject_kind": "contract", "subject_id": cid});
                    journal.record_closure(subj, "SEAL_SPENT", decision_now, None, None)?;
                }
                return Err(e);
            }
        } else {
            return Err("CONTRACT_SEAL_MISSING".to_string());
        }
        let c_nb = c["window"]["not_before_height"].as_u64().unwrap_or(0);
        let c_na = c["window"]["not_after_height"].as_u64().unwrap_or(0);
        if tip_h < c_nb || tip_h >= c_na {
            return Err("GRANT_WINDOW_CLOSED".to_string());
        }
        observe_nau(c["window"].get("not_after_unix").and_then(|v| v.as_u64()))?;

        if let Some(fwid) = c.get("framework_id").and_then(|v| v.as_str()) {
            let Some(fw) = framework_env else {
                return Err("SESSION_INVALID".to_string());
            };
            verify_wire_object(fw, Some("seallink-contract/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
            if object_id(fw).map_err(|e| e.to_string())? != fwid {
                return Err("CONTRACT_ID_MISMATCH".to_string());
            }
            if journal.check_contract_closure(fwid).is_some() {
                return Err("SEAL_SPENT".to_string());
            }
            if let Some(fw_seal) = fw.get("seal") {
                if let Err(e) = evaluate_seal(fw_seal, chain, cfg, cfg.operator_min_depth, Some(journal)) {
                    if e == "SEAL_SPENT" {
                        let subj = json!({"subject_kind": "contract", "subject_id": fwid});
                        journal.record_closure(subj, "SEAL_SPENT", decision_now, None, None)?;
                    }
                    return Err(e);
                }
            } else {
                return Err("CONTRACT_SEAL_MISSING".to_string());
            }
            let fw_nb = fw["window"]["not_before_height"].as_u64().unwrap_or(0);
            let fw_na = fw["window"]["not_after_height"].as_u64().unwrap_or(0);
            if tip_h < fw_nb || tip_h >= fw_na {
                return Err("GRANT_WINDOW_CLOSED".to_string());
            }
            observe_nau(fw["window"].get("not_after_unix").and_then(|v| v.as_u64()))?;
        }

        if check_assents_if_contract {
            if let Some(assents) = contract_assents.and_then(|v| v.as_array()) {
                verify_contract_assents(
                    c,
                    assents,
                    chain,
                    cfg,
                    Some(journal),
                    None,
                    None,
                    contract_anchor_txid,
                    None,
                    origin_bundle,
                    origin_bundles_by_oid,
                )?;
            }
        }

        verify_machine_clauses_for_grant(c, disclosed_clauses, lp, &cfg.enabled_modules)?;
        verify_grant_contract_participants(c, rp)?;
        check_contract_windows(lp, c, framework_env, decision_now)?;

        let needs_config_sha = lp
            .get("capabilities")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .any(|cap| cap.get("action").and_then(|v| v.as_str()) == Some("agent/session"))
            })
            .unwrap_or(false);
        if let Some(c_cfg) = c.get("config_sha256").and_then(|v| v.as_str()) {
            let rt = executor_cfg.and_then(|e| e.get("runtime_config_sha256")).and_then(|v| v.as_str());
            if rt != Some(c_cfg) {
                return Err("CONTRACT_CONFIG_MISMATCH".to_string());
            }
        } else if needs_config_sha {
            return Err("CONTRACT_CONFIG_MISMATCH".to_string());
        }
    }

    // Executor / executor_ref binding
    if let Some(exec_cfg) = executor_cfg {
        verify_grant_executor_binding(
            root_grant,
            leaf_grant,
            &root_resolved,
            exec_cfg,
            manifests,
            chain,
            cfg,
            Some(journal),
        )?;
    } else if lp.get("executor_ref").is_some() {
        return Err("GRANT_EXECUTOR_MISMATCH".to_string());
    }

    Ok((root_recent_h, min_not_after_unix))
}

pub struct VerifyBearerSessionOpts<'a> {
    pub token: &'a str,
    pub slot_binding: &'a str,
    pub action: Option<&'a str>,
    pub target: Option<&'a str>,
    pub arguments: Option<&'a Value>,
    pub actual_message_meta: Option<&'a Value>,
    pub grant_env: Option<&'a Value>,
    pub parent_grant_env: Option<&'a Value>,
    pub contract_env: Option<&'a Value>,
    pub framework_contract_env: Option<&'a Value>,
    pub disclosed_clauses: Option<&'a Value>,
    pub executor_cfg: Option<&'a Value>,
    pub manifests: Option<&'a Value>,
    pub origin_bundle: Option<&'a Value>,
    pub origin_bundles_by_oid: Option<&'a HashMap<String, Value>>,
}

pub fn verify_bearer_session(
    chain: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    opts: &VerifyBearerSessionOpts<'_>,
) -> Result<(), String> {
    require_module(cfg, "bearer-sessions")?;

    // Validate token strictly 64 lowercase hex ASCII
    if decode_hex32(opts.token).is_none() {
        return Err("SESSION_INVALID".to_string());
    }
    let tok_hash = sha256_hex(opts.token.as_bytes());

    // Select risk_class from action metadata
    let action_str = opts.action.unwrap_or("");
    let action_meta_opt = if !action_str.is_empty() {
        lookup_action_meta(action_str, opts.executor_cfg)
    } else {
        None
    };
    let risk_class = action_meta_opt.as_ref().map(|m| m.risk_class).unwrap_or(1);

    let (tip_h, decision_now) = check_chain_observation(chain, cfg, risk_class)?;
    journal.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
    journal.check_continuity()?;

    // Constant-time lookup by SHA256(UTF8(token))
    let Some(sid) = journal.token_to_session.get(&tok_hash).cloned() else {
        return Err("SESSION_INVALID".to_string());
    };
    let Some(sess) = journal.sessions.get(&sid).cloned() else {
        return Err("SESSION_INVALID".to_string());
    };
    if sess.closed || sess.slot_binding != opts.slot_binding || decision_now >= sess.expires_at {
        return Err("SESSION_INVALID".to_string());
    }

    // Require grant_env (and parent_grant_env if delegated)
    let Some(grant_env) = opts.grant_env else {
        return Err("SESSION_INVALID".to_string());
    };
    verify_wire_object(
        grant_env,
        Some("seallink-grant/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let leaf_gid = object_id(grant_env).map_err(|e| e.to_string())?;
    if leaf_gid != sess.grant_id {
        return Err("SESSION_INVALID".to_string());
    }
    let lp = &grant_env["payload"];
    let is_delegated = lp.get("parent").is_some();
    let root_grant = if is_delegated {
        let Some(pg) = opts.parent_grant_env else {
            return Err("SESSION_INVALID".to_string());
        };
        verify_wire_object(
            pg,
            Some("seallink-grant/1"),
            &cfg.enabled_modules,
            &cfg.allowed_fido2_origins,
        )?;
        let pgid = object_id(pg).map_err(|e| e.to_string())?;
        if lp["parent"]["grant_id"].as_str() != Some(pgid.as_str()) {
            return Err("SESSION_INVALID".to_string());
        }
        pg.clone()
    } else {
        grant_env.clone()
    };

    // Re-run live backing grant verification (including contract, framework, executor_ref, seals, origin)
    let (live_recent_h, _) = verify_backing_grant_live(
        &root_grant,
        grant_env,
        sess.proof_path.as_deref(),
        opts.contract_env,
        opts.framework_contract_env,
        None,
        None,
        opts.disclosed_clauses,
        opts.manifests,
        opts.origin_bundle,
        opts.origin_bundles_by_oid,
        opts.executor_cfg,
        chain,
        cfg,
        journal,
        tip_h,
        decision_now,
        false,
    )
    .map_err(|e| match e.as_str() {
        "CHAIN_OBSERVATION_VOID"
        | "CHAIN_MISMATCH"
        | "CHAIN_UNHEALTHY"
        | "CHAIN_NODE_DISAGREEMENT"
        | "CHAIN_CLOCK_ERROR"
        | "CHAIN_TIP_STALE"
        | "JOURNAL_LOST"
        | "JOURNAL_FENCED"
        | "ACTION_UNSUPPORTED"
        | "GRANT_EXECUTOR_MISMATCH"
        | "GRANT_EXECUTOR_REF_FORBIDDEN"
        | "GRANT_TARGET_UNAUTHORIZED"
        | "SERVICE_PROVIDER_UNBOUND"
        | "MANIFEST_UNAVAILABLE"
        | "MANIFEST_MISMATCH"
        | "MANIFEST_ROLLBACK"
        | "NAME_NOT_FOUND"
        | "NAME_EXPIRED"
        | "NAME_OWNER_MISMATCH"
        | "CONTRACT_CONFIG_MISMATCH"
        | "CONTRACT_TERMS_MISMATCH" => e,
        _ => "SESSION_INVALID".to_string(),
    })?;
    if sess.root_recent_height.is_some() && live_recent_h != sess.root_recent_height {
        return Err("SESSION_INVALID".to_string());
    }

    // Mandatory (action, target, arguments) validation
    let Some(action) = opts.action else {
        return Err("SESSION_INVALID".to_string());
    };
    let Some(target) = opts.target else {
        return Err("SESSION_INVALID".to_string());
    };
    let Some(arguments) = opts.arguments else {
        return Err("SESSION_INVALID".to_string());
    };
    if !arguments.is_object() {
        return Err("SESSION_INVALID".to_string());
    }
    let Some(action_meta) = action_meta_opt else {
        return Err("INVOKE_ACTION_DENIED".to_string());
    };
    if !action_meta.allows_bearer_session {
        return Err("SESSION_INVALID".to_string());
    }
    if let Some(aspec) = REGISTRIES.actions.get(action) {
        if !aspec.args_validator.is_valid(arguments) {
            return Err("WIRE_MEMBER".to_string());
        }
    }
    let empty_exec = json!({});
    let exec_cfg = opts.executor_cfg.unwrap_or(&empty_exec);
    if let Some(exec_actions) = exec_cfg.get("actions").and_then(|v| v.as_array()) {
        if !exec_actions.iter().any(|a| a.as_str() == Some(action)) {
            return Err("INVOKE_ACTION_DENIED".to_string());
        }
    }

    // Resolve root issuer for target authority check
    let rp = &root_grant["payload"];
    let r_issuer = &rp["issuer"];
    let empty_roles = HashMap::new();
    let empty_keys = Vec::new();
    let r_opts = ResolveNameOpts {
        expected_registration: r_issuer.get("registration"),
        expected_owner_policy: r_issuer.get("owner_policy"),
        at_height: None,
        recent_block_height: sess.root_recent_height,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: true,
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let root_resolved = resolve_name(r_issuer["name"].as_str().unwrap(), chain, cfg, &r_opts)?;
    verify_target_authority(
        action,
        target,
        &action_meta,
        &root_grant,
        &root_resolved,
        None,
        exec_cfg,
        opts.manifests,
        chain,
        cfg,
        Some(journal),
    )?;

    // Match capability + where + mail/read actual_message_meta
    let leaf_caps = lp["capabilities"]
        .as_array()
        .ok_or_else(|| "INVOKE_ACTION_DENIED".to_string())?;
    let action_caps: Vec<&Value> = leaf_caps
        .iter()
        .filter(|c| c.get("action").and_then(|v| v.as_str()) == Some(action))
        .collect();
    if action_caps.is_empty() {
        return Err("INVOKE_ACTION_DENIED".to_string());
    }
    let target_caps: Vec<&Value> = action_caps
        .into_iter()
        .filter(|c| c.get("target").and_then(|v| v.as_str()) == Some(target))
        .collect();
    if target_caps.is_empty() {
        return Err("INVOKE_CONSTRAINT_FAILED".to_string());
    }
    let mut matched_cap: Option<&Value> = None;
    for cand in target_caps {
        if check_capability_where_and_profile(
            action,
            cand,
            arguments,
            opts.actual_message_meta,
            None,
            None,
            exec_cfg,
        )
        .is_ok()
        {
            matched_cap = Some(cand);
            break;
        }
    }
    let Some(cap) = matched_cap else {
        return Err("INVOKE_CONSTRAINT_FAILED".to_string());
    };

    // Required quotas MUST be present on BOTH matched capability and session.quotas!
    check_required_quotas_present(&action_meta, target, cap)?;
    for (rk, rres_tmpl, runit) in &action_meta.required_quotas {
        let exp_res = if rres_tmpl == "{target}" {
            target
        } else {
            rres_tmpl.as_str()
        };
        let found = sess.quotas.iter().any(|sq| {
            sq["kind"].as_str() == Some(rk.as_str())
                && sq["resource"].as_str() == Some(exp_res)
                && sq["unit"].as_str() == Some(runit.as_str())
        });
        if !found {
            return Err("QUOTA_EXCEEDED".to_string());
        }
    }

    // Build atomic `session-use` debits ONLY for session.quotas belonging to matched capability
    // in deterministic per-quota `session -> own -> [row]` order!
    let cap_q_map: HashMap<String, u128> = cap
        .get("quotas")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|q| {
                    let qk = quota_key(
                        q["kind"].as_str()?,
                        q["resource"].as_str()?,
                        q["unit"].as_str()?,
                        q["window"].as_str()?,
                    );
                    let m = parse_uint64_str(q["max"].as_str()?)? as u128;
                    Some((qk, m))
                })
                .collect()
        })
        .unwrap_or_default();

    let root_gid = object_id(&root_grant).map_err(|e| e.to_string())?;
    let leaf_nb = lp["not_before_height"].as_u64().unwrap();
    let root_nb = rp["not_before_height"].as_u64().unwrap();
    let child_ord = lp.get("parent").and_then(|p| p.get("ordinal")).and_then(|v| v.as_u64());
    let mut parent_row_caps: HashMap<String, u128> = HashMap::new();
    if let Some(ord) = child_ord {
        if let Ok(row) = resolve_r86_delegation_row(rp, ord, chain) {
            if let Some(tcaps) = row.template.get("capabilities").and_then(|v| v.as_array()) {
                for tc in tcaps {
                    if tc.get("action").and_then(|v| v.as_str()) == Some(action)
                        && tc.get("target").and_then(|v| v.as_str()) == Some(target)
                    {
                        if let Some(tqs) = tc.get("quotas").and_then(|v| v.as_array()) {
                            for tq in tqs {
                                let qk = quota_key(
                                    tq["kind"].as_str().unwrap_or(""),
                                    tq["resource"].as_str().unwrap_or(""),
                                    tq["unit"].as_str().unwrap_or(""),
                                    tq["window"].as_str().unwrap_or(""),
                                );
                                if let Some(m) = tq["max"].as_str().and_then(parse_uint64_str) {
                                    parent_row_caps.insert(qk, m as u128);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut debits: Vec<Value> = Vec::new();
    for sq in &sess.quotas {
        let qk = quota_key(
            sq["kind"].as_str().unwrap_or(""),
            sq["resource"].as_str().unwrap_or(""),
            sq["unit"].as_str().unwrap_or(""),
            sq["window"].as_str().unwrap_or(""),
        );
        let Some(&own_max) = cap_q_map.get(&qk) else {
            continue; // Not belonging to matched capability!
        };
        let sess_max = parse_uint64_str(sq["max"].as_str().unwrap_or(""))
            .ok_or_else(|| "QUOTA_EXCEEDED".to_string())? as u128;
        let q_kind = sq["kind"].as_str().unwrap();
        let q_res = sq["resource"].as_str().unwrap();
        let q_unit = sq["unit"].as_str().unwrap();
        let q_win = sq["window"].as_str().unwrap();

        if q_win.starts_with("seconds:") {
            if let Some(&wm) = journal.quota_watermarks.get(&qk) {
                if decision_now < wm {
                    return Err("QUOTA_CLOCK_REGRESSION".to_string());
                }
            }
        }
        let debit = compute_quota_reserve(q_kind, q_unit, action, arguments)?;

        // 1. session account
        let s_bucket = compute_bucket_id(q_win, leaf_nb, tip_h, decision_now)?;
        let s_scope = format!("session:{}", sid);
        let cur_s = *journal
            .quotas_used
            .get(&(s_scope, qk.clone(), s_bucket.clone()))
            .unwrap_or(&0);
        if cur_s.checked_add(debit).map(|v| v > sess_max).unwrap_or(true) {
            return Err("QUOTA_EXCEEDED".to_string());
        }
        debits.push(json!({
            "account": "session",
            "grant_id": sid,
            "quota_kind": q_kind,
            "resource": q_res,
            "unit": q_unit,
            "window": q_win,
            "bucket_id": s_bucket,
            "amount": debit.to_string(),
        }));

        // 2. own account
        let own_bucket = compute_bucket_id(q_win, leaf_nb, tip_h, decision_now)?;
        let own_scope = format!("own:{}", leaf_gid);
        let cur_own = *journal
            .quotas_used
            .get(&(own_scope, qk.clone(), own_bucket.clone()))
            .unwrap_or(&0);
        if cur_own.checked_add(debit).map(|v| v > own_max).unwrap_or(true) {
            return Err("QUOTA_EXCEEDED".to_string());
        }
        debits.push(json!({
            "account": "own",
            "grant_id": leaf_gid,
            "quota_kind": q_kind,
            "resource": q_res,
            "unit": q_unit,
            "window": q_win,
            "bucket_id": own_bucket,
            "amount": debit.to_string(),
        }));

        // 3. row account (if delegated & parent template has matching quota)
        if let (Some(ord), Some(&row_max)) = (child_ord, parent_row_caps.get(&qk)) {
            let row_bucket = compute_bucket_id(q_win, root_nb, tip_h, decision_now)?;
            let row_scope = format!("row:{}:{}", root_gid, ord);
            let cur_row = *journal
                .quotas_used
                .get(&(row_scope, qk.clone(), row_bucket.clone()))
                .unwrap_or(&0);
            if cur_row.checked_add(debit).map(|v| v > row_max).unwrap_or(true) {
                return Err("QUOTA_EXCEEDED".to_string());
            }
            debits.push(json!({
                "account": "row",
                "grant_id": root_gid,
                "row_ordinal": ord,
                "quota_kind": q_kind,
                "resource": q_res,
                "unit": q_unit,
                "window": q_win,
                "bucket_id": row_bucket,
                "amount": debit.to_string(),
            }));
        }
    }

    journal.append(
        "session-use",
        json!({
            "session_id": sid,
            "grant_id": leaf_gid,
            "action": action,
            "recorded_at": decision_now,
            "debits": debits,
        }),
    )?;

    Ok(())
}

// ============================================================================
// 2. Optional Module: `service-migration` (SPEC-07 §2)
// ============================================================================

const FORBIDDEN_MIGRATION_MEDIA_TYPES: &[&str] = &[
    "application/x-pem-file",
    "application/pkcs8",
    "application/x-pkcs12",
    "application/x-x509-key",
    "application/vnd.seallink.secret",
];

const FORBIDDEN_MIGRATION_PREFIXES: &[&str] = &[
    ".seallink/",
    "seallink-secrets/",
    "secrets/",
    "keys/",
];

const FORBIDDEN_MIGRATION_EXTS: &[&str] = &[
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".seed",
    ".mnemonic",
    ".env",
];

fn check_migration_item_safe(item: &Value) -> Result<(), String> {
    let path = item["path"]
        .as_str()
        .ok_or_else(|| "SERVICE_MIGRATION_INVALID".to_string())?;
    let mtype = item["media_type"]
        .as_str()
        .ok_or_else(|| "SERVICE_MIGRATION_INVALID".to_string())?;
    let path_lower = path.to_ascii_lowercase();
    let mtype_lower = mtype.to_ascii_lowercase();

    if FORBIDDEN_MIGRATION_MEDIA_TYPES.contains(&mtype_lower.as_str()) {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }
    let norm_path = path_lower.trim_start_matches('/');
    for pfx in FORBIDDEN_MIGRATION_PREFIXES {
        if norm_path.starts_with(pfx) {
            return Err("SERVICE_MIGRATION_INVALID".to_string());
        }
    }
    for ext in FORBIDDEN_MIGRATION_EXTS {
        if path_lower.ends_with(ext) {
            return Err("SERVICE_MIGRATION_INVALID".to_string());
        }
    }
    // Also reject basename == ".env"
    if let Some(base) = norm_path.rsplit('/').next() {
        if base == ".env" {
            return Err("SERVICE_MIGRATION_INVALID".to_string());
        }
    }
    Ok(())
}

pub struct VerifyMigrationOpts<'a> {
    pub mode: &'a str, // "stage" | "activate"
    pub local_executor_pin: Option<&'a Value>,
    pub holder_assent: Option<&'a Value>,
    pub dest_accept_stmt: Option<&'a Value>,
    pub manifests: &'a Value,
    pub origin_bundle: Option<&'a Value>,
    pub origin_bundles_by_oid: Option<&'a HashMap<String, Value>>,
}

pub fn verify_migration(
    migration: &Value,
    export_bundle: &Value,
    chain: Option<&Value>,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    opts: &VerifyMigrationOpts<'_>,
) -> Result<(), String> {
    require_module(cfg, "service-migration")?;
    if opts.mode != "stage" && opts.mode != "activate" {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }
    verify_wire_object(
        migration,
        Some("seallink-migration/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;

    let Some(chain) = chain else {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    };
    let (tip_h, decision_now) = check_chain_observation(chain, cfg, 1)?;

    let mp = &migration["payload"];
    if mp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || mp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    // Check local_executor_pin FIRST in activate (mandatory), or if supplied in stage!
    let dest_exec = &mp["dest_executor"];
    if opts.mode == "activate" {
        let Some(lpin) = opts.local_executor_pin else {
            return Err("GRANT_EXECUTOR_MISMATCH".to_string());
        };
        if !name_pin_eq(lpin, dest_exec) {
            return Err("GRANT_EXECUTOR_MISMATCH".to_string());
        }
    } else if let Some(lpin) = opts.local_executor_pin {
        if !name_pin_eq(lpin, dest_exec) {
            return Err("GRANT_EXECUTOR_MISMATCH".to_string());
        }
    }

    // Validate export_bundle strictly against closed MigrationExportBundle schema
    if !REGISTRIES.migration_export_bundle_validator.is_valid(export_bundle) {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }

    let mig_id = mp["migration_id"].as_str().unwrap();
    let holder = &mp["holder"];
    let holder_name = holder["name"].as_str().unwrap();
    let svc_type = mp["service_type"].as_str().unwrap();
    let src_exec = &mp["source_executor"];

    // Source journal coordinates match
    if export_bundle["source_journal_pos"].as_u64() != mp["journal_pos"].as_u64()
        || export_bundle["source_journal_commitment"].as_str() != mp["journal_commitment"].as_str()
    {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }

    // Validate canonical MigrationInventory & allowlist (zero execution secrets!)
    let inv = &export_bundle["inventory"];
    if inv["migration_id"].as_str() != Some(mig_id)
        || inv["holder_name"].as_str() != Some(holder_name)
        || inv["service_type"].as_str() != Some(svc_type)
    {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }
    let inv_jcs = jcs_encode(inv).map_err(|_| "SERVICE_MIGRATION_INVALID".to_string())?;
    let inv_sha = sha256_hex(inv_jcs.as_bytes());
    if mp["inventory_sha256"].as_str() != Some(inv_sha.as_str()) {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }
    if let Some(items) = inv["items"].as_array() {
        for it in items {
            check_migration_item_safe(it)?;
        }
    }

    // Resolve source_executor on chain & verify migration signature against source_executor.manifest.service.receipt_key!
    let src_name = src_exec["name"].as_str().unwrap();
    let empty_roles = HashMap::new();
    let empty_keys = Vec::new();
    let s_opts = ResolveNameOpts {
        expected_registration: src_exec.get("registration"),
        expected_owner_policy: src_exec.get("owner_policy"),
        at_height: None,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: true,
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let src_resolved = resolve_name(src_name, chain, cfg, &s_opts)?;
    let src_manifest = resolve_manifest(&src_resolved, Some(opts.manifests), None, chain, cfg, None)?;
    let Some(src_rk) = src_manifest
        .get("service")
        .and_then(|s| s.get("receipt_key"))
        .and_then(|v| v.as_str())
    else {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    };
    let src_exp_pol = json!({"m": 1, "pks": [src_rk]});
    let sigs = &migration["signatures"];
    if !canonical_eq(&sigs["policy"], &src_exp_pol) {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let m_dig = signing_digest(migration).map_err(|_| "WIRE_SIGNATURE".to_string())?;
    verify_bip340_signature_set(sigs, &m_dig).map_err(|e| e.to_string())?;

    // Stage mode ends here with ZERO journal writes!
    if opts.mode == "stage" {
        return Ok(());
    }

    // ---- ACTIVATE MODE (ALL 4 mandatory proofs + journal migration-applied) ----
    journal.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
    journal.check_continuity()?;
    if journal.applied_migrations.contains(mig_id) {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }

    // Proof (a): Signed migration-fence statement & confirmed on-chain spend of EVERY predecessor_grant_seals[]
    let Some(fence_stmt) = export_bundle.get("fencing_statement") else {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    };
    let f_opts = VerifyStatementOpts {
        expected_policy: Some(&src_exp_pol),
        manifests: Some(opts.manifests),
        ..Default::default()
    };
    verify_statement(fence_stmt, chain, cfg, Some(journal), &f_opts)
        .map_err(|_| "SERVICE_MIGRATION_INVALID".to_string())?;
    let fp = &fence_stmt["payload"];
    let fsubj = &fp["subject"];
    if fp["statement_kind"].as_str() != Some("migration-fence")
        || !name_pin_eq(&fp["issuer"], src_exec)
        || fsubj["migration_id"].as_str() != Some(mig_id)
        || !name_pin_eq(&fsubj["holder"], holder)
        || !name_pin_eq(&fsubj["dest_executor"], dest_exec)
        || fsubj["source_journal_pos"].as_u64() != mp["journal_pos"].as_u64()
        || fsubj["source_journal_commitment"].as_str() != mp["journal_commitment"].as_str()
        || fsubj["inventory_sha256"].as_str() != Some(inv_sha.as_str())
    {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }
    // Check every predecessor_grant_seals[] is CONFIRMED spent at >= operator_min_depth with matching script_policy!
    let pred_seals = fsubj
        .get("predecessor_grant_seals")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "SERVICE_MIGRATION_INVALID".to_string())?;
    for seal in pred_seals {
        let stxid = seal["txid"]
            .as_str()
            .ok_or_else(|| "SERVICE_MIGRATION_INVALID".to_string())?;
        let svout = seal["vout"]
            .as_u64()
            .ok_or_else(|| "SERVICE_MIGRATION_INVALID".to_string())?;
        let comp = compile_script_policy(&seal["script_policy"])
            .map_err(|_| "SERVICE_MIGRATION_INVALID".to_string())?;
        let exp_spk = hex::encode(&comp.script_pubkey);
        let seal_tx = chain
            .get("txs")
            .and_then(|m| m.get(stxid))
            .ok_or_else(|| "SERVICE_MIGRATION_INVALID".to_string())?;
        let seal_out = seal_tx
            .get("outputs")
            .and_then(|o| o.get(&svout.to_string()))
            .ok_or_else(|| "SERVICE_MIGRATION_INVALID".to_string())?;
        if seal_out.get("script_pubkey_hex").and_then(|v| v.as_str()) != Some(exp_spk.as_str()) {
            return Err("SERVICE_MIGRATION_INVALID".to_string());
        }
        // Find confirmed spending tx at depth >= operator_min_depth (mempool-only MUST refuse!)
        let mut confirmed_spend_h: Option<u64> = None;
        if let Some(sp_id) = seal_out.get("spent_by_txid").and_then(|v| v.as_str()) {
            if let Some(sp_tx) = chain.get("txs").and_then(|m| m.get(sp_id)) {
                confirmed_spend_h = tx_confirmed_height(sp_tx, chain);
            }
        }
        if confirmed_spend_h.is_none() {
            if let Some(txs) = chain.get("txs").and_then(|v| v.as_object()) {
                for (_, tx) in txs {
                    if tx_spends_outpoint(tx, stxid, svout) {
                        if let Some(ch) = tx_confirmed_height(tx, chain) {
                            confirmed_spend_h = Some(ch);
                            break;
                        }
                    }
                }
            }
        }
        let Some(sh) = confirmed_spend_h else {
            return Err("SERVICE_MIGRATION_INVALID".to_string());
        };
        if tip_h.saturating_sub(sh) + 1 < cfg.operator_min_depth {
            return Err("SERVICE_MIGRATION_INVALID".to_string());
        }
    }

    // Proof (b): Resolve holder + exact origin binding + holder_assent
    let h_opts = ResolveNameOpts {
        expected_registration: holder.get("registration"),
        expected_owner_policy: holder.get("owner_policy"),
        at_height: None,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: opts.origin_bundle.is_some()
            || opts.origin_bundles_by_oid.is_some(),
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let holder_resolved = resolve_name(holder_name, chain, cfg, &h_opts)?;
    // If an explicit origin_bundle was supplied, verify it ALWAYS matches holder!
    let holder_orig_st = if let Some(ob) = opts.origin_bundle {
        let st = verify_origin_and_status(ob, chain, cfg, &OriginStatusOpts::default(), Some(journal))?;
        if let Some(ref det_oid) = holder_resolved.detected_origin_id {
            if st.origin_id != *det_oid {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
        }
        if st.active_name != holder_resolved.name
            || st.active_registration != holder_resolved.registration
            || !canonical_eq(&st.effective_owner_policy, &holder["owner_policy"])
        {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
        Some(st)
    } else {
        check_origin_for_resolved_name(
            &holder_resolved,
            None,
            opts.origin_bundles_by_oid,
            false,
            false,
            None,
            chain,
            cfg,
            Some(journal),
        )?
    };

    let Some(h_assent) = opts
        .holder_assent
        .or_else(|| export_bundle.get("holder_assent"))
    else {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    };
    verify_wire_object(
        h_assent,
        Some("seallink-assent/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )
    .map_err(|_| "SERVICE_MIGRATION_INVALID".to_string())?;
    let hap = &h_assent["payload"];
    let mig_obj_id = object_id(migration).map_err(|e| e.to_string())?;
    if hap["target_type"].as_str() != Some("seallink-migration/1")
        || hap["target_id"].as_str() != Some(mig_obj_id.as_str())
        || hap["party_name"].as_str() != Some(holder_name)
    {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }
    let a_iat = hap["issued_at"].as_u64().unwrap();
    let a_exp = hap["expires_at"].as_u64().unwrap();
    if a_iat > decision_now
        || decision_now >= a_exp
        || a_exp.saturating_sub(a_iat) > 259_200
        || decision_now.saturating_sub(a_iat) > 259_200
    {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }

    let is_ward = holder_orig_st
        .as_ref()
        .map(|st| st.capacity == "ward")
        .unwrap_or(false);
    if is_ward {
        let st = holder_orig_st.as_ref().unwrap();
        verify_guardian_approvals(
            h_assent,
            st,
            chain,
            cfg,
            None,
            Some(decision_now),
            None,
            Some(journal),
        )?;
    } else {
        if h_assent.get("guardian_approvals").is_some() {
            return Err("SERVICE_MIGRATION_INVALID".to_string());
        }
        let asigs = &h_assent["signatures"];
        let (h_gpol, p_hash) = resolve_role_policy(
            &holder_resolved,
            "grant",
            Some(&asigs["policy"]),
            None,
            chain,
            Some(journal),
        )
        .map_err(|e| {
            if e == "CRED_ISSUER_CLOSED" || e == "NAME_ROLE_CHANGED" {
                e
            } else {
                "SERVICE_MIGRATION_INVALID".to_string()
            }
        })?;
        check_0x0b_breaks(
            &holder_resolved,
            tip_h,
            "grant",
            &h_gpol,
            &p_hash,
            &cfg.pinned_genesis,
            Some(journal),
            chain,
        )?;
        if !canonical_eq(&asigs["policy"], &h_gpol) {
            return Err("SERVICE_MIGRATION_INVALID".to_string());
        }
        let adig = signing_digest(h_assent).map_err(|_| "SERVICE_MIGRATION_INVALID".to_string())?;
        verify_bip340_signature_set(asigs, &adig)
            .map_err(|_| "SERVICE_MIGRATION_INVALID".to_string())?;
    }

    // Proof (c): Holder's confirmed manifest pins dest_executor exact NamePin for service_type
    let holder_manifest = resolve_manifest(
        &holder_resolved,
        Some(opts.manifests),
        None,
        chain,
        cfg,
        Some(journal),
    )?;
    let pinned_dest = holder_manifest
        .get("providers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter().any(|p| {
                p.get("service_type").and_then(|v| v.as_str()) == Some(svc_type)
                    && p.get("provider")
                        .map(|pp| name_pin_eq(pp, dest_exec))
                        .unwrap_or(false)
            })
        })
        .unwrap_or(false);
    if !pinned_dest {
        return Err("SERVICE_PROVIDER_UNBOUND".to_string());
    }

    // Proof (d): Destination acceptance statement (`migration-accept`, issuer == dest_executor exact NamePin)
    let Some(dest_acc) = opts
        .dest_accept_stmt
        .or_else(|| export_bundle.get("dest_accept_stmt"))
    else {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    };
    let d_opts = VerifyStatementOpts {
        manifests: Some(opts.manifests),
        ..Default::default()
    };
    verify_statement(dest_acc, chain, cfg, Some(journal), &d_opts)
        .map_err(|_| "SERVICE_MIGRATION_INVALID".to_string())?;
    let dap = &dest_acc["payload"];
    let dsubj = &dap["subject"];
    if dap["statement_kind"].as_str() != Some("migration-accept")
        || !name_pin_eq(&dap["issuer"], dest_exec)
        || dsubj["migration_id"].as_str() != Some(mig_id)
        || !name_pin_eq(&dsubj["holder"], holder)
        || !name_pin_eq(&dsubj["source_executor"], src_exec)
        || dsubj["inventory_sha256"].as_str() != Some(inv_sha.as_str())
    {
        return Err("SERVICE_MIGRATION_INVALID".to_string());
    }

    // All 4 proofs passed! Append ONE `migration-applied` entry to journal!
    journal.append(
        "migration-applied",
        json!({
            "migration_id": mig_id,
            "holder_name": holder_name,
            "source_name": src_name,
            "inventory_sha256": inv_sha,
            "recorded_at": decision_now,
        }),
    )?;

    Ok(())
}

// ============================================================================
// 3. Optional Module: `federated-screening` (SPEC-07 §3)
// ============================================================================

pub fn verify_federation_disclosure(
    grant: &Value,
    policy: &Value,
    peer_ctx: &Value,
    chain: Option<&Value>,
    cfg: &VerifierConfig,
    journal: Option<&mut FencedJournal>,
) -> Result<(), String> {
    require_module(cfg, "federated-screening")?;
    verify_wire_object(
        grant,
        Some("seallink-grant/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let gp = &grant["payload"];
    if gp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || gp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }
    let Some(chain) = chain else {
        return Err("FEDERATION_POLICY_DENIED".to_string());
    };
    let Some(journal) = journal else {
        return Err("FEDERATION_POLICY_DENIED".to_string());
    };

    let (tip_h, decision_now) = check_chain_observation(chain, cfg, 1)?;
    journal.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
    journal.check_continuity()?;

    // Require concrete executor (forbid executor_ref)
    let Some(exec_obj) = gp.get("executor") else {
        return Err("FEDERATION_POLICY_DENIED".to_string());
    };
    if let Some(loc_exec) = policy.get("local_executor") {
        if let Some(s) = loc_exec.as_str() {
            if exec_obj["name"].as_str() != Some(s) {
                return Err("GRANT_EXECUTOR_MISMATCH".to_string());
            }
        } else if let Some(obj) = loc_exec.as_object() {
            if obj.get("name") != exec_obj.get("name")
                || (obj.get("key").is_some() && obj.get("key") != exec_obj.get("key"))
            {
                return Err("GRANT_EXECUTOR_MISMATCH".to_string());
            }
        }
    }

    let grant_id = object_id(grant).map_err(|e| e.to_string())?;
    if journal.check_grant_closure(&grant_id).is_some() {
        return Err("GRANT_CLOSED".to_string());
    }

    // Mandatory revocation.mode == "seal" forbidding single_use
    let rev = &gp["revocation"];
    if rev["mode"].as_str() != Some("seal") || rev["kind"].as_str() == Some("single_use") {
        return Err("FEDERATION_POLICY_DENIED".to_string());
    }
    let seal = &rev["seal"];
    if journal.is_seal_closed(
        seal["txid"].as_str().unwrap_or(""),
        seal["vout"].as_u64().unwrap_or(0),
    ) {
        return Err("SEAL_SPENT".to_string());
    }

    // Mandatory recent_block
    let root_recent_h = resolve_recent_block_height(gp, chain)?;

    // Root issuer identity, role continuity, 0x0b break, and origin/ward verification
    let issuer = gp
        .get("issuer")
        .ok_or_else(|| "FEDERATION_POLICY_DENIED".to_string())?;
    let issuer_name = issuer["name"].as_str().unwrap();
    let origin_bundle = peer_ctx.get("origin_bundle");

    let mut disc_roles = HashMap::new();
    if let Some(irp) = issuer.get("role_policy") {
        disc_roles.insert("grant".to_string(), irp.clone());
    }
    let empty_keys = Vec::new();
    let r_opts = ResolveNameOpts {
        expected_registration: issuer.get("registration"),
        expected_owner_policy: issuer.get("owner_policy"),
        at_height: None,
        recent_block_height: Some(root_recent_h),
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: origin_bundle.is_some(),
        disclosed_role_policies: &disc_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let resolved = resolve_name(issuer_name, chain, cfg, &r_opts)?;

    let phase = peer_ctx
        .get("phase")
        .and_then(|v| v.as_str())
        .unwrap_or("screening");

    let is_ward_grant = grant.get("guardian_approvals").is_some() || gp.get("guardian_context").is_some();
    if is_ward_grant {
        if phase == "pii_disclosure" {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
        }
        let gctx = gp
            .get("guardian_context")
            .ok_or_else(|| "WARD_AUTONOMOUS_FORBIDDEN".to_string())?;
        let oid = gctx["origin_id"]
            .as_str()
            .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
        let Some(ob) = find_origin_bundle_for_oid(oid, origin_bundle, None) else {
            return Err("ORIGIN_UNVERIFIED".to_string());
        };
        let st = verify_origin_and_status(ob, chain, cfg, &OriginStatusOpts::default(), Some(journal))?;
        if st.active_name != resolved.name || st.active_registration != resolved.registration {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
        verify_guardian_approvals(
            grant,
            &st,
            chain,
            cfg,
            None,
            Some(decision_now),
            Some(root_recent_h),
            Some(journal),
        )?;
    } else {
        if let Some(ob) = origin_bundle {
            let st = verify_origin_and_status(ob, chain, cfg, &OriginStatusOpts::default(), Some(journal))?;
            if let Some(ref det_oid) = resolved.detected_origin_id {
                if st.origin_id != *det_oid {
                    return Err("ORIGIN_UNVERIFIED".to_string());
                }
            }
            if st.active_name != resolved.name || st.active_registration != resolved.registration {
                return Err("ORIGIN_BINDING_INVALID".to_string());
            }
            if st.capacity == "ward" {
                return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
            }
        } else {
            check_origin_for_resolved_name(
                &resolved,
                None,
                None,
                true, // forbid_ward = true!
                false,
                None,
                chain,
                cfg,
                Some(journal),
            )?;
        }
        let presented_rp = issuer
            .get("role_policy")
            .ok_or_else(|| "WARD_AUTONOMOUS_FORBIDDEN".to_string())?;
        let pres_jcs = jcs_encode(presented_rp).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        let pres_hash = sha256_hex(pres_jcs.as_bytes());
        // Check 0x0b break on presented role policy BEFORE role-rotation check (SL-CONT-009 M-8)!
        journal.check_role_closure(
            &resolved.name,
            &resolved.reg_txid,
            resolved.reg_vout,
            "grant",
            &pres_hash,
            Some(tip_h),
            Some(root_recent_h),
        )?;
        check_0x0b_breaks(
            &resolved,
            tip_h,
            "grant",
            presented_rp,
            &pres_hash,
            &cfg.pinned_genesis,
            Some(journal),
            chain,
        )?;
        let (grant_pol, p_hash) = resolve_role_policy(
            &resolved,
            "grant",
            Some(presented_rp),
            Some(root_recent_h),
            chain,
            Some(journal),
        )?;
        journal.check_role_closure(
            &resolved.name,
            &resolved.reg_txid,
            resolved.reg_vout,
            "grant",
            &p_hash,
            Some(tip_h),
            Some(root_recent_h),
        )?;
        check_0x0b_breaks(
            &resolved,
            tip_h,
            "grant",
            &grant_pol,
            &p_hash,
            &cfg.pinned_genesis,
            Some(journal),
            chain,
        )?;
        let sigs = grant
            .get("signatures")
            .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        if !canonical_eq(&sigs["policy"], &grant_pol) {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let dig = signing_digest(grant).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        verify_bip340_signature_set(sigs, &dig).map_err(|e| e.to_string())?;
    }

    // Height & calendar window + issuer expiry bound
    let nb = gp["not_before_height"].as_u64().unwrap();
    let na = gp["not_after_height"].as_u64().unwrap();
    if tip_h < nb || tip_h >= na || na > resolved.expires_at_height {
        return Err("GRANT_WINDOW_CLOSED".to_string());
    }
    if let Some(nau) = gp.get("not_after_unix").and_then(|v| v.as_u64()) {
        if decision_now >= nau {
            return Err("GRANT_WINDOW_CLOSED".to_string());
        }
    }

    // MANDATORY active-chain 0x01/0x02 anchor + Witness W + linkage via peer_ctx.issuance_txid
    let Some(itxid) = peer_ctx.get("issuance_txid").and_then(|v| v.as_str()) else {
        return Err("CHAIN_FRAME_INVALID".to_string());
    };
    let mut ppe = json!({"grant_id": grant_id, "issuance_txid": itxid});
    if let Some(bp) = peer_ctx.get("batch_proof") {
        ppe["batch_proof"] = bp.clone();
    }
    verify_grant_issuance_anchor(grant, &ppe, false, None, chain, cfg).map_err(|e| {
        if e == "CHAIN_RECENCY_INVALID" {
            "CHAIN_FRAME_INVALID".to_string()
        } else {
            e
        }
    })?;

    // Live revocation seal
    let req_depth = gp
        .get("min_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(cfg.operator_min_depth);
    if let Err(e) = evaluate_seal(seal, chain, cfg, req_depth, Some(journal)) {
        if e == "SEAL_SPENT" {
            let subj = json!({"subject_kind": "grant", "subject_id": grant_id});
            journal.record_closure(subj, "SEAL_SPENT", decision_now, None, None)?;
        }
        return Err(e);
    }

    // Full contract_id / framework_id verification if present on grant
    if let Some(cid) = gp.get("contract_id").and_then(|v| v.as_str()) {
        let Some(c) = peer_ctx.get("contract") else {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        };
        verify_wire_object(c, Some("seallink-contract/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
        if object_id(c).map_err(|e| e.to_string())? != cid {
            return Err("CONTRACT_ID_MISMATCH".to_string());
        }
        if journal.check_contract_closure(cid).is_some() {
            return Err("SEAL_SPENT".to_string());
        }
        if let Some(c_seal) = c.get("seal") {
            if let Err(e) = evaluate_seal(c_seal, chain, cfg, cfg.operator_min_depth, Some(journal)) {
                if e == "SEAL_SPENT" {
                    let subj = json!({"subject_kind": "contract", "subject_id": cid});
                    journal.record_closure(subj, "SEAL_SPENT", decision_now, None, None)?;
                }
                return Err(e);
            }
        } else {
            return Err("CONTRACT_SEAL_MISSING".to_string());
        }
        let c_nb = c["window"]["not_before_height"].as_u64().unwrap_or(0);
        let c_na = c["window"]["not_after_height"].as_u64().unwrap_or(0);
        if tip_h < c_nb || tip_h >= c_na {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        }
        if let Some(c_nau) = c["window"].get("not_after_unix").and_then(|v| v.as_u64()) {
            if decision_now >= c_nau {
                return Err("FEDERATION_POLICY_DENIED".to_string());
            }
        }
        let fw_opt = if let Some(fwid) = c.get("framework_id").and_then(|v| v.as_str()) {
            let Some(fw) = peer_ctx.get("framework_contract") else {
                return Err("FEDERATION_POLICY_DENIED".to_string());
            };
            verify_wire_object(fw, Some("seallink-contract/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
            if object_id(fw).map_err(|e| e.to_string())? != fwid {
                return Err("CONTRACT_ID_MISMATCH".to_string());
            }
            if journal.check_contract_closure(fwid).is_some() {
                return Err("SEAL_SPENT".to_string());
            }
            if let Some(fw_seal) = fw.get("seal") {
                if let Err(e) = evaluate_seal(fw_seal, chain, cfg, cfg.operator_min_depth, Some(journal)) {
                    if e == "SEAL_SPENT" {
                        let subj = json!({"subject_kind": "contract", "subject_id": fwid});
                        journal.record_closure(subj, "SEAL_SPENT", decision_now, None, None)?;
                    }
                    return Err(e);
                }
            } else {
                return Err("CONTRACT_SEAL_MISSING".to_string());
            }
            let fw_nb = fw["window"]["not_before_height"].as_u64().unwrap_or(0);
            let fw_na = fw["window"]["not_after_height"].as_u64().unwrap_or(0);
            if tip_h < fw_nb || tip_h >= fw_na {
                return Err("FEDERATION_POLICY_DENIED".to_string());
            }
            if let Some(fw_nau) = fw["window"].get("not_after_unix").and_then(|v| v.as_u64()) {
                if decision_now >= fw_nau {
                    return Err("FEDERATION_POLICY_DENIED".to_string());
                }
            }
            Some(fw)
        } else {
            None
        };
        verify_machine_clauses_for_grant(
            c,
            peer_ctx.get("disclosed_clauses"),
            gp,
            &cfg.enabled_modules,
        )?;
        verify_grant_contract_participants(c, gp)?;
        check_contract_windows(gp, c, fw_opt, decision_now)?;
    }

    // Phase-specific checks
    if phase == "screening" {
        let peer_id = peer_ctx.get("peer_id").and_then(|v| v.as_str());
        // Check peer_id against policy.trusted_peers / allowed_peers / peer_policies
        let peer_allowed = |pid: &str| -> bool {
            if let Some(tp) = policy.get("trusted_peers").and_then(|v| v.as_array()) {
                return tp.iter().any(|x| x.as_str() == Some(pid));
            }
            if let Some(ap) = policy.get("allowed_peers").and_then(|v| v.as_array()) {
                return ap.iter().any(|x| x.as_str() == Some(pid));
            }
            if let Some(pp) = policy.get("peer_policies").and_then(|v| v.as_object()) {
                return pp.contains_key(pid);
            }
            true
        };
        if let Some(pid) = peer_id {
            if !peer_allowed(pid) {
                return Err("FEDERATION_POLICY_DENIED".to_string());
            }
            if gp["recipient"]["mode"].as_str() == Some("name") {
                let rname = gp["recipient"]
                    .get("name")
                    .or_else(|| gp["recipient"].get("name_pin").and_then(|x| x.get("name")))
                    .and_then(|v| v.as_str());
                if rname != Some(pid) {
                    return Err("FEDERATION_POLICY_DENIED".to_string());
                }
            }
        } else if policy.get("trusted_peers").is_some()
            || policy.get("allowed_peers").is_some()
            || policy.get("peer_policies").is_some()
        {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        }

        if let Some(min_tier) = policy.get("peer_min_tier").and_then(|v| v.as_u64()) {
            let ptier = peer_ctx.get("peer_tier").and_then(|v| v.as_u64()).unwrap_or(0);
            if ptier < min_tier {
                return Err("FEDERATION_POLICY_DENIED".to_string());
            }
        }

        // Zero external mutation tools & explicit per-peer quotas required!
        let caps = gp["capabilities"]
            .as_array()
            .ok_or_else(|| "FEDERATION_POLICY_DENIED".to_string())?;
        let mut has_quota = false;
        let max_cap = policy
            .get("max_screening_cap")
            .and_then(|v| v.as_u64().map(|n| n as u128).or_else(|| v.as_str().and_then(parse_uint64_str).map(|n| n as u128)));
        for c in caps {
            let act = c["action"].as_str().unwrap_or("");
            if let Some(meta) = lookup_action_meta(act, None) {
                if meta.external_mutation {
                    return Err("FEDERATION_POLICY_DENIED".to_string());
                }
            }
            if let Some(qs) = c.get("quotas").and_then(|v| v.as_array()) {
                if !qs.is_empty() {
                    has_quota = true;
                    if let Some(mc) = max_cap {
                        for q in qs {
                            if let Some(qm) = q["max"].as_str().and_then(parse_uint64_str) {
                                if (qm as u128) > mc {
                                    return Err("FEDERATION_POLICY_DENIED".to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        if !has_quota {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        }
        Ok(())
    } else if phase == "pii_disclosure" {
        // Recipient MUST be mode == "name"
        if gp["recipient"]["mode"].as_str() != Some("name") {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        }
        let rec_name = gp["recipient"]
            .get("name")
            .or_else(|| gp["recipient"].get("name_pin").and_then(|x| x.get("name")))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "FEDERATION_POLICY_DENIED".to_string())?;

        // Check trusted_peers if configured
        if let Some(tp) = policy.get("trusted_peers").and_then(|v| v.as_array()) {
            if !tp.iter().any(|x| x.as_str() == Some(rec_name)) {
                return Err("FEDERATION_POLICY_DENIED".to_string());
            }
        }
        if let Some(ap) = policy.get("allowed_peers").and_then(|v| v.as_array()) {
            if !ap.iter().any(|x| x.as_str() == Some(rec_name)) {
                return Err("FEDERATION_POLICY_DENIED".to_string());
            }
        }

        // Contour A strict single-hop direct routing!
        let hops = peer_ctx
            .get("route_hops")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "FEDERATION_POLICY_DENIED".to_string())?;
        if hops.len() != 1 {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        }
        let hop0 = &hops[0];
        let hop_actor = hop0
            .as_str()
            .or_else(|| hop0.get("actor").and_then(|v| v.as_str()))
            .unwrap_or("");
        let hop_role = hop0.get("role").and_then(|v| v.as_str()).unwrap_or("");
        if hop_actor != rec_name
            || matches!(hop_role, "screening_agent" | "hub" | "relay")
        {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        }

        // Mandatory fields_sha256
        let Some(fsha) = peer_ctx.get("fields_sha256").and_then(|v| v.as_str()) else {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        };

        // Explicit single-use L2 approval_command (`approve-pii-disclosure`)
        let Some(cmd) = peer_ctx.get("approval_command") else {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        };
        verify_wire_object(
            cmd,
            Some("seallink-owner-command/1"),
            &cfg.enabled_modules,
            &cfg.allowed_fido2_origins,
        )?;
        let cp = &cmd["payload"];
        let cargs = &cp["arguments"];
        if cp["command"].as_str() != Some("approve-pii-disclosure")
            || cp["level"].as_u64() != Some(2)
            || cp["owner"].as_str() != Some(issuer_name)
        {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        }
        if cargs["grant_id"].as_str() != Some(grant_id.as_str())
            || cargs["recipient_name"].as_str() != Some(rec_name)
            || cargs["fields_sha256"].as_str() != Some(fsha)
            || cargs["route_mode"].as_str() != Some("direct")
        {
            return Err("FEDERATION_POLICY_DENIED".to_string());
        }

        // Verify approval_command via verify_owner_command (preserving DEVICE_UNAUTHORIZED, MANIFEST_UNAVAILABLE, WIRE_SIGNATURE, INVOKE_REPLAY!)
        let Some(dp) = peer_ctx.get("device_proof") else {
            return Err("DEVICE_UNAUTHORIZED".to_string());
        };
        let cmd_opts = VerifyOwnerCommandOpts {
            is_foreign_service: false,
            expected_target_executor: exec_obj["name"].as_str(),
            device_proof: dp,
            owner_manifest: peer_ctx.get("owner_manifest"),
            manifests: peer_ctx.get("manifests"),
            origin_bundle,
            persist_nonce: true, // Durably record owner-command nonce in FencedJournal!
        };
        verify_owner_command(cmd, chain, cfg, Some(journal), &cmd_opts)?;
        Ok(())
    } else {
        Err("FEDERATION_POLICY_DENIED".to_string())
    }
}

// ============================================================================
// 4. Optional Module: `artifact-notarization` (`verify_artifact_ticket`) (PROFILE-artifact-v1 §2)
// ============================================================================

pub fn verify_artifact_ticket(
    ticket: &Value,
    policy: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    origin_bundles_by_oid: Option<&HashMap<String, Value>>,
    provisional_revocations: Option<&[Value]>,
) -> Result<(), String> {
    require_module(cfg, "artifact-notarization")?;
    // 1. Validate GatekeeperPolicy & ArtifactTicket wire format
    if !REGISTRIES.gatekeeper_policy_validator.is_valid(policy) {
        return Err("WIRE_MEMBER".to_string());
    }
    verify_wire_object(
        ticket,
        Some("seallink-ticket/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;

    // 2. Journal continuity FIRST, then chain observation!
    if let Some(ref j) = journal {
        j.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
        j.check_continuity()?;
    }
    let (tip_h, decision_now) = check_chain_observation(chain, cfg, 1)?;

    if ticket["network"].as_str() != Some(cfg.pinned_network.as_str())
        || ticket["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    // Bootstrap expiry in standard mode
    let mode = policy["mode"].as_str().unwrap();
    if let Some(bexp) = policy.get("bootstrap_expires_at").and_then(|v| v.as_u64()) {
        if decision_now >= bexp {
            return Err("ARTIFACT_POLICY_DENIED".to_string());
        }
    }

    // Verify canonical target_sha256 == artifact_target_id(scheme, digest)
    let aid = &ticket["artifact_identity"];
    let target_id = artifact_target_id(
        aid["scheme"].as_str().unwrap_or(""),
        aid["digest"].as_str().unwrap_or(""),
    )
    .map_err(|_| "TICKET_PROOF_INVALID".to_string())?;
    if ticket["target_sha256"].as_str() != Some(target_id.as_str()) {
        return Err("TICKET_PROOF_INVALID".to_string());
    }

    // Index trusted_notaries[] by (name, registration_jcs), forbidding duplicates!
    let trusted_notaries = policy["trusted_notaries"].as_array().unwrap();
    let mut notary_by_id: HashMap<(String, String), &Value> = HashMap::new();
    let mut notary_by_log_id: HashMap<String, (String, String)> = HashMap::new();
    for tn in trusted_notaries {
        let np = &tn["notary_pin"];
        let key = (
            np["name"].as_str().unwrap().to_string(),
            jcs_encode(&np["registration"]).map_err(|e| e.to_string())?,
        );
        if notary_by_id.insert(key.clone(), tn).is_some() {
            return Err("ARTIFACT_POLICY_DENIED".to_string());
        }
        if let Some(lid) = tn.get("log_id").and_then(|v| v.as_str()) {
            notary_by_log_id.insert(lid.to_string(), key);
        }
    }
    let trusted_rel_issuers = policy
        .get("trusted_release_issuers")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);

    // Collect trusted act IDs and release ID for provisional gossip deny-wins
    let release_id_opt: Option<String> = ticket
        .get("release")
        .and_then(|r| object_id(r).ok());
    let mut trusted_act_ids: HashSet<String> = HashSet::new();
    for entry in ticket["notarizations"].as_array().unwrap() {
        let nact = &entry["notary_act"];
        let np = &nact["payload"]["notary"];
        let key = (
            np["name"].as_str().unwrap_or("").to_string(),
            jcs_encode(&np["registration"]).unwrap_or_default(),
        );
        if notary_by_id.contains_key(&key) {
            if let Ok(aid_hex) = object_id(nact) {
                trusted_act_ids.insert(aid_hex);
            }
        }
    }

    // 3. Provisional gossip deny-wins (zero journal mutations!)
    if let Some(revs) = provisional_revocations {
        let target_dkey = format!("target:{}|*", target_id);
        for rev in revs {
            if verify_wire_object(
                rev,
                Some("seallink-log-revocation/1"),
                &cfg.enabled_modules,
                &cfg.allowed_fido2_origins,
            )
            .is_err()
            {
                continue;
            }
            let rp = &rev["payload"];
            if rp["network"].as_str() != Some(cfg.pinned_network.as_str())
                || rp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
            {
                continue;
            }
            let r_role = rp["role"].as_str().unwrap_or("");
            let r_dkey = rp["denial_key"].as_str().unwrap_or("");
            let r_issuer = &rp["issuer"];
            let r_key = (
                r_issuer["name"].as_str().unwrap_or("").to_string(),
                jcs_encode(&r_issuer["registration"]).unwrap_or_default(),
            );

            let matches_trusted_and_target = if r_role == "notary" && notary_by_id.contains_key(&r_key) {
                r_dkey == target_dkey
                    || trusted_act_ids
                        .iter()
                        .any(|aid_hex| r_dkey == format!("act:{}|*", aid_hex))
            } else if r_role == "release"
                && trusted_rel_issuers.iter().any(|tri| {
                    let ip = &tri["issuer_pin"];
                    ip["name"].as_str() == r_issuer["name"].as_str()
                        && ip["registration"] == r_issuer["registration"]
                })
            {
                release_id_opt
                    .as_ref()
                    .map(|rid| r_dkey == format!("rel:{}|*", rid))
                    .unwrap_or(false)
            } else {
                false
            };

            if matches_trusted_and_target {
                // Verify live link.<role> signature (zero journal writes!)
                if verify_issuer_role_at_height(
                    r_issuer, rev, r_role, tip_h, chain, cfg, None, None, true,
                )
                .is_ok()
                {
                    return Err("ARTIFACT_POLICY_DENIED".to_string());
                }
            }
        }
    }

    // 4. Release verification & release_floor
    let require_release = policy
        .get("require_release")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if require_release && ticket.get("release").is_none() {
        return Err("ARTIFACT_POLICY_DENIED".to_string());
    }
    let allow_rein = policy["allow_reinstatement"].as_bool().unwrap_or(true);
    if let Some(rel) = ticket.get("release") {
        let rp = &rel["payload"];
        if rp["target_sha256"].as_str() != Some(target_id.as_str()) {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        // Match issuer against trusted_release_issuers[] on (name, registration)
        let r_issuer = &rp["issuer"];
        let Some(tri) = trusted_rel_issuers.iter().find(|t| {
            t["issuer_pin"]["name"] == r_issuer["name"]
                && t["issuer_pin"]["registration"] == r_issuer["registration"]
        }) else {
            return Err("ARTIFACT_POLICY_DENIED".to_string());
        };
        // Strict '/' segment-boundary prefix match on product_id
        let prod_id = rp["product_id"].as_str().unwrap_or("");
        let prefix_ok = tri["allowed_product_prefixes"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .any(|p| p.as_str().map(|ps| prod_id.starts_with(ps)).unwrap_or(false))
            })
            .unwrap_or(false);
        if !prefix_ok {
            return Err("ARTIFACT_POLICY_DENIED".to_string());
        }
        // Lifecycle vs pinned log_id check
        let rel_lc = rp["lifecycle"].as_str().unwrap_or("");
        let pinned_rel_lid = tri.get("log_id").and_then(|v| v.as_str());
        if rel_lc == "log_tracked" && pinned_rel_lid.is_none() {
            return Err("ARTIFACT_POLICY_DENIED".to_string());
        }
        // Release floor check
        if let Some(floors) = policy.get("release_floor").and_then(|v| v.as_object()) {
            if let Some(min_seq) = floors.get(prod_id).and_then(|v| v.as_u64()) {
                let rseq = rp["release_seq"].as_u64().unwrap_or(0);
                if rseq < min_seq {
                    return Err("ARTIFACT_POLICY_DENIED".to_string());
                }
            }
        }
        // Build log_ctx for log_tracked release
        let log_ctx_val = if rel_lc == "log_tracked" {
            let mut m = serde_json::Map::new();
            for (tk, lk) in [
                ("release_checkpoint", "checkpoint"),
                ("release_checkpoint_txid", "checkpoint_txid"),
                ("release_batch_proof", "batch_proof"),
                ("release_head_checkpoint", "head_checkpoint"),
                ("release_head_checkpoint_txid", "head_checkpoint_txid"),
                ("release_checkpoints_proof", "checkpoints_proof"),
                ("release_predecessor_chain", "predecessor_chain"),
                ("release_smt_proof", "smt_proof"),
                ("release_state_record", "state_record"),
                ("release_state_inclusion", "state_record_inclusion"),
            ] {
                if let Some(v) = ticket.get(tk) {
                    m.insert(lk.to_string(), v.clone());
                }
            }
            if !m.contains_key("head_checkpoint") {
                if let Some(v) = ticket.get("release_checkpoint") {
                    m.insert("head_checkpoint".to_string(), v.clone());
                }
            }
            if !m.contains_key("head_checkpoint_txid") {
                if let Some(v) = ticket.get("release_checkpoint_txid") {
                    m.insert("head_checkpoint_txid".to_string(), v.clone());
                }
            }
            Some(Value::Object(m))
        } else {
            None
        };
        let ropts = VerifyReleaseOpts {
            anchor_txid: ticket.get("release_anchor_txid").and_then(|v| v.as_str()),
            origin_bundle: None,
            log_ctx: log_ctx_val.as_ref(),
            expected_log_id: pinned_rel_lid,
            heartbeat_max_blocks: tri.get("heartbeat_max_blocks").and_then(|v| v.as_u64()),
            allow_reinstatement: Some(allow_rein),
        };
        verify_release(rel, chain, cfg, journal.as_deref_mut(), &ropts).map_err(|e| match e.as_str() {
            "LOG_COMPROMISED" | "CRED_ISSUER_CLOSED" | "JOURNAL_LOST" | "JOURNAL_FENCED"
            | "CHAIN_MISMATCH" => e,
            "LOG_ENTRY_REVOKED" | "CRED_WINDOW_CLOSED" => "ARTIFACT_POLICY_DENIED".to_string(),
            _ => "TICKET_PROOF_INVALID".to_string(),
        })?;
    }

    // 5. Present notarizations (skip untrusted BEFORE inspecting act_kind/target_sha256!)
    let mut seen_trusted_notaries: HashSet<(String, String)> = HashSet::new();
    let mut claim_pass_voters: HashMap<String, HashSet<(String, String)>> = HashMap::new();
    let mut any_pass_notaries: HashSet<(String, String)> = HashSet::new();
    let mut global_fail_veto = false;

    for entry in ticket["notarizations"].as_array().unwrap() {
        let nact = &entry["notary_act"];
        let np = &nact["payload"];
        let n_pin = &np["notary"];
        let n_key = (
            n_pin["name"].as_str().unwrap_or("").to_string(),
            jcs_encode(&n_pin["registration"]).unwrap_or_default(),
        );
        let Some(&tn_cfg) = notary_by_id.get(&n_key) else {
            // Untrusted third-party notarization -> skip BEFORE checking act_kind/target_sha256!
            continue;
        };
        if !seen_trusted_notaries.insert(n_key.clone()) {
            return Err("TICKET_PROOF_INVALID".to_string());
        }

        if np["network"].as_str() != Some(cfg.pinned_network.as_str())
            || np["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
        {
            return Err("CHAIN_MISMATCH".to_string());
        }
        if np["act_kind"].as_str() != Some("artifact-notarization")
            || np["target_sha256"].as_str() != Some(target_id.as_str())
        {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let det_aid = &np["details"]["artifact_identity"];
        let det_tid = artifact_target_id(
            det_aid["scheme"].as_str().unwrap_or(""),
            det_aid["digest"].as_str().unwrap_or(""),
        )
        .map_err(|_| "TICKET_PROOF_INVALID".to_string())?;
        if det_tid != target_id {
            return Err("TICKET_PROOF_INVALID".to_string());
        }

        let lc = np["lifecycle"].as_str().unwrap();
        let pinned_lid = tn_cfg.get("log_id").and_then(|v| v.as_str());
        let hb_max = tn_cfg.get("heartbeat_max_blocks").and_then(|v| v.as_u64());

        if lc == "log_tracked" {
            let mut log_ctx = serde_json::Map::new();
            for (ek, lk) in [
                ("checkpoint", "checkpoint"),
                ("checkpoint_txid", "checkpoint_txid"),
                ("batch_proof", "batch_proof"),
                ("head_checkpoint", "head_checkpoint"),
                ("head_checkpoint_txid", "head_checkpoint_txid"),
                ("checkpoints_proof", "checkpoints_proof"),
                ("predecessor_chain", "predecessor_chain"),
                ("act_smt_proof", "smt_proof"),
                ("act_state_record", "state_record"),
                ("act_state_inclusion", "state_record_inclusion"),
            ] {
                if let Some(v) = entry.get(ek) {
                    log_ctx.insert(lk.to_string(), v.clone());
                }
            }
            if !log_ctx.contains_key("head_checkpoint") {
                if let Some(v) = entry.get("checkpoint") {
                    log_ctx.insert("head_checkpoint".to_string(), v.clone());
                }
            }
            if !log_ctx.contains_key("head_checkpoint_txid") {
                if let Some(v) = entry.get("checkpoint_txid") {
                    log_ctx.insert("head_checkpoint_txid".to_string(), v.clone());
                }
            }
            let log_ctx_val = Value::Object(log_ctx);
            let nopts = VerifyNotaryActOpts {
                log_ctx: Some(&log_ctx_val),
                expected_log_id: pinned_lid,
                heartbeat_max_blocks: hb_max,
                allow_reinstatement: Some(allow_rein),
                ..Default::default()
            };
            verify_notary_act(nact, chain, cfg, journal.as_deref_mut(), &nopts).map_err(|e| {
                match e.as_str() {
                    "LOG_COMPROMISED"
                    | "CRED_ISSUER_CLOSED"
                    | "SEAL_SPENT"
                    | "JOURNAL_LOST"
                    | "JOURNAL_FENCED"
                    | "CHAIN_MISMATCH" => e,
                    "LOG_ENTRY_REVOKED" | "CRED_REVOKED_FOR_CAUSE" | "CRED_WINDOW_CLOSED" => {
                        "ARTIFACT_POLICY_DENIED".to_string()
                    }
                    _ => "TICKET_PROOF_INVALID".to_string(),
                }
            })?;

            // ALSO verify target:<target_id>|* SMT proof against head_checkpoint.denials_root!
            let Some(t_smt) = entry.get("target_smt_proof") else {
                return Err("TICKET_PROOF_INVALID".to_string());
            };
            let head_cp = entry
                .get("head_checkpoint")
                .or_else(|| entry.get("checkpoint"))
                .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
            let head_txid = entry
                .get("head_checkpoint_txid")
                .or_else(|| entry.get("checkpoint_txid"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
            let pred_chain = entry.get("predecessor_chain").and_then(|v| v.as_array());
            let hc_opts = VerifyLogCheckpointOpts {
                required_depth: cfg.operator_min_depth,
                is_head: true,
                predecessor_chain: pred_chain.map(|v| v.as_slice()),
                persist_head: false, // already persisted by verify_notary_act
                missing_anchor_code: "TICKET_PROOF_INVALID",
                ..Default::default()
            };
            let head_info = verify_log_checkpoint(
                head_cp,
                head_txid,
                chain,
                cfg,
                journal.as_deref_mut(),
                &hc_opts,
            )
            .map_err(|e| match e.as_str() {
                "LOG_COMPROMISED" | "CRED_ISSUER_CLOSED" | "JOURNAL_LOST" | "JOURNAL_FENCED"
                | "CHAIN_MISMATCH" => e,
                _ => "TICKET_PROOF_INVALID".to_string(),
            })?;
            let target_dkey = format!("target:{}|*", target_id);
            verify_smt_denial_status(
                t_smt,
                &target_dkey,
                &head_info,
                entry.get("target_state_record"),
                entry.get("target_state_inclusion"),
                allow_rein,
                chain,
                cfg,
                journal.as_deref_mut(),
                None,
                "TICKET_PROOF_INVALID",
            )
            .map_err(|e| match e.as_str() {
                "LOG_COMPROMISED" | "CRED_ISSUER_CLOSED" | "JOURNAL_LOST" | "JOURNAL_FENCED"
                | "CHAIN_MISMATCH" => e,
                "LOG_ENTRY_REVOKED" => "ARTIFACT_POLICY_DENIED".to_string(),
                _ => "TICKET_PROOF_INVALID".to_string(),
            })?;
        } else {
            let nopts = VerifyNotaryActOpts {
                anchor_txid: entry.get("anchor_txid").and_then(|v| v.as_str()),
                ..Default::default()
            };
            verify_notary_act(nact, chain, cfg, journal.as_deref_mut(), &nopts).map_err(|e| {
                match e.as_str() {
                    "LOG_COMPROMISED"
                    | "CRED_ISSUER_CLOSED"
                    | "SEAL_SPENT"
                    | "JOURNAL_LOST"
                    | "JOURNAL_FENCED"
                    | "CHAIN_MISMATCH" => e,
                    "CRED_REVOKED_FOR_CAUSE" | "CRED_WINDOW_CLOSED" => {
                        "ARTIFACT_POLICY_DENIED".to_string()
                    }
                    _ => "TICKET_PROOF_INVALID".to_string(),
                }
            })?;
        }

        // Tally claims across ALL trusted notarizations (global deny-wins on ANY "fail"!)
        if let Some(claims) = np["details"]["claims"].as_array() {
            for cl in claims {
                let cid = cl["claim_id"].as_str().unwrap_or("");
                let verdict = cl["verdict"].as_str().unwrap_or("");
                if verdict == "fail" {
                    global_fail_veto = true;
                } else if verdict == "pass" {
                    claim_pass_voters
                        .entry(cid.to_string())
                        .or_default()
                        .insert(n_key.clone());
                    any_pass_notaries.insert(n_key.clone());
                }
            }
        }
    }

    // 6. Absent notary proofs (mandatory in hardened mode for every absent pinned-log_id trusted notary!)
    let mut covered_absent_notaries: HashSet<(String, String)> = HashSet::new();
    let mut seen_absent_lids: HashSet<String> = HashSet::new();
    if let Some(anps) = ticket.get("absent_notary_proofs").and_then(|v| v.as_array()) {
        for anp in anps {
            let lid = anp["log_id"].as_str().unwrap_or("");
            if !seen_absent_lids.insert(lid.to_string()) {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            // Match against trusted notary (direct log_id OR handover predecessor log_id!)
            let head_cp = &anp["head_checkpoint"];
            let head_txid = anp["head_checkpoint_txid"].as_str().unwrap();
            let pred_chain = anp.get("predecessor_chain").and_then(|v| v.as_array());
            let hc_opts = VerifyLogCheckpointOpts {
                required_depth: cfg.operator_min_depth,
                is_head: true,
                predecessor_chain: pred_chain.map(|v| v.as_slice()),
                persist_head: true,
                missing_anchor_code: "TICKET_PROOF_INVALID",
                ..Default::default()
            };
            let head_info = verify_log_checkpoint(
                head_cp,
                head_txid,
                chain,
                cfg,
                journal.as_deref_mut(),
                &hc_opts,
            )
            .map_err(|e| match e.as_str() {
                "LOG_COMPROMISED" | "CRED_ISSUER_CLOSED" | "JOURNAL_LOST" | "JOURNAL_FENCED"
                | "CHAIN_MISMATCH" => e,
                _ => "TICKET_PROOF_INVALID".to_string(),
            })?;
            if head_info.log_id != lid && !head_info.lineage_log_ids.contains(lid) {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            // Match trusted notary by pinned log_id in lineage
            let matched_nkey = head_info
                .lineage_log_ids
                .iter()
                .find_map(|id| notary_by_log_id.get(id).cloned());
            let Some(nkey) = matched_nkey else {
                continue;
            };
            // Duplicate with present notarization OR duplicate within absent proofs -> TICKET_PROOF_INVALID!
            if seen_trusted_notaries.contains(&nkey) || !covered_absent_notaries.insert(nkey.clone()) {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            let tn_cfg = notary_by_id[&nkey];
            let is_perm_eol = head_info.terminal && head_info.handover_next_policy.is_none();
            if !is_perm_eol {
                if let Some(hb_max) = tn_cfg.get("heartbeat_max_blocks").and_then(|v| v.as_u64()) {
                    if tip_h.saturating_sub(head_info.confirmed_height) > hb_max {
                        return Err("ARTIFACT_POLICY_DENIED".to_string());
                    }
                }
            }
            let target_dkey = format!("target:{}|*", target_id);
            verify_smt_denial_status(
                &anp["target_smt_proof"],
                &target_dkey,
                &head_info,
                anp.get("target_state_record"),
                anp.get("target_state_inclusion"),
                allow_rein,
                chain,
                cfg,
                journal.as_deref_mut(),
                None,
                "TICKET_PROOF_INVALID",
            )
            .map_err(|e| match e.as_str() {
                "LOG_COMPROMISED" | "CRED_ISSUER_CLOSED" | "JOURNAL_LOST" | "JOURNAL_FENCED"
                | "CHAIN_MISMATCH" => e,
                "LOG_ENTRY_REVOKED" => "ARTIFACT_POLICY_DENIED".to_string(),
                _ => "TICKET_PROOF_INVALID".to_string(),
            })?;
        }
    }

    if mode == "hardened" {
        for (nkey, tn_cfg) in &notary_by_id {
            if tn_cfg.get("log_id").is_some()
                && !seen_trusted_notaries.contains(nkey)
                && !covered_absent_notaries.contains(nkey)
            {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
        }
    }

    // 7. Global deny-wins & quorum check
    if global_fail_veto {
        return Err("ARTIFACT_POLICY_DENIED".to_string());
    }
    let quorum_m = policy["quorum_m"].as_u64().unwrap() as usize;
    let req_claims = policy["required_claims"].as_array().unwrap();
    if !req_claims.is_empty() {
        for rc in req_claims {
            let cid = rc.as_str().unwrap();
            let count = claim_pass_voters.get(cid).map(|s| s.len()).unwrap_or(0);
            if count < quorum_m {
                return Err("ARTIFACT_POLICY_DENIED".to_string());
            }
        }
    } else if quorum_m >= 1 && any_pass_notaries.len() < quorum_m {
        return Err("ARTIFACT_POLICY_DENIED".to_string());
    }

    let _ = origin_bundles_by_oid;
    Ok(())
}

// ============================================================================
// 5. Optional Module: `artifact-notarization` (`verify_tier2_name_history_page`) (PROFILE-artifact-v1 §3)
// ============================================================================

#[derive(Debug, Clone)]
pub struct Tier2PageResult {
    pub verified_tip_height: u64,
    pub next_header_checkpoint: Value,
    pub next_cursor_owner_policy: Option<Value>,
    pub final_owner_policy: Option<Value>,
    pub owner_authored_flags: Vec<bool>,
}

pub struct VerifyTier2Opts<'a> {
    pub expected_owner_policy: &'a Value,
    pub trusted_checkpoint: Option<&'a Value>,
    pub minimum_chainwork: BigUint,
    pub current_time: Option<u64>,
    pub allow_unresolved_voluntary_rebind: bool,
}

fn parse_p2wsh_multisig_policy(witness_script: &[u8]) -> Option<Value> {
    // Format: OP_m (0x51..0x5f) [0x21 <33B pk>]^n OP_n (0x51..0x5f) OP_CHECKMULTISIG (0xae)
    if witness_script.len() < 3 || *witness_script.last()? != 0xae {
        return None;
    }
    let m_op = witness_script[0];
    if !(0x51..=0x5f).contains(&m_op) {
        return None;
    }
    let m = (m_op - 0x50) as usize;
    let n_op = witness_script[witness_script.len() - 2];
    if !(0x51..=0x5f).contains(&n_op) {
        return None;
    }
    let n = (n_op - 0x50) as usize;
    if m < 1 || m > n || n > 15 {
        return None;
    }
    let body = &witness_script[1..witness_script.len() - 2];
    if body.len() != n * 34 {
        return None;
    }
    let mut pks: Vec<String> = Vec::with_capacity(n);
    for i in 0..n {
        if body[i * 34] != 0x21 {
            return None;
        }
        pks.push(hex::encode(&body[i * 34 + 1..i * 34 + 34]));
    }
    Some(json!({"kind": "multisig", "m": m, "pks": pks}))
}

fn verify_segwit_input_sig(
    tx: &crate::ledger::ParsedTx,
    input_idx: usize,
    trailing_spk: &[u8],
    prev_amount: u64,
    expected_policy: Option<&Value>,
) -> Result<(bool, Option<Value>), String> {
    // Returns (all_sighash_all, derived_signing_policy)
    let inp = &tx.vin[input_idx];
    if !inp.script_sig.is_empty() {
        return Err("TICKET_PROOF_INVALID".to_string());
    }

    if trailing_spk.len() == 22 && trailing_spk[0] == 0x00 && trailing_spk[1] == 0x14 {
        // P2WPKH: witness MUST have [sig_with_sighash, compressed_pk33]
        if inp.witness.len() != 2 {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let sig_raw = &inp.witness[0];
        let pk33 = &inp.witness[1];
        if pk33.len() != 33 || (pk33[0] != 0x02 && pk33[0] != 0x03) {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        if hash160(pk33) != trailing_spk[2..22] {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let derived_pol = json!({"kind": "key", "pk": hex::encode(pk33)});
        if let Some(ep) = expected_policy {
            if !canonical_eq(&derived_pol, ep) {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
        }
        if sig_raw.len() < 9 {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let sighash_type = *sig_raw.last().unwrap();
        let base = sighash_type & 0x1f;
        if !(base == 0x01 || base == 0x02 || base == 0x03)
            || (sighash_type & !(0x80 | 0x1f)) != 0
        {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let der = &sig_raw[..sig_raw.len() - 1];
        // P2WPKH scriptCode: OP_DUP OP_HASH160 PUSH20 <hash160> OP_EQUALVERIFY OP_CHECKSIG
        let mut sc = Vec::with_capacity(25);
        sc.extend_from_slice(&[0x76, 0xa9, 0x14]);
        sc.extend_from_slice(&trailing_spk[2..22]);
        sc.extend_from_slice(&[0x88, 0xac]);
        let sh = bip143_sighash(tx, input_idx, &sc, prev_amount, sighash_type)
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        // Consensus-exact: accept high-S (require_low_s = false)!
        if !verify_secp256k1_bip66_der(pk33, &sh, der, false) {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        Ok((sighash_type == 0x01, Some(derived_pol)))
    } else if trailing_spk.len() == 34 && trailing_spk[0] == 0x00 && trailing_spk[1] == 0x20 {
        // P2WSH m-of-n multisig: witness = [b"", sig_1, ..., sig_m, witnessScript]
        if inp.witness.len() < 3 {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        if !inp.witness[0].is_empty() {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let ws = inp.witness.last().unwrap();
        if sha256(ws) != trailing_spk[2..34] {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let derived_pol = parse_p2wsh_multisig_policy(ws)
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        if let Some(ep) = expected_policy {
            if !canonical_eq(&derived_pol, ep) {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
        }
        let m = derived_pol["m"].as_u64().unwrap() as usize;
        let pks_arr = derived_pol["pks"].as_array().unwrap();
        let sigs = &inp.witness[1..inp.witness.len() - 1];
        if sigs.len() != m {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let mut all_sighash_all = true;
        let mut pk_idx = 0usize;
        for sig_raw in sigs {
            if sig_raw.len() < 9 {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            let sighash_type = *sig_raw.last().unwrap();
            let base = sighash_type & 0x1f;
            if !(base == 0x01 || base == 0x02 || base == 0x03)
                || (sighash_type & !(0x80 | 0x1f)) != 0
            {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            if sighash_type != 0x01 {
                all_sighash_all = false;
            }
            let der = &sig_raw[..sig_raw.len() - 1];
            let sh = bip143_sighash(tx, input_idx, ws, prev_amount, sighash_type)
                .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
            let mut matched = false;
            while pk_idx < pks_arr.len() {
                let pk_bytes = hex::decode(pks_arr[pk_idx].as_str().unwrap()).unwrap();
                pk_idx += 1;
                if verify_secp256k1_bip66_der(&pk_bytes, &sh, der, false) {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
        }
        Ok((all_sighash_all, Some(derived_pol)))
    } else {
        Err("TICKET_PROOF_INVALID".to_string())
    }
}

pub fn verify_tier2_name_history_page(
    page: &Value,
    cfg: &VerifierConfig,
    opts: &VerifyTier2Opts<'_>,
) -> Result<Tier2PageResult, String> {
    require_module(cfg, "artifact-notarization")?;
    verify_wire_object(
        page,
        Some("seallink-tier2-name-history/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;

    // Namecoin-only network gate & pin match
    let net = page["network"].as_str().unwrap();
    let genesis = page["genesis"].as_str().unwrap();
    let profile = get_ledger_profile(net).ok_or_else(|| "CHAIN_MISMATCH".to_string())?;
    if !profile.supports_namecoin_tier2_spv
        || net != cfg.pinned_network
        || genesis != cfg.pinned_genesis
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    // Expected owner_policy MUST be key or multisig (branch refuses CHAIN_SCRIPT_UNSUPPORTED!)
    let exp_kind = opts
        .expected_owner_policy
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if exp_kind != "key" && exp_kind != "multisig" {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
    }
    let _ = compile_script_policy(opts.expected_owner_policy).map_err(|e| e.to_string())?;

    // Mainnet unconditional trusted_checkpoint (or minimum_chainwork > 0) AND current_time!
    if !profile.is_regtest {
        if opts.current_time.is_none() {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        if opts.trusted_checkpoint.is_none() && opts.minimum_chainwork.is_zero() {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
    }

    // ---- 1. Verify contiguous Namecoin block header chain ----
    let headers = page["headers"]
        .as_array()
        .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
    if headers.is_empty() {
        return Err("TICKET_PROOF_INVALID".to_string());
    }

    let mut hdr_by_height: HashMap<u64, (String, [u8; 32], u32, u32)> = HashMap::new(); // h -> (hash_display, merkle_root_internal, time, nbits)
    let mut time_window: Vec<u32> = Vec::new();
    let mut epoch_start_time: Option<u32> = None;
    let mut times_by_height: HashMap<u64, u32> = HashMap::new();
    let mut total_work = BigUint::zero();

    // Validate trusted_checkpoint if supplied
    if let Some(tc) = opts.trusted_checkpoint {
        if !REGISTRIES.trusted_header_checkpoint_validator.is_valid(tc) {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let tc_h = tc["height"].as_u64().unwrap();
        let tc_hash = tc["block_hash"].as_str().unwrap();
        let tc_nbits = u32::from_str_radix(tc["nbits_hex"].as_str().unwrap(), 16)
            .map_err(|_| "TICKET_PROOF_INVALID".to_string())?;
        let tc_est = tc["epoch_start_time"].as_u64().unwrap() as u32;
        epoch_start_time = Some(tc_est);

        // Must match headers[0]
        let h0 = &headers[0];
        if h0["height"].as_u64() != Some(tc_h) {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let h0_bytes = decode_hex_strict(h0["header_hex"].as_str().unwrap())
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        let parsed0 = crate::ledger::parse_block_header_80(&h0_bytes)
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        let h0_hash = hex::encode(parsed0.hash_display);
        if h0_hash != tc_hash || parsed0.nbits != tc_nbits {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        if let Some(r11) = tc.get("recent_11_times").and_then(|v| v.as_array()) {
            let seeded: Vec<u32> = r11
                .iter()
                .map(|v| v.as_u64().map(|n| n as u32))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
            if seeded.last().copied() != Some(parsed0.time) {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            // Seed prior 10 timestamps (parsed0.time will be pushed in loop iteration 0!)
            if seeded.len() > 1 {
                time_window.extend_from_slice(&seeded[..seeded.len() - 1]);
            }
        }
    }

    let mut prev_h: Option<u64> = None;
    let mut prev_hash_display: Option<[u8; 32]> = None;
    let mut prev_nbits: Option<u32> = None;

    for (idx, h_obj) in headers.iter().enumerate() {
        let h = h_obj["height"].as_u64().unwrap();
        let hex_str = h_obj["header_hex"].as_str().unwrap();
        let aux = h_obj.get("auxpow");

        let parsed = verify_namecoin_header_pow(hex_str, h, net, aux)
            .map_err(|e| e.to_string())?;
        let hash_hex = hex::encode(parsed.hash_display);

        // Height 0 MUST match pinned genesis hash
        if h == 0 && hash_hex != genesis {
            return Err("TICKET_PROOF_INVALID".to_string());
        }

        // Contiguity & prev_block_hash linkage
        if let (Some(ph), Some(phash)) = (prev_h, prev_hash_display) {
            if h != ph + 1 {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            if parsed.prev_block_hash != phash {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
        }

        // +2h future timestamp bound (whenever current_time is provided)
        if let Some(ct) = opts.current_time {
            if (parsed.time as u64) > ct.saturating_add(7200) {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
        }

        // BIP-113 MTP(11): nTime > median(prev 11 headers) whenever >= 11 prior timestamps exist (skip idx == 0 when anchored by checkpoint!)
        if idx > 0 && time_window.len() >= 11 {
            let mut last11: Vec<u32> = time_window[time_window.len() - 11..].to_vec();
            last11.sort_unstable();
            let mtp = last11[5];
            if parsed.time <= mtp {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
        }

        // Difficulty retarget / non-retarget nBits check
        if idx > 0 {
            let p_nbits = prev_nbits.unwrap();
            if profile.is_regtest || h % 2016 != 0 {
                // On regtest (fPowNoRetargeting = true) and all non-retarget heights, nBits MUST stay equal to prev_nbits!
                if parsed.nbits != p_nbits {
                    return Err("TICKET_PROOF_INVALID".to_string());
                }
            } else {
                // Retarget boundary H % 2016 == 0 on non-regtest
                let anc_h = crate::ledger::namecoin_retarget_ancestor_height(h);
                let first_time = times_by_height
                    .get(&anc_h)
                    .copied()
                    .or(epoch_start_time)
                    .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
                let prev_time = *times_by_height
                    .get(&(h - 1))
                    .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
                let exp_bits = compute_namecoin_next_bits(
                    h,
                    p_nbits,
                    prev_time as u64,
                    first_time as u64,
                    false,
                )
                .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
                if parsed.nbits != exp_bits {
                    return Err("TICKET_PROOF_INVALID".to_string());
                }
            }
        }

        // Update epoch_start_time tracking for subsequent retargets (Namecoin nc28.0: H-2017 for H >= 20160, else H-2016)
        if !profile.is_regtest {
            if h == 0 || (h >= 19200 && (h + 1) % 2016 == 0) || (h < 19200 && h % 2016 == 0) {
                epoch_start_time = Some(parsed.time);
            }
        } else if epoch_start_time.is_none() {
            epoch_start_time = Some(parsed.time);
        }

        if let Some(w) = block_work(parsed.nbits) {
            total_work += w;
        }
        times_by_height.insert(h, parsed.time);
        time_window.push(parsed.time);
        hdr_by_height.insert(h, (hash_hex, parsed.merkle_root, parsed.time, parsed.nbits));
        prev_h = Some(h);
        prev_hash_display = Some(parsed.hash_display);
        prev_nbits = Some(parsed.nbits);
    }

    if total_work < opts.minimum_chainwork {
        return Err("TICKET_PROOF_INVALID".to_string());
    }

    let last_h = prev_h.unwrap();
    let (last_hash, _, _, last_nbits) = &hdr_by_height[&last_h];
    let recent_11: Vec<u64> = if time_window.len() > 11 {
        time_window[time_window.len() - 11..]
            .iter()
            .map(|&t| t as u64)
            .collect()
    } else {
        time_window.iter().map(|&t| t as u64).collect()
    };
    let computed_next_hdr_cp = json!({
        "height": last_h,
        "block_hash": last_hash,
        "nbits_hex": format!("{:08x}", last_nbits),
        "epoch_start_time": epoch_start_time.unwrap_or(0),
        "recent_11_times": recent_11,
    });
    if let Some(nhc) = page.get("next_header_checkpoint") {
        let ok = nhc["height"].as_u64() == Some(last_h)
            && nhc["block_hash"].as_str() == Some(last_hash.as_str())
            && nhc["nbits_hex"].as_str() == Some(format!("{:08x}", last_nbits).as_str());
        if !ok {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
    }

    // ---- 2. Verify unbroken Namecoin SegWitNameUpdateProof chain ----
    let target_name = page["name"].as_str().unwrap();
    let reg = &page["registration"];
    let reg_txid = reg["txid"].as_str().unwrap();
    let reg_vout = reg["vout"].as_u64().unwrap();
    let updates = page["updates"].as_array().unwrap();
    let page_limit = page["limit"].as_u64().unwrap_or(0) as usize;
    if updates.len() > page_limit {
        return Err("TICKET_PROOF_INVALID".to_string());
    }
    let has_more = page["has_more"].as_bool().unwrap();
    let has_cursor = page.get("cursor_txid").is_some();

    let mut cur_owner_policy: Option<Value> = if let Some(cop) = page.get("cursor_owner_policy") {
        let ck = cop.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        if ck != "key" && ck != "multisig" {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
        }
        if !canonical_eq(cop, opts.expected_owner_policy) {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        Some(cop.clone())
    } else {
        Some(opts.expected_owner_policy.clone())
    };
    let mut prev_outpoint: Option<(String, u64)> = if has_cursor {
        Some((
            page["cursor_txid"].as_str().unwrap().to_string(),
            page["cursor_vout"].as_u64().unwrap(),
        ))
    } else {
        None
    };
    let mut prev_upd_h: Option<u64> = page.get("cursor_height").and_then(|v| v.as_u64());
    let mut prev_upd_tx_index: Option<u64> = None;
    let mut owner_authored_flags: Vec<bool> = Vec::with_capacity(updates.len());
    let mut prev_spk: Option<Vec<u8>> = None;

    for (u_idx, upd) in updates.iter().enumerate() {
        let bh = upd["block_height"].as_u64().unwrap();
        let bhash = upd["block_hash"].as_str().unwrap();
        let tx_index = upd["tx_index"].as_u64().unwrap();
        let Some((hdr_hash, hdr_mroot, _, _)) = hdr_by_height.get(&bh) else {
            return Err("TICKET_PROOF_INVALID".to_string());
        };
        if hdr_hash != bhash {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        // Check block_header_hex matches headers[]
        let upd_hdr_bytes = decode_hex_strict(upd["block_header_hex"].as_str().unwrap())
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        let upd_hdr = crate::ledger::parse_block_header_80(&upd_hdr_bytes)
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        if hex::encode(upd_hdr.hash_display) != *hdr_hash {
            return Err("TICKET_PROOF_INVALID".to_string());
        }

        // Check height monotonicity, expiry, and same-block tx_index ordering
        if let Some(puh) = prev_upd_h {
            if bh < puh || bh >= puh + profile.name_expiry_blocks {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            if bh == puh {
                if let Some(pti) = prev_upd_tx_index {
                    if tx_index <= pti {
                        return Err("TICKET_PROOF_INVALID".to_string());
                    }
                }
            }
        }

        // Check 1: Anti-64-byte leaf forgery, SegWit flag, nVersion == 0x7100
        let tx_raw = decode_hex_strict(upd["tx_hex"].as_str().unwrap())
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        let prev_raw = decode_hex_strict(upd["prevout_tx_hex"].as_str().unwrap())
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        let cb_raw = decode_hex_strict(upd["coinbase_tx_hex"].as_str().unwrap())
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        let tx = parse_raw_tx(&tx_raw).ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        let prev_tx = parse_raw_tx(&prev_raw).ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        let cb_tx = parse_raw_tx(&cb_raw).ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;

        if tx_raw.len() == 64
            || tx.non_witness_bytes.len() == 64
            || prev_tx.non_witness_bytes.len() == 64
            || cb_tx.non_witness_bytes.len() == 64
        {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        if !tx.has_witness || tx.version != 0x7100 {
            return Err("TICKET_PROOF_INVALID".to_string());
        }

        // Check 2: Coinbase structure & exact depth D_tree
        if cb_tx.vin.len() != 1
            || cb_tx.vin[0].prev_txid_internal != [0u8; 32]
            || cb_tx.vin[0].prev_vout != 0xffff_ffff
        {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let parse_branch = |arr: &Value| -> Result<Vec<[u8; 32]>, String> {
            arr.as_array()
                .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?
                .iter()
                .map(|v| {
                    let mut b = decode_hex32(v.as_str().unwrap_or(""))
                        .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
                    b.reverse(); // display hex -> internal byte order
                    Ok(b)
                })
                .collect()
        };
        let cb_branch = parse_branch(&upd["coinbase_merkle_branch"])?;
        let txid_branch = parse_branch(&upd["txid_branch"])?;
        let wtxid_branch = parse_branch(&upd["wtxid_branch"])?;
        let wtxid_cb_branch = parse_branch(&upd["wtxid_coinbase_branch"])?;
        let d_tree = cb_branch.len();
        if d_tree == 0
            || tx_index == 0
            || txid_branch.len() != d_tree
            || wtxid_branch.len() != d_tree
            || wtxid_cb_branch.len() != d_tree
        {
            return Err("TICKET_PROOF_INVALID".to_string());
        }

        // Fold coinbase at index 0 -> hdr_mroot
        let cb_root = fold_bitcoin_merkle_branch(cb_tx.txid_internal(), 0, &cb_branch, true)
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        if cb_root != *hdr_mroot {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        // Check 3: Fold txid at tx_index -> hdr_mroot (CVE-2012-2459 guard enabled)
        let tx_root =
            fold_bitcoin_merkle_branch(tx.txid_internal(), tx_index as u32, &txid_branch, true)
                .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        if tx_root != *hdr_mroot {
            return Err("TICKET_PROOF_INVALID".to_string());
        }

        // Check 4: BIP-141 LAST coinbase output starting with 6a24aa21a9ed (len >= 38)
        let mut wit_commit: Option<[u8; 32]> = None;
        for out in &cb_tx.vout {
            if out.script_pubkey.len() >= 38
                && out.script_pubkey[0..6] == [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]
            {
                let mut c = [0u8; 32];
                c.copy_from_slice(&out.script_pubkey[6..38]);
                wit_commit = Some(c);
            }
        }
        let Some(witness_commitment) = wit_commit else {
            return Err("TICKET_PROOF_INVALID".to_string());
        };
        if cb_tx.vin[0].witness.len() != 1 || cb_tx.vin[0].witness[0].len() != 32 {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let wit_reserved = &cb_tx.vin[0].witness[0];

        // Check 5: Witness Merkle tree binding
        let wtxid_root = fold_bitcoin_merkle_branch(
            tx.wtxid_internal(&tx_raw),
            tx_index as u32,
            &wtxid_branch,
            true,
        )
        .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        let wcb_root = fold_bitcoin_merkle_branch([0u8; 32], 0, &wtxid_cb_branch, true)
            .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
        if wtxid_root != wcb_root {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
        let mut wc_pre = [0u8; 64];
        wc_pre[0..32].copy_from_slice(&wtxid_root);
        wc_pre[32..64].copy_from_slice(wit_reserved);
        if sha256d(&wc_pre) != witness_commitment {
            return Err("TICKET_PROOF_INVALID".to_string());
        }

        // Find the single Namecoin name output in `tx`
        let mut found_name_out: Option<(u64, ParsedNameOutput)> = None;
        for (vo, out) in tx.vout.iter().enumerate() {
            if let Ok(parsed_n) = parse_name_output(&out.script_pubkey) {
                if found_name_out.is_some() {
                    return Err("TICKET_PROOF_INVALID".to_string());
                }
                found_name_out = Some((vo as u64, parsed_n));
            }
        }
        let Some((name_vout, parsed_name_out)) = found_name_out else {
            return Err("TICKET_PROOF_INVALID".to_string());
        };
        let txid_hex = tx.txid_display_hex();
        let prev_txid_hex = prev_tx.txid_display_hex();

        // Find the input spending prev_tx's name output
        let mut name_in_idx: Option<(usize, u64, ParsedNameOutput)> = None;
        for (ii, vin) in tx.vin.iter().enumerate() {
            let mut in_disp = vin.prev_txid_internal;
            in_disp.reverse();
            if hex::encode(in_disp) == prev_txid_hex {
                let pvo = vin.prev_vout as usize;
                if let Some(pout) = prev_tx.vout.get(pvo) {
                    if let Ok(p_parsed) = parse_name_output(&pout.script_pubkey) {
                        name_in_idx = Some((ii, vin.prev_vout as u64, p_parsed));
                        break;
                    }
                }
            }
        }
        let Some((in_idx, prev_vout, prev_parsed_name)) = name_in_idx else {
            return Err("TICKET_PROOF_INVALID".to_string());
        };
        let prev_amount = prev_tx.vout[prev_vout as usize].value;

        // Check unbroken name-UTXO chain linkage
        if u_idx == 0 && !has_cursor {
            match &parsed_name_out {
                ParsedNameOutput::NameFirstUpdate { name, rand, .. } => {
                    if txid_hex != reg_txid || name_vout != reg_vout {
                        return Err("TICKET_PROOF_INVALID".to_string());
                    }
                    if name.as_slice() != target_name.as_bytes() {
                        return Err("TICKET_PROOF_INVALID".to_string());
                    }
                    // prev_tx MUST be OP_NAME_NEW with HASH160(rand || name) == hash20!
                    match &prev_parsed_name {
                        ParsedNameOutput::NameNew { hash20, .. } => {
                            let mut pre = Vec::with_capacity(rand.len() + name.len());
                            pre.extend_from_slice(rand);
                            pre.extend_from_slice(name);
                            if hash160(&pre) != *hash20 {
                                return Err("TICKET_PROOF_INVALID".to_string());
                            }
                        }
                        _ => return Err("TICKET_PROOF_INVALID".to_string()),
                    }
                }
                ParsedNameOutput::NameUpdate { name, .. } => {
                    if prev_txid_hex != reg_txid || prev_vout != reg_vout {
                        return Err("TICKET_PROOF_INVALID".to_string());
                    }
                    if name.as_slice() != target_name.as_bytes() {
                        return Err("TICKET_PROOF_INVALID".to_string());
                    }
                }
                _ => return Err("TICKET_PROOF_INVALID".to_string()),
            }
        } else {
            let Some((ref exp_ptx, exp_pvo)) = prev_outpoint else {
                return Err("TICKET_PROOF_INVALID".to_string());
            };
            if prev_txid_hex != *exp_ptx || prev_vout != exp_pvo {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            match &parsed_name_out {
                ParsedNameOutput::NameUpdate { name, .. } if name.as_slice() == target_name.as_bytes() => {}
                _ => return Err("TICKET_PROOF_INVALID".to_string()),
            }
        }

        // Check 6 & 7: Stripped BIP-143 sighash & BIP-66 DER ECDSA verification (accepting high-S!)
        let prev_trailing = prev_parsed_name.trailing_script_pubkey();
        let cur_trailing = parsed_name_out.trailing_script_pubkey();

        let is_firstupdate = matches!(parsed_name_out, ParsedNameOutput::NameFirstUpdate { .. });
        let owner_authored: bool;

        if is_firstupdate {
            // Registrar-funded vs self-funded OP_NAME_FIRSTUPDATE (SL-LDGR-007)
            let exp_comp = cur_owner_policy
                .as_ref()
                .and_then(|p| compile_script_policy(p).ok())
                .ok_or_else(|| "TICKET_PROOF_INVALID".to_string())?;
            if cur_trailing != exp_comp.script_pubkey.as_slice() {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
            if prev_trailing == exp_comp.script_pubkey.as_slice() {
                let (all_sh_all, _) = verify_segwit_input_sig(
                    &tx,
                    in_idx,
                    prev_trailing,
                    prev_amount,
                    cur_owner_policy.as_ref(),
                )?;
                owner_authored = all_sh_all;
            } else {
                // Distinct registrar-funded OP_NAME_NEW: verify its spend and mark owner_authored = false!
                let _ = verify_segwit_input_sig(&tx, in_idx, prev_trailing, prev_amount, None)?;
                owner_authored = false;
            }
        } else {
            // OP_NAME_UPDATE: verify prev_trailing matches cur_owner_policy (if known) OR prev_spk
            if let Some(ref pspk) = prev_spk {
                if prev_trailing != pspk.as_slice() {
                    return Err("TICKET_PROOF_INVALID".to_string());
                }
            }
            let (all_sh_all, derived_signer_pol) = verify_segwit_input_sig(
                &tx,
                in_idx,
                prev_trailing,
                prev_amount,
                cur_owner_policy.as_ref(),
            )?;
            let rotated = cur_trailing != prev_trailing;
            owner_authored = all_sh_all && !rotated;

            // Advance cur_owner_policy on rotation: if cur_trailing != prev_trailing, set cur_owner_policy = None
            // (it will be learned on the NEXT update's witness, OR verified against next_cursor/final_owner_policy!)
            if rotated {
                cur_owner_policy = None;
            } else if cur_owner_policy.is_none() {
                cur_owner_policy = derived_signer_pol;
            }
        }

        // Validate 520-byte NameValue JSON + SL-IDEN-003 when owner_authored == true
        let val_bytes = match &parsed_name_out {
            ParsedNameOutput::NameFirstUpdate { value, .. }
            | ParsedNameOutput::NameUpdate { value, .. } => value.as_slice(),
            _ => return Err("TICKET_PROOF_INVALID".to_string()),
        };
        let nv = parse_name_value(val_bytes).map_err(|_| "TICKET_PROOF_INVALID".to_string())?;
        if owner_authored {
            if let Some(ref op) = cur_owner_policy {
                check_name_disjointness(&nv, Some(op), &HashMap::new(), &[])
                    .map_err(|_| "TICKET_PROOF_INVALID".to_string())?;
            }
        }

        // Check SLNK OP_RETURN frames on tx (Tier-1 parity: 0x13 unresolved -> ORIGIN_STATUS_INCOMPLETE!)
        for out in &tx.vout {
            if crate::ledger::is_slnk_script(&out.script_pubkey) {
                match crate::ledger::decode_opreturn(&out.script_pubkey) {
                    Ok(OpReturnDecoded::Frame(f)) => {
                        if !f.advisory && f.action == 0x13 && owner_authored {
                            if !opts.allow_unresolved_voluntary_rebind {
                                return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                            }
                        }
                        if !f.advisory && f.action == 0x0b {
                            if let Some(hc) = f.h_c {
                                if hc > bh {
                                    return Err("TICKET_PROOF_INVALID".to_string());
                                }
                            }
                        }
                    }
                    Ok(OpReturnDecoded::CriticalForwardOnly { .. }) => {
                        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                    }
                    Ok(OpReturnDecoded::IgnoredSibling) => {}
                    Err(_) => {
                        return Err("TICKET_PROOF_INVALID".to_string());
                    }
                }
            }
        }

        owner_authored_flags.push(owner_authored);
        prev_outpoint = Some((txid_hex, name_vout));
        prev_upd_h = Some(bh);
        prev_upd_tx_index = Some(tx_index);
        prev_spk = Some(cur_trailing.to_vec());
    }

    // Post-FIRSTUPDATE bridging liveness check: last header height MUST be strictly < prev_upd_h + name_expiry_blocks!
    if let Some(puh) = prev_upd_h {
        if last_h >= puh.saturating_add(profile.name_expiry_blocks) {
            return Err("TICKET_PROOF_INVALID".to_string());
        }
    }

    // Validate next_cursor (when has_more == true) and final_owner_policy (when has_more == false)
    let mut final_op = cur_owner_policy.clone();
    let mut next_cur_op = cur_owner_policy.clone();

    if has_more {
        if let Some(nc) = page.get("next_cursor") {
            let ncop = &nc["owner_policy"];
            let nck = ncop.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            if nck != "key" && nck != "multisig" {
                return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
            }
            let comp = compile_script_policy(ncop).map_err(|e| e.to_string())?;
            if let Some(ref pspk) = prev_spk {
                if comp.script_pubkey != *pspk {
                    return Err("TICKET_PROOF_INVALID".to_string());
                }
            } else if let Some(ref cop) = cur_owner_policy {
                if !canonical_eq(ncop, cop) {
                    return Err("TICKET_PROOF_INVALID".to_string());
                }
            }
            if let Some((ref ptx, pvo)) = prev_outpoint {
                if nc["txid"].as_str() != Some(ptx.as_str())
                    || nc["vout"].as_u64() != Some(pvo)
                    || nc["height"].as_u64() != prev_upd_h
                {
                    return Err("TICKET_PROOF_INVALID".to_string());
                }
            }
            next_cur_op = Some(ncop.clone());
        }
    } else if let Some(fop) = page.get("final_owner_policy") {
        let fk = fop.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        if fk != "key" && fk != "multisig" {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
        }
        let comp = compile_script_policy(fop).map_err(|e| e.to_string())?;
        if let Some(ref pspk) = prev_spk {
            if comp.script_pubkey != *pspk {
                return Err("TICKET_PROOF_INVALID".to_string());
            }
        }
        final_op = Some(fop.clone());
    }

    Ok(Tier2PageResult {
        verified_tip_height: last_h,
        next_header_checkpoint: computed_next_hdr_cp,
        next_cursor_owner_policy: next_cur_op,
        final_owner_policy: final_op,
        owner_authored_flags,
    })
}
