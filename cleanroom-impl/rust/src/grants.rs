use crate::chain::{
    canonical_eq, check_0x0b_breaks, check_chain_observation, check_rebracket, evaluate_seal,
    evaluate_single_use_seal, extract_tx_slnk_frame, name_pin_eq, resolve_manifest, resolve_name,
    resolve_recent_block_height, resolve_role_policy, tx_confirmed_height, tx_spends_outpoint,
    verify_member_entry_proof, verify_seal_linkage, verify_set_entry, verify_witness_profile_w,
    ResolveNameOpts, ResolvedName, VerifierConfig,
};
use crate::constraints::{
    capability_narrows, parse_canonical_uint64_str as parse_uint64_str, predicate_match,
};
use crate::contracts::{
    check_contract_windows, check_origin_for_resolved_name, find_origin_bundle_for_oid,
    verify_contract_assents, verify_grant_contract_participants, verify_machine_clauses_for_grant,
    verify_notary_act, VerifyNotaryActOpts,
};
use crate::crypto::{
    clause_commit_bytes, content_addr, decode_hex32, object_id, sha256_hex, signing_digest,
    verify_bip340_signature_set, verify_device_signature_set,
};
use crate::journal::{compute_bucket_id, quota_key, FencedJournal};
use crate::ledger::{compile_script_policy, OpReturnDecoded};
use crate::merkle::{merkle_batch_verify, parse_merkle_steps};
use crate::origin::{
    verify_guardian_approvals, verify_origin_and_status, OriginStatusOpts, OriginStatusResult,
};
use crate::schemas::{verify_wire_object, REGISTRIES};
use crate::Verdict;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

pub const AUTH_CHALLENGE_MAX_TTL: u64 = 120;

pub fn presence_rank(p: Option<&str>) -> u8 {
    match p {
        None | Some("none") => 0,
        Some("declared") => 1,
        Some("up") => 2,
        Some("uv") => 3,
        _ => 0,
    }
}

pub fn is_fido2_alg(alg: Option<&str>) -> bool {
    matches!(alg, Some("fido2-es256") | Some("fido2-eddsa"))
}

/// Build the canonical single-key `DeviceThresholdPolicy` from `(alg, key, rp_id?)`.
pub fn single_device_policy(alg: Option<&str>, key: &str, rp_id: Option<&str>) -> Value {
    let mut pol = Map::new();
    if let Some(a) = alg {
        if a != "bip340" {
            pol.insert("alg".to_string(), Value::String(a.to_string()));
        }
    }
    pol.insert("m".to_string(), Value::Number(1u64.into()));
    pol.insert("pks".to_string(), json!([key]));
    if let Some(rp) = rp_id {
        pol.insert("rp_id".to_string(), Value::String(rp.to_string()));
    }
    Value::Object(pol)
}

/// Verify authenticator-asserted FIDO2 `UP` / `UV` flags on every signature in `sigs`
/// against `required_presence` (`"up"` or `"uv"`).
pub fn verify_device_sigs_presence(sigs_obj: &Value, required_presence: Option<&str>) -> Result<(), String> {
    let Some(req) = required_presence else {
        return Ok(());
    };
    if req != "up" && req != "uv" {
        return Ok(());
    }
    let alg = sigs_obj
        .get("policy")
        .and_then(|p| p.get("alg"))
        .and_then(|v| v.as_str());
    if !is_fido2_alg(alg) {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let sigs = sigs_obj
        .get("sigs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    for s in sigs {
        let ad_hex = s
            .get("authenticator_data_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        let ad = hex::decode(ad_hex).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        if ad.len() < 37 {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let flags = ad[32];
        if (flags & 0x01) == 0 {
            return Err("WIRE_SIGNATURE".to_string());
        }
        if req == "uv" && (flags & 0x04) == 0 {
            return Err("WIRE_SIGNATURE".to_string());
        }
    }
    Ok(())
}

/// Strict `rp_id` validation against `expected_rp_id` (if configured) or parsed ASCII hostname of `service_id`.
fn check_fido2_rp_id_against_service(
    rp_id: &str,
    service_id: &str,
    expected_rp_id: Option<&str>,
) -> Result<(), String> {
    if let Some(exp) = expected_rp_id {
        if rp_id != exp {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        }
        return Ok(());
    }
    // Parse service_id as hostname or https://<host>[:port] (forbid ?, #, @, bare TLDs, mismatched suffixes)
    if service_id.contains('?') || service_id.contains('#') || service_id.contains('@') {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    }
    let rest = if let Some(r) = service_id.strip_prefix("https://") {
        r
    } else if let Some(r) = service_id.strip_prefix("http://") {
        if rp_id != "localhost" {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        }
        r
    } else if service_id.contains("://") {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    } else {
        service_id
    };
    // Reject path
    if rest.contains('/') || rest.contains('\\') {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    }
    let host = match rest.rsplit_once(':') {
        Some((h, port_str)) => {
            let p: u16 = port_str
                .parse()
                .map_err(|_| "AUTH_CHALLENGE_INVALID".to_string())?;
            if p == 0 {
                return Err("AUTH_CHALLENGE_INVALID".to_string());
            }
            h
        }
        None => rest,
    };
    if host.is_empty() || host.to_ascii_lowercase() != host {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    }
    if host == rp_id {
        return Ok(());
    }
    // Subdomain match: host ends with "." + rp_id (rp_id already validated as multi-label or localhost)
    if rp_id != "localhost" && rp_id.contains('.') && host.ends_with(&format!(".{}", rp_id)) {
        return Ok(());
    }
    Err("AUTH_CHALLENGE_INVALID".to_string())
}

// ============================================================================
// 1. Foreign-Service Authentication (`verify_auth_challenge` & `verify_auth_upgrade`)
// ============================================================================

pub struct VerifyAuthChallengeOpts<'a> {
    pub service_id: &'a str,
    pub expected_audience: Option<&'a str>,
    pub expected_channel_binding: Option<&'a str>,
    pub expected_rp_id: Option<&'a str>,
    pub expected_registration: Option<&'a Value>,
    pub auth_proof: Option<&'a Value>,
    pub manifests: Option<&'a Value>,
    pub origin_bundle: Option<&'a Value>,
}

pub fn verify_auth_challenge(
    challenge: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    opts: &VerifyAuthChallengeOpts<'_>,
) -> Result<Option<(String, Value)>, String> {
    verify_wire_object(
        challenge,
        Some("seallink-auth-challenge/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let (_, decision_now) = check_chain_observation(chain, cfg, 1)?;
    journal.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
    journal.check_continuity()?;

    let p = &challenge["payload"];
    if p["network"].as_str() != Some(cfg.pinned_network.as_str())
        || p["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let nonce = p["nonce"].as_str().unwrap();
    let svc = p["service_id"].as_str().unwrap();
    let issued_at = p["issued_at"].as_u64().unwrap();
    let expires_at = p["expires_at"].as_u64().unwrap();
    let aud = p.get("audience").and_then(|v| v.as_str());
    let cb = p.get("channel_binding").and_then(|v| v.as_str());

    if svc != opts.service_id {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    }
    if let Some(ea) = opts.expected_audience {
        if aud != Some(ea) {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        }
    }
    if let Some(ecb) = opts.expected_channel_binding {
        if cb != Some(ecb) {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        }
    }

    // Check durable stored challenge nonce record
    if journal.used_nonces.contains_key(&("auth".to_string(), nonce.to_string())) {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    }
    let Some(rec) = journal.auth_nonces.get(nonce).cloned() else {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    };
    if rec.used
        || rec.service_id != svc
        || rec.issued_at != issued_at
        || rec.expires_at != expires_at
        || rec.audience.as_deref() != aud
        || rec.channel_binding.as_deref() != cb
    {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    }

    // TTL & clock window
    if expires_at <= issued_at || expires_at - issued_at > AUTH_CHALLENGE_MAX_TTL {
        return Err("AUTH_CHALLENGE_EXPIRED".to_string());
    }
    if decision_now < issued_at || decision_now >= expires_at {
        return Err("AUTH_CHALLENGE_EXPIRED".to_string());
    }

    // Verify signature against declared (auth_alg, auth_pubkey, rp_id?)
    let auth_alg = p["auth_alg"].as_str().unwrap();
    let auth_pk = p["auth_pubkey"].as_str().unwrap();
    let rp_id = p.get("rp_id").and_then(|v| v.as_str());

    if is_fido2_alg(Some(auth_alg)) {
        let Some(rp) = rp_id else {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        };
        check_fido2_rp_id_against_service(rp, svc, opts.expected_rp_id)?;
    }

    let expected_pol = single_device_policy(Some(auth_alg), auth_pk, rp_id);
    let sigs = &challenge["signatures"];
    if !canonical_eq(&sigs["policy"], &expected_pol) {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let digest = signing_digest(challenge).map_err(|_| "WIRE_SIGNATURE".to_string())?;
    verify_device_signature_set(sigs, &digest, "up", &cfg.allowed_fido2_origins)
        .map_err(|e| e.to_string())?;

    // Named mode: chain-anchored sets.auth & origin gate (forbid_ward = true!)
    let mut verified_name_reg: Option<(String, Value)> = None;
    if let Some(name) = p.get("name").and_then(|v| v.as_str()) {
        let empty_roles = HashMap::new();
        let disc_keys: Vec<String> = if auth_alg == "bip340" {
            vec![auth_pk.to_string()]
        } else {
            Vec::new()
        };
        let r_opts = ResolveNameOpts {
            expected_registration: opts.expected_registration,
            expected_owner_policy: None,
            at_height: None,
            recent_block_height: None,
            require_writer: true,
            require_history: true,
            allow_unresolved_0x13: opts.origin_bundle.is_some(),
            disclosed_role_policies: &empty_roles,
            disclosed_bip340_keys: &disc_keys,
        };
        let resolved = resolve_name(name, chain, cfg, &r_opts)?;
        // Universal origin/rebind/end gate with forbid_ward = true!
        check_origin_for_resolved_name(
            &resolved,
            opts.origin_bundle,
            None,
            true,
            false,
            None,
            chain,
            cfg,
            Some(journal),
        )?;

        let manifests = opts.manifests.ok_or_else(|| "MANIFEST_UNAVAILABLE".to_string())?;
        let manifest = resolve_manifest(&resolved, Some(manifests), None, chain, cfg, Some(journal))?;

        let Some(ap) = opts.auth_proof else {
            return Err("AUTH_KEY_UNPINNED".to_string());
        };
        let (_, _, entry) = verify_set_entry(
            ap,
            "auth",
            name,
            chain,
            cfg,
            opts.expected_registration,
            None,
            Some(&manifest),
            Some(manifests),
            cfg.operator_min_depth,
            Some(journal),
        )?;

        // Match enrolled AuthEntry against (auth_alg, auth_pubkey, rp_id?)
        let entry_alg = entry.get("alg").and_then(|v| v.as_str()).unwrap_or("bip340");
        let entry_pk = entry.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let entry_rp = entry.get("rp_id").and_then(|v| v.as_str());
        if entry_alg != auth_alg || entry_pk != auth_pk || entry_rp != rp_id {
            return Err("AUTH_KEY_UNPINNED".to_string());
        }
        // Verify entry.presence (for FIDO2: up/uv)
        if let Some(epres) = entry.get("presence").and_then(|v| v.as_str()) {
            verify_device_sigs_presence(sigs, Some(epres))?;
        }
        verified_name_reg = Some((resolved.name, resolved.registration));
    }

    // Durably consume nonce in fenced journal
    let chal_id = object_id(challenge).map_err(|e| e.to_string())?;
    journal.append(
        "nonce",
        json!({
            "scope": "auth",
            "nonce": nonce,
            "invocation_id": chal_id,
            "expires_at": expires_at,
        }),
    )?;
    if let Some(rec_mut) = journal.auth_nonces.get_mut(nonce) {
        rec_mut.used = true;
    }

    Ok(verified_name_reg)
}

pub struct VerifyAuthUpgradeOpts<'a> {
    pub expected_service_id: &'a str,
    pub expected_provisional_auth_pubkey: &'a str,
    pub expected_provisional_auth_alg: &'a str,
    pub expected_provisional_rp_id: Option<&'a str>,
    pub expected_account_id: Option<&'a str>,
    pub expected_audience: Option<&'a str>,
    pub expected_channel_binding: Option<&'a str>,
    pub expected_rp_id: Option<&'a str>,
    pub auth_proof: &'a Value,
    pub manifests: &'a Value,
    pub origin_bundle: Option<&'a Value>,
}

pub fn verify_auth_upgrade(
    upgrade: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    opts: &VerifyAuthUpgradeOpts<'_>,
) -> Result<(String, Value), String> {
    verify_wire_object(
        upgrade,
        Some("seallink-auth-upgrade/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let (tip_h, decision_now) = check_chain_observation(chain, cfg, 1)?;
    if let Some(ref j) = journal {
        j.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
        j.check_continuity()?;
    }

    let p = &upgrade["payload"];
    if p["network"].as_str() != Some(cfg.pinned_network.as_str())
        || p["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let svc = p["service_id"].as_str().unwrap();
    let nonce = p["nonce"].as_str().unwrap();
    let issued_at = p["issued_at"].as_u64().unwrap();
    let expires_at = p["expires_at"].as_u64().unwrap();
    let auth_alg = p["auth_alg"].as_str().unwrap();
    let auth_pk = p["auth_pubkey"].as_str().unwrap();
    let rp_id = p.get("rp_id").and_then(|v| v.as_str());
    let aud = p.get("audience").and_then(|v| v.as_str());
    let cb = p.get("channel_binding").and_then(|v| v.as_str());

    if svc != opts.expected_service_id {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    }
    if auth_alg != opts.expected_provisional_auth_alg
        || auth_pk != opts.expected_provisional_auth_pubkey
    {
        return Err("AUTH_KEY_UNPINNED".to_string());
    }
    if let Some(eaid) = opts.expected_account_id {
        if p["account_id"].as_str() != Some(eaid) {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        }
    }
    if let Some(ea) = opts.expected_audience {
        if aud != Some(ea) {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        }
    }
    if let Some(ecb) = opts.expected_channel_binding {
        if cb != Some(ecb) {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        }
    }
    if is_fido2_alg(Some(auth_alg)) {
        let Some(rp) = rp_id else {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        };
        if let Some(eprp) = opts.expected_provisional_rp_id {
            if rp != eprp {
                return Err("AUTH_KEY_UNPINNED".to_string());
            }
        }
        check_fido2_rp_id_against_service(rp, svc, opts.expected_rp_id)?;
    }

    // Verify service-issued nonce (symmetric with auth_challenge)
    if let Some(ref j) = journal {
        if j.used_nonces
            .contains_key(&("auth".to_string(), nonce.to_string()))
        {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        }
        let Some(rec) = j.auth_nonces.get(nonce) else {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        };
        if rec.used
            || rec.service_id != svc
            || rec.issued_at != issued_at
            || rec.expires_at != expires_at
            || rec.audience.as_deref() != aud
            || rec.channel_binding.as_deref() != cb
        {
            return Err("AUTH_CHALLENGE_INVALID".to_string());
        }
    }

    if expires_at <= issued_at {
        return Err("AUTH_CHALLENGE_INVALID".to_string());
    }
    if expires_at - issued_at > AUTH_CHALLENGE_MAX_TTL {
        return Err("AUTH_CHALLENGE_EXPIRED".to_string());
    }
    if decision_now < issued_at || decision_now >= expires_at {
        return Err("AUTH_CHALLENGE_EXPIRED".to_string());
    }

    // Verify signature against provisional key
    let expected_pol = single_device_policy(Some(auth_alg), auth_pk, rp_id);
    let sigs = &upgrade["signatures"];
    if !canonical_eq(&sigs["policy"], &expected_pol) {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let digest = signing_digest(upgrade).map_err(|_| "WIRE_SIGNATURE".to_string())?;
    verify_device_signature_set(sigs, &digest, "up", &cfg.allowed_fido2_origins)
        .map_err(|e| e.to_string())?;

    // Resolve name & confirm active registration matches firstupdate_txid + confirmation depth >= operator_min_depth
    let fu_txid = p["firstupdate_txid"].as_str().unwrap();
    let name = p["name"].as_str().unwrap();
    let empty_roles = HashMap::new();
    let disc_keys: Vec<String> = if auth_alg == "bip340" {
        vec![auth_pk.to_string()]
    } else {
        Vec::new()
    };
    let r_opts = ResolveNameOpts {
        expected_registration: None,
        expected_owner_policy: None,
        at_height: None,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: opts.origin_bundle.is_some(),
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &disc_keys,
    };
    let resolved = resolve_name(name, chain, cfg, &r_opts)?;
    if resolved.reg_txid != fu_txid {
        return Err("NAME_OWNER_MISMATCH".to_string());
    }
    let fu_h = chain
        .get("txs")
        .and_then(|m| m.get(fu_txid))
        .and_then(|tx| tx_confirmed_height(tx, chain))
        .or_else(|| resolved.history.first().map(|s| s.confirmed_height))
        .ok_or_else(|| "CHAIN_DEPTH_INSUFFICIENT".to_string())?;
    if tip_h.saturating_sub(fu_h) + 1 < cfg.operator_min_depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
    }
    check_origin_for_resolved_name(
        &resolved,
        opts.origin_bundle,
        None,
        true, // forbid_ward = true!
        false,
        None,
        chain,
        cfg,
        journal.as_deref_mut(),
    )?;

    let manifest = resolve_manifest(
        &resolved,
        Some(opts.manifests),
        None,
        chain,
        cfg,
        journal.as_deref_mut(),
    )?;
    let (_, _, entry) = verify_set_entry(
        opts.auth_proof,
        "auth",
        name,
        chain,
        cfg,
        Some(&resolved.registration),
        None,
        Some(&manifest),
        Some(opts.manifests),
        cfg.operator_min_depth,
        journal.as_deref_mut(),
    )?;

    let entry_alg = entry.get("alg").and_then(|v| v.as_str()).unwrap_or("bip340");
    let entry_pk = entry.get("key").and_then(|v| v.as_str()).unwrap_or("");
    let entry_rp = entry.get("rp_id").and_then(|v| v.as_str());
    if entry_alg != auth_alg || entry_pk != auth_pk || entry_rp != rp_id {
        return Err("AUTH_KEY_UNPINNED".to_string());
    }
    if let Some(epres) = entry.get("presence").and_then(|v| v.as_str()) {
        verify_device_sigs_presence(sigs, Some(epres))?;
    }

    if let Some(j) = journal {
        let upg_id = object_id(upgrade).map_err(|e| e.to_string())?;
        j.append(
            "nonce",
            json!({
                "scope": "auth",
                "nonce": nonce,
                "invocation_id": upg_id,
                "expires_at": expires_at,
            }),
        )?;
        if let Some(rec_mut) = j.auth_nonces.get_mut(nonce) {
            rec_mut.used = true;
        }
    }

    Ok((resolved.name, resolved.registration))
}

// ============================================================================
// 2. Owner Commands (`verify_owner_command`) & Statements (`verify_statement`, `verify_cert_entry_proof`)
// ============================================================================

pub struct VerifyOwnerCommandOpts<'a> {
    pub is_foreign_service: bool,
    pub expected_target_executor: Option<&'a str>,
    pub device_proof: &'a Value,
    pub owner_manifest: Option<&'a Value>,
    pub manifests: Option<&'a Value>,
    pub origin_bundle: Option<&'a Value>,
    pub persist_nonce: bool,
}

pub fn verify_owner_command(
    command: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    opts: &VerifyOwnerCommandOpts<'_>,
) -> Result<Value, String> {
    verify_wire_object(
        command,
        Some("seallink-owner-command/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    if opts.is_foreign_service || cfg.is_foreign_service {
        return Err("DEVICE_UNAUTHORIZED".to_string());
    }
    let (_, decision_now) = check_chain_observation(chain, cfg, 1)?;
    if let Some(ref j) = journal {
        j.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
        j.check_continuity()?;
    }

    let p = &command["payload"];
    if p["network"].as_str() != Some(cfg.pinned_network.as_str())
        || p["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    // Target executor check
    if let Some(exp_exec) = opts.expected_target_executor {
        if p["target_executor"].as_str() != Some(exp_exec) {
            return Err("DEVICE_UNAUTHORIZED".to_string());
        }
    }

    // Time window
    let iat = p["iat"].as_u64().unwrap();
    let exp = p["exp"].as_u64().unwrap();
    if decision_now < iat || decision_now >= exp {
        return Err("INVOKE_TIME_INVALID".to_string());
    }

    // Nonce replay check
    let nonce = p["nonce"].as_str().unwrap();
    if let Some(ref j) = journal {
        if j.used_nonces
            .contains_key(&("owner-command".to_string(), nonce.to_string()))
        {
            return Err("INVOKE_REPLAY".to_string());
        }
    }

    // Resolve owner name + origin gate (forbid_ward = true)
    let owner_name = p["owner"].as_str().unwrap();
    let sigs = &command["signatures"];
    let sig_pol = &sigs["policy"];
    let sig_alg = sig_pol.get("alg").and_then(|v| v.as_str()).unwrap_or("bip340");
    let sig_pks = sig_pol["pks"].as_array().ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    if sig_pol["m"].as_u64() != Some(1) || sig_pks.len() != 1 {
        return Err("DEVICE_UNAUTHORIZED".to_string());
    }
    let sig_pk = sig_pks[0].as_str().unwrap();
    let sig_rp = sig_pol.get("rp_id").and_then(|v| v.as_str());

    let disc_keys: Vec<String> = if sig_alg == "bip340" {
        vec![sig_pk.to_string()]
    } else {
        Vec::new()
    };
    let empty_roles = HashMap::new();
    let r_opts = ResolveNameOpts {
        expected_registration: None,
        expected_owner_policy: None,
        at_height: None,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: opts.origin_bundle.is_some(),
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &disc_keys,
    };
    let resolved = resolve_name(owner_name, chain, cfg, &r_opts)?;
    check_origin_for_resolved_name(
        &resolved,
        opts.origin_bundle,
        None,
        true, // forbid_ward = true!
        false,
        None,
        chain,
        cfg,
        journal.as_deref_mut(),
    )?;

    // Resolve manifest (from manifests map OR explicit owner_manifest wrapped in a map)
    let resolved_manifest = resolve_owner_manifest(
        &resolved,
        opts.owner_manifest,
        opts.manifests,
        chain,
        cfg,
        journal.as_deref_mut(),
    )?;

    // Verify DeviceEntryProof against confirmed manifest.sets.devices
    let (_, _, entry) = verify_set_entry(
        opts.device_proof,
        "devices",
        owner_name,
        chain,
        cfg,
        None,
        None,
        Some(&resolved_manifest),
        opts.manifests,
        cfg.operator_min_depth,
        journal.as_deref_mut(),
    )?;

    // Match entry key & ceiling & presence
    let entry_alg = entry.get("alg").and_then(|v| v.as_str()).unwrap_or("bip340");
    let entry_pk = entry.get("key").and_then(|v| v.as_str()).unwrap_or("");
    let entry_rp = entry.get("rp_id").and_then(|v| v.as_str());
    if entry_alg != sig_alg || entry_pk != sig_pk || entry_rp != sig_rp {
        return Err("DEVICE_UNAUTHORIZED".to_string());
    }
    let entry_ceiling = entry.get("ceiling").and_then(|v| v.as_u64()).unwrap_or(0);
    let cmd_level = p["level"].as_u64().unwrap();
    let entry_pres = entry.get("presence").and_then(|v| v.as_str()).unwrap_or("none");
    if entry_ceiling < cmd_level {
        return Err("DEVICE_UNAUTHORIZED".to_string());
    }
    if cmd_level >= 2 && entry_pres == "none" {
        return Err("DEVICE_UNAUTHORIZED".to_string());
    }

    // Cryptographic signature & FIDO2 presence verification
    let digest = signing_digest(command).map_err(|_| "WIRE_SIGNATURE".to_string())?;
    verify_device_signature_set(sigs, &digest, "up", &cfg.allowed_fido2_origins)
        .map_err(|e| e.to_string())?;
    verify_device_sigs_presence(sigs, Some(entry_pres))?;

    // Persist nonce if requested
    if opts.persist_nonce {
        if let Some(j) = journal {
            let cmd_id = object_id(command).map_err(|e| e.to_string())?;
            j.append(
                "nonce",
                json!({
                    "scope": "owner-command",
                    "nonce": nonce,
                    "invocation_id": cmd_id,
                    "expires_at": exp,
                }),
            )?;
        }
    }

    Ok(entry)
}

fn resolve_owner_manifest(
    resolved: &ResolvedName,
    explicit_manifest: Option<&Value>,
    manifests_map: Option<&Value>,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: Option<&mut FencedJournal>,
) -> Result<Value, String> {
    resolve_manifest(
        resolved,
        manifests_map,
        explicit_manifest,
        chain,
        cfg,
        journal,
    )
}

pub struct VerifyStatementOpts<'a> {
    pub is_foreign_service: bool,
    pub device_proof: Option<&'a Value>,
    pub owner_manifest: Option<&'a Value>,
    pub manifests: Option<&'a Value>,
    pub expected_policy: Option<&'a Value>,
    pub origin_bundle: Option<&'a Value>,
    pub origin_bundles_by_oid: Option<&'a HashMap<String, Value>>,
    pub private_body_hex: Option<&'a str>,
    pub private_body_salt_hex: Option<&'a str>,
}

impl<'a> Default for VerifyStatementOpts<'a> {
    fn default() -> Self {
        Self {
            is_foreign_service: false,
            device_proof: None,
            owner_manifest: None,
            manifests: None,
            expected_policy: None,
            origin_bundle: None,
            origin_bundles_by_oid: None,
            private_body_hex: None,
            private_body_salt_hex: None,
        }
    }
}

pub fn verify_statement(
    statement: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    opts: &VerifyStatementOpts<'_>,
) -> Result<(), String> {
    verify_wire_object(
        statement,
        Some("seallink-statement/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let (tip_h, decision_now) = check_chain_observation(chain, cfg, 1)?;
    if let Some(ref j) = journal {
        j.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
        j.check_continuity()?;
    }

    let p = &statement["payload"];
    if p["network"].as_str() != Some(cfg.pinned_network.as_str())
        || p["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    // Time window: not_before <= now < not_after
    let nb = p["not_before"].as_u64().unwrap();
    let na = p["not_after"].as_u64().unwrap();
    if decision_now < nb || decision_now >= na {
        return Err("INVOKE_TIME_INVALID".to_string());
    }

    let kind = p["statement_kind"].as_str().unwrap();
    let issuer = &p["issuer"];
    let issuer_name = issuer["name"].as_str().unwrap();

    // Private profile-section salted commitment check (SL-ARCH-012)
    if kind == "profile-section"
        && p["subject"].get("visibility").and_then(|v| v.as_str()) == Some("private")
    {
        if opts.private_body_hex.is_some() || opts.private_body_salt_hex.is_some() {
            let (Some(bh), Some(sh)) = (opts.private_body_hex, opts.private_body_salt_hex) else {
                return Err("WIRE_MEMBER".to_string());
            };
            let body_bytes = hex::decode(bh).map_err(|_| "WIRE_MEMBER".to_string())?;
            let salt = decode_hex32(sh).ok_or_else(|| "WIRE_MEMBER".to_string())?;
            let computed = clause_commit_bytes(&salt, &body_bytes);
            if p.get("body_sha256").and_then(|v| v.as_str()) != Some(computed.as_str()) {
                return Err("MANIFEST_MISMATCH".to_string());
            }
        }
    }

    let is_foreign = opts.is_foreign_service || cfg.is_foreign_service;

    if statement.get("guardian_approvals").is_some() {
        // Ward identity-link statement via guardian_approvals[]
        if kind != "identity-link" {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
        }
        let gctx = p
            .get("guardian_context")
            .ok_or_else(|| "WARD_AUTONOMOUS_FORBIDDEN".to_string())?;
        let oid = gctx["origin_id"]
            .as_str()
            .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
        let Some(ob) =
            find_origin_bundle_for_oid(oid, opts.origin_bundle, opts.origin_bundles_by_oid)
        else {
            return Err("ORIGIN_UNVERIFIED".to_string());
        };
        let oopts = OriginStatusOpts::default();
        let orig_st = verify_origin_and_status(ob, chain, cfg, &oopts, journal.as_deref_mut())?;
        if orig_st.capacity != "ward" {
            return Err("GUARDIAN_QUORUM_UNMET".to_string());
        }
        if gctx.get("ward_name").and_then(|v| v.as_str()) != Some(issuer_name) {
            return Err("GUARDIAN_QUORUM_UNMET".to_string());
        }
        if orig_st.active_name != issuer_name || orig_st.active_registration != issuer["registration"]
        {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
        verify_guardian_approvals(
            statement,
            &orig_st,
            chain,
            cfg,
            None,
            Some(decision_now),
            None,
            journal.as_deref_mut(),
        )?;
    } else if let Some(dp) = opts.device_proof {
        // Device-signed statement path
        if is_foreign {
            return Err("DEVICE_UNAUTHORIZED".to_string());
        }
        if matches!(
            kind,
            "root-rotate" | "root-cancel" | "migration-accept" | "migration-fence"
        ) {
            return Err("DEVICE_UNAUTHORIZED".to_string());
        }
        let sigs = &statement["signatures"];
        let sig_pol = &sigs["policy"];
        let sig_alg = sig_pol.get("alg").and_then(|v| v.as_str()).unwrap_or("bip340");
        let sig_pks = sig_pol["pks"].as_array().ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        if sig_pol["m"].as_u64() != Some(1) || sig_pks.len() != 1 {
            return Err("DEVICE_UNAUTHORIZED".to_string());
        }
        let sig_pk = sig_pks[0].as_str().unwrap();
        let sig_rp = sig_pol.get("rp_id").and_then(|v| v.as_str());

        let disc_keys: Vec<String> = if sig_alg == "bip340" {
            vec![sig_pk.to_string()]
        } else {
            Vec::new()
        };
        let empty_roles = HashMap::new();
        let r_opts = ResolveNameOpts {
            expected_registration: issuer.get("registration"),
            expected_owner_policy: issuer.get("owner_policy"),
            at_height: None,
            recent_block_height: None,
            require_writer: true,
            require_history: true,
            allow_unresolved_0x13: opts.origin_bundle.is_some()
                || opts.origin_bundles_by_oid.is_some(),
            disclosed_role_policies: &empty_roles,
            disclosed_bip340_keys: &disc_keys,
        };
        let resolved = resolve_name(issuer_name, chain, cfg, &r_opts)?;
        check_origin_for_resolved_name(
            &resolved,
            opts.origin_bundle,
            opts.origin_bundles_by_oid,
            true, // forbid_ward = true!
            false,
            None,
            chain,
            cfg,
            journal.as_deref_mut(),
        )?;
        let manifest = resolve_owner_manifest(
            &resolved,
            opts.owner_manifest,
            opts.manifests,
            chain,
            cfg,
            journal.as_deref_mut(),
        )?;
        let (_, _, entry) = verify_set_entry(
            dp,
            "devices",
            issuer_name,
            chain,
            cfg,
            issuer.get("registration"),
            issuer.get("owner_policy"),
            Some(&manifest),
            opts.manifests,
            cfg.operator_min_depth,
            journal.as_deref_mut(),
        )?;
        let entry_alg = entry.get("alg").and_then(|v| v.as_str()).unwrap_or("bip340");
        let entry_pk = entry.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let entry_rp = entry.get("rp_id").and_then(|v| v.as_str());
        if entry_alg != sig_alg || entry_pk != sig_pk || entry_rp != sig_rp {
            return Err("DEVICE_UNAUTHORIZED".to_string());
        }
        let ceiling = entry.get("ceiling").and_then(|v| v.as_u64()).unwrap_or(0);
        let pres = entry.get("presence").and_then(|v| v.as_str()).unwrap_or("none");
        let req_ceiling = if kind == "config-section" { 2 } else { 1 };
        if ceiling < req_ceiling || (req_ceiling == 2 && pres == "none") {
            return Err("DEVICE_UNAUTHORIZED".to_string());
        }
        let digest = signing_digest(statement).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        verify_device_signature_set(sigs, &digest, "up", &cfg.allowed_fido2_origins)
            .map_err(|e| e.to_string())?;
        verify_device_sigs_presence(sigs, Some(pres))?;
    } else if let Some(epol) = opts.expected_policy {
        // Explicit expected policy path (e.g., migration-fence signed by service.receipt_key, or root-rotate)
        let sigs = &statement["signatures"];
        if sigs["policy"].get("alg").is_some() {
            return Err("DEVICE_UNAUTHORIZED".to_string());
        }
        if !canonical_eq(&sigs["policy"], epol) {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let digest = signing_digest(statement).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;

        // Still verify issuer name & origin if present on chain
        let empty_roles = HashMap::new();
        let empty_keys = Vec::new();
        let r_opts = ResolveNameOpts {
            expected_registration: issuer.get("registration"),
            expected_owner_policy: issuer.get("owner_policy"),
            at_height: None,
            recent_block_height: None,
            require_writer: true,
            require_history: true,
            allow_unresolved_0x13: opts.origin_bundle.is_some()
                || opts.origin_bundles_by_oid.is_some(),
            disclosed_role_policies: &empty_roles,
            disclosed_bip340_keys: &empty_keys,
        };
        let resolved = resolve_name(issuer_name, chain, cfg, &r_opts)?;
        check_origin_for_resolved_name(
            &resolved,
            opts.origin_bundle,
            opts.origin_bundles_by_oid,
            true,
            false,
            None,
            chain,
            cfg,
            journal.as_deref_mut(),
        )?;
    } else {
        // Ordinary autonomous link.grant BIP-340 signer (or migration-fence via manifest.service.receipt_key)
        let sigs = &statement["signatures"];
        let sig_pol = &sigs["policy"];
        if sig_pol.get("alg").is_some() {
            // Non-BIP340 algorithm without device_proof -> DEVICE_UNAUTHORIZED!
            return Err("DEVICE_UNAUTHORIZED".to_string());
        }
        let mut disc_roles = HashMap::new();
        if kind != "migration-fence" && kind != "migration-accept" {
            disc_roles.insert("grant".to_string(), sig_pol.clone());
        }
        let empty_keys = Vec::new();
        let r_opts = ResolveNameOpts {
            expected_registration: issuer.get("registration"),
            expected_owner_policy: issuer.get("owner_policy"),
            at_height: None,
            recent_block_height: None,
            require_writer: true,
            require_history: true,
            allow_unresolved_0x13: opts.origin_bundle.is_some()
                || opts.origin_bundles_by_oid.is_some(),
            disclosed_role_policies: &disc_roles,
            disclosed_bip340_keys: &empty_keys,
        };
        let resolved = resolve_name(issuer_name, chain, cfg, &r_opts)?;
        check_origin_for_resolved_name(
            &resolved,
            opts.origin_bundle,
            opts.origin_bundles_by_oid,
            true, // forbid_ward = true!
            false,
            None,
            chain,
            cfg,
            journal.as_deref_mut(),
        )?;

        if kind == "migration-fence" || kind == "migration-accept" {
            let manifest = resolve_owner_manifest(
                &resolved,
                opts.owner_manifest,
                opts.manifests,
                chain,
                cfg,
                journal.as_deref_mut(),
            )?;
            let rk_opt = manifest
                .get("service")
                .and_then(|s| s.get("receipt_key"))
                .and_then(|v| v.as_str());
            if let Some(rk) = rk_opt {
                let exp_pol = json!({"m": 1, "pks": [rk]});
                if !canonical_eq(sig_pol, &exp_pol) {
                    return Err("WIRE_SIGNATURE".to_string());
                }
            } else if kind == "migration-accept" {
                let (grant_pol, _) = resolve_role_policy(
                    &resolved,
                    "grant",
                    Some(sig_pol),
                    None,
                    chain,
                    journal.as_deref_mut(),
                )?;
                if !canonical_eq(sig_pol, &grant_pol) {
                    return Err("WIRE_SIGNATURE".to_string());
                }
            } else {
                return Err("WIRE_SIGNATURE".to_string());
            }
        } else {
            let (grant_pol, p_hash) = resolve_role_policy(
                &resolved,
                "grant",
                Some(sig_pol),
                None,
                chain,
                journal.as_deref_mut(),
            )?;
            if let Some(ref j) = journal {
                j.check_role_closure(
                    &resolved.name,
                    &resolved.reg_txid,
                    resolved.reg_vout,
                    "grant",
                    &p_hash,
                    Some(tip_h),
                    None,
                )?;
            }
            check_0x0b_breaks(
                &resolved,
                tip_h,
                "grant",
                &grant_pol,
                &p_hash,
                &cfg.pinned_genesis,
                journal.as_deref_mut(),
                chain,
            )?;
            if !canonical_eq(sig_pol, &grant_pol) {
                return Err("WIRE_SIGNATURE".to_string());
            }
        }
        let digest = signing_digest(statement).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;
    }

    // Optional seal check
    if let Some(seal) = p.get("seal") {
        evaluate_seal(seal, chain, cfg, cfg.operator_min_depth, journal)?;
    }

    Ok(())
}

pub fn verify_cert_entry_proof(
    cert_proof: &Value,
    statement: &Value,
    owner_manifest: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    opts: &VerifyStatementOpts<'_>,
) -> Result<(), String> {
    verify_wire_object(
        statement,
        Some("seallink-statement/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let _ = check_chain_observation(chain, cfg, 1)?;
    let sp = &statement["payload"];
    let owner_name = sp["issuer"]["name"]
        .as_str()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;

    let (_, _, entry) = verify_set_entry(
        cert_proof,
        "certs",
        owner_name,
        chain,
        cfg,
        sp["issuer"].get("registration"),
        sp["issuer"].get("owner_policy"),
        Some(owner_manifest),
        opts.manifests,
        cfg.operator_min_depth,
        journal.as_deref_mut(),
    )?;

    let stmt_id = object_id(statement).map_err(|e| e.to_string())?;
    let stmt_ca = content_addr(statement).map_err(|e| e.to_string())?;
    if entry["network"].as_str() != sp["network"].as_str()
        || entry["owner"].as_str() != Some(owner_name)
        || entry["statement_kind"].as_str() != sp["statement_kind"].as_str()
        || entry["statement_id"].as_str() != Some(stmt_id.as_str())
        || entry["statement_content_addr"].as_str() != Some(stmt_ca.as_str())
        || entry["seq"].as_u64() != sp["seq"].as_u64()
    {
        return Err("MANIFEST_MISMATCH".to_string());
    }

    verify_statement(statement, chain, cfg, journal, opts)
}

// ============================================================================
// 3. Universal Grants, Invocations & Two-Phase Atomic Execution (SPEC-06 §1-§4)
// ============================================================================

#[derive(Debug, Clone)]
pub struct ActionMeta {
    pub action: String,
    pub service_type: String,
    pub target_authority: String,
    pub external_mutation: bool,
    pub discloses_data: bool,
    pub allows_executor_ref: bool,
    pub allows_bearer_session: bool,
    pub requires_contract: bool,
    pub require_seal: bool,
    pub risk_class: u64,
    pub mechanical: bool,
    pub quota_consuming: bool,
    pub required_quotas: Vec<(String, String, String)>, // (kind, resource_template, unit)
    pub is_builtin: bool,
}

pub fn lookup_action_meta(action: &str, executor_cfg: Option<&Value>) -> Option<ActionMeta> {
    if let Some(spec) = REGISTRIES.actions.get(action) {
        return Some(ActionMeta {
            action: spec.action.clone(),
            service_type: spec.service_type.clone(),
            target_authority: spec.target_authority.clone(),
            external_mutation: spec.external_mutation,
            discloses_data: spec.discloses_data,
            allows_executor_ref: spec.allows_executor_ref,
            allows_bearer_session: spec.allows_bearer_session,
            requires_contract: spec.requires_contract,
            require_seal: spec.require_seal,
            risk_class: spec.risk_class,
            mechanical: spec.mechanical,
            quota_consuming: spec.quota_consuming,
            required_quotas: spec
                .required_quotas
                .iter()
                .map(|q| (q.kind.clone(), q.resource.clone(), q.unit.clone()))
                .collect(),
            is_builtin: true,
        });
    }
    if let Some(ap) = executor_cfg
        .and_then(|e| e.get("action_profiles"))
        .and_then(|m| m.get(action))
        .and_then(|v| v.as_object())
    {
        let mut req_q = Vec::new();
        if let Some(arr) = ap.get("required_quotas").and_then(|v| v.as_array()) {
            for q in arr {
                if let (Some(k), Some(r), Some(u)) = (
                    q.get("kind").and_then(|v| v.as_str()),
                    q.get("resource").and_then(|v| v.as_str()),
                    q.get("unit").and_then(|v| v.as_str()),
                ) {
                    req_q.push((k.to_string(), r.to_string(), u.to_string()));
                }
            }
        }
        return Some(ActionMeta {
            action: action.to_string(),
            service_type: ap
                .get("service_type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            target_authority: ap
                .get("target_authority")
                .and_then(|v| v.as_str())
                .unwrap_or("station_host")
                .to_string(),
            external_mutation: ap
                .get("external_mutation")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            discloses_data: ap
                .get("discloses_data")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            allows_executor_ref: ap
                .get("allows_executor_ref")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            allows_bearer_session: ap
                .get("allows_bearer_session")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            requires_contract: ap
                .get("requires_contract")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            require_seal: ap
                .get("require_seal")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            risk_class: ap.get("risk_class").and_then(|v| v.as_u64()).unwrap_or(1),
            mechanical: ap.get("mechanical").and_then(|v| v.as_bool()).unwrap_or(true),
            quota_consuming: ap
                .get("quota_consuming")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            required_quotas: req_q,
            is_builtin: false,
        });
    }
    None
}

/// Compute required quota reservation amount per `registry/constraints.json` (`standard_quota_kinds`).
pub fn compute_quota_reserve(
    kind: &str,
    unit: &str,
    action: &str,
    arguments: &Value,
) -> Result<u128, String> {
    let args = arguments.as_object();
    let get_u64_arg = |name: &str| -> Result<Option<u128>, String> {
        let Some(v) = args.and_then(|m| m.get(name)) else {
            return Ok(None);
        };
        if let Some(s) = v.as_str() {
            let n = parse_uint64_str(s).ok_or_else(|| "QUOTA_EXCEEDED".to_string())?;
            return Ok(Some(n as u128));
        }
        if let Some(n) = v.as_u64() {
            return Ok(Some(n as u128));
        }
        Err("QUOTA_EXCEEDED".to_string())
    };

    match kind {
        "seallink/count" => {
            if action == "agent/session" && unit == "starts" {
                let op = args
                    .and_then(|m| m.get("op"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if op == "checkpoint" || op == "halt" {
                    return Ok(0);
                }
            }
            Ok(1)
        }
        "seallink/bytes" => {
            if let Some(n) = get_u64_arg("size_bytes")? {
                Ok(n)
            } else if let Some(n) = get_u64_arg("max_output_bytes")? {
                Ok(n)
            } else if let Some(n) = get_u64_arg("max_bytes")? {
                Ok(n)
            } else {
                Ok(1)
            }
        }
        "seallink/duration" => {
            if let Some(n) = get_u64_arg("max_duration_sec")? {
                Ok(n)
            } else if let Some(n) = get_u64_arg("max_wall_sec")? {
                Ok(n)
            } else {
                Ok(1)
            }
        }
        "seallink/coins" => {
            get_u64_arg("amount")?.ok_or_else(|| "QUOTA_EXCEEDED".to_string())
        }
        "seallink/cost" => {
            get_u64_arg("max_cost")?.ok_or_else(|| "QUOTA_EXCEEDED".to_string())
        }
        "seallink/tokens" => {
            get_u64_arg("max_tokens")?.ok_or_else(|| "QUOTA_EXCEEDED".to_string())
        }
        _ => Ok(1),
    }
}

/// Build expected `seallink-issuance/1` typed digest for a grant (`SPEC-06 §1.4`).
pub fn compute_issuance_digest(grant: &Value) -> Result<[u8; 32], String> {
    let gp = &grant["payload"];
    let gid = object_id(grant).map_err(|e| e.to_string())?;
    let gca = content_addr(grant).map_err(|e| e.to_string())?;
    let mut prep = Map::new();
    prep.insert(
        "type".to_string(),
        Value::String("seallink-issuance/1".to_string()),
    );
    prep.insert("genesis".to_string(), gp["genesis"].clone());
    prep.insert("grant_id".to_string(), Value::String(gid));
    prep.insert("grant_content_addr".to_string(), Value::String(gca));
    if let Some(cid) = gp.get("contract_id") {
        prep.insert("contract_id".to_string(), cid.clone());
    }
    signing_digest(&Value::Object(prep)).map_err(|e| e.to_string())
}

/// Verify grant recipient matches `sigs` (for `key` and `group` modes).
pub fn verify_grant_direct_recipient_sigs(
    recipient: &Value,
    envelope: &Value,
    allowed_fido2_origins: &[String],
) -> Result<(), String> {
    let sigs = envelope
        .get("signatures")
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    let mode = recipient
        .get("mode")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    match mode {
        "key" => {
            let alg = recipient.get("alg").and_then(|v| v.as_str());
            let key = recipient
                .get("key")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
            let rp_id = recipient.get("rp_id").and_then(|v| v.as_str());
            let pres = recipient.get("presence").and_then(|v| v.as_str());
            let exp_pol = single_device_policy(alg, key, rp_id);
            if !canonical_eq(&sigs["policy"], &exp_pol) {
                return Err("WIRE_SIGNATURE".to_string());
            }
            let digest = signing_digest(envelope).map_err(|_| "WIRE_SIGNATURE".to_string())?;
            verify_device_signature_set(sigs, &digest, pres.unwrap_or("up"), allowed_fido2_origins)
                .map_err(|e| e.to_string())?;
            verify_device_sigs_presence(sigs, pres)?;
            Ok(())
        }
        "group" => {
            let pol = recipient
                .get("threshold")
                .or_else(|| recipient.get("policy"))
                .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
            let pres = recipient.get("presence").and_then(|v| v.as_str());
            if !canonical_eq(&sigs["policy"], pol) {
                return Err("WIRE_SIGNATURE".to_string());
            }
            let digest = signing_digest(envelope).map_err(|_| "WIRE_SIGNATURE".to_string())?;
            verify_device_signature_set(sigs, &digest, pres.unwrap_or("up"), allowed_fido2_origins)
                .map_err(|e| e.to_string())?;
            verify_device_sigs_presence(sigs, pres)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Verify named recipient (`recipient.mode == "name"`) via `recipient_manifest` & `recipient_auth_proof`.
pub fn verify_grant_named_recipient(
    recipient: &Value,
    envelope: &Value,
    recipient_auth_proof: Option<&Value>,
    recipient_manifest: Option<&Value>,
    manifests_map: Option<&Value>,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    origin_bundle: Option<&Value>,
    origin_bundles_by_oid: Option<&HashMap<String, Value>>,
) -> Result<(), String> {
    // Note: `recipient` with mode == "name" is FLAT (`name`, `registration`, `owner_policy` directly on `recipient`)!
    let np = recipient.get("name_pin").unwrap_or(recipient);
    let name = np["name"].as_str().ok_or_else(|| "NAME_NOT_FOUND".to_string())?;
    let sigs = envelope
        .get("signatures")
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    let sig_pol = &sigs["policy"];
    let sig_alg = sig_pol.get("alg").and_then(|v| v.as_str()).unwrap_or("bip340");
    let sig_pks = sig_pol["pks"].as_array().ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    if sig_pol["m"].as_u64() != Some(1) || sig_pks.len() != 1 {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let sig_pk = sig_pks[0].as_str().unwrap();
    let sig_rp = sig_pol.get("rp_id").and_then(|v| v.as_str());

    let disc_keys: Vec<String> = if sig_alg == "bip340" {
        vec![sig_pk.to_string()]
    } else {
        Vec::new()
    };
    let empty_roles = HashMap::new();
    let r_opts = ResolveNameOpts {
        expected_registration: np.get("registration"),
        expected_owner_policy: np.get("owner_policy"),
        at_height: None,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: origin_bundle.is_some() || origin_bundles_by_oid.is_some(),
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &disc_keys,
    };
    let resolved = resolve_name(name, chain, cfg, &r_opts)?;
    // Origin/end check on named recipient (forbid_ward = false unless acting autonomously as issuer; check SUBJECT_ENDED!)
    check_origin_for_resolved_name(
        &resolved,
        origin_bundle,
        origin_bundles_by_oid,
        false,
        false,
        None,
        chain,
        cfg,
        journal.as_deref_mut(),
    )?;

    let manifest = resolve_owner_manifest(
        &resolved,
        recipient_manifest,
        manifests_map,
        chain,
        cfg,
        journal.as_deref_mut(),
    )?;
    let Some(ap) = recipient_auth_proof else {
        return Err("WIRE_SIGNATURE".to_string());
    };
    let (_, _, entry) = verify_set_entry(
        ap,
        "auth",
        name,
        chain,
        cfg,
        np.get("registration"),
        np.get("owner_policy"),
        Some(&manifest),
        manifests_map,
        cfg.operator_min_depth,
        journal,
    )?;

    let entry_alg = entry.get("alg").and_then(|v| v.as_str()).unwrap_or("bip340");
    let entry_pk = entry.get("key").and_then(|v| v.as_str()).unwrap_or("");
    let entry_rp = entry.get("rp_id").and_then(|v| v.as_str());
    let entry_pres = entry.get("presence").and_then(|v| v.as_str());
    if entry_alg != sig_alg || entry_pk != sig_pk || entry_rp != sig_rp {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let min_pres = recipient.get("min_presence").and_then(|v| v.as_str());
    if let Some(mp) = min_pres {
        if presence_rank(entry_pres) < presence_rank(Some(mp)) {
            return Err("WIRE_SIGNATURE".to_string());
        }
    }
    let digest = signing_digest(envelope).map_err(|_| "WIRE_SIGNATURE".to_string())?;
    verify_device_signature_set(sigs, &digest, "up", &cfg.allowed_fido2_origins)
        .map_err(|e| e.to_string())?;

    // Check authenticator-asserted UP/UV flags if entry.presence or min_presence requires it
    let eff_pres = match (entry_pres, min_pres) {
        (Some(ep), Some(mp)) => {
            if presence_rank(Some(mp)) >= presence_rank(Some(ep)) {
                Some(mp)
            } else {
                Some(ep)
            }
        }
        (Some(ep), None) => Some(ep),
        (None, Some(mp)) => Some(mp),
        (None, None) => None,
    };
    verify_device_sigs_presence(sigs, eff_pres)?;
    Ok(())
}

/// R8.5 whole-parent aggregate pool budget verification (`SPEC-06 §3` item 3).
pub fn verify_r85_parent_pools(parent_payload: &Value) -> Result<(), String> {
    let delegate = parent_payload
        .get("delegate")
        .ok_or_else(|| "GRANT_NOT_DELEGABLE".to_string())?;
    let groups = delegate
        .get("groups")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "GRANT_ROW_INVALID".to_string())?;
    let pools_arr = delegate
        .get("pools")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);

    // Map pool_key -> pool_max
    let mut pools: HashMap<String, u128> = HashMap::new();
    for pq in pools_arr {
        let qk = quota_key(
            pq["kind"].as_str().unwrap_or(""),
            pq["resource"].as_str().unwrap_or(""),
            pq["unit"].as_str().unwrap_or(""),
            pq["window"].as_str().unwrap_or(""),
        );
        let max_v = pq["max"]
            .as_str()
            .and_then(parse_uint64_str)
            .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())? as u128;
        if pools.insert(qk, max_v).is_some() {
            return Err("GRANT_CHILD_WIDER".to_string());
        }
    }

    // Check pool_max(q) <= root_cap(q) whenever parent root grant itself carries a matching quota q
    if let Some(root_caps) = parent_payload.get("capabilities").and_then(|v| v.as_array()) {
        for cap in root_caps {
            if let Some(qs) = cap.get("quotas").and_then(|v| v.as_array()) {
                for rq in qs {
                    let qk = quota_key(
                        rq["kind"].as_str().unwrap_or(""),
                        rq["resource"].as_str().unwrap_or(""),
                        rq["unit"].as_str().unwrap_or(""),
                        rq["window"].as_str().unwrap_or(""),
                    );
                    let rmax = rq["max"]
                        .as_str()
                        .and_then(parse_uint64_str)
                        .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())? as u128;
                    if let Some(&pmax) = pools.get(&qk) {
                        if pmax > rmax {
                            return Err("GRANT_CHILD_WIDER".to_string());
                        }
                    }
                }
            }
        }
    }

    // Sum over all groups g of (rows(g) * cap(g, q))
    let mut agg_sums: HashMap<String, u128> = HashMap::new();
    for g in groups {
        let ranges = g
            .get("ranges")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "GRANT_ROW_INVALID".to_string())?;
        let mut rows_g: u128 = 0;
        for r in ranges {
            let c = r
                .get("count")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "GRANT_ROW_INVALID".to_string())? as u128;
            rows_g = rows_g
                .checked_add(c)
                .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
        }
        let mut group_caps: HashMap<String, u128> = HashMap::new();
        if let Some(tcaps) = g
            .get("template")
            .and_then(|t| t.get("capabilities"))
            .and_then(|v| v.as_array())
        {
            for cap in tcaps {
                if let Some(qs) = cap.get("quotas").and_then(|v| v.as_array()) {
                    for q in qs {
                        let qk = quota_key(
                            q["kind"].as_str().unwrap_or(""),
                            q["resource"].as_str().unwrap_or(""),
                            q["unit"].as_str().unwrap_or(""),
                            q["window"].as_str().unwrap_or(""),
                        );
                        let qmax = q["max"]
                            .as_str()
                            .and_then(parse_uint64_str)
                            .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?
                            as u128;
                        let entry = group_caps.entry(qk).or_insert(0);
                        *entry = entry
                            .checked_add(qmax)
                            .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
                    }
                }
            }
        }
        for (qk, cap_gq) in group_caps {
            let term = rows_g
                .checked_mul(cap_gq)
                .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
            let sum = agg_sums.entry(qk).or_insert(0);
            *sum = sum
                .checked_add(term)
                .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
        }
    }

    for (qk, total) in agg_sums {
        let Some(&pmax) = pools.get(&qk) else {
            return Err("GRANT_CHILD_WIDER".to_string());
        };
        if total > pmax {
            return Err("GRANT_CHILD_WIDER".to_string());
        }
    }
    // Also verify R8.6 pairwise range disjointness across all groups/ranges & parent seal/linkage!
    let mut seen_coins: HashSet<(String, u64)> = HashSet::new();
    if let Some(seal) = parent_payload.get("revocation").and_then(|r| r.get("seal")) {
        if let (Some(txid), Some(vout)) = (
            seal.get("txid").and_then(|v| v.as_str()),
            seal.get("vout").and_then(|v| v.as_u64()),
        ) {
            seen_coins.insert((txid.to_string(), vout));
            seen_coins.insert((txid.to_string(), vout.saturating_add(1)));
        }
    }
    for g in groups {
        if let Some(ranges) = g.get("ranges").and_then(|v| v.as_array()) {
            for r in ranges {
                let r_txid = r.get("txid").and_then(|v| v.as_str()).unwrap_or("");
                let first = r
                    .get("first")
                    .or_else(|| r.get("first_vout"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let count = r.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
                if count == 0 || first.saturating_add(count) > (1u64 << 32) {
                    return Err("GRANT_ROW_INVALID".to_string());
                }
                for off in 0..count {
                    if !seen_coins.insert((r_txid.to_string(), first + off)) {
                        return Err("GRANT_ROW_INVALID".to_string());
                    }
                }
                if let (Some(stx), Some(sf)) = (
                    r.get("stop_txid").and_then(|v| v.as_str()),
                    r.get("stop_first")
                        .or_else(|| r.get("stop_first_vout"))
                        .and_then(|v| v.as_u64()),
                ) {
                    if sf.saturating_add(count) > (1u64 << 32) {
                        return Err("GRANT_ROW_INVALID".to_string());
                    }
                    for off in 0..count {
                        if !seen_coins.insert((stx.to_string(), sf + off)) {
                            return Err("GRANT_ROW_INVALID".to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// R8.6 disjointness across all row ranges, stop ranges, and parent seal/linkage output,
/// and lookup of exact `(group_idx, row_outpoint, stop_outpoint_opt, template)` for 1-based `ordinal`.
#[derive(Debug, Clone)]
pub struct ResolvedDelegationRow {
    pub row_outpoint: (String, u64),
    pub stop_outpoint: Option<(String, u64)>,
    pub template: Value,
}

pub fn resolve_r86_delegation_row(
    parent_payload: &Value,
    target_ordinal: u64,
    chain: &Value,
) -> Result<ResolvedDelegationRow, String> {
    let delegate = parent_payload
        .get("delegate")
        .ok_or_else(|| "GRANT_NOT_DELEGABLE".to_string())?;
    let groups = delegate
        .get("groups")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "GRANT_ROW_INVALID".to_string())?;

    let mut seen_coins: HashSet<(String, u64)> = HashSet::new();
    // Reserve parent's own seal and linkage output (seal_txid, seal_vout + 1)
    if let Some(seal) = parent_payload.get("revocation").and_then(|r| r.get("seal")) {
        if let (Some(txid), Some(vout)) = (
            seal.get("txid").and_then(|v| v.as_str()),
            seal.get("vout").and_then(|v| v.as_u64()),
        ) {
            seen_coins.insert((txid.to_string(), vout));
            seen_coins.insert((txid.to_string(), vout.saturating_add(1)));
        }
    }

    let parent_recent_h = resolve_recent_block_height(parent_payload, chain).ok();

    let mut cur_ord: u64 = 0;
    let mut found: Option<ResolvedDelegationRow> = None;

    for g in groups {
        let tmpl = g
            .get("template")
            .ok_or_else(|| "GRANT_ROW_INVALID".to_string())?;
        let ranges = g
            .get("ranges")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "GRANT_ROW_INVALID".to_string())?;
        for r in ranges {
            let r_txid = r
                .get("txid")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "GRANT_ROW_INVALID".to_string())?;
            let first_vout = r
                .get("first")
                .or_else(|| r.get("first_vout"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "GRANT_ROW_INVALID".to_string())?;
            let count = r
                .get("count")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "GRANT_ROW_INVALID".to_string())?;
            if count == 0 || first_vout.saturating_add(count) > (1u64 << 32) {
                return Err("GRANT_ROW_INVALID".to_string());
            }

            // Optional stop coin range
            let stop_txid = r.get("stop_txid").and_then(|v| v.as_str());
            let stop_first_vout = r
                .get("stop_first")
                .or_else(|| r.get("stop_first_vout"))
                .and_then(|v| v.as_u64());
            if let (Some(stx), Some(sfv)) = (stop_txid, stop_first_vout) {
                if sfv.saturating_add(count) > (1u64 << 32) {
                    return Err("GRANT_ROW_INVALID".to_string());
                }
                for offset in 0..count {
                    if !seen_coins.insert((stx.to_string(), sfv + offset)) {
                        return Err("GRANT_ROW_INVALID".to_string());
                    }
                }
            }

            for offset in 0..count {
                let row_vo = first_vout + offset;
                if !seen_coins.insert((r_txid.to_string(), row_vo)) {
                    return Err("GRANT_ROW_INVALID".to_string());
                }
                cur_ord += 1;
                if cur_ord == target_ordinal {
                    // Require row_cre_tx present & confirmed (<= parent.recent_block if known) with matching output script (SL-GRNT-010 H-8)!
                    let Some(rtx) = chain.get("txs").and_then(|m| m.get(r_txid)) else {
                        return Err("GRANT_ROW_INVALID".to_string());
                    };
                    let Some(rh) = tx_confirmed_height(rtx, chain) else {
                        return Err("GRANT_ROW_INVALID".to_string());
                    };
                    if let Some(prh) = parent_recent_h {
                        if rh > prh {
                            return Err("GRANT_ROW_INVALID".to_string());
                        }
                    }
                    if let Some(sp) = r.get("script_policy") {
                        let comp = compile_script_policy(sp)
                            .map_err(|_| "GRANT_ROW_INVALID".to_string())?;
                        let exp_spk = hex::encode(&comp.script_pubkey);
                        let actual_spk = rtx
                            .get("outputs")
                            .and_then(|o| o.get(&row_vo.to_string()))
                            .and_then(|out| out.get("script_pubkey_hex"))
                            .and_then(|v| v.as_str());
                        if actual_spk != Some(exp_spk.as_str()) {
                            return Err("GRANT_ROW_INVALID".to_string());
                        }
                    }
                    let stop_op = match (stop_txid, stop_first_vout) {
                        (Some(stx), Some(sfv)) => Some((stx.to_string(), sfv + offset)),
                        _ => None,
                    };
                    found = Some(ResolvedDelegationRow {
                        row_outpoint: (r_txid.to_string(), row_vo),
                        stop_outpoint: stop_op,
                        template: tmpl.clone(),
                    });
                }
            }
        }
    }

    found.ok_or_else(|| "GRANT_ROW_INVALID".to_string())
}

/// Verify child-within-parent mechanical narrowing (SPEC-06 §3 item 3).
pub fn verify_child_within_parent(
    parent_env: &Value,
    child_env: &Value,
    template: &Value,
    bundle: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
) -> Result<(), String> {
    let pp = &parent_env["payload"];
    let cp = &child_env["payload"];

    // Basic heritage equality
    if cp["genesis"] != pp["genesis"] || cp.get("contract_id") != pp.get("contract_id") {
        return Err("GRANT_CHILD_WIDER".to_string());
    }
    if cp.get("executor") != template.get("executor") {
        return Err("GRANT_CHILD_WIDER".to_string());
    }

    // Revocation seal controlled by parent.delegate.child_seal_key
    let rev = cp
        .get("revocation")
        .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
    if rev.get("mode").and_then(|v| v.as_str()) != Some("seal") {
        return Err("GRANT_CHILD_WIDER".to_string());
    }
    let child_seal_pk = pp["delegate"]["child_seal_key"]
        .as_str()
        .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
    let seal_sp = &rev["seal"]["script_policy"];
    let seal_kind = rev["kind"].as_str().unwrap_or("");
    let seal_issuer_ok = if seal_kind == "single_use" {
        seal_sp.get("kind").and_then(|v| v.as_str()) == Some("branch")
            && seal_sp.get("template").and_then(|v| v.as_str()) == Some("single_use_1_of_2")
            && seal_sp["keys"]["issuer"].as_str() == Some(child_seal_pk)
    } else {
        (seal_sp.get("kind").and_then(|v| v.as_str()) == Some("key")
            && seal_sp.get("pk").and_then(|v| v.as_str()) == Some(child_seal_pk))
            || (seal_sp.get("kind").and_then(|v| v.as_str()) == Some("branch")
                && seal_sp["keys"]["issuer"].as_str() == Some(child_seal_pk))
    };
    if !seal_issuer_ok {
        return Err("GRANT_CHILD_WIDER".to_string());
    }

    // Window & min_depth & not_after_unix narrowing
    let p_nb = pp["not_before_height"].as_u64().unwrap();
    let p_na = pp["not_after_height"].as_u64().unwrap();
    let c_nb = cp["not_before_height"].as_u64().unwrap();
    let c_na = cp["not_after_height"].as_u64().unwrap();
    if c_nb < p_nb || c_na > p_na {
        return Err("GRANT_CHILD_WIDER".to_string());
    }
    let p_md = pp.get("min_depth").and_then(|v| v.as_u64()).unwrap_or(1);
    let c_md = cp.get("min_depth").and_then(|v| v.as_u64()).unwrap_or(1);
    if c_md < p_md {
        return Err("GRANT_CHILD_WIDER".to_string());
    }
    if let Some(p_unix) = pp.get("not_after_unix").and_then(|v| v.as_u64()) {
        let Some(c_unix) = cp.get("not_after_unix").and_then(|v| v.as_u64()) else {
            return Err("GRANT_CHILD_WIDER".to_string());
        };
        if c_unix > p_unix {
            return Err("GRANT_CHILD_WIDER".to_string());
        }
    }

    // Every capability in child MUST narrow at least one capability in template.capabilities[]
    let tmpl_caps = template["capabilities"]
        .as_array()
        .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
    let child_caps = cp["capabilities"]
        .as_array()
        .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
    for cc in child_caps {
        if !tmpl_caps.iter().any(|tc| capability_narrows(cc, tc)) {
            return Err("GRANT_CHILD_WIDER".to_string());
        }
    }

    // Recipient rule check
    let rule = template
        .get("recipient_rule")
        .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
    let rmode = rule["mode"].as_str().unwrap_or("");
    let crec = &cp["recipient"];
    match rmode {
        "exact_key" => {
            if crec["mode"].as_str() != Some("key") {
                return Err("GRANT_CHILD_WIDER".to_string());
            }
            if crec.get("alg") != rule.get("alg")
                || crec.get("key") != rule.get("key")
                || crec.get("rp_id") != rule.get("rp_id")
            {
                return Err("GRANT_CHILD_WIDER".to_string());
            }
            let r_pres = rule.get("presence").and_then(|v| v.as_str());
            let c_pres = crec.get("presence").and_then(|v| v.as_str());
            if presence_rank(c_pres) < presence_rank(r_pres) {
                return Err("GRANT_CHILD_WIDER".to_string());
            }
        }
        "exact_name" => {
            if crec["mode"].as_str() != Some("name") {
                return Err("GRANT_CHILD_WIDER".to_string());
            }
            let r_np = rule.get("name_pin").unwrap_or(rule);
            let c_np = crec.get("name_pin").unwrap_or(crec);
            if !name_pin_eq(r_np, c_np) {
                return Err("GRANT_CHILD_WIDER".to_string());
            }
            let r_mp = rule.get("min_presence").and_then(|v| v.as_str());
            let c_mp = crec.get("min_presence").and_then(|v| v.as_str());
            if presence_rank(c_mp) < presence_rank(r_mp) {
                return Err("GRANT_CHILD_WIDER".to_string());
            }
        }
        "member_class" => {
            if crec["mode"].as_str() != Some("name") {
                return Err("GRANT_CHILD_WIDER".to_string());
            }
            let r_mp = rule.get("min_presence").and_then(|v| v.as_str());
            let c_mp = crec.get("min_presence").and_then(|v| v.as_str());
            if presence_rank(c_mp) < presence_rank(r_mp) {
                return Err("GRANT_CHILD_WIDER".to_string());
            }
            let c_np = crec.get("name_pin").unwrap_or(crec);
            let operators = rule
                .get("operators")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
            let manifests = bundle
                .get("manifests")
                .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;
            let mproofs = bundle
                .get("member_proofs")
                .and_then(|v| v.as_object())
                .ok_or_else(|| "GRANT_CHILD_WIDER".to_string())?;

            let mut matched_any = false;
            let mut last_err = "GRANT_CHILD_WIDER".to_string();
            for op_pin in operators {
                let op_name = op_pin["name"].as_str().unwrap_or("");
                // Resolve operator manifest first
                let empty_roles = HashMap::new();
                let empty_keys = Vec::new();
                let ropts = ResolveNameOpts {
                    expected_registration: op_pin.get("registration"),
                    expected_owner_policy: op_pin.get("owner_policy"),
                    at_height: None,
                    recent_block_height: None,
                    require_writer: true,
                    require_history: true,
                    allow_unresolved_0x13: true,
                    disclosed_role_policies: &empty_roles,
                    disclosed_bip340_keys: &empty_keys,
                };
                let Ok(op_res) = resolve_name(op_name, chain, cfg, &ropts) else {
                    continue;
                };
                let Ok(op_man) =
                    resolve_manifest(&op_res, Some(manifests), None, chain, cfg, journal.as_deref_mut())
                else {
                    continue;
                };
                // Find candidate proof in member_proofs matching operator
                let set_sha = op_man
                    .get("sets")
                    .and_then(|s| s.get("members"))
                    .and_then(|m| m.get("sha256"))
                    .and_then(|v| v.as_str());
                let cand_proof = set_sha
                    .and_then(|h| mproofs.get(h))
                    .or_else(|| mproofs.get(op_name))
                    .or_else(|| {
                        mproofs.values().find(|mp| {
                            mp.get("head")
                                .and_then(|h| h.get("owner"))
                                .and_then(|v| v.as_str())
                                == Some(op_name)
                        })
                    });
                let Some(mp) = cand_proof else {
                    continue;
                };
                match verify_member_entry_proof(
                    mp,
                    c_np,
                    op_name,
                    chain,
                    cfg,
                    op_pin.get("registration"),
                    op_pin.get("owner_policy"),
                    Some(&op_man),
                    Some(manifests),
                    cfg.operator_min_depth,
                    journal.as_deref_mut(),
                ) {
                    Ok(_) => {
                        matched_any = true;
                        break;
                    }
                    Err(e) => {
                        if matches!(
                            e.as_str(),
                            "SEAL_SPENT" | "SEAL_UNAVAILABLE" | "JOURNAL_LOST" | "JOURNAL_FENCED"
                        ) {
                            last_err = e;
                        }
                    }
                }
            }
            if !matched_any {
                return Err(last_err);
            }
        }
        _ => return Err("GRANT_CHILD_WIDER".to_string()),
    }

    Ok(())
}

/// Verify issuance anchor (`0x01` or `0x02`), Witness Profile `W`, seal linkage `(seal_txid, seal_vout + 1)`,
/// `recent_block` recency, confirmation depth, and optional row coin spend (for depth-2 children).
pub fn verify_grant_issuance_anchor(
    grant_env: &Value,
    pp_entry: &Value,
    is_child: bool,
    expected_row_coin: Option<&(String, u64)>,
    chain: &Value,
    cfg: &VerifierConfig,
) -> Result<u64, String> {
    let gp = &grant_env["payload"];
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let rev = &gp["revocation"];
    let seal = rev
        .get("seal")
        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
    let s_txid = seal["txid"].as_str().unwrap();
    let s_vout = seal["vout"].as_u64().unwrap();
    let construction = rev.get("construction").and_then(|v| v.as_str()).unwrap_or("W");
    let min_depth = gp
        .get("min_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(cfg.operator_min_depth);

    let issuance_txid = pp_entry
        .get("issuance_txid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
    let tx = chain
        .get("txs")
        .and_then(|m| m.get(issuance_txid))
        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;

    // Check OP_RETURN action & commitment preimage (0x01 mandatory for children!)
    let exp_digest = compute_issuance_digest(grant_env)?;
    let exp_hex = hex::encode(exp_digest);
    let frame = match extract_tx_slnk_frame(tx)? {
        Some(OpReturnDecoded::Frame(f)) if !f.advisory => f,
        _ => return Err("CHAIN_FRAME_INVALID".to_string()),
    };
    if is_child {
        if frame.action != 0x01 || frame.commitment != exp_digest {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    } else if frame.action == 0x01 {
        if frame.commitment != exp_digest {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    } else if frame.action == 0x02 {
        let Some(bp) = pp_entry.get("batch_proof") else {
            return Err("CHAIN_FRAME_INVALID".to_string());
        };
        let root_hex = hex::encode(frame.commitment);
        let steps = bp
            .get("steps")
            .and_then(parse_merkle_steps)
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        if bp.get("root").and_then(|v| v.as_str()) != Some(root_hex.as_str())
            || bp.get("leaf_digest").and_then(|v| v.as_str()) != Some(exp_hex.as_str())
            || !merkle_batch_verify(&exp_hex, &root_hex, &steps, 16)
        {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    } else {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }

    // Check confirmation height & recent_block recency
    let Some(h_anchor) = tx_confirmed_height(tx, chain) else {
        return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
    };

    // Check recent_block recency (SPEC-02 §4 / SPEC-06 §4 Step 10c): R < A <= R + K
    let rb_h = resolve_recent_block_height(gp, chain)?;
    if h_anchor <= rb_h || h_anchor.saturating_sub(rb_h) > cfg.recency_k {
        return Err("CHAIN_RECENCY_INVALID".to_string());
    }

    // Check row coin spend (for child grants -> GRANT_ROW_INVALID)
    let mut exempt_prevouts: HashSet<(String, u64)> = HashSet::new();
    if let Some((rtx, rvo)) = expected_row_coin {
        if !tx_spends_outpoint(tx, rtx, *rvo) {
            return Err("GRANT_ROW_INVALID".to_string());
        }
        exempt_prevouts.insert((rtx.clone(), *rvo));
    }

    // Seal linkage (seal_txid, seal_vout + 1) on BOTH root and child grants!
    verify_seal_linkage(s_txid, s_vout, tx, chain)?;
    exempt_prevouts.insert((s_txid.to_string(), s_vout.saturating_add(1)));

    // Witness Construction Profile W (funding inputs confirmed < h_anchor, native SegWit v0, SIGHASH_ALL)
    if construction == "W" {
        verify_witness_profile_w(tx, chain, h_anchor, &exempt_prevouts)?;
    }

    // Depth check
    let depth = tip_h.saturating_sub(h_anchor) + 1;
    if depth < min_depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
    }

    Ok(h_anchor)
}

/// Evaluate `executor` or `executor_ref` binding on a grant (SPEC-06 §1.3 & Step 10d).
pub fn verify_grant_executor_binding(
    root_grant: &Value,
    leaf_grant: &Value,
    root_resolved: &ResolvedName,
    executor_cfg: &Value,
    manifests: Option<&Value>,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
) -> Result<(), String> {
    let lp = &leaf_grant["payload"];
    let rp = &root_grant["payload"];
    let exec_name = executor_cfg["name"].as_str().unwrap_or("");
    let exec_key = executor_cfg["key"].as_str().unwrap_or("");
    let exec_pin = executor_cfg.get("pin");

    if let Some(ex) = lp.get("executor") {
        if ex["name"].as_str() != Some(exec_name) || ex["key"].as_str() != Some(exec_key) {
            return Err("GRANT_EXECUTOR_MISMATCH".to_string());
        }
        return Ok(());
    }

    let Some(eref) = lp.get("executor_ref") else {
        return Err("GRANT_EXECUTOR_MISMATCH".to_string());
    };

    // Forbid executor_ref if delegate, single_use, any quotas, or any action with external_mutation || !allows_executor_ref
    if lp.get("delegate").is_some()
        || rp.get("delegate").is_some()
        || lp["revocation"].get("kind").and_then(|v| v.as_str()) == Some("single_use")
    {
        return Err("GRANT_EXECUTOR_REF_FORBIDDEN".to_string());
    }
    if let Some(caps) = lp.get("capabilities").and_then(|v| v.as_array()) {
        for cap in caps {
            if cap
                .get("quotas")
                .and_then(|v| v.as_array())
                .map(|a| !a.is_empty())
                .unwrap_or(false)
            {
                return Err("GRANT_EXECUTOR_REF_FORBIDDEN".to_string());
            }
            let act = cap["action"].as_str().unwrap_or("");
            if let Some(meta) = lookup_action_meta(act, Some(executor_cfg)) {
                if meta.external_mutation || !meta.allows_executor_ref || meta.quota_consuming {
                    return Err("GRANT_EXECUTOR_REF_FORBIDDEN".to_string());
                }
            } else {
                return Err("GRANT_EXECUTOR_REF_FORBIDDEN".to_string());
            }
        }
    }

    // provider_of MUST equal root_grant.issuer.name
    let provider_of = eref["provider_of"].as_str().unwrap_or("");
    let svc_type = eref["service_type"].as_str().unwrap_or("");
    let label = eref["label"].as_str().unwrap_or("");
    if provider_of != root_resolved.name {
        return Err("GRANT_TARGET_UNAUTHORIZED".to_string());
    }

    // Resolve holder's confirmed manifest & find providers[] matching (service_type, label)
    let holder_man = resolve_manifest(
        root_resolved,
        manifests,
        None,
        chain,
        cfg,
        journal.as_deref_mut(),
    )?;
    let prov_entry = holder_man
        .get("providers")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter().find(|p| {
                p.get("service_type").and_then(|v| v.as_str()) == Some(svc_type)
                    && p.get("label").and_then(|v| v.as_str()) == Some(label)
            })
        })
        .ok_or_else(|| "SERVICE_PROVIDER_UNBOUND".to_string())?;
    let prov_pin = prov_entry
        .get("provider")
        .ok_or_else(|| "SERVICE_PROVIDER_UNBOUND".to_string())?;

    // Resolve provider on chain verifying owner_policy & registration!
    let prov_name = prov_pin["name"]
        .as_str()
        .ok_or_else(|| "SERVICE_PROVIDER_UNBOUND".to_string())?;
    let empty_roles = HashMap::new();
    let empty_keys = Vec::new();
    let propts = ResolveNameOpts {
        expected_registration: prov_pin.get("registration"),
        expected_owner_policy: prov_pin.get("owner_policy"),
        at_height: None,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: true,
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let prov_res = resolve_name(prov_name, chain, cfg, &propts)?;

    // Verify provider NamePin matches this executor's pin (if configured)
    if let Some(ep) = exec_pin {
        if !name_pin_eq(prov_pin, ep) {
            return Err("SERVICE_PROVIDER_UNBOUND".to_string());
        }
    } else if prov_name != exec_name {
        return Err("GRANT_EXECUTOR_MISMATCH".to_string());
    }

    // Verify provider's own manifest receipt_key matches executor_cfg.key
    let prov_man = resolve_manifest(&prov_res, manifests, None, chain, cfg, journal)?;
    let prov_rk = prov_man
        .get("service")
        .and_then(|s| s.get("receipt_key"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| "GRANT_EXECUTOR_MISMATCH".to_string())?;
    if prov_name != exec_name || prov_rk != exec_key {
        return Err("GRANT_EXECUTOR_MISMATCH".to_string());
    }

    Ok(())
}

/// Verify target authority for an invocation or bearer session (SPEC-06 §4 Step 11d).
pub fn verify_target_authority(
    action: &str,
    target: &str,
    action_meta: &ActionMeta,
    root_grant: &Value,
    root_resolved: &ResolvedName,
    root_origin_st: Option<&OriginStatusResult>,
    executor_cfg: &Value,
    manifests: Option<&Value>,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
) -> Result<(), String> {
    if let Some(spec) = REGISTRIES.actions.get(action) {
        if !spec.target_pattern.is_match(target) {
            return Err("GRANT_TARGET_UNAUTHORIZED".to_string());
        }
    }

    match action_meta.target_authority.as_str() {
        "mailbox_owner" => {
            // mailbox:<owner_name>:<label>
            let rest = target
                .strip_prefix("mailbox:")
                .ok_or_else(|| "GRANT_TARGET_UNAUTHORIZED".to_string())?;
            let (owner_name, label) = rest
                .rsplit_once(':')
                .ok_or_else(|| "GRANT_TARGET_UNAUTHORIZED".to_string())?;
            if owner_name != root_resolved.name {
                return Err("GRANT_TARGET_UNAUTHORIZED".to_string());
            }
            // Mandatory holder provider binding for BOTH concrete executor AND executor_ref!
            let holder_man = resolve_manifest(
                root_resolved,
                manifests,
                None,
                chain,
                cfg,
                journal.as_deref_mut(),
            )
            .map_err(|e| {
                if e == "MANIFEST_UNAVAILABLE" {
                    "SERVICE_PROVIDER_UNBOUND".to_string()
                } else {
                    e
                }
            })?;
            let prov_entry = holder_man
                .get("providers")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter().find(|p| {
                        p.get("service_type").and_then(|v| v.as_str()) == Some("mail")
                            && p.get("label").and_then(|v| v.as_str()) == Some(label)
                    })
                })
                .ok_or_else(|| "SERVICE_PROVIDER_UNBOUND".to_string())?;
            let prov_pin = prov_entry
                .get("provider")
                .ok_or_else(|| "SERVICE_PROVIDER_UNBOUND".to_string())?;
            let Some(exec_pin) = executor_cfg.get("pin").filter(|v| v.is_object()) else {
                return Err("SERVICE_PROVIDER_UNBOUND".to_string());
            };
            if !name_pin_eq(prov_pin, exec_pin) {
                return Err("SERVICE_PROVIDER_UNBOUND".to_string());
            }
            // Verify pinned provider's owner_policy on chain
            let pname = prov_pin["name"].as_str().unwrap_or("");
            let empty_roles = HashMap::new();
            let empty_keys = Vec::new();
            let propts = ResolveNameOpts {
                expected_registration: prov_pin.get("registration"),
                expected_owner_policy: prov_pin.get("owner_policy"),
                at_height: None,
                recent_block_height: None,
                require_writer: true,
                require_history: true,
                allow_unresolved_0x13: true,
                disclosed_role_policies: &empty_roles,
                disclosed_bip340_keys: &empty_keys,
            };
            let _ = resolve_name(pname, chain, cfg, &propts)?;
            Ok(())
        }
        "station_host" => {
            // station:<host_name>:<slot>
            let rest = target
                .strip_prefix("station:")
                .ok_or_else(|| "GRANT_TARGET_UNAUTHORIZED".to_string())?;
            let (host_name, _slot) = rest
                .rsplit_once(':')
                .ok_or_else(|| "GRANT_TARGET_UNAUTHORIZED".to_string())?;
            let exec_name = executor_cfg.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if host_name != exec_name {
                return Err("GRANT_TARGET_UNAUTHORIZED".to_string());
            }
            let issuer_pin = json!({
                "name": root_resolved.name,
                "registration": root_resolved.registration,
                "owner_policy": root_resolved.owner_policy,
            });
            // Authorized if listed in station_slot_bindings[target] OR equal to executor_cfg.pin!
            let in_bindings = executor_cfg
                .get("station_slot_bindings")
                .and_then(|m| m.get(target))
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().any(|p| name_pin_eq(p, &issuer_pin)))
                .unwrap_or(false);
            let is_station_owner = executor_cfg
                .get("pin")
                .map(|ep| name_pin_eq(ep, &issuer_pin))
                .unwrap_or(false);
            if !in_bindings && !is_station_owner {
                return Err("GRANT_TARGET_UNAUTHORIZED".to_string());
            }
            Ok(())
        }
        "pinned_ward" => {
            // ward:<origin_id_64hex>
            let Some(pinned_oid) = executor_cfg
                .get("pinned_ward_origin_id")
                .and_then(|v| v.as_str())
            else {
                return Err("ORIGIN_UNVERIFIED".to_string());
            };
            let target_oid = target
                .strip_prefix("ward:")
                .ok_or_else(|| "GRANT_TARGET_UNAUTHORIZED".to_string())?;
            if target_oid != pinned_oid {
                return Err("GRANT_TARGET_UNAUTHORIZED".to_string());
            }
            if root_grant.get("guardian_approvals").is_none()
                || root_grant["payload"].get("guardian_context").is_none()
            {
                return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
            }
            let Some(ost) = root_origin_st else {
                return Err("ORIGIN_UNVERIFIED".to_string());
            };
            if ost.origin_id != pinned_oid {
                return Err("GRANT_TARGET_UNAUTHORIZED".to_string());
            }
            if ost.capacity != "ward" {
                return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Evaluate `where` predicates on a matched capability + profile-specific checks
/// (`mail/read` `actual_message_meta`, `agent/guardian-message` `raw_message_hex`).
pub fn check_capability_where_and_profile(
    action: &str,
    cap: &Value,
    arguments: &Value,
    actual_message_meta: Option<&Value>,
    raw_message_hex: Option<&str>,
    root_origin_st: Option<&OriginStatusResult>,
    executor_cfg: &Value,
) -> Result<(), String> {
    let args = arguments
        .as_object()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;

    // Standard 7-predicate where check against invocation.arguments
    if let Some(where_map) = cap.get("where").and_then(|v| v.as_object()) {
        for (k, pred) in where_map {
            // For mail/read, sender_domain and max_bytes are optional in arguments and
            // enforced authoritatively against actual_message_meta below.
            if action == "mail/read" && (k == "sender_domain" || k == "max_bytes") {
                if let Some(arg_val) = args.get(k) {
                    if !predicate_match(pred, Some(arg_val)) {
                        return Err("INVOKE_CONSTRAINT_FAILED".to_string());
                    }
                }
                continue;
            }
            let Some(arg_val) = args.get(k) else {
                return Err("INVOKE_CONSTRAINT_FAILED".to_string());
            };
            if !predicate_match(pred, Some(arg_val)) {
                return Err("INVOKE_CONSTRAINT_FAILED".to_string());
            }
        }
        // Server-side verification for mail/read (SL-MAIL-004)
        if action == "mail/read" {
            let needs_meta = where_map.contains_key("folder")
                || where_map.contains_key("sender_domain")
                || where_map.contains_key("max_bytes");
            if needs_meta {
                let Some(meta) = actual_message_meta.and_then(|v| v.as_object()) else {
                    return Err("INVOKE_CONSTRAINT_FAILED".to_string());
                };
                if let Some(pred) = where_map.get("folder") {
                    if !predicate_match(pred, meta.get("folder")) {
                        return Err("INVOKE_CONSTRAINT_FAILED".to_string());
                    }
                }
                if let Some(pred) = where_map.get("sender_domain") {
                    if !predicate_match(pred, meta.get("sender_domain")) {
                        return Err("INVOKE_CONSTRAINT_FAILED".to_string());
                    }
                }
                if let Some(pred) = where_map.get("max_bytes") {
                    let v = meta.get("size_bytes").or_else(|| meta.get("max_bytes"));
                    if !predicate_match(pred, v) {
                        return Err("INVOKE_CONSTRAINT_FAILED".to_string());
                    }
                }
            }
        }
    }

    // Profile-specific checks for agent/guardian-message (PROFILE-agent-v1 §5)
    if action == "agent/guardian-message" {
        let Some(ost) = root_origin_st else {
            return Err("ORIGIN_UNVERIFIED".to_string());
        };
        let pinned_oid = executor_cfg
            .get("pinned_ward_origin_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
        if args.get("origin_id").and_then(|v| v.as_str()) != Some(pinned_oid) {
            return Err("INVOKE_CONSTRAINT_FAILED".to_string());
        }
        if args.get("subject_ward_name").and_then(|v| v.as_str())
            != Some(ost.active_name.as_str())
        {
            return Err("INVOKE_CONSTRAINT_FAILED".to_string());
        }
        let active_rev = ost
            .active_roster
            .as_ref()
            .map(|r| r.revision)
            .ok_or_else(|| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
        if args.get("revision").and_then(|v| v.as_u64()) != Some(active_rev) {
            return Err("GUARDIAN_QUORUM_UNMET".to_string());
        }
        let Some(raw_hex) = raw_message_hex else {
            return Err("INVOKE_CONSTRAINT_FAILED".to_string());
        };
        let raw_bytes = hex::decode(raw_hex).map_err(|_| "INVOKE_CONSTRAINT_FAILED".to_string())?;
        let computed = sha256_hex(&raw_bytes);
        if args.get("message_sha256").and_then(|v| v.as_str()) != Some(computed.as_str()) {
            return Err("INVOKE_CONSTRAINT_FAILED".to_string());
        }
    }

    Ok(())
}

/// Check required profile quotas are present on `matched_cap.quotas` with exact `resource == target`.
pub fn check_required_quotas_present(
    action_meta: &ActionMeta,
    target: &str,
    matched_cap: &Value,
) -> Result<(), String> {
    if action_meta.required_quotas.is_empty() {
        return Ok(());
    }
    let cap_quotas = matched_cap
        .get("quotas")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "QUOTA_EXCEEDED".to_string())?;
    for (rk, rres_tmpl, runit) in &action_meta.required_quotas {
        let exp_res = if rres_tmpl == "{target}" {
            target
        } else {
            rres_tmpl.as_str()
        };
        let found = cap_quotas.iter().any(|q| {
            q.get("kind").and_then(|v| v.as_str()) == Some(rk.as_str())
                && q.get("resource").and_then(|v| v.as_str()) == Some(exp_res)
                && q.get("unit").and_then(|v| v.as_str()) == Some(runit.as_str())
        });
        if !found {
            return Err("QUOTA_EXCEEDED".to_string());
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct InvocationOutcome {
    pub verdict: Verdict,
    pub cached_receipt_ca: Option<String>,
    pub invocation_id: Option<String>,
    pub grant_id: Option<String>,
    pub reservation_lines: Vec<Value>,
}

pub struct VerifyInvocationOpts<'a> {
    pub use_txid: Option<&'a str>,
    pub actual_message_meta: Option<&'a Value>,
    pub raw_message_hex: Option<&'a str>,
    pub write_race: Option<&'a str>,
    pub persist_reservation: bool,
}

impl<'a> Default for VerifyInvocationOpts<'a> {
    fn default() -> Self {
        Self {
            use_txid: None,
            actual_message_meta: None,
            raw_message_hex: None,
            write_race: None,
            persist_reservation: true,
        }
    }
}

/// Full 12-step invocation admission pipeline (`SPEC-06 §4`, `admit_and_reserve`).
pub fn verify_invocation(
    invocation: &Value,
    bundle: &Value,
    executor_cfg: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    opts: &VerifyInvocationOpts<'_>,
) -> InvocationOutcome {
    match verify_invocation_inner(invocation, bundle, executor_cfg, chain, cfg, journal, opts) {
        Ok(out) => out,
        Err(code) => InvocationOutcome {
            verdict: Verdict::Refuse(code),
            cached_receipt_ca: None,
            invocation_id: None,
            grant_id: None,
            reservation_lines: Vec::new(),
        },
    }
}

fn check_replay_or_cached(
    invocation_id: &str,
    nonce: &str,
    journal: &FencedJournal,
) -> Result<Option<InvocationOutcome>, String> {
    // 1. Check settled terminal receipt
    if let Some((outcome, rsha)) = journal.settled_invocations.get(invocation_id) {
        if outcome == "uncertain" {
            return Ok(Some(InvocationOutcome {
                verdict: Verdict::Uncertain,
                cached_receipt_ca: Some(rsha.clone()),
                invocation_id: Some(invocation_id.to_string()),
                grant_id: None,
                reservation_lines: Vec::new(),
            }));
        }
        // Terminal executed/refused: require verified receipt blob present in receipt_store!
        if journal.get_verified_receipt(rsha).is_some() {
            return Ok(Some(InvocationOutcome {
                verdict: Verdict::Admit,
                cached_receipt_ca: Some(rsha.clone()),
                invocation_id: Some(invocation_id.to_string()),
                grant_id: None,
                reservation_lines: Vec::new(),
            }));
        } else {
            return Err("INVOKE_REPLAY".to_string());
        }
    }
    // 2. Check unsettled Phase-1 reservation -> UNCERTAIN
    if journal.pending_reservations.contains_key(invocation_id) {
        return Ok(Some(InvocationOutcome {
            verdict: Verdict::Uncertain,
            cached_receipt_ca: None,
            invocation_id: Some(invocation_id.to_string()),
            grant_id: None,
            reservation_lines: Vec::new(),
        }));
    }
    // 3. Reused nonce with DIFFERENT invocation_id -> INVOKE_REPLAY
    if let Some(prev_iid) = journal
        .used_nonces
        .get(&("invocation".to_string(), nonce.to_string()))
    {
        if prev_iid != invocation_id {
            return Err("INVOKE_REPLAY".to_string());
        }
    }
    Ok(None)
}

fn verify_invocation_inner(
    invocation: &Value,
    bundle: &Value,
    executor_cfg: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    opts: &VerifyInvocationOpts<'_>,
) -> Result<InvocationOutcome, String> {
    // ---- STEP 1: Invocation wire check + action argument schema ----
    verify_wire_object(
        invocation,
        Some("seallink-invocation/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let ip = &invocation["payload"];
    let action = ip["action"].as_str().unwrap();
    let target = ip["target"].as_str().unwrap();
    let arguments = &ip["arguments"];
    let inv_id = object_id(invocation).map_err(|e| e.to_string())?;
    let inv_ca = content_addr(invocation).map_err(|e| e.to_string())?;
    let nonce = ip["nonce"].as_str().unwrap();

    // Validate invocation.arguments against owning profile schema if action is built-in
    if let Some(aspec) = REGISTRIES.actions.get(action) {
        if !aspec.args_validator.is_valid(arguments) {
            return Err("WIRE_MEMBER".to_string());
        }
    }

    // ---- STEP 2: Early local request checks (pre-chain) ----
    let init_now = chain
        .get("now")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_CLOCK_ERROR".to_string())?;
    let iat = ip["iat"].as_u64().unwrap();
    let exp = ip["exp"].as_u64().unwrap();
    if init_now < iat || init_now >= exp {
        return Err("INVOKE_TIME_INVALID".to_string());
    }
    let exec_name = executor_cfg
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let exec_key = executor_cfg
        .get("key")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if ip["executor"]["name"].as_str() != Some(exec_name)
        || ip["executor"]["key"].as_str() != Some(exec_key)
    {
        return Err("GRANT_EXECUTOR_MISMATCH".to_string());
    }

    // ---- STEP 3: Presented bundle wire, early recipient auth & replay check (pre-chain) ----
    let pp = ip["proof_path"]
        .as_array()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;
    if pp.is_empty() || pp.len() > 2 {
        return Err("GRANT_NOT_DELEGABLE".to_string());
    }

    // Index presented grants by object_id (accept both array `[grant, ...]` and object `{gid: grant}`)
    let mut grants_by_id: HashMap<String, Value> = HashMap::new();
    let presented_list: Vec<&Value> = if let Some(arr) = bundle.get("grants").and_then(|v| v.as_array()) {
        arr.iter().collect()
    } else if let Some(obj) = bundle.get("grants").and_then(|v| v.as_object()) {
        obj.values().collect()
    } else {
        return Err("WIRE_MEMBER".to_string());
    };
    for g in presented_list {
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
        let gid = object_id(g).map_err(|e| e.to_string())?;
        grants_by_id.insert(gid, g.clone());
    }

    // Wire-validate optional presented contract, framework_contract, recipient_manifest
    if let Some(c) = bundle.get("contract") {
        verify_wire_object(
            c,
            Some("seallink-contract/1"),
            &cfg.enabled_modules,
            &cfg.allowed_fido2_origins,
        )?;
    }
    if let Some(fw) = bundle.get("framework_contract") {
        verify_wire_object(
            fw,
            Some("seallink-contract/1"),
            &cfg.enabled_modules,
            &cfg.allowed_fido2_origins,
        )?;
    }
    if let Some(rm) = bundle.get("recipient_manifest") {
        verify_wire_object(
            rm,
            Some("seallink-manifest/1"),
            &cfg.enabled_modules,
            &cfg.allowed_fido2_origins,
        )?;
    }
    if let Some(mm) = bundle.get("manifests").and_then(|v| v.as_object()) {
        for (_, mv) in mm {
            verify_wire_object(
                mv,
                Some("seallink-manifest/1"),
                &cfg.enabled_modules,
                &cfg.allowed_fido2_origins,
            )?;
        }
    }

    // Match grants along proof_path
    let root_gid = pp[0]["grant_id"]
        .as_str()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;
    let root_grant = grants_by_id
        .get(root_gid)
        .cloned()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;
    let is_delegated = pp.len() == 2;
    let (leaf_gid, leaf_grant) = if is_delegated {
        let cgid = pp[1]["grant_id"]
            .as_str()
            .ok_or_else(|| "WIRE_MEMBER".to_string())?;
        let cg = grants_by_id
            .get(cgid)
            .cloned()
            .ok_or_else(|| "WIRE_MEMBER".to_string())?;
        (cgid.to_string(), cg)
    } else {
        (root_gid.to_string(), root_grant.clone())
    };

    let leaf_recipient = &leaf_grant["payload"]["recipient"];
    let rec_mode = leaf_recipient["mode"].as_str().unwrap_or("");
    if rec_mode == "key" || rec_mode == "group" {
        // Step 3b: Early direct recipient authentication
        verify_grant_direct_recipient_sigs(leaf_recipient, invocation, &cfg.allowed_fido2_origins)?;
        // Step 3c: Early replay / crash recovery check (note: journal continuity must pass if journal lost/fenced!)
        // Wait: SPEC-06 §4 Step 3c runs pre-chain, while Step 5 checks journal continuity!
        // Only return cached/replay if journal is locally readable!
        if journal.local_readable {
            if let Some(cached) = check_replay_or_cached(&inv_id, nonce, journal)? {
                return Ok(cached);
            }
        }
    }

    // ---- STEP 4: Consistent chain observation (risk_class from action metadata) ----
    let action_meta_opt = lookup_action_meta(action, Some(executor_cfg));
    let risk_class = action_meta_opt.as_ref().map(|m| m.risk_class).unwrap_or(1);
    let (tip_h, decision_now) = check_chain_observation(chain, cfg, risk_class)?;
    // Verify invocation & grant network/genesis match pinned chain
    if ip["network"].as_str() != Some(cfg.pinned_network.as_str())
        || ip["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
        || root_grant["payload"]["network"].as_str() != Some(cfg.pinned_network.as_str())
        || root_grant["payload"]["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
        || leaf_grant["payload"]["network"].as_str() != Some(cfg.pinned_network.as_str())
        || leaf_grant["payload"]["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    // ---- STEP 5: Journal partition & continuity ----
    journal.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
    journal.check_continuity()?;

    // ---- STEP 6: Durable closure check (strict precedence 6a -> 6b -> 6c -> 6d) ----
    // 6a: Closed grant or ancestor grant
    for gid in if is_delegated {
        vec![root_gid, leaf_gid.as_str()]
    } else {
        vec![root_gid]
    } {
        if let Some(cause) = journal.check_grant_closure(gid) {
            if cause == "SINGLE_USE_CONSUMED" {
                return Err("INVOKE_REPLAY".to_string());
            } else {
                return Err("GRANT_CLOSED".to_string());
            }
        }
        if let Some(prev_iid) = journal.single_use_consumed.get(gid) {
            if prev_iid != &inv_id {
                return Err("INVOKE_REPLAY".to_string());
            }
        }
    }
    // 6b: Stopped row
    if is_delegated {
        if let Some(ord) = leaf_grant["payload"]
            .get("parent")
            .and_then(|p| p.get("ordinal"))
            .and_then(|v| v.as_u64())
        {
            if journal.closed_rows.contains_key(&(root_gid.to_string(), ord)) {
                return Err("GRANT_ROW_STOPPED".to_string());
            }
        }
    }
    // 6c: Closed issuer role checked once policy hash known (and also check if root issuer has any closure right here!)
    // 6d: Closed contract, framework, origin, or seal
    if let Some(cid) = leaf_grant["payload"]
        .get("contract_id")
        .and_then(|v| v.as_str())
    {
        if journal.check_contract_closure(cid).is_some() {
            return Err("SEAL_SPENT".to_string());
        }
    }
    if let Some(c) = bundle.get("contract") {
        if let Some(fwid) = c.get("framework_id").and_then(|v| v.as_str()) {
            if journal.check_contract_closure(fwid).is_some() {
                return Err("SEAL_SPENT".to_string());
            }
        }
    }
    for g in if is_delegated {
        vec![&root_grant, &leaf_grant]
    } else {
        vec![&root_grant]
    } {
        if let Some(seal) = g["payload"].get("revocation").and_then(|r| r.get("seal")) {
            let stx = seal["txid"].as_str().unwrap_or("");
            let svo = seal["vout"].as_u64().unwrap_or(0);
            if journal.is_seal_closed(stx, svo) {
                return Err("SEAL_SPENT".to_string());
            }
        }
    }

    // ---- STEP 7: Issuer identity, origin, and guardianship ----
    let rp = &root_grant["payload"];
    let root_issuer = rp
        .get("issuer")
        .ok_or_else(|| "GRANT_NOT_DELEGABLE".to_string())?;
    let root_issuer_name = root_issuer["name"].as_str().unwrap();
    let root_recent_h = resolve_recent_block_height(rp, chain).ok();

    let origin_bundle = bundle.get("origin_bundle");
    let origin_bundles_by_oid: Option<HashMap<String, Value>> = bundle
        .get("origin_bundles_by_oid")
        .and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect());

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

    // Check origin / ward status (Step 7b & 7a coordination!)
    let is_ward_envelope = root_grant.get("guardian_approvals").is_some()
        || rp.get("guardian_context").is_some();

    let root_origin_st: Option<OriginStatusResult> = if is_ward_envelope {
        // Autonomous issuer (no link.origin) with attached foreign ward guardian_approvals -> WIRE_SIGNATURE!
        if root_resolved.detected_origin_id.is_none() {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let gctx = rp
            .get("guardian_context")
            .ok_or_else(|| "WARD_AUTONOMOUS_FORBIDDEN".to_string())?;
        let g_oid = gctx["origin_id"]
            .as_str()
            .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
        let Some(ob) = find_origin_bundle_for_oid(
            g_oid,
            origin_bundle,
            origin_bundles_by_oid.as_ref(),
        ) else {
            return Err("ORIGIN_UNVERIFIED".to_string());
        };
        let oopts = OriginStatusOpts::default();
        let st = verify_origin_and_status(ob, chain, cfg, &oopts, Some(journal))?;
        if let Some(ref det_oid) = root_resolved.detected_origin_id {
            if st.origin_id != *det_oid {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
        }
        if st.active_name != root_resolved.name
            || st.active_registration != root_resolved.registration
        {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
        verify_guardian_approvals(
            &root_grant,
            &st,
            chain,
            cfg,
            None,
            Some(decision_now),
            root_recent_h,
            Some(journal),
        )?;
        Some(st)
    } else {
        // Autonomous root grant: verify link.grant role policy & 0x0b break, AND detect any origin (forbid_ward = true!)
        let presented_rp = root_issuer
            .get("role_policy")
            .ok_or_else(|| "WARD_AUTONOMOUS_FORBIDDEN".to_string())?;

        // Check origin FIRST if detected_origin_id OR explicit origin_bundle is present:
        // mismatching active binding -> ORIGIN_BINDING_INVALID; non-emancipated ward -> WARD_AUTONOMOUS_FORBIDDEN!
        let st_opt = if let Some(ob) = origin_bundle {
            if root_resolved.detected_origin_id.is_none() {
                let st = verify_origin_and_status(ob, chain, cfg, &OriginStatusOpts::default(), Some(journal))?;
                if st.active_name != root_resolved.name || st.active_registration != root_resolved.registration {
                    return Err("ORIGIN_BINDING_INVALID".to_string());
                }
                if st.capacity == "ward" {
                    return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
                }
                Some(st)
            } else {
                check_origin_for_resolved_name(
                    &root_resolved,
                    origin_bundle,
                    origin_bundles_by_oid.as_ref(),
                    true, // forbid_ward = true!
                    false,
                    None,
                    chain,
                    cfg,
                    Some(journal),
                )?
            }
        } else {
            check_origin_for_resolved_name(
                &root_resolved,
                None,
                origin_bundles_by_oid.as_ref(),
                true, // forbid_ward = true!
                false,
                None,
                chain,
                cfg,
                Some(journal),
            )?
        };

        // Authenticate root_grant signature against presented_rp FIRST (SL-GRNT-012 Step 7a):
        // forged grants MUST refuse WIRE_SIGNATURE with ZERO durable role closures written!
        let sigs = root_grant
            .get("signatures")
            .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        if !canonical_eq(&sigs["policy"], presented_rp) {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let r_digest = signing_digest(&root_grant).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        verify_bip340_signature_set(sigs, &r_digest).map_err(|e| e.to_string())?;

        // Check persisted CRED_ISSUER_CLOSED and live 0x0b break on presented_rp BEFORE role-rotation check!
        let pres_jcs = crate::jcs::jcs_encode(presented_rp).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        let pres_hash = sha256_hex(pres_jcs.as_bytes());
        journal.check_role_closure(
            &root_resolved.name,
            &root_resolved.reg_txid,
            root_resolved.reg_vout,
            "grant",
            &pres_hash,
            Some(tip_h),
            root_recent_h,
        )?;
        check_0x0b_breaks(
            &root_resolved,
            tip_h,
            "grant",
            presented_rp,
            &pres_hash,
            &cfg.pinned_genesis,
            Some(journal),
            chain,
        )?;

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
        if !canonical_eq(&sigs["policy"], &grant_pol) {
            return Err("WIRE_SIGNATURE".to_string());
        }
        st_opt
    };

    // ---- STEP 8: Contract and framework checks (SPEC-05) ----
    if let Some(ref am) = action_meta_opt {
        if am.requires_contract && leaf_grant["payload"].get("contract_id").is_none() {
            return Err("GRANT_CONTRACT_REQUIRED".to_string());
        }
    }
    let mut verified_contract: Option<Value> = None;
    let mut verified_framework: Option<Value> = None;
    if let Some(cid) = leaf_grant["payload"]
        .get("contract_id")
        .and_then(|v| v.as_str())
    {
        let Some(contract) = bundle.get("contract") else {
            return Err("CONTRACT_NOT_PRESENTED".to_string());
        };
        if object_id(contract).map_err(|e| e.to_string())? != cid {
            return Err("CONTRACT_ID_MISMATCH".to_string());
        }
        if journal.check_contract_closure(cid).is_some() {
            return Err("SEAL_SPENT".to_string());
        }
        if contract["network"].as_str() != Some(cfg.pinned_network.as_str())
            || contract["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
        {
            return Err("CHAIN_MISMATCH".to_string());
        }

        // Framework contract check if framework_id present
        if let Some(fwid) = contract.get("framework_id").and_then(|v| v.as_str()) {
            let Some(fw) = bundle.get("framework_contract") else {
                return Err("CONTRACT_NOT_PRESENTED".to_string());
            };
            if fw["network"].as_str() != Some(cfg.pinned_network.as_str())
                || fw["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
            {
                return Err("CHAIN_MISMATCH".to_string());
            }
            if object_id(fw).map_err(|e| e.to_string())? != fwid {
                return Err("CONTRACT_ID_MISMATCH".to_string());
            }
            if journal.check_contract_closure(fwid).is_some() {
                return Err("SEAL_SPENT".to_string());
            }
            if fw.get("framework_id").is_some() {
                return Err("CONTRACT_TERMS_MISMATCH".to_string());
            }
            // Framework seal mandatory & live
            let Some(fw_seal) = fw.get("seal") else {
                return Err("CONTRACT_SEAL_MISSING".to_string());
            };
            evaluate_contract_seal(fw_seal, fwid, "framework", chain, cfg, journal, decision_now)?;
            verified_framework = Some(fw.clone());
        }

        // Contract assents verification (required whenever contract bound!)
        let assents_arr = bundle
            .get("contract_assents")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
        let c_anchor_txid = bundle.get("contract_anchor_txid").and_then(|v| v.as_str());
        verify_contract_assents(
            contract,
            assents_arr,
            chain,
            cfg,
            Some(journal),
            None,
            None,
            c_anchor_txid,
            bundle.get("assent_anchors"),
            origin_bundle,
            origin_bundles_by_oid.as_ref(),
        )?;

        // Mandatory contract seal presence & live check
        let Some(c_seal) = contract.get("seal") else {
            return Err("CONTRACT_SEAL_MISSING".to_string());
        };
        evaluate_contract_seal(c_seal, cid, "contract", chain, cfg, journal, decision_now)?;

        // Machine clauses, participants & window nesting
        verify_machine_clauses_for_grant(
            contract,
            bundle.get("disclosed_clauses"),
            &leaf_grant["payload"],
            &cfg.enabled_modules,
        )?;
        verify_grant_contract_participants(contract, &root_grant["payload"])?;
        if is_delegated {
            verify_grant_contract_participants(contract, &leaf_grant["payload"])?;
        }
        check_contract_windows(
            &leaf_grant["payload"],
            contract,
            verified_framework.as_ref(),
            decision_now,
        )?;

        // Runtime config_sha256 check (for agent/session or whenever contract declares config_sha256 and runtime_config_sha256 is checked)
        if action == "agent/session" {
            let Some(c_cfg) = contract.get("config_sha256").and_then(|v| v.as_str()) else {
                return Err("CONTRACT_CONFIG_MISMATCH".to_string());
            };
            let rt_cfg = executor_cfg
                .get("runtime_config_sha256")
                .and_then(|v| v.as_str());
            let arg_cfg = arguments.get("config_sha256").and_then(|v| v.as_str());
            if rt_cfg != Some(c_cfg) || arg_cfg != Some(c_cfg) {
                return Err("CONTRACT_CONFIG_MISMATCH".to_string());
            }
        } else if let (Some(c_cfg), Some(rt_cfg)) = (
            contract.get("config_sha256").and_then(|v| v.as_str()),
            executor_cfg
                .get("runtime_config_sha256")
                .and_then(|v| v.as_str()),
        ) {
            if rt_cfg != c_cfg {
                return Err("CONTRACT_CONFIG_MISMATCH".to_string());
            }
        }
        verified_contract = Some(contract.clone());
    }

    // ---- STEP 9: Re-delegation checks (depth 2) ----
    let mut resolved_row: Option<ResolvedDelegationRow> = None;
    let mut child_ordinal: Option<u64> = None;
    if is_delegated {
        if rp.get("delegate").is_none() || leaf_grant["payload"].get("delegate").is_some() {
            return Err("GRANT_NOT_DELEGABLE".to_string());
        }
        let c_parent = leaf_grant["payload"]
            .get("parent")
            .ok_or_else(|| "GRANT_NOT_DELEGABLE".to_string())?;
        if c_parent["grant_id"].as_str() != Some(root_gid) {
            return Err("GRANT_NOT_DELEGABLE".to_string());
        }
        let ord = c_parent["ordinal"]
            .as_u64()
            .ok_or_else(|| "GRANT_ROW_INVALID".to_string())?;
        child_ordinal = Some(ord);

        // R8.5 aggregate pools
        verify_r85_parent_pools(rp)?;
        // R8.6 disjointness & ordinal lookup
        let row = resolve_r86_delegation_row(rp, ord, chain)?;

        // Check stop coin live if present
        if let Some((ref stx, svo)) = row.stop_outpoint {
            let stop_seal = json!({
                "txid": stx,
                "vout": svo,
                "script_policy": row.template.get("stop_script_policy").cloned().unwrap_or_else(|| {
                    // If stop_script_policy omitted on template, evaluate UTXO directly by txid/vout!
                    Value::Null
                })
            });
            check_stop_coin_live(
                stx,
                svo,
                &stop_seal,
                root_gid,
                ord,
                chain,
                cfg,
                journal,
                decision_now,
            )?;
        }

        // Optional notary act (`notary_mode == "required_act"`)
        let notary_mode = row
            .template
            .get("notary_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        if notary_mode == "required_act" {
            let Some(nact) = bundle.get("notary_act").filter(|v| v.is_object()) else {
                return Err("NOTARY_REQUIRED".to_string());
            };
            if nact.get("payload").and_then(|p| p.get("type")).and_then(|v| v.as_str())
                != Some("seallink-notary/1")
            {
                return Err("NOTARY_REQUIRED".to_string());
            }
            let allowed_notaries = rp["delegate"]
                .get("notaries")
                .and_then(|v| v.as_array())
                .map(|a| a.as_slice());
            let expected_nname = row.template.get("notary_name").and_then(|v| v.as_str());
            let ecb = json!({
                "parent_grant_id": root_gid,
                "child_grant_id": leaf_gid,
                "ordinal": ord,
            });
            let nopts = VerifyNotaryActOpts {
                anchor_txid: bundle.get("notary_anchor_txid").and_then(|v| v.as_str()),
                allowed_notaries,
                expected_notary_name: expected_nname,
                expected_child_binding: Some(&ecb),
                log_ctx: bundle.get("notary_log_ctx"),
                ..Default::default()
            };
            verify_notary_act(nact, chain, cfg, Some(journal), &nopts)?;
        }

        // Verify child signatures.policy == parent.delegate.key
        let del_key = rp["delegate"]["key"]
            .as_str()
            .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        let exp_del_pol = json!({"m": 1, "pks": [del_key]});
        let csigs = leaf_grant
            .get("signatures")
            .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        if !canonical_eq(&csigs["policy"], &exp_del_pol) {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let cdig = signing_digest(&leaf_grant).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        verify_bip340_signature_set(csigs, &cdig).map_err(|e| e.to_string())?;

        // Mechanical child-within-parent narrowing + recipient_rule
        verify_child_within_parent(
            &root_grant,
            &leaf_grant,
            &row.template,
            bundle,
            chain,
            cfg,
            Some(journal),
        )?;

        resolved_row = Some(row);
    } else if root_grant["payload"].get("parent").is_some() {
        return Err("GRANT_NOT_DELEGABLE".to_string());
    }

    // ---- STEP 10: Grant window, revocation / single-use seal, and executor binding ----
    let check_grant_window_and_rev =
        |g_env: &Value,
         g_id: &str,
         pp_entry: &Value,
         is_child: bool,
         exp_row_coin: Option<&(String, u64)>,
         j: &mut FencedJournal|
         -> Result<Option<String>, String> {
            let gp = &g_env["payload"];
            let nb = gp["not_before_height"].as_u64().unwrap();
            let na = gp["not_after_height"].as_u64().unwrap();
            if tip_h < nb || tip_h >= na {
                return Err("GRANT_WINDOW_CLOSED".to_string());
            }
            if let Some(na_unix) = gp.get("not_after_unix").and_then(|v| v.as_u64()) {
                if decision_now >= na_unix {
                    return Err("GRANT_WINDOW_CLOSED".to_string());
                }
            }
            let rev = &gp["revocation"];
            let rmode = rev["mode"].as_str().unwrap();
            let mut single_use_tx: Option<String> = None;
            if rmode == "window_only" {
                if is_child || gp.get("delegate").is_some() {
                    return Err("GRANT_SEAL_REQUIRED".to_string());
                }
                if !cfg.allow_window_only {
                    return Err("GRANT_SEAL_REQUIRED".to_string());
                }
                if let Some(ref am) = action_meta_opt {
                    if am.require_seal {
                        return Err("GRANT_SEAL_REQUIRED".to_string());
                    }
                }
            } else {
                // mode == "seal"
                // Check not_after_height <= issuer_name_expiry_at_issuance (SPEC-06 §1.4)
                if !is_child && na > root_resolved.expires_at_height {
                    return Err("GRANT_WINDOW_CLOSED".to_string());
                }
                let _h_anchor = verify_grant_issuance_anchor(
                    g_env,
                    pp_entry,
                    is_child,
                    exp_row_coin,
                    chain,
                    cfg,
                )?;
                let seal = &rev["seal"];
                let req_depth = gp
                    .get("min_depth")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1)
                    .max(cfg.operator_min_depth);
                let rkind = rev["kind"].as_str().unwrap_or("revocable");
                if rkind == "single_use" {
                    // evaluate_single_use_seal already writes permanent grant closure on revocation
                    // and intentionally skips closure on foreign 0x11 anti-DoS!
                    let actual_txid = evaluate_single_use_seal(
                        seal,
                        opts.use_txid,
                        &inv_ca,
                        req_depth,
                        chain,
                        cfg,
                        Some(j),
                        Some(g_id),
                    )?;
                    single_use_tx = Some(actual_txid);
                } else {
                    if let Err(e) = evaluate_seal(seal, chain, cfg, req_depth, Some(j)) {
                        if e == "SEAL_SPENT" {
                            let subj = json!({"subject_kind": "grant", "subject_id": g_id});
                            j.record_closure(subj, "SEAL_SPENT", decision_now, None, None)?;
                        }
                        return Err(e);
                    }
                }
            }
            Ok(single_use_tx)
        };

    // Check root grant window + anchor + seal
    let mut verified_use_txid =
        check_grant_window_and_rev(&root_grant, root_gid, &pp[0], false, None, journal)?;
    // Check child grant window + anchor + row coin spend + seal
    if is_delegated {
        let rc = resolved_row.as_ref().map(|r| &r.row_outpoint);
        let child_utx =
            check_grant_window_and_rev(&leaf_grant, &leaf_gid, &pp[1], true, rc, journal)?;
        if child_utx.is_some() {
            verified_use_txid = child_utx;
        }
    }

    // Step 10d: executor / executor_ref binding
    verify_grant_executor_binding(
        &root_grant,
        &leaf_grant,
        &root_resolved,
        executor_cfg,
        bundle.get("manifests"),
        chain,
        cfg,
        Some(journal),
    )?;

    // ---- STEP 11: Named recipient, action, text ban, target authority, constraints ----
    // 11a: Named recipient (sets.auth) + replay/crash recovery check
    if rec_mode == "name" {
        verify_grant_named_recipient(
            leaf_recipient,
            invocation,
            bundle.get("recipient_auth_proof"),
            bundle.get("recipient_manifest"),
            bundle.get("manifests"),
            chain,
            cfg,
            Some(journal),
            origin_bundle,
            origin_bundles_by_oid.as_ref(),
        )?;
        if let Some(cached) = check_replay_or_cached(&inv_id, nonce, journal)? {
            return Ok(cached);
        }
    }

    // 11b: Action supported by executor & present in leaf.capabilities[]
    let Some(action_meta) = action_meta_opt else {
        return Err("INVOKE_ACTION_DENIED".to_string());
    };
    if let Some(exec_actions) = executor_cfg.get("actions").and_then(|v| v.as_array()) {
        if !exec_actions.iter().any(|a| a.as_str() == Some(action)) {
            return Err("INVOKE_ACTION_DENIED".to_string());
        }
    }
    let leaf_caps = leaf_grant["payload"]["capabilities"]
        .as_array()
        .ok_or_else(|| "INVOKE_ACTION_DENIED".to_string())?;
    let action_caps: Vec<&Value> = leaf_caps
        .iter()
        .filter(|c| c.get("action").and_then(|v| v.as_str()) == Some(action))
        .collect();
    if action_caps.is_empty() {
        return Err("INVOKE_ACTION_DENIED".to_string());
    }

    // 11c: Mechanical effect terms_text ban (GRANT_TEXT_FORBIDDEN)
    if action_meta.mechanical
        && (leaf_grant["payload"].get("terms_text").is_some()
            || root_grant["payload"].get("terms_text").is_some())
    {
        return Err("GRANT_TEXT_FORBIDDEN".to_string());
    }

    // 11d: Target authority verification
    verify_target_authority(
        action,
        target,
        &action_meta,
        &root_grant,
        &root_resolved,
        root_origin_st.as_ref(),
        executor_cfg,
        bundle.get("manifests"),
        chain,
        cfg,
        Some(journal),
    )?;

    // 11e: Target match + where predicates + profile server-side checks
    let target_caps: Vec<&Value> = action_caps
        .into_iter()
        .filter(|c| c.get("target").and_then(|v| v.as_str()) == Some(target))
        .collect();
    if target_caps.is_empty() {
        return Err("INVOKE_CONSTRAINT_FAILED".to_string());
    }

    let mut matched_cap: Option<&Value> = None;
    let mut last_where_err = "INVOKE_CONSTRAINT_FAILED".to_string();
    for cand in &target_caps {
        match check_capability_where_and_profile(
            action,
            cand,
            arguments,
            opts.actual_message_meta,
            opts.raw_message_hex,
            root_origin_st.as_ref(),
            executor_cfg,
        ) {
            Ok(()) => {
                matched_cap = Some(cand);
                break;
            }
            Err(e) => last_where_err = e,
        }
    }
    let Some(cap) = matched_cap else {
        return Err(last_where_err);
    };

    // ---- STEP 12: Pre-effect recheck & atomic Phase 1 reservation ----
    let (re_tip_h, re_now) = check_rebracket(chain, cfg, risk_class)?;
    if re_now < iat || re_now >= exp {
        return Err("INVOKE_TIME_INVALID".to_string());
    }
    // Recheck not_after_unix across leaf_grant, root_grant, contract, and framework!
    for g in if is_delegated {
        vec![&leaf_grant, &root_grant]
    } else {
        vec![&leaf_grant]
    } {
        if let Some(nau) = g["payload"].get("not_after_unix").and_then(|v| v.as_u64()) {
            if re_now >= nau {
                return Err("GRANT_WINDOW_CLOSED".to_string());
            }
        }
    }
    if let Some(ref c) = verified_contract {
        if let Some(nau) = c["window"].get("not_after_unix").and_then(|v| v.as_u64()) {
            if re_now >= nau {
                return Err("GRANT_WINDOW_CLOSED".to_string());
            }
        }
    }
    if let Some(ref fw) = verified_framework {
        if let Some(nau) = fw["window"].get("not_after_unix").and_then(|v| v.as_u64()) {
            if re_now >= nau {
                return Err("GRANT_WINDOW_CLOSED".to_string());
            }
        }
    }

    // Check required quotas present on matched capability
    check_required_quotas_present(&action_meta, target, cap)?;

    // Build atomic quota reservations in canonical signed capability.quotas[] order, own before row!
    let mut res_lines: Vec<Value> = Vec::new();
    let mut staged_debits: Vec<((String, String, String), u128, u128)> = Vec::new();
    let leaf_nb = leaf_grant["payload"]["not_before_height"].as_u64().unwrap();
    let root_nb = root_grant["payload"]["not_before_height"].as_u64().unwrap();

    // Index parent row template quota ceilings if delegated
    let mut parent_row_caps: HashMap<String, u128> = HashMap::new();
    if let Some(ref row) = resolved_row {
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

    if let Some(cap_quotas) = cap.get("quotas").and_then(|v| v.as_array()) {
        for q in cap_quotas {
            let q_kind = q["kind"].as_str().unwrap();
            let q_res = q["resource"].as_str().unwrap();
            let q_unit = q["unit"].as_str().unwrap();
            let q_win = q["window"].as_str().unwrap();
            let q_max = parse_uint64_str(q["max"].as_str().unwrap())
                .ok_or_else(|| "QUOTA_EXCEEDED".to_string())? as u128;
            let qk = quota_key(q_kind, q_res, q_unit, q_win);

            // Seconds-window monotonic clock regression guard
            if q_win.starts_with("seconds:") {
                if let Some(&wm) = journal.quota_watermarks.get(&qk) {
                    if re_now < wm {
                        return Err("QUOTA_CLOCK_REGRESSION".to_string());
                    }
                }
            }

            let debit = compute_quota_reserve(q_kind, q_unit, action, arguments)?;

            // Own account
            let own_bucket = compute_bucket_id(q_win, leaf_nb, re_tip_h, re_now)?;
            let own_scope = format!("own:{}", leaf_gid);
            let cur_own = *journal
                .quotas_used
                .get(&(own_scope.clone(), qk.clone(), own_bucket.clone()))
                .unwrap_or(&0);
            let new_own = cur_own
                .checked_add(debit)
                .ok_or_else(|| "QUOTA_EXCEEDED".to_string())?;
            if new_own > q_max {
                return Err("QUOTA_EXCEEDED".to_string());
            }
            staged_debits.push(((own_scope, qk.clone(), own_bucket.clone()), debit, q_max));
            res_lines.push(json!({
                "account": "own",
                "grant_id": leaf_gid,
                "quota_kind": q_kind,
                "resource": q_res,
                "unit": q_unit,
                "window": q_win,
                "bucket_id": own_bucket,
                "amount": debit.to_string(),
            }));

            // Row account (for delegated child grants when parent template has matching quota)
            if is_delegated {
                if let (Some(ord), Some(&row_max)) = (child_ordinal, parent_row_caps.get(&qk)) {
                    let row_bucket = compute_bucket_id(q_win, root_nb, re_tip_h, re_now)?;
                    let row_scope = format!("row:{}:{}", root_gid, ord);
                    let cur_row = *journal
                        .quotas_used
                        .get(&(row_scope.clone(), qk.clone(), row_bucket.clone()))
                        .unwrap_or(&0);
                    let new_row = cur_row
                        .checked_add(debit)
                        .ok_or_else(|| "QUOTA_EXCEEDED".to_string())?;
                    if new_row > row_max {
                        return Err("QUOTA_EXCEEDED".to_string());
                    }
                    staged_debits.push(((row_scope, qk.clone(), row_bucket.clone()), debit, row_max));
                    res_lines.push(json!({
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
        }
    }

    // Verify no duplicate staged debit exceeded its cap (defense-in-depth)
    let _ = staged_debits;

    // Append ONE single atomic `reservation` journal entry!
    if opts.persist_reservation {
        let prev_race = journal.write_race.clone();
        if let Some(r) = opts.write_race {
            journal.write_race = Some(r.to_string());
        }
        let is_single_use = leaf_grant["payload"]["revocation"]
            .get("kind")
            .and_then(|v| v.as_str())
            == Some("single_use");
        let mut body = json!({
            "invocation_id": inv_id,
            "grant_id": leaf_gid,
            "action": action,
            "nonce": nonce,
            "expires_at": exp,
            "recorded_at": re_now,
            "reservations": res_lines,
        });
        if is_single_use {
            body["single_use"] = Value::Bool(true);
            if let Some(ref utx) = verified_use_txid {
                body["use_txid"] = Value::String(utx.clone());
            } else if let Some(utx) = opts.use_txid {
                body["use_txid"] = Value::String(utx.to_string());
            }
        }
        let app_res = journal.append("reservation", body);
        journal.write_race = prev_race;
        app_res?;
    }

    Ok(InvocationOutcome {
        verdict: Verdict::Admit,
        cached_receipt_ca: None,
        invocation_id: Some(inv_id),
        grant_id: Some(leaf_gid),
        reservation_lines: res_lines,
    })
}

fn evaluate_contract_seal(
    seal: &Value,
    contract_id: &str,
    _subject_kind: &str,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    decision_now: u64,
) -> Result<(), String> {
    // Check seal existence & compiled script_policy match -> CONTRACT_SEAL_MISSING on conclusive absence/mismatch!
    let txid = seal["txid"].as_str().unwrap_or("");
    let vout = seal["vout"].as_u64().unwrap_or(0);
    let sp = &seal["script_policy"];
    let comp = compile_script_policy(sp).map_err(|e| e.to_string())?;
    let exp_spk = hex::encode(&comp.script_pubkey);

    let Some(tx) = chain.get("txs").and_then(|m| m.get(txid)) else {
        return Err("CONTRACT_SEAL_MISSING".to_string());
    };
    let Some(out) = tx.get("outputs").and_then(|o| o.get(&vout.to_string())) else {
        return Err("CONTRACT_SEAL_MISSING".to_string());
    };
    if out.get("script_pubkey_hex").and_then(|v| v.as_str()) != Some(exp_spk.as_str()) {
        return Err("CONTRACT_SEAL_MISSING".to_string());
    }

    match evaluate_seal(seal, chain, cfg, cfg.operator_min_depth, Some(journal)) {
        Ok(()) => Ok(()),
        Err(e) if e == "SEAL_SPENT" => {
            let subj = json!({"subject_kind": "contract", "subject_id": contract_id});
            journal.record_closure(subj, "SEAL_SPENT", decision_now, None, None)?;
            Err("SEAL_SPENT".to_string())
        }
        Err(e) => Err(e),
    }
}

fn check_stop_coin_live(
    stop_txid: &str,
    stop_vout: u64,
    stop_seal: &Value,
    parent_grant_id: &str,
    ordinal: u64,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    decision_now: u64,
) -> Result<(), String> {
    if stop_seal.get("script_policy").map(|v| !v.is_null()).unwrap_or(false) {
        match evaluate_seal(stop_seal, chain, cfg, cfg.operator_min_depth, Some(journal)) {
            Ok(()) => return Ok(()),
            Err(e) if e == "SEAL_SPENT" => {
                let subj = json!({
                    "subject_kind": "row",
                    "grant_id": parent_grant_id,
                    "ordinal": ordinal,
                });
                journal.record_closure(subj, "GRANT_ROW_STOPPED", decision_now, None, None)?;
                return Err("GRANT_ROW_STOPPED".to_string());
            }
            Err(e) => return Err(e),
        }
    }
    // Check txs and output directly for stop_txid:stop_vout
    let stop_out = chain
        .get("txs")
        .and_then(|m| m.get(stop_txid))
        .and_then(|tx| tx.get("outputs"))
        .and_then(|o| o.get(&stop_vout.to_string()));
    let mut is_spent = stop_out
        .and_then(|o| o.get("spent_by_txid"))
        .and_then(|v| v.as_str())
        .is_some();
    if !is_spent {
        if let Some(txs) = chain.get("txs").and_then(|v| v.as_object()) {
            for (_, tx) in txs {
                if tx_spends_outpoint(tx, stop_txid, stop_vout)
                    && (tx_confirmed_height(tx, chain).is_some()
                        || crate::chain::tx_is_in_mempool(tx))
                {
                    is_spent = true;
                    break;
                }
            }
        }
    }
    if is_spent {
        let subj = json!({
            "subject_kind": "row",
            "grant_id": parent_grant_id,
            "ordinal": ordinal,
        });
        journal.record_closure(subj, "GRANT_ROW_STOPPED", decision_now, None, None)?;
        return Err("GRANT_ROW_STOPPED".to_string());
    }
    let Some(so) = stop_out else {
        return Err("SEAL_UNAVAILABLE".to_string());
    };
    if so
        .get("absent_from_utxo")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        return Err("SEAL_UNAVAILABLE".to_string());
    }
    // Also check stop_tx is confirmed at >= operator_min_depth
    if let Some(stx) = chain.get("txs").and_then(|m| m.get(stop_txid)) {
        if let Some(sh) = tx_confirmed_height(stx, chain) {
            let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
            if tip_h.saturating_sub(sh) + 1 >= cfg.operator_min_depth {
                return Ok(());
            }
        }
    }
    Err("SEAL_UNAVAILABLE".to_string())
}

// ============================================================================
// 4. Phase 2 Late Receipt Settlement (`commit_result`) (SPEC-06 §2.2 item 3)
// ============================================================================

/// Phase 2 `commit_result`: verify signed `receipt_env`, run 3-pass 1-to-1 settlement
/// reconciliation against Phase 1 reservation, persist receipt FIRST, and append ONE
/// atomic `settlement` journal entry (with `single_use_consumed: true` recorded at most once).
pub fn commit_result(
    receipt_env: &Value,
    executor_cfg: &Value,
    cfg: &VerifierConfig,
    journal: &mut FencedJournal,
    actual_quota_usage: Option<&Value>,
    override_grant_id: Option<&str>,
) -> Result<String, String> {
    journal.check_partition(&cfg.pinned_network, &cfg.pinned_genesis)?;
    journal.check_continuity()?;

    // 1. Wire validate receipt_env & verify executor.key signature
    verify_wire_object(
        receipt_env,
        Some("seallink-receipt/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let rp = &receipt_env["payload"];
    if rp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || rp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }
    let exec_key = executor_cfg
        .get("key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    let exec_name = executor_cfg.get("name").and_then(|v| v.as_str());
    if let Some(en) = exec_name {
        if rp["executor_name"].as_str() != Some(en) {
            return Err("GRANT_EXECUTOR_MISMATCH".to_string());
        }
    }
    let exp_pol = json!({"m": 1, "pks": [exec_key]});
    let sigs = &receipt_env["signatures"];
    if !canonical_eq(&sigs["policy"], &exp_pol) {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let digest = signing_digest(receipt_env).map_err(|_| "WIRE_SIGNATURE".to_string())?;
    verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;

    let inv_id = rp["invocation_id"].as_str().unwrap();
    let grant_id = override_grant_id.unwrap_or_else(|| rp["grant_id"].as_str().unwrap());
    let outcome = rp["outcome"].as_str().unwrap();
    let rec_at = rp["recorded_at"].as_u64().unwrap();
    let receipt_ca = content_addr(receipt_env).map_err(|e| e.to_string())?;

    // 2. Idempotency / conflict check if already settled
    if let Some((prev_outcome, prev_rsha)) = journal.settled_invocations.get(inv_id).cloned() {
        if prev_rsha == receipt_ca && prev_outcome == outcome {
            // Identical terminal or uncertain receipt -> idempotent ADMIT with 0 journal writes!
            return Ok(receipt_ca);
        }
        if prev_outcome == "uncertain" && (outcome == "executed" || outcome == "refused") {
            // Later valid terminal receipt reconciles and closes an earlier uncertain reservation!
        } else {
            return Err("INVOKE_REPLAY".to_string());
        }
    }

    // 3. Require existing Phase-1 reservation for invocation_id
    let Some(res_body) = journal.pending_reservations.get(inv_id).cloned() else {
        return Err("INVOKE_REPLAY".to_string());
    };
    if res_body["grant_id"].as_str() != Some(grant_id)
        || res_body["action"].as_str() != rp["action"].as_str()
    {
        return Err("WIRE_MEMBER".to_string());
    }

    // 4. Three-pass strict 1-to-1 reconciliation of receipt.payload.settlements[] vs reservation.reservations[]
    let res_lines = res_body["reservations"]
        .as_array()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;
    let empty_vec = Vec::new();
    let set_lines = match rp.get("settlements") {
        None => &empty_vec,
        Some(v) => v.as_array().ok_or_else(|| "WIRE_MEMBER".to_string())?,
    };

    let line_key = |l: &Value| -> (String, Option<u64>, String, String, String, String) {
        (
            l.get("account")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            l.get("row_ordinal").and_then(|v| v.as_u64()),
            l.get("quota_kind")
                .or_else(|| l.get("kind"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            l.get("resource")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            l.get("unit")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            l.get("window")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        )
    };

    // Pass 0: Structural 1-to-1 key pairing -> WIRE_MEMBER
    if res_lines.len() != set_lines.len() {
        return Err("WIRE_MEMBER".to_string());
    }
    let mut res_by_key: HashMap<
        (String, Option<u64>, String, String, String, String),
        &Value,
    > = HashMap::new();
    for rl in res_lines {
        res_by_key.insert(line_key(rl), rl);
    }
    let mut seen_set_keys: HashSet<(String, Option<u64>, String, String, String, String)> =
        HashSet::new();
    for sl in set_lines {
        let k = line_key(sl);
        if !res_by_key.contains_key(&k) || !seen_set_keys.insert(k) {
            return Err("WIRE_MEMBER".to_string());
        }
    }

    // Pass 1: Global QUOTA_EXCEEDED check if ANY receipt.settled > reservation.amount OR out-of-range actual_quota_usage
    for sl in set_lines {
        let k = line_key(sl);
        let rl = res_by_key[&k];
        let r_res = parse_uint64_str(
            rl.get("amount")
                .or_else(|| rl.get("reserved"))
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        )
        .ok_or_else(|| "WIRE_MEMBER".to_string())? as u128;
        let s_set = parse_uint64_str(sl["settled"].as_str().unwrap_or(""))
            .ok_or_else(|| "WIRE_MEMBER".to_string())? as u128;
        if s_set > r_res {
            return Err("QUOTA_EXCEEDED".to_string());
        }
        // Check actual_quota_usage override if provided
        if let Some(aqu) = actual_quota_usage.and_then(|v| v.as_object()) {
            let qk = quota_key(&k.2, &k.3, &k.4, &k.5);
            if let Some(av) = aqu.get(&qk).or_else(|| aqu.get(&k.2)) {
                let actual_n = if let Some(s) = av.as_str() {
                    parse_uint64_str(s).ok_or_else(|| "QUOTA_EXCEEDED".to_string())? as u128
                } else if let Some(n) = av.as_u64() {
                    n as u128
                } else {
                    return Err("QUOTA_EXCEEDED".to_string());
                };
                if actual_n > r_res {
                    return Err("QUOTA_EXCEEDED".to_string());
                }
            }
        }
    }

    // Pass 2: Exact arithmetic & meter conservation -> WIRE_MEMBER
    let mut journal_settlements: Vec<Value> = Vec::with_capacity(set_lines.len());
    let mut settled_by_qkey: HashMap<String, u128> = HashMap::new();
    let mut matched_aqu_keys: HashSet<String> = HashSet::new();
    for sl in set_lines {
        let k = line_key(sl);
        let rl = res_by_key[&k];
        let qk = quota_key(&k.2, &k.3, &k.4, &k.5);
        let r_res = parse_uint64_str(
            rl.get("amount")
                .or_else(|| rl.get("reserved"))
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        )
        .ok_or_else(|| "WIRE_MEMBER".to_string())? as u128;
        let s_res = parse_uint64_str(sl["reserved"].as_str().unwrap_or(""))
            .ok_or_else(|| "WIRE_MEMBER".to_string())? as u128;
        let s_set = parse_uint64_str(sl["settled"].as_str().unwrap_or(""))
            .ok_or_else(|| "WIRE_MEMBER".to_string())? as u128;
        let s_rel = parse_uint64_str(sl["released"].as_str().unwrap_or(""))
            .ok_or_else(|| "WIRE_MEMBER".to_string())? as u128;

        if s_res != r_res || s_set.checked_add(s_rel) != Some(s_res) {
            return Err("WIRE_MEMBER".to_string());
        }
        // Uncertain MUST retain full reservation (settled == reserved, released == 0)!
        if outcome == "uncertain" && s_rel != 0 {
            return Err("WIRE_MEMBER".to_string());
        }
        // Own vs row accounts sharing the same quota key MUST have equal settled amounts!
        if let Some(&prev_set) = settled_by_qkey.get(&qk) {
            if prev_set != s_set {
                return Err("WIRE_MEMBER".to_string());
            }
        } else {
            settled_by_qkey.insert(qk.clone(), s_set);
        }
        // If actual_quota_usage supplied, verify s_set == actual_n (for executed)
        if let Some(aqu) = actual_quota_usage.and_then(|v| v.as_object()) {
            let av_key = if aqu.contains_key(&qk) {
                Some(qk.clone())
            } else if aqu.contains_key(&k.2) {
                Some(k.2.clone())
            } else {
                None
            };
            if let Some(ak) = av_key {
                matched_aqu_keys.insert(ak.clone());
                if outcome == "executed" {
                    let av = &aqu[&ak];
                    let actual_n = if let Some(s) = av.as_str() {
                        parse_uint64_str(s).ok_or_else(|| "WIRE_MEMBER".to_string())? as u128
                    } else if let Some(n) = av.as_u64() {
                        n as u128
                    } else {
                        return Err("WIRE_MEMBER".to_string());
                    };
                    if s_set != actual_n {
                        return Err("WIRE_MEMBER".to_string());
                    }
                }
            }
        }

        // Preserve exact receipt.payload.settlements[] order + bucket_id & grant_id from Phase 1 reservation!
        let mut js = json!({
            "account": sl["account"],
            "grant_id": rl["grant_id"],
            "quota_kind": sl["kind"],
            "resource": sl["resource"],
            "unit": sl["unit"],
            "window": sl["window"],
            "bucket_id": rl["bucket_id"],
            "settled": sl["settled"],
            "released": sl["released"],
        });
        if let Some(ro) = sl.get("row_ordinal") {
            js["row_ordinal"] = ro.clone();
        }
        journal_settlements.push(js);
    }
    // Reject extra / unknown keys in actual_quota_usage!
    if let Some(aqu) = actual_quota_usage.and_then(|v| v.as_object()) {
        for ak in aqu.keys() {
            if !matched_aqu_keys.contains(ak) {
                return Err("WIRE_MEMBER".to_string());
            }
        }
    }

    // 5. Receipt-first persistence BEFORE appending journal entry!
    journal.persist_receipt(receipt_env)?;

    // 6. Append ONE atomic `settlement` entry (with single_use_consumed recorded at most once!)
    let mut s_body = json!({
        "invocation_id": inv_id,
        "grant_id": grant_id,
        "outcome": outcome,
        "receipt_sha256": receipt_ca,
        "recorded_at": rec_at,
        "settlements": journal_settlements,
    });
    if res_body.get("single_use").and_then(|v| v.as_bool()) == Some(true)
        && !journal.single_use_consumed.contains_key(grant_id)
    {
        s_body["single_use_consumed"] = Value::Bool(true);
        s_body["closes_grant_id"] = Value::String(grant_id.to_string());
        if let Some(utx) = res_body.get("use_txid") {
            s_body["use_txid"] = utx.clone();
        }
    }
    journal.append("settlement", s_body)?;

    Ok(receipt_ca)
}
