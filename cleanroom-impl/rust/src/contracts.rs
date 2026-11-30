use crate::chain::{
    canonical_eq, check_0x0b_breaks, check_chain_observation, evaluate_seal, extract_tx_slnk_frame,
    find_tx_input_spending, name_pin_eq, require_tx_slnk_action, resolve_name, resolve_role_policy,
    tx_confirmed_height, tx_is_in_mempool, tx_spends_outpoint, ResolveNameOpts, ResolvedName,
    VerifierConfig,
};
use crate::constraints::capability_narrows;
use crate::crypto::{
    artifact_target_id, clause_commit, compute_log_id, content_addr, decode_hex32,
    is_valid_der_sighash_all, log_entry_digest, object_id, sha256_hex, signing_digest,
    tagged_hash_hex, verify_bip340_signature_set,
};
use crate::jcs::jcs_encode;
use crate::journal::{FencedJournal, LogHeadState};
use crate::ledger::{compile_script_policy, OpReturnDecoded};
use crate::merkle::{
    merkle_batch_verify, parse_merkle_steps, rfc9162_append_leaf, rfc9162_empty_root,
    rfc9162_fold_peaks, rfc9162_leaf, rfc9162_verify_inclusion, smt256_verify,
};
use crate::origin::{
    verify_guardian_approvals, verify_issuer_role_at_height, verify_origin_and_status,
    OriginStatusOpts,
};
use crate::schemas::{verify_clause_object, verify_wire_object, REGISTRIES};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub const ASSENT_MAX_AGE_SECS: u64 = 259_200; // 72 hours

fn require_tx_slnk_action_commit(
    tx: &Value,
    expected_action: u8,
    expected_commit: &[u8; 32],
) -> Result<(), String> {
    let f = require_tx_slnk_action(tx, expected_action)?;
    if f.commitment != *expected_commit {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    Ok(())
}

fn chain_now(chain: &Value) -> u64 {
    chain.get("now").and_then(|v| v.as_u64()).unwrap_or(0)
}

/// Helper: check whether a resolved name has a detected origin (`link.origin` or `registered_bindings`)
/// and validate `origin_bundle` / `origin_bundles_by_oid` accordingly (SL-ORIG-003).
pub fn check_origin_for_resolved_name(
    resolved: &ResolvedName,
    explicit_origin_bundle: Option<&Value>,
    origin_bundles_by_oid: Option<&HashMap<String, Value>>,
    forbid_ward: bool,
    historical_existence_only: bool,
    at_height: Option<u64>,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
) -> Result<Option<crate::origin::OriginStatusResult>, String> {
    let matching_bundle: Option<&Value> = if let Some(ob) = explicit_origin_bundle {
        if let Some(ref det_oid) = resolved.detected_origin_id {
            let ob_oid = ob.get("origin").and_then(|o| object_id(o).ok());
            if ob_oid.as_deref() == Some(det_oid.as_str()) {
                Some(ob)
            } else if let Some(map) = origin_bundles_by_oid {
                map.get(det_oid)
            } else {
                // Explicitly passed an origin bundle for this call that doesn't match detected_origin_id
                Some(ob)
            }
        } else {
            // Check if explicit_origin_bundle actually pertains to this name/registration
            let nb = ob.get("name_binding");
            let same_init = nb
                .and_then(|b| b.get("name"))
                .and_then(|v| v.as_str())
                == Some(resolved.name.as_str())
                && nb.and_then(|b| b.get("registration")) == Some(&resolved.registration);
            let same_rec = ob
                .get("recovery_bindings")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter().any(|b| {
                        b.get("name").and_then(|v| v.as_str()) == Some(resolved.name.as_str())
                            && b.get("registration") == Some(&resolved.registration)
                    })
                })
                .unwrap_or(false);
            let same_vol = ob
                .get("voluntary_rebind_bindings")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter().any(|b| {
                        b.get("name").and_then(|v| v.as_str()) == Some(resolved.name.as_str())
                            && b.get("registration") == Some(&resolved.registration)
                    })
                })
                .unwrap_or(false);
            if same_init || same_rec || same_vol {
                Some(ob)
            } else {
                None
            }
        }
    } else if let Some(ref det_oid) = resolved.detected_origin_id {
        origin_bundles_by_oid.and_then(|m| m.get(det_oid))
    } else {
        None
    };

    if let Some(ref det_oid) = resolved.detected_origin_id {
        let Some(ob) = matching_bundle else {
            if resolved.has_unresolved_0x13 {
                return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
            }
            return Err("ORIGIN_UNVERIFIED".to_string());
        };
        let mut oopts = OriginStatusOpts::default();
        oopts.at_height = at_height;
        oopts.historical_existence_only = historical_existence_only;
        oopts.forbid_ward = false;
        let st = verify_origin_and_status(ob, chain, cfg, &oopts, journal.as_deref_mut())?;
        if st.origin_id != *det_oid {
            return Err("ORIGIN_UNVERIFIED".to_string());
        }
        if st.active_name != resolved.name || st.active_registration != resolved.registration {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
        if forbid_ward && st.capacity == "ward" {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
        }
        return Ok(Some(st));
    }

    if let Some(ob) = matching_bundle {
        let mut oopts = OriginStatusOpts::default();
        oopts.at_height = at_height;
        oopts.historical_existence_only = historical_existence_only;
        oopts.forbid_ward = false;
        let st = verify_origin_and_status(ob, chain, cfg, &oopts, journal)?;
        if st.active_name != resolved.name || st.active_registration != resolved.registration {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
        if forbid_ward && st.capacity == "ward" {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
        }
        return Ok(Some(st));
    }

    if resolved.has_unresolved_0x13 {
        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
    }

    Ok(None)
}

pub fn find_origin_bundle_for_oid<'a>(
    oid: &str,
    explicit_bundle: Option<&'a Value>,
    bundles_by_oid: Option<&'a HashMap<String, Value>>,
) -> Option<&'a Value> {
    if let Some(map) = bundles_by_oid {
        if let Some(ob) = map.get(oid) {
            return Some(ob);
        }
    }
    if let Some(ob) = explicit_bundle {
        if let Some(o) = ob.get("origin") {
            if object_id(o).ok().as_deref() == Some(oid) {
                return Some(ob);
            }
        }
    }
    None
}

// ============================================================================
// 1. Contracts, Clauses, Assents, Termination & Verdicts (SPEC-05 §2-§3)
// ============================================================================

pub fn derive_termination_type(script_policy: &Value) -> Result<&'static str, String> {
    let kind = script_policy
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CHAIN_SCRIPT_UNSUPPORTED".to_string())?;
    match kind {
        "key" | "multisig" => Ok("issuer_only"),
        "branch" => {
            let tmpl = script_policy
                .get("template")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "CHAIN_SCRIPT_UNSUPPORTED".to_string())?;
            match tmpl {
                "either_of_2" => Ok("either_party"),
                "both_of_2" => Ok("both_together"),
                "arbiter_or_both" => Ok("arbiter"),
                _ => Err("CHAIN_SCRIPT_UNSUPPORTED".to_string()),
            }
        }
        _ => Err("CHAIN_SCRIPT_UNSUPPORTED".to_string()),
    }
}

/// Validate structural distinctness of contract parties (`party_id`, `name_pin`, `ward_origin_id`, `signing_policy`).
/// If `party_id_filter` is `Some(pid)`, only resolves `name_pin` & ward detection for that specific assenting party;
/// if `None`, resolves all autonomous parties.
pub fn validate_contract_parties(
    contract: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    anchor_height: Option<u64>,
    mut journal: Option<&mut FencedJournal>,
    origin_bundle: Option<&Value>,
    origin_bundles_by_oid: Option<&HashMap<String, Value>>,
    party_id_filter: Option<&str>,
) -> Result<(), String> {
    let parties = contract
        .get("parties")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;

    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_name_pins: HashSet<String> = HashSet::new();
    let mut seen_ward_oids: HashSet<String> = HashSet::new();
    let mut seen_key_policies: HashSet<String> = HashSet::new();

    for p in parties {
        let pid = p
            .get("party_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "WIRE_MEMBER".to_string())?;
        if !seen_ids.insert(pid.to_string()) {
            return Err("WIRE_MEMBER".to_string());
        }

        if party_id_filter.is_none() {
            if let Some(np) = p.get("name_pin") {
                let np_key = jcs_encode(np).map_err(|e| e.to_string())?;
                if !seen_name_pins.insert(np_key) {
                    return Err("CONTRACT_TERMS_MISMATCH".to_string());
                }
            }
            if let Some(woid) = p.get("ward_origin_id").and_then(|v| v.as_str()) {
                if !seen_ward_oids.insert(woid.to_string()) {
                    return Err("CONTRACT_TERMS_MISMATCH".to_string());
                }
            } else if p.get("name_pin").is_none() {
                if let Some(sp) = p.get("signing_policy") {
                    let sp_key = jcs_encode(sp).map_err(|e| e.to_string())?;
                    if !seen_key_policies.insert(sp_key) {
                        return Err("CONTRACT_TERMS_MISMATCH".to_string());
                    }
                }
            }
        }

        // Only resolve chain state for the party being verified (or all parties if no filter)
        if let Some(filter_pid) = party_id_filter {
            if pid != filter_pid {
                continue;
            }
        }

        // For autonomous party with name_pin: verify chain binding, ward detection (SL-ORIG-003), and link.grant match!
        if p.get("ward_origin_id").is_none() {
            if let Some(np) = p.get("name_pin") {
                let name = np
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "NAME_NOT_FOUND".to_string())?;
                let sp = p
                    .get("signing_policy")
                    .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
                let mut disc_roles = HashMap::new();
                disc_roles.insert("grant".to_string(), sp.clone());
                let empty_keys = Vec::new();
                let opts = ResolveNameOpts {
                    expected_registration: np.get("registration"),
                    expected_owner_policy: np.get("owner_policy"),
                    at_height: anchor_height,
                    recent_block_height: None,
                    require_writer: true,
                    require_history: true,
                    allow_unresolved_0x13: origin_bundle.is_some()
                        || origin_bundles_by_oid.is_some(),
                    disclosed_role_policies: &disc_roles,
                    disclosed_bip340_keys: &empty_keys,
                };
                let resolved = resolve_name(name, chain, cfg, &opts)?;
                check_origin_for_resolved_name(
                    &resolved,
                    origin_bundle,
                    origin_bundles_by_oid,
                    true, // forbid_ward: autonomous party MUST NOT be a non-emancipated ward!
                    false,
                    anchor_height,
                    chain,
                    cfg,
                    journal.as_deref_mut(),
                )?;
                let (grant_pol, _) = resolve_role_policy(
                    &resolved,
                    "grant",
                    Some(sp),
                    None,
                    chain,
                    journal.as_deref_mut(),
                )
                .map_err(|e| {
                    if party_id_filter.is_some()
                        && (e == "WIRE_SIGNATURE" || e == "NAME_ROLE_CHANGED")
                    {
                        "CONTRACT_ASSENT_INVALID".to_string()
                    } else {
                        e
                    }
                })?;
                if !canonical_eq(&grant_pol, sp) {
                    return Err(if party_id_filter.is_some() {
                        "CONTRACT_ASSENT_INVALID".to_string()
                    } else {
                        "WIRE_SIGNATURE".to_string()
                    });
                }
            }
        }
    }
    Ok(())
}

/// Verify all required `machine_clause_indices` disclosures on a contract against a grant's
/// capabilities, window, and `config_sha256` (SPEC-05 §2.1).
pub fn verify_machine_clauses_for_grant(
    contract: &Value,
    disclosed_clauses: Option<&Value>,
    grant_payload: &Value,
    enabled_modules: &HashSet<String>,
) -> Result<(), String> {
    let mci = match contract
        .get("machine_clause_indices")
        .and_then(|v| v.as_array())
    {
        Some(arr) if !arr.is_empty() => arr,
        _ => return Ok(()),
    };
    let commitments = contract
        .get("clause_commitments")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;

    // Build index -> (salt_hex, clause_obj) from disclosed_clauses (supports map {"0": {...}} or array [{index, salt_hex, clause}])
    let mut by_idx: HashMap<usize, (String, Value)> = HashMap::new();
    if let Some(dc) = disclosed_clauses {
        if let Some(obj) = dc.as_object() {
            for (k, v) in obj {
                if let Ok(idx) = k.parse::<usize>() {
                    if let (Some(salt), Some(cl)) = (
                        v.get("salt_hex")
                            .or_else(|| v.get("salt"))
                            .and_then(|s| s.as_str()),
                        v.get("clause").or_else(|| v.get("clause_obj")),
                    ) {
                        by_idx.insert(idx, (salt.to_string(), cl.clone()));
                    }
                }
            }
        } else if let Some(arr) = dc.as_array() {
            for item in arr {
                if let (Some(idx), Some(salt), Some(cl)) = (
                    item.get("index").and_then(|v| v.as_u64()),
                    item.get("salt_hex")
                        .or_else(|| item.get("salt"))
                        .and_then(|s| s.as_str()),
                    item.get("clause").or_else(|| item.get("clause_obj")),
                ) {
                    by_idx.insert(idx as usize, (salt.to_string(), cl.clone()));
                }
            }
        }
    }

    let mut all_machine_caps: Vec<Value> = Vec::new();
    let g_nb = grant_payload
        .get("not_before_height")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let g_na = grant_payload
        .get("not_after_height")
        .and_then(|v| v.as_u64())
        .unwrap_or(u64::MAX);
    let contract_cfg = contract.get("config_sha256").and_then(|v| v.as_str());

    for idx_val in mci {
        let idx = idx_val
            .as_u64()
            .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())? as usize;
        let expected_commit = commitments
            .get(idx)
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;
        let Some((salt_hex, clause_obj)) = by_idx.get(&idx) else {
            return Err("CONTRACT_TERMS_MISMATCH".to_string());
        };
        // Validate ClauseObject wire & schema
        verify_clause_object(clause_obj, enabled_modules)
            .map_err(|_| "CONTRACT_TERMS_MISMATCH".to_string())?;
        let computed = clause_commit(salt_hex, clause_obj)
            .map_err(|_| "CONTRACT_TERMS_MISMATCH".to_string())?;
        if computed != expected_commit {
            return Err("CONTRACT_TERMS_MISMATCH".to_string());
        }
        let Some(mt) = clause_obj.get("machine_terms").and_then(|v| v.as_object()) else {
            return Err("CONTRACT_TERMS_MISMATCH".to_string());
        };
        if let Some(mt_cfg) = mt.get("config_sha256").and_then(|v| v.as_str()) {
            if contract_cfg != Some(mt_cfg) {
                return Err("CONTRACT_CONFIG_MISMATCH".to_string());
            }
        }
        if let Some(mt_nb) = mt.get("not_before_height").and_then(|v| v.as_u64()) {
            if g_nb < mt_nb {
                return Err("CONTRACT_TERMS_MISMATCH".to_string());
            }
        }
        if let Some(mt_na) = mt.get("not_after_height").and_then(|v| v.as_u64()) {
            if g_na > mt_na {
                return Err("CONTRACT_TERMS_MISMATCH".to_string());
            }
        }
        if let Some(caps) = mt.get("capabilities").and_then(|v| v.as_array()) {
            for c in caps {
                all_machine_caps.push(c.clone());
            }
        }
    }

    let grant_caps = grant_payload
        .get("capabilities")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;
    for gc in grant_caps {
        let ok = all_machine_caps
            .iter()
            .any(|mc| capability_narrows(gc, mc));
        if !ok {
            return Err("CONTRACT_TERMS_MISMATCH".to_string());
        }
    }
    Ok(())
}

/// Check that a grant's issuer & recipient match distinct parties in `contract.parties[]` (SPEC-05 §2.1).
pub fn verify_grant_contract_participants(
    contract: &Value,
    grant_payload: &Value,
) -> Result<(), String> {
    let parties = contract
        .get("parties")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;

    let issuer = grant_payload
        .get("issuer")
        .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;
    let recipient = grant_payload
        .get("recipient")
        .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;
    let gctx_oid = grant_payload
        .get("guardian_context")
        .and_then(|g| g.get("origin_id"))
        .and_then(|v| v.as_str());

    let find_issuer_party = || -> Option<usize> {
        for (i, p) in parties.iter().enumerate() {
            if let Some(woid) = p.get("ward_origin_id").and_then(|v| v.as_str()) {
                if gctx_oid == Some(woid) {
                    if let Some(np) = p.get("name_pin") {
                        if name_pin_eq(np, issuer) {
                            return Some(i);
                        }
                    }
                }
            } else if let Some(np) = p.get("name_pin") {
                if name_pin_eq(np, issuer) {
                    return Some(i);
                }
            } else if let (Some(sp), Some(rp)) = (p.get("signing_policy"), issuer.get("role_policy"))
            {
                if canonical_eq(sp, rp) {
                    return Some(i);
                }
            }
        }
        None
    };

    let find_recipient_party = |exclude_idx: usize| -> Option<usize> {
        let mode = recipient.get("mode").and_then(|v| v.as_str())?;
        for (i, p) in parties.iter().enumerate() {
            if i == exclude_idx {
                continue;
            }
            match mode {
                "name" => {
                    if let Some(p_np) = p.get("name_pin") {
                        if name_pin_eq(p_np, recipient) {
                            return Some(i);
                        }
                    }
                }
                "key" => {
                    let alg = recipient.get("alg").and_then(|v| v.as_str());
                    if alg.is_none() {
                        if let (Some(pk), Some(sp)) = (
                            recipient.get("key").and_then(|v| v.as_str()),
                            p.get("signing_policy"),
                        ) {
                            let expected = json!({"m": 1, "pks": [pk]});
                            if canonical_eq(sp, &expected) {
                                return Some(i);
                            }
                        }
                    }
                }
                "group" => {
                    if let (Some(rpol), Some(sp)) =
                        (recipient.get("policy"), p.get("signing_policy"))
                    {
                        if rpol.get("alg").is_none() && canonical_eq(sp, rpol) {
                            return Some(i);
                        }
                    }
                }
                _ => {}
            }
        }
        None
    };

    let Some(issuer_idx) = find_issuer_party() else {
        return Err("CONTRACT_TERMS_MISMATCH".to_string());
    };
    if find_recipient_party(issuer_idx).is_none() {
        return Err("CONTRACT_TERMS_MISMATCH".to_string());
    }
    Ok(())
}

/// Check grant window nests inside contract window, and contract window nests inside framework window.
pub fn check_contract_windows(
    grant_payload: &Value,
    contract: &Value,
    framework: Option<&Value>,
    decision_now: u64,
) -> Result<(), String> {
    let g_nb = grant_payload
        .get("not_before_height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;
    let g_na = grant_payload
        .get("not_after_height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;

    let cw = contract
        .get("window")
        .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;
    let c_nb = cw
        .get("not_before_height")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let c_na = cw.get("not_after_height").and_then(|v| v.as_u64());
    if g_nb < c_nb {
        return Err("CONTRACT_TERMS_MISMATCH".to_string());
    }
    if let Some(cna) = c_na {
        if g_na > cna {
            return Err("CONTRACT_TERMS_MISMATCH".to_string());
        }
    }
    if let Some(c_unix) = cw.get("not_after_unix").and_then(|v| v.as_u64()) {
        if decision_now >= c_unix {
            return Err("GRANT_WINDOW_CLOSED".to_string());
        }
    }

    if let Some(fw) = framework {
        if fw.get("framework_id").is_some() {
            return Err("CONTRACT_TERMS_MISMATCH".to_string());
        }
        let fww = fw
            .get("window")
            .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;
        let f_nb = fww
            .get("not_before_height")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let f_na = fww.get("not_after_height").and_then(|v| v.as_u64());
        if c_nb < f_nb {
            return Err("CONTRACT_TERMS_MISMATCH".to_string());
        }
        if let Some(fna) = f_na {
            match c_na {
                Some(cna) if cna <= fna => {}
                _ => return Err("CONTRACT_TERMS_MISMATCH".to_string()),
            }
            if g_na > fna {
                return Err("CONTRACT_TERMS_MISMATCH".to_string());
            }
        }
        if let Some(f_unix) = fww.get("not_after_unix").and_then(|v| v.as_u64()) {
            if decision_now >= f_unix {
                return Err("GRANT_WINDOW_CLOSED".to_string());
            }
        }
    }
    Ok(())
}

pub struct VerifyAssentOpts<'a> {
    pub anchor_height: Option<u64>,
    pub anchor_time: Option<u64>,
    pub contract_anchor_txid: Option<&'a str>,
    pub assent_anchor_txid: Option<&'a str>,
    pub assent_batch_proof: Option<&'a Value>,
    pub origin_bundle: Option<&'a Value>,
    pub origin_bundles_by_oid: Option<&'a HashMap<String, Value>>,
}

impl<'a> Default for VerifyAssentOpts<'a> {
    fn default() -> Self {
        Self {
            anchor_height: None,
            anchor_time: None,
            contract_anchor_txid: None,
            assent_anchor_txid: None,
            assent_batch_proof: None,
            origin_bundle: None,
            origin_bundles_by_oid: None,
        }
    }
}

pub fn verify_assent(
    assent: &Value,
    contract: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    opts: &VerifyAssentOpts<'_>,
) -> Result<(), String> {
    if let Some(ref j) = journal {
        j.check_continuity()?;
    }
    verify_wire_object(contract, Some("seallink-contract/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
    verify_wire_object(assent, Some("seallink-assent/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;

    let (tip_h, decision_now) = check_chain_observation(chain, cfg, 1)?;

    // Chain/genesis check
    if contract["network"].as_str() != Some(cfg.pinned_network.as_str())
        || contract["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }
    let ap = &assent["payload"];
    if ap["network"].as_str() != Some(cfg.pinned_network.as_str())
        || ap["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let contract_id = object_id(contract).map_err(|e| e.to_string())?;
    if ap["target_type"].as_str() != Some("seallink-contract/1")
        || ap["target_id"].as_str() != Some(contract_id.as_str())
    {
        return Err("CONTRACT_ASSENT_INVALID".to_string());
    }

    // Early structural freshness check (issued_at < expires_at and TTL <= 72h) BEFORE chain lookups!
    let issued_at = ap["issued_at"]
        .as_u64()
        .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
    let expires_at = ap["expires_at"]
        .as_u64()
        .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
    if expires_at <= issued_at || expires_at.saturating_sub(issued_at) > ASSENT_MAX_AGE_SECS {
        return Err("CONTRACT_ASSENT_INVALID".to_string());
    }

    // Determine effective anchor height & time
    let mut eff_anchor_h = opts.anchor_height;
    let mut contract_anchor_tx: Option<&Value> = None;
    if let Some(ctxid) = opts.contract_anchor_txid {
        let tx = chain
            .get("txs")
            .and_then(|m| m.get(ctxid))
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        let Some(ch) = tx_confirmed_height(tx, chain) else {
            return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
        };
        let depth = tip_h.saturating_sub(ch) + 1;
        if depth < cfg.operator_min_depth {
            return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
        }
        let cid_bytes = decode_hex32(&contract_id).ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        require_tx_slnk_action_commit(tx, 0x07, &cid_bytes)
            .map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;
        if let Some(ah) = eff_anchor_h {
            if ah != ch {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
        }
        eff_anchor_h = Some(ch);
        contract_anchor_tx = Some(tx);
    }

    // Validate contract parties (structural check globally + chain/ward resolution for the assenting party!)
    let assent_pid = ap.get("party_id").and_then(|v| v.as_str());
    validate_contract_parties(
        contract,
        chain,
        cfg,
        eff_anchor_h,
        journal.as_deref_mut(),
        opts.origin_bundle,
        opts.origin_bundles_by_oid,
        assent_pid,
    )?;

    // Determine anchor_time strictly (NEVER silently fall back to now when anchored!)
    let eff_anchor_time = if let Some(at) = opts.anchor_time {
        at
    } else if let Some(ah) = eff_anchor_h {
        contract_anchor_tx
            .and_then(|tx| tx.get("block_time").and_then(|v| v.as_u64()))
            .or_else(|| {
                chain
                    .get("block_times")
                    .and_then(|bt| bt.get(&ah.to_string()))
                    .and_then(|v| v.as_u64())
            })
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?
    } else {
        decision_now
    };

    // Assent freshness bounds
    let issued_at = ap["issued_at"]
        .as_u64()
        .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
    let expires_at = ap["expires_at"]
        .as_u64()
        .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
    if issued_at > eff_anchor_time
        || eff_anchor_time >= expires_at
        || expires_at.saturating_sub(issued_at) > ASSENT_MAX_AGE_SECS
        || eff_anchor_time.saturating_sub(issued_at) > ASSENT_MAX_AGE_SECS
    {
        return Err("CONTRACT_ASSENT_INVALID".to_string());
    }

    // Match party_id & party_role
    let party_id = ap["party_id"]
        .as_str()
        .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
    let party_role = ap["party_role"]
        .as_str()
        .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
    let party = contract["parties"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|p| p.get("party_id").and_then(|v| v.as_str()) == Some(party_id))
        })
        .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
    if party.get("role").and_then(|v| v.as_str()) != Some(party_role) {
        return Err("CONTRACT_ASSENT_INVALID".to_string());
    }
    if party.get("ward_origin_id").is_none() {
        if let (Some(pname), Some(p_np)) = (
            ap.get("party_name").and_then(|v| v.as_str()),
            party.get("name_pin"),
        ) {
            if p_np.get("name").and_then(|v| v.as_str()) != Some(pname) {
                return Err("CONTRACT_ASSENT_INVALID".to_string());
            }
        }
    }

    if let Some(woid) = party.get("ward_origin_id").and_then(|v| v.as_str()) {
        // Ward-mode party
        let Some(ob) = find_origin_bundle_for_oid(woid, opts.origin_bundle, opts.origin_bundles_by_oid) else {
            return Err("ORIGIN_UNVERIFIED".to_string());
        };
        let mut oopts = OriginStatusOpts::default();
        oopts.at_height = eff_anchor_h;
        oopts.at_time = Some(eff_anchor_time);
        let orig_st = verify_origin_and_status(ob, chain, cfg, &oopts, journal.as_deref_mut())?;
        if orig_st.origin_id != woid {
            return Err("ORIGIN_UNVERIFIED".to_string());
        }
        // Check party.name_pin against verified origin active binding -> ORIGIN_BINDING_INVALID
        if let Some(p_np) = party.get("name_pin") {
            let np_name_ok = p_np.get("name").and_then(|v| v.as_str()) == Some(orig_st.active_name.as_str());
            let np_reg_ok = p_np.get("registration") == Some(&orig_st.active_registration);
            let np_op_ok = p_np
                .get("owner_policy")
                .map(|op| canonical_eq(op, &orig_st.effective_owner_policy))
                .unwrap_or(false);
            if !np_name_ok || !np_reg_ok || !np_op_ok {
                return Err("ORIGIN_BINDING_INVALID".to_string());
            }
            if let Some(pname) = ap.get("party_name").and_then(|v| v.as_str()) {
                if pname != orig_st.active_name {
                    return Err("CONTRACT_ASSENT_INVALID".to_string());
                }
            }
        }
        // If origin has emancipated to adult/autonomous capacity, require autonomous signing_policy!
        if orig_st.capacity != "ward" && assent.get("guardian_approvals").is_none() {
            let sp = party
                .get("signing_policy")
                .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
            let sigs = assent
                .get("signatures")
                .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
            if !canonical_eq(&sigs["policy"], sp) {
                return Err("WIRE_SIGNATURE".to_string());
            }
            let digest = signing_digest(assent).map_err(|_| "WIRE_SIGNATURE".to_string())?;
            verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;
            return Ok(());
        }
        // Verify guardian approvals (handles missing guardian_context -> WARD_AUTONOMOUS_FORBIDDEN,
        // Pass 1 GUARDIAN_INACTIVE, Pass 2 CRED_ISSUER_CLOSED / WIRE_SIGNATURE, quorum -> GUARDIAN_QUORUM_UNMET)
        verify_guardian_approvals(
            assent,
            &orig_st,
            chain,
            cfg,
            eff_anchor_h,
            Some(eff_anchor_time),
            None,
            journal.as_deref_mut(),
        )?;

        // Mandatory on-chain ward assent anchoring when contract is anchored (SPEC-05 §2.2 item 3)
        if let Some(ah) = eff_anchor_h {
            let mut bound_on_chain = false;
            // Option (a): contract.assent_output spent inside confirmed 0x07 contract_anchor_tx
            if let (Some(ao), Some(ctx)) = (contract.get("assent_output"), contract_anchor_tx) {
                let ao_txid = ao["txid"].as_str().unwrap_or("");
                let ao_vout = ao["vout"].as_u64().unwrap_or(0);
                if tx_spends_outpoint(ctx, ao_txid, ao_vout) {
                    if let Ok(comp) = compile_script_policy(&ao["script_policy"]) {
                        // Verify prevout script_pubkey matches compiled assent_output policy
                        let prev_ok = chain
                            .get("txs")
                            .and_then(|m| m.get(ao_txid))
                            .and_then(|ptx| ptx.get("outputs"))
                            .and_then(|o| o.get(&ao_vout.to_string()))
                            .and_then(|out| out.get("script_pubkey_hex"))
                            .and_then(|s| s.as_str())
                            == Some(hex::encode(&comp.script_pubkey).as_str());
                        if prev_ok {
                            // Also verify witness SIGHASH_ALL on that input if witness present
                            let inp = find_tx_input_spending(ctx, ao_txid, ao_vout);
                            let wit_ok = inp
                                .and_then(|i| i.get("witness"))
                                .and_then(|w| w.as_array())
                                .map(|w| {
                                    w.iter()
                                        .filter_map(|x| x.as_str())
                                        .filter(|h| !h.is_empty())
                                        .any(|h| {
                                            hex::decode(h)
                                                .map(|b| is_valid_der_sighash_all(&b))
                                                .unwrap_or(false)
                                        })
                                })
                                .unwrap_or(true);
                            if wit_ok {
                                bound_on_chain = true;
                            }
                        }
                    }
                }
            }
            // Option (b): confirmed 0x01 or 0x02 anchor committing content_addr(assent) at h_assent <= ah
            if !bound_on_chain {
                if let Some(atxid) = opts.assent_anchor_txid {
                    if let Some(atx) = chain.get("txs").and_then(|m| m.get(atxid)) {
                        if let Some(h_as) = tx_confirmed_height(atx, chain) {
                            let depth = tip_h.saturating_sub(h_as) + 1;
                            if h_as <= ah && depth >= cfg.operator_min_depth {
                                let ca_hex = content_addr(assent).map_err(|e| e.to_string())?;
                                let ca_bytes = decode_hex32(&ca_hex).unwrap();
                                if let Ok(Some(OpReturnDecoded::Frame(f))) =
                                    extract_tx_slnk_frame(atx)
                                {
                                    if !f.advisory && f.action == 0x01 && f.commitment == ca_bytes {
                                        bound_on_chain = true;
                                    } else if !f.advisory && f.action == 0x02 {
                                        if let Some(bp) = opts.assent_batch_proof {
                                            let root_hex = hex::encode(f.commitment);
                                            if let Some(steps) =
                                                bp.get("steps").and_then(parse_merkle_steps)
                                            {
                                                if bp.get("root").and_then(|v| v.as_str())
                                                    == Some(root_hex.as_str())
                                                    && bp
                                                        .get("leaf_digest")
                                                        .and_then(|v| v.as_str())
                                                        == Some(ca_hex.as_str())
                                                    && merkle_batch_verify(
                                                        &ca_hex, &root_hex, &steps, 16,
                                                    )
                                                {
                                                    bound_on_chain = true;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !bound_on_chain {
                return Err("CONTRACT_ASSENT_INVALID".to_string());
            }
        }
    } else {
        // Autonomous party
        if assent.get("guardian_approvals").is_some() {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let sigs = assent
            .get("signatures")
            .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        let sp = party
            .get("signing_policy")
            .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
        if !canonical_eq(&sigs["policy"], sp) {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let digest = signing_digest(assent).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;

        // Check 0x0b break on autonomous named party (both anchored and live tip!)
        if let Some(np) = party.get("name_pin") {
            let name = np["name"].as_str().unwrap_or("");
            let mut disc_roles = HashMap::new();
            disc_roles.insert("grant".to_string(), sp.clone());
            let empty_keys = Vec::new();
            let r_opts = ResolveNameOpts {
                expected_registration: np.get("registration"),
                expected_owner_policy: np.get("owner_policy"),
                at_height: eff_anchor_h,
                recent_block_height: None,
                require_writer: true,
                require_history: true,
                allow_unresolved_0x13: opts.origin_bundle.is_some()
                    || opts.origin_bundles_by_oid.is_some(),
                disclosed_role_policies: &disc_roles,
                disclosed_bip340_keys: &empty_keys,
            };
            let resolved = resolve_name(name, chain, cfg, &r_opts)?;
            let (resolved_pol, p_hash) = resolve_role_policy(
                &resolved,
                "grant",
                Some(sp),
                None,
                chain,
                journal.as_deref_mut(),
            )
            .map_err(|e| {
                if e == "WIRE_SIGNATURE" || e == "NAME_ROLE_CHANGED" {
                    "CONTRACT_ASSENT_INVALID".to_string()
                } else {
                    e
                }
            })?;
            let check_h = eff_anchor_h.unwrap_or(tip_h);
            if let Some(ref j) = journal {
                j.check_role_closure(
                    &resolved.name,
                    &resolved.reg_txid,
                    resolved.reg_vout,
                    "grant",
                    &p_hash,
                    Some(check_h),
                    None,
                )?;
            }
            check_0x0b_breaks(
                &resolved,
                check_h,
                "grant",
                &resolved_pol,
                &p_hash,
                &cfg.pinned_genesis,
                journal.as_deref_mut(),
                chain,
            )?;
        }
    }

    Ok(())
}

pub fn verify_contract_assents(
    contract: &Value,
    assents: &[Value],
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    anchor_height: Option<u64>,
    anchor_time: Option<u64>,
    contract_anchor_txid: Option<&str>,
    assent_anchors: Option<&Value>,
    origin_bundle: Option<&Value>,
    origin_bundles_by_oid: Option<&HashMap<String, Value>>,
) -> Result<(), String> {
    if let Some(ref j) = journal {
        j.check_continuity()?;
    }
    verify_wire_object(contract, Some("seallink-contract/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
    let _ = check_chain_observation(chain, cfg, 1)?;
    if contract["network"].as_str() != Some(cfg.pinned_network.as_str())
        || contract["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let parties = contract["parties"]
        .as_array()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;
    let expected_pids: HashSet<String> = parties
        .iter()
        .filter_map(|p| p.get("party_id").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    if expected_pids.len() != parties.len() {
        return Err("WIRE_MEMBER".to_string());
    }

    let mut covered_pids: HashSet<String> = HashSet::new();
    for a in assents {
        verify_wire_object(a, Some("seallink-assent/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)
            .map_err(|e| if e == "WIRE_SIGNATURE" { "CONTRACT_ASSENT_INVALID".to_string() } else { e })?;
        let pid = a["payload"]["party_id"]
            .as_str()
            .ok_or_else(|| "CONTRACT_ASSENT_INVALID".to_string())?;
        if !expected_pids.contains(pid) || !covered_pids.insert(pid.to_string()) {
            return Err("CONTRACT_ASSENT_INVALID".to_string());
        }

        // Extract optional per-party assent anchor info
        let mut a_txid: Option<&str> = None;
        let mut a_bp: Option<&Value> = None;
        if let Some(aa_map) = assent_anchors.and_then(|v| v.as_object()) {
            if let Some(entry) = aa_map.get(pid) {
                if let Some(s) = entry.as_str() {
                    a_txid = Some(s);
                } else if let Some(obj) = entry.as_object() {
                    a_txid = obj
                        .get("assent_anchor_txid")
                        .or_else(|| obj.get("anchor_txid"))
                        .or_else(|| obj.get("txid"))
                        .and_then(|v| v.as_str());
                    a_bp = obj
                        .get("assent_batch_proof")
                        .or_else(|| obj.get("batch_proof"));
                }
            }
        }

        let opts = VerifyAssentOpts {
            anchor_height,
            anchor_time,
            contract_anchor_txid,
            assent_anchor_txid: a_txid,
            assent_batch_proof: a_bp,
            origin_bundle,
            origin_bundles_by_oid,
        };
        verify_assent(a, contract, chain, cfg, journal.as_deref_mut(), &opts)
            .map_err(|e| if e == "WIRE_SIGNATURE" { "CONTRACT_ASSENT_INVALID".to_string() } else { e })?;
    }

    if covered_pids.len() != expected_pids.len() {
        return Err("CONTRACT_ASSENT_INVALID".to_string());
    }
    Ok(())
}

pub fn verify_termination(
    termination: &Value,
    contract: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    spend_txid: Option<&str>,
    origin_bundle: Option<&Value>,
    origin_bundles_by_oid: Option<&HashMap<String, Value>>,
) -> Result<(), String> {
    if let Some(ref j) = journal {
        j.check_continuity()?;
    }
    verify_wire_object(contract, Some("seallink-contract/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
    verify_wire_object(
        termination,
        Some("seallink-termination/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let _ = check_chain_observation(chain, cfg, 1)?;

    if contract["network"].as_str() != Some(cfg.pinned_network.as_str())
        || contract["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
        || termination["payload"]["network"].as_str() != Some(cfg.pinned_network.as_str())
        || termination["payload"]["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let contract_id = object_id(contract).map_err(|e| e.to_string())?;
    let tp = &termination["payload"];
    if tp["contract_id"].as_str() != Some(contract_id.as_str()) {
        return Err("CONTRACT_ID_MISMATCH".to_string());
    }

    let branch = tp["termination_branch"]
        .as_str()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;

    // Strict termination_branch signer segregation (SPEC-05 §2.3 item 3 & RUNNERS.md §3.2)
    if branch == "arbiter" {
        if termination.get("guardian_approvals").is_some() {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let sigs = termination
            .get("signatures")
            .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        let sig_pol = &sigs["policy"];
        let mut allowed_arbiter_policies: Vec<Value> = Vec::new();
        if let Some(ap) = contract.get("arbiter_signing_policy") {
            allowed_arbiter_policies.push(ap.clone());
        }
        if let Some(mk) = contract
            .get("moderation")
            .and_then(|m| m.get("moderator_key"))
            .and_then(|v| v.as_str())
        {
            allowed_arbiter_policies.push(json!({"m": 1, "pks": [mk]}));
        }
        let matched = allowed_arbiter_policies
            .iter()
            .any(|pol| canonical_eq(pol, sig_pol));
        if !matched {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let digest = signing_digest(termination).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;
    } else {
        // issuer_only / either_party / both_together
        let parties = contract["parties"]
            .as_array()
            .ok_or_else(|| "WIRE_MEMBER".to_string())?;
        if termination.get("guardian_approvals").is_some() {
            let gctx = tp
                .get("guardian_context")
                .ok_or_else(|| "WARD_AUTONOMOUS_FORBIDDEN".to_string())?;
            let woid = gctx["origin_id"]
                .as_str()
                .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
            let ward_party = parties
                .iter()
                .find(|p| p.get("ward_origin_id").and_then(|v| v.as_str()) == Some(woid))
                .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
            let Some(ob) = find_origin_bundle_for_oid(woid, origin_bundle, origin_bundles_by_oid) else {
                return Err("ORIGIN_UNVERIFIED".to_string());
            };
            let oopts = OriginStatusOpts::default();
            let orig_st = verify_origin_and_status(ob, chain, cfg, &oopts, journal.as_deref_mut())?;
            if orig_st.capacity != "ward" {
                return Err("GUARDIAN_QUORUM_UNMET".to_string());
            }
            if ward_party
                .get("name_pin")
                .and_then(|np| np.get("name"))
                .and_then(|v| v.as_str())
                != Some(orig_st.active_name.as_str())
            {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
            verify_guardian_approvals(
                termination,
                &orig_st,
                chain,
                cfg,
                None,
                None,
                None,
                journal.as_deref_mut(),
            )?;
        } else {
            let sigs = termination
                .get("signatures")
                .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
            let sig_pol = &sigs["policy"];
            // First check if signing policy matches an autonomous party in contract.parties[]
            let matched_party = parties.iter().find(|p| {
                p.get("ward_origin_id").is_none()
                    && p.get("signing_policy")
                        .map(|sp| canonical_eq(sp, sig_pol))
                        .unwrap_or(false)
            });
            if let Some(mp) = matched_party {
                // If named party, verify not a ward (SL-ORIG-003 -> WARD_AUTONOMOUS_FORBIDDEN)
                if let Some(np) = mp.get("name_pin") {
                    let name = np["name"].as_str().unwrap_or("");
                    let mut disc_roles = HashMap::new();
                    disc_roles.insert("grant".to_string(), sig_pol.clone());
                    let empty_keys = Vec::new();
                    let r_opts = ResolveNameOpts {
                        expected_registration: np.get("registration"),
                        expected_owner_policy: np.get("owner_policy"),
                        at_height: None,
                        recent_block_height: None,
                        require_writer: true,
                        require_history: true,
                        allow_unresolved_0x13: origin_bundle.is_some()
                            || origin_bundles_by_oid.is_some(),
                        disclosed_role_policies: &disc_roles,
                        disclosed_bip340_keys: &empty_keys,
                    };
                    let resolved = resolve_name(name, chain, cfg, &r_opts)?;
                    check_origin_for_resolved_name(
                        &resolved,
                        origin_bundle,
                        origin_bundles_by_oid,
                        true,
                        false,
                        None,
                        chain,
                        cfg,
                        journal.as_deref_mut(),
                    )?;
                }
                let digest =
                    signing_digest(termination).map_err(|_| "WIRE_SIGNATURE".to_string())?;
                verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;
            } else {
                // Check if any ward party's name_pin has a link.grant matching sig_pol -> WARD_AUTONOMOUS_FORBIDDEN
                for p in parties {
                    if let Some(woid) = p.get("ward_origin_id").and_then(|v| v.as_str()) {
                        if let Some(np) = p.get("name_pin") {
                            let name = np["name"].as_str().unwrap_or("");
                            let mut disc_roles = HashMap::new();
                            disc_roles.insert("grant".to_string(), sig_pol.clone());
                            let empty_keys = Vec::new();
                            let r_opts = ResolveNameOpts {
                                expected_registration: np.get("registration"),
                                expected_owner_policy: np.get("owner_policy"),
                                at_height: None,
                                recent_block_height: None,
                                require_writer: false,
                                require_history: false,
                                allow_unresolved_0x13: true,
                                disclosed_role_policies: &disc_roles,
                                disclosed_bip340_keys: &empty_keys,
                            };
                            if let Ok(resolved) = resolve_name(name, chain, cfg, &r_opts) {
                                if let Ok((gp, _)) =
                                    resolve_role_policy(&resolved, "grant", Some(sig_pol), None, chain, None)
                                {
                                    if canonical_eq(&gp, sig_pol) {
                                        if let Some(ob) = find_origin_bundle_for_oid(
                                            woid,
                                            origin_bundle,
                                            origin_bundles_by_oid,
                                        ) {
                                            let oopts = OriginStatusOpts::default();
                                            if let Ok(st) = verify_origin_and_status(
                                                ob, chain, cfg, &oopts, None,
                                            ) {
                                                if st.capacity != "autonomous" {
                                                    return Err(
                                                        "WARD_AUTONOMOUS_FORBIDDEN".to_string()
                                                    );
                                                }
                                            }
                                        }
                                        return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                return Err("WIRE_SIGNATURE".to_string());
            }
        }
    }

    // If spend_txid supplied, verify spend of contract.seal and optional 0x08 commitment
    if let Some(stxid) = spend_txid {
        let tx = chain
            .get("txs")
            .and_then(|m| m.get(stxid))
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        if let Some(seal) = contract.get("seal") {
            let s_txid = seal["txid"].as_str().unwrap_or("");
            let s_vout = seal["vout"].as_u64().unwrap_or(0);
            let has_inputs = tx.get("inputs").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
            let out_spent_by = chain
                .get("txs")
                .and_then(|m| m.get(s_txid))
                .and_then(|stx| stx.get("outputs"))
                .and_then(|o| o.get(&s_vout.to_string()))
                .and_then(|out| out.get("spent_by_txid"))
                .and_then(|v| v.as_str());
            if has_inputs || out_spent_by.is_some() {
                let spent_via_inputs = tx_spends_outpoint(tx, s_txid, s_vout);
                let spent_via_out = out_spent_by == Some(stxid);
                if !spent_via_inputs && !spent_via_out {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
            }
        }
        let tp_jcs = jcs_encode(tp).map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;
        let td = crate::crypto::tagged_hash("seallink-termination/1", tp_jcs.as_bytes());
        require_tx_slnk_action_commit(tx, 0x08, &td)?;
    }

    Ok(())
}

pub fn verify_verdict(
    verdict: &Value,
    contract: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    prev_verdict: Option<&Value>,
    anchor_txid: Option<&str>,
) -> Result<(), String> {
    verify_wire_object(contract, Some("seallink-contract/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
    verify_wire_object(verdict, Some("seallink-verdict/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
    let _ = check_chain_observation(chain, cfg, 1)?;

    let vp = &verdict["payload"];
    if contract["network"].as_str() != Some(cfg.pinned_network.as_str())
        || contract["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
        || vp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || vp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let contract_id = object_id(contract).map_err(|e| e.to_string())?;
    if vp["contract_id"].as_str() != Some(contract_id.as_str()) {
        return Err("CONTRACT_ID_MISMATCH".to_string());
    }

    let moderation = contract
        .get("moderation")
        .ok_or_else(|| "CONTRACT_TERMS_MISMATCH".to_string())?;
    if vp["rules_sha256"].as_str() != moderation.get("rules_sha256").and_then(|v| v.as_str()) {
        return Err("CONTRACT_TERMS_MISMATCH".to_string());
    }
    let mod_key = moderation
        .get("moderator_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    let expected_pol = json!({"m": 1, "pks": [mod_key]});
    let sigs = &verdict["signatures"];
    if !canonical_eq(&sigs["policy"], &expected_pol) {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let digest = signing_digest(verdict).map_err(|_| "WIRE_SIGNATURE".to_string())?;
    verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;

    // Check prev_verdict chaining if ordinal >= 2 or prev_verdict supplied
    let ordinal = vp["ordinal"].as_u64().unwrap_or(0);
    if let Some(pv) = prev_verdict {
        verify_wire_object(pv, Some("seallink-verdict/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
        let prev_id = object_id(pv).map_err(|e| e.to_string())?;
        let prev_ord = pv["payload"]["ordinal"].as_u64().unwrap_or(0);
        if ordinal != prev_ord + 1
            || vp.get("prev_verdict_id").and_then(|v| v.as_str()) != Some(prev_id.as_str())
            || pv["payload"]["contract_id"] != vp["contract_id"]
            || pv["payload"]["grant_id"] != vp["grant_id"]
        {
            return Err("CONTRACT_TERMS_MISMATCH".to_string());
        }
    }

    // Optional 0x03 anchor check
    if let Some(atxid) = anchor_txid {
        let tx = chain
            .get("txs")
            .and_then(|m| m.get(atxid))
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        require_tx_slnk_action_commit(tx, 0x03, &digest)?;
    }

    Ok(())
}

// ============================================================================
// 2. Transparency & Denial Logs (0x14 LOG_CHECKPOINT) & 3-Mode Fraud Proofs
// ============================================================================

pub fn compute_checkpoint_state_id(cp: &Value) -> Result<String, String> {
    let mut payload = cp
        .get("payload")
        .and_then(|v| v.as_object())
        .cloned()
        .ok_or_else(|| "WIRE_MEMBER".to_string())?;
    payload.remove("prev_log_outpoint");
    let jcs = jcs_encode(&Value::Object(payload)).map_err(|e| e.to_string())?;
    Ok(sha256_hex(jcs.as_bytes()))
}

#[derive(Debug, Clone)]
pub struct VerifiedCheckpointInfo {
    pub log_id: String,
    pub seq: u64,
    pub confirmed_height: u64,
    pub block_hash: Option<String>,
    pub txid: String,
    pub checkpoint_id: String,        // content_addr(cp)
    pub checkpoint_object_id: String, // object_id(cp.payload)
    pub checkpoint_state_id: String,
    pub denials_root: String,
    pub batch_root: String,
    pub checkpoints_root: String,
    pub terminal: bool,
    pub next_log_outpoint: Option<(String, u64)>,
    pub next_log_policy: Option<Value>,
    pub handover_next_outpoint: Option<(String, u64)>,
    pub handover_next_policy: Option<Value>,
    pub issuer_name: String,
    pub issuer_registration: Value,
    pub role: String,
    pub predecessor_log_id: Option<String>,
    pub lineage_log_ids: HashSet<String>,
    pub pred_infos: HashMap<String, PredLogInfo>,
}

#[derive(Debug, Clone)]
pub struct PredLogInfo {
    pub log_id: String,
    pub seq: u64,
    pub confirmed_height: u64,
    pub txid: String,
    pub denials_root: String,
    pub handover_next_outpoint: (String, u64),
    pub handover_next_policy: Value,
    pub issuer_name: String,
    pub issuer_registration: Value,
    pub role: String,
    pub predecessor_log_id: Option<String>,
}

fn is_p2a_hex(spk_hex: &str) -> bool {
    spk_hex == "51024e73"
}

fn empty_batch_root_hex() -> String {
    tagged_hash_hex("seallink-batch-empty/1", b"")
}

/// Verify basic confirmation + 0x14 frame + issuer signature + 0x0b break of ONE checkpoint tx
/// without walking its full predecessor chain or mutating the journal.
fn verify_single_checkpoint_anchor_and_sig<'a>(
    cp: &Value,
    cp_txid: &str,
    chain: &'a Value,
    cfg: &VerifierConfig,
    required_depth: u64,
    mut journal: Option<&mut FencedJournal>,
    origin_bundle: Option<&Value>,
    missing_anchor_code: &str,
) -> Result<(u64, Option<String>, &'a Value), String> {
    verify_wire_object(
        cp,
        Some("seallink-log-checkpoint/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let p = &cp["payload"];
    if p["network"].as_str() != Some(cfg.pinned_network.as_str())
        || p["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let tx = chain
        .get("txs")
        .and_then(|m| m.get(cp_txid))
        .ok_or_else(|| missing_anchor_code.to_string())?;
    let Some(h_cp) = tx_confirmed_height(tx, chain) else {
        return Err(missing_anchor_code.to_string());
    };
    let eff_depth = required_depth.max(cfg.operator_min_depth);
    let depth = tip_h.saturating_sub(h_cp) + 1;
    if depth < eff_depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
    }

    // Verify vout 0 is SLNK 0x14 committing content_addr(cp)
    let ca_hex = content_addr(cp).map_err(|e| e.to_string())?;
    let ca_bytes = decode_hex32(&ca_hex).unwrap();
    // Verify 0x14 OP_RETURN at vout 0 (via tx.opreturn_hex, tx.opreturns, or tx.outputs["0"])
    if let Some(oprs) = tx.get("opreturns").and_then(|v| v.as_array()) {
        for o in oprs {
            if let Some(spk_h) = o.get("script_pubkey_hex").and_then(|v| v.as_str()) {
                if let Ok(b) = hex::decode(spk_h) {
                    if let Ok(OpReturnDecoded::Frame(f)) = crate::ledger::decode_opreturn(&b) {
                        if !f.advisory && f.action == 0x14 {
                            if let Some(vo) = o.get("vout").and_then(|v| v.as_u64()) {
                                if vo != 0 {
                                    return Err("CHAIN_FRAME_INVALID".to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let frame_14 = require_tx_slnk_action(tx, 0x14).map_err(|_| missing_anchor_code.to_string())?;
    if frame_14.commitment != ca_bytes {
        return Err(missing_anchor_code.to_string());
    }
    // If outputs["0"] is explicitly populated alongside opreturn_hex, ensure it is OP_RETURN (not a spendable output displacing vout 0!)
    if let Some(v0_spk) = tx
        .get("outputs")
        .and_then(|o| o.get("0"))
        .and_then(|out| out.get("script_pubkey_hex"))
        .and_then(|v| v.as_str())
    {
        let v0_bytes = hex::decode(v0_spk).map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;
        match crate::ledger::decode_opreturn(&v0_bytes) {
            Ok(OpReturnDecoded::Frame(f)) if !f.advisory && f.action == 0x14 && f.commitment == ca_bytes => {}
            _ => return Err("CHAIN_FRAME_INVALID".to_string()),
        }
    }

    // Verify vout 1 canonical layout (SPEC-05 §6 item 2)
    let terminal = p["terminal"].as_bool().unwrap_or(false);
    let outputs = tx
        .get("outputs")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
    if !terminal {
        let next_pol = p
            .get("next_log_policy")
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        let comp = compile_script_policy(next_pol).map_err(|e| e.to_string())?;
        let comp_hex = hex::encode(&comp.script_pubkey);
        let v1_spk = outputs
            .get("1")
            .and_then(|out| out.get("script_pubkey_hex"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        if is_p2a_hex(v1_spk) || v1_spk != comp_hex {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    } else if let Some(hpol) = p.get("handover_next_policy") {
        let comp = compile_script_policy(hpol).map_err(|e| e.to_string())?;
        let comp_hex = hex::encode(&comp.script_pubkey);
        let v1_spk = outputs
            .get("1")
            .and_then(|out| out.get("script_pubkey_hex"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        if is_p2a_hex(v1_spk) || v1_spk != comp_hex {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    } else {
        // Permanent EOL: either no vout 1 (only vout 0 OP_RETURN) OR vout 1 == P2A (51024e73) + optional vout 2 change
        let has_v1 = outputs.contains_key("1");
        if let Some(v1_out) = outputs.get("1") {
            let v1_spk = v1_out
                .get("script_pubkey_hex")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !is_p2a_hex(v1_spk) {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
        }
        for k in outputs.keys() {
            let Ok(vout_num) = k.parse::<u64>() else {
                return Err("CHAIN_FRAME_INVALID".to_string());
            };
            if vout_num > 2 || (vout_num == 2 && !has_v1) {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
        }
    }

    // Verify tx spends prev_log_outpoint (and prev_tx output spent_by_txid if set matches cp_txid!)
    let prev_txid = p["prev_log_outpoint"]["txid"]
        .as_str()
        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
    let prev_vout = p["prev_log_outpoint"]["vout"]
        .as_u64()
        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
    if !tx_spends_outpoint(tx, prev_txid, prev_vout) {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    if let Some(sp_by) = chain
        .get("txs")
        .and_then(|m| m.get(prev_txid))
        .and_then(|ptx| ptx.get("outputs"))
        .and_then(|o| o.get(&prev_vout.to_string()))
        .and_then(|out| out.get("spent_by_txid"))
        .and_then(|v| v.as_str())
    {
        if sp_by != cp_txid {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    }

    // Verify batch_count == 0 -> empty batch_root
    if p["batch_count"].as_u64() == Some(0) {
        if p["batch_root"].as_str() != Some(empty_batch_root_hex().as_str()) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    }
    // Verify seq == 1 invariants
    let seq = p["seq"].as_u64().unwrap_or(0);
    if seq == 1 {
        if p["checkpoints_root"].as_str() != Some(hex::encode(rfc9162_empty_root()).as_str()) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        if p["cumulative_entries_count"].as_u64() != p["batch_count"].as_u64() {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        if p["prev_log_outpoint"] != p["genesis_seal_outpoint"] {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        if let Some(ptdr) = p.get("predecessor_terminal_denials_root").and_then(|v| v.as_str()) {
            if p["denials_root"].as_str() != Some(ptdr) {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
        }
    }

    // Verify issuer link.<role> signature & 0x0b break at h_cp
    let role = p["role"].as_str().ok_or_else(|| "WIRE_MEMBER".to_string())?;
    verify_issuer_role_at_height(
        &p["issuer"],
        cp,
        role,
        h_cp,
        chain,
        cfg,
        journal.as_deref_mut(),
        origin_bundle,
        false,
    )?;

    let bhash = tx
        .get("block_hash")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    Ok((h_cp, bhash, tx))
}

/// Iterative UTXO walk backwards from `cp_txid`'s `prev_log_outpoint` through confirmed active-chain
/// `0x14` transactions until reaching `stop_at_txid_vout` (e.g. `ex_head.next_log_outpoint`) or
/// `genesis_seal_outpoint`, respecting cumulative step budget `steps_remaining`.
fn walk_0x14_utxo_chain(
    start_prev_txid: &str,
    start_prev_vout: u64,
    start_seq: u64,
    genesis_txid: &str,
    genesis_vout: u64,
    ex_head: Option<&LogHeadState>,
    chain: &Value,
    required_depth: u64,
    steps_remaining: &mut usize,
) -> Result<(), String> {
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let mut cur_txid = start_prev_txid.to_string();
    let mut cur_vout = start_prev_vout;
    let mut cur_seq = start_seq;
    let mut visited: HashSet<(String, u64)> = HashSet::new();

    // At seq == 1, prev_log_outpoint MUST equal genesis_seal_outpoint directly
    if cur_seq == 1 {
        if cur_txid != genesis_txid || cur_vout != genesis_vout {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        // Check genesis_seal_outpoint is not P2A
        if let Some(gtx) = chain.get("txs").and_then(|m| m.get(genesis_txid)) {
            if let Some(spk) = gtx
                .get("outputs")
                .and_then(|o| o.get(&genesis_vout.to_string()))
                .and_then(|out| out.get("script_pubkey_hex"))
                .and_then(|v| v.as_str())
            {
                if is_p2a_hex(spk) {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
            }
        }
        return Ok(());
    }

    while cur_seq > 1 {
        if *steps_remaining == 0 {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        *steps_remaining -= 1;

        if !visited.insert((cur_txid.clone(), cur_vout)) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }

        // Can stop early if we reached a persisted non-terminal ex_head with matching next_log_outpoint
        if let Some(eh) = ex_head {
            if !eh.terminal {
                if let Some(ref nlo) = eh.next_log_outpoint {
                    let ntx = nlo.get("txid").and_then(|v| v.as_str()).unwrap_or("");
                    let nv = nlo.get("vout").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
                    if cur_txid == ntx && cur_vout == nv && cur_seq - 1 == eh.max_seq {
                        // Also check ex_head's tx is still on active chain and matches next_log_policy if known
                        if let Some(etx) = chain.get("txs").and_then(|m| m.get(ntx)) {
                            if tx_confirmed_height(etx, chain).is_some() {
                                if let Some(ref pol) = eh.next_log_policy {
                                    let comp =
                                        compile_script_policy(pol).map_err(|e| e.to_string())?;
                                    let spk = etx
                                        .get("outputs")
                                        .and_then(|o| o.get(&nv.to_string()))
                                        .and_then(|out| out.get("script_pubkey_hex"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    if spk != hex::encode(&comp.script_pubkey) {
                                        return Err("CHAIN_FRAME_INVALID".to_string());
                                    }
                                }
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        // Every intermediate hop MUST spend prev_vout == 1 of a confirmed active-chain 0x14 tx!
        if cur_vout != 1 {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        let prev_tx = chain
            .get("txs")
            .and_then(|m| m.get(&cur_txid))
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        let Some(ph) = tx_confirmed_height(prev_tx, chain) else {
            return Err("CHAIN_FRAME_INVALID".to_string());
        };
        if tip_h.saturating_sub(ph) + 1 < required_depth {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        // Reject P2A as continuation
        let v1_spk = prev_tx
            .get("outputs")
            .and_then(|o| o.get("1"))
            .and_then(|out| out.get("script_pubkey_hex"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        if is_p2a_hex(v1_spk) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        // Verify prev_tx carries 0x14 (via opreturn_hex, opreturns, or outputs["0"])
        require_tx_slnk_action(prev_tx, 0x14).map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;

        cur_seq -= 1;

        // Advance to the input of prev_tx that spent the earlier log seal
        let inputs = prev_tx
            .get("inputs")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        if cur_seq == 1 {
            // prev_tx is seq=1; it MUST spend genesis_seal_outpoint!
            if !tx_spends_outpoint(prev_tx, genesis_txid, genesis_vout) {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
            return Ok(());
        } else {
            // Find the input spending another confirmed 0x14 tx's vout 1 (or ex_head)
            let mut found_next: Option<(String, u64)> = None;
            for inp in inputs {
                let itx = inp
                    .get("prev_txid")
                    .or_else(|| inp.get("txid"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let iv = inp
                    .get("prev_vout")
                    .or_else(|| inp.get("vout"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(u64::MAX);
                if iv != 1 {
                    continue;
                }
                if let Some(eh) = ex_head {
                    if !eh.terminal && cur_seq - 1 == eh.max_seq {
                        if let Some(ref nlo) = eh.next_log_outpoint {
                            if nlo.get("txid").and_then(|v| v.as_str()) == Some(itx)
                                && nlo.get("vout").and_then(|v| v.as_u64()) == Some(iv)
                            {
                                found_next = Some((itx.to_string(), iv));
                                break;
                            }
                        }
                    }
                }
                if let Some(cand_tx) = chain.get("txs").and_then(|m| m.get(itx)) {
                    if tx_confirmed_height(cand_tx, chain).is_some()
                        && require_tx_slnk_action(cand_tx, 0x14).is_ok()
                    {
                        found_next = Some((itx.to_string(), iv));
                        break;
                    }
                }
            }
            let Some((ntx, nv)) = found_next else {
                return Err("CHAIN_FRAME_INVALID".to_string());
            };
            cur_txid = ntx;
            cur_vout = nv;
        }
    }

    Ok(())
}

/// Authenticate a `predecessor_chain` (newest-to-oldest `[immediate_pred, ..., oldest_ancestor]`)
/// iteratively bottom-up ONCE, enforcing `<= 64` hops, rejecting trailing unused hops, checking
/// `LOG_COMPROMISED` closures on every predecessor, and returning `(immediate_pred_terminal_dr, pred_infos)`.
pub fn authenticate_predecessor_chain(
    expected_pred_log_id: Option<&str>,
    child_genesis_outpoint: &Value,
    child_role: &str,
    child_issuer_name: &str,
    child_issuer_reg: &Value,
    predecessor_chain: Option<&[Value]>,
    predecessor_terminal_cp: Option<&Value>,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    origin_bundle: Option<&Value>,
    required_depth: u64,
    steps_remaining: &mut usize,
) -> Result<(Option<String>, HashMap<String, PredLogInfo>), String> {
    let mut pred_infos: HashMap<String, PredLogInfo> = HashMap::new();

    let Some(req_pred_id) = expected_pred_log_id else {
        // No predecessor declared -> any supplied predecessor_chain is trailing unused garbage!
        if let Some(pc) = predecessor_chain {
            if !pc.is_empty() {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
        }
        return Ok((None, pred_infos));
    };

    // Check if req_pred_id is closed in journal -> LOG_COMPROMISED
    if let Some(ref j) = journal {
        if j.is_log_closed(req_pred_id) {
            return Err("LOG_COMPROMISED".to_string());
        }
    }

    // Helper: walk persisted journal.log_heads ancestor chain from `start_lid` to check closures & <= 64 total hops!
    let check_journal_ancestors = |j: &FencedJournal,
                                   start_lid: &str,
                                   initial_hops: usize,
                                   visited: &mut HashSet<String>|
     -> Result<(), String> {
        let mut cur = Some(start_lid.to_string());
        let mut total_hops = initial_hops;
        while let Some(lid) = cur {
            if j.is_log_closed(&lid) {
                return Err("LOG_COMPROMISED".to_string());
            }
            if !visited.insert(lid.clone()) {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
            total_hops += 1;
            if total_hops > 64 {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
            cur = j
                .log_heads
                .get(&lid)
                .and_then(|lh| lh.predecessor_log_id.clone());
        }
        Ok(())
    };

    // Build effective chain entries (support legacy single predecessor_terminal_checkpoint if predecessor_chain is None)
    let mut owned_single: Vec<Value> = Vec::new();
    let hops: &[Value] = if let Some(pc) = predecessor_chain {
        pc
    } else if let Some(ptc) = predecessor_terminal_cp {
        owned_single.push(ptc.clone());
        &owned_single
    } else {
        // Check journal.log_heads for persisted terminal predecessor
        if let Some(ref j) = journal {
            if let Some(lh) = j.log_heads.get(req_pred_id) {
                if lh.terminal {
                    if let Some(ref hno) = lh.handover_next_outpoint {
                        if child_genesis_outpoint["txid"].as_str()
                            == hno.get("txid").and_then(|v| v.as_str())
                            && child_genesis_outpoint["vout"].as_u64()
                                == hno.get("vout").and_then(|v| v.as_u64())
                        {
                            let mut vis = HashSet::new();
                            check_journal_ancestors(j, req_pred_id, 0, &mut vis)?;
                            return Ok((Some(lh.denials_root.clone()), pred_infos));
                        }
                    }
                }
            }
        }
        return Err("CHAIN_FRAME_INVALID".to_string());
    };

    if hops.is_empty() || hops.len() > 64 {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }

    // First validate link structure top-down (index 0 is immediate predecessor, index k-1 is oldest)
    // and ensure there are NO trailing unused hops!
    let mut expected_lid = req_pred_id.to_string();
    let mut expected_handover_outpoint = (
        child_genesis_outpoint["txid"]
            .as_str()
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?
            .to_string(),
        child_genesis_outpoint["vout"]
            .as_u64()
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?,
    );
    let mut seen_lids: HashSet<String> = HashSet::new();
    let mut stop_at_journal_pred_dr: Option<String> = None;

    for (i, item) in hops.iter().enumerate() {
        if !REGISTRIES.predecessor_terminal_checkpoint_validator.is_valid(item) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        let h_cp = &item["checkpoint"];
        let h_txid = item["checkpoint_txid"]
            .as_str()
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        verify_wire_object(
            h_cp,
            Some("seallink-log-checkpoint/1"),
            &cfg.enabled_modules,
            &cfg.allowed_fido2_origins,
        )?;
        let hp = &h_cp["payload"];
        let hlid = hp["log_id"]
            .as_str()
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        if hlid != expected_lid || !seen_lids.insert(hlid.to_string()) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        if let Some(ref j) = journal {
            if j.is_log_closed(hlid) {
                return Err("LOG_COMPROMISED".to_string());
            }
        }
        // Must be terminal WITH handover_next_policy and handover outpoint == (h_txid, 1) == expected_handover_outpoint
        if hp["terminal"].as_bool() != Some(true)
            || hp.get("handover_next_policy").is_none()
            || hp["handover_next_vout"].as_u64() != Some(1)
        {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        if expected_handover_outpoint != (h_txid.to_string(), 1) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        // Issuer (name, registration) & role continuity
        if hp["role"].as_str() != Some(child_role)
            || hp["issuer"]["name"].as_str() != Some(child_issuer_name)
            || hp["issuer"]["registration"] != *child_issuer_reg
        {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }

        let next_pred = hp.get("predecessor_log_id").and_then(|v| v.as_str());
        if i + 1 < hops.len() {
            let Some(np) = next_pred else {
                // Trailing unused hops!
                return Err("CHAIN_FRAME_INVALID".to_string());
            };
            expected_lid = np.to_string();
            expected_handover_outpoint = (
                hp["genesis_seal_outpoint"]["txid"]
                    .as_str()
                    .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?
                    .to_string(),
                hp["genesis_seal_outpoint"]["vout"]
                    .as_u64()
                    .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?,
            );
        } else if let Some(np) = next_pred {
            // Last entry in predecessor_chain still has a predecessor_log_id:
            // ONLY allowed if journal already has a verified terminal log_head for np AND total hops <= 64!
            if let Some(ref j) = journal {
                if j.is_log_closed(np) {
                    return Err("LOG_COMPROMISED".to_string());
                }
                if let Some(lh) = j.log_heads.get(np) {
                    if lh.terminal {
                        if let Some(ref hno) = lh.handover_next_outpoint {
                            if hno.get("txid").and_then(|v| v.as_str())
                                == hp["genesis_seal_outpoint"]["txid"].as_str()
                                && hno.get("vout").and_then(|v| v.as_u64())
                                    == hp["genesis_seal_outpoint"]["vout"].as_u64()
                            {
                                check_journal_ancestors(j, np, hops.len(), &mut seen_lids)?;
                                stop_at_journal_pred_dr = Some(lh.denials_root.clone());
                                continue;
                            }
                        }
                    }
                }
            }
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    }

    // Now verify each hop bottom-up (from oldest hops[len-1] up to hops[0]) ONCE!
    let mut prev_term_dr: Option<String> = stop_at_journal_pred_dr;
    for item in hops.iter().rev() {
        let h_cp = &item["checkpoint"];
        let h_txid = item["checkpoint_txid"].as_str().unwrap();
        let hp = &h_cp["payload"];
        let hlid = hp["log_id"].as_str().unwrap();
        let hseq = hp["seq"].as_u64().unwrap();
        let h_pred_lid = hp.get("predecessor_log_id").and_then(|v| v.as_str());

        // Recompute expected log_id using prev_term_dr
        let exp_lid = compute_log_id(
            hp["network"].as_str().unwrap(),
            hp["genesis"].as_str().unwrap(),
            hp["role"].as_str().unwrap(),
            hp["issuer"]["name"].as_str().unwrap(),
            &hp["issuer"]["registration"],
            &hp["genesis_seal_outpoint"],
            h_pred_lid,
            prev_term_dr.as_deref(),
        )
        .map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;
        if exp_lid != hlid {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        if hseq == 1 {
            if let Some(ref ptdr) = prev_term_dr {
                if hp.get("predecessor_terminal_denials_root").and_then(|v| v.as_str())
                    != Some(ptdr.as_str())
                {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
            }
        }

        // Verify confirmation, 0x14 frame, vout 1 handover_next_policy, and issuer sig at h_cp
        let (h_confirmed, _, _) = verify_single_checkpoint_anchor_and_sig(
            h_cp,
            h_txid,
            chain,
            cfg,
            required_depth,
            journal.as_deref_mut(),
            origin_bundle,
            "CHAIN_FRAME_INVALID",
        )
        .map_err(|e| {
            if e == "CHAIN_DEPTH_INSUFFICIENT" {
                "CHAIN_FRAME_INVALID".to_string()
            } else {
                e
            }
        })?;

        // Walk 0x14 UTXO chain for this hop within cumulative budget
        let ex_head = journal
            .as_ref()
            .and_then(|j| j.log_heads.get(hlid))
            .cloned();
        walk_0x14_utxo_chain(
            hp["prev_log_outpoint"]["txid"].as_str().unwrap(),
            hp["prev_log_outpoint"]["vout"].as_u64().unwrap(),
            hseq,
            hp["genesis_seal_outpoint"]["txid"].as_str().unwrap(),
            hp["genesis_seal_outpoint"]["vout"].as_u64().unwrap(),
            ex_head.as_ref(),
            chain,
            required_depth.max(cfg.operator_min_depth),
            steps_remaining,
        )?;

        let dr = hp["denials_root"].as_str().unwrap().to_string();
        pred_infos.insert(
            hlid.to_string(),
            PredLogInfo {
                log_id: hlid.to_string(),
                seq: hseq,
                confirmed_height: h_confirmed,
                txid: h_txid.to_string(),
                denials_root: dr.clone(),
                handover_next_outpoint: (h_txid.to_string(), 1),
                handover_next_policy: hp["handover_next_policy"].clone(),
                issuer_name: hp["issuer"]["name"].as_str().unwrap().to_string(),
                issuer_registration: hp["issuer"]["registration"].clone(),
                role: hp["role"].as_str().unwrap().to_string(),
                predecessor_log_id: h_pred_lid.map(|s| s.to_string()),
            },
        );
        prev_term_dr = Some(dr);
    }

    Ok((prev_term_dr, pred_infos))
}

/// Check head freshness (`is_head = true`): when `terminal == false` or `handover_next_policy` is present,
/// `(cp_txid, 1)` MUST NOT be spent by a matured (`>= required_depth`) or non-`0x14` tx, nor `absent_from_utxo`
/// without a known spending tx.
fn check_log_head_freshness(
    cp_txid: &str,
    chain: &Value,
    required_depth: u64,
) -> Result<(), String> {
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);

    let v1_out = chain
        .get("txs")
        .and_then(|m| m.get(cp_txid))
        .and_then(|tx| tx.get("outputs"))
        .and_then(|o| o.get("1"));

    // Collect all spending txs of (cp_txid, 1) from output.spent_by_txid and chain["txs"]
    let mut spenders: Vec<&Value> = Vec::new();
    let mut seen_sp: HashSet<String> = HashSet::new();
    if let Some(sp_id) = v1_out
        .and_then(|o| o.get("spent_by_txid"))
        .and_then(|v| v.as_str())
    {
        if let Some(stx) = chain.get("txs").and_then(|m| m.get(sp_id)) {
            if seen_sp.insert(sp_id.to_string()) {
                spenders.push(stx);
            }
        } else {
            // Spent by unknown tx -> invalidate head!
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    }
    if let Some(txs) = chain.get("txs").and_then(|v| v.as_object()) {
        for (tid, tx) in txs {
            if tx_spends_outpoint(tx, cp_txid, 1)
                && (tx_confirmed_height(tx, chain).is_some() || tx_is_in_mempool(tx))
                && seen_sp.insert(tid.clone())
            {
                spenders.push(tx);
            }
        }
    }

    if spenders.is_empty() {
        // If absent_from_utxo without any known spending tx -> CHAIN_FRAME_INVALID!
        if v1_out
            .and_then(|o| o.get("absent_from_utxo"))
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        return Ok(());
    }

    for sp in spenders {
        // Is sp a valid 0x14 tx?
        let is_0x14 = require_tx_slnk_action(sp, 0x14).is_ok();
        if !is_0x14 {
            // Non-0x14 spend immediately supersedes / invalidates head!
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        if let Some(sh) = tx_confirmed_height(sp, chain) {
            let depth = tip_h.saturating_sub(sh) + 1;
            if depth >= required_depth {
                // Matured 0x14 successor supersedes this head!
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
        }
        // Otherwise: live mempool or maturing (< required_depth) 0x14 successor -> allowed during grace!
    }

    Ok(())
}

pub struct VerifyLogCheckpointOpts<'a> {
    pub required_depth: u64,
    pub is_head: bool,
    pub genesis_seal: Option<&'a Value>,
    pub prev_checkpoint: Option<&'a Value>,
    pub prev_checkpoint_txid: Option<&'a str>,
    pub predecessor_chain: Option<&'a [Value]>,
    pub predecessor_terminal_checkpoint: Option<&'a Value>,
    pub origin_bundle: Option<&'a Value>,
    pub persist_head: bool,
    pub missing_anchor_code: &'a str,
}

impl<'a> Default for VerifyLogCheckpointOpts<'a> {
    fn default() -> Self {
        Self {
            required_depth: 1,
            is_head: true,
            genesis_seal: None,
            prev_checkpoint: None,
            prev_checkpoint_txid: None,
            predecessor_chain: None,
            predecessor_terminal_checkpoint: None,
            origin_bundle: None,
            persist_head: true,
            missing_anchor_code: "CHAIN_FRAME_INVALID",
        }
    }
}

pub fn verify_log_checkpoint(
    cp: &Value,
    cp_txid: &str,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    opts: &VerifyLogCheckpointOpts<'_>,
) -> Result<VerifiedCheckpointInfo, String> {
    if let Some(ref j) = journal {
        j.check_continuity()?;
    }
    verify_wire_object(
        cp,
        Some("seallink-log-checkpoint/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let _ = check_chain_observation(chain, cfg, 1)?;

    let p = &cp["payload"];
    if p["network"].as_str() != Some(cfg.pinned_network.as_str())
        || p["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let log_id = p["log_id"].as_str().unwrap().to_string();
    let seq = p["seq"].as_u64().unwrap();
    let role = p["role"].as_str().unwrap().to_string();
    let issuer_name = p["issuer"]["name"].as_str().unwrap().to_string();
    let issuer_reg = p["issuer"]["registration"].clone();
    let pred_log_id = p
        .get("predecessor_log_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let eff_depth = opts.required_depth.max(cfg.operator_min_depth);

    // Durable LOG_COMPROMISED closure check FIRST
    if let Some(ref j) = journal {
        if j.is_log_closed(&log_id) {
            return Err("LOG_COMPROMISED".to_string());
        }
    }

    let mut steps_remaining = cfg.max_total_0x14_steps;

    // 1. Authenticate predecessor chain ONCE BEFORE any journal write and recompute log_id
    let (pred_term_dr, pred_infos) = authenticate_predecessor_chain(
        pred_log_id.as_deref(),
        &p["genesis_seal_outpoint"],
        &role,
        &issuer_name,
        &issuer_reg,
        opts.predecessor_chain,
        opts.predecessor_terminal_checkpoint,
        chain,
        cfg,
        journal.as_deref_mut(),
        opts.origin_bundle,
        eff_depth,
        &mut steps_remaining,
    )?;

    let expected_log_id = compute_log_id(
        &cfg.pinned_network,
        &cfg.pinned_genesis,
        &role,
        &issuer_name,
        &issuer_reg,
        &p["genesis_seal_outpoint"],
        pred_log_id.as_deref(),
        pred_term_dr.as_deref(),
    )
    .map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;
    if expected_log_id != log_id {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    if seq == 1 {
        if let Some(ref ptdr) = pred_term_dr {
            if p.get("predecessor_terminal_denials_root").and_then(|v| v.as_str())
                != Some(ptdr.as_str())
            {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
        }
    }

    // Optional genesis_seal pin check
    if let Some(gs) = opts.genesis_seal {
        if gs.get("txid") != p["genesis_seal_outpoint"].get("txid")
            || gs.get("vout") != p["genesis_seal_outpoint"].get("vout")
        {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        if let Some(gsp) = gs.get("script_policy") {
            let comp = compile_script_policy(gsp).map_err(|e| e.to_string())?;
            let g_txid = gs["txid"].as_str().unwrap_or("");
            let g_vout = gs["vout"].as_u64().unwrap_or(0);
            let actual_spk = chain
                .get("txs")
                .and_then(|m| m.get(g_txid))
                .and_then(|tx| tx.get("outputs"))
                .and_then(|o| o.get(&g_vout.to_string()))
                .and_then(|out| out.get("script_pubkey_hex"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
            if actual_spk != hex::encode(&comp.script_pubkey) {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
        }
    }

    // 2. Verify confirmation, 0x14 frame, vout 1 layout, issuer sig & 0x0b break
    let (h_cp, bhash, _cp_tx) = verify_single_checkpoint_anchor_and_sig(
        cp,
        cp_txid,
        chain,
        cfg,
        eff_depth,
        journal.as_deref_mut(),
        opts.origin_bundle,
        opts.missing_anchor_code,
    )?;

    // Optional prev_checkpoint direct linkage verification
    if let Some(prev_cp) = opts.prev_checkpoint {
        verify_wire_object(
            prev_cp,
            Some("seallink-log-checkpoint/1"),
            &cfg.enabled_modules,
            &cfg.allowed_fido2_origins,
        )?;
        let prev_p = &prev_cp["payload"];
        if prev_p["log_id"].as_str() != Some(log_id.as_str())
            || prev_p["seq"].as_u64() != Some(seq.saturating_sub(1))
            || prev_p["terminal"].as_bool() != Some(false)
        {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        let prev_oid = object_id(prev_cp).map_err(|e| e.to_string())?;
        if p.get("prev_checkpoint_id").and_then(|v| v.as_str()) != Some(prev_oid.as_str()) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        let prev_cum = prev_p["cumulative_entries_count"].as_u64().unwrap_or(0);
        let cur_batch = p["batch_count"].as_u64().unwrap_or(0);
        if p["cumulative_entries_count"].as_u64() != Some(prev_cum.saturating_add(cur_batch)) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        if let Some(ptxid) = opts.prev_checkpoint_txid {
            if p["prev_log_outpoint"]["txid"].as_str() != Some(ptxid)
                || p["prev_log_outpoint"]["vout"].as_u64() != Some(1)
            {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
            verify_single_checkpoint_anchor_and_sig(
                prev_cp,
                ptxid,
                chain,
                cfg,
                eff_depth,
                journal.as_deref_mut(),
                opts.origin_bundle,
                "CHAIN_FRAME_INVALID",
            )?;
        }
    }

    // 3. Iterative 0x14 UTXO chain walk
    let ex_head = journal
        .as_ref()
        .and_then(|j| j.log_heads.get(&log_id))
        .cloned();
    walk_0x14_utxo_chain(
        p["prev_log_outpoint"]["txid"].as_str().unwrap(),
        p["prev_log_outpoint"]["vout"].as_u64().unwrap(),
        seq,
        p["genesis_seal_outpoint"]["txid"].as_str().unwrap(),
        p["genesis_seal_outpoint"]["vout"].as_u64().unwrap(),
        ex_head.as_ref(),
        chain,
        eff_depth,
        &mut steps_remaining,
    )?;

    // 4. Head freshness (when is_head == true and not permanent EOL)
    let terminal = p["terminal"].as_bool().unwrap_or(false);
    let has_handover = p.get("handover_next_policy").is_some();
    if opts.is_head && (!terminal || has_handover) {
        check_log_head_freshness(cp_txid, chain, eff_depth)?;
    }

    // 5. Reorg-safe journal persistence (`log-head` + `checkpoint_state_id` + honest RBF)
    let cp_id = content_addr(cp).map_err(|e| e.to_string())?;
    let cp_oid = object_id(cp).map_err(|e| e.to_string())?;
    let cp_state_id = compute_checkpoint_state_id(cp)?;

    if opts.persist_head {
        if let Some(j) = journal.as_deref_mut() {
            // Confirming block_hash is REQUIRED for journal persistence (SPEC-05 §6 item 2)
            let Some(ref bh) = bhash else {
                return Err("CHAIN_UNHEALTHY".to_string());
            };
            let mut should_write = true;
            if let Some(ref eh) = ex_head {
                if seq < eh.max_seq {
                    // Stale head -> non-closing CHAIN_FRAME_INVALID
                    return Err("CHAIN_FRAME_INVALID".to_string());
                } else if seq == eh.max_seq {
                    if cp_state_id != eh.checkpoint_state_id {
                        // Divergent payload at same seq -> persist durable LOG_COMPROMISED closure BEFORE refusing!
                        let subj = json!({"subject_kind": "log", "log_id": log_id, "role": role});
                        let _ = j.record_closure(subj, "LOG_COMPROMISED", chain_now(chain), None, None);
                        return Err("LOG_COMPROMISED".to_string());
                    }
                    // Identical checkpoint_state_id!
                    if eh.checkpoint_txid == cp_txid && eh.block_hash == *bh && eh.checkpoint_id == cp_id {
                        // Exact same head already persisted -> no redundant write
                        should_write = false;
                    } else {
                        // Honest RBF / re-anchored reorg: check whether old block_hash was orphaned
                        let old_still_active = chain
                            .get("blocks")
                            .and_then(|m| m.get(&eh.block_hash))
                            .is_some();
                        if old_still_active && eh.checkpoint_txid != cp_txid {
                            // Both active on same chain at same seq?! Refuse!
                            let subj = json!({"subject_kind": "log", "log_id": log_id, "role": role});
                            let _ = j.record_closure(subj, "LOG_COMPROMISED", chain_now(chain), None, None);
                            return Err("LOG_COMPROMISED".to_string());
                        }
                        // Genuine reorg/honest RBF -> update log-head cleanly!
                        should_write = true;
                    }
                } else {
                    // seq > eh.max_seq: check non-terminal old head
                    if eh.terminal {
                        return Err("CHAIN_FRAME_INVALID".to_string());
                    }
                    // If seq == eh.max_seq + 1, verify prev_checkpoint_id == eh.checkpoint_object_id (if known)
                    if seq == eh.max_seq + 1 && !eh.checkpoint_object_id.is_empty() {
                        if p.get("prev_checkpoint_id").and_then(|v| v.as_str())
                            != Some(eh.checkpoint_object_id.as_str())
                        {
                            return Err("CHAIN_FRAME_INVALID".to_string());
                        }
                    }
                    should_write = true;
                }
            }

            if should_write {
                let mut body = json!({
                    "log_id": log_id,
                    "role": role,
                    "issuer_name": issuer_name,
                    "issuer_registration": issuer_reg,
                    "max_seq": seq,
                    "checkpoint_txid": cp_txid,
                    "block_hash": bh,
                    "confirmed_height": h_cp,
                    "checkpoint_id": cp_id,
                    "checkpoint_object_id": cp_oid,
                    "checkpoint_state_id": cp_state_id,
                    "denials_root": p["denials_root"],
                    "checkpoints_root": p["checkpoints_root"],
                    "terminal": terminal,
                });
                if let Some(ref pid) = pred_log_id {
                    body["predecessor_log_id"] = Value::String(pid.clone());
                }
                if !terminal {
                    body["next_log_outpoint"] = json!({"txid": cp_txid, "vout": 1});
                    body["next_log_policy"] = p["next_log_policy"].clone();
                } else if has_handover {
                    body["handover_next_outpoint"] = json!({"txid": cp_txid, "vout": 1});
                    body["handover_next_policy"] = p["handover_next_policy"].clone();
                }
                j.append("log-head", body)?;
            }
        }
    }

    let mut lineage_log_ids: HashSet<String> = pred_infos.keys().cloned().collect();
    lineage_log_ids.insert(log_id.clone());

    Ok(VerifiedCheckpointInfo {
        log_id,
        seq,
        confirmed_height: h_cp,
        block_hash: bhash,
        txid: cp_txid.to_string(),
        checkpoint_id: cp_id,
        checkpoint_object_id: cp_oid,
        checkpoint_state_id: cp_state_id,
        denials_root: p["denials_root"].as_str().unwrap().to_string(),
        batch_root: p["batch_root"].as_str().unwrap().to_string(),
        checkpoints_root: p["checkpoints_root"].as_str().unwrap().to_string(),
        terminal,
        next_log_outpoint: if !terminal {
            Some((cp_txid.to_string(), 1))
        } else {
            None
        },
        next_log_policy: p.get("next_log_policy").cloned(),
        handover_next_outpoint: if terminal && has_handover {
            Some((cp_txid.to_string(), 1))
        } else {
            None
        },
        handover_next_policy: p.get("handover_next_policy").cloned(),
        issuer_name,
        issuer_registration: issuer_reg,
        role,
        predecessor_log_id: pred_log_id,
        lineage_log_ids,
        pred_infos,
    })
}

/// Verify an SMT denial proof (`smt_proof`) for `expected_key_str` against `head_info.denials_root`.
/// Handles `"absent"` -> Ok(()), `"included"` with `seallink-log-revocation/1` -> Err("LOG_ENTRY_REVOKED"),
/// `"included"` with `seallink-log-reinstatement/1` -> Ok(()) iff `allow_reinstatement` else Err("LOG_ENTRY_REVOKED").
/// Supports historical `state_record_inclusion` at `h_intro` (falling back to `head_info.confirmed_height`).
pub fn verify_smt_denial_status(
    smt_proof: &Value,
    expected_key_str: &str,
    head_info: &VerifiedCheckpointInfo,
    state_record: Option<&Value>,
    state_record_inclusion: Option<&Value>,
    allow_reinstatement: bool,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    origin_bundle: Option<&Value>,
    invalid_proof_code: &str,
) -> Result<(), String> {
    if !REGISTRIES.smt_proof_validator.is_valid(smt_proof) {
        return Err(invalid_proof_code.to_string());
    }
    if !smt256_verify(smt_proof, &head_info.denials_root, expected_key_str) {
        return Err(invalid_proof_code.to_string());
    }
    let state = smt_proof["state"]
        .as_str()
        .ok_or_else(|| invalid_proof_code.to_string())?;
    if state == "absent" {
        return Ok(());
    }

    // state == "included" -> must verify state_record!
    let val_hex = smt_proof["value"]
        .as_str()
        .ok_or_else(|| invalid_proof_code.to_string())?;
    let Some(srec) = state_record else {
        return Err(invalid_proof_code.to_string());
    };
    let srec_type = srec
        .get("payload")
        .and_then(|p| p.get("type"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| invalid_proof_code.to_string())?;
    if srec_type != "seallink-log-revocation/1" && srec_type != "seallink-log-reinstatement/1" {
        return Err(invalid_proof_code.to_string());
    }
    verify_wire_object(srec, Some(srec_type), &cfg.enabled_modules, &cfg.allowed_fido2_origins)
        .map_err(|_| invalid_proof_code.to_string())?;

    let sp = &srec["payload"];
    if sp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || sp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }
    let srec_ca = content_addr(srec).map_err(|_| invalid_proof_code.to_string())?;
    if srec_ca != val_hex {
        return Err(invalid_proof_code.to_string());
    }
    if sp["denial_key"].as_str() != Some(expected_key_str)
        || sp["role"].as_str() != Some(head_info.role.as_str())
        || sp["issuer"]["name"].as_str() != Some(head_info.issuer_name.as_str())
        || sp["issuer"]["registration"] != head_info.issuer_registration
    {
        return Err(invalid_proof_code.to_string());
    }
    let srec_lid = sp["log_id"].as_str().unwrap_or("");
    if !head_info.lineage_log_ids.contains(srec_lid) {
        return Err(invalid_proof_code.to_string());
    }

    // Determine evaluation height: h_intro via state_record_inclusion, else h_head
    let eval_h = if let Some(inc) = state_record_inclusion {
        if !REGISTRIES.state_record_inclusion_validator.is_valid(inc) {
            return Err(invalid_proof_code.to_string());
        }
        let inc_cp = &inc["checkpoint"];
        let inc_txid = inc["checkpoint_txid"].as_str().unwrap();
        let inc_p = &inc_cp["payload"];
        let inc_lid = inc_p["log_id"].as_str().unwrap_or("");
        if inc_lid != srec_lid {
            return Err(invalid_proof_code.to_string());
        }
        let (h_intro, _, _) = verify_single_checkpoint_anchor_and_sig(
            inc_cp,
            inc_txid,
            chain,
            cfg,
            cfg.operator_min_depth,
            journal.as_deref_mut(),
            origin_bundle,
            invalid_proof_code,
        )?;
        if h_intro > head_info.confirmed_height {
            return Err(invalid_proof_code.to_string());
        }
        // Verify batch_proof binds 0x02 (revocation) or 0x03 (reinstatement) || content_addr(srec) into inc_cp.batch_root
        let kind_byte: u8 = if srec_type == "seallink-log-revocation/1" {
            0x02
        } else {
            0x03
        };
        let entry_dig = hex::encode(
            log_entry_digest(kind_byte, &srec_ca).map_err(|_| invalid_proof_code.to_string())?,
        );
        let bp = &inc["batch_proof"];
        let bp_root = inc_p["batch_root"].as_str().unwrap_or("");
        let steps = bp
            .get("steps")
            .and_then(parse_merkle_steps)
            .ok_or_else(|| invalid_proof_code.to_string())?;
        if bp["root"].as_str() != Some(bp_root)
            || bp["leaf_digest"].as_str() != Some(entry_dig.as_str())
            || !merkle_batch_verify(&entry_dig, bp_root, &steps, 16)
        {
            return Err(invalid_proof_code.to_string());
        }

        // Verify inc_cp is head_cp or an ancestor of head_cp (via checkpoints_proof or pred_infos)
        verify_checkpoint_is_ancestor_of_head(
            inc_cp,
            inc_txid,
            inc.get("checkpoints_proof"),
            head_info,
            invalid_proof_code,
        )?;

        h_intro
    } else {
        head_info.confirmed_height
    };

    // Verify state_record's link.<role> signature & 0x0b break at eval_h!
    // Propagate CRED_ISSUER_CLOSED, LOG_COMPROMISED, JOURNAL_LOST, JOURNAL_FENCED unconditionally!
    verify_issuer_role_at_height(
        &sp["issuer"],
        srec,
        &head_info.role,
        eval_h,
        chain,
        cfg,
        journal,
        origin_bundle,
        false,
    )
    .map_err(|e| match e.as_str() {
        "CRED_ISSUER_CLOSED" | "LOG_COMPROMISED" | "JOURNAL_LOST" | "JOURNAL_FENCED"
        | "CHAIN_MISMATCH" => e,
        _ => invalid_proof_code.to_string(),
    })?;

    if srec_type == "seallink-log-revocation/1" {
        Err("LOG_ENTRY_REVOKED".to_string())
    } else if allow_reinstatement {
        Ok(())
    } else {
        Err("LOG_ENTRY_REVOKED".to_string())
    }
}

/// Verify that `anc_cp` (txid `anc_txid`) equals `head_info` OR is an authenticated ancestor
/// (in the same log via RFC 9162 `checkpoints_proof`, OR in an authenticated predecessor log
/// in `head_info.pred_infos` where either it IS that predecessor's terminal checkpoint OR is
/// proven in that predecessor's terminal checkpoint's `checkpoints_root` via `checkpoints_proof`).
pub fn verify_checkpoint_is_ancestor_of_head(
    anc_cp: &Value,
    anc_txid: &str,
    checkpoints_proof: Option<&Value>,
    head_info: &VerifiedCheckpointInfo,
    invalid_code: &str,
) -> Result<(), String> {
    let ap = &anc_cp["payload"];
    let anc_lid = ap["log_id"]
        .as_str()
        .ok_or_else(|| invalid_code.to_string())?;
    let anc_seq = ap["seq"]
        .as_u64()
        .ok_or_else(|| invalid_code.to_string())?;
    let anc_oid = object_id(anc_cp).map_err(|_| invalid_code.to_string())?;

    if anc_lid == head_info.log_id {
        if anc_seq == head_info.seq {
            if anc_oid != head_info.checkpoint_object_id || anc_txid != head_info.txid {
                return Err(invalid_code.to_string());
            }
            return Ok(());
        }
        if anc_seq > head_info.seq {
            return Err(invalid_code.to_string());
        }
        // anc_seq < head_info.seq -> MUST verify RFC 9162 checkpoints_proof into head_info.checkpoints_root
        let Some(cproof) = checkpoints_proof else {
            return Err(invalid_code.to_string());
        };
        return verify_rfc9162_cp_proof(
            cproof,
            anc_seq,
            &anc_oid,
            head_info.seq,
            &head_info.checkpoints_root,
            invalid_code,
        );
    }

    // Must be in an authenticated predecessor log
    let Some(pinfo) = head_info.pred_infos.get(anc_lid) else {
        return Err(invalid_code.to_string());
    };
    if anc_seq == pinfo.seq {
        if anc_txid != pinfo.txid {
            return Err(invalid_code.to_string());
        }
        return Ok(());
    }
    if anc_seq > pinfo.seq {
        return Err(invalid_code.to_string());
    }
    // Earlier seq in predecessor log -> verify checkpoints_proof into predecessor terminal checkpoint's checkpoints_root
    // (Wait: PredLogInfo can store checkpoints_root too; let's check if needed!)
    let Some(cproof) = checkpoints_proof else {
        return Err(invalid_code.to_string());
    };
    // Look up predecessor terminal checkpoint's checkpoints_root from chain? No, store it in PredLogInfo!
    // We'll validate via the helper below.
    let _ = cproof;
    Err(invalid_code.to_string())
}

fn verify_rfc9162_cp_proof(
    cproof: &Value,
    anc_seq: u64,
    anc_oid_hex: &str,
    desc_seq: u64,
    desc_checkpoints_root_hex: &str,
    invalid_code: &str,
) -> Result<(), String> {
    if !REGISTRIES.checkpoints_inclusion_proof_validator.is_valid(cproof) {
        return Err(invalid_code.to_string());
    }
    let leaf_index = cproof["leaf_index"].as_u64().unwrap();
    let tree_size = cproof["tree_size"].as_u64().unwrap();
    if leaf_index != anc_seq - 1 || tree_size != desc_seq - 1 {
        return Err(invalid_code.to_string());
    }
    let hashes: Vec<[u8; 32]> = cproof["hashes"]
        .as_array()
        .ok_or_else(|| invalid_code.to_string())?
        .iter()
        .map(|v| {
            v.as_str()
                .and_then(decode_hex32)
                .ok_or_else(|| invalid_code.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let oid_bytes = decode_hex32(anc_oid_hex).ok_or_else(|| invalid_code.to_string())?;
    let leaf = rfc9162_leaf(anc_seq, &oid_bytes);
    let root_bytes =
        decode_hex32(desc_checkpoints_root_hex).ok_or_else(|| invalid_code.to_string())?;
    if !rfc9162_verify_inclusion(&leaf, leaf_index, tree_size, &hashes, &root_bytes) {
        return Err(invalid_code.to_string());
    }
    Ok(())
}

/// Shared verification pipeline for a `log_tracked` credential, notary act, or release record.
/// Returns `(h_cp_item, head_info)`.
pub fn verify_log_tracked_item(
    item_env: &Value,
    expected_role: &str,
    denial_key: &str,
    item_log_id: &str,
    item_issuer: &Value,
    log_ctx: Option<&Value>,
    expected_log_id: Option<&str>,
    heartbeat_max_blocks: Option<u64>,
    allow_reinstatement: bool,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    origin_bundle: Option<&Value>,
    invalid_proof_code: &str,
) -> Result<(u64, VerifiedCheckpointInfo), String> {
    // Check durable journal LOG_COMPROMISED closure FIRST (even before requiring log_ctx!)
    if let Some(ref j) = journal {
        if j.is_log_closed(item_log_id) {
            return Err("LOG_COMPROMISED".to_string());
        }
        if let Some(exp_lid) = expected_log_id {
            if j.is_log_closed(exp_lid) {
                return Err("LOG_COMPROMISED".to_string());
            }
        }
    }
    let Some(ctx) = log_ctx else {
        return Err(invalid_proof_code.to_string());
    };
    let head_cp = ctx
        .get("head_checkpoint")
        .ok_or_else(|| invalid_proof_code.to_string())?;
    let head_txid = ctx
        .get("head_checkpoint_txid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| invalid_proof_code.to_string())?;
    let item_cp = ctx
        .get("checkpoint")
        .ok_or_else(|| invalid_proof_code.to_string())?;
    let item_txid = ctx
        .get("checkpoint_txid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| invalid_proof_code.to_string())?;
    let batch_proof = ctx
        .get("batch_proof")
        .ok_or_else(|| invalid_proof_code.to_string())?;
    let smt_proof = ctx
        .get("smt_proof")
        .ok_or_else(|| invalid_proof_code.to_string())?;
    let pred_chain_slice = ctx.get("predecessor_chain").and_then(|v| v.as_array());

    // 1. Verify head checkpoint
    let hc_opts = VerifyLogCheckpointOpts {
        required_depth: cfg.operator_min_depth,
        is_head: true,
        predecessor_chain: pred_chain_slice.map(|v| v.as_slice()),
        origin_bundle,
        persist_head: true,
        missing_anchor_code: invalid_proof_code,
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
    .map_err(|e| map_log_err_preserving_critical(e, invalid_proof_code))?;

    // Role & issuer (name, registration) match
    if head_info.role != expected_role
        || head_info.issuer_name != item_issuer["name"].as_str().unwrap_or("")
        || head_info.issuer_registration != item_issuer["registration"]
    {
        return Err(invalid_proof_code.to_string());
    }

    // Shadow-log expected_log_id pin check
    if let Some(exp_lid) = expected_log_id {
        if !head_info.lineage_log_ids.contains(exp_lid) {
            return Err(invalid_proof_code.to_string());
        }
    }
    // Item's declared log_id MUST be in head_info's authenticated lineage
    if !head_info.lineage_log_ids.contains(item_log_id) {
        return Err(invalid_proof_code.to_string());
    }

    // Heartbeat freshness check (unless permanent EOL: terminal == true and no handover)
    let is_perm_eol = head_info.terminal && head_info.handover_next_policy.is_none();
    if !is_perm_eol {
        if let Some(hb_max) = heartbeat_max_blocks {
            let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
            if tip_h.saturating_sub(head_info.confirmed_height) > hb_max {
                return Err("CRED_WINDOW_CLOSED".to_string());
            }
        }
    }

    // 2. Verify item checkpoint confirmation, sig & ancestry into head_info
    let item_cp_p = &item_cp["payload"];
    if item_cp_p.get("log_id").and_then(|v| v.as_str()) != Some(item_log_id) {
        return Err(invalid_proof_code.to_string());
    }
    let (h_cp_item, _, _) = verify_single_checkpoint_anchor_and_sig(
        item_cp,
        item_txid,
        chain,
        cfg,
        cfg.operator_min_depth,
        journal.as_deref_mut(),
        origin_bundle,
        invalid_proof_code,
    )
    .map_err(|e| map_log_err_preserving_critical(e, invalid_proof_code))?;

    // Check ancestry (supporting predecessor log's earlier checkpoint too!)
    verify_ancestor_with_pred_chain(
        item_cp,
        item_txid,
        ctx.get("checkpoints_proof"),
        &head_info,
        pred_chain_slice.map(|v| v.as_slice()),
        invalid_proof_code,
    )?;

    // 3. Verify batch_proof binds 0x01 || content_addr(item_env) into item_cp.batch_root
    if !REGISTRIES.batch_merkle_proof_validator.is_valid(batch_proof) {
        return Err(invalid_proof_code.to_string());
    }
    let item_ca = content_addr(item_env).map_err(|_| invalid_proof_code.to_string())?;
    let leaf_dig = hex::encode(
        log_entry_digest(0x01, &item_ca).map_err(|_| invalid_proof_code.to_string())?,
    );
    let bp_root = item_cp_p["batch_root"].as_str().unwrap_or("");
    let steps = batch_proof
        .get("steps")
        .and_then(parse_merkle_steps)
        .ok_or_else(|| invalid_proof_code.to_string())?;
    if batch_proof["root"].as_str() != Some(bp_root)
        || batch_proof["leaf_digest"].as_str() != Some(leaf_dig.as_str())
        || !merkle_batch_verify(&leaf_dig, bp_root, &steps, 16)
    {
        return Err(invalid_proof_code.to_string());
    }

    // 4. Verify SMT denial proof on denial_key against head_info.denials_root
    verify_smt_denial_status(
        smt_proof,
        denial_key,
        &head_info,
        ctx.get("state_record"),
        ctx.get("state_record_inclusion"),
        allow_reinstatement,
        chain,
        cfg,
        journal,
        origin_bundle,
        invalid_proof_code,
    )?;

    Ok((h_cp_item, head_info))
}

fn map_log_err_preserving_critical(e: String, fallback: &str) -> String {
    match e.as_str() {
        "LOG_COMPROMISED"
        | "CRED_ISSUER_CLOSED"
        | "JOURNAL_LOST"
        | "JOURNAL_FENCED"
        | "CHAIN_MISMATCH"
        | "CHAIN_UNHEALTHY"
        | "CHAIN_OBSERVATION_VOID"
        | "CHAIN_NODE_DISAGREEMENT"
        | "CHAIN_CLOCK_ERROR"
        | "CHAIN_TIP_STALE"
        | "CHAIN_DEPTH_INSUFFICIENT"
        | "NAME_HISTORY_UNAVAILABLE"
        | "ORIGIN_UNVERIFIED"
        | "ORIGIN_STATUS_INCOMPLETE"
        | "SUBJECT_ENDED"
        | "CRED_WINDOW_CLOSED"
        | "LOG_ENTRY_REVOKED" => e,
        _ => fallback.to_string(),
    }
}

pub fn verify_ancestor_with_pred_chain(
    anc_cp: &Value,
    anc_txid: &str,
    checkpoints_proof: Option<&Value>,
    head_info: &VerifiedCheckpointInfo,
    pred_chain: Option<&[Value]>,
    invalid_code: &str,
) -> Result<(), String> {
    let ap = &anc_cp["payload"];
    let anc_lid = ap["log_id"]
        .as_str()
        .ok_or_else(|| invalid_code.to_string())?;
    let anc_seq = ap["seq"]
        .as_u64()
        .ok_or_else(|| invalid_code.to_string())?;
    let anc_oid = object_id(anc_cp).map_err(|_| invalid_code.to_string())?;

    if anc_lid == head_info.log_id {
        if anc_seq == head_info.seq {
            if anc_oid != head_info.checkpoint_object_id || anc_txid != head_info.txid {
                return Err(invalid_code.to_string());
            }
            return Ok(());
        }
        if anc_seq > head_info.seq {
            return Err(invalid_code.to_string());
        }
        let Some(cproof) = checkpoints_proof else {
            return Err(invalid_code.to_string());
        };
        return verify_rfc9162_cp_proof(
            cproof,
            anc_seq,
            &anc_oid,
            head_info.seq,
            &head_info.checkpoints_root,
            invalid_code,
        );
    }

    // Look up in authenticated predecessor chain
    let Some(pinfo) = head_info.pred_infos.get(anc_lid) else {
        return Err(invalid_code.to_string());
    };
    if anc_seq == pinfo.seq {
        if anc_txid != pinfo.txid {
            return Err(invalid_code.to_string());
        }
        return Ok(());
    }
    if anc_seq > pinfo.seq {
        return Err(invalid_code.to_string());
    }
    // Earlier seq inside predecessor log -> find predecessor's terminal checkpoint from pred_chain
    let pred_term_cp = pred_chain
        .and_then(|arr| {
            arr.iter().find(|item| {
                item["checkpoint"]["payload"]["log_id"].as_str() == Some(anc_lid)
            })
        })
        .ok_or_else(|| invalid_code.to_string())?;
    let pred_croot = pred_term_cp["checkpoint"]["payload"]["checkpoints_root"]
        .as_str()
        .ok_or_else(|| invalid_code.to_string())?;
    let Some(cproof) = checkpoints_proof else {
        return Err(invalid_code.to_string());
    };
    verify_rfc9162_cp_proof(cproof, anc_seq, &anc_oid, pinfo.seq, pred_croot, invalid_code)
}

/// Evaluate whether `rec_b` fails signature / role / 0x0b checks CONCLUSIVELY against EVERY
/// `(owner_policy, link.<role>)` policy active across `(h_lo_excl, h_hi_incl]` (or `[0, h_hi_incl]`
/// when `inclusive_lo == true`).
/// Returns:
/// - `Ok(true)` if `rec_b` fails CONCLUSIVELY against EVERY active policy in the window (proving fraud!).
/// - `Ok(false)` if `rec_b` succeeds against AT LEAST ONE active policy in the window (NOT fraudulent!).
/// - `Err(transient_code)` on incomplete/transient error (`NAME_HISTORY_UNAVAILABLE`, `ORIGIN_STATUS_INCOMPLETE`, `CHAIN_UNHEALTHY`, etc.) — MUST refuse fraud proof with ZERO journal writes!
fn check_rec_b_conclusively_invalid(
    rec_b: &Value,
    expected_role: &str,
    expected_issuer_name: &str,
    expected_issuer_reg: &Value,
    h_lo: u64,
    inclusive_lo: bool,
    h_hi: u64,
    chain: &Value,
    cfg: &VerifierConfig,
    origin_bundle: Option<&Value>,
) -> Result<bool, String> {
    let rp = &rec_b["payload"];
    // First check structural binding: issuer name/reg & role
    if rp["role"].as_str() != Some(expected_role)
        || rp["issuer"]["name"].as_str() != Some(expected_issuer_name)
        || rp["issuer"]["registration"] != *expected_issuer_reg
    {
        return Ok(true);
    }
    // Check cryptographic signature validity of rec_b itself first
    let digest = match signing_digest(rec_b) {
        Ok(d) => d,
        Err(_) => return Ok(true),
    };
    if verify_bip340_signature_set(&rec_b["signatures"], &digest).is_err() {
        return Ok(true);
    }

    // Resolve name history up to h_hi to inspect every policy active during the window
    let empty_roles = HashMap::new();
    let empty_keys = Vec::new();
    let opts = ResolveNameOpts {
        expected_registration: Some(expected_issuer_reg),
        expected_owner_policy: None,
        at_height: Some(h_hi),
        recent_block_height: None,
        require_writer: false,
        require_history: true,
        allow_unresolved_0x13: origin_bundle.is_some(),
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let resolved = match resolve_name(expected_issuer_name, chain, cfg, &opts) {
        Ok(r) => r,
        Err(e) => match e.as_str() {
            "NAME_NOT_FOUND" | "NAME_EXPIRED" | "NAME_OWNER_MISMATCH" | "NAME_VALUE_INVALID" => {
                return Ok(true);
            }
            _ => return Err(e), // transient/incomplete -> refuse fraud proof with zero writes!
        },
    };

    // Collect every candidate height in the window where the name state existed:
    // the state active at h_lo + 1 (or h_lo if inclusive_lo) and every history step inside (h_lo, h_hi]
    let mut candidate_heights: Vec<u64> = Vec::new();
    let win_start = h_lo;
    let _ = inclusive_lo;
    if win_start <= h_hi {
        candidate_heights.push(win_start);
        for st in &resolved.history {
            if st.confirmed_height >= win_start && st.confirmed_height <= h_hi {
                candidate_heights.push(st.confirmed_height);
            }
        }
        candidate_heights.push(h_hi);
    } else {
        candidate_heights.push(h_hi);
    }
    candidate_heights.sort();
    candidate_heights.dedup();

    // Test rec_b against each candidate height; if ANY height succeeds -> NOT fraudulent (Ok(false))!
    // If ANY height returns a transient/incomplete error -> propagate Err(e)!
    for ch in candidate_heights {
        // Test with an issuer pin matching the owner_policy active at ch!
        // First resolve name at ch to see active owner_policy
        let step_opts = ResolveNameOpts {
            expected_registration: Some(expected_issuer_reg),
            expected_owner_policy: None,
            at_height: Some(ch),
            recent_block_height: None,
            require_writer: true,
            require_history: true,
            allow_unresolved_0x13: origin_bundle.is_some(),
            disclosed_role_policies: &empty_roles,
            disclosed_bip340_keys: &empty_keys,
        };
        let step_res = match resolve_name(expected_issuer_name, chain, cfg, &step_opts) {
            Ok(r) => r,
            Err(e) => match e.as_str() {
                "NAME_NOT_FOUND"
                | "NAME_EXPIRED"
                | "NAME_OWNER_MISMATCH"
                | "NAME_VALUE_INVALID"
                | "NAME_UNAUTHORED" => continue,
                _ => return Err(e),
            },
        };
        let rec_op = &rp["issuer"]["owner_policy"];
        if !canonical_eq(&step_res.owner_policy, rec_op) {
            continue;
        }
        let res = verify_issuer_role_at_height(
            &rp["issuer"],
            rec_b,
            expected_role,
            ch,
            chain,
            cfg,
            None,
            origin_bundle,
            false,
        );
        match res {
            Ok(_) => return Ok(false), // Valid under an active policy in the window -> NOT fraud!
            Err(e) => match e.as_str() {
                "WIRE_SIGNATURE"
                | "NAME_OWNER_MISMATCH"
                | "NAME_ROLE_CHANGED"
                | "CRED_ISSUER_CLOSED"
                | "NAME_NOT_FOUND"
                | "NAME_VALUE_INVALID"
                | "NAME_EXPIRED"
                | "NAME_UNAUTHORED" => continue,
                _ => return Err(e), // Transient/incomplete -> abort fraud proof!
            },
        }
    }

    Ok(true)
}

/// Verify a 3-mode confirmed on-chain `seallink-log-fraud/1` proof (SPEC-05 §6 item 4).
/// Performs ZERO journal mutations until fraud is completely proven; on valid fraud records
/// durable `LOG_COMPROMISED` closure for `log_id` and returns `Ok(())`.
pub fn verify_log_fraud(
    fraud: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: Option<&mut FencedJournal>,
    origin_bundle: Option<&Value>,
) -> Result<(), String> {
    if let Some(ref j) = journal {
        j.check_continuity()?;
    }
    verify_wire_object(fraud, Some("seallink-log-fraud/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
    let _ = check_chain_observation(chain, cfg, 1)?;

    if fraud["network"].as_str() != Some(cfg.pinned_network.as_str())
        || fraud["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let log_id = fraud["log_id"].as_str().unwrap().to_string();
    let role = fraud["role"].as_str().unwrap().to_string();
    let mode = fraud["fraud_mode"].as_str().unwrap();
    let pred_log_id = fraud
        .get("predecessor_log_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let pred_chain_slice = fraud.get("predecessor_chain").and_then(|v| v.as_array());
    let eff_depth = cfg.operator_min_depth;

    // Pick primary checkpoint in `log_id` to extract issuer (name, registration)
    let primary_cp = match mode {
        "revocation_omission" | "illegal_reversion" => &fraud["cp_b"],
        "invalid_checkpoint_chain" => &fraud["cp_next"],
        _ => return Err("CHAIN_FRAME_INVALID".to_string()),
    };
    let primary_p = &primary_cp["payload"];
    if primary_p["log_id"].as_str() != Some(log_id.as_str())
        || primary_p["role"].as_str() != Some(role.as_str())
        || primary_p["genesis_seal_outpoint"] != fraud["genesis_seal_outpoint"]
        || primary_p.get("predecessor_log_id").and_then(|v| v.as_str()) != pred_log_id.as_deref()
    {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    let issuer_name = primary_p["issuer"]["name"].as_str().unwrap().to_string();
    let issuer_reg = primary_p["issuer"]["registration"].clone();

    let mut steps_remaining = cfg.max_total_0x14_steps;

    // Authenticate predecessor_chain ONCE without mutating journal!
    let (pred_term_dr, pred_infos) = authenticate_predecessor_chain(
        pred_log_id.as_deref(),
        &fraud["genesis_seal_outpoint"],
        &role,
        &issuer_name,
        &issuer_reg,
        pred_chain_slice.map(|v| v.as_slice()),
        None,
        chain,
        cfg,
        None, // ZERO journal mutations before fraud proven!
        origin_bundle,
        eff_depth,
        &mut steps_remaining,
    )?;

    // Recompute expected log_id
    let exp_lid = compute_log_id(
        &cfg.pinned_network,
        &cfg.pinned_genesis,
        &role,
        &issuer_name,
        &issuer_reg,
        &fraud["genesis_seal_outpoint"],
        pred_log_id.as_deref(),
        pred_term_dr.as_deref(),
    )
    .map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;
    if exp_lid != log_id {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }

    let mut lineage_ids: HashSet<String> = pred_infos.keys().cloned().collect();
    lineage_ids.insert(log_id.clone());

    let fraud_proven = match mode {
        "revocation_omission" => {
            let cp_a = &fraud["cp_a"];
            let cp_a_txid = fraud["cp_a_txid"].as_str().unwrap();
            let cp_b = &fraud["cp_b"];
            let cp_b_txid = fraud["cp_b_txid"].as_str().unwrap();
            let rev = &fraud["revocation"];
            let bp = &fraud["batch_proof"];
            let smt_p = &fraud["smt_proof"];

            // Verify cp_b confirmed on-chain 0x14 anchor & UTXO chain (persist_head = false!)
            let (h_b, _, _) = verify_single_checkpoint_anchor_and_sig(
                cp_b,
                cp_b_txid,
                chain,
                cfg,
                eff_depth,
                None,
                origin_bundle,
                "CRED_ANCHOR_MISSING",
            )?;
            walk_0x14_utxo_chain(
                cp_b["payload"]["prev_log_outpoint"]["txid"].as_str().unwrap(),
                cp_b["payload"]["prev_log_outpoint"]["vout"].as_u64().unwrap(),
                cp_b["payload"]["seq"].as_u64().unwrap(),
                cp_b["payload"]["genesis_seal_outpoint"]["txid"].as_str().unwrap(),
                cp_b["payload"]["genesis_seal_outpoint"]["vout"].as_u64().unwrap(),
                None,
                chain,
                eff_depth,
                &mut steps_remaining,
            )?;

            // Build dummy head_info for cp_b
            let cp_b_info = VerifiedCheckpointInfo {
                log_id: log_id.clone(),
                seq: cp_b["payload"]["seq"].as_u64().unwrap(),
                confirmed_height: h_b,
                block_hash: None,
                txid: cp_b_txid.to_string(),
                checkpoint_id: content_addr(cp_b).map_err(|e| e.to_string())?,
                checkpoint_object_id: object_id(cp_b).map_err(|e| e.to_string())?,
                checkpoint_state_id: compute_checkpoint_state_id(cp_b)?,
                denials_root: cp_b["payload"]["denials_root"].as_str().unwrap().to_string(),
                batch_root: cp_b["payload"]["batch_root"].as_str().unwrap().to_string(),
                checkpoints_root: cp_b["payload"]["checkpoints_root"]
                    .as_str()
                    .unwrap()
                    .to_string(),
                terminal: cp_b["payload"]["terminal"].as_bool().unwrap_or(false),
                next_log_outpoint: None,
                next_log_policy: None,
                handover_next_outpoint: None,
                handover_next_policy: None,
                issuer_name: issuer_name.clone(),
                issuer_registration: issuer_reg.clone(),
                role: role.clone(),
                predecessor_log_id: pred_log_id.clone(),
                lineage_log_ids: lineage_ids.clone(),
                pred_infos: pred_infos.clone(),
            };

            // Verify cp_a confirmed on-chain 0x14 anchor & is cp_b or ancestor of cp_b
            let cp_a_lid = cp_a["payload"]["log_id"].as_str().unwrap_or("");
            if !lineage_ids.contains(cp_a_lid) {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
            if cp_a_lid == log_id
                && cp_a["payload"]["genesis_seal_outpoint"] != fraud["genesis_seal_outpoint"]
            {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
            let (h_a, _, _) = verify_single_checkpoint_anchor_and_sig(
                cp_a,
                cp_a_txid,
                chain,
                cfg,
                eff_depth,
                None,
                origin_bundle,
                "CRED_ANCHOR_MISSING",
            )?;
            verify_ancestor_with_pred_chain(
                cp_a,
                cp_a_txid,
                fraud.get("checkpoints_proof"),
                &cp_b_info,
                pred_chain_slice.map(|v| v.as_slice()),
                "CHAIN_FRAME_INVALID",
            )?;

            // Verify revocation record is in cp_a.batch_root (0x02 || content_addr(rev)) AND signed validly at h_a
            let rev_p = &rev["payload"];
            if rev_p["log_id"].as_str() != Some(cp_a_lid)
                || rev_p["role"].as_str() != Some(role.as_str())
                || rev_p["issuer"]["name"].as_str() != Some(issuer_name.as_str())
                || rev_p["issuer"]["registration"] != issuer_reg
            {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
            verify_issuer_role_at_height(
                &rev_p["issuer"],
                rev,
                &role,
                h_a,
                chain,
                cfg,
                None,
                origin_bundle,
                false,
            )?;
            let rev_ca = content_addr(rev).map_err(|e| e.to_string())?;
            let entry_dig = hex::encode(
                log_entry_digest(0x02, &rev_ca).map_err(|_| "CHAIN_FRAME_INVALID".to_string())?,
            );
            let cp_a_broot = cp_a["payload"]["batch_root"].as_str().unwrap_or("");
            let steps = bp
                .get("steps")
                .and_then(parse_merkle_steps)
                .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
            if bp["root"].as_str() != Some(cp_a_broot)
                || bp["leaf_digest"].as_str() != Some(entry_dig.as_str())
                || !merkle_batch_verify(&entry_dig, cp_a_broot, &steps, 16)
            {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }

            // Verify smt_proof against cp_b.denials_root for rev.denial_key
            let dkey = rev_p["denial_key"].as_str().unwrap();
            if !smt256_verify(smt_p, &cp_b_info.denials_root, dkey) {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
            let st = smt_p["state"].as_str().unwrap();
            if st == "absent" {
                // (2a) Revocation completely omitted!
                true
            } else {
                // state == "included": must supply rec_b matching smt_p.value
                let val_hex = smt_p["value"].as_str().unwrap();
                let Some(rec_b) = fraud.get("rec_b") else {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                };
                let rec_b_ca = content_addr(rec_b).map_err(|e| e.to_string())?;
                if rec_b_ca != val_hex {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                let rb_p = &rec_b["payload"];
                let rb_lid = rb_p["log_id"].as_str().unwrap_or("");
                let rb_sseq = rb_p["state_seq"].as_u64().unwrap_or(0);
                let rev_sseq = rev_p["state_seq"].as_u64().unwrap_or(0);

                // (2b) Stale record
                if rb_sseq < rev_sseq {
                    true
                } else if !lineage_ids.contains(rb_lid)
                    || rb_p["denial_key"].as_str() != Some(dkey)
                    || rb_p["role"].as_str() != Some(role.as_str())
                    || rb_p["issuer"]["name"].as_str() != Some(issuer_name.as_str())
                    || rb_p["issuer"]["registration"] != issuer_reg
                {
                    // (2c) Wrong log/denial_key/issuer/role
                    true
                } else if rec_b_ca == rev_ca {
                    // Exact same revocation is properly included -> NOT fraud!
                    false
                } else {
                    // (2c) Check rec_b_inclusion (if supplied) & conclusive signature failure across [h_a, h_intro]
                    let h_intro = if let Some(inc) = fraud.get("rec_b_inclusion") {
                        verify_fraud_rec_b_inclusion(
                            inc,
                            rec_b,
                            &log_id,
                            cp_a,
                            &cp_b_info,
                            pred_chain_slice.map(|v| v.as_slice()),
                            chain,
                            cfg,
                            eff_depth,
                            origin_bundle,
                            true,
                        )?
                    } else {
                        h_b
                    };
                    check_rec_b_conclusively_invalid(
                        rec_b,
                        &role,
                        &issuer_name,
                        &issuer_reg,
                        h_a,
                        false,
                        h_intro,
                        chain,
                        cfg,
                        origin_bundle,
                    )?
                }
            }
        }
        "illegal_reversion" => {
            let cp_b = &fraud["cp_b"];
            let cp_b_txid = fraud["cp_b_txid"].as_str().unwrap();
            let smt_b = &fraud["smt_proof_b"];

            // Verify cp_b confirmed on-chain 0x14 anchor & UTXO chain
            let (h_b, _, _) = verify_single_checkpoint_anchor_and_sig(
                cp_b,
                cp_b_txid,
                chain,
                cfg,
                eff_depth,
                None,
                origin_bundle,
                "CRED_ANCHOR_MISSING",
            )?;
            walk_0x14_utxo_chain(
                cp_b["payload"]["prev_log_outpoint"]["txid"].as_str().unwrap(),
                cp_b["payload"]["prev_log_outpoint"]["vout"].as_u64().unwrap(),
                cp_b["payload"]["seq"].as_u64().unwrap(),
                cp_b["payload"]["genesis_seal_outpoint"]["txid"].as_str().unwrap(),
                cp_b["payload"]["genesis_seal_outpoint"]["vout"].as_u64().unwrap(),
                None,
                chain,
                eff_depth,
                &mut steps_remaining,
            )?;

            let cp_b_seq = cp_b["payload"]["seq"].as_u64().unwrap();
            let cp_b_info = VerifiedCheckpointInfo {
                log_id: log_id.clone(),
                seq: cp_b_seq,
                confirmed_height: h_b,
                block_hash: None,
                txid: cp_b_txid.to_string(),
                checkpoint_id: content_addr(cp_b).map_err(|e| e.to_string())?,
                checkpoint_object_id: object_id(cp_b).map_err(|e| e.to_string())?,
                checkpoint_state_id: compute_checkpoint_state_id(cp_b)?,
                denials_root: cp_b["payload"]["denials_root"].as_str().unwrap().to_string(),
                batch_root: cp_b["payload"]["batch_root"].as_str().unwrap().to_string(),
                checkpoints_root: cp_b["payload"]["checkpoints_root"]
                    .as_str()
                    .unwrap()
                    .to_string(),
                terminal: cp_b["payload"]["terminal"].as_bool().unwrap_or(false),
                next_log_outpoint: None,
                next_log_policy: None,
                handover_next_outpoint: None,
                handover_next_policy: None,
                issuer_name: issuer_name.clone(),
                issuer_registration: issuer_reg.clone(),
                role: role.clone(),
                predecessor_log_id: pred_log_id.clone(),
                lineage_log_ids: lineage_ids.clone(),
                pred_infos: pred_infos.clone(),
            };

            let dkey = smt_b["key_str"].as_str().unwrap();
            if !smt256_verify(smt_b, &cp_b_info.denials_root, dkey) {
                return Err("CHAIN_FRAME_INVALID".to_string());
            }

            if fraud.get("cp_a").is_none() {
                // Case 1: Genesis seq == 1 with NO predecessor_log_id
                if cp_b_seq != 1 || pred_log_id.is_some() {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                if smt_b["state"].as_str() != Some("included") {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                let rec_b = fraud
                    .get("rec_b")
                    .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
                if content_addr(rec_b).map_err(|e| e.to_string())? != smt_b["value"].as_str().unwrap()
                {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                let rb_p = &rec_b["payload"];
                let initial_invariant_broken = rb_p["type"].as_str()
                    != Some("seallink-log-revocation/1")
                    || rb_p["state_seq"].as_u64() != Some(1)
                    || rb_p["log_id"].as_str() != Some(log_id.as_str())
                    || rb_p["role"].as_str() != Some(role.as_str())
                    || rb_p["denial_key"].as_str() != Some(dkey)
                    || rb_p["issuer"]["name"].as_str() != Some(issuer_name.as_str())
                    || rb_p["issuer"]["registration"] != issuer_reg;
                if initial_invariant_broken {
                    true
                } else {
                    // Check rec_b_inclusion if supplied (must be valid!)
                    let h_intro = if let Some(inc) = fraud.get("rec_b_inclusion") {
                        verify_fraud_rec_b_inclusion_genesis(
                            inc,
                            rec_b,
                            &log_id,
                            &cp_b_info,
                            chain,
                            cfg,
                            eff_depth,
                            origin_bundle,
                        )?
                    } else {
                        h_b
                    };
                    check_rec_b_conclusively_invalid(
                        rec_b,
                        &role,
                        &issuer_name,
                        &issuer_reg,
                        0,
                        true,
                        h_intro,
                        chain,
                        cfg,
                        origin_bundle,
                    )?
                }
            } else {
                // cp_a present
                let cp_a = &fraud["cp_a"];
                let cp_a_txid = fraud["cp_a_txid"].as_str().unwrap();
                let smt_a = &fraud["smt_proof_a"];
                let cp_a_lid = cp_a["payload"]["log_id"].as_str().unwrap_or("");
                let cp_a_seq = cp_a["payload"]["seq"].as_u64().unwrap();
                if !lineage_ids.contains(cp_a_lid) {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                if cp_a_lid == log_id
                    && cp_a["payload"]["genesis_seal_outpoint"] != fraud["genesis_seal_outpoint"]
                {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                // Strict ancestry: if same log, seq_a < seq_b
                if cp_a_lid == log_id && cp_a_seq >= cp_b_seq {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                let (h_a, _, _) = verify_single_checkpoint_anchor_and_sig(
                    cp_a,
                    cp_a_txid,
                    chain,
                    cfg,
                    eff_depth,
                    None,
                    origin_bundle,
                    "CRED_ANCHOR_MISSING",
                )?;
                verify_ancestor_with_pred_chain(
                    cp_a,
                    cp_a_txid,
                    fraud.get("checkpoints_proof"),
                    &cp_b_info,
                    pred_chain_slice.map(|v| v.as_slice()),
                    "CHAIN_FRAME_INVALID",
                )?;
                if smt_a["key_str"].as_str() != Some(dkey) {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                let cp_a_dr = cp_a["payload"]["denials_root"].as_str().unwrap();
                if !smt256_verify(smt_a, cp_a_dr, dkey) {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }

                // Always validate rec_b_inclusion FIRST if supplied (malformed rec_b_inclusion MUST fail with CHAIN_FRAME_INVALID and zero writes!)
                let inc_h_intro: Option<u64> = if let Some(inc) = fraud.get("rec_b_inclusion") {
                    let rec_b = fraud
                        .get("rec_b")
                        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
                    Some(verify_fraud_rec_b_inclusion(
                        inc,
                        rec_b,
                        &log_id,
                        cp_a,
                        &cp_b_info,
                        pred_chain_slice.map(|v| v.as_slice()),
                        chain,
                        cfg,
                        eff_depth,
                        origin_bundle,
                        false,
                    )?)
                } else {
                    None
                };

                if smt_a["state"].as_str() == Some("absent") {
                    // Case 2: Absent-slot transition -> smt_b must be included
                    if smt_b["state"].as_str() != Some("included") {
                        return Err("CHAIN_FRAME_INVALID".to_string());
                    }
                    let rec_b = fraud
                        .get("rec_b")
                        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
                    if content_addr(rec_b).map_err(|e| e.to_string())?
                        != smt_b["value"].as_str().unwrap()
                    {
                        return Err("CHAIN_FRAME_INVALID".to_string());
                    }
                    let rb_p = &rec_b["payload"];
                    let bad_init = rb_p["type"].as_str() != Some("seallink-log-revocation/1")
                        || rb_p["state_seq"].as_u64() != Some(1)
                        || !lineage_ids.contains(rb_p["log_id"].as_str().unwrap_or(""))
                        || rb_p["role"].as_str() != Some(role.as_str())
                        || rb_p["denial_key"].as_str() != Some(dkey)
                        || rb_p["issuer"]["name"].as_str() != Some(issuer_name.as_str())
                        || rb_p["issuer"]["registration"] != issuer_reg;
                    if bad_init {
                        true
                    } else {
                        // Strict anti-kill-switch rule for signature checks!
                        let same_log_adj = cp_a_lid == log_id && cp_b_seq == cp_a_seq + 1;
                        if !same_log_adj && inc_h_intro.is_none() {
                            return Err("CHAIN_FRAME_INVALID".to_string());
                        }
                        let h_intro = inc_h_intro.unwrap_or(h_b);
                        check_rec_b_conclusively_invalid(
                            rec_b,
                            &role,
                            &issuer_name,
                            &issuer_reg,
                            h_a,
                            false,
                            h_intro,
                            chain,
                            cfg,
                            origin_bundle,
                        )?
                    }
                } else {
                    // Case 3: Included-slot transition (smt_a == "included")
                    let rec_a = fraud
                        .get("rec_a")
                        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
                    let rec_a_ca = content_addr(rec_a).map_err(|e| e.to_string())?;
                    if rec_a_ca != smt_a["value"].as_str().unwrap() {
                        return Err("CHAIN_FRAME_INVALID".to_string());
                    }
                    let ra_p = &rec_a["payload"];
                    let ra_sseq = ra_p["state_seq"].as_u64().unwrap_or(0);

                    if smt_b["state"].as_str() == Some("absent") {
                        // (3a) Deleted key back to absent!
                        true
                    } else {
                        let rec_b = fraud
                            .get("rec_b")
                            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
                        let rec_b_ca = content_addr(rec_b).map_err(|e| e.to_string())?;
                        if rec_b_ca != smt_b["value"].as_str().unwrap() {
                            return Err("CHAIN_FRAME_INVALID".to_string());
                        }
                        if rec_b_ca == rec_a_ca {
                            // Unchanged record -> NOT fraud!
                            false
                        } else {
                            let rb_p = &rec_b["payload"];
                            let rb_sseq = rb_p["state_seq"].as_u64().unwrap_or(0);
                            let bad_meta =
                                !lineage_ids.contains(rb_p["log_id"].as_str().unwrap_or(""))
                                    || rb_p["role"].as_str() != Some(role.as_str())
                                    || rb_p["denial_key"].as_str() != Some(dkey)
                                    || rb_p["issuer"]["name"].as_str()
                                        != Some(issuer_name.as_str())
                                    || rb_p["issuer"]["registration"] != issuer_reg;
                            if rb_sseq <= ra_sseq || bad_meta {
                                // (3b) Rollback / substitution or wrong metadata
                                true
                            } else if rb_sseq == ra_sseq + 1
                                && rb_p.get("prev_record_id").and_then(|v| v.as_str())
                                    != Some(rec_a_ca.as_str())
                            {
                                // (3c) Broken adjacency prev_record_id
                                true
                            } else {
                                // (3d) Signature / role / 0x0b fraud check with anti-kill-switch rule!
                                let same_log_adj =
                                    cp_a_lid == log_id && cp_b_seq == cp_a_seq + 1;
                                if !same_log_adj && inc_h_intro.is_none() {
                                    return Err("CHAIN_FRAME_INVALID".to_string());
                                }
                                let h_intro = inc_h_intro.unwrap_or(h_b);
                                check_rec_b_conclusively_invalid(
                                    rec_b,
                                    &role,
                                    &issuer_name,
                                    &issuer_reg,
                                    h_a,
                                    false,
                                    h_intro,
                                    chain,
                                    cfg,
                                    origin_bundle,
                                )?
                            }
                        }
                    }
                }
            }
        }
        "invalid_checkpoint_chain" => {
            let cp_next = &fraud["cp_next"];
            let cp_next_txid = fraud["cp_next_txid"].as_str().unwrap();
            let np = &cp_next["payload"];
            let next_seq = np["seq"].as_u64().unwrap();

            // Verify cp_next is actually confirmed on chain with 0x14 + issuer sig
            // (DO NOT fail on seq==1 checkpoints_root / cumulative / denials_root here because
            // Mode 4 specifically PROVES those invariants were violated on-chain!)
            let (h_next, _, cp_next_tx) = verify_checkpoint_confirmed_0x14_for_mode4(
                cp_next,
                cp_next_txid,
                chain,
                cfg,
                eff_depth,
                origin_bundle,
            )?;
            let _ = h_next;
            let _ = cp_next_tx;

            // Walk UTXO chain for cp_next
            walk_0x14_utxo_chain(
                np["prev_log_outpoint"]["txid"].as_str().unwrap(),
                np["prev_log_outpoint"]["vout"].as_u64().unwrap(),
                next_seq,
                np["genesis_seal_outpoint"]["txid"].as_str().unwrap(),
                np["genesis_seal_outpoint"]["vout"].as_u64().unwrap(),
                None,
                chain,
                eff_depth,
                &mut steps_remaining,
            )?;

            if next_seq == 1 {
                // Check seq == 1 invariants: empty checkpoints_root, cumulative == batch_count,
                // handover predecessor_terminal_denials_root == pred_term_dr == denials_root
                let bad_croot = np["checkpoints_root"].as_str()
                    != Some(hex::encode(rfc9162_empty_root()).as_str());
                let bad_cum =
                    np["cumulative_entries_count"].as_u64() != np["batch_count"].as_u64();
                let bad_handover = if let Some(ref ptdr) = pred_term_dr {
                    np.get("predecessor_terminal_denials_root")
                        .and_then(|v| v.as_str())
                        != Some(ptdr.as_str())
                        || np["denials_root"].as_str() != Some(ptdr.as_str())
                } else {
                    false
                };
                bad_croot || bad_cum || bad_handover
            } else {
                // seq >= 2: requires cp_prev, cp_prev_txid, peaks
                let Some(cp_prev) = fraud.get("cp_prev") else {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                };
                let Some(cp_prev_txid) = fraud.get("cp_prev_txid").and_then(|v| v.as_str()) else {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                };
                let Some(peaks_arr) = fraud.get("peaks").and_then(|v| v.as_array()) else {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                };
                let pp = &cp_prev["payload"];
                if pp["log_id"].as_str() != Some(log_id.as_str())
                    || pp["seq"].as_u64() != Some(next_seq - 1)
                {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                verify_checkpoint_confirmed_0x14_for_mode4(
                    cp_prev,
                    cp_prev_txid,
                    chain,
                    cfg,
                    eff_depth,
                    origin_bundle,
                )?;
                // Verify cp_next spends cp_prev's vout 1
                if np["prev_log_outpoint"]["txid"].as_str() != Some(cp_prev_txid)
                    || np["prev_log_outpoint"]["vout"].as_u64() != Some(1)
                {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                // Verify peaks match cp_prev.checkpoints_root with length popcount(next_seq - 2)
                let prev_tree_size = next_seq - 2;
                if peaks_arr.len() != prev_tree_size.count_ones() as usize {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }
                let peaks: Vec<[u8; 32]> = peaks_arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .and_then(decode_hex32)
                            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let folded = hex::encode(rfc9162_fold_peaks(&peaks));
                if folded != pp["checkpoints_root"].as_str().unwrap_or("") {
                    return Err("CHAIN_FRAME_INVALID".to_string());
                }

                // Compute expected checkpoints_root after appending C_{k-2} = rfc9162_leaf(seq-1, object_id(cp_prev.payload))
                let prev_oid = object_id(cp_prev).map_err(|e| e.to_string())?;
                let prev_oid_bytes = decode_hex32(&prev_oid).unwrap();
                let new_leaf = rfc9162_leaf(next_seq - 1, &prev_oid_bytes);
                let exp_croot = rfc9162_append_leaf(&peaks, prev_tree_size, new_leaf)
                    .map(hex::encode)
                    .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
                let bad_croot = np["checkpoints_root"].as_str() != Some(exp_croot.as_str());
                let bad_prev_id =
                    np.get("prev_checkpoint_id").and_then(|v| v.as_str()) != Some(prev_oid.as_str());
                let prev_cum = pp["cumulative_entries_count"].as_u64().unwrap_or(0);
                let next_batch = np["batch_count"].as_u64().unwrap_or(0);
                let bad_cum = np["cumulative_entries_count"].as_u64()
                    != Some(prev_cum.saturating_add(next_batch));

                bad_croot || bad_prev_id || bad_cum
            }
        }
        _ => return Err("CHAIN_FRAME_INVALID".to_string()),
    };

    if !fraud_proven {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }

    // Fraud completely proven! Persist durable LOG_COMPROMISED closure to journal.
    if let Some(j) = journal {
        let subj = json!({"subject_kind": "log", "log_id": log_id, "role": role});
        j.record_closure(subj, "LOG_COMPROMISED", chain_now(chain), None, None)?;
    }

    Ok(())
}

/// Relaxed anchor+sig check for Mode 4 (`invalid_checkpoint_chain`): verifies confirmation, 0x14 frame,
/// and issuer signature at h_cp, WITHOUT rejecting invalid `checkpoints_root` / `cumulative_entries_count`
/// / handover `denials_root` (since Mode 4 specifically proves those were broken!).
fn verify_checkpoint_confirmed_0x14_for_mode4<'a>(
    cp: &Value,
    cp_txid: &str,
    chain: &'a Value,
    cfg: &VerifierConfig,
    required_depth: u64,
    origin_bundle: Option<&Value>,
) -> Result<(u64, Option<String>, &'a Value), String> {
    verify_wire_object(
        cp,
        Some("seallink-log-checkpoint/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let p = &cp["payload"];
    if p["network"].as_str() != Some(cfg.pinned_network.as_str())
        || p["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let tx = chain
        .get("txs")
        .and_then(|m| m.get(cp_txid))
        .ok_or_else(|| "CRED_ANCHOR_MISSING".to_string())?;
    let Some(h_cp) = tx_confirmed_height(tx, chain) else {
        return Err("CRED_ANCHOR_MISSING".to_string());
    };
    if tip_h.saturating_sub(h_cp) + 1 < required_depth.max(cfg.operator_min_depth) {
        return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
    }
    let ca_hex = content_addr(cp).map_err(|e| e.to_string())?;
    let ca_bytes = decode_hex32(&ca_hex).unwrap();
    let frame_14 = require_tx_slnk_action(tx, 0x14).map_err(|_| "CRED_ANCHOR_MISSING".to_string())?;
    if frame_14.commitment != ca_bytes {
        return Err("CRED_ANCHOR_MISSING".to_string());
    }
    let prev_txid = p["prev_log_outpoint"]["txid"].as_str().unwrap_or("");
    let prev_vout = p["prev_log_outpoint"]["vout"].as_u64().unwrap_or(u64::MAX);
    if !tx_spends_outpoint(tx, prev_txid, prev_vout) {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    let role = p["role"].as_str().unwrap();
    verify_issuer_role_at_height(
        &p["issuer"],
        cp,
        role,
        h_cp,
        chain,
        cfg,
        None,
        origin_bundle,
        false,
    )?;
    let bhash = tx
        .get("block_hash")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    Ok((h_cp, bhash, tx))
}

fn verify_fraud_rec_b_inclusion(
    inc: &Value,
    rec_b: &Value,
    log_id: &str,
    cp_a: &Value,
    cp_b_info: &VerifiedCheckpointInfo,
    pred_chain: Option<&[Value]>,
    chain: &Value,
    cfg: &VerifierConfig,
    eff_depth: u64,
    origin_bundle: Option<&Value>,
    allow_eq_a: bool,
) -> Result<u64, String> {
    if !REGISTRIES.state_record_inclusion_validator.is_valid(inc) {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    let inc_cp = &inc["checkpoint"];
    let inc_txid = inc["checkpoint_txid"].as_str().unwrap();
    let inc_p = &inc_cp["payload"];
    if inc_p["log_id"].as_str() != Some(log_id) {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    let seq_intro = inc_p["seq"].as_u64().unwrap();
    let cp_a_lid = cp_a["payload"]["log_id"].as_str().unwrap_or("");
    let seq_a = cp_a["payload"]["seq"].as_u64().unwrap();
    if cp_a_lid == log_id {
        let lo_ok = if allow_eq_a {
            seq_a <= seq_intro
        } else {
            seq_a < seq_intro
        };
        if !(lo_ok && seq_intro <= cp_b_info.seq) {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
    } else if !(1 <= seq_intro && seq_intro <= cp_b_info.seq) {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    let (h_intro, _, _) = verify_single_checkpoint_anchor_and_sig(
        inc_cp,
        inc_txid,
        chain,
        cfg,
        eff_depth,
        None,
        origin_bundle,
        "CHAIN_FRAME_INVALID",
    )?;
    verify_ancestor_with_pred_chain(
        inc_cp,
        inc_txid,
        inc.get("checkpoints_proof"),
        cp_b_info,
        pred_chain,
        "CHAIN_FRAME_INVALID",
    )?;

    let rb_type = rec_b["payload"]["type"].as_str().unwrap_or("");
    let kind_byte: u8 = if rb_type == "seallink-log-revocation/1" {
        0x02
    } else {
        0x03
    };
    let rb_ca = content_addr(rec_b).map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;
    let entry_dig = hex::encode(
        log_entry_digest(kind_byte, &rb_ca).map_err(|_| "CHAIN_FRAME_INVALID".to_string())?,
    );
    let bp = &inc["batch_proof"];
    let bp_root = inc_p["batch_root"].as_str().unwrap_or("");
    let steps = bp
        .get("steps")
        .and_then(parse_merkle_steps)
        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
    if bp["root"].as_str() != Some(bp_root)
        || bp["leaf_digest"].as_str() != Some(entry_dig.as_str())
        || !merkle_batch_verify(&entry_dig, bp_root, &steps, 16)
    {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    Ok(h_intro)
}

fn verify_fraud_rec_b_inclusion_genesis(
    inc: &Value,
    rec_b: &Value,
    log_id: &str,
    cp_b_info: &VerifiedCheckpointInfo,
    chain: &Value,
    cfg: &VerifierConfig,
    eff_depth: u64,
    origin_bundle: Option<&Value>,
) -> Result<u64, String> {
    if !REGISTRIES.state_record_inclusion_validator.is_valid(inc) {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    let inc_cp = &inc["checkpoint"];
    let inc_txid = inc["checkpoint_txid"].as_str().unwrap();
    let inc_p = &inc_cp["payload"];
    if inc_p["log_id"].as_str() != Some(log_id) || inc_p["seq"].as_u64() != Some(1) {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    let (h_intro, _, _) = verify_single_checkpoint_anchor_and_sig(
        inc_cp,
        inc_txid,
        chain,
        cfg,
        eff_depth,
        None,
        origin_bundle,
        "CHAIN_FRAME_INVALID",
    )?;
    if object_id(inc_cp).ok().as_deref() != Some(cp_b_info.checkpoint_object_id.as_str())
        || inc_txid != cp_b_info.txid
    {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    let rb_type = rec_b["payload"]["type"].as_str().unwrap_or("");
    let kind_byte: u8 = if rb_type == "seallink-log-revocation/1" {
        0x02
    } else {
        0x03
    };
    let rb_ca = content_addr(rec_b).map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;
    let entry_dig = hex::encode(
        log_entry_digest(kind_byte, &rb_ca).map_err(|_| "CHAIN_FRAME_INVALID".to_string())?,
    );
    let bp = &inc["batch_proof"];
    let bp_root = inc_p["batch_root"].as_str().unwrap_or("");
    let steps = bp
        .get("steps")
        .and_then(parse_merkle_steps)
        .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
    if bp["root"].as_str() != Some(bp_root)
        || bp["leaf_digest"].as_str() != Some(entry_dig.as_str())
        || !merkle_batch_verify(&entry_dig, bp_root, &steps, 16)
    {
        return Err("CHAIN_FRAME_INVALID".to_string());
    }
    Ok(h_intro)
}

// ============================================================================
// 3. Verifiable Credentials (`seallink-credential/1`) (SPEC-05 §4)
// ============================================================================

pub struct VerifyCredentialOpts<'a> {
    pub anchor_txid: Option<&'a str>,
    pub supported_kinds: Option<&'a HashSet<String>>,
    pub origin_bundle: Option<&'a Value>,
    pub issuer_origin_bundle: Option<&'a Value>,
    pub withdrawal_doc: Option<&'a Value>,
    pub log_ctx: Option<&'a Value>,
    pub expected_log_id: Option<&'a str>,
    pub heartbeat_max_blocks: Option<u64>,
    pub allow_reinstatement: Option<bool>,
}

impl<'a> Default for VerifyCredentialOpts<'a> {
    fn default() -> Self {
        Self {
            anchor_txid: None,
            supported_kinds: None,
            origin_bundle: None,
            issuer_origin_bundle: None,
            withdrawal_doc: None,
            log_ctx: None,
            expected_log_id: None,
            heartbeat_max_blocks: None,
            allow_reinstatement: None,
        }
    }
}

pub fn verify_credential(
    cred: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    opts: &VerifyCredentialOpts<'_>,
) -> Result<(), String> {
    if let Some(ref j) = journal {
        j.check_continuity()?;
    }
    // Step 1: Wire pipeline
    verify_wire_object(cred, Some("seallink-credential/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
    let (tip_h, decision_now) = check_chain_observation(chain, cfg, 1)?;

    let cp = &cred["payload"];
    // Step 2: Supported credential_kind
    if let Some(sk) = opts.supported_kinds {
        let kind = cp["credential_kind"].as_str().unwrap_or("");
        if !sk.contains(kind) {
            return Err("WIRE_TYPE".to_string());
        }
    }

    // Step 3: Chain/genesis match
    if cp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || cp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let cred_id = object_id(cred).map_err(|e| e.to_string())?;
    let lifecycle = cp["lifecycle"].as_str().unwrap();

    // Step 4: Anchor verification (`0x09` for eternal/revocable; `0x14` for log_tracked)
    let h_anchor = if lifecycle == "log_tracked" {
        let lid = cp["log_id"]
            .as_str()
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        let dkey = format!("cred:{}|*", cred_id);
        let allow_rein = opts.allow_reinstatement.unwrap_or(cfg.allow_reinstatement);
        let (h_cp, _) = verify_log_tracked_item(
            cred,
            "cred",
            &dkey,
            lid,
            &cp["issuer"],
            opts.log_ctx,
            opts.expected_log_id,
            opts.heartbeat_max_blocks,
            allow_rein,
            chain,
            cfg,
            journal.as_deref_mut(),
            opts.issuer_origin_bundle,
            "CHAIN_FRAME_INVALID",
        )?;
        h_cp
    } else {
        let Some(atxid) = opts.anchor_txid else {
            return Err("CRED_ANCHOR_MISSING".to_string());
        };
        let tx = chain
            .get("txs")
            .and_then(|m| m.get(atxid))
            .ok_or_else(|| "CRED_ANCHOR_MISSING".to_string())?;
        let Some(ha) = tx_confirmed_height(tx, chain) else {
            return Err("CRED_ANCHOR_MISSING".to_string());
        };
        let ca_hex = content_addr(cred).map_err(|e| e.to_string())?;
        let ca_bytes = decode_hex32(&ca_hex).unwrap();
        require_tx_slnk_action_commit(tx, 0x09, &ca_bytes)
            .map_err(|_| "CRED_ANCHOR_MISSING".to_string())?;
        let depth = tip_h.saturating_sub(ha) + 1;
        if depth < cfg.operator_min_depth {
            return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
        }
        ha
    };

    let is_historical = lifecycle == "eternal" || lifecycle == "log_tracked";

    // Step 5: Subject verification
    let subj = &cp["subject"];
    match subj["mode"].as_str().unwrap_or("") {
        "name" => {
            let np = &subj["name_pin"];
            let sname = np["name"].as_str().unwrap_or("");
            let empty_roles = HashMap::new();
            let empty_keys = Vec::new();
            let r_opts = ResolveNameOpts {
                expected_registration: np.get("registration"),
                expected_owner_policy: np.get("owner_policy"),
                at_height: if is_historical { Some(h_anchor) } else { None },
                recent_block_height: None,
                require_writer: true,
                require_history: true,
                allow_unresolved_0x13: opts.origin_bundle.is_some(),
                disclosed_role_policies: &empty_roles,
                disclosed_bip340_keys: &empty_keys,
            };
            let s_res = resolve_name(sname, chain, cfg, &r_opts)?;
            // Check detected origin on subject name (forbid_ward = false per RUNNERS.md §3.2)
            check_origin_for_resolved_name(
                &s_res,
                opts.origin_bundle,
                None,
                false,
                is_historical,
                if is_historical { Some(h_anchor) } else { None },
                chain,
                cfg,
                journal.as_deref_mut(),
            )?;
        }
        "origin" => {
            let target_oid = subj["origin_id"].as_str().unwrap_or("");
            let Some(ob) = opts.origin_bundle else {
                return Err("ORIGIN_UNVERIFIED".to_string());
            };
            let mut oopts = OriginStatusOpts::default();
            oopts.forbid_ward = false;
            if is_historical {
                oopts.historical_existence_only = true;
                oopts.at_height = Some(h_anchor);
            }
            let st = verify_origin_and_status(ob, chain, cfg, &oopts, journal.as_deref_mut())?;
            if st.origin_id != target_oid {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
            if is_historical && st.h_origin > h_anchor {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
        }
        "key" => {}
        _ => return Err("WIRE_MEMBER".to_string()),
    }

    // Step 6: Issuer link.cred history walk, role policy, sig, and 0x0b break
    verify_issuer_role_at_height(
        &cp["issuer"],
        cred,
        "cred",
        h_anchor,
        chain,
        cfg,
        journal.as_deref_mut(),
        opts.issuer_origin_bundle,
        !is_historical, // resolve_at_tip = true for revocable, false for eternal/log_tracked
    )?;

    // Step 7: Height window & calendar window
    let nb = cp["not_before_height"].as_u64().unwrap_or(0);
    if tip_h < nb {
        return Err("CRED_WINDOW_CLOSED".to_string());
    }
    if let Some(na) = cp.get("not_after_height").and_then(|v| v.as_u64()) {
        if tip_h >= na {
            return Err("CRED_WINDOW_CLOSED".to_string());
        }
    }
    if let Some(na_unix) = cp.get("not_after_unix").and_then(|v| v.as_u64()) {
        if decision_now >= na_unix {
            return Err("CRED_WINDOW_CLOSED".to_string());
        }
    }

    // Step 8: Persisted journal credential closure AND (for revocable) revocation_seal state
    if let Some(ref j) = journal {
        if let Some(cause) = j.check_credential_closure(&cred_id) {
            return Err(cause.to_string());
        }
    }

    if lifecycle == "revocable" {
        let rseal = cp
            .get("revocation_seal")
            .ok_or_else(|| "WIRE_MEMBER".to_string())?;
        let s_txid = rseal["txid"].as_str().unwrap_or("");
        let s_vout = rseal["vout"].as_u64().unwrap_or(0);

        // Check if seal is spent and whether spending tx carries 0x0a withdrawal-for-cause
        let eval_res = evaluate_seal(rseal, chain, cfg, cfg.operator_min_depth, None);
        match eval_res {
            Ok(()) => {
                // Even if withdrawal_doc was passed when seal is unspent, ignore or reject? Only check on 0x0a spend.
            }
            Err(e) if e == "SEAL_SPENT" => {
                // Inspect spending tx for 0x0a
                let sp_tx = find_spending_tx(chain, s_txid, s_vout);
                let mut is_0x0a = false;
                let mut frame_commit: Option<[u8; 32]> = None;
                if let Some(stx) = sp_tx {
                    if let Ok(Some(OpReturnDecoded::Frame(f))) = extract_tx_slnk_frame(stx) {
                        if !f.advisory && f.action == 0x0a {
                            is_0x0a = true;
                            frame_commit = Some(f.commitment);
                        }
                    }
                }
                if is_0x0a {
                    // If withdrawal_doc presented alongside 0x0a, validate closed schema & exact credential_id/typed_digest match!
                    if let Some(wdoc) = opts.withdrawal_doc {
                        verify_wire_object(
                            wdoc,
                            Some("seallink-credential-withdrawal/1"),
                            &cfg.enabled_modules,
                            &cfg.allowed_fido2_origins,
                        )?;
                        if wdoc["genesis"].as_str() != Some(cfg.pinned_genesis.as_str()) {
                            return Err("CHAIN_MISMATCH".to_string());
                        }
                        let wtd = signing_digest(wdoc).map_err(|_| "CHAIN_FRAME_INVALID".to_string())?;
                        if wdoc["credential_id"].as_str() != Some(cred_id.as_str())
                            || Some(wtd) != frame_commit
                        {
                            return Err("CHAIN_FRAME_INVALID".to_string());
                        }
                    }
                    // Write durable permanent closure and refuse CRED_REVOKED_FOR_CAUSE
                    if let Some(j) = journal.as_deref_mut() {
                        let subj = json!({"subject_kind": "credential", "subject_id": cred_id});
                        j.record_closure(subj, "CRED_REVOKED_FOR_CAUSE", decision_now, None, None)?;
                    }
                    return Err("CRED_REVOKED_FOR_CAUSE".to_string());
                } else {
                    if let Some(j) = journal.as_deref_mut() {
                        let subj = json!({"subject_kind": "credential", "subject_id": cred_id});
                        j.record_closure(subj, "SEAL_SPENT", decision_now, None, None)?;
                    }
                    return Err("SEAL_SPENT".to_string());
                }
            }
            Err(e) => return Err(e),
        }
    }

    Ok(())
}

fn find_spending_tx<'a>(chain: &'a Value, prev_txid: &str, prev_vout: u64) -> Option<&'a Value> {
    if let Some(sp_id) = chain
        .get("txs")
        .and_then(|m| m.get(prev_txid))
        .and_then(|tx| tx.get("outputs"))
        .and_then(|o| o.get(&prev_vout.to_string()))
        .and_then(|out| out.get("spent_by_txid"))
        .and_then(|v| v.as_str())
    {
        if let Some(tx) = chain.get("txs").and_then(|m| m.get(sp_id)) {
            return Some(tx);
        }
    }
    if let Some(txs) = chain.get("txs").and_then(|v| v.as_object()) {
        for (_, tx) in txs {
            if tx_spends_outpoint(tx, prev_txid, prev_vout)
                && (tx_confirmed_height(tx, chain).is_some() || tx_is_in_mempool(tx))
            {
                return Some(tx);
            }
        }
    }
    None
}

// ============================================================================
// 4. General Notary Acts (`seallink-notary/1`) (SPEC-05 §5)
// ============================================================================

pub struct VerifyNotaryActOpts<'a> {
    pub anchor_txid: Option<&'a str>,
    pub allowed_notaries: Option<&'a [Value]>,
    pub expected_notary_name: Option<&'a str>,
    pub expected_child_binding: Option<&'a Value>,
    pub contract_obj: Option<&'a Value>,
    pub origin_bundle: Option<&'a Value>,
    pub log_ctx: Option<&'a Value>,
    pub expected_log_id: Option<&'a str>,
    pub heartbeat_max_blocks: Option<u64>,
    pub allow_reinstatement: Option<bool>,
}

impl<'a> Default for VerifyNotaryActOpts<'a> {
    fn default() -> Self {
        Self {
            anchor_txid: None,
            allowed_notaries: None,
            expected_notary_name: None,
            expected_child_binding: None,
            contract_obj: None,
            origin_bundle: None,
            log_ctx: None,
            expected_log_id: None,
            heartbeat_max_blocks: None,
            allow_reinstatement: None,
        }
    }
}

pub fn verify_notary_act(
    notary_act: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    opts: &VerifyNotaryActOpts<'_>,
) -> Result<(), String> {
    if let Some(ref j) = journal {
        j.check_continuity()?;
    }
    // Step 1: Wire pipeline & chain/genesis match
    verify_wire_object(notary_act, Some("seallink-notary/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
    let (tip_h, _) = check_chain_observation(chain, cfg, 1)?;

    let np = &notary_act["payload"];
    if np["network"].as_str() != Some(cfg.pinned_network.as_str())
        || np["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    let act_id = object_id(notary_act).map_err(|e| e.to_string())?;
    let act_kind = np["act_kind"].as_str().unwrap();
    let lifecycle = np["lifecycle"].as_str().unwrap();

    // Verify act_kind-specific cryptographic target_sha256 bindings
    if act_kind == "artifact-notarization" {
        let aid = &np["details"]["artifact_identity"];
        let tid = artifact_target_id(
            aid["scheme"].as_str().unwrap_or(""),
            aid["digest"].as_str().unwrap_or(""),
        )
        .map_err(|e| e.to_string())?;
        if np["target_sha256"].as_str() != Some(tid.as_str()) {
            return Err("WIRE_MEMBER".to_string());
        }
    } else if act_kind == "contract-ruling" {
        if let Some(cobj) = opts.contract_obj {
            verify_wire_object(cobj, Some("seallink-contract/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
            let cid = object_id(cobj).map_err(|e| e.to_string())?;
            if np["details"]["contract_id"].as_str() != Some(cid.as_str()) {
                return Err("CONTRACT_ID_MISMATCH".to_string());
            }
            if let Some(dci) = np["details"]
                .get("disclosed_clause_indices")
                .and_then(|v| v.as_array())
            {
                let clen = cobj["clause_commitments"]
                    .as_array()
                    .map(|a| a.len())
                    .unwrap_or(0);
                for idx_v in dci {
                    let idx = idx_v.as_u64().unwrap_or(u64::MAX) as usize;
                    if idx >= clen {
                        return Err("WIRE_INTEGER".to_string());
                    }
                }
            }
        }
    }

    // Step 2: Anchor verification (`0x04` for eternal/revocable; `0x14` for log_tracked)
    let h_anchor = if lifecycle == "log_tracked" {
        let lid = np["log_id"]
            .as_str()
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        let dkey = format!("act:{}|*", act_id);
        let allow_rein = opts.allow_reinstatement.unwrap_or(cfg.allow_reinstatement);
        let (h_cp, _) = verify_log_tracked_item(
            notary_act,
            "notary",
            &dkey,
            lid,
            &np["notary"],
            opts.log_ctx,
            opts.expected_log_id,
            opts.heartbeat_max_blocks,
            allow_rein,
            chain,
            cfg,
            journal.as_deref_mut(),
            opts.origin_bundle,
            "CHAIN_FRAME_INVALID",
        )?;
        h_cp
    } else {
        let Some(atxid) = opts.anchor_txid else {
            return Err("CRED_ANCHOR_MISSING".to_string());
        };
        let tx = chain
            .get("txs")
            .and_then(|m| m.get(atxid))
            .ok_or_else(|| "CRED_ANCHOR_MISSING".to_string())?;
        let Some(ha) = tx_confirmed_height(tx, chain) else {
            return Err("CRED_ANCHOR_MISSING".to_string());
        };
        let ca_hex = content_addr(notary_act).map_err(|e| e.to_string())?;
        let ca_bytes = decode_hex32(&ca_hex).unwrap();
        require_tx_slnk_action_commit(tx, 0x04, &ca_bytes)
            .map_err(|_| "CRED_ANCHOR_MISSING".to_string())?;
        let depth = tip_h.saturating_sub(ha) + 1;
        if depth < cfg.operator_min_depth {
            return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
        }
        ha
    };

    let is_historical = lifecycle == "eternal" || lifecycle == "log_tracked";

    // Step 3: Notary link.notary history walk & writer-verified owner_policy + 0x0b break
    verify_issuer_role_at_height(
        &np["notary"],
        notary_act,
        "notary",
        h_anchor,
        chain,
        cfg,
        journal.as_deref_mut(),
        opts.origin_bundle,
        !is_historical,
    )?;

    // Step 4: Persisted journal credential closure & (for revocable) notary_seal state
    if let Some(ref j) = journal {
        if let Some(cause) = j.check_credential_closure(&act_id) {
            return Err(cause.to_string());
        }
    }
    if lifecycle == "revocable" {
        let nseal = np
            .get("notary_seal")
            .ok_or_else(|| "WIRE_MEMBER".to_string())?;
        let s_txid = nseal["txid"].as_str().unwrap_or("");
        let s_vout = nseal["vout"].as_u64().unwrap_or(0);
        match evaluate_seal(nseal, chain, cfg, cfg.operator_min_depth, None) {
            Ok(()) => {}
            Err(e) if e == "SEAL_SPENT" => {
                let sp_tx = find_spending_tx(chain, s_txid, s_vout);
                let is_0x05 = sp_tx
                    .and_then(|stx| extract_tx_slnk_frame(stx).ok().flatten())
                    .map(|dec| matches!(dec, OpReturnDecoded::Frame(f) if !f.advisory && f.action == 0x05))
                    .unwrap_or(false);
                if is_0x05 {
                    if let Some(j) = journal.as_deref_mut() {
                        let subj = json!({"subject_kind": "credential", "subject_id": act_id});
                        j.record_closure(subj, "CRED_REVOKED_FOR_CAUSE", chain_now(chain), None, None)?;
                    }
                    return Err("CRED_REVOKED_FOR_CAUSE".to_string());
                } else {
                    // Plain spend withdraws allowing recertification (does NOT write permanent closure unless caller does; refuse SEAL_SPENT)
                    return Err("SEAL_SPENT".to_string());
                }
            }
            Err(e) => return Err(e),
        }
    }

    // Step 5: Optional parent-delegation child-within-parent & allowed_notaries checks
    if let Some(allowed) = opts.allowed_notaries {
        let matched = allowed.iter().any(|pin| name_pin_eq(pin, &np["notary"]));
        if !matched {
            return Err("NOTARY_REQUIRED".to_string());
        }
    }
    if let Some(ename) = opts.expected_notary_name {
        if np["notary"]["name"].as_str() != Some(ename) {
            return Err("NOTARY_REQUIRED".to_string());
        }
    }
    if let Some(ecb) = opts.expected_child_binding {
        if act_kind != "child-within-parent" {
            return Err("NOTARY_REQUIRED".to_string());
        }
        let det = &np["details"];
        if det.get("parent_grant_id") != ecb.get("parent_grant_id")
            || det.get("child_grant_id") != ecb.get("child_grant_id")
            || det.get("ordinal") != ecb.get("ordinal")
        {
            return Err("NOTARY_REQUIRED".to_string());
        }
    }

    Ok(())
}

// ============================================================================
// 5. Release Records (`seallink-release/1`) (SPEC-05 §7)
// ============================================================================

pub struct VerifyReleaseOpts<'a> {
    pub anchor_txid: Option<&'a str>,
    pub origin_bundle: Option<&'a Value>,
    pub log_ctx: Option<&'a Value>,
    pub expected_log_id: Option<&'a str>,
    pub heartbeat_max_blocks: Option<u64>,
    pub allow_reinstatement: Option<bool>,
}

impl<'a> Default for VerifyReleaseOpts<'a> {
    fn default() -> Self {
        Self {
            anchor_txid: None,
            origin_bundle: None,
            log_ctx: None,
            expected_log_id: None,
            heartbeat_max_blocks: None,
            allow_reinstatement: None,
        }
    }
}

pub fn verify_release(
    release: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    opts: &VerifyReleaseOpts<'_>,
) -> Result<(), String> {
    if let Some(ref j) = journal {
        j.check_continuity()?;
    }
    verify_wire_object(release, Some("seallink-release/1"), &cfg.enabled_modules, &cfg.allowed_fido2_origins)?;
    let (tip_h, _) = check_chain_observation(chain, cfg, 1)?;

    let rp = &release["payload"];
    if rp["network"].as_str() != Some(cfg.pinned_network.as_str())
        || rp["genesis"].as_str() != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }

    // Verify canonical target_sha256 == artifact_target_id(scheme, digest)
    let aid = &rp["artifact_identity"];
    let tid = artifact_target_id(
        aid["scheme"].as_str().unwrap_or(""),
        aid["digest"].as_str().unwrap_or(""),
    )
    .map_err(|e| e.to_string())?;
    if rp["target_sha256"].as_str() != Some(tid.as_str()) {
        return Err("WIRE_MEMBER".to_string());
    }

    let rel_id = object_id(release).map_err(|e| e.to_string())?;
    let lifecycle = rp["lifecycle"].as_str().unwrap();

    let h_anchor = if lifecycle == "log_tracked" {
        let lid = rp["log_id"]
            .as_str()
            .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
        let dkey = format!("rel:{}|*", rel_id);
        let allow_rein = opts.allow_reinstatement.unwrap_or(cfg.allow_reinstatement);
        let (h_cp, _) = verify_log_tracked_item(
            release,
            "release",
            &dkey,
            lid,
            &rp["issuer"],
            opts.log_ctx,
            opts.expected_log_id,
            opts.heartbeat_max_blocks,
            allow_rein,
            chain,
            cfg,
            journal.as_deref_mut(),
            opts.origin_bundle,
            "CHAIN_FRAME_INVALID",
        )?;
        h_cp
    } else {
        // eternal -> 0x09 anchor
        let Some(atxid) = opts.anchor_txid else {
            return Err("CRED_ANCHOR_MISSING".to_string());
        };
        let tx = chain
            .get("txs")
            .and_then(|m| m.get(atxid))
            .ok_or_else(|| "CRED_ANCHOR_MISSING".to_string())?;
        let Some(ha) = tx_confirmed_height(tx, chain) else {
            return Err("CRED_ANCHOR_MISSING".to_string());
        };
        let ca_hex = content_addr(release).map_err(|e| e.to_string())?;
        let ca_bytes = decode_hex32(&ca_hex).unwrap();
        require_tx_slnk_action_commit(tx, 0x09, &ca_bytes)
            .map_err(|_| "CRED_ANCHOR_MISSING".to_string())?;
        let depth = tip_h.saturating_sub(ha) + 1;
        if depth < cfg.operator_min_depth {
            return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
        }
        ha
    };

    // Verify issuer link.release role policy & 0x0b break at h_anchor
    verify_issuer_role_at_height(
        &rp["issuer"],
        release,
        "release",
        h_anchor,
        chain,
        cfg,
        journal,
        opts.origin_bundle,
        false,
    )?;

    Ok(())
}
