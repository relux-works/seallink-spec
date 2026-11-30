use crate::chain::{
    canonical_eq, check_0x0b_breaks, extract_tx_slnk_frame, find_tx_input_spending,
    get_ledger_profile, name_pin_eq, require_tx_slnk_action, resolve_name, resolve_role_policy,
    tx_confirmed_height, tx_is_in_mempool, tx_spends_outpoint, verify_witness_profile_w,
    ResolveNameOpts, ResolvedName, VerifierConfig,
};
use crate::crypto::{
    clause_commit, content_addr, decode_hex_strict, guardian_approval_digest,
    is_valid_der_sighash_all, object_id, signing_digest, verify_bip340_signature_set,
};
use crate::journal::FencedJournal;
use crate::ledger::{
    canonical_both_of_2, canonical_either_of_2, cast_to_bool, compile_script_policy,
    extract_branch_key_spec_xcoords, extract_script_policy_xcoords, OpReturnDecoded,
};
use crate::schemas::{
    guardian_quorum_required, validate_guardian_policy, verify_wire_object, REGISTRIES,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct SlotState {
    pub slot: u64,
    pub state: String, // initial_vacant | vacant | pending_delay | active | vetoed | contested_burned | closed
    pub outpoint: (String, u64),
    pub guardian_pin: Option<Value>,
    pub guardian_record: Option<Value>,
    pub guardian_id: Option<String>,
    pub active_term: Option<Value>,
    pub pending_height: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ActiveRosterState {
    pub revision: u64,
    pub revision_size: u64,
    pub quorums: Value,
    pub disposer_pk: Value,
    pub arbiter_pk: Value,
    pub challenger_pk: Value,
    pub effective_delay_blocks: u64,
    pub roster_effective_height: u64,
    pub slots: HashMap<u64, SlotState>,
}

#[derive(Debug, Clone)]
pub struct OriginStatusResult {
    pub origin_id: String,
    pub h_origin: u64,
    pub origin_class: String,
    pub capacity: String, // "ward" | "autonomous"
    pub active_binding: Value,
    pub active_binding_id: String,
    pub effective_owner_policy: Value,
    pub active_name: String,
    pub active_registration: Value,
    pub opened_majority_unix: Option<u64>,
    pub active_roster: Option<ActiveRosterState>,
    pub recovery_burned: bool,
    pub recovery_outcome: String,
    pub rebind_outcome: String,
}

pub struct OriginStatusOpts {
    pub at_height: Option<u64>,
    pub at_time: Option<u64>,
    pub historical_existence_only: bool,
    pub forbid_ward: bool,
    pub assert_binding_id: Option<String>,
}

impl Default for OriginStatusOpts {
    fn default() -> Self {
        Self {
            at_height: None,
            at_time: None,
            historical_existence_only: false,
            forbid_ward: false,
            assert_binding_id: None,
        }
    }
}

/// Shared helper: verify an issuer's `link.<role>` policy and `envelope.signatures` at `anchor_height`
/// (or at tip when `resolve_at_tip == true`), enforcing `0x0b` compromise cutoffs (`CRED_ISSUER_CLOSED`)
/// and optional `origin_bundle` checks.
pub fn verify_issuer_role_at_height(
    issuer_pin: &Value,
    envelope: &Value,
    role: &str,
    anchor_height: u64,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    origin_bundle: Option<&Value>,
    resolve_at_tip: bool,
) -> Result<(ResolvedName, Value, String), String> {
    let name = issuer_pin
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "NAME_NOT_FOUND".to_string())?;
    let expected_reg = issuer_pin.get("registration");
    let expected_op = issuer_pin.get("owner_policy");
    let presented_rp = issuer_pin.get("role_policy");

    let mut disc_roles = HashMap::new();
    if let Some(rp) = presented_rp {
        disc_roles.insert(role.to_string(), rp.clone());
    }
    let empty_keys = Vec::new();
    let eval_h = if resolve_at_tip {
        None
    } else {
        Some(anchor_height)
    };
    let opts = ResolveNameOpts {
        expected_registration: expected_reg,
        expected_owner_policy: expected_op,
        at_height: eval_h,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: origin_bundle.is_some(),
        disclosed_role_policies: &disc_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let resolved = resolve_name(name, chain, cfg, &opts)?;
    let (resolved_policy, policy_hash) = resolve_role_policy(
        &resolved,
        role,
        presented_rp,
        None,
        chain,
        journal.as_deref_mut(),
    )?;

    // Check 0x0b compromise breaks against anchor_height (or tip_height if resolve_at_tip)
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let break_check_h = if resolve_at_tip { tip_h } else { anchor_height };

    if let Some(ref j) = journal {
        j.check_role_closure(
            &resolved.name,
            &resolved.reg_txid,
            resolved.reg_vout,
            role,
            &policy_hash,
            Some(break_check_h),
            None,
        )?;
    }
    check_0x0b_breaks(
        &resolved,
        break_check_h,
        role,
        &resolved_policy,
        &policy_hash,
        &cfg.pinned_genesis,
        journal.as_deref_mut(),
        chain,
    )?;

    // Verify envelope.signatures.policy == resolved_policy AND crypto sig
    let sigs = envelope
        .get("signatures")
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    let env_policy = sigs
        .get("policy")
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    if !canonical_eq(env_policy, &resolved_policy) {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let digest = signing_digest(envelope).map_err(|_| "WIRE_SIGNATURE".to_string())?;
    verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;

    // Check origin_bundle if provided or detected on issuer name
    if let Some(ob) = origin_bundle {
        let mut oopts = OriginStatusOpts::default();
        oopts.at_height = eval_h;
        oopts.historical_existence_only = !resolve_at_tip;
        let orig_st = verify_origin_and_status(ob, chain, cfg, &oopts, journal.as_deref_mut())?;
        if orig_st.active_name != resolved.name
            || orig_st.active_registration != resolved.registration
        {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
    }

    Ok((resolved, resolved_policy, policy_hash))
}

fn check_trusted_origin_issuer(issuer: &Value, cfg: &VerifierConfig) -> bool {
    cfg.trusted_origin_issuer_pins
        .iter()
        .any(|pin| name_pin_eq(pin, issuer))
}

fn check_outpoint_matches_policy(
    tx: &Value,
    vout: u64,
    policy: &Value,
) -> Result<Vec<u8>, String> {
    let comp = compile_script_policy(policy).map_err(|e| e.to_string())?;
    let out = tx
        .get("outputs")
        .and_then(|o| o.get(&vout.to_string()))
        .ok_or_else(|| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
    let spk = out
        .get("script_pubkey_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
    if spk != hex::encode(&comp.script_pubkey) {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
    }
    Ok(comp.script_pubkey)
}

fn get_block_time(chain: &Value, height: u64) -> Option<u64> {
    chain
        .get("block_times")
        .and_then(|m| m.get(&height.to_string()))
        .and_then(|v| v.as_u64())
}

fn find_lineage_for_reg<'a>(
    chain: &'a Value,
    name: &str,
    reg: &Value,
) -> Option<&'a Value> {
    if let Some(arr) = chain
        .get("name_registrations")
        .and_then(|m| m.get(name))
        .and_then(|v| v.as_array())
    {
        for lin in arr {
            if lin.get("registration") == Some(reg) {
                return Some(lin);
            }
        }
    }
    if let Some(lin) = chain.get("names").and_then(|m| m.get(name)) {
        if lin.get("registration") == Some(reg) {
            return Some(lin);
        }
    }
    None
}

/// Find a confirmed owner-authored `0x10` cancellation committing `target_commitment_hex`
/// on `binding_name`/`binding_reg` strictly inside `[h_start, h_deadline)` and `<= eval_h`.
/// Returns `Some((cancel_height, cancel_block_time))` for the earliest matching cancel.
fn find_0x10_cancel_on_lineage(
    chain: &Value,
    cfg: &VerifierConfig,
    name: &str,
    reg: &Value,
    target_commitment_hex: &str,
    h_start: u64,
    h_deadline: u64,
    eval_h: u64,
    required_owner_policy: Option<&Value>,
) -> Option<(u64, Option<u64>)> {
    let lin = find_lineage_for_reg(chain, name, reg)?;
    let updates = lin.get("updates").and_then(|v| v.as_array())?;
    // Walk lineage updates to find owner-authored 0x10 frames
    let empty_roles = HashMap::new();
    let empty_keys = Vec::new();
    let opts = ResolveNameOpts {
        expected_registration: Some(reg),
        expected_owner_policy: None,
        at_height: Some(eval_h.min(h_deadline.saturating_sub(1))),
        recent_block_height: None,
        require_writer: false,
        require_history: false,
        allow_unresolved_0x13: true,
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let resolved = resolve_name(name, chain, cfg, &opts).ok()?;
    for (idx, st) in resolved.history.iter().enumerate() {
        if st.confirmed_height < h_start || st.confirmed_height >= h_deadline || st.confirmed_height > eval_h {
            continue;
        }
        if !st.owner_authored {
            continue;
        }
        // If required_owner_policy is set, verify the signing prev_owner_policy matched it (or current policy)
        if let Some(req_op) = required_owner_policy {
            let signing_op = if idx > 0 {
                &resolved.history[idx - 1].owner_policy
            } else {
                &st.owner_policy
            };
            if !canonical_eq(signing_op, req_op) && !canonical_eq(&st.owner_policy, req_op) {
                continue;
            }
        }
        if let Some(OpReturnDecoded::Frame(ref f)) = st.slnk_frame {
            if !f.advisory && f.action == 0x10 && hex::encode(f.commitment) == target_commitment_hex {
                let bt = st.block_time.or_else(|| get_block_time(chain, st.confirmed_height));
                // Also check raw update block_time fallback
                let raw_bt = bt.or_else(|| {
                    updates
                        .iter()
                        .find(|u| u.get("txid").and_then(|v| v.as_str()) == Some(st.txid.as_str()))
                        .and_then(|u| u.get("block_time").and_then(|v| v.as_u64()))
                });
                return Some((st.confirmed_height, raw_bt));
            }
        }
    }
    None
}

fn collect_all_pre_trigger_xcoords(
    resolved_lin: &ResolvedName,
    intended_owner_policy: &Value,
    h_cap_anchor: Option<u64>,
    majority_t: Option<u64>,
    extra_policies: &[Value],
) -> HashSet<[u8; 32]> {
    let mut xs = HashSet::new();
    if let Ok(v) = extract_script_policy_xcoords(intended_owner_policy) {
        xs.extend(v);
    }
    for ep in extra_policies {
        if let Ok(v) = extract_script_policy_xcoords(ep) {
            xs.extend(v);
        }
    }
    for st in &resolved_lin.history {
        // Step is post-trigger if EITHER h_cap fired at or before st.confirmed_height
        // OR calendar majority T fired at or before st.block_time!
        let post_cap = h_cap_anchor
            .map(|hc| st.confirmed_height >= hc)
            .unwrap_or(false);
        let post_maj = majority_t
            .map(|t| st.block_time.map(|bt| bt >= t).unwrap_or(false))
            .unwrap_or(false);
        if !post_cap && !post_maj {
            if let Ok(v) = extract_script_policy_xcoords(&st.owner_policy) {
                xs.extend(v);
            }
        }
    }
    xs
}

fn verify_binding_target_lineage(
    binding: &Value,
    origin_id: &str,
    anchor_h: u64,
    is_initial: bool,
    intended_owner_policy: Option<&Value>,
    chain: &Value,
    cfg: &VerifierConfig,
) -> Result<ResolvedName, String> {
    let bname = binding["name"]
        .as_str()
        .ok_or_else(|| "ORIGIN_BINDING_INVALID".to_string())?;
    let breg = &binding["registration"];
    let bop = &binding["owner_policy"];

    let Some(lin) = find_lineage_for_reg(chain, bname, breg) else {
        return Err(if is_initial {
            "ORIGIN_BINDING_INVALID"
        } else {
            "ORIGIN_STATUS_INCOMPLETE"
        }
        .to_string());
    };
    let feh_after_anchor = lin
        .get("first_error_height")
        .and_then(|v| v.as_u64())
        .map(|feh| anchor_h < feh)
        .unwrap_or(false);
    if lin.get("history_truncated").and_then(|v| v.as_bool()) == Some(true) && !feh_after_anchor {
        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
    }
    let updates = lin
        .get("updates")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
    if updates.len() > cfg.max_history_steps || updates.is_empty() {
        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
    }
    let u0 = &updates[0];
    if u0.get("op").and_then(|v| v.as_str()) != Some("NAME_FIRSTUPDATE") {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }
    let Some(h0) = u0.get("confirmed_height").and_then(|v| v.as_u64()) else {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    };
    if h0 > anchor_h {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }
    let empty_roles = HashMap::new();
    let empty_keys = Vec::new();
    let opts = ResolveNameOpts {
        expected_registration: Some(breg),
        expected_owner_policy: None,
        at_height: Some(anchor_h),
        recent_block_height: None,
        require_writer: false,
        require_history: !feh_after_anchor,
        allow_unresolved_0x13: true,
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    let res = resolve_name(bname, chain, cfg, &opts).map_err(|e| {
        if e == "NAME_HISTORY_UNAVAILABLE" {
            "ORIGIN_STATUS_INCOMPLETE".to_string()
        } else if e == "NAME_NOT_FOUND" {
            "ORIGIN_BINDING_INVALID".to_string()
        } else {
            e
        }
    })?;
    let s0 = &res.history[0];
    if !canonical_eq(&s0.owner_policy, bop) {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }
    if is_initial {
        if let Some(iop) = intended_owner_policy {
            if !canonical_eq(bop, iop) {
                return Err("ORIGIN_BINDING_INVALID".to_string());
            }
        }
    }
    // SL-ORIG-003 item 3: Mandatory link.origin == origin_id on updates[0] for 0x0c bindings!
    let u0_orig = s0
        .value
        .get("link")
        .and_then(|l| l.get("origin"))
        .and_then(|v| v.as_str());
    if u0_orig != Some(origin_id) {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }
    Ok(res)
}

/// Complete SPEC-04 origin, status spine, 0x0c recovery, 0x13 5-subphase automaton,
/// 0x0f roster spine, per-slot state machine, and 4-state ward/emancipation verification!
pub fn verify_origin_and_status(
    origin_bundle: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    opts: &OriginStatusOpts,
    mut journal: Option<&mut FencedJournal>,
) -> Result<OriginStatusResult, String> {
    let tip_h = chain
        .get("tip_height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
    let eval_h = opts.at_height.unwrap_or(tip_h);
    let eval_now = opts
        .at_time
        .or_else(|| chain.get("now").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    let net = chain
        .get("network")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CHAIN_MISMATCH".to_string())?;
    let profile = get_ledger_profile(net).ok_or_else(|| "CHAIN_MISMATCH".to_string())?;
    let eff_depth = cfg.operator_min_depth.max(1);

    // 1. Validate origin/1 wire + trusted issuer pin + 0x09 anchor
    let origin = origin_bundle
        .get("origin")
        .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
    verify_wire_object(
        origin,
        Some("seallink-origin/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    let opayload = &origin["payload"];
    if opayload.get("network").and_then(|v| v.as_str()) != Some(cfg.pinned_network.as_str())
        || opayload.get("genesis").and_then(|v| v.as_str()) != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }
    let origin_id = object_id(origin).map_err(|_| "ORIGIN_UNVERIFIED".to_string())?;
    let origin_ca = content_addr(origin).map_err(|_| "ORIGIN_UNVERIFIED".to_string())?;
    let origin_class = opayload["origin_class"]
        .as_str()
        .unwrap_or("")
        .to_string();

    // Check durable journal origin closure (SUBJECT_ENDED)
    if opts.at_height.is_none() {
        if let Some(ref j) = journal {
            if let Some(cause) = j.closed_origins.get(&origin_id) {
                return Err(cause.clone());
            }
        }
    }

    // Trusted origin issuer pin check (SL-ORIG-002 item 1)
    let issuer_pin = &opayload["issuer"];
    if !check_trusted_origin_issuer(issuer_pin, cfg) {
        return Err("ORIGIN_UNVERIFIED".to_string());
    }

    // Check origin 0x09 anchor tx
    let anchor_txid = origin_bundle
        .get("origin_anchor_txid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
    let anchor_tx = chain
        .get("txs")
        .and_then(|m| m.get(anchor_txid))
        .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
    let h_origin = tx_confirmed_height(anchor_tx, chain)
        .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
    if h_origin > eval_h {
        return Err("ORIGIN_UNVERIFIED".to_string());
    }
    if opts.at_height.is_none() && (tip_h.saturating_sub(h_origin) + 1) < eff_depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
    }
    let frame_09 = require_tx_slnk_action(anchor_tx, 0x09)
        .map_err(|_| "ORIGIN_UNVERIFIED".to_string())?;
    if hex::encode(frame_09.commitment) != origin_ca {
        return Err("ORIGIN_UNVERIFIED".to_string());
    }

    // Verify origin issuer role (link.cred) at h_origin + 0x0b break cutoff
    verify_issuer_role_at_height(
        issuer_pin,
        origin,
        "cred",
        h_origin,
        chain,
        cfg,
        journal.as_deref_mut(),
        None,
        false,
    )
    .map_err(|e| {
        if e == "NAME_NOT_FOUND" {
            "ORIGIN_UNVERIFIED".to_string()
        } else {
            e
        }
    })?;

    // SL-ORIG-016 consistency checks on origin/1 seals, name_recovery, and guardian_policy
    let mut origin_outpoints: Vec<(String, u64)> = Vec::new();
    let collect_op = |seal: &Value, list: &mut Vec<(String, u64)>| {
        if let (Some(tx), Some(vo)) = (
            seal.get("txid").and_then(|v| v.as_str()),
            seal.get("vout").and_then(|v| v.as_u64()),
        ) {
            list.push((tx.to_string(), vo));
        }
    };
    collect_op(&opayload["binding_seal"], &mut origin_outpoints);
    collect_op(&opayload["status_seal"], &mut origin_outpoints);
    if let Some(nr) = opayload.get("name_recovery") {
        if nr.get("mode").and_then(|v| v.as_str()) == Some("dual_party_delayed") {
            let dp = &nr["disposer_pk"];
            let ap = &nr["arbiter_pk"];
            if dp == ap {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
            let dxs: HashSet<[u8; 32]> = extract_branch_key_spec_xcoords(dp)
                .map_err(|e| e.to_string())?
                .into_iter()
                .collect();
            let axs = extract_branch_key_spec_xcoords(ap).map_err(|e| e.to_string())?;
            if axs.iter().any(|x| dxs.contains(x)) {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
            let exp_rec_pol = canonical_both_of_2(dp, ap).map_err(|e| e.to_string())?;
            let exp_rec_comp = compile_script_policy(&exp_rec_pol).map_err(|e| e.to_string())?;
            let rec_comp = compile_script_policy(&nr["recovery_seal"]["script_policy"])
                .map_err(|e| e.to_string())?;
            if rec_comp.script_pubkey != exp_rec_comp.script_pubkey {
                return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
            }
            collect_op(&nr["recovery_seal"], &mut origin_outpoints);
        }
    }
    if let Some(gp) = opayload.get("guardian_policy") {
        validate_guardian_policy(gp, None, &origin_outpoints)?;
    } else {
        // Still check distinctness of binding_seal, status_seal, recovery_seal
        let mut uniq = HashSet::new();
        for op in &origin_outpoints {
            if !uniq.insert(op.clone()) {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
        }
    }

    // Verify all initial origin seals exist confirmed on chain at <= eval_h with matching scripts!
    for seal_key in ["binding_seal", "status_seal"] {
        let missing_code = if seal_key == "binding_seal" {
            "ORIGIN_BINDING_INVALID"
        } else {
            "ORIGIN_STATUS_INCOMPLETE"
        };
        let s = &opayload[seal_key];
        let stx = chain
            .get("txs")
            .and_then(|m| m.get(s["txid"].as_str().unwrap_or("")))
            .ok_or_else(|| missing_code.to_string())?;
        let Some(sh) = tx_confirmed_height(stx, chain) else {
            return Err(missing_code.to_string());
        };
        if sh > eval_h {
            return Err(missing_code.to_string());
        }
        check_outpoint_matches_policy(stx, s["vout"].as_u64().unwrap_or(0), &s["script_policy"])?;
    }
    if let Some(rs) = opayload.get("name_recovery").and_then(|n| n.get("recovery_seal")) {
        let stx = chain
            .get("txs")
            .and_then(|m| m.get(rs["txid"].as_str().unwrap_or("")))
            .ok_or_else(|| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
        let Some(sh) = tx_confirmed_height(stx, chain) else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        if sh > eval_h {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
        check_outpoint_matches_policy(stx, rs["vout"].as_u64().unwrap_or(0), &rs["script_policy"])?;
    }

    // 2. Verify initial 0x0c name binding (SL-ORIG-003)
    let init_binding = origin_bundle
        .get("name_binding")
        .ok_or_else(|| "ORIGIN_BINDING_INVALID".to_string())?;
    verify_wire_object(
        init_binding,
        Some("seallink-name-binding/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    if init_binding.get("network").and_then(|v| v.as_str()) != Some(cfg.pinned_network.as_str())
        || init_binding.get("genesis").and_then(|v| v.as_str()) != Some(cfg.pinned_genesis.as_str())
    {
        return Err("CHAIN_MISMATCH".to_string());
    }
    if init_binding.get("binding_mode").and_then(|v| v.as_str()) != Some("initial")
        || init_binding.get("seq").and_then(|v| v.as_u64()) != Some(1)
        || init_binding.get("origin_id").and_then(|v| v.as_str()) != Some(origin_id.as_str())
    {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }
    let intended_name = opayload["name_binding"]["intended_name"]
        .as_str()
        .or_else(|| opayload["claims"].get("intended_name").and_then(|v| v.as_str()))
        .unwrap_or("");
    let intended_op = opayload["name_binding"]
        .get("intended_owner_policy")
        .or_else(|| opayload["claims"].get("intended_owner_policy"))
        .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
    if !intended_name.is_empty() && init_binding["name"].as_str() != Some(intended_name) {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }
    if !canonical_eq(&init_binding["owner_policy"], intended_op) {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }

    let b_seal = &opayload["binding_seal"];
    let b_seal_txid = b_seal["txid"].as_str().unwrap_or("");
    let b_seal_vout = b_seal["vout"].as_u64().unwrap_or(0);
    let b_seal_out = &chain["txs"][b_seal_txid]["outputs"][&b_seal_vout.to_string()];
    let nb_txid = origin_bundle
        .get("name_binding_txid")
        .and_then(|v| v.as_str())
        .or_else(|| b_seal_out.get("spent_by_txid").and_then(|v| v.as_str()))
        .ok_or_else(|| "ORIGIN_BINDING_INVALID".to_string())?;
    if let Some(sb) = b_seal_out.get("spent_by_txid").and_then(|v| v.as_str()) {
        if sb != nb_txid {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
    } else {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }
    let nb_tx = chain
        .get("txs")
        .and_then(|m| m.get(nb_txid))
        .ok_or_else(|| "ORIGIN_BINDING_INVALID".to_string())?;
    let h_bind = tx_confirmed_height(nb_tx, chain)
        .ok_or_else(|| "ORIGIN_BINDING_INVALID".to_string())?;
    if h_bind <= h_origin || (!opts.historical_existence_only && h_bind > eval_h) {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }
    if opts.at_height.is_none() && (tip_h.saturating_sub(h_bind) + 1) < eff_depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
    }
    if !tx_spends_outpoint(nb_tx, b_seal_txid, b_seal_vout) {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }
    let mut nb_exempt = HashSet::new();
    nb_exempt.insert((b_seal_txid.to_string(), b_seal_vout));
    verify_witness_profile_w(nb_tx, chain, h_bind, &nb_exempt)?;
    let f0c = require_tx_slnk_action(nb_tx, 0x0c)
        .map_err(|_| "ORIGIN_BINDING_INVALID".to_string())?;
    let init_binding_id = object_id(init_binding).map_err(|_| "ORIGIN_BINDING_INVALID".to_string())?;
    if hex::encode(f0c.commitment) != init_binding_id {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }

    // Check reverse uniqueness in registered_bindings
    let init_reg_key = format!(
        "{}:{}",
        init_binding["registration"]["txid"].as_str().unwrap_or(""),
        init_binding["registration"]["vout"].as_u64().unwrap_or(0)
    );
    if let Some(existing_oid) = chain
        .get("registered_bindings")
        .and_then(|m| m.get(&init_reg_key))
        .and_then(|v| v.as_str())
    {
        if existing_oid != origin_id {
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
    }

    // Verify initial target registration lineage (h_firstupdate <= h_bind, h_firstupdate > h_origin, link.origin == origin_id)
    let init_res = verify_binding_target_lineage(
        init_binding,
        &origin_id,
        h_bind,
        true,
        Some(intended_op),
        chain,
        cfg,
    )?;
    if init_res.history[0].confirmed_height <= h_origin {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }

    // 3. Walk Status Spine (status_seal -> capacity/1 -> end/1, bounded <= 256 transitions)
    let cap_auth_pin = opayload
        .get("capacity_authority")
        .unwrap_or(issuer_pin);
    let end_auth_pin = opayload
        .get("end_authority")
        .or_else(|| opayload.get("capacity_authority"))
        .unwrap_or(issuer_pin);

    let mut cur_status_txid = opayload["status_seal"]["txid"].as_str().unwrap_or("").to_string();
    let mut cur_status_vout = opayload["status_seal"]["vout"].as_u64().unwrap_or(0);
    let mut cur_status_pol = opayload["status_seal"]["script_policy"].clone();
    let mut capacity_rec: Option<(Value, u64)> = None; // (capacity_record, h_cap_anchor)
    let mut ended_at: Option<(u64, String)> = None; // (h_end, end_txid)

    for step_idx in 0..=256usize {
        let Some(stx) = chain.get("txs").and_then(|m| m.get(&cur_status_txid)) else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let Some(sout) = stx
            .get("outputs")
            .and_then(|o| o.get(&cur_status_vout.to_string()))
        else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let spent_by = sout.get("spent_by_txid").and_then(|v| v.as_str());
        let absent = sout
            .get("absent_from_utxo")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if spent_by.is_none() && !absent {
            break;
        }
        if step_idx == 256 {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
        let Some(sp_txid) = spent_by else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let Some(sp_tx) = chain.get("txs").and_then(|m| m.get(sp_txid)) else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let sp_h_opt = tx_confirmed_height(sp_tx, chain);
        if let Some(sp_h) = sp_h_opt {
            if sp_h > eval_h {
                // Spend happened strictly after historical eval_h
                break;
            }
            if opts.at_height.is_none() && (tip_h.saturating_sub(sp_h) + 1) < eff_depth {
                return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
            }
            let frame = require_tx_slnk_action(sp_tx, 0x09)
                .map_err(|_| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
            let committed_ca = hex::encode(frame.commitment);

            // Try matching capacity_record or end_record
            let mut matched = false;
            if capacity_rec.is_none() {
                if let Some(cap_env) = origin_bundle.get("capacity_record") {
                    if verify_wire_object(
                        cap_env,
                        Some("seallink-capacity/1"),
                        &cfg.enabled_modules,
                        &cfg.allowed_fido2_origins,
                    )
                    .is_ok()
                        && content_addr(cap_env).ok().as_deref() == Some(committed_ca.as_str())
                    {
                        let cp = &cap_env["payload"];
                        if cp.get("network").and_then(|v| v.as_str())
                            != Some(cfg.pinned_network.as_str())
                            || cp.get("genesis").and_then(|v| v.as_str())
                                != Some(cfg.pinned_genesis.as_str())
                        {
                            return Err("CHAIN_MISMATCH".to_string());
                        }
                        if cp["origin_id"].as_str() != Some(origin_id.as_str())
                            || !name_pin_eq(&cp["issuer"], cap_auth_pin)
                            || cp["status_prev_outpoint"]["txid"].as_str()
                                != Some(cur_status_txid.as_str())
                            || cp["status_prev_outpoint"]["vout"].as_u64() != Some(cur_status_vout)
                        {
                            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                        }
                        if let Err(e) = verify_issuer_role_at_height(
                            &cp["issuer"],
                            cap_env,
                            "cred",
                            sp_h,
                            chain,
                            cfg,
                            journal.as_deref_mut(),
                            None,
                            false,
                        ) {
                            if e == "CRED_ISSUER_CLOSED" || e == "CHAIN_MISMATCH" {
                                return Err(e);
                            }
                            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                        }
                        let next_vo = cp["next_status_vout"]
                            .as_u64()
                            .ok_or_else(|| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
                        let next_pol = cp["next_status_policy"].clone();
                        check_outpoint_matches_policy(sp_tx, next_vo, &next_pol)
                            .map_err(|_| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
                        capacity_rec = Some((cap_env.clone(), sp_h));
                        cur_status_txid = sp_txid.to_string();
                        cur_status_vout = next_vo;
                        cur_status_pol = next_pol;
                        matched = true;
                    }
                }
            }
            if !matched {
                if let Some(end_env) = origin_bundle.get("end_record") {
                    if verify_wire_object(
                        end_env,
                        Some("seallink-end/1"),
                        &cfg.enabled_modules,
                        &cfg.allowed_fido2_origins,
                    )
                    .is_ok()
                        && content_addr(end_env).ok().as_deref() == Some(committed_ca.as_str())
                    {
                        let ep = &end_env["payload"];
                        if ep.get("network").and_then(|v| v.as_str())
                            != Some(cfg.pinned_network.as_str())
                            || ep.get("genesis").and_then(|v| v.as_str())
                                != Some(cfg.pinned_genesis.as_str())
                        {
                            return Err("CHAIN_MISMATCH".to_string());
                        }
                        if ep["origin_id"].as_str() != Some(origin_id.as_str())
                            || !name_pin_eq(&ep["issuer"], end_auth_pin)
                            || ep["status_prev_outpoint"]["txid"].as_str()
                                != Some(cur_status_txid.as_str())
                            || ep["status_prev_outpoint"]["vout"].as_u64() != Some(cur_status_vout)
                        {
                            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                        }
                        if let Err(e) = verify_issuer_role_at_height(
                            &ep["issuer"],
                            end_env,
                            "cred",
                            sp_h,
                            chain,
                            cfg,
                            journal.as_deref_mut(),
                            None,
                            false,
                        ) {
                            if e == "CRED_ISSUER_CLOSED" || e == "CHAIN_MISMATCH" {
                                return Err(e);
                            }
                            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                        }
                        ended_at = Some((sp_h, sp_txid.to_string()));
                        matched = true;
                    }
                }
            }
            if !matched {
                return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
            }
            if ended_at.is_some() {
                break;
            }
        } else {
            // Mempool or unconfirmed spend of status_seal -> fail closed ORIGIN_STATUS_INCOMPLETE
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
    }
    let _ = cur_status_pol;

    if let Some((h_end, ref end_txid)) = ended_at {
        if opts.at_height.is_none() {
            if let Some(j) = journal.as_deref_mut() {
                let subj = json!({"subject_kind": "origin", "subject_id": origin_id});
                let _ = j.record_closure(subj, "SUBJECT_ENDED", eval_now, Some(h_end), Some(end_txid));
            }
        }
        return Err("SUBJECT_ENDED".to_string());
    }

    // 4. Open majority_commitment if present (required for human wards!)
    let has_guardian_policy = opayload.get("guardian_policy").is_some();
    let mut opened_majority_unix: Option<u64> = None;
    if let Some(maj_commit) = opayload
        .get("claims")
        .and_then(|c| c.get("majority_commitment"))
        .and_then(|v| v.as_str())
    {
        if !opts.historical_existence_only {
            let Some(maj_t) = origin_bundle
                .get("opened_majority_unix")
                .and_then(|v| v.as_u64())
            else {
                return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
            };
            let Some(maj_salt) = origin_bundle
                .get("majority_salt_hex")
                .and_then(|v| v.as_str())
            else {
                return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
            };
            let opened_obj = json!({"majority_unix": maj_t});
            let recomputed = clause_commit(maj_salt, &opened_obj)
                .map_err(|_| "ORIGIN_UNVERIFIED".to_string())?;
            if recomputed != maj_commit {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
            opened_majority_unix = Some(maj_t);
        }
    }

    // 5. Run the Deterministic 5-Subphase Binding/Recovery/Rebind/Emancipation Automaton (SPEC-04 §6.1)
    let nr_mode = opayload
        .get("name_recovery")
        .and_then(|n| n.get("mode"))
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    let nr_delay = opayload
        .get("name_recovery")
        .and_then(|n| n.get("delay_blocks"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let min_voluntary_delay = if nr_mode == "dual_party_delayed" {
        144u64.max(nr_delay)
    } else {
        144u64
    };

    // Validate bundle array/object types strictly (SL-ORIG)
    if let Some(rb) = origin_bundle.get("recovery_bindings") {
        if !rb.is_array() {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
        if nr_mode == "none" && !rb.as_array().unwrap().is_empty() {
            return Err("RECOVERY_FORBIDDEN".to_string());
        }
    }
    if let Some(rr) = origin_bundle.get("roster_records") {
        if !rr.is_array() {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
    }

    // Index candidate recovery_bindings[] and voluntary_rebind_bindings[] by object_id
    let mut rec_candidates: HashMap<String, Value> = HashMap::new();
    if let Some(arr) = origin_bundle
        .get("recovery_bindings")
        .and_then(|v| v.as_array())
    {
        for b in arr {
            if verify_wire_object(
                b,
                Some("seallink-name-binding/1"),
                &cfg.enabled_modules,
                &cfg.allowed_fido2_origins,
            )
            .is_ok()
            {
                if let Ok(bid) = object_id(b) {
                    rec_candidates.insert(bid, b.clone());
                }
            }
        }
    }
    let mut vol_candidates: HashMap<String, Value> = HashMap::new();
    if let Some(arr) = origin_bundle
        .get("voluntary_rebind_bindings")
        .or_else(|| origin_bundle.get("voluntary_rebinds"))
        .and_then(|v| v.as_array())
    {
        for b in arr {
            if verify_wire_object(
                b,
                Some("seallink-name-binding/1"),
                &cfg.enabled_modules,
                &cfg.allowed_fido2_origins,
            )
            .is_ok()
            {
                if let Ok(bid) = object_id(b) {
                    vol_candidates.insert(bid, b.clone());
                }
            }
        }
    }

    // Track pre-emancipation owner policies for mandatory x-coord disjointness
    let mut childhood_owner_policies: Vec<Value> = vec![intended_op.clone()];

    // Automaton state
    let mut active_binding = init_binding.clone();
    let mut active_binding_id = init_binding_id.clone();
    let mut _active_binding_anchor_h = h_bind;
    let mut _active_binding_is_voluntary = false;
    let mut effective_owner_policy = init_binding["owner_policy"].clone();
    let mut is_autonomous = !has_guardian_policy;
    let mut emancipated_at_height: Option<u64> = None;

    // Recovery seal chain state
    let mut cur_rec_seal: Option<(String, u64)> = opayload
        .get("name_recovery")
        .and_then(|n| n.get("recovery_seal"))
        .and_then(|rs| {
            Some((
                rs.get("txid")?.as_str()?.to_string(),
                rs.get("vout")?.as_u64()?,
            ))
        });
    let expected_rec_spk: Option<Vec<u8>> = if nr_mode == "dual_party_delayed" {
        let nr = &opayload["name_recovery"];
        let pol = canonical_both_of_2(&nr["disposer_pk"], &nr["arbiter_pk"])
            .map_err(|e| e.to_string())?;
        Some(compile_script_policy(&pol).map_err(|e| e.to_string())?.script_pubkey)
    } else {
        None
    };
    let mut recovery_burned = false;
    let mut recovery_outcome = "none".to_string();
    let mut rebind_outcome = "none".to_string();
    let mut cancelled_binding_ids: HashSet<String> = HashSet::new();
    let mut rejected_binding_ids: HashSet<String> = HashSet::new();

    // Pending states
    #[allow(dead_code)]
    #[derive(Clone)]
    struct Pending0x0c {
        binding: Option<Value>, // None when unknown preimage!
        commitment_hex: String,
        h_rec: u64,
        deadline: u64,
        supersedes_id: String,
    }
    #[allow(dead_code)]
    #[derive(Clone)]
    struct Pending0x13 {
        binding: Option<Value>, // None when unknown preimage!
        commitment_hex: String,
        h_13: u64,
        deadline: u64,
        offer_h: u64,
        b1_eff_pol: Value,
    }
    #[allow(dead_code)]
    #[derive(Clone)]
    struct AwaitingActivation {
        binding: Value,
        binding_id: String,
        mature_h: u64,
        offer_h: u64,
    }

    let mut pending_0x0c: Option<Pending0x0c> = None;
    let mut pending_0x13: Option<Pending0x13> = None;
    let mut unknown_rebind_stalled: Option<String> = None; // stalled 0x13 commitment hex
    let mut awaiting_act: Option<AwaitingActivation> = None;
    let mut promoted_0x0c_awaiting_self_update: Option<(Value, String, u64)> = None; // (binding, id, promo_h)

    // Pre-scan all recovery_seal spends into an ordered map by height (capped at max_automaton_steps)
    #[allow(dead_code)]
    #[derive(Clone)]
    struct RecoverySpendEvent {
        seal_txid: String,
        seal_vout: u64,
        spend_txid: String,
        height: u64,
    }
    let mut rec_spends_by_seal: HashMap<(String, u64), Option<RecoverySpendEvent>> = HashMap::new();
    let mut scheduled_heights: BTreeSet<u64> = BTreeSet::new();

    // Helper to inspect current recovery_seal spend
    let inspect_rec_seal = |seal: &(String, u64)| -> Result<Option<(String, Option<u64>)>, String> {
        let Some(stx) = chain.get("txs").and_then(|m| m.get(&seal.0)) else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let Some(sout) = stx
            .get("outputs")
            .and_then(|o| o.get(&seal.1.to_string()))
        else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let sp_by = sout.get("spent_by_txid").and_then(|v| v.as_str());
        let absent = sout
            .get("absent_from_utxo")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if sp_by.is_none() && !absent {
            return Ok(None);
        }
        let Some(sp_txid) = sp_by else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let Some(sp_tx) = chain.get("txs").and_then(|m| m.get(sp_txid)) else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let h_opt = tx_confirmed_height(sp_tx, chain);
        Ok(Some((sp_txid.to_string(), h_opt)))
    };

    // Helper: schedule relevant heights from a lineage (0x13 proposals, 0x10 cancels, self-updates, capacity handover)
    let schedule_lineage_heights = |name: &str,
                                    reg: &Value,
                                    min_h: u64,
                                    sched: &mut BTreeSet<u64>| {
        if let Some(lin) = find_lineage_for_reg(chain, name, reg) {
            if let Some(upds) = lin.get("updates").and_then(|v| v.as_array()) {
                for u in upds {
                    if let Some(ch) = u.get("confirmed_height").and_then(|v| v.as_u64()) {
                        if ch >= min_h && ch <= eval_h {
                            // Schedule ONLY relevant state-transition heights:
                            // 0x13, 0x10, capacity handover, or activation/self-update
                            let has_slnk = u.get("opreturn_hex").is_some()
                                || u.get("opreturns").is_some();
                            let has_cap_pol = capacity_rec.as_ref().map(|(c, hc)| {
                                ch >= *hc
                                    && canonical_eq(
                                        &u["owner_policy"],
                                        &c["payload"]["subject_new_owner_policy"],
                                    )
                            }).unwrap_or(false);
                            if has_slnk || has_cap_pol {
                                sched.insert(ch);
                            }
                        }
                    }
                }
            }
        }
    };

    // Seed initial scheduled heights
    if let Some((_, h_cap)) = capacity_rec {
        if h_cap <= eval_h {
            scheduled_heights.insert(h_cap);
        }
    }
    schedule_lineage_heights(
        active_binding["name"].as_str().unwrap_or(""),
        &active_binding["registration"],
        h_bind,
        &mut scheduled_heights,
    );
    if let Some(ref rs) = cur_rec_seal {
        if let Some((sp_txid, h_opt)) = inspect_rec_seal(rs)? {
            match h_opt {
                Some(h) if h <= eval_h => {
                    scheduled_heights.insert(h);
                    rec_spends_by_seal.insert(
                        rs.clone(),
                        Some(RecoverySpendEvent {
                            seal_txid: rs.0.clone(),
                            seal_vout: rs.1,
                            spend_txid: sp_txid,
                            height: h,
                        }),
                    );
                }
                None => {
                    // Unconfirmed spend of recovery_seal in mempool -> ORIGIN_STATUS_INCOMPLETE
                    return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                }
                _ => {}
            }
        }
    }

    // Track consumed 0x13 txids so we don't re-trigger on same height
    let mut processed_0x13_txids: HashSet<String> = HashSet::new();
    let mut automaton_steps = 0usize;

    // Helper: check if State 3 lockout applies at (h_cancel, cancel_block_time)
    let is_locked_out_at = |h_cancel: u64,
                            cancel_bt: Option<u64>,
                            is_already_emancipated: bool,
                            emanc_h: Option<u64>|
     -> bool {
        if !has_guardian_policy {
            return false;
        }
        // If already emancipated strictly prior to h_cancel -> NOT locked out!
        if is_already_emancipated {
            if let Some(eh) = emanc_h {
                if eh < h_cancel {
                    return false;
                }
            } else {
                return false;
            }
        }
        // Check capacity_record lockout
        if let Some((_, h_cap)) = capacity_rec {
            if h_cancel >= h_cap {
                return true;
            }
        }
        // Check calendar majority lockout
        if let Some(maj_t) = opened_majority_unix {
            match cancel_bt {
                Some(bt) if bt < maj_t => {}
                _ => return true, // missing block_time or bt >= T -> locked out!
            }
        }
        false
    };

    // Helper: evaluate B_2 invariance across [offer_h, up_to_h] (tri-state: Ok(true)=valid, Ok(false)=invalid, Err=incomplete)
    let eval_b2_invariance =
        |b2: &Value, offer_h: u64, up_to_h: u64, allow_step3_at_up_to: bool| -> Result<bool, String> {
            let b2_name = b2["name"].as_str().unwrap_or("");
            let b2_reg = &b2["registration"];
            let b2_op = &b2["owner_policy"];
            let consent_txid = b2
                .get("consent_outpoint")
                .and_then(|o| o.get("txid"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let Some(lin) = find_lineage_for_reg(chain, b2_name, b2_reg) else {
                return Ok(false);
            };
            if lin.get("history_truncated").and_then(|v| v.as_bool()) == Some(true) {
                return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
            }
            if let Some(feh) = lin.get("first_error_height").and_then(|v| v.as_u64()) {
                if feh <= up_to_h {
                    return Ok(false);
                }
            }
            // Check raw updates for T_offer properties (must be NAME_UPDATE, version 0x7100 if present)
            let raw_upds = lin.get("updates").and_then(|v| v.as_array());
            if let Some(upds) = raw_upds {
                if let Some(offer_u) = upds.iter().find(|u| {
                    u.get("txid").and_then(|v| v.as_str()) == Some(consent_txid)
                        && u.get("confirmed_height").and_then(|v| v.as_u64()) == Some(offer_h)
                }) {
                    if offer_u.get("op").and_then(|v| v.as_str()) != Some("NAME_UPDATE") {
                        return Ok(false);
                    }
                    if let Some(ver) = offer_u.get("version").and_then(|v| v.as_u64()) {
                        if ver != 0x7100 {
                            return Ok(false);
                        }
                    }
                } else {
                    return Ok(false);
                }
            } else {
                return Ok(false);
            }

            let empty_roles = HashMap::new();
            let empty_keys = Vec::new();
            let r_opts = ResolveNameOpts {
                expected_registration: Some(b2_reg),
                expected_owner_policy: None,
                at_height: Some(up_to_h),
                recent_block_height: None,
                require_writer: false,
                require_history: true,
                allow_unresolved_0x13: true,
                disclosed_role_policies: &empty_roles,
                disclosed_bip340_keys: &empty_keys,
            };
            let res = match resolve_name(b2_name, chain, cfg, &r_opts) {
                Ok(r) => r,
                Err(e) if e == "NAME_HISTORY_UNAVAILABLE" => {
                    return Err("ORIGIN_STATUS_INCOMPLETE".to_string())
                }
                Err(_) => return Ok(false),
            };
            // Check no expiry gap >= profile.name_expiry_blocks between updates, nor at up_to_h!
            for w in res.history.windows(2) {
                if w[1].confirmed_height.saturating_sub(w[0].confirmed_height)
                    >= profile.name_expiry_blocks
                {
                    return Ok(false);
                }
            }
            if let Some(last_st) = res.history.last() {
                if up_to_h.saturating_sub(last_st.confirmed_height) >= profile.name_expiry_blocks {
                    return Ok(false);
                }
            } else {
                return Ok(false);
            }

            // Check [offer_h, up_to_h]: unexpired, writer-verified, T_offer preserves policy (no policy change AT T_offer),
            // free of link.origin strictly before up_to_h (and at up_to_h unless allow_step3_at_up_to), invariant owner_policy == b2_op
            let mut saw_offer = false;
            for (i, st) in res.history.iter().enumerate() {
                if st.confirmed_height < offer_h {
                    continue;
                }
                if st.confirmed_height == offer_h && st.txid == consent_txid {
                    saw_offer = true;
                    // T_offer must be owner_authored and must NOT rotate policy at T_offer itself
                    if !st.owner_authored {
                        return Ok(false);
                    }
                    if i == 0 || !canonical_eq(&res.history[i - 1].owner_policy, b2_op) {
                        return Ok(false);
                    }
                }
                if !st.writer_verified_at_step {
                    return Ok(false);
                }
                if !canonical_eq(&st.owner_policy, b2_op) {
                    return Ok(false);
                }
                if let Some(orig_v) = st.value.get("link").and_then(|l| l.get("origin")) {
                    if allow_step3_at_up_to
                        && st.confirmed_height == up_to_h
                        && st.owner_authored
                        && orig_v.as_str() == Some(origin_id.as_str())
                    {
                        // Step 3 activation on exact maturity block up_to_h == deadline is allowed!
                    } else {
                        return Ok(false);
                    }
                }
            }
            Ok(saw_offer)
        };

    // Main deterministic height-ordered event loop!
    while let Some(&h) = scheduled_heights.iter().next() {
        scheduled_heights.remove(&h);
        if h > eval_h {
            break;
        }
        automaton_steps += 1;
        if automaton_steps > cfg.max_automaton_steps {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }

        // ---- PHASE 1: Emancipation handover (capacity/1 or delayed post-trigger 0x0c self-update) & Step 3 B_2 activation ----
        if !is_autonomous {
            // Check Path A: cooperative handover under capacity/1
            if let Some((ref cap_env, h_cap)) = capacity_rec {
                if h >= h_cap {
                    let sub_new_op = &cap_env["payload"]["subject_new_owner_policy"];
                    let bname = active_binding["name"].as_str().unwrap_or("");
                    let breg = &active_binding["registration"];
                    let empty_roles = HashMap::new();
                    let empty_keys = Vec::new();
                    let r_opts = ResolveNameOpts {
                        expected_registration: Some(breg),
                        expected_owner_policy: None,
                        at_height: Some(h),
                        recent_block_height: None,
                        require_writer: false,
                        require_history: false,
                        allow_unresolved_0x13: true,
                        disclosed_role_policies: &empty_roles,
                        disclosed_bip340_keys: &empty_keys,
                    };
                    if let Ok(res) = resolve_name(bname, chain, cfg, &r_opts) {
                        // Look for transfer to sub_new_op at u_xfer >= h_cap followed by subject-authored SIGHASH_ALL self-update
                        let mut xfer_idx: Option<usize> = None;
                        let mut self_upd_h: Option<u64> = None;
                        for (idx, st) in res.history.iter().enumerate() {
                            if st.confirmed_height >= h_cap
                                && canonical_eq(&st.owner_policy, sub_new_op)
                            {
                                if xfer_idx.is_none() {
                                    xfer_idx = Some(idx);
                                } else if st.owner_authored {
                                    self_upd_h = Some(st.confirmed_height);
                                    break;
                                }
                            }
                        }
                        if let Some(su_h) = self_upd_h {
                            // Verify mandatory x-coord disjointness against all pre-trigger policies!
                            let pre_xs = collect_all_pre_trigger_xcoords(
                                &res,
                                intended_op,
                                Some(h_cap),
                                opened_majority_unix,
                                &childhood_owner_policies,
                            );
                            let new_xs = extract_script_policy_xcoords(sub_new_op)
                                .unwrap_or_default();
                            if !new_xs.iter().any(|x| pre_xs.contains(x)) {
                                is_autonomous = true;
                                emancipated_at_height = Some(su_h);
                                effective_owner_policy = res.owner_policy.clone();
                                schedule_lineage_heights(
                                    bname,
                                    breg,
                                    su_h,
                                    &mut scheduled_heights,
                                );
                            }
                        }
                    }
                }
            }

            // Check Path B: delayed post-trigger 0x0c self-update emancipation
            if !is_autonomous {
                if let Some((ref rec_b, _, promo_h)) = promoted_0x0c_awaiting_self_update.clone() {
                    if h >= promo_h {
                        let bname = rec_b["name"].as_str().unwrap_or("");
                        let breg = &rec_b["registration"];
                        let bop = &rec_b["owner_policy"];
                        let empty_roles = HashMap::new();
                        let empty_keys = Vec::new();
                        let r_opts = ResolveNameOpts {
                            expected_registration: Some(breg),
                            expected_owner_policy: None,
                            at_height: Some(h),
                            recent_block_height: None,
                            require_writer: false,
                            require_history: false,
                            allow_unresolved_0x13: true,
                            disclosed_role_policies: &empty_roles,
                            disclosed_bip340_keys: &empty_keys,
                        };
                        if let Ok(res) = resolve_name(bname, chain, cfg, &r_opts) {
                            let self_upd_step = res
                                .history
                                .iter()
                                .skip(1)
                                .find(|st| st.owner_authored && canonical_eq(&st.owner_policy, bop))
                                .or_else(|| {
                                    if res.history.len() == 1 && res.history[0].owner_authored {
                                        Some(&res.history[0])
                                    } else {
                                        None
                                    }
                                });
                            if let Some(su_st) = self_upd_step {
                                // Check strict post-trigger timing: promo_h >= h_cap OR su_h >= h_cap OR block_time >= T
                                let post_cap = capacity_rec
                                    .as_ref()
                                    .map(|(_, hc)| promo_h >= *hc || su_st.confirmed_height >= *hc)
                                    .unwrap_or(false);
                                let post_maj = opened_majority_unix
                                    .map(|t| {
                                        let bt_promo = get_block_time(chain, promo_h)
                                            .map(|bt| bt >= t)
                                            .unwrap_or(false);
                                        let bt_su = su_st
                                            .block_time
                                            .or_else(|| get_block_time(chain, su_st.confirmed_height))
                                            .map(|bt| bt >= t)
                                            .unwrap_or(false);
                                        bt_promo || bt_su
                                    })
                                    .unwrap_or(false);
                                if post_cap || post_maj {
                                    // Check mandatory pubkey x-coord disjointness
                                    let mut pre_xs = HashSet::new();
                                    for cp in &childhood_owner_policies {
                                        if let Ok(v) = extract_script_policy_xcoords(cp) {
                                            pre_xs.extend(v);
                                        }
                                    }
                                    // Also collect pre-trigger updates on init_binding
                                    let init_r_opts = ResolveNameOpts {
                                        expected_registration: Some(&init_binding["registration"]),
                                        expected_owner_policy: None,
                                        at_height: Some(eval_h),
                                        recent_block_height: None,
                                        require_writer: false,
                                        require_history: false,
                                        allow_unresolved_0x13: true,
                                        disclosed_role_policies: &empty_roles,
                                        disclosed_bip340_keys: &empty_keys,
                                    };
                                    if let Ok(init_resolved) = resolve_name(
                                        init_binding["name"].as_str().unwrap_or(""),
                                        chain,
                                        cfg,
                                        &init_r_opts,
                                    ) {
                                        pre_xs.extend(collect_all_pre_trigger_xcoords(
                                            &init_resolved,
                                            intended_op,
                                            capacity_rec.as_ref().map(|(_, hc)| *hc),
                                            opened_majority_unix,
                                            &[],
                                        ));
                                    }
                                    let new_xs = extract_script_policy_xcoords(bop)
                                        .unwrap_or_default();
                                    if !new_xs.iter().any(|x| pre_xs.contains(x)) {
                                        is_autonomous = true;
                                        emancipated_at_height = Some(su_st.confirmed_height);
                                        effective_owner_policy = res.owner_policy.clone();
                                        promoted_0x0c_awaiting_self_update = None;
                                        schedule_lineage_heights(
                                            bname,
                                            breg,
                                            su_st.confirmed_height,
                                            &mut scheduled_heights,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Step 3 activation for awaiting_activation 0x13 binding
        if let Some(ref aa) = awaiting_act.clone() {
            if h >= aa.mature_h {
                let b2_name = aa.binding["name"].as_str().unwrap_or("");
                let b2_reg = &aa.binding["registration"];
                let b2_op = &aa.binding["owner_policy"];
                let empty_roles = HashMap::new();
                let empty_keys = Vec::new();
                let r_opts = ResolveNameOpts {
                    expected_registration: Some(b2_reg),
                    expected_owner_policy: None,
                    at_height: Some(h),
                    recent_block_height: None,
                    require_writer: false,
                    require_history: false,
                    allow_unresolved_0x13: true,
                    disclosed_role_policies: &empty_roles,
                    disclosed_bip340_keys: &empty_keys,
                };
                if let Ok(res) = resolve_name(b2_name, chain, cfg, &r_opts) {
                    if let Some(act_step) = res.history.iter().find(|st| {
                        st.confirmed_height >= aa.mature_h
                            && st.owner_authored
                            && st
                                .value
                                .get("link")
                                .and_then(|l| l.get("origin"))
                                .and_then(|v| v.as_str())
                                == Some(origin_id.as_str())
                            && canonical_eq(&st.owner_policy, b2_op)
                    }) {
                        active_binding = aa.binding.clone();
                        active_binding_id = aa.binding_id.clone();
                        _active_binding_anchor_h = act_step.confirmed_height;
                        _active_binding_is_voluntary = true;
                        effective_owner_policy = res.owner_policy.clone();
                        awaiting_act = None;
                        if rebind_outcome == "awaiting_activation" {
                            rebind_outcome = "promoted".to_string();
                        }
                        schedule_lineage_heights(
                            b2_name,
                            b2_reg,
                            act_step.confirmed_height,
                            &mut scheduled_heights,
                        );
                    }
                }
            }
        }

        // ---- PHASE 2: Mature pending 0x0c and pending 0x13 ----
        if let Some(ref p0c) = pending_0x0c.clone() {
            if h == p0c.deadline {
                match &p0c.binding {
                    Some(b_new) => {
                        if !is_autonomous {
                            childhood_owner_policies.push(active_binding["owner_policy"].clone());
                        }
                        active_binding = b_new.clone();
                        active_binding_id = p0c.commitment_hex.clone();
                        _active_binding_anchor_h = p0c.h_rec;
                        _active_binding_is_voluntary = false;
                        effective_owner_policy = b_new["owner_policy"].clone();
                        pending_0x0c = None;
                        awaiting_act = None;
                        unknown_rebind_stalled = None;
                        recovery_outcome = "promoted".to_string();

                        // If currently ward, check if this 0x0c promotes into State 4 (or awaits self-update)
                        if !is_autonomous {
                            promoted_0x0c_awaiting_self_update =
                                Some((b_new.clone(), p0c.commitment_hex.clone(), h));
                            // Schedule self-update heights on new binding lineage
                            if let Some(lin) = find_lineage_for_reg(
                                chain,
                                b_new["name"].as_str().unwrap_or(""),
                                &b_new["registration"],
                            ) {
                                if let Some(upds) = lin.get("updates").and_then(|v| v.as_array()) {
                                    for u in upds {
                                        if let Some(ch) =
                                            u.get("confirmed_height").and_then(|v| v.as_u64())
                                        {
                                            if ch >= h && ch <= eval_h {
                                                scheduled_heights.insert(ch);
                                            }
                                        }
                                    }
                                }
                            }
                            scheduled_heights.insert(h); // re-check Phase 1 if self-update already exists <= h
                        } else {
                            schedule_lineage_heights(
                                b_new["name"].as_str().unwrap_or(""),
                                &b_new["registration"],
                                h,
                                &mut scheduled_heights,
                            );
                        }
                    }
                    None => {
                        // Withheld preimage matured without 0x10 cancel -> ORIGIN_STATUS_INCOMPLETE!
                        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                    }
                }
            }
        }

        if let Some(ref p13) = pending_0x13.clone() {
            if h == p13.deadline {
                // Check active_binding (B_1) wasn't truncated/errored strictly before deadline (which could hide a 0x10 cancel!)
                if let Some(lin_b1) = find_lineage_for_reg(
                    chain,
                    active_binding["name"].as_str().unwrap_or(""),
                    &active_binding["registration"],
                ) {
                    let b1_feh = lin_b1.get("first_error_height").and_then(|v| v.as_u64());
                    let b1_trunc = lin_b1
                        .get("history_truncated")
                        .and_then(|v| v.as_bool())
                        == Some(true);
                    if b1_feh.map(|f| f < p13.deadline).unwrap_or(b1_trunc) {
                        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                    }
                }
                match &p13.binding {
                    Some(b2) => {
                        let inv = eval_b2_invariance(b2, p13.offer_h, p13.deadline, true)?;
                        if inv {
                            // Promote to awaiting_activation!
                            let b2_id = p13.commitment_hex.clone();
                            awaiting_act = Some(AwaitingActivation {
                                binding: b2.clone(),
                                binding_id: b2_id,
                                mature_h: p13.deadline,
                                offer_h: p13.offer_h,
                            });
                            pending_0x13 = None;
                            rebind_outcome = "awaiting_activation".to_string();
                            // Immediately check if Step 3 activation occurred at exact maturity h == p13.deadline!
                            let b2_name = b2["name"].as_str().unwrap_or("");
                            let b2_reg = &b2["registration"];
                            let b2_op = &b2["owner_policy"];
                            let empty_roles = HashMap::new();
                            let empty_keys = Vec::new();
                            let act_r_opts = ResolveNameOpts {
                                expected_registration: Some(b2_reg),
                                expected_owner_policy: None,
                                at_height: Some(h),
                                recent_block_height: None,
                                require_writer: false,
                                require_history: false,
                                allow_unresolved_0x13: true,
                                disclosed_role_policies: &empty_roles,
                                disclosed_bip340_keys: &empty_keys,
                            };
                            let mut activated_now = false;
                            if let Ok(res) = resolve_name(b2_name, chain, cfg, &act_r_opts) {
                                if let Some(act_step) = res.history.iter().find(|st| {
                                    st.confirmed_height == h
                                        && st.owner_authored
                                        && st
                                            .value
                                            .get("link")
                                            .and_then(|l| l.get("origin"))
                                            .and_then(|v| v.as_str())
                                            == Some(origin_id.as_str())
                                        && canonical_eq(&st.owner_policy, b2_op)
                                }) {
                                    active_binding = b2.clone();
                                    active_binding_id = p13.commitment_hex.clone();
                                    _active_binding_anchor_h = act_step.confirmed_height;
                                    _active_binding_is_voluntary = true;
                                    effective_owner_policy = res.owner_policy.clone();
                                    awaiting_act = None;
                                    rebind_outcome = "promoted".to_string();
                                    activated_now = true;
                                    schedule_lineage_heights(
                                        b2_name,
                                        b2_reg,
                                        act_step.confirmed_height,
                                        &mut scheduled_heights,
                                    );
                                }
                            }
                            if !activated_now {
                                // Schedule Step 3 activation & forbidden-0x13 heights on B_2 (> deadline)
                                if let Some(lin) = find_lineage_for_reg(chain, b2_name, b2_reg) {
                                    if let Some(upds) =
                                        lin.get("updates").and_then(|v| v.as_array())
                                    {
                                        for u in upds {
                                            if let Some(ch) =
                                                u.get("confirmed_height").and_then(|v| v.as_u64())
                                            {
                                                if ch > p13.deadline && ch <= eval_h {
                                                    scheduled_heights.insert(ch);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            // Conclusively violated during (h_13, deadline] -> abort cleanly back to B_1
                            pending_0x13 = None;
                            rebind_outcome = "aborted_b2_invalid".to_string();
                        }
                    }
                    None => {
                        // Unknown preimage reached deadline -> unknown_rebind_stalled!
                        unknown_rebind_stalled = Some(p13.commitment_hex.clone());
                        pending_0x13 = None;
                        rebind_outcome = "unknown_stalled".to_string();
                    }
                }
            }
        }

        // ---- PHASE 3: Apply 0x0c intercept & 0x10 cancellations on previously opened pending transitions (h < deadline) ----
        if let Some(ref p0c) = pending_0x0c.clone() {
            if h >= p0c.h_rec && h < p0c.deadline {
                if let Some((c_h, c_bt)) = find_0x10_cancel_on_lineage(
                    chain,
                    cfg,
                    active_binding["name"].as_str().unwrap_or(""),
                    &active_binding["registration"],
                    &p0c.commitment_hex,
                    p0c.h_rec,
                    p0c.deadline,
                    h,
                    None,
                ) {
                    if c_h == h
                        && !is_locked_out_at(c_h, c_bt, is_autonomous, emancipated_at_height)
                    {
                        cancelled_binding_ids.insert(p0c.commitment_hex.clone());
                        pending_0x0c = None;
                        recovery_outcome = "cancelled_restored".to_string();
                    }
                }
            }
        }
        if let Some(ref p13) = pending_0x13.clone() {
            if h >= p13.h_13 && h < p13.deadline {
                // Cancel on B_1 (under b1_eff_pol) OR B_2 (under B_2.owner_policy)
                let c1 = find_0x10_cancel_on_lineage(
                    chain,
                    cfg,
                    active_binding["name"].as_str().unwrap_or(""),
                    &active_binding["registration"],
                    &p13.commitment_hex,
                    p13.h_13,
                    p13.deadline,
                    h,
                    Some(&p13.b1_eff_pol),
                );
                let c2 = p13.binding.as_ref().and_then(|b2| {
                    find_0x10_cancel_on_lineage(
                        chain,
                        cfg,
                        b2["name"].as_str().unwrap_or(""),
                        &b2["registration"],
                        &p13.commitment_hex,
                        p13.h_13,
                        p13.deadline,
                        h,
                        Some(&b2["owner_policy"]),
                    )
                });
                if c1.map(|(ch, _)| ch == h).unwrap_or(false)
                    || c2.map(|(ch, _)| ch == h).unwrap_or(false)
                {
                    cancelled_binding_ids.insert(p13.commitment_hex.clone());
                    pending_0x13 = None;
                    rebind_outcome = "cancelled_restored".to_string();
                }
            }
        }

        // ---- PHASE 4: Apply new proposals — 0x0c STRICTLY BEFORE 0x13! ----
        // 4A. Check recovery_seal spend at height h
        if let Some(ref rs) = cur_rec_seal.clone() {
            if let Some(Some(ev)) = rec_spends_by_seal.get(rs).cloned() {
                if ev.height == h {
                    let sp_tx = &chain["txs"][&ev.spend_txid];
                    let frame_opt = require_tx_slnk_action(sp_tx, 0x0c).ok();
                    let Some(exp_spk) = expected_rec_spk.as_ref() else {
                        recovery_burned = true;
                        recovery_outcome = "burned".to_string();
                        cur_rec_seal = None;
                        continue;
                    };

                    // Profile W check on recovery_seal spend if inputs are provided (d14-b10!)
                    if sp_tx.get("inputs").is_some() {
                        let mut rec_exempt = HashSet::new();
                        rec_exempt.insert((rs.0.clone(), rs.1));
                        if verify_witness_profile_w(sp_tx, chain, h, &rec_exempt).is_err() {
                            recovery_burned = true;
                            recovery_outcome = "burned".to_string();
                            cur_rec_seal = None;
                            continue;
                        }
                    }

                    // Discover continuation output matching both_of_2(disposer, arbiter)
                    let mut cont_vouts: Vec<u64> = Vec::new();
                    if let Some(outs) = sp_tx.get("outputs").and_then(|v| v.as_object()) {
                        for (vo_s, ov) in outs {
                            if ov.get("script_pubkey_hex").and_then(|v| v.as_str())
                                == Some(hex::encode(exp_spk).as_str())
                            {
                                if let Ok(vo) = vo_s.parse::<u64>() {
                                    cont_vouts.push(vo);
                                }
                            }
                        }
                    }

                    let Some(f0c) = frame_opt else {
                        // Confirmed malformed spend of recovery_seal -> recovery_burned!
                        recovery_burned = true;
                        recovery_outcome = "burned".to_string();
                        cur_rec_seal = None;
                        continue;
                    };
                    let cid_hex = hex::encode(f0c.commitment);

                    if let Some(cand) = rec_candidates.get(&cid_hex).cloned() {
                        // Verify preimage validity (may supersede active_binding, awaiting_act, or unknown_rebind_stalled)
                        let expected_seq_active = active_binding["seq"].as_u64().unwrap_or(1) + 1;
                        let cand_seq = cand.get("seq").and_then(|v| v.as_u64());
                        let cand_sup = cand.get("supersedes_binding_id").and_then(|v| v.as_str());
                        let valid_sup_and_seq =
                            (cand_seq == Some(expected_seq_active)
                                && (cand_sup == Some(active_binding_id.as_str())
                                    || (unknown_rebind_stalled.is_some()
                                        && cand_sup == unknown_rebind_stalled.as_deref())))
                            || awaiting_act
                                .as_ref()
                                .map(|aa| {
                                    cand_seq == Some(aa.binding["seq"].as_u64().unwrap_or(1) + 1)
                                        && cand_sup == Some(aa.binding_id.as_str())
                                })
                                .unwrap_or(false);
                        let next_vo = cand.get("next_recovery_vout").and_then(|v| v.as_u64());
                        let next_pol_ok = cand
                            .get("next_recovery_policy")
                            .and_then(|np| compile_script_policy(np).ok())
                            .map(|c| c.script_pubkey == *exp_spk)
                            .unwrap_or(false);
                        let cont_ok = next_vo
                            .map(|vo| cont_vouts.contains(&vo))
                            .unwrap_or(false);

                        if cand.get("binding_mode").and_then(|v| v.as_str()) != Some("recovery")
                            || cand.get("origin_id").and_then(|v| v.as_str())
                                != Some(origin_id.as_str())
                            || !valid_sup_and_seq
                            || !next_pol_ok
                            || !cont_ok
                        {
                            recovery_burned = true;
                            recovery_outcome = "burned".to_string();
                            cur_rec_seal = None;
                        } else {
                            // Verify mandatory complete target lineage! Conclusive invalidity burns recovery!
                            match verify_binding_target_lineage(
                                &cand,
                                &origin_id,
                                h,
                                false,
                                None,
                                chain,
                                cfg,
                            ) {
                                Ok(_) => {
                                    // Advance recovery_seal continuation
                                    let next_seal = (ev.spend_txid.clone(), next_vo.unwrap());
                                    cur_rec_seal = Some(next_seal.clone());
                                    // Pre-schedule next spend on next_seal if any
                                    if let Some((nsp_tx, nsp_h_opt)) = inspect_rec_seal(&next_seal)? {
                                        match nsp_h_opt {
                                            Some(nh) if nh <= eval_h => {
                                                scheduled_heights.insert(nh);
                                                rec_spends_by_seal.insert(
                                                    next_seal.clone(),
                                                    Some(RecoverySpendEvent {
                                                        seal_txid: next_seal.0,
                                                        seal_vout: next_seal.1,
                                                        spend_txid: nsp_tx,
                                                        height: nh,
                                                    }),
                                                );
                                            }
                                            None => return Err("ORIGIN_STATUS_INCOMPLETE".to_string()),
                                            _ => {}
                                        }
                                    }
                                    // 0x0c intercepts pending 0x13, awaiting_act, or unknown_rebind_stalled cleanly!
                                    if pending_0x13.is_some() {
                                        rebind_outcome = "intercepted_by_0x0c".to_string();
                                    }
                                    pending_0x13 = None;
                                    awaiting_act = None;
                                    unknown_rebind_stalled = None;
                                    let deadline = h + nr_delay;
                                    pending_0x0c = Some(Pending0x0c {
                                        binding: Some(cand),
                                        commitment_hex: cid_hex,
                                        h_rec: h,
                                        deadline,
                                        supersedes_id: active_binding_id.clone(),
                                    });
                                    recovery_outcome = "pending".to_string();
                                    if deadline <= eval_h {
                                        scheduled_heights.insert(deadline);
                                    }
                                }
                                Err(e) if e == "ORIGIN_STATUS_INCOMPLETE" => return Err(e),
                                Err(_) => {
                                    // Conclusive target lineage invalidity on 0x0c candidate burns recovery!
                                    recovery_burned = true;
                                    recovery_outcome = "burned".to_string();
                                    cur_rec_seal = None;
                                }
                            }
                        }
                    } else {
                        // Withheld preimage for 0x0c!
                        if cont_vouts.is_empty() {
                            recovery_burned = true;
                            recovery_outcome = "burned".to_string();
                            cur_rec_seal = None;
                        } else {
                            // Preserve unique continuation seal if exact 1 match
                            if cont_vouts.len() == 1 {
                                let next_seal = (ev.spend_txid.clone(), cont_vouts[0]);
                                cur_rec_seal = Some(next_seal.clone());
                                if let Some((nsp_tx, nsp_h_opt)) = inspect_rec_seal(&next_seal)? {
                                    match nsp_h_opt {
                                        Some(nh) if nh <= eval_h => {
                                            scheduled_heights.insert(nh);
                                            rec_spends_by_seal.insert(
                                                next_seal.clone(),
                                                Some(RecoverySpendEvent {
                                                    seal_txid: next_seal.0,
                                                    seal_vout: next_seal.1,
                                                    spend_txid: nsp_tx,
                                                    height: nh,
                                                }),
                                            );
                                        }
                                        None => return Err("ORIGIN_STATUS_INCOMPLETE".to_string()),
                                        _ => {}
                                    }
                                }
                            } else {
                                cur_rec_seal = None;
                            }
                            if pending_0x13.is_some() {
                                rebind_outcome = "intercepted_by_0x0c".to_string();
                            }
                            pending_0x13 = None;
                            awaiting_act = None;
                            unknown_rebind_stalled = None;
                            let deadline = h + nr_delay;
                            pending_0x0c = Some(Pending0x0c {
                                binding: None,
                                commitment_hex: cid_hex,
                                h_rec: h,
                                deadline,
                                supersedes_id: active_binding_id.clone(),
                            });
                            recovery_outcome = "pending".to_string();
                            if deadline <= eval_h {
                                scheduled_heights.insert(deadline);
                            }
                        }
                    }
                }
            }
        }

        // 4B. Check voluntary 0x13 proposals on active_binding (or awaiting_act binding) at height h
        if is_autonomous {
            // If awaiting_act is active, forbid any 0x13 on awaiting_act.binding too (marking rejected)!
            if let Some(ref aa) = awaiting_act {
                let aa_name = aa.binding["name"].as_str().unwrap_or("");
                let aa_reg = &aa.binding["registration"];
                if let Some(lin_aa) = find_lineage_for_reg(chain, aa_name, aa_reg) {
                    if let Some(upds) = lin_aa.get("updates").and_then(|v| v.as_array()) {
                        for u in upds {
                            if u.get("confirmed_height").and_then(|v| v.as_u64()) == Some(h) {
                                let utx = u.get("txid").and_then(|v| v.as_str()).unwrap_or("");
                                if !processed_0x13_txids.contains(utx) {
                                    if let Ok(Some(OpReturnDecoded::Frame(f))) =
                                        extract_tx_slnk_frame(u)
                                    {
                                        if !f.advisory && f.action == 0x13 {
                                            processed_0x13_txids.insert(utx.to_string());
                                            rejected_binding_ids.insert(hex::encode(f.commitment));
                                            rebind_outcome = "rejected".to_string();
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let b1_name = active_binding["name"].as_str().unwrap_or("");
            let b1_reg = &active_binding["registration"];
            // First check raw updates on active_binding at exact height h (respecting first_error_height boundary!)
            let mut raw_version_by_tx: HashMap<String, u64> = HashMap::new();
            let mut raw_0x13_at_h: Vec<(String, String)> = Vec::new();
            if let Some(lin_b1) = find_lineage_for_reg(chain, b1_name, b1_reg) {
                let b1_feh = lin_b1.get("first_error_height").and_then(|v| v.as_u64());
                let b1_trunc = lin_b1
                    .get("history_truncated")
                    .and_then(|v| v.as_bool())
                    == Some(true);
                if b1_feh.map(|f| h >= f).unwrap_or(b1_trunc) {
                    return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                }
                if let Some(upds) = lin_b1.get("updates").and_then(|v| v.as_array()) {
                    for u in upds {
                        if u.get("confirmed_height").and_then(|v| v.as_u64()) == Some(h) {
                            let fr = extract_tx_slnk_frame(u)?;
                            let utx = u.get("txid").and_then(|v| v.as_str()).unwrap_or("");
                            if let Some(ver) = u.get("version").and_then(|v| v.as_u64()) {
                                raw_version_by_tx.insert(utx.to_string(), ver);
                            }
                            if let Some(OpReturnDecoded::Frame(f)) = fr {
                                if !f.advisory && f.action == 0x13 {
                                    raw_0x13_at_h.push((utx.to_string(), hex::encode(f.commitment)));
                                }
                            }
                        }
                    }
                }
            }

            let empty_roles = HashMap::new();
            let empty_keys = Vec::new();
            let r_opts = ResolveNameOpts {
                expected_registration: Some(b1_reg),
                expected_owner_policy: None,
                at_height: Some(h),
                recent_block_height: None,
                require_writer: false,
                require_history: false,
                allow_unresolved_0x13: true,
                disclosed_role_policies: &empty_roles,
                disclosed_bip340_keys: &empty_keys,
            };
            let b1_res_opt = resolve_name(b1_name, chain, cfg, &r_opts).ok();
            if b1_res_opt.is_none() {
                for (utx, cid_13) in &raw_0x13_at_h {
                    if !processed_0x13_txids.contains(utx) {
                        processed_0x13_txids.insert(utx.clone());
                        rejected_binding_ids.insert(cid_13.clone());
                        rebind_outcome = "rejected".to_string();
                    }
                }
            }
            if let Some(b1_res) = b1_res_opt {
                for (idx, st) in b1_res.history.iter().enumerate() {
                    if st.confirmed_height != h
                        || !st.owner_authored
                        || processed_0x13_txids.contains(&st.txid)
                    {
                        continue;
                    }
                    let Some(OpReturnDecoded::Frame(ref f13)) = st.slnk_frame else {
                        continue;
                    };
                    if f13.advisory || f13.action != 0x13 {
                        continue;
                    }
                    processed_0x13_txids.insert(st.txid.clone());
                    let cid_13 = hex::encode(f13.commitment);

                    // If pending_0x0c or awaiting_act is active (e.g. same-block 0x0c won in Phase 4A) -> reject 0x13 without burning!
                    if pending_0x0c.is_some() || awaiting_act.is_some() {
                        rejected_binding_ids.insert(cid_13);
                        rebind_outcome = "rejected".to_string();
                        continue;
                    }

                    // If unknown_preimage is already pending and a SECOND 0x13 arrives -> unknown_rebind_stalled!
                    if let Some(ref p13) = pending_0x13 {
                        if p13.binding.is_none() {
                            unknown_rebind_stalled = Some(p13.commitment_hex.clone());
                            pending_0x13 = None;
                            rebind_outcome = "unknown_stalled".to_string();
                            break;
                        }
                        rejected_binding_ids.insert(cid_13);
                        rebind_outcome = "rejected".to_string();
                        continue;
                    }
                    if unknown_rebind_stalled.is_some() {
                        break;
                    }

                    // Check T_rebind nVersion == 0x7100 (if specified on update or tx)
                    let rebind_ver_opt = raw_version_by_tx.get(&st.txid).copied().or_else(|| {
                        chain
                            .get("txs")
                            .and_then(|m| m.get(&st.txid))
                            .and_then(|tx| tx.get("version"))
                            .and_then(|v| v.as_u64())
                    });
                    if let Some(ver) = rebind_ver_opt {
                        if ver != 0x7100 {
                            rejected_binding_ids.insert(cid_13);
                            rebind_outcome = "rejected".to_string();
                            continue;
                        }
                    }

                    // Determine eff_pol_1 immediately prior to T_rebind
                    let eff_pol_1 = if idx > 0 {
                        b1_res.history[idx - 1].owner_policy.clone()
                    } else {
                        st.owner_policy.clone()
                    };

                    if let Some(b2) = vol_candidates.get(&cid_13).cloned() {
                        // Validate voluntary rebind preconditions (SPEC-04 §6.1)
                        let expected_seq = active_binding["seq"].as_u64().unwrap_or(1) + 1;
                        let d_13 = b2.get("delay_blocks").and_then(|v| v.as_u64()).unwrap_or(0);
                        let delay_ok = d_13 >= min_voluntary_delay
                            && d_13 <= profile.voluntary_rebind_max_delay_blocks;
                        let fields_ok = b2.get("binding_mode").and_then(|v| v.as_str())
                            == Some("voluntary")
                            && b2.get("origin_id").and_then(|v| v.as_str())
                                == Some(origin_id.as_str())
                            && b2.get("seq").and_then(|v| v.as_u64()) == Some(expected_seq)
                            && b2.get("supersedes_binding_id").and_then(|v| v.as_str())
                                == Some(active_binding_id.as_str())
                            && delay_ok;

                        // T_rebind must set value == {} and preserve eff_pol_1
                        let val_empty_ok = st.value.as_object().map(|m| m.is_empty()).unwrap_or(false)
                            && canonical_eq(&st.owner_policy, &eff_pol_1);

                        // Verify Step 1 consent_outpoint (T_offer at h_offer < h_13) & T_rebind spends consent_outpoint
                        let mut offer_h_opt: Option<u64> = None;
                        if fields_ok && val_empty_ok {
                            if let (Some(c_txid), Some(c_vout)) = (
                                b2.get("consent_outpoint")
                                    .and_then(|o| o.get("txid"))
                                    .and_then(|v| v.as_str()),
                                b2.get("consent_outpoint")
                                    .and_then(|o| o.get("vout"))
                                    .and_then(|v| v.as_u64()),
                            ) {
                                if let (Some(rebind_tx), Some(offer_tx)) = (
                                    chain.get("txs").and_then(|m| m.get(&st.txid)),
                                    chain.get("txs").and_then(|m| m.get(c_txid)),
                                ) {
                                    let offer_h = tx_confirmed_height(offer_tx, chain);
                                    let offer_ver_ok = offer_tx
                                        .get("version")
                                        .and_then(|v| v.as_u64())
                                        .map(|v| v == 0x7100)
                                        .unwrap_or(true);
                                    let w_ok = verify_witness_profile_w(
                                        rebind_tx,
                                        chain,
                                        h,
                                        &HashSet::new(),
                                    )
                                    .is_ok();
                                    let spends_consent =
                                        tx_spends_outpoint(rebind_tx, c_txid, c_vout);
                                    let consent_script_ok = check_outpoint_matches_policy(
                                        offer_tx,
                                        c_vout,
                                        &b2["owner_policy"],
                                    )
                                    .is_ok();
                                    if let Some(oh) = offer_h {
                                        if oh < h
                                            && offer_ver_ok
                                            && w_ok
                                            && spends_consent
                                            && consent_script_ok
                                        {
                                            // Check B_2 invariance across [oh, h] AT h_13 (failures here are "rejected"!)
                                            if eval_b2_invariance(&b2, oh, h, false)? {
                                                offer_h_opt = Some(oh);
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(oh) = offer_h_opt {
                            let deadline = h + d_13;
                            pending_0x13 = Some(Pending0x13 {
                                binding: Some(b2.clone()),
                                commitment_hex: cid_13,
                                h_13: h,
                                deadline,
                                offer_h: oh,
                                b1_eff_pol: eff_pol_1,
                            });
                            rebind_outcome = "pending".to_string();
                            if deadline <= eval_h {
                                scheduled_heights.insert(deadline);
                            }
                            schedule_lineage_heights(
                                b2["name"].as_str().unwrap_or(""),
                                &b2["registration"],
                                h,
                                &mut scheduled_heights,
                            );
                        } else {
                            // Invalid 0x13 preimage/precondition is deterministically rejected without recovery_burned!
                            rejected_binding_ids.insert(cid_13);
                            rebind_outcome = "rejected".to_string();
                        }
                    } else {
                        // Unknown preimage 0x13 on autonomous origin!
                        if min_voluntary_delay <= profile.voluntary_rebind_max_delay_blocks {
                            let deadline = h + min_voluntary_delay;
                            pending_0x13 = Some(Pending0x13 {
                                binding: None,
                                commitment_hex: cid_13,
                                h_13: h,
                                deadline,
                                offer_h: 0,
                                b1_eff_pol: eff_pol_1,
                            });
                            rebind_outcome = "unknown_pending".to_string();
                            if deadline <= eval_h {
                                scheduled_heights.insert(deadline);
                            }
                        } else {
                            // min_voluntary_delay > voluntary_rebind_max_delay_blocks -> rejected!
                            rejected_binding_ids.insert(cid_13);
                            rebind_outcome = "rejected".to_string();
                        }
                    }
                }
            }
        }

        // ---- PHASE 4b: Same-block 0x10 cancellations at h == h_start ----
        if let Some(ref p0c) = pending_0x0c.clone() {
            if h == p0c.h_rec && h < p0c.deadline {
                if let Some((c_h, c_bt)) = find_0x10_cancel_on_lineage(
                    chain,
                    cfg,
                    active_binding["name"].as_str().unwrap_or(""),
                    &active_binding["registration"],
                    &p0c.commitment_hex,
                    p0c.h_rec,
                    p0c.deadline,
                    h,
                    None,
                ) {
                    if c_h == h
                        && !is_locked_out_at(c_h, c_bt, is_autonomous, emancipated_at_height)
                    {
                        cancelled_binding_ids.insert(p0c.commitment_hex.clone());
                        pending_0x0c = None;
                        recovery_outcome = "cancelled_restored".to_string();
                    }
                }
            }
        }
        if let Some(ref p13) = pending_0x13.clone() {
            if h == p13.h_13 && h < p13.deadline {
                let c1 = find_0x10_cancel_on_lineage(
                    chain,
                    cfg,
                    active_binding["name"].as_str().unwrap_or(""),
                    &active_binding["registration"],
                    &p13.commitment_hex,
                    p13.h_13,
                    p13.deadline,
                    h,
                    Some(&p13.b1_eff_pol),
                );
                let c2 = p13.binding.as_ref().and_then(|b2| {
                    find_0x10_cancel_on_lineage(
                        chain,
                        cfg,
                        b2["name"].as_str().unwrap_or(""),
                        &b2["registration"],
                        &p13.commitment_hex,
                        p13.h_13,
                        p13.deadline,
                        h,
                        Some(&b2["owner_policy"]),
                    )
                });
                if c1.map(|(ch, _)| ch == h).unwrap_or(false)
                    || c2.map(|(ch, _)| ch == h).unwrap_or(false)
                {
                    cancelled_binding_ids.insert(p13.commitment_hex.clone());
                    pending_0x13 = None;
                    rebind_outcome = "cancelled_restored".to_string();
                }
            }
        }
    }

    // Post-loop termination checks (decoupled from automaton step budget!)
    if unknown_rebind_stalled.is_some() {
        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
    }
    if let Some(ref p13) = pending_0x13 {
        if p13.binding.is_none() {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
        return Err("RECOVERY_FORBIDDEN".to_string());
    }
    if let Some(ref p0c) = pending_0x0c {
        if p0c.binding.is_none() {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
        return Err("RECOVERY_FORBIDDEN".to_string());
    }
    if awaiting_act.is_some() {
        return Err("ORIGIN_BINDING_INVALID".to_string());
    }

    // Resolve active_binding at eval_h to get latest writer-verified owner_policy (and verify post-Step-3 B_2 validity!)
    let active_name = active_binding["name"].as_str().unwrap_or("").to_string();
    let active_reg = active_binding["registration"].clone();
    {
        let empty_roles = HashMap::new();
        let empty_keys = Vec::new();
        let r_opts = ResolveNameOpts {
            expected_registration: Some(&active_reg),
            expected_owner_policy: None,
            at_height: Some(eval_h),
            recent_block_height: None,
            require_writer: _active_binding_is_voluntary,
            require_history: _active_binding_is_voluntary,
            allow_unresolved_0x13: true,
            disclosed_role_policies: &empty_roles,
            disclosed_bip340_keys: &empty_keys,
        };
        match resolve_name(&active_name, chain, cfg, &r_opts) {
            Ok(res) => {
                if _active_binding_is_voluntary {
                    // Check not expired at eval_h & still carries link.origin == origin_id & writer_verified
                    if let Some(last_st) = res.history.last() {
                        if eval_h.saturating_sub(last_st.confirmed_height)
                            >= profile.name_expiry_blocks
                        {
                            return Err("ORIGIN_BINDING_INVALID".to_string());
                        }
                    }
                    let cur_orig = res
                        .value
                        .get("link")
                        .and_then(|l| l.get("origin"))
                        .and_then(|v| v.as_str());
                    if !res.writer_verified || cur_orig != Some(origin_id.as_str()) {
                        return Err("ORIGIN_BINDING_INVALID".to_string());
                    }
                }
                if is_autonomous && res.writer_verified {
                    effective_owner_policy = res.owner_policy;
                }
            }
            Err(e) if _active_binding_is_voluntary => {
                if e == "NAME_HISTORY_UNAVAILABLE" {
                    return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                }
                return Err("ORIGIN_BINDING_INVALID".to_string());
            }
            Err(_) => {}
        }
    }

    // Check assert_binding_id BEFORE State 3 GUARDIAN_TRANSFER_PENDING!
    if let Some(ref abid) = opts.assert_binding_id {
        if abid != &active_binding_id {
            if cancelled_binding_ids.contains(abid)
                || rejected_binding_ids.contains(abid)
                || recovery_burned
                || rec_candidates.contains_key(abid)
            {
                return Err("RECOVERY_FORBIDDEN".to_string());
            }
            return Err("ORIGIN_BINDING_INVALID".to_string());
        }
    }

    // Check optional card consistency (SL-ORIG-002 item 2)
    if let Some(card) = origin_bundle.get("card") {
        if !card.is_object() {
            return Err("ORIGIN_UNVERIFIED".to_string());
        }
        verify_wire_object(
            card,
            Some("seallink-card/1"),
            &cfg.enabled_modules,
            &cfg.allowed_fido2_origins,
        )?;
        if card["kind"].as_str() != Some(origin_class.as_str())
            || card["name"].as_str() != Some(active_name.as_str())
        {
            return Err("ORIGIN_UNVERIFIED".to_string());
        }
    }

    // 6. Ward Majority Boundary & State 3 (GUARDIAN_TRANSFER_PENDING) vs State 4 (autonomous)
    if !is_autonomous && !opts.historical_existence_only {
        // Check capacity/1 trigger -> State 3 (GUARDIAN_TRANSFER_PENDING)
        if capacity_rec.is_some() {
            return Err("GUARDIAN_TRANSFER_PENDING".to_string());
        }
        // Check calendar majority boundary T (SL-ORIG-010)
        if let Some(maj_t) = opened_majority_unix {
            let (t_low, t_high) = if let Some(at_t) = opts.at_time {
                (at_t, at_t)
            } else if let Some(arr) = chain
                .get("credible_utc_interval")
                .and_then(|v| v.as_array())
            {
                if arr.len() == 2 {
                    match (arr[0].as_u64(), arr[1].as_u64()) {
                        (Some(lo), Some(hi)) if lo <= hi => (lo, hi),
                        _ => return Err("GUARDIAN_TIME_BOUNDARY".to_string()),
                    }
                } else {
                    return Err("GUARDIAN_TIME_BOUNDARY".to_string());
                }
            } else if !profile.is_regtest {
                return Err("GUARDIAN_TIME_BOUNDARY".to_string());
            } else {
                (eval_now, eval_now)
            };

            if t_low >= maj_t {
                return Err("GUARDIAN_TRANSFER_PENDING".to_string());
            }
            if t_high >= maj_t {
                return Err("GUARDIAN_TIME_BOUNDARY".to_string());
            }
            // Mandatory MTP auxiliary necessary constraint (SL-ORIG-010)!
            let Some(mtp) = chain.get("tip_median_time_past").and_then(|v| v.as_u64()) else {
                return Err("GUARDIAN_TIME_BOUNDARY".to_string());
            };
            if mtp >= maj_t {
                return Err("GUARDIAN_TIME_BOUNDARY".to_string());
            }
        }
    }

    if !is_autonomous && opts.forbid_ward {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
    }

    // 7. Walk 0x0f Roster Spine and Per-Slot State Machines (if ward!)
    let active_roster = if !is_autonomous && has_guardian_policy {
        Some(walk_guardian_roster_and_slots(
            origin_bundle,
            opayload,
            &origin_id,
            opened_majority_unix,
            eval_h,
            eval_now,
            chain,
            cfg,
            opts.at_height.is_none(),
            journal.as_deref_mut(),
        )?)
    } else {
        None
    };

    let capacity = if is_autonomous {
        "autonomous".to_string()
    } else {
        "ward".to_string()
    };

    Ok(OriginStatusResult {
        origin_id,
        h_origin,
        origin_class,
        capacity,
        active_binding,
        active_binding_id,
        effective_owner_policy,
        active_name,
        active_registration: active_reg,
        opened_majority_unix,
        active_roster,
        recovery_burned,
        recovery_outcome,
        rebind_outcome,
    })
}

/// Walk the `0x0f` roster spine (`<= 256` transitions) and per-slot state machines (`0x12`, `0x0d`, `0x0e`, halts/burns).
fn walk_guardian_roster_and_slots(
    origin_bundle: &Value,
    opayload: &Value,
    origin_id: &str,
    opened_majority_unix: Option<u64>,
    eval_h: u64,
    eval_now: u64,
    chain: &Value,
    cfg: &VerifierConfig,
    is_live: bool,
    mut journal: Option<&mut FencedJournal>,
) -> Result<ActiveRosterState, String> {
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let eff_depth = cfg.operator_min_depth.max(1);
    let gp0 = &opayload["guardian_policy"];
    let min_delay = gp0["appointment_delay_blocks"].as_u64().unwrap_or(1);
    let issuer_pin = &opayload["issuer"];
    let cap_auth_pin = opayload.get("capacity_authority").unwrap_or(issuer_pin);

    let is_authorized_gov_issuer = |pin: &Value| -> bool {
        name_pin_eq(pin, issuer_pin) || name_pin_eq(pin, cap_auth_pin)
    };

    // Index roster_records[] by content_addr
    let mut roster_by_ca: HashMap<String, Value> = HashMap::new();
    if let Some(arr) = origin_bundle
        .get("roster_records")
        .and_then(|v| v.as_array())
    {
        for r in arr {
            if verify_wire_object(
                r,
                Some("seallink-guardian-roster/1"),
                &cfg.enabled_modules,
                &cfg.allowed_fido2_origins,
            )
            .is_ok()
            {
                if let Ok(ca) = content_addr(r) {
                    roster_by_ca.insert(ca, r.clone());
                }
            }
        }
    }

    // Index guardian_records[] by content_addr AND by object_id
    let mut g_by_ca: HashMap<String, Value> = HashMap::new();
    let mut g_by_id: HashMap<String, Value> = HashMap::new();
    if let Some(arr) = origin_bundle
        .get("guardian_records")
        .and_then(|v| v.as_array())
    {
        for g in arr {
            if verify_wire_object(
                g,
                Some("seallink-guardian/1"),
                &cfg.enabled_modules,
                &cfg.allowed_fido2_origins,
            )
            .is_ok()
            {
                if let Ok(ca) = content_addr(g) {
                    g_by_ca.insert(ca, g.clone());
                }
                if let Ok(gid) = object_id(g) {
                    g_by_id.insert(gid, g.clone());
                }
            }
        }
    }

    // Index guardian_assents[] by target_id
    let mut assents_by_gid: HashMap<String, Vec<Value>> = HashMap::new();
    if let Some(arr) = origin_bundle
        .get("guardian_assents")
        .and_then(|v| v.as_array())
    {
        for a in arr {
            if verify_wire_object(
                a,
                Some("seallink-assent/1"),
                &cfg.enabled_modules,
                &cfg.allowed_fido2_origins,
            )
            .is_ok()
            {
                if let Some(tid) = a["payload"].get("target_id").and_then(|v| v.as_str()) {
                    assents_by_gid
                        .entry(tid.to_string())
                        .or_default()
                        .push(a.clone());
                }
            }
        }
    }

    let init_disclosures = origin_bundle
        .get("initial_guardian_disclosures")
        .and_then(|v| v.as_object());

    // Helper: trace a single slot up to `trace_until_h`
    let trace_slot = |mut st: SlotState,
                          roster_rev: u64,
                          roster_eff_h: u64,
                          disposer_pk: &Value,
                          arbiter_pk: &Value,
                          challenger_pk: &Value,
                          eff_delay: u64,
                          init_commit: Option<&str>,
                          trace_until_h: u64,
                          allow_mempool_halt: bool,
                          journal_opt: &mut Option<&mut FencedJournal>|
     -> Result<SlotState, String> {
        let both_pol = canonical_both_of_2(disposer_pk, arbiter_pk).map_err(|e| e.to_string())?;
        let both_spk_hex = hex::encode(
            compile_script_policy(&both_pol)
                .map_err(|e| e.to_string())?
                .script_pubkey,
        );

        for walk_step in 0..=256usize {
            let Some(cur_tx) = chain.get("txs").and_then(|m| m.get(&st.outpoint.0)) else {
                break;
            };
            let Some(cur_out) = cur_tx
                .get("outputs")
                .and_then(|o| o.get(&st.outpoint.1.to_string()))
            else {
                break;
            };
            let spent_by = cur_out.get("spent_by_txid").and_then(|v| v.as_str());
            let absent = cur_out
                .get("absent_from_utxo")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if spent_by.is_none() && !absent {
                break;
            }
            if walk_step == 256 {
                return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
            }

            // If active and spent (mempool or block) or absent_from_utxo
            if st.state == "active" {
                let Some(sp_txid) = spent_by else {
                    // absent_from_utxo -> contested_burned + durable closure
                    if allow_mempool_halt {
                        if let Some(j) = journal_opt.as_deref_mut() {
                            let subj = json!({
                                "subject_kind": "guardian_slot",
                                "origin_id": origin_id,
                                "slot": st.slot,
                                "outpoint": {"txid": st.outpoint.0, "vout": st.outpoint.1},
                            });
                            let _ = j.record_closure(subj, "SEAL_SPENT", eval_now, Some(tip_h), None);
                        }
                    }
                    st.state = "contested_burned".to_string();
                    st.guardian_pin = None;
                    st.guardian_record = None;
                    st.guardian_id = None;
                    st.active_term = None;
                    break;
                };
                let Some(sp_tx) = chain.get("txs").and_then(|m| m.get(sp_txid)) else {
                    st.state = "contested_burned".to_string();
                    break;
                };
                let sp_h_opt = tx_confirmed_height(sp_tx, chain);
                if let Some(sp_h) = sp_h_opt {
                    if sp_h > trace_until_h {
                        break;
                    }
                    // Confirmed spend of active seal: does vout 0 recreate both_of_2(disposer, arbiter)?
                    let v0_spk = sp_tx
                        .get("outputs")
                        .and_then(|o| o.get("0"))
                        .and_then(|o| o.get("script_pubkey_hex"))
                        .and_then(|v| v.as_str());
                    if v0_spk == Some(both_spk_hex.as_str()) {
                        // Clean halt active -> vacant WITHOUT writing contested_burned closure (SPEC-04 §3.4 item 4)!
                        st.state = "vacant".to_string();
                        st.outpoint = (sp_txid.to_string(), 0);
                        st.guardian_pin = None;
                        st.guardian_record = None;
                        st.guardian_id = None;
                        st.active_term = None;
                        continue;
                    } else {
                        // Slot burn -> contested_burned + durable closure!
                        if allow_mempool_halt {
                            if let Some(j) = journal_opt.as_deref_mut() {
                                let subj = json!({
                                    "subject_kind": "guardian_slot",
                                    "origin_id": origin_id,
                                    "slot": st.slot,
                                    "outpoint": {"txid": st.outpoint.0, "vout": st.outpoint.1},
                                });
                                let _ = j.record_closure(
                                    subj,
                                    "SEAL_SPENT",
                                    eval_now,
                                    Some(sp_h),
                                    Some(sp_txid),
                                );
                            }
                        }
                        st.state = "contested_burned".to_string();
                        st.guardian_pin = None;
                        st.guardian_record = None;
                        st.guardian_id = None;
                        st.active_term = None;
                        break;
                    }
                } else if tx_is_in_mempool(sp_tx) && allow_mempool_halt {
                    // Mempool halt immediately ends guardian authority & records closure!
                    if let Some(j) = journal_opt.as_deref_mut() {
                        let subj = json!({
                            "subject_kind": "guardian_slot",
                            "origin_id": origin_id,
                            "slot": st.slot,
                            "outpoint": {"txid": st.outpoint.0, "vout": st.outpoint.1},
                        });
                        let _ = j.record_closure(
                            subj,
                            "SEAL_SPENT",
                            eval_now,
                            Some(tip_h),
                            Some(sp_txid),
                        );
                    }
                    st.state = "vacant".to_string();
                    st.guardian_pin = None;
                    st.guardian_record = None;
                    st.guardian_id = None;
                    st.active_term = None;
                    break;
                } else {
                    break;
                }
            }

            // Vacant / initial_vacant / pending_delay transitions MUST be confirmed!
            let Some(sp_txid) = spent_by else {
                st.state = "contested_burned".to_string();
                break;
            };
            let Some(sp_tx) = chain.get("txs").and_then(|m| m.get(sp_txid)) else {
                break;
            };
            let Some(sp_h) = tx_confirmed_height(sp_tx, chain) else {
                // Unconfirmed 0x12/0x0d/0x0e MUST NOT burn vacant/pending slot (SPEC-04 §3.4 item 4)!
                break;
            };
            if sp_h > trace_until_h {
                break;
            }
            if is_live && trace_until_h == tip_h && (tip_h.saturating_sub(sp_h) + 1) < eff_depth {
                break;
            }

            match st.state.as_str() {
                "initial_vacant" | "vacant" => {
                    let frame_opt = extract_tx_slnk_frame(sp_tx).ok().flatten();
                    match frame_opt {
                        Some(OpReturnDecoded::Frame(f)) if !f.advisory && f.action == 0x12 => {
                            // Initial activation ONLY from initial_vacant at revision 1!
                            if st.state != "initial_vacant" || roster_rev != 1 {
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            let ca_hex = hex::encode(f.commitment);
                            let Some(g_rec) = g_by_ca.get(&ca_hex).cloned() else {
                                st.state = "contested_burned".to_string();
                                break;
                            };
                            let gp = &g_rec["payload"];
                            let gid = object_id(&g_rec).unwrap_or_default();
                            // Verify fields, issuer, initial commitment opening, guardian assent, and active_seal_policy
                            let ok_fields = gp["origin_id"].as_str() == Some(origin_id)
                                && gp["slot"].as_u64() == Some(st.slot)
                                && gp["revision"].as_u64() == Some(1)
                                && gp["activation_mode"].as_str() == Some("initial")
                                && gp["prev_outpoint"]["txid"].as_str() == Some(st.outpoint.0.as_str())
                                && gp["prev_outpoint"]["vout"].as_u64() == Some(st.outpoint.1)
                                && is_authorized_gov_issuer(&gp["issuer"]);
                            if !ok_fields {
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            // Check term ceiling against majority T (SL-ORIG-016 item 4)
                            if let Some(maj_t) = opened_majority_unix {
                                if gp["term"]["mode"].as_str() == Some("calendar") {
                                    if gp["term"]["not_after_unix"].as_u64().unwrap_or(u64::MAX)
                                        > maj_t
                                    {
                                        st.state = "contested_burned".to_string();
                                        break;
                                    }
                                }
                            }
                            // Verify initial_guardian_commitment opening
                            let salt_opt = init_disclosures
                                .and_then(|m| m.get(&st.slot.to_string()))
                                .and_then(|v| v.get("salt_hex"))
                                .and_then(|v| v.as_str())
                                .or_else(|| {
                                    gp.get("initial_guardian_salt_hex").and_then(|v| v.as_str())
                                });
                            if let (Some(expected_ic), Some(salt_hex)) = (init_commit, salt_opt) {
                                let opened = clause_commit(salt_hex, &gp["guardian"]).ok();
                                if opened.as_deref() != Some(expected_ic) {
                                    return Err("ORIGIN_UNVERIFIED".to_string());
                                }
                            }
                            // Verify issuer cred role at sp_h (stranger-signed record burns slot -> GUARDIAN_INACTIVE!)
                            if verify_issuer_role_at_height(
                                &gp["issuer"],
                                &g_rec,
                                "cred",
                                sp_h,
                                chain,
                                cfg,
                                journal_opt.as_deref_mut(),
                                None,
                                false,
                            )
                            .is_err()
                            {
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            // Verify mandatory guardian assent (incl. expires_at > issued_at & <= 72h TTL)
                            let mut assent_ok = false;
                            if let Some(assents) = assents_by_gid.get(&gid) {
                                let g_pin = &gp["guardian"];
                                for a in assents {
                                    let a_iat = a["payload"]["issued_at"].as_u64().unwrap_or(0);
                                    let a_exp = a["payload"]["expires_at"].as_u64().unwrap_or(0);
                                    if a_exp <= a_iat || a_exp.saturating_sub(a_iat) > 259_200 {
                                        continue;
                                    }
                                    if a["payload"]["target_type"].as_str()
                                        == Some("seallink-guardian/1")
                                        && a["payload"]["target_id"].as_str() == Some(gid.as_str())
                                        && a["payload"]["party_name"].as_str()
                                            == g_pin["name"].as_str()
                                    {
                                        if verify_issuer_role_at_height(
                                            g_pin,
                                            a,
                                            "grant",
                                            sp_h,
                                            chain,
                                            cfg,
                                            None,
                                            None,
                                            false,
                                        )
                                        .is_ok()
                                        {
                                            assent_ok = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if !assent_ok {
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            // Verify active_policy == either_of_2(guardian_pk, disposer_pk)
                            let act_vo = gp["active_vout"].as_u64().unwrap_or(0);
                            let act_pol = &gp["active_policy"];
                            if check_outpoint_matches_policy(sp_tx, act_vo, act_pol).is_err() {
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            // Check active_policy matches either_of_2 containing disposer_pk
                            let is_valid_active_pol = act_pol.get("template").and_then(|v| v.as_str())
                                == Some("either_of_2")
                                && (act_pol["keys"]["a"] == *disposer_pk
                                    || act_pol["keys"]["b"] == *disposer_pk);
                            if !is_valid_active_pol {
                                return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
                            }

                            st.state = "active".to_string();
                            st.outpoint = (sp_txid.to_string(), act_vo);
                            st.guardian_pin = Some(gp["guardian"].clone());
                            st.active_term = Some(gp["term"].clone());
                            st.guardian_record = Some(g_rec);
                            st.guardian_id = Some(gid);
                            continue;
                        }
                        Some(OpReturnDecoded::Frame(f)) if !f.advisory && f.action == 0x0d => {
                            // Stage 1 successor appointment
                            if sp_h < roster_eff_h {
                                // Premature 0x0d before roster takes effect!
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            let ca_hex = hex::encode(f.commitment);
                            let Some(g_rec) = g_by_ca.get(&ca_hex).cloned() else {
                                st.state = "contested_burned".to_string();
                                break;
                            };
                            let gp = &g_rec["payload"];
                            let gid = object_id(&g_rec).unwrap_or_default();
                            let ok_fields = gp["origin_id"].as_str() == Some(origin_id)
                                && gp["slot"].as_u64() == Some(st.slot)
                                && gp["revision"].as_u64() == Some(roster_rev)
                                && gp["activation_mode"].as_str() == Some("appointed")
                                && gp["prev_outpoint"]["txid"].as_str() == Some(st.outpoint.0.as_str())
                                && gp["prev_outpoint"]["vout"].as_u64() == Some(st.outpoint.1)
                                && is_authorized_gov_issuer(&gp["issuer"]);
                            if !ok_fields {
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            // Check term ceiling against majority T
                            if let Some(maj_t) = opened_majority_unix {
                                if gp["term"]["mode"].as_str() == Some("calendar")
                                    && gp["term"]["not_after_unix"].as_u64().unwrap_or(u64::MAX)
                                        > maj_t
                                {
                                    st.state = "contested_burned".to_string();
                                    break;
                                }
                            }
                            // Verify pending_policy == guardian_slot_pending with exact keys and delay == effective_delay_blocks
                            let pend_pol = &gp["pending_policy"];
                            if pend_pol.get("template").and_then(|v| v.as_str())
                                != Some("guardian_slot_pending")
                                || pend_pol["keys"]["disposer"] != *disposer_pk
                                || pend_pol["keys"]["challenger"] != *challenger_pk
                            {
                                return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
                            }
                            let pend_delay =
                                pend_pol["delay_blocks"].as_u64().unwrap_or(0);
                            let rec_eff_delay = gp["effective_delay_blocks"].as_u64().unwrap_or(0);
                            if pend_delay < min_delay
                                || pend_delay < eff_delay
                                || pend_delay != rec_eff_delay
                            {
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            let g_seal_pk = &pend_pol["keys"]["guardian"];
                            let exp_act = canonical_either_of_2(g_seal_pk, disposer_pk)
                                .map_err(|e| e.to_string())?;
                            if !canonical_eq(&gp["active_policy"], &exp_act) {
                                return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
                            }
                            let pend_vo = gp["pending_vout"].as_u64().unwrap_or(0);
                            if check_outpoint_matches_policy(sp_tx, pend_vo, pend_pol).is_err() {
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            if verify_issuer_role_at_height(
                                &gp["issuer"],
                                &g_rec,
                                "cred",
                                sp_h,
                                chain,
                                cfg,
                                journal_opt.as_deref_mut(),
                                None,
                                false,
                            )
                            .is_err()
                            {
                                st.state = "contested_burned".to_string();
                                break;
                            }
                            // Verify guardian assent (incl. expires_at > issued_at & <= 72h TTL)
                            let mut assent_ok = false;
                            if let Some(assents) = assents_by_gid.get(&gid) {
                                let g_pin = &gp["guardian"];
                                for a in assents {
                                    let a_iat = a["payload"]["issued_at"].as_u64().unwrap_or(0);
                                    let a_exp = a["payload"]["expires_at"].as_u64().unwrap_or(0);
                                    if a_exp <= a_iat || a_exp.saturating_sub(a_iat) > 259_200 {
                                        continue;
                                    }
                                    if a["payload"]["target_type"].as_str()
                                        == Some("seallink-guardian/1")
                                        && a["payload"]["target_id"].as_str() == Some(gid.as_str())
                                        && a["payload"]["party_name"].as_str()
                                            == g_pin["name"].as_str()
                                        && verify_issuer_role_at_height(
                                            g_pin, a, "grant", sp_h, chain, cfg, None, None, false,
                                        )
                                        .is_ok()
                                    {
                                        assent_ok = true;
                                        break;
                                    }
                                }
                            }
                            if !assent_ok {
                                st.state = "contested_burned".to_string();
                                break;
                            }

                            st.state = "pending_delay".to_string();
                            st.outpoint = (sp_txid.to_string(), pend_vo);
                            st.guardian_pin = Some(gp["guardian"].clone());
                            st.active_term = Some(gp["term"].clone());
                            st.guardian_record = Some(g_rec);
                            st.guardian_id = Some(gid);
                            st.pending_height = Some(sp_h);
                            continue;
                        }
                        _ => {
                            st.state = "contested_burned".to_string();
                            break;
                        }
                    }
                }
                "pending_delay" => {
                    let g_rec = st.guardian_record.clone().unwrap();
                    let gp = &g_rec["payload"];
                    let gid = st.guardian_id.clone().unwrap();
                    let pend_pol = &gp["pending_policy"];
                    let pend_comp =
                        compile_script_policy(pend_pol).map_err(|e| e.to_string())?;
                    let pend_delay = pend_pol["delay_blocks"].as_u64().unwrap_or(0);
                    let h_app = st.pending_height.unwrap_or(0);

                    // Check if this spend is Stage 2 activation (0x0e, CSV guardian branch) OR veto!
                    let frame_0e = require_tx_slnk_action(sp_tx, 0x0e).ok();
                    let inp_opt = find_tx_input_spending(sp_tx, &st.outpoint.0, st.outpoint.1);

                    let is_valid_csv_guardian_spend = match (frame_0e, inp_opt) {
                        (Some(f0e), Some(inp))
                            if hex::encode(f0e.commitment) == gid
                                && sp_h >= h_app + pend_delay =>
                        {
                            let seq = inp.get("sequence").and_then(|v| v.as_u64()).unwrap_or(0xffffffff);
                            let bip68_ok = (seq & 0x8000_0000) == 0
                                && (seq & 0x0040_0000) == 0
                                && (seq & 0xffff) >= pend_delay;
                            let wit_ok = inp
                                .get("witness")
                                .and_then(|v| v.as_array())
                                .map(|w| {
                                    if w.len() != 4 {
                                        return false;
                                    }
                                    let b0 = w[0].as_str().and_then(decode_hex_strict);
                                    let b1 = w[1].as_str().and_then(decode_hex_strict);
                                    let b2 = w[2].as_str().and_then(decode_hex_strict);
                                    let b3 = w[3].as_str().and_then(decode_hex_strict);
                                    match (b0, b1, b2, b3) {
                                        (Some(sig), Some(s1), Some(s2), Some(ws)) => {
                                            is_valid_der_sighash_all(&sig)
                                                && !cast_to_bool(&s1)
                                                && !cast_to_bool(&s2)
                                                && ws == pend_comp.witness_script
                                        }
                                        _ => false,
                                    }
                                })
                                .unwrap_or(false);
                            let out0_ok = check_outpoint_matches_policy(
                                sp_tx,
                                0,
                                &gp["active_policy"],
                            )
                            .is_ok();
                            bip68_ok && wit_ok && out0_ok
                        }
                        _ => false,
                    };

                    if is_valid_csv_guardian_spend {
                        st.state = "active".to_string();
                        st.outpoint = (sp_txid.to_string(), 0);
                        st.pending_height = None;
                        continue;
                    } else {
                        // Veto or malformed spend of pending slot!
                        let v0_spk = sp_tx
                            .get("outputs")
                            .and_then(|o| o.get("0"))
                            .and_then(|o| o.get("script_pubkey_hex"))
                            .and_then(|v| v.as_str());
                        st.guardian_pin = None;
                        st.guardian_record = None;
                        st.guardian_id = None;
                        st.active_term = None;
                        st.pending_height = None;
                        if v0_spk == Some(both_spk_hex.as_str()) {
                            st.state = "vacant".to_string();
                            st.outpoint = (sp_txid.to_string(), 0);
                            continue;
                        } else {
                            st.state = "contested_burned".to_string();
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        Ok(st)
    };

    // Initialize Revision 1 state from origin.guardian_policy
    let mut cur_rev = 1u64;
    let mut cur_rev_size = gp0["revision_size"].as_u64().unwrap_or(1);
    let mut cur_quorums = gp0["quorums"].clone();
    let mut cur_disp = gp0["disposer_pk"].clone();
    let mut cur_arb = gp0["arbiter_pk"].clone();
    let mut cur_chal = gp0["challenger_pk"].clone();
    let mut cur_eff_delay = min_delay;
    let mut cur_roster_eff_h = 0u64;
    let mut cur_roster_seal = (
        gp0["roster_seal"]["txid"].as_str().unwrap_or("").to_string(),
        gp0["roster_seal"]["vout"].as_u64().unwrap_or(0),
    );
    let mut cur_roster_json = gp0.clone();

    let mut cur_slots: HashMap<u64, SlotState> = HashMap::new();
    let mut init_commits: HashMap<u64, String> = HashMap::new();
    for sl in gp0["slots"].as_array().unwrap() {
        let snum = sl["slot"].as_u64().unwrap();
        let vu = &sl["vacant_utxo"];
        let ic = sl["initial_guardian_commitment"]
            .as_str()
            .unwrap_or("")
            .to_string();
        init_commits.insert(snum, ic);
        cur_slots.insert(
            snum,
            SlotState {
                slot: snum,
                state: "initial_vacant".to_string(),
                outpoint: (
                    vu["txid"].as_str().unwrap_or("").to_string(),
                    vu["vout"].as_u64().unwrap_or(0),
                ),
                guardian_pin: None,
                guardian_record: None,
                guardian_id: None,
                active_term: None,
                pending_height: None,
            },
        );
    }

    // Walk 0x0f roster_seal spine (<= 256 transitions)
    for roster_step in 0..=256usize {
        let Some(rtx) = chain.get("txs").and_then(|m| m.get(&cur_roster_seal.0)) else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let Some(rout) = rtx
            .get("outputs")
            .and_then(|o| o.get(&cur_roster_seal.1.to_string()))
        else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let spent_by = rout.get("spent_by_txid").and_then(|v| v.as_str());
        let absent = rout
            .get("absent_from_utxo")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if spent_by.is_none() && !absent {
            break;
        }
        if roster_step == 256 {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
        let Some(sp_txid) = spent_by else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let Some(sp_tx) = chain.get("txs").and_then(|m| m.get(sp_txid)) else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let Some(sp_h) = tx_confirmed_height(sp_tx, chain) else {
            // Unconfirmed 0x0f ignored until confirmed (SPEC-04 §3.4 item 4)!
            break;
        };
        if sp_h > eval_h {
            break;
        }
        if is_live && (tip_h.saturating_sub(sp_h) + 1) < eff_depth {
            return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
        }

        let frame_0f = require_tx_slnk_action(sp_tx, 0x0f)
            .map_err(|_| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
        let ca_hex = hex::encode(frame_0f.commitment);
        let Some(r_rec) = roster_by_ca.get(&ca_hex).cloned() else {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        };
        let rp = &r_rec["payload"];
        if rp["origin_id"].as_str() != Some(origin_id)
            || rp["prev_revision"].as_u64() != Some(cur_rev)
            || rp["revision"].as_u64() != Some(cur_rev + 1)
            || !is_authorized_gov_issuer(&rp["issuer"])
            || rp["prev_roster_outpoint"]["txid"].as_str() != Some(cur_roster_seal.0.as_str())
            || rp["prev_roster_outpoint"]["vout"].as_u64() != Some(cur_roster_seal.1)
        {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
        let next_eff_delay = rp["effective_delay_blocks"].as_u64().unwrap_or(0);
        if next_eff_delay < min_delay {
            return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
        }
        // Validate SL-ORIG-016 + SL-ORIG-015 against previous roster!
        validate_guardian_policy(rp, Some(&cur_roster_json), &[])?;
        verify_issuer_role_at_height(
            &rp["issuer"],
            &r_rec,
            "cred",
            sp_h,
            chain,
            cfg,
            journal.as_deref_mut(),
            None,
            false,
        )?;
        let next_r_vout = rp["next_roster_vout"].as_u64().unwrap_or(0);
        check_outpoint_matches_policy(sp_tx, next_r_vout, &rp["next_roster_policy"])
            .map_err(|_| "ORIGIN_STATUS_INCOMPLETE".to_string())?;

        let next_roster_eff_h = sp_h + next_eff_delay;
        if eval_h < next_roster_eff_h {
            // New roster has NOT yet taken effect at eval_h -> stay in current revision!
            break;
        }

        // Trace Revision R's slots strictly up to next_roster_eff_h (SPEC-04 §3.5 item 4)!
        let mut prev_traced_active: HashMap<(String, u64), SlotState> = HashMap::new();
        let mut prev_traced_vacant: HashSet<(String, u64)> = HashSet::new();
        for (snum, st) in cur_slots.drain() {
            let ic = if cur_rev == 1 {
                init_commits.get(&snum).map(|s| s.as_str())
            } else {
                None
            };
            let traced = trace_slot(
                st,
                cur_rev,
                cur_roster_eff_h,
                &cur_disp,
                &cur_arb,
                &cur_chal,
                cur_eff_delay,
                ic,
                next_roster_eff_h,
                false,
                &mut journal,
            )?;
            if traced.state == "active" {
                prev_traced_active.insert(traced.outpoint.clone(), traced);
            } else if traced.state == "vacant" || traced.state == "initial_vacant" {
                prev_traced_vacant.insert(traced.outpoint.clone());
            }
        }

        // Build Revision R + 1 slots
        let mut used_carry_ops: HashSet<(String, u64)> = HashSet::new();
        let mut next_slots: HashMap<u64, SlotState> = HashMap::new();
        for sl in rp["slots"].as_array().unwrap() {
            let snum = sl["slot"].as_u64().unwrap();
            let act = sl["action"].as_str().unwrap_or("");
            match act {
                "retain_active" => {
                    let aop = (
                        sl["active_outpoint"]["txid"].as_str().unwrap_or("").to_string(),
                        sl["active_outpoint"]["vout"].as_u64().unwrap_or(0),
                    );
                    let exp_gid = sl["guardian_id"].as_str().unwrap_or("");
                    if !used_carry_ops.insert(aop.clone()) {
                        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                    }
                    let Some(mut prev_st) = prev_traced_active.remove(&aop) else {
                        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                    };
                    if prev_st.guardian_id.as_deref() != Some(exp_gid) {
                        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                    }
                    prev_st.slot = snum;
                    next_slots.insert(snum, prev_st);
                }
                "retain_vacant" => {
                    let vop = (
                        sl["vacant_outpoint"]["txid"].as_str().unwrap_or("").to_string(),
                        sl["vacant_outpoint"]["vout"].as_u64().unwrap_or(0),
                    );
                    if !used_carry_ops.insert(vop.clone()) || !prev_traced_vacant.contains(&vop) {
                        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
                    }
                    next_slots.insert(
                        snum,
                        SlotState {
                            slot: snum,
                            state: "vacant".to_string(),
                            outpoint: vop,
                            guardian_pin: None,
                            guardian_record: None,
                            guardian_id: None,
                            active_term: None,
                            pending_height: None,
                        },
                    );
                }
                "new_vacant" => {
                    let nvo = sl["new_vacant_vout"].as_u64().unwrap_or(0);
                    check_outpoint_matches_policy(sp_tx, nvo, &sl["new_vacant_policy"])
                        .map_err(|_| "ORIGIN_STATUS_INCOMPLETE".to_string())?;
                    next_slots.insert(
                        snum,
                        SlotState {
                            slot: snum,
                            state: "vacant".to_string(),
                            outpoint: (sp_txid.to_string(), nvo),
                            guardian_pin: None,
                            guardian_record: None,
                            guardian_id: None,
                            active_term: None,
                            pending_height: None,
                        },
                    );
                }
                _ => return Err("ORIGIN_STATUS_INCOMPLETE".to_string()),
            }
        }

        cur_rev += 1;
        cur_rev_size = rp["revision_size"].as_u64().unwrap_or(1);
        cur_quorums = rp["quorums"].clone();
        cur_disp = rp["disposer_pk"].clone();
        cur_arb = rp["arbiter_pk"].clone();
        cur_chal = rp["challenger_pk"].clone();
        cur_eff_delay = next_eff_delay;
        cur_roster_eff_h = next_roster_eff_h;
        cur_roster_seal = (sp_txid.to_string(), next_r_vout);
        cur_roster_json = rp.clone();
        cur_slots = next_slots;
    }

    // Finally trace active revision's slots up to eval_h (with mempool halts enabled if live!)
    let mut final_slots: HashMap<u64, SlotState> = HashMap::new();
    for (snum, st) in cur_slots {
        let ic = if cur_rev == 1 {
            init_commits.get(&snum).map(|s| s.as_str())
        } else {
            None
        };
        let traced = trace_slot(
            st,
            cur_rev,
            cur_roster_eff_h,
            &cur_disp,
            &cur_arb,
            &cur_chal,
            cur_eff_delay,
            ic,
            eval_h,
            is_live,
            &mut journal,
        )?;
        final_slots.insert(snum, traced);
    }

    Ok(ActiveRosterState {
        revision: cur_rev,
        revision_size: cur_rev_size,
        quorums: cur_quorums,
        disposer_pk: cur_disp,
        arbiter_pk: cur_arb,
        challenger_pk: cur_chal,
        effective_delay_blocks: cur_eff_delay,
        roster_effective_height: cur_roster_eff_h,
        slots: final_slots,
    })
}

// ============================================================================
// Guardian Event Class Derivation & Two-Pass SL-ORIG-006 Approval Verification
// ============================================================================

fn event_class_rank(cls: &str) -> u8 {
    match cls {
        "routine_read" => 0,
        "effect_grant" => 1,
        "contract_assent" => 2,
        "custody_change" => 3,
        _ => 2, // fail-closed default
    }
}

fn rank_to_event_class(r: u8) -> &'static str {
    match r {
        0 => "routine_read",
        1 => "effect_grant",
        2 => "contract_assent",
        _ => "custody_change",
    }
}

/// Deterministic verifier-derived GuardianEventClass (SPEC-04 §3.1).
pub fn derive_guardian_event_class(envelope: &Value) -> Result<&'static str, String> {
    let p = envelope
        .get("payload")
        .ok_or_else(|| "GUARDIAN_QUORUM_UNMET".to_string())?;
    let t = p
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "GUARDIAN_QUORUM_UNMET".to_string())?;
    match t {
        "seallink-assent/1" => {
            if p.get("target_type").and_then(|v| v.as_str()) == Some("seallink-migration/1") {
                Ok("custody_change")
            } else {
                Ok("contract_assent")
            }
        }
        "seallink-termination/1" => Ok("contract_assent"),
        "seallink-statement/1" => {
            if p.get("statement_kind").and_then(|v| v.as_str()) == Some("identity-link") {
                Ok("contract_assent")
            } else {
                Err("WARD_AUTONOMOUS_FORBIDDEN".to_string())
            }
        }
        "seallink-grant/1" => {
            if p.get("delegate").is_some() {
                return Ok("custody_change");
            }
            let mut max_rank: u8 = 0;
            if p.get("contract_id").is_some() {
                max_rank = max_rank.max(2); // contract_assent
            }
            if p.get("revocation")
                .and_then(|r| r.get("kind"))
                .and_then(|v| v.as_str())
                == Some("single_use")
            {
                max_rank = max_rank.max(1); // effect_grant
            }
            if let Some(caps) = p.get("capabilities").and_then(|v| v.as_array()) {
                for cap in caps {
                    if cap
                        .get("quotas")
                        .and_then(|q| q.as_array())
                        .map(|a| !a.is_empty())
                        .unwrap_or(false)
                    {
                        max_rank = max_rank.max(1);
                    }
                    let act = cap.get("action").and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(spec) = REGISTRIES.actions.get(act) {
                        max_rank = max_rank.max(event_class_rank(&spec.guardian_event_class));
                    } else {
                        // Unrecognized/custom action MUST fail closed to contract_assent!
                        max_rank = max_rank.max(2);
                    }
                }
            }
            Ok(rank_to_event_class(max_rank))
        }
        _ => Err("WARD_AUTONOMOUS_FORBIDDEN".to_string()),
    }
}

/// Two-pass SL-ORIG-006 guardian_approvals[] verification!
/// Returns `Ok(Vec<(slot, guardian_name)>)` of verified approving slots.
pub fn verify_guardian_approvals(
    envelope: &Value,
    origin_status: &OriginStatusResult,
    chain: &Value,
    cfg: &VerifierConfig,
    eval_height: Option<u64>,
    eval_time: Option<u64>,
    recent_block_height: Option<u64>,
    mut journal: Option<&mut FencedJournal>,
) -> Result<Vec<(u64, String)>, String> {
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let eff_h = eval_height.unwrap_or(tip_h);
    let eff_now = eval_time
        .or_else(|| chain.get("now").and_then(|v| v.as_u64()))
        .unwrap_or(0);

    // 1. Missing guardian_context or carrying top-level signatures -> WARD_AUTONOMOUS_FORBIDDEN
    let payload = &envelope["payload"];
    let Some(gctx) = payload.get("guardian_context").and_then(|v| v.as_object()) else {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
    };
    if envelope.get("signatures").is_some() {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
    }
    let Some(approvals) = envelope.get("guardian_approvals").and_then(|v| v.as_array()) else {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".to_string());
    };

    // 2. origin_id or ward_name mismatch -> ORIGIN_UNVERIFIED
    if gctx.get("origin_id").and_then(|v| v.as_str()) != Some(origin_status.origin_id.as_str())
        || gctx.get("ward_name").and_then(|v| v.as_str()) != Some(origin_status.active_name.as_str())
    {
        return Err("ORIGIN_UNVERIFIED".to_string());
    }

    let Some(ref roster) = origin_status.active_roster else {
        return Err("GUARDIAN_INACTIVE".to_string());
    };

    // 3. Revision mismatch -> GUARDIAN_QUORUM_UNMET
    let ctx_rev = gctx.get("revision").and_then(|v| v.as_u64()).unwrap_or(0);
    if ctx_rev != roster.revision {
        return Err("GUARDIAN_QUORUM_UNMET".to_string());
    }
    for entry in approvals {
        if entry.get("revision").and_then(|v| v.as_u64()) != Some(ctx_rev) {
            return Err("GUARDIAN_QUORUM_UNMET".to_string());
        }
    }

    // 4. PASS 1 — ALL slot states, terms, guardian name liveness, distinct guardians, and distinct signer pubkeys
    // BEFORE ANY cryptographic signature or 0x0b break check!
    struct Pass1Item {
        slot: u64,
        guardian_name: String,
        resolved_guardian: ResolvedName,
        entry: Value,
    }
    let mut pass1_items: Vec<Pass1Item> = Vec::with_capacity(approvals.len());
    let mut seen_guardian_names: HashSet<String> = HashSet::new();
    let mut seen_guardian_regs: HashSet<(String, u64)> = HashSet::new();
    let mut seen_signer_pks: HashSet<String> = HashSet::new();

    for entry in approvals {
        let slot = entry.get("slot").and_then(|v| v.as_u64()).unwrap_or(0);
        let gname = entry
            .get("guardian_name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Some(sl_st) = roster.slots.get(&slot) else {
            return Err("GUARDIAN_INACTIVE".to_string());
        };
        if eval_height.is_none() {
            if let Some(ref j) = journal {
                if j.is_guardian_slot_closed(
                    &origin_status.origin_id,
                    slot,
                    &sl_st.outpoint.0,
                    sl_st.outpoint.1,
                ) {
                    return Err("GUARDIAN_INACTIVE".to_string());
                }
            }
        }
        if sl_st.state != "active" {
            return Err("GUARDIAN_INACTIVE".to_string());
        }
        let Some(ref gpin) = sl_st.guardian_pin else {
            return Err("GUARDIAN_INACTIVE".to_string());
        };
        if gpin["name"].as_str() != Some(gname) {
            return Err("GUARDIAN_INACTIVE".to_string());
        }

        // Check active_term expiry (calendar not_after_unix & ceiling_height)
        if let Some(ref term) = sl_st.active_term {
            if term["mode"].as_str() == Some("calendar") {
                if let Some(na_unix) = term.get("not_after_unix").and_then(|v| v.as_u64()) {
                    if eff_now >= na_unix {
                        return Err("GUARDIAN_INACTIVE".to_string());
                    }
                }
                if let Some(ch) = term.get("ceiling_height").and_then(|v| v.as_u64()) {
                    if eff_h >= ch {
                        return Err("GUARDIAN_INACTIVE".to_string());
                    }
                }
            }
        }

        // Resolve approving guardian's own (name, registration, owner_policy) with writer-verified history!
        let empty_roles = HashMap::new();
        let empty_keys = Vec::new();
        let g_opts = ResolveNameOpts {
            expected_registration: Some(&gpin["registration"]),
            expected_owner_policy: Some(&gpin["owner_policy"]),
            at_height: eval_height,
            recent_block_height,
            require_writer: true,
            require_history: true,
            allow_unresolved_0x13: false,
            disclosed_role_policies: &empty_roles,
            disclosed_bip340_keys: &empty_keys,
        };
        let g_res = resolve_name(gname, chain, cfg, &g_opts)
            .map_err(|_| "GUARDIAN_INACTIVE".to_string())?;

        // Check link.grant continuity from recent_block_height if live grant (prevent A->B->A rollback)
        if eval_height.is_none() && recent_block_height.is_some() {
            if resolve_role_policy(
                &g_res,
                "grant",
                Some(&entry["signatures"]["policy"]),
                recent_block_height,
                chain,
                None,
            )
            .is_err()
            {
                // Distinguish NAME_ROLE_CHANGED vs WIRE_SIGNATURE:
                // Only treat role rotation/removal as GUARDIAN_INACTIVE here if link.grant changed;
                // policy mismatch is checked in Pass 2 as WIRE_SIGNATURE!
                if resolve_role_policy(&g_res, "grant", None, recent_block_height, chain, None)
                    .err()
                    .as_deref()
                    == Some("NAME_ROLE_CHANGED")
                {
                    return Err("GUARDIAN_INACTIVE".to_string());
                }
            }
        }

        // Distinct guardian names AND distinct guardian registrations across slots!
        if !seen_guardian_names.insert(g_res.name.clone())
            || !seen_guardian_regs.insert((g_res.reg_txid.clone(), g_res.reg_vout))
        {
            return Err("GUARDIAN_INACTIVE".to_string());
        }

        // Distinct signing public keys across slots!
        if let Some(sigs_arr) = entry
            .get("signatures")
            .and_then(|s| s.get("sigs"))
            .and_then(|v| v.as_array())
        {
            for s in sigs_arr {
                if let Some(pk) = s.get("pk").and_then(|v| v.as_str()) {
                    if !seen_signer_pks.insert(pk.to_string()) {
                        return Err("GUARDIAN_INACTIVE".to_string());
                    }
                }
            }
        }

        pass1_items.push(Pass1Item {
            slot,
            guardian_name: gname.to_string(),
            resolved_guardian: g_res,
            entry: entry.clone(),
        });
    }

    // 5. PASS 2 — Guardian link.grant policy match, 0x0b compromise check, and BIP-340 slot-bound sig verification
    let base_digest = signing_digest(envelope).map_err(|_| "WIRE_SIGNATURE".to_string())?;
    let mut verified_slots: Vec<(u64, String)> = Vec::with_capacity(pass1_items.len());

    for item in pass1_items {
        let sigs = &item.entry["signatures"];
        let presented_pol = &sigs["policy"];
        let (resolved_pol, pol_hash) = resolve_role_policy(
            &item.resolved_guardian,
            "grant",
            Some(presented_pol),
            recent_block_height,
            chain,
            journal.as_deref_mut(),
        )
        .map_err(|e| {
            if e == "NAME_ROLE_CHANGED" {
                "GUARDIAN_INACTIVE".to_string()
            } else {
                e
            }
        })?;

        // Check persisted CRED_ISSUER_CLOSED and live/historical 0x0b break at eff_h!
        if let Some(ref j) = journal {
            j.check_role_closure(
                &item.resolved_guardian.name,
                &item.resolved_guardian.reg_txid,
                item.resolved_guardian.reg_vout,
                "grant",
                &pol_hash,
                Some(eff_h),
                recent_block_height,
            )?;
        }
        check_0x0b_breaks(
            &item.resolved_guardian,
            eff_h,
            "grant",
            &resolved_pol,
            &pol_hash,
            &cfg.pinned_genesis,
            journal.as_deref_mut(),
            chain,
        )?;

        if !canonical_eq(presented_pol, &resolved_pol) {
            return Err("WIRE_SIGNATURE".to_string());
        }
        let ad = guardian_approval_digest(&base_digest, item.slot as u32, &item.guardian_name);
        verify_bip340_signature_set(sigs, &ad).map_err(|e| e.to_string())?;
        verified_slots.push((item.slot, item.guardian_name));
    }

    // 6. Verify derived_event_class equality & required(derived_event_class) count -> GUARDIAN_QUORUM_UNMET
    let derived_cls = derive_guardian_event_class(envelope)?;
    if gctx.get("event_class").and_then(|v| v.as_str()) != Some(derived_cls) {
        return Err("GUARDIAN_QUORUM_UNMET".to_string());
    }
    let q = &roster.quorums[derived_cls];
    let req = guardian_quorum_required(
        q["num"].as_u64().unwrap_or(1),
        q["den"].as_u64().unwrap_or(1),
        q["min"].as_u64().unwrap_or(1),
        roster.revision_size,
    );
    if (verified_slots.len() as u64) < req {
        return Err("GUARDIAN_QUORUM_UNMET".to_string());
    }

    Ok(verified_slots)
}
