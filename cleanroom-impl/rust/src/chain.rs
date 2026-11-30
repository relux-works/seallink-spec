use crate::crypto::{content_addr, decode_hex32, decode_hex_strict, is_valid_der_sighash_all, sha256_hex};
use crate::jcs::jcs_encode;
use crate::journal::FencedJournal;
use crate::ledger::{
    cast_to_bool, compile_script_policy, decode_opreturn, is_slnk_script, is_slsc_sibling_script,
    parse_name_output, DecodedSlnkFrame, OpReturnDecoded, ParsedNameOutput,
};
use crate::merkle::salted_set_merkle_verify;
use crate::schemas::{
    canonical_role_policy_hash, check_name_disjointness, default_core_modules, parse_name_value,
    verify_wire_object,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub const MAINNET_GENESIS: &str =
    "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";

#[derive(Debug, Clone)]
pub struct LedgerBindingProfile {
    pub network: String,
    pub name_expiry_blocks: u64,
    pub voluntary_rebind_max_delay_blocks: u64,
    pub recency_window_blocks: u64,
    pub supports_namecoin_tier2_spv: bool,
    pub is_regtest: bool,
}

pub fn get_ledger_profile(network: &str) -> Option<LedgerBindingProfile> {
    match network {
        "main" => Some(LedgerBindingProfile {
            network: "main".to_string(),
            name_expiry_blocks: 36_000,
            voluntary_rebind_max_delay_blocks: 35_000,
            recency_window_blocks: 432,
            supports_namecoin_tier2_spv: true,
            is_regtest: false,
        }),
        "regtest" => Some(LedgerBindingProfile {
            network: "regtest".to_string(),
            name_expiry_blocks: 30,
            voluntary_rebind_max_delay_blocks: 35_000,
            recency_window_blocks: 432,
            supports_namecoin_tier2_spv: true,
            is_regtest: true,
        }),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct VerifierConfig {
    pub pinned_network: String,
    pub pinned_genesis: String,
    pub operator_min_depth: u64,
    pub allow_window_only: bool,
    pub trusted_origin_issuer_pins: Vec<Value>,
    pub enabled_modules: HashSet<String>,
    pub max_history_steps: usize,
    pub max_automaton_steps: usize,
    pub max_total_0x14_steps: usize,
    pub require_observation_bracket: bool,
    pub lag_limit: u64,
    pub future_header_bound_s: u64,
    pub recency_k: u64,
    pub allowed_fido2_origins: Vec<String>,
    pub allow_reinstatement: bool,
    pub is_foreign_service: bool,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            pinned_network: "main".to_string(),
            pinned_genesis: MAINNET_GENESIS.to_string(),
            operator_min_depth: 1,
            allow_window_only: false,
            trusted_origin_issuer_pins: Vec::new(),
            enabled_modules: default_core_modules(),
            max_history_steps: 4096,
            max_automaton_steps: 1024,
            max_total_0x14_steps: 16384,
            require_observation_bracket: true,
            lag_limit: 1,
            future_header_bound_s: 600,
            recency_k: 432,
            allowed_fido2_origins: Vec::new(),
            allow_reinstatement: true,
            is_foreign_service: false,
        }
    }
}

/// Validate constructor configuration (including `trusted_origin_issuer_pins` & registered profile).
pub fn validate_verifier_config(cfg: &VerifierConfig) -> Result<(), String> {
    if get_ledger_profile(&cfg.pinned_network).is_none() {
        return Err("CHAIN_MISMATCH".to_string());
    }
    if decode_hex32(&cfg.pinned_genesis).is_none() {
        return Err("CHAIN_MISMATCH".to_string());
    }
    for pin in &cfg.trusted_origin_issuer_pins {
        if !is_valid_name_pin_struct(pin) {
            return Err("ORIGIN_UNVERIFIED".to_string());
        }
    }
    Ok(())
}

pub fn is_valid_name_pin_struct(pin: &Value) -> bool {
    let Some(obj) = pin.as_object() else {
        return false;
    };
    if obj.len() != 3 {
        return false;
    }
    let Some(name) = obj.get("name").and_then(|v| v.as_str()) else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    let Some(reg) = obj.get("registration").and_then(|v| v.as_object()) else {
        return false;
    };
    if reg.len() != 2 {
        return false;
    }
    let Some(txid) = reg.get("txid").and_then(|v| v.as_str()) else {
        return false;
    };
    if decode_hex32(txid).is_none() || reg.get("vout").and_then(|v| v.as_u64()).is_none() {
        return false;
    }
    let Some(op) = obj.get("owner_policy") else {
        return false;
    };
    compile_script_policy(op).is_ok()
}

/// Resolve `recent_block` (`Hex64` block hash on `Grant.payload`) to its height via `chain["blocks"]`.
pub fn resolve_recent_block_height(payload: &Value, chain: &Value) -> Result<u64, String> {
    let rb = payload
        .get("recent_block")
        .ok_or_else(|| "CHAIN_RECENCY_INVALID".to_string())?;
    let rb_hash = if let Some(s) = rb.as_str() {
        s
    } else if let Some(s) = rb.get("hash").and_then(|v| v.as_str()) {
        s
    } else {
        return Err("CHAIN_RECENCY_INVALID".to_string());
    };
    chain
        .get("blocks")
        .and_then(|m| m.get(rb_hash))
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_RECENCY_INVALID".to_string())
}

/// Canonical JCS equality helper for ScriptPolicy, NamePin, ThresholdPolicy, etc.
pub fn canonical_eq(a: &Value, b: &Value) -> bool {
    match (jcs_encode(a), jcs_encode(b)) {
        (Ok(sa), Ok(sb)) => sa == sb,
        _ => false,
    }
}

pub fn name_pin_eq(a: &Value, b: &Value) -> bool {
    let Some(ao) = a.as_object() else {
        return false;
    };
    let Some(bo) = b.as_object() else {
        return false;
    };
    ao.get("name") == bo.get("name")
        && ao.get("registration") == bo.get("registration")
        && match (ao.get("owner_policy"), bo.get("owner_policy")) {
            (Some(ap), Some(bp)) => canonical_eq(ap, bp),
            _ => false,
        }
}

// ============================================================================
// ChainView Observation & Multi-Node Freshness (SPEC-02 §4)
// ============================================================================

/// Returns validated `(tip_height, decision_now)` on success.
pub fn check_chain_observation(
    chain: &Value,
    cfg: &VerifierConfig,
    risk_class: u64,
) -> Result<(u64, u64), String> {
    check_chain_observation_inner(chain, cfg, risk_class, false)
}

pub fn check_rebracket(
    chain: &Value,
    cfg: &VerifierConfig,
    risk_class: u64,
) -> Result<(u64, u64), String> {
    check_chain_observation_inner(chain, cfg, risk_class, true)
}

fn check_chain_observation_inner(
    chain: &Value,
    cfg: &VerifierConfig,
    risk_class: u64,
    is_rebracket: bool,
) -> Result<(u64, u64), String> {
    let tip_height = chain
        .get("tip_height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
    let tip_hash = chain
        .get("tip_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;

    // 4a. Observation bracket (MUST run before comparison peers & downstream)
    if cfg.require_observation_bracket {
        let br = chain
            .get("observation_bracket")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "CHAIN_OBSERVATION_VOID".to_string())?;
        let consistent = br
            .get("consistent")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let start = br
            .get("start")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "CHAIN_OBSERVATION_VOID".to_string())?;
        let end = br
            .get("end")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "CHAIN_OBSERVATION_VOID".to_string())?;
        let sh = start.get("hash").and_then(|v| v.as_str());
        let eh = end.get("hash").and_then(|v| v.as_str());
        let s_ht = start.get("height").and_then(|v| v.as_u64());
        let e_ht = end.get("height").and_then(|v| v.as_u64());
        if !consistent
            || sh != Some(tip_hash)
            || eh != Some(tip_hash)
            || s_ht != Some(tip_height)
            || e_ht != Some(tip_height)
        {
            return Err("CHAIN_OBSERVATION_VOID".to_string());
        }
        // Check pre_effect_start / pre_effect_end if present on bracket
        if let (Some(ps), Some(pe)) = (
            br.get("pre_effect_start").and_then(|v| v.as_object()),
            br.get("pre_effect_end").and_then(|v| v.as_object()),
        ) {
            if ps.get("hash") != pe.get("hash") || ps.get("height") != pe.get("height") {
                return Err("CHAIN_OBSERVATION_VOID".to_string());
            }
        }
    }

    // Rebracket tip check (SPEC-02 §2.2 & §4.5)
    let mut decision_now = chain
        .get("now")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_CLOCK_ERROR".to_string())?;
    let mut eff_header_time = chain
        .get("tip_header_time")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_CLOCK_ERROR".to_string())?;
    let mut eff_first_sight = chain
        .get("tip_first_sight")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_CLOCK_ERROR".to_string())?;

    if let Some(rb) = chain.get("rebracket_tip").and_then(|v| v.as_object()) {
        if is_rebracket || cfg.require_observation_bracket {
            let rh = rb.get("hash").and_then(|v| v.as_str());
            let rht = rb.get("height").and_then(|v| v.as_u64());
            if rh != Some(tip_hash) || rht != Some(tip_height) {
                return Err("CHAIN_OBSERVATION_VOID".to_string());
            }
            if let Some(rn) = rb.get("now").and_then(|v| v.as_u64()) {
                if rn < decision_now {
                    return Err("CHAIN_CLOCK_ERROR".to_string());
                }
                decision_now = rn;
            }
            if let Some(rhtime) = rb.get("header_time").and_then(|v| v.as_u64()) {
                eff_header_time = rhtime;
            }
            if let Some(rfs) = rb.get("first_sight").and_then(|v| v.as_u64()) {
                eff_first_sight = rfs;
            }
        }
    }

    // 4b. Registered LedgerBindingProfile & chain/genesis pin -> CHAIN_MISMATCH
    let net = chain
        .get("network")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CHAIN_MISMATCH".to_string())?;
    let genesis = chain
        .get("genesis")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CHAIN_MISMATCH".to_string())?;
    let profile = get_ledger_profile(net).ok_or_else(|| "CHAIN_MISMATCH".to_string())?;
    if net != cfg.pinned_network || genesis != cfg.pinned_genesis {
        return Err("CHAIN_MISMATCH".to_string());
    }

    // 4c. Reading node health -> CHAIN_UNHEALTHY
    let reachable = chain
        .get("node_reachable")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
    let in_ibd = chain
        .get("in_ibd")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
    let txindex = chain
        .get("txindex")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
    let best_hdr = chain
        .get("best_header_height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
    if !reachable || in_ibd || !txindex {
        return Err("CHAIN_UNHEALTHY".to_string());
    }
    if best_hdr > tip_height.saturating_add(cfg.lag_limit) {
        return Err("CHAIN_UNHEALTHY".to_string());
    }

    // 4d. Independent comparison peers
    let peers = chain
        .get("comparison_peers")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
    let mut healthy_peers = 0usize;
    for peer in peers {
        if peer.get("healthy").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }
        let ph = peer
            .get("height")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
        let phash = peer
            .get("hash_at_tip")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
        if decode_hex32(phash).is_none() {
            return Err("CHAIN_UNHEALTHY".to_string());
        }
        healthy_peers += 1;
        if ph > tip_height || phash != tip_hash {
            return Err("CHAIN_NODE_DISAGREEMENT".to_string());
        }
    }
    if healthy_peers == 0 {
        return Err("CHAIN_UNHEALTHY".to_string());
    }

    // 4e. Monotonic clock & future bound S -> CHAIN_CLOCK_ERROR
    if !profile.is_regtest {
        if chain.get("clock_source").and_then(|v| v.as_str()) == Some("regtest_deterministic") {
            return Err("CHAIN_CLOCK_ERROR".to_string());
        }
    }
    let watermark = chain
        .get("clock_watermark")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_CLOCK_ERROR".to_string())?;
    if decision_now < watermark {
        return Err("CHAIN_CLOCK_ERROR".to_string());
    }
    if eff_header_time > decision_now.saturating_add(cfg.future_header_bound_s) {
        return Err("CHAIN_CLOCK_ERROR".to_string());
    }

    // 4f. Dual tip-age freshness -> CHAIN_TIP_STALE
    let cutoff: u64 = if risk_class == 2 { 5400 } else { 3600 };
    let age_hdr = decision_now.saturating_sub(eff_header_time);
    let age_sight = decision_now.saturating_sub(eff_first_sight);
    let tip_age = age_hdr.max(age_sight);
    if tip_age > cutoff {
        return Err("CHAIN_TIP_STALE".to_string());
    }

    Ok((tip_height, decision_now))
}

// ============================================================================
// Transaction, Active-Chain, Witness Profile W, and SLNK Frame Helpers
// ============================================================================

/// Returns confirmed_height iff `tx` is confirmed on the active chain (not mempool, not orphaned).
pub fn tx_confirmed_height(tx: &Value, chain: &Value) -> Option<u64> {
    if tx.get("in_mempool").and_then(|v| v.as_bool()) == Some(true)
        || tx.get("mempool").and_then(|v| v.as_bool()) == Some(true)
    {
        return None;
    }
    let h = tx.get("confirmed_height").and_then(|v| v.as_u64())?;
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64())?;
    if h > tip_h {
        return None;
    }
    if let Some(bh) = tx.get("block_hash").and_then(|v| v.as_str()) {
        if let Some(blocks) = chain.get("blocks").and_then(|v| v.as_object()) {
            if let Some(bh_h) = blocks.get(bh).and_then(|v| v.as_u64()) {
                if bh_h != h {
                    return None;
                }
            }
        }
    }
    Some(h)
}

pub fn tx_is_in_mempool(tx: &Value) -> bool {
    tx.get("confirmed_height").is_none()
        && (tx.get("in_mempool").and_then(|v| v.as_bool()) == Some(true)
            || tx.get("mempool").and_then(|v| v.as_bool()) == Some(true))
}

/// Extract the single `SLNK` `OP_RETURN` frame from a `ChainViewTx` or `ChainViewNameUpdate`.
/// Ignores `SLSC` sibling frames; refuses duplicate `SLNK` frames or non-zero `value_sat` with `CHAIN_FRAME_INVALID`.
pub fn extract_tx_slnk_frame(tx: &Value) -> Result<Option<OpReturnDecoded>, String> {
    let mut candidates: Vec<(Vec<u8>, u64)> = Vec::new();
    if let Some(arr) = tx.get("opreturns").and_then(|v| v.as_array()) {
        for item in arr {
            let hex_s = item
                .get("script_pubkey_hex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
            let vsat = item
                .get("value_sat")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
            let raw = decode_hex_strict(hex_s).ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
            candidates.push((raw, vsat));
        }
    } else if let Some(hex_s) = tx.get("opreturn_hex").and_then(|v| v.as_str()) {
        if !hex_s.is_empty() {
            let raw = decode_hex_strict(hex_s).ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
            candidates.push((raw, 0));
        }
    }

    // Also inspect tx.outputs for any OP_RETURN carrying SLNK if neither opreturns nor opreturn_hex was set
    if candidates.is_empty() {
        if let Some(outs) = tx.get("outputs").and_then(|v| v.as_object()) {
            for out in outs.values() {
                if let Some(hex_s) = out.get("script_pubkey_hex").and_then(|v| v.as_str()) {
                    if let Some(raw) = decode_hex_strict(hex_s) {
                        if is_slnk_script(&raw) {
                            let vsat = out.get("value_sat").and_then(|v| v.as_u64()).unwrap_or(0);
                            candidates.push((raw, vsat));
                        }
                    }
                }
            }
        }
    }

    let mut found: Option<OpReturnDecoded> = None;
    for (raw, vsat) in candidates {
        if is_slsc_sibling_script(&raw) {
            continue;
        }
        // Check if this is an SLNK candidate (or explicit opreturn_hex / opreturns item)
        if raw.first() == Some(&0x6a) && !is_slnk_script(&raw) {
            // Check if it looks like a malformed SLNK or non-SLNK OP_RETURN
            // If it's inside `opreturn_hex` or starts with SLNK magic anywhere, decode_opreturn rejects it.
            // Wait: what about arbitrary non-SLNK OP_RETURN in opreturns[]?
            // If opreturns[] has an entry without SLNK magic (and not SLSC), check:
            // If tx had opreturn_hex directly, it MUST be SLNK -> CHAIN_FRAME_INVALID.
            // If tx had opreturns[], non-SLNK OP_RETURN (e.g. wrong magic) fails decode_opreturn!
            if raw.len() >= 6 && &raw[2..6] != b"SLNK" {
                // Could be a malformed SLNK frame (e.g., bad push length or wrong prefix)
                return Err("CHAIN_FRAME_INVALID".to_string());
            }
        }
        if vsat != 0 {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        let decoded = decode_opreturn(&raw).map_err(|e| e.to_string())?;
        if decoded == OpReturnDecoded::IgnoredSibling {
            continue;
        }
        if found.is_some() {
            return Err("CHAIN_FRAME_INVALID".to_string());
        }
        found = Some(decoded);
    }

    Ok(found)
}

/// Extract a known (non-advisory, non-forward-only) `DecodedSlnkFrame` matching `expected_action`.
pub fn require_tx_slnk_action(
    tx: &Value,
    expected_action: u8,
) -> Result<DecodedSlnkFrame, String> {
    match extract_tx_slnk_frame(tx)? {
        Some(OpReturnDecoded::Frame(f)) if !f.advisory && f.action == expected_action => Ok(f),
        _ => Err("CHAIN_FRAME_INVALID".to_string()),
    }
}

/// Verify Witness Construction Profile `W` (`SPEC-02 §5.1` -> `CHAIN_TX_CONSTRUCTION`).
/// `exempt_prevouts`: set of `(txid, vout)` allowed to be confirmed in the same block as `anchor_height`
/// (e.g., linkage outputs `(seal_txid, seal_vout + 1)` and parent `row_coin`).
pub fn verify_witness_profile_w(
    tx: &Value,
    chain: &Value,
    anchor_height: u64,
    exempt_prevouts: &HashSet<(String, u64)>,
) -> Result<(), String> {
    let inputs = tx
        .get("inputs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
    if inputs.is_empty() {
        return Err("CHAIN_TX_CONSTRUCTION".to_string());
    }
    let txs_map = chain.get("txs").and_then(|v| v.as_object());

    for inp in inputs {
        // Must have empty scriptSig
        let ssig = inp
            .get("script_sig_hex")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !ssig.is_empty() {
            return Err("CHAIN_TX_CONSTRUCTION".to_string());
        }
        // Must have non-empty witness stack
        let wit = inp
            .get("witness")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
        if wit.len() < 2 {
            return Err("CHAIN_TX_CONSTRUCTION".to_string());
        }
        let mut wit_bytes: Vec<Vec<u8>> = Vec::with_capacity(wit.len());
        for w in wit {
            let s = w
                .as_str()
                .ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
            let b = decode_hex_strict(s).ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
            wit_bytes.push(b);
        }

        // Determine P2WPKH vs P2WSH witness layout:
        // P2WPKH: [sig, pk33] (2 items, last item 33 bytes starting with 0x02 or 0x03)
        // P2WSH: [..., witnessScript] (last item is witnessScript, excluded from sig check!)
        let is_p2wpkh = wit_bytes.len() == 2
            && wit_bytes[1].len() == 33
            && (wit_bytes[1][0] == 0x02 || wit_bytes[1][0] == 0x03);
        let sig_items = if is_p2wpkh {
            &wit_bytes[0..1]
        } else {
            &wit_bytes[..wit_bytes.len() - 1]
        };

        let mut saw_sig = false;
        for item in sig_items {
            if item.is_empty() || item.len() == 1 {
                // OP_0 dummy or branch selector (0x01 / 0x00)
                continue;
            }
            if !is_valid_der_sighash_all(item) {
                return Err("CHAIN_TX_CONSTRUCTION".to_string());
            }
            saw_sig = true;
        }
        if !saw_sig {
            return Err("CHAIN_TX_CONSTRUCTION".to_string());
        }

        // Funding input confirmation height check: non-exempt inputs must confirm strictly < anchor_height
        let prev_txid = inp
            .get("prev_txid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
        let prev_vout = inp
            .get("prev_vout")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;

        if let Some(prev_tx) = txs_map.and_then(|m| m.get(prev_txid)) {
            if exempt_prevouts.contains(&(prev_txid.to_string(), prev_vout)) {
                if let Some(prev_h) = tx_confirmed_height(prev_tx, chain) {
                    if prev_h > anchor_height {
                        return Err("CHAIN_TX_CONSTRUCTION".to_string());
                    }
                }
            } else {
                let prev_h = tx_confirmed_height(prev_tx, chain)
                    .ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
                if prev_h >= anchor_height {
                    return Err("CHAIN_TX_CONSTRUCTION".to_string());
                }
            }
        }
    }

    Ok(())
}

/// Check that transaction `tx` contains an input spending `(prev_txid, prev_vout)`.
pub fn tx_spends_outpoint(tx: &Value, prev_txid: &str, prev_vout: u64) -> bool {
    tx.get("inputs")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter().any(|inp| {
                inp.get("prev_txid").and_then(|v| v.as_str()) == Some(prev_txid)
                    && inp.get("prev_vout").and_then(|v| v.as_u64()) == Some(prev_vout)
            })
        })
        .unwrap_or(false)
}

/// Find the specific input in `tx` spending `(prev_txid, prev_vout)`.
pub fn find_tx_input_spending<'a>(
    tx: &'a Value,
    prev_txid: &str,
    prev_vout: u64,
) -> Option<&'a Value> {
    tx.get("inputs")
        .and_then(|v| v.as_array())?
        .iter()
        .find(|inp| {
            inp.get("prev_txid").and_then(|v| v.as_str()) == Some(prev_txid)
                && inp.get("prev_vout").and_then(|v| v.as_u64()) == Some(prev_vout)
        })
}

/// Check if an output at `(txid, vout)` is a native SegWit v0 output (`P2WPKH` or `P2WSH`).
pub fn is_native_segwit_v0_spk(spk: &[u8]) -> bool {
    (spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14)
        || (spk.len() == 34 && spk[0] == 0x00 && spk[1] == 0x20)
}

/// Verify linkage output `(seal_txid, seal_vout + 1)` exists as native SegWit v0 on `seal_tx`
/// AND is spent by `anchor_tx` (`SPEC-02 §5.1` -> `CHAIN_TX_CONSTRUCTION`).
pub fn verify_seal_linkage(
    seal_txid: &str,
    seal_vout: u64,
    anchor_tx: &Value,
    chain: &Value,
) -> Result<(String, u64), String> {
    let link_vout = seal_vout
        .checked_add(1)
        .ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
    let seal_tx = chain
        .get("txs")
        .and_then(|m| m.get(seal_txid))
        .ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
    if let Some(link_out) = seal_tx
        .get("outputs")
        .and_then(|o| o.get(&link_vout.to_string()))
    {
        let spk_hex = link_out
            .get("script_pubkey_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
        let spk = decode_hex_strict(spk_hex).ok_or_else(|| "CHAIN_TX_CONSTRUCTION".to_string())?;
        if !is_native_segwit_v0_spk(&spk) {
            return Err("CHAIN_TX_CONSTRUCTION".to_string());
        }
    }
    if !tx_spends_outpoint(anchor_tx, seal_txid, link_vout) {
        return Err("CHAIN_TX_CONSTRUCTION".to_string());
    }
    // Also ensure anchor_tx does NOT spend the seal itself!
    if tx_spends_outpoint(anchor_tx, seal_txid, seal_vout) {
        return Err("CHAIN_TX_CONSTRUCTION".to_string());
    }
    Ok((seal_txid.to_string(), link_vout))
}

// ============================================================================
// Seal State Machines (SPEC-02 §6.1 & §6.2)
// ============================================================================

/// Evaluate a standard revocable UTXO seal (`SPEC-02 §6.1`).
/// On `revoked`, writes a durable `closure(subject_kind="seal", cause="SEAL_SPENT")` if `journal` is provided.
pub fn evaluate_seal(
    seal: &Value,
    chain: &Value,
    cfg: &VerifierConfig,
    required_depth: u64,
    mut journal: Option<&mut FencedJournal>,
) -> Result<(), String> {
    if chain.get("node_reachable").and_then(|v| v.as_bool()) == Some(false) {
        return Err("CHAIN_UNHEALTHY".to_string());
    }
    let txid = seal
        .get("txid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "SEAL_UNAVAILABLE".to_string())?;
    let vout = seal
        .get("vout")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "SEAL_UNAVAILABLE".to_string())?;
    let sp = seal
        .get("script_policy")
        .ok_or_else(|| "CHAIN_SCRIPT_UNSUPPORTED".to_string())?;
    let compiled = compile_script_policy(sp).map_err(|e| e.to_string())?;
    let expected_spk_hex = hex::encode(&compiled.script_pubkey);

    if let Some(ref j) = journal {
        if j.is_seal_closed(txid, vout) {
            return Err("SEAL_SPENT".to_string());
        }
    }

    let eff_depth = required_depth.max(cfg.operator_min_depth).max(1);
    let tip_h = chain
        .get("tip_height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "SEAL_UNAVAILABLE".to_string())?;
    let now = chain.get("now").and_then(|v| v.as_u64()).unwrap_or(0);

    let Some(tx) = chain.get("txs").and_then(|m| m.get(txid)) else {
        return Err("SEAL_UNAVAILABLE".to_string());
    };
    let Some(conf_h) = tx_confirmed_height(tx, chain) else {
        return Err("SEAL_UNAVAILABLE".to_string());
    };
    let Some(out) = tx
        .get("outputs")
        .and_then(|o| o.get(&vout.to_string()))
    else {
        return Err("SEAL_UNAVAILABLE".to_string());
    };
    let out_spk = out
        .get("script_pubkey_hex")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if out_spk != expected_spk_hex {
        return Err("SEAL_UNAVAILABLE".to_string());
    }

    // Check revocation spend (mempool or block) or absent_from_utxo
    let spent_by = out.get("spent_by_txid").and_then(|v| v.as_str());
    let absent = out
        .get("absent_from_utxo")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if spent_by.is_some() || absent {
        if let Some(sp_txid) = spent_by {
            // If spend tx is present in chain.txs, confirm it is either confirmed on active chain or in mempool
            if let Some(sp_tx) = chain.get("txs").and_then(|m| m.get(sp_txid)) {
                let valid_spend =
                    tx_confirmed_height(sp_tx, chain).is_some() || tx_is_in_mempool(sp_tx);
                if !valid_spend {
                    // Orphaned spend not in mempool -> treat as unspent if not absent_from_utxo
                    if !absent {
                        let depth = tip_h.saturating_sub(conf_h) + 1;
                        if depth < eff_depth {
                            return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
                        }
                        return Ok(());
                    }
                }
            }
        }
        if let Some(j) = journal.as_deref_mut() {
            let subj = json!({
                "subject_kind": "seal",
                "outpoint": {"txid": txid, "vout": vout},
            });
            j.record_closure(subj, "SEAL_SPENT", now, Some(tip_h), spent_by)?;
        }
        return Err("SEAL_SPENT".to_string());
    }

    let depth = tip_h.saturating_sub(conf_h) + 1;
    if depth < eff_depth {
        return Err("SEAL_UNAVAILABLE".to_string());
    }

    Ok(())
}

/// Evaluate a `single_use_1_of_2` seal (`SPEC-02 §6.2`).
/// Returns `Ok(actual_use_txid)` when `ready_once`!
/// On issuer spend / missing 0x11 / absent_from_utxo, writes durable `SEAL_SPENT` closure (if journal provided).
/// On foreign valid grantee `0x11` spend (anti-DoS), returns `Err("SEAL_SPENT")` WITHOUT writing a closure!
pub fn evaluate_single_use_seal(
    seal: &Value,
    use_txid: Option<&str>,
    invocation_content_addr: &str,
    required_depth: u64,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    grant_id_for_closure: Option<&str>,
) -> Result<String, String> {
    if chain.get("node_reachable").and_then(|v| v.as_bool()) == Some(false) {
        return Err("CHAIN_UNHEALTHY".to_string());
    }
    let txid = seal
        .get("txid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "SEAL_UNAVAILABLE".to_string())?;
    let vout = seal
        .get("vout")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "SEAL_UNAVAILABLE".to_string())?;
    let sp = seal
        .get("script_policy")
        .ok_or_else(|| "CHAIN_SCRIPT_UNSUPPORTED".to_string())?;
    if sp.get("template").and_then(|v| v.as_str()) != Some("single_use_1_of_2") {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
    }
    let compiled = compile_script_policy(sp).map_err(|e| e.to_string())?;
    let expected_spk_hex = hex::encode(&compiled.script_pubkey);

    if let Some(ref j) = journal {
        if j.is_seal_closed(txid, vout) {
            return Err("SEAL_SPENT".to_string());
        }
    }

    let eff_depth = required_depth.max(cfg.operator_min_depth).max(1);
    let tip_h = chain
        .get("tip_height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "SEAL_UNAVAILABLE".to_string())?;
    let now = chain.get("now").and_then(|v| v.as_u64()).unwrap_or(0);

    let Some(tx) = chain.get("txs").and_then(|m| m.get(txid)) else {
        return Err("SEAL_UNAVAILABLE".to_string());
    };
    let Some(_conf_h) = tx_confirmed_height(tx, chain) else {
        return Err("SEAL_UNAVAILABLE".to_string());
    };
    let Some(out) = tx.get("outputs").and_then(|o| o.get(&vout.to_string())) else {
        return Err("SEAL_UNAVAILABLE".to_string());
    };
    if out.get("script_pubkey_hex").and_then(|v| v.as_str()) != Some(expected_spk_hex.as_str()) {
        return Err("SEAL_UNAVAILABLE".to_string());
    }

    let spent_by = out.get("spent_by_txid").and_then(|v| v.as_str());
    let absent = out
        .get("absent_from_utxo")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if spent_by.is_none() && !absent {
        return Err("SEAL_UNAVAILABLE".to_string());
    }

    let mut write_revocation_closure = |sp_tx: Option<&str>| -> Result<(), String> {
        if let Some(j) = journal.as_deref_mut() {
            let subj = if let Some(gid) = grant_id_for_closure {
                json!({"subject_kind": "grant", "subject_id": gid})
            } else {
                json!({"subject_kind": "seal", "outpoint": {"txid": txid, "vout": vout}})
            };
            j.record_closure(subj, "SEAL_SPENT", now, Some(tip_h), sp_tx)?;
        }
        Ok(())
    };

    let Some(actual_spend_txid) = spent_by else {
        // absent_from_utxo with unknown branch -> revoked (closing)
        write_revocation_closure(None)?;
        return Err("SEAL_SPENT".to_string());
    };
    let Some(spend_tx) = chain.get("txs").and_then(|m| m.get(actual_spend_txid)) else {
        write_revocation_closure(Some(actual_spend_txid))?;
        return Err("SEAL_SPENT".to_string());
    };

    // Inspect witness of input spending the seal
    let Some(inp) = find_tx_input_spending(spend_tx, txid, vout) else {
        write_revocation_closure(Some(actual_spend_txid))?;
        return Err("SEAL_SPENT".to_string());
    };
    let Some(wit) = inp.get("witness").and_then(|v| v.as_array()) else {
        write_revocation_closure(Some(actual_spend_txid))?;
        return Err("SEAL_SPENT".to_string());
    };
    if wit.len() != 3 {
        write_revocation_closure(Some(actual_spend_txid))?;
        return Err("SEAL_SPENT".to_string());
    }
    let Some(sig_b) = wit[0].as_str().and_then(decode_hex_strict) else {
        write_revocation_closure(Some(actual_spend_txid))?;
        return Err("SEAL_SPENT".to_string());
    };
    let Some(sel_b) = wit[1].as_str().and_then(decode_hex_strict) else {
        write_revocation_closure(Some(actual_spend_txid))?;
        return Err("SEAL_SPENT".to_string());
    };
    let Some(ws_b) = wit[2].as_str().and_then(decode_hex_strict) else {
        write_revocation_closure(Some(actual_spend_txid))?;
        return Err("SEAL_SPENT".to_string());
    };

    // Branch 1 (truthy selector) = issuer revocation -> closing SEAL_SPENT!
    if cast_to_bool(&sel_b) || ws_b != compiled.witness_script || !is_valid_der_sighash_all(&sig_b) {
        write_revocation_closure(Some(actual_spend_txid))?;
        return Err("SEAL_SPENT".to_string());
    }

    // Branch 0 (grantee): must carry valid OP_RETURN 0x11
    let frame = match require_tx_slnk_action(spend_tx, 0x11) {
        Ok(f) => f,
        Err(_) => {
            write_revocation_closure(Some(actual_spend_txid))?;
            return Err("SEAL_SPENT".to_string());
        }
    };

    let committed_ca = hex::encode(frame.commitment);
    // Foreign 0x11 presentation (different explicit use_txid or different invocation_content_addr):
    // Refuse SEAL_SPENT WITHOUT writing a permanent closure (anti-DoS)!
    if let Some(exp_utx) = use_txid {
        if exp_utx != actual_spend_txid {
            return Err("SEAL_SPENT".to_string());
        }
    }
    if committed_ca != invocation_content_addr {
        return Err("SEAL_SPENT".to_string());
    }

    // Check confirmation depth of spend_tx
    let Some(spend_h) = tx_confirmed_height(spend_tx, chain) else {
        return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
    };
    let depth = tip_h.saturating_sub(spend_h) + 1;
    if depth < eff_depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT".to_string());
    }

    Ok(actual_spend_txid.to_string())
}

// ============================================================================
// Name Resolution, History Walk, Role Policy & Manifest (SPEC-03)
// ============================================================================

#[derive(Debug, Clone)]
pub struct NameBreakRecord {
    pub commitment_hex: String,
    pub h_c: u64,
    pub anchor_height: u64,
    pub txid: String,
    pub name_input: Option<(String, u64)>,
    pub in_mempool: bool,
}

#[derive(Debug, Clone)]
pub struct NameRebindFrame {
    pub commitment_hex: String,
    pub height: u64,
    pub txid: String,
}

#[derive(Debug, Clone)]
pub struct ParsedHistoryStep {
    pub txid: String,
    pub vout: u64,
    pub op: String,
    pub confirmed_height: u64,
    pub block_time: Option<u64>,
    pub owner_policy: Value,
    pub trailing_spk_hex: String,
    pub value: Value,
    pub owner_authored: bool,
    pub writer_verified_at_step: bool,
    pub slnk_frame: Option<OpReturnDecoded>,
}

#[derive(Debug, Clone)]
pub struct ResolvedName {
    pub name: String,
    pub registration: Value, // {"txid", "vout"}
    pub reg_txid: String,
    pub reg_vout: u64,
    pub owner_policy: Value,
    pub value: Value,
    pub latest_txid: String,
    pub latest_height: u64,
    pub eval_height: u64,
    pub expires_at_height: u64,
    pub writer_verified: bool,
    pub history: Vec<ParsedHistoryStep>,
    pub breaks: Vec<NameBreakRecord>,
    pub rebind_frames: Vec<NameRebindFrame>,
    pub has_unresolved_0x13: bool,
    pub has_forward_critical: bool,
    pub detected_origin_id: Option<String>,
    pub mempool_role_changes: HashMap<String, Option<String>>, // role -> new policy hash (None if removed)
    pub mempool_owner_changed: bool,
}

pub struct ResolveNameOpts<'a> {
    pub expected_registration: Option<&'a Value>,
    pub expected_owner_policy: Option<&'a Value>,
    pub at_height: Option<u64>,
    pub recent_block_height: Option<u64>,
    pub require_writer: bool,
    pub require_history: bool,
    pub allow_unresolved_0x13: bool,
    pub disclosed_role_policies: &'a HashMap<String, Value>,
    pub disclosed_bip340_keys: &'a [String],
}

impl<'a> ResolveNameOpts<'a> {
    pub fn default_live(
        empty_roles: &'a HashMap<String, Value>,
        empty_keys: &'a [String],
    ) -> Self {
        Self {
            expected_registration: None,
            expected_owner_policy: None,
            at_height: None,
            recent_block_height: None,
            require_writer: true,
            require_history: true,
            allow_unresolved_0x13: false,
            disclosed_role_policies: empty_roles,
            disclosed_bip340_keys: empty_keys,
        }
    }
}

fn find_lineage<'a>(
    chain: &'a Value,
    name: &str,
    expected_registration: Option<&Value>,
    at_height: Option<u64>,
) -> Result<&'a Value, String> {
    if let Some(exp_reg) = expected_registration {
        // For LIVE resolution (at_height.is_none()), check active `chain["names"]` FIRST so
        // an expired-and-reregistered name under a new registration refuses NAME_OWNER_MISMATCH!
        if at_height.is_none() {
            if let Some(lin) = chain.get("names").and_then(|m| m.get(name)) {
                if lin.get("registration") == Some(exp_reg) {
                    return Ok(lin);
                }
                return Err("NAME_OWNER_MISMATCH".to_string());
            }
        }
        if let Some(regs) = chain
            .get("name_registrations")
            .and_then(|m| m.get(name))
            .and_then(|v| v.as_array())
        {
            for lin in regs {
                if lin.get("registration") == Some(exp_reg) {
                    return Ok(lin);
                }
            }
        }
        if let Some(lin) = chain.get("names").and_then(|m| m.get(name)) {
            if lin.get("registration") == Some(exp_reg) {
                return Ok(lin);
            }
            return Err("NAME_NOT_FOUND".to_string());
        }
        return Err("NAME_NOT_FOUND".to_string());
    }

    if let Some(lin) = chain.get("names").and_then(|m| m.get(name)) {
        return Ok(lin);
    }
    if let Some(regs) = chain
        .get("name_registrations")
        .and_then(|m| m.get(name))
        .and_then(|v| v.as_array())
    {
        if let Some(last) = regs.last() {
            return Ok(last);
        }
    }
    Err("NAME_NOT_FOUND".to_string())
}

pub fn resolve_name(
    name: &str,
    chain: &Value,
    cfg: &VerifierConfig,
    opts: &ResolveNameOpts<'_>,
) -> Result<ResolvedName, String> {
    let tip_h = chain
        .get("tip_height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "CHAIN_UNHEALTHY".to_string())?;
    let net = chain
        .get("network")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CHAIN_MISMATCH".to_string())?;
    let profile = get_ledger_profile(net).ok_or_else(|| "CHAIN_MISMATCH".to_string())?;
    let eval_h = opts.at_height.unwrap_or(tip_h);

    let lineage = find_lineage(chain, name, opts.expected_registration, opts.at_height)?;

    // Check history_truncated & first_error_height
    if opts.require_history {
        if lineage
            .get("history_truncated")
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            return Err("NAME_HISTORY_UNAVAILABLE".to_string());
        }
        if let Some(feh) = lineage.get("first_error_height").and_then(|v| v.as_u64()) {
            if opts.at_height.is_none() || eval_h >= feh {
                return Err("NAME_HISTORY_UNAVAILABLE".to_string());
            }
        }
    }

    let reg = lineage
        .get("registration")
        .ok_or_else(|| "NAME_NOT_FOUND".to_string())?
        .clone();
    let reg_txid = reg
        .get("txid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "NAME_NOT_FOUND".to_string())?
        .to_string();
    let reg_vout = reg
        .get("vout")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "NAME_NOT_FOUND".to_string())?;
    let reg_key = format!("{}:{}", reg_txid, reg_vout);

    let updates_all = lineage
        .get("updates")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "NAME_HISTORY_UNAVAILABLE".to_string())?;

    if updates_all.is_empty() {
        return Err("NAME_HISTORY_UNAVAILABLE".to_string());
    }
    if opts.require_history && updates_all.len() > cfg.max_history_steps {
        return Err("NAME_HISTORY_UNAVAILABLE".to_string());
    }
    if let Some(exp_op) = opts.expected_owner_policy {
        compile_script_policy(exp_op).map_err(|e| e.to_string())?;
    }

    let mut steps: Vec<ParsedHistoryStep> = Vec::new();
    let mut breaks: Vec<NameBreakRecord> = Vec::new();
    let mut rebind_frames: Vec<NameRebindFrame> = Vec::new();
    let mut has_unresolved_0x13 = false;
    let mut has_forward_critical = false;
    let mut detected_origin_id: Option<String> = chain
        .get("registered_bindings")
        .and_then(|m| m.get(&reg_key))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let mut prev_conf_h: Option<u64> = None;

    let last_eval_idx = updates_all
        .iter()
        .enumerate()
        .filter_map(|(i, u)| {
            u.get("confirmed_height")
                .and_then(|v| v.as_u64())
                .filter(|&ch| ch <= eval_h)
                .map(|_| i)
        })
        .last();

    for (idx, upd) in updates_all.iter().enumerate() {
        let Some(ch) = upd.get("confirmed_height").and_then(|v| v.as_u64()) else {
            continue;
        };
        if idx == 0 {
            let u_op = upd.get("op").and_then(|v| v.as_str()).unwrap_or("");
            let u_tx = upd.get("txid").and_then(|v| v.as_str()).unwrap_or("");
            let u_vo = upd.get("vout").and_then(|v| v.as_u64());
            if u_op != "NAME_FIRSTUPDATE" || u_tx != reg_txid || u_vo != Some(reg_vout) {
                return Err("NAME_HISTORY_UNAVAILABLE".to_string());
            }
        }
        if ch > eval_h {
            // Retroactive 0x0b breaks published AFTER eval_h with h_c <= ch MUST still be inspected!
            if ch <= tip_h {
                if let Ok(Some(OpReturnDecoded::Frame(f))) = extract_tx_slnk_frame(upd) {
                    if !f.advisory && f.action == 0x0b {
                        let prev_u = updates_all.get(idx.saturating_sub(1));
                        let is_auth = is_update_owner_authored(upd, prev_u, idx == 0);
                        if is_auth {
                            if let Some(hc) = f.h_c {
                                if hc <= ch {
                                    let ni = upd.get("prev_input").and_then(|pi| {
                                        Some((
                                            pi.get("txid")?.as_str()?.to_string(),
                                            pi.get("vout")?.as_u64()?,
                                        ))
                                    });
                                    breaks.push(NameBreakRecord {
                                        commitment_hex: hex::encode(f.commitment),
                                        h_c: hc,
                                        anchor_height: ch,
                                        txid: upd["txid"].as_str().unwrap_or("").to_string(),
                                        name_input: ni,
                                        in_mempool: false,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }

        // Check inter-update expiry gap
        if let Some(ph) = prev_conf_h {
            if ch >= ph + profile.name_expiry_blocks {
                return Err("NAME_EXPIRED".to_string());
            }
        }
        prev_conf_h = Some(ch);

        // Parse Namecoin prefix script
        let is_historical_step = last_eval_idx.map(|li| idx < li).unwrap_or(false);
        let script_hex = upd
            .get("output_script_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                if is_historical_step {
                    "NAME_HISTORY_UNAVAILABLE"
                } else {
                    "CHAIN_SCRIPT_UNSUPPORTED"
                }
                .to_string()
            })?;
        let script_bytes = decode_hex_strict(script_hex).ok_or_else(|| {
            if is_historical_step {
                "NAME_HISTORY_UNAVAILABLE"
            } else {
                "CHAIN_SCRIPT_UNSUPPORTED"
            }
            .to_string()
        })?;
        let parsed_out = parse_name_output(&script_bytes).map_err(|e| {
            if is_historical_step {
                "NAME_HISTORY_UNAVAILABLE".to_string()
            } else {
                e.to_string()
            }
        })?;

        let (out_name_bytes, out_val_bytes, trailing_spk) = match &parsed_out {
            ParsedNameOutput::NameFirstUpdate {
                name: n,
                value: v,
                trailing_script_pubkey: t,
                ..
            } => (n.as_slice(), v.as_slice(), t.as_slice()),
            ParsedNameOutput::NameUpdate {
                name: n,
                value: v,
                trailing_script_pubkey: t,
            } => (n.as_slice(), v.as_slice(), t.as_slice()),
            ParsedNameOutput::NameNew { .. } => {
                return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
            }
        };
        if out_name_bytes != name.as_bytes() {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
        }

        // Verify owner_policy matches trailing_spk
        let op_val = upd
            .get("owner_policy")
            .ok_or_else(|| "CHAIN_SCRIPT_UNSUPPORTED".to_string())?;
        let op_kind = op_val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        if op_kind == "unsupported_script" {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
        } else if op_kind == "unknown_unspent_spk" {
            let expected_hex = op_val.get("spk_hex").and_then(|v| v.as_str()).unwrap_or("");
            if expected_hex != hex::encode(trailing_spk) {
                return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
            }
        } else {
            let comp = compile_script_policy(op_val).map_err(|e| e.to_string())?;
            if comp.script_pubkey != trailing_spk {
                return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
            }
        }

        // Parse 520B name value (OP_0 empty value = {}; preserve WIRE_DUPLICATE, map other parse errors to NAME_VALUE_INVALID!)
        let val_obj = if out_val_bytes.is_empty() {
            json!({})
        } else {
            parse_name_value(out_val_bytes).map_err(|e| {
                if e == "WIRE_DUPLICATE" {
                    e.to_string()
                } else {
                    "NAME_VALUE_INVALID".to_string()
                }
            })?
        };

        // Check update chain continuity & writer verification (SL-LDGR-007)
        let (owner_authored, writer_verified_at_step) = if idx == 0 {
            let sf = upd
                .get("firstupdate_self_funded")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (sf, sf)
        } else {
            let prev = &steps[idx - 1];
            if opts.require_history {
                let pi = upd
                    .get("prev_input")
                    .and_then(|v| v.as_object())
                    .ok_or_else(|| "NAME_HISTORY_UNAVAILABLE".to_string())?;
                if pi.get("txid").and_then(|v| v.as_str()) != Some(prev.txid.as_str())
                    || pi.get("vout").and_then(|v| v.as_u64()) != Some(prev.vout)
                {
                    return Err("NAME_HISTORY_UNAVAILABLE".to_string());
                }
            }
            let auth = check_prev_input_authored(upd, &prev.txid, prev.vout, &prev.owner_policy);
            let same_owner = canonical_eq(op_val, &prev.owner_policy);
            (auth, auth && same_owner)
        };

        // Check SLNK OP_RETURN on this update (forward-only criticality, owner-authored only!)
        let slnk_res = extract_tx_slnk_frame(upd);
        let slnk_frame = if owner_authored {
            match slnk_res {
                Ok(Some(OpReturnDecoded::Frame(ref f))) if !f.advisory => {
                    match f.action {
                        0x0b => {
                            let hc = f.h_c.ok_or_else(|| "CHAIN_FRAME_INVALID".to_string())?;
                            if hc > ch {
                                return Err("CHAIN_FRAME_INVALID".to_string());
                            }
                            let ni = upd.get("prev_input").and_then(|pi| {
                                Some((
                                    pi.get("txid")?.as_str()?.to_string(),
                                    pi.get("vout")?.as_u64()?,
                                ))
                            });
                            breaks.push(NameBreakRecord {
                                commitment_hex: hex::encode(f.commitment),
                                h_c: hc,
                                anchor_height: ch,
                                txid: upd["txid"].as_str().unwrap_or("").to_string(),
                                name_input: ni,
                                in_mempool: false,
                            });
                        }
                        0x13 => {
                            rebind_frames.push(NameRebindFrame {
                                commitment_hex: hex::encode(f.commitment),
                                height: ch,
                                txid: upd["txid"].as_str().unwrap_or("").to_string(),
                            });
                            has_unresolved_0x13 = true;
                        }
                        _ => {}
                    }
                    Some(OpReturnDecoded::Frame(f.clone()))
                }
                Ok(Some(OpReturnDecoded::CriticalForwardOnly { action })) => {
                    has_forward_critical = true;
                    Some(OpReturnDecoded::CriticalForwardOnly { action })
                }
                Ok(other) => other,
                Err(e) => return Err(e),
            }
        } else {
            // Non-owner-authored SLNK frames are completely inert (SPEC-02 §5.2)!
            None
        };

        // History-based origin detection (SL-ORIG-003 with anti-registrar-taint & multi-origin rejection!)
        if owner_authored {
            if let Some(oid) = val_obj
                .get("link")
                .and_then(|l| l.get("origin"))
                .and_then(|v| v.as_str())
            {
                if let Some(ref prev_oid) = detected_origin_id {
                    if prev_oid != oid {
                        return Err("ORIGIN_UNVERIFIED".to_string());
                    }
                } else {
                    detected_origin_id = Some(oid.to_string());
                }
            }
        }

        steps.push(ParsedHistoryStep {
            txid: upd["txid"].as_str().unwrap_or("").to_string(),
            vout: upd["vout"].as_u64().unwrap_or(0),
            op: upd["op"].as_str().unwrap_or("").to_string(),
            confirmed_height: ch,
            block_time: upd.get("block_time").and_then(|v| v.as_u64()),
            owner_policy: op_val.clone(),
            trailing_spk_hex: hex::encode(trailing_spk),
            value: val_obj,
            owner_authored,
            writer_verified_at_step,
            slnk_frame,
        });
    }

    if steps.is_empty() {
        return Err("NAME_HISTORY_UNAVAILABLE".to_string());
    }

    let last = steps.last().unwrap().clone();

    // Check expiry at eval_h
    let computed_expiry = last.confirmed_height + profile.name_expiry_blocks;
    let effective_expiry = lineage
        .get("expires_at_height")
        .and_then(|v| v.as_u64())
        .unwrap_or(computed_expiry);

    if opts.at_height.is_none() {
        if lineage.get("expired").and_then(|v| v.as_bool()) == Some(true) {
            return Err("NAME_EXPIRED".to_string());
        }
        if tip_h >= effective_expiry || tip_h >= computed_expiry {
            return Err("NAME_EXPIRED".to_string());
        }
    } else if eval_h >= computed_expiry {
        return Err("NAME_EXPIRED".to_string());
    }

    // Forward-only criticality gate (0x15..=0x1f always, 0x13 unless allow_unresolved_0x13)
    if has_forward_critical {
        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
    }
    if has_unresolved_0x13 && !opts.allow_unresolved_0x13 {
        return Err("ORIGIN_STATUS_INCOMPLETE".to_string());
    }

    // Check writer verification on current state (SL-LDGR-007)
    if opts.require_writer && !last.writer_verified_at_step {
        return Err("NAME_WRITER_UNVERIFIED".to_string());
    }

    // Check expected_owner_policy
    if let Some(exp_op) = opts.expected_owner_policy {
        if !canonical_eq(&last.owner_policy, exp_op) {
            return Err("NAME_OWNER_MISMATCH".to_string());
        }
    }

    // Inspect mempool_updates[] on live evaluation (ALWAYS, regardless of recent_block_height!)
    let mut mempool_role_changes: HashMap<String, Option<String>> = HashMap::new();
    let mut mempool_owner_changed = false;
    if opts.at_height.is_none() {
        if let Some(mupds) = lineage.get("mempool_updates").and_then(|v| v.as_array()) {
            for mu in mupds {
                if mu.get("unparseable").and_then(|v| v.as_bool()) == Some(true) {
                    return Err("NAME_HISTORY_UNAVAILABLE".to_string());
                }
                let script_hex = mu
                    .get("output_script_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "CHAIN_SCRIPT_UNSUPPORTED".to_string())?;
                let script_bytes = decode_hex_strict(script_hex)
                    .ok_or_else(|| "CHAIN_SCRIPT_UNSUPPORTED".to_string())?;
                let parsed_mu = parse_name_output(&script_bytes)
                    .map_err(|_| "CHAIN_SCRIPT_UNSUPPORTED".to_string())?;
                let (mu_name_bytes, mu_val_bytes) = match &parsed_mu {
                    ParsedNameOutput::NameUpdate { name: mn, value, .. } => {
                        (mn.as_slice(), value.as_slice())
                    }
                    _ => return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string()),
                };
                if mu_name_bytes != name.as_bytes() {
                    return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
                }
                let mu_val = if mu_val_bytes.is_empty() {
                    json!({})
                } else {
                    parse_name_value(mu_val_bytes).map_err(|e| {
                        if e == "WIRE_DUPLICATE" {
                            e.to_string()
                        } else {
                            "NAME_VALUE_INVALID".to_string()
                        }
                    })?
                };

                // Check if owner-authored with SIGHASH_ALL against current tip owner_policy
                let mu_authored =
                    check_prev_input_authored(mu, &last.txid, last.vout, &last.owner_policy);
                if !mu_authored {
                    continue;
                }
                if let Some(mu_op) = mu.get("owner_policy") {
                    if !canonical_eq(mu_op, &last.owner_policy) {
                        mempool_owner_changed = true;
                    }
                }
                // Detect role changes/removals in mempool
                for role in &["grant", "cred", "notary", "release"] {
                    let old_hash = last
                        .value
                        .get("link")
                        .and_then(|l| l.get(*role))
                        .and_then(|v| canonical_role_policy_hash(v).ok());
                    let new_hash = mu_val
                        .get("link")
                        .and_then(|l| l.get(*role))
                        .and_then(|v| canonical_role_policy_hash(v).ok());
                    if old_hash != new_hash {
                        mempool_role_changes.insert((*role).to_string(), new_hash);
                    }
                }
                // Detect 0x0b break in mempool
                if let Ok(Some(OpReturnDecoded::Frame(f))) = extract_tx_slnk_frame(mu) {
                    if !f.advisory && f.action == 0x0b {
                        if let Some(hc) = f.h_c {
                            if hc <= tip_h + 1 {
                                let ni = mu.get("prev_input").and_then(|pi| {
                                    Some((
                                        pi.get("txid")?.as_str()?.to_string(),
                                        pi.get("vout")?.as_u64()?,
                                    ))
                                });
                                breaks.push(NameBreakRecord {
                                    commitment_hex: hex::encode(f.commitment),
                                    h_c: hc,
                                    anchor_height: tip_h + 1,
                                    txid: mu["txid"].as_str().unwrap_or("").to_string(),
                                    name_input: ni,
                                    in_mempool: true,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // Check SL-IDEN-003 pairwise key & dormant policy-pin disjointness on tip value
    let op_for_disj = if last.owner_policy.get("kind").and_then(|v| v.as_str())
        == Some("unknown_unspent_spk")
    {
        None
    } else {
        Some(&last.owner_policy)
    };
    check_name_disjointness(
        &last.value,
        op_for_disj,
        opts.disclosed_role_policies,
        opts.disclosed_bip340_keys,
    )?;

    Ok(ResolvedName {
        name: name.to_string(),
        registration: reg,
        reg_txid,
        reg_vout,
        owner_policy: last.owner_policy,
        value: last.value,
        latest_txid: last.txid,
        latest_height: last.confirmed_height,
        eval_height: eval_h,
        expires_at_height: effective_expiry.min(computed_expiry),
        writer_verified: last.writer_verified_at_step,
        history: steps,
        breaks,
        rebind_frames,
        has_unresolved_0x13,
        has_forward_critical,
        detected_origin_id,
        mempool_role_changes,
        mempool_owner_changed,
    })
}

fn check_prev_input_authored(
    upd: &Value,
    prev_txid: &str,
    prev_vout: u64,
    prev_owner_policy: &Value,
) -> bool {
    let Some(pi) = upd.get("prev_input").and_then(|v| v.as_object()) else {
        return false;
    };
    if pi.get("txid").and_then(|v| v.as_str()) != Some(prev_txid)
        || pi.get("vout").and_then(|v| v.as_u64()) != Some(prev_vout)
    {
        return false;
    }
    let Some(wp) = pi.get("witness_policy") else {
        return false;
    };
    if !canonical_eq(wp, prev_owner_policy) {
        return false;
    }
    let Some(shs) = pi.get("sighash_bytes").and_then(|v| v.as_array()) else {
        return false;
    };
    if shs.is_empty() {
        return false;
    }
    shs.iter().all(|b| b.as_u64() == Some(0x01))
}

fn is_update_owner_authored(upd: &Value, prev: Option<&Value>, is_first: bool) -> bool {
    if is_first {
        return upd
            .get("firstupdate_self_funded")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    }
    let Some(p) = prev else {
        return false;
    };
    let ptx = p.get("txid").and_then(|v| v.as_str()).unwrap_or("");
    let pvo = p.get("vout").and_then(|v| v.as_u64()).unwrap_or(0);
    let Some(pop) = p.get("owner_policy") else {
        return false;
    };
    check_prev_input_authored(upd, ptx, pvo, pop)
}

/// Resolve a role policy (`grant`, `cred`, `notary`, `release`) on a `ResolvedName`,
/// enforcing history continuity from `recent_block_height` through tip + mempool (`SL-IDEN-004`),
/// canonical `64-hex <-> {"p": H}` equivalence, and `presented_role_policy` preimage matching (`SL-IDEN-003`).
/// Returns `(resolved_threshold_policy, canonical_policy_hash)`.
pub fn resolve_role_policy(
    resolved: &ResolvedName,
    role: &str,
    presented_role_policy: Option<&Value>,
    recent_block_height: Option<u64>,
    chain: &Value,
    mut journal: Option<&mut FencedJournal>,
) -> Result<(Value, String), String> {
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let now = chain.get("now").and_then(|v| v.as_u64()).unwrap_or(0);

    // Determine canonical policy hash at tip
    let tip_role_val = resolved.value.get("link").and_then(|l| l.get(role));
    let tip_hash = tip_role_val.and_then(|v| canonical_role_policy_hash(v).ok());

    // Check mempool role changes first!
    if resolved.mempool_role_changes.contains_key(role) {
        if let Some(ref th) = tip_hash {
            if let Some(j) = journal.as_deref_mut() {
                let subj = json!({
                    "subject_kind": "role",
                    "name": resolved.name,
                    "registration": resolved.registration,
                    "role": role,
                    "policy_sha256": th,
                    "retired_before_height": tip_h + 1,
                });
                let _ = j.record_closure(subj, "NAME_ROLE_CHANGED", now, Some(tip_h), None);
            }
        }
        return Err("NAME_ROLE_CHANGED".to_string());
    }

    // Check recent_block_height history continuity (including A -> B -> A detection!)
    if let Some(rbh) = recent_block_height {
        // Find role policy hash active at rbh
        let mut at_rbh_hash: Option<String> = None;
        let mut at_rbh_op: Option<&Value> = None;
        let mut retired_h: Option<u64> = None;

        for st in &resolved.history {
            let st_hash = st
                .value
                .get("link")
                .and_then(|l| l.get(role))
                .and_then(|v| canonical_role_policy_hash(v).ok());
            if st.confirmed_height <= rbh {
                at_rbh_hash = st_hash;
                at_rbh_op = Some(&st.owner_policy);
            } else {
                // Step strictly after rbh
                if let Some(ref op0) = at_rbh_op {
                    if !canonical_eq(&st.owner_policy, op0) {
                        return Err("NAME_OWNER_MISMATCH".to_string());
                    }
                }
                if st_hash != at_rbh_hash {
                    if retired_h.is_none() {
                        retired_h = Some(st.confirmed_height);
                    }
                }
            }
        }

        if let Some(ret_h) = retired_h {
            if let Some(ref old_h) = at_rbh_hash {
                if let Some(j) = journal.as_deref_mut() {
                    let subj = json!({
                        "subject_kind": "role",
                        "name": resolved.name,
                        "registration": resolved.registration,
                        "role": role,
                        "policy_sha256": old_h,
                        "retired_before_height": ret_h,
                    });
                    let _ = j.record_closure(subj, "NAME_ROLE_CHANGED", now, Some(tip_h), None);
                }
            }
            return Err("NAME_ROLE_CHANGED".to_string());
        }
    }

    let Some(rv) = tip_role_val else {
        return Err("NAME_ROLE_CHANGED".to_string());
    };
    let canon_hash = canonical_role_policy_hash(rv)?;

    // Check journaled role closures against resolved.eval_height (supports historical credentials < h_c!)
    if let Some(ref j) = journal {
        j.check_role_closure(
            &resolved.name,
            &resolved.reg_txid,
            resolved.reg_vout,
            role,
            &canon_hash,
            Some(resolved.eval_height),
            recent_block_height,
        )?;
    }

    // Expand direct 64-hex or {"p": H}
    let resolved_policy = if let Some(k) = rv.as_str() {
        let pol = json!({"m": 1, "pks": [k]});
        if let Some(pres) = presented_role_policy {
            let pres_bytes = jcs_encode(pres).map_err(|_| "WIRE_SIGNATURE".to_string())?;
            if sha256_hex(pres_bytes.as_bytes()) != canon_hash {
                return Err("WIRE_SIGNATURE".to_string());
            }
        }
        pol
    } else if let Some(pin_h) = rv.get("p").and_then(|v| v.as_str()) {
        let pres = presented_role_policy.ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        let pres_bytes = jcs_encode(pres).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        if sha256_hex(pres_bytes.as_bytes()) != pin_h {
            return Err("WIRE_SIGNATURE".to_string());
        }
        // Re-check SL-IDEN-003 disjointness with expanded policy!
        let mut disc = HashMap::new();
        disc.insert(role.to_string(), pres.clone());
        check_name_disjointness(&resolved.value, Some(&resolved.owner_policy), &disc, &[])?;
        pres.clone()
    } else {
        return Err("NAME_VALUE_INVALID".to_string());
    };

    Ok((resolved_policy, canon_hash))
}

/// Check if a `0x0b` break on `resolved` closes `(role, policy_obj)` at `eval_height` (`SL-CONT-009`).
/// Reconstructs `seallink-credential-break/1` directly from chain history (`genesis`, `issuer: {name, registration}`,
/// `role`, `compromised_policy`, `name_input`, `h_c`) and matches its `typed_digest` against the `0x0b` frame!
pub fn check_0x0b_breaks(
    resolved: &ResolvedName,
    eval_height: u64,
    role: &str,
    policy_obj: &Value,
    policy_hash: &str,
    genesis: &str,
    mut journal: Option<&mut FencedJournal>,
    chain: &Value,
) -> Result<(), String> {
    let tip_h = chain.get("tip_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let now = chain.get("now").and_then(|v| v.as_u64()).unwrap_or(0);

    // Strip optional "alg" from candidate policy so it strictly matches ThresholdPolicy
    let comp_pol = if let Some(obj) = policy_obj.as_object() {
        let mut m = serde_json::Map::new();
        if let Some(mv) = obj.get("m") {
            m.insert("m".to_string(), mv.clone());
        }
        if let Some(pks) = obj.get("pks") {
            m.insert("pks".to_string(), pks.clone());
        }
        Value::Object(m)
    } else {
        policy_obj.clone()
    };

    let mut min_matching_hc: Option<(u64, String)> = None;
    for br in &resolved.breaks {
        let Some((ref ni_tx, ni_vo)) = br.name_input else {
            continue;
        };
        let break_obj = json!({
            "type": "seallink-credential-break/1",
            "genesis": genesis,
            "issuer": {
                "name": resolved.name,
                "registration": resolved.registration,
            },
            "role": role,
            "compromised_policy": comp_pol,
            "name_input": {
                "txid": ni_tx,
                "vout": ni_vo,
            },
            "h_c": br.h_c,
        });
        let Ok(dig) = crate::crypto::signing_digest(&break_obj) else {
            continue;
        };
        if hex::encode(dig) == br.commitment_hex {
            match &min_matching_hc {
                None => min_matching_hc = Some((br.h_c, br.txid.clone())),
                Some((prev_hc, _)) if br.h_c < *prev_hc => {
                    min_matching_hc = Some((br.h_c, br.txid.clone()));
                }
                _ => {}
            }
        }
    }

    if let Some((hc, br_txid)) = min_matching_hc {
        if eval_height >= hc {
            if let Some(j) = journal.as_deref_mut() {
                let subj = json!({
                    "subject_kind": "role",
                    "name": resolved.name,
                    "registration": resolved.registration,
                    "role": role,
                    "policy_sha256": policy_hash,
                    "cutoff_height": hc,
                });
                let _ = j.record_closure(
                    subj,
                    "CRED_ISSUER_CLOSED",
                    now,
                    Some(tip_h),
                    Some(&br_txid),
                );
            }
            return Err("CRED_ISSUER_CLOSED".to_string());
        }
    }
    Ok(())
}

// ============================================================================
// Manifest Resolution & Monotonicity (SPEC-03 §3.2, SL-IDEN-008)
// ============================================================================

pub fn resolve_manifest(
    resolved: &ResolvedName,
    manifests_map: Option<&Value>,
    inline_manifest: Option<&Value>,
    chain: &Value,
    cfg: &VerifierConfig,
    journal: Option<&mut FencedJournal>,
) -> Result<Value, String> {
    resolve_manifest_with_persist(
        resolved,
        manifests_map,
        inline_manifest,
        chain,
        cfg,
        journal,
        false,
    )
}

pub fn resolve_manifest_with_persist(
    resolved: &ResolvedName,
    manifests_map: Option<&Value>,
    inline_manifest: Option<&Value>,
    chain: &Value,
    cfg: &VerifierConfig,
    mut journal: Option<&mut FencedJournal>,
    persist_head: bool,
) -> Result<Value, String> {
    let m_pin = resolved
        .value
        .get("m")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "MANIFEST_UNAVAILABLE".to_string())?;
    let expected_hash = m_pin
        .get("h")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "MANIFEST_UNAVAILABLE".to_string())?;
    let expected_seq = m_pin
        .get("s")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "MANIFEST_UNAVAILABLE".to_string())?;

    // Lookup manifest: inline -> manifests_map[expected_hash] -> manifests_map[name] -> chain.manifests[...]
    let manifest_val = inline_manifest
        .or_else(|| {
            manifests_map.and_then(|m| {
                m.get(expected_hash)
                    .or_else(|| m.get(&resolved.name))
            })
        })
        .or_else(|| {
            chain.get("manifests").and_then(|m| {
                m.get(expected_hash)
                    .or_else(|| m.get(&resolved.name))
            })
        })
        .ok_or_else(|| "MANIFEST_UNAVAILABLE".to_string())?;

    // Wire-validate manifest
    verify_wire_object(
        manifest_val,
        Some("seallink-manifest/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;

    // Verify SHA-256, name, network, seq
    let ca = content_addr(manifest_val).map_err(|_| "MANIFEST_MISMATCH".to_string())?;
    if ca != expected_hash {
        return Err("MANIFEST_MISMATCH".to_string());
    }
    if manifest_val.get("owner").and_then(|v| v.as_str()) != Some(resolved.name.as_str()) {
        return Err("MANIFEST_MISMATCH".to_string());
    }
    if manifest_val.get("network").and_then(|v| v.as_str()) != Some(cfg.pinned_network.as_str()) {
        return Err("MANIFEST_MISMATCH".to_string());
    }
    if manifest_val.get("seq").and_then(|v| v.as_u64()) != Some(expected_seq) {
        return Err("MANIFEST_MISMATCH".to_string());
    }

    // SL-IDEN-003: validate disclosed manifest.role_policies against owner_policy & name value!
    if let Some(rp_map) = manifest_val.get("role_policies").and_then(|v| v.as_object()) {
        let mut disc_roles: HashMap<String, Value> = HashMap::new();
        for (rk, rv) in rp_map {
            disc_roles.insert(rk.clone(), rv.clone());
        }
        if !disc_roles.is_empty() {
            check_name_disjointness(&resolved.value, Some(&resolved.owner_policy), &disc_roles, &[])?;
        }
    }

    // Check SL-IDEN-008 monotonicity, rollback, reorg, and removed_sets against FencedJournal
    if let Some(j) = journal.as_deref_mut() {
        j.check_continuity()?;
        let key = (
            resolved.name.clone(),
            resolved.reg_txid.clone(),
            resolved.reg_vout,
        );
        let new_sets = extract_manifest_sets(manifest_val);
        let mut updated_removed: HashMap<String, u64> = HashMap::new();
        let mut need_append = true;

        if let Some(prev) = j.manifest_heads.get(&key).cloned() {
            updated_removed = prev.removed_sets.clone();

            // Check whether old anchoring_txid is still active on chain!
            let anchor_still_active = if let Some(flag) = prev.anchoring_txid_active {
                flag
            } else if prev.anchoring_txid.is_empty() {
                true
            } else {
                // Check if prev.anchoring_txid is in resolved.history OR confirmed in chain.txs
                resolved
                    .history
                    .iter()
                    .any(|s| s.txid == prev.anchoring_txid)
                    || chain
                        .get("txs")
                        .and_then(|m| m.get(&prev.anchoring_txid))
                        .and_then(|tx| tx_confirmed_height(tx, chain))
                        .is_some()
            };

            if anchor_still_active {
                if expected_seq < prev.seq {
                    return Err("MANIFEST_ROLLBACK".to_string());
                }
                if expected_seq == prev.seq {
                    if expected_hash != prev.manifest_sha256 {
                        return Err("MANIFEST_ROLLBACK".to_string());
                    }
                    need_append = false;
                } else {
                    // expected_seq > prev.seq: check every retained/removed/reintroduced set!
                    for (sname, (prev_sseq, prev_ssha)) in &prev.sets {
                        match new_sets.get(sname) {
                            Some((new_sseq, new_ssha)) => {
                                if *new_sseq < *prev_sseq
                                    || (*new_sseq == *prev_sseq && new_ssha != prev_ssha)
                                {
                                    return Err("MANIFEST_ROLLBACK".to_string());
                                }
                            }
                            None => {
                                // Set was omitted -> record durable removal mark at highest seen seq!
                                let cur = updated_removed.entry(sname.clone()).or_insert(0);
                                if *prev_sseq > *cur {
                                    *cur = *prev_sseq;
                                }
                            }
                        }
                    }
                }
            }
            // Even across reorgs, retained removal marks MUST still be enforced!
            for (sname, (new_sseq, _)) in &new_sets {
                if let Some(&rem_seq) = updated_removed.get(sname) {
                    if *new_sseq <= rem_seq {
                        return Err("MANIFEST_ROLLBACK".to_string());
                    }
                }
            }
        }

        if need_append && persist_head {
            let mut body = serde_json::Map::new();
            body.insert("name".into(), Value::String(resolved.name.clone()));
            body.insert("registration".into(), resolved.registration.clone());
            body.insert("seq".into(), json!(expected_seq));
            body.insert("manifest_sha256".into(), Value::String(expected_hash.to_string()));
            body.insert(
                "anchoring_txid".into(),
                Value::String(resolved.latest_txid.clone()),
            );
            if !new_sets.is_empty() {
                let mut smap = serde_json::Map::new();
                for (sn, (ss, sh)) in &new_sets {
                    smap.insert(sn.clone(), json!({"seq": ss, "sha256": sh}));
                }
                body.insert("sets".into(), Value::Object(smap));
            }
            if !updated_removed.is_empty() {
                let mut rmap = serde_json::Map::new();
                for (sn, ss) in &updated_removed {
                    rmap.insert(sn.clone(), json!(ss));
                }
                body.insert("removed_sets".into(), Value::Object(rmap));
            }
            j.append("manifest-head", Value::Object(body))?;
        }
    }

    Ok(manifest_val.clone())
}

fn extract_manifest_sets(manifest: &Value) -> HashMap<String, (u64, String)> {
    let mut out = HashMap::new();
    if let Some(sets) = manifest.get("sets").and_then(|v| v.as_object()) {
        for (k, v) in sets {
            if let (Some(seq), Some(sha)) = (
                v.get("seq").and_then(|x| x.as_u64()),
                v.get("sha256").and_then(|x| x.as_str()),
            ) {
                out.insert(k.clone(), (seq, sha.to_string()));
            }
        }
    }
    out
}

// ============================================================================
// Unified Chain-Anchored Set Entry Verification (SPEC-03 §3.1)
// ============================================================================

pub fn expected_set_depth(set_kind: &str) -> Result<(usize, &'static str), String> {
    match set_kind {
        "auth" => Ok((16, "seallink-auth-entry/1")),
        "devices" => Ok((16, "seallink-device-entry/1")),
        "certs" => Ok((20, "seallink-cert-entry/1")),
        "members" => Ok((34, "seallink-member-entry/1")),
        _ => Err("WIRE_MEMBER".to_string()),
    }
}

pub fn set_unpinned_refusal(set_kind: &str) -> &'static str {
    match set_kind {
        "auth" => "AUTH_KEY_UNPINNED",
        _ => "MANIFEST_MISMATCH",
    }
}

/// Unified chain-anchored `verify_set_entry` (`SPEC-03 §3.1`):
/// Resolves owner name -> manifest -> checks `head` against `manifest.sets[set_kind]` ->
/// verifies salted sparse Merkle proof -> checks SL-IDEN-003 BIP-340 key disjointness ->
/// evaluates `entry.seal` (for auth/devices/members) at `>= max(required_depth, operator_min_depth)`.
pub fn verify_set_entry(
    entry_proof: &Value,
    set_kind: &str,
    owner_name: &str,
    chain: &Value,
    cfg: &VerifierConfig,
    expected_registration: Option<&Value>,
    expected_owner_policy: Option<&Value>,
    owner_manifest: Option<&Value>,
    manifests_map: Option<&Value>,
    required_depth: u64,
    mut journal: Option<&mut FencedJournal>,
) -> Result<(ResolvedName, Value, Value), String> {
    let (depth, expected_entry_type) = expected_set_depth(set_kind)?;
    let unpinned_code = set_unpinned_refusal(set_kind);

    // 1. Validate outer proof container shape, then wire-validate head and entry FIRST
    // so head.type / entry.type mismatches produce WIRE_TYPE (not WIRE_MEMBER).
    let Some(ep_obj) = entry_proof.as_object() else {
        return Err("WIRE_MEMBER".to_string());
    };
    if ep_obj.len() != 3
        || !ep_obj.contains_key("head")
        || !ep_obj.contains_key("entry")
        || !ep_obj.contains_key("proof")
    {
        return Err("WIRE_MEMBER".to_string());
    }
    let head = &entry_proof["head"];
    let entry = &entry_proof["entry"];
    let merkle_proof = &entry_proof["proof"];

    verify_wire_object(
        head,
        Some("seallink-set-head/1"),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    verify_wire_object(
        entry,
        Some(expected_entry_type),
        &cfg.enabled_modules,
        &cfg.allowed_fido2_origins,
    )?;
    // Validate unified SetEntryMerkleProof structure (16..=34 steps -> WIRE_MEMBER)
    let Some(mp_obj) = merkle_proof.as_object() else {
        return Err("WIRE_MEMBER".to_string());
    };
    let Some(steps_arr) = mp_obj.get("steps").and_then(|v| v.as_array()) else {
        return Err("WIRE_MEMBER".to_string());
    };
    if steps_arr.len() < 16 || steps_arr.len() > 34 {
        return Err("WIRE_MEMBER".to_string());
    }

    // 2. Resolve owner name + manifest
    let empty_roles = HashMap::new();
    let mut disclosed_b340: Vec<String> = Vec::new();
    if (set_kind == "auth" || set_kind == "devices")
        && entry.get("alg").is_none()
    {
        if let Some(k) = entry.get("key").and_then(|v| v.as_str()) {
            disclosed_b340.push(k.to_string());
        }
    }
    let opts = ResolveNameOpts {
        expected_registration,
        expected_owner_policy,
        at_height: None,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: false,
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &disclosed_b340,
    };
    let resolved = resolve_name(owner_name, chain, cfg, &opts)?;
    let manifest = resolve_manifest(
        &resolved,
        manifests_map,
        owner_manifest,
        chain,
        cfg,
        journal.as_deref_mut(),
    )?;

    // 3. Verify head matches confirmed manifest.sets[set_kind]
    let missing_set_code = match set_kind {
        "auth" => "AUTH_KEY_UNPINNED",
        "devices" => "DEVICE_UNAUTHORIZED",
        _ => "MANIFEST_MISMATCH",
    };
    let set_pin = manifest
        .get("sets")
        .and_then(|s| s.get(set_kind))
        .and_then(|v| v.as_object())
        .ok_or_else(|| missing_set_code.to_string())?;
    let pin_sha = set_pin
        .get("sha256")
        .and_then(|v| v.as_str())
        .ok_or_else(|| unpinned_code.to_string())?;
    let pin_seq = set_pin
        .get("seq")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| unpinned_code.to_string())?;

    let head_ca = content_addr(head).map_err(|_| unpinned_code.to_string())?;
    if head_ca != pin_sha
        || head.get("seq").and_then(|v| v.as_u64()) != Some(pin_seq)
        || head.get("set_kind").and_then(|v| v.as_str()) != Some(set_kind)
        || head.get("owner").and_then(|v| v.as_str()) != Some(owner_name)
        || head.get("network").and_then(|v| v.as_str()) != Some(cfg.pinned_network.as_str())
    {
        return Err(unpinned_code.to_string());
    }

    // 4. Verify entry owner & network match
    if entry.get("owner").and_then(|v| v.as_str()) != Some(owner_name)
        || entry.get("network").and_then(|v| v.as_str()) != Some(cfg.pinned_network.as_str())
    {
        return Err(unpinned_code.to_string());
    }

    // 5. Verify fixed-depth salted sparse Merkle proof
    let root_hex = head
        .get("merkle_root")
        .and_then(|v| v.as_str())
        .ok_or_else(|| unpinned_code.to_string())?;
    if !salted_set_merkle_verify(entry, root_hex, merkle_proof, depth) {
        return Err(unpinned_code.to_string());
    }

    // 6. Evaluate entry.seal (present on auth, devices, members)
    if let Some(seal) = entry.get("seal") {
        evaluate_seal(seal, chain, cfg, required_depth, journal)?;
    }

    Ok((resolved, manifest, entry.clone()))
}

/// Verify a `MemberEntryProof` against `operator_name`'s confirmed `manifest.sets.members`,
/// confirming exact `NamePin` equality (`name`, `registration`, `owner_policy`).
pub fn verify_member_entry_proof(
    member_proof: &Value,
    member_pin: &Value,
    operator_name: &str,
    chain: &Value,
    cfg: &VerifierConfig,
    expected_operator_reg: Option<&Value>,
    expected_operator_policy: Option<&Value>,
    operator_manifest: Option<&Value>,
    manifests_map: Option<&Value>,
    required_depth: u64,
    journal: Option<&mut FencedJournal>,
) -> Result<Value, String> {
    let (_resolved, _manifest, entry) = verify_set_entry(
        member_proof,
        "members",
        operator_name,
        chain,
        cfg,
        expected_operator_reg,
        expected_operator_policy,
        operator_manifest,
        manifests_map,
        required_depth,
        journal,
    )?;

    if entry.get("name") != member_pin.get("name")
        || entry.get("registration") != member_pin.get("registration")
        || !match (entry.get("owner_policy"), member_pin.get("owner_policy")) {
            (Some(a), Some(b)) => canonical_eq(a, b),
            _ => false,
        }
    {
        return Err("MANIFEST_MISMATCH".to_string());
    }

    Ok(entry)
}
