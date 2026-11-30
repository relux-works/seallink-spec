//! Runners for SPEC-02 ChainView, seals, names and issuer roles (sl-chain): `init_verifier`,
//! `chain_obs`, `seal`, `single_use_seal`, `name_resolve`, `issuer_role` (RUNNERS.md §4.2).

use crate::case::Case;
use crate::config::VerifierConfig;
use crate::outcome::Outcome;
use crate::registry::Registry;
use sl_chain::{
    check_chain_observation, check_rebracket, evaluate_seal, evaluate_single_use_seal, resolve_manifest, resolve_name, resolve_role_policy, validate_verifier_config, verify_issuer_role_at_height,
    ChainConfig, ChainView, FencedJournal, IssuerRoleOptions, Outpoint, Refusal, ResolveOptions, RoleOptions,
};
use sl_core::Value;

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("init_verifier", run_init_verifier);
    reg.register("chain_obs", run_chain_obs);
    reg.register("seal", run_seal);
    reg.register("single_use_seal", run_single_use_seal);
    reg.register("name_resolve", run_name_resolve);
    reg.register("issuer_role", run_issuer_role);
}

/// The chain-layer configuration of a case's verifier (RUNNERS.md §2 defaults + overrides).
pub fn chain_config(cfg: &VerifierConfig) -> ChainConfig {
    ChainConfig {
        pinned_network: cfg.pinned_network.clone(),
        pinned_genesis: cfg.pinned_genesis.clone(),
        require_observation_bracket: cfg.require_observation_bracket,
        lag_blocks: cfg.lag_blocks,
        future_bound_secs: cfg.future_header_bound_secs,
        operator_min_depth: cfg.operator_min_depth,
        max_history_steps: cfg.max_history_steps,
    }
}

/// `Refusal` -> `REFUSE code` (with its diagnostic).
pub fn refusal(r: Refusal) -> Outcome {
    Outcome::refuse(r.code).with_detail(r.detail)
}

/// Optional runner `journal` input -> `FencedJournal` (a malformed journal refuses with the
/// journal's code).
pub fn journal_input(case: &Case) -> Result<Option<FencedJournal>, Refusal> {
    match case.input("journal") {
        None | Some(Value::Null) => Ok(None),
        Some(j) => FencedJournal::from_value(j).map(Some),
    }
}

fn outpoint_input(case: &Case, key: &str) -> Result<Option<Outpoint>, String> {
    match case.input(key) {
        None => Ok(None),
        Some(v) => Outpoint::from_value(v).map(Some).ok_or_else(|| format!("{key}: malformed outpoint")),
    }
}

/// `init_verifier`: validates verifier constructor pins.
fn run_init_verifier(case: &Case) -> Outcome {
    let cfg = case.config();
    match validate_verifier_config(&chain_config(&cfg), &cfg.trusted_origin_issuer_pins) {
        Ok(()) => Outcome::admit(),
        Err(r) => refusal(r),
    }
}

/// `chain_obs`: `check_rebracket(chain, risk_class)` if `rebracket` else
/// `check_chain_observation(chain, risk_class)`.
fn run_chain_obs(case: &Case) -> Outcome {
    let cfg = case.config();
    let view = ChainView::from_value(case.input("chain").unwrap_or(&Value::Null));
    let cc = chain_config(&cfg);
    let r = if case.input_bool_or("rebracket", false) { check_rebracket(&view, &cc, cfg.risk_class) } else { check_chain_observation(&view, &cc, cfg.risk_class) };
    match r {
        Ok(o) => Outcome::admit().with_detail(format!("tip_age {}", o.tip_age)),
        Err(r) => refusal(r),
    }
}

/// `seal`: `evaluate_seal(seal, chain, required_depth)` with `max(required_depth, operator_min_depth)`.
fn run_seal(case: &Case) -> Outcome {
    let cfg = case.config();
    let view = ChainView::from_value(case.input("chain").unwrap_or(&Value::Null));
    let Ok(seal) = case.require("seal") else { return Outcome::harness_error("missing seal") };
    match evaluate_seal(&view, &chain_config(&cfg), seal, cfg.required_depth).and_then(|s| s.into_result()) {
        Ok((h, d)) => Outcome::admit().with_detail(format!("unspent, confirmed at {h}, depth {d}")),
        Err(r) => refusal(r),
    }
}

/// `single_use_seal`: `evaluate_single_use_seal(seal, use_txid, invocation_content_addr, required_depth, chain)`.
fn run_single_use_seal(case: &Case) -> Outcome {
    let cfg = case.config();
    let view = ChainView::from_value(case.input("chain").unwrap_or(&Value::Null));
    let Ok(seal) = case.require("seal") else { return Outcome::harness_error("missing seal") };
    let Some(ca) = case.input_str("invocation_content_addr").and_then(sl_core::hex32) else {
        return Outcome::harness_error("invocation_content_addr: expected hex64");
    };
    match evaluate_single_use_seal(&view, &chain_config(&cfg), seal, case.input_str("use_txid"), &ca, cfg.required_depth).and_then(|s| s.into_result()) {
        Ok(t) => Outcome::admit().with_detail(format!("ready_once via {t}")),
        Err(r) => refusal(r),
    }
}

/// `name_resolve`: `resolve_name(...)`; if `check_role`, `resolve_role_policy(...)`; if
/// `check_manifest`, `resolve_manifest(...)`.
fn run_name_resolve(case: &Case) -> Outcome {
    let cfg = case.config();
    let cc = chain_config(&cfg);
    let view = ChainView::from_value(case.input("chain").unwrap_or(&Value::Null));
    let Some(name) = case.input_str("name") else { return Outcome::harness_error("missing name") };
    let expected_registration = match outpoint_input(case, "expected_registration") {
        Ok(r) => r,
        Err(e) => return Outcome::harness_error(e),
    };
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let opts = ResolveOptions {
        at_height: case.input_u64("at_height"),
        expected_registration,
        expected_owner_policy: case.input("expected_owner_policy").cloned(),
        require_writer: cfg.require_writer,
        require_history: cfg.require_history,
        max_history_steps: Some(cfg.max_history_steps),
        ..Default::default()
    };
    let resolved = match resolve_name(&view, &cc, name, &opts) {
        Ok(r) => r,
        Err(r) => return refusal(r),
    };
    if let Some(role) = case.input_str("check_role") {
        let ropts = RoleOptions {
            recent_block_height: case.input_u64("recent_block_height"),
            presented_role_policy: case.input("presented_role_policy").cloned(),
            ..Default::default()
        };
        let write = journal.is_some();
        // SPEC-GAP CONF-CJ-G4
        if let Err(r) = resolve_role_policy(&view, &resolved, role, &ropts, journal.as_mut(), write) {
            return refusal(r);
        }
    }
    if case.input_bool_or("check_manifest", false) {
        if let Err(r) = resolve_manifest(&view, &resolved, case.input("manifests"), journal.as_mut(), true) {
            return refusal(r);
        }
    }
    Outcome::admit().with_detail(format!("{} @ {} (writer_verified {})", resolved.name, resolved.target().height, resolved.writer_verified()))
}

/// `issuer_role`: `verify_issuer_role_at_height(issuer_pin, envelope, role, anchor_height, chain, ...)`.
fn run_issuer_role(case: &Case) -> Outcome {
    let cfg = case.config();
    let view = ChainView::from_value(case.input("chain").unwrap_or(&Value::Null));
    let (Ok(pin), Ok(env), Some(role), Some(h)) = (case.require("issuer_pin"), case.require("envelope"), case.input_str("role"), case.input_u64("anchor_height")) else {
        return Outcome::harness_error("missing issuer_pin / envelope / role / anchor_height");
    };
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let opts = IssuerRoleOptions { resolve_at_tip: case.input_bool_or("resolve_at_tip", false), ..IssuerRoleOptions::new() };
    match verify_issuer_role_at_height(&view, &chain_config(&cfg), pin, env, role, h, journal.as_mut(), &opts) {
        Ok(r) => Outcome::admit().with_detail(format!("{} {} policy {}", r.resolved.name, role, r.role.policy_sha256)),
        Err(r) => refusal(r),
    }
}
