//! Runners for SPEC-05 contracts (sl-contracts), RUNNERS.md §4.4: `assent`,
//! `contract_assents`, `termination`, `verdict`.

use crate::case::Case;
use crate::config::VerifierConfig;
use crate::outcome::Outcome;
use crate::registry::Registry;
use crate::runners::chain::{chain_config, journal_input, refusal};
use crate::runners::wire::wire_options;
use sl_chain::ChainView;
use sl_contracts::{verify_assent, verify_contract_assents, verify_termination, verify_verdict, AssentAnchors, AssentBinding, AssentOptions, CoverageOptions, Ctx, OriginBundles};
use sl_core::Value;
use sl_origin::OriginConfig;

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("assent", run_assent);
    reg.register("contract_assents", run_contract_assents);
    reg.register("termination", run_termination);
    reg.register("verdict", run_verdict);
}

/// SPEC-04 configuration of a case's verifier (RUNNERS.md §2 defaults + overrides).
pub fn contracts_origin_config(cfg: &VerifierConfig) -> OriginConfig {
    OriginConfig {
        chain: chain_config(cfg),
        trusted_origin_issuer_pins: cfg.trusted_origin_issuer_pins.clone(),
        required_depth: cfg.required_depth,
        max_automaton_steps: cfg.max_automaton_steps,
        enabled_modules: cfg.enabled_modules.clone(),
        allowed_fido2_origins: cfg.allowed_fido2_origins.clone(),
    }
}

/// Shared per-case setup: chain view, SPEC-04 configuration and wire options.
struct Env {
    view: ChainView,
    origin: OriginConfig,
    wire: sl_wire::WireOptions,
}

impl Env {
    fn new(case: &Case) -> Env {
        let cfg = case.config();
        Env { view: ChainView::from_value(case.input("chain").unwrap_or(&Value::Null)), origin: contracts_origin_config(&cfg), wire: wire_options(&cfg) }
    }
    fn ctx(&self) -> Ctx<'_> {
        Ctx::new(&self.view, &self.origin, &self.wire)
    }
}

fn required<'a>(case: &'a Case, key: &str) -> Result<&'a Value, Outcome> {
    case.require(key).map_err(Outcome::harness_error)
}

/// `assent`: `verify_assent(...)` (BIP-340 party or ward `guardian_approvals[]`, historical
/// anchor check).
fn run_assent(case: &Case) -> Outcome {
    let (contract, assent) = match (required(case, "contract"), required(case, "assent")) {
        (Ok(c), Ok(a)) => (c, a),
        (Err(o), _) | (_, Err(o)) => return o,
    };
    let env = Env::new(case);
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let bundles = OriginBundles::single(case.input("origin_bundle"));
    let opts = AssentOptions {
        anchor_height: case.input_u64("anchor_height"),
        anchor_time: case.input_u64("anchor_time"),
        binding: AssentBinding {
            contract_anchor_txid: case.input_str("contract_anchor_txid"),
            assent_anchor_txid: case.input_str("assent_anchor_txid"),
            assent_batch_proof: case.input("assent_batch_proof").filter(|v| !v.is_null()),
        },
    };
    match verify_assent(&env.ctx(), contract, assent, &bundles, &opts, journal.as_mut()) {
        Ok(v) => Outcome::admit().with_detail(format!("party {} assent {}", v.party_id, sl_core::to_hex(&v.object_id))),
        Err(r) => refusal(r),
    }
}

/// `contract_assents`: `verify_contract_assents(...)` (full multi-party coverage, unique
/// `party_id`, ward parties via `origin_bundles_by_oid`).
fn run_contract_assents(case: &Case) -> Outcome {
    let (contract, assents) = match (required(case, "contract"), required(case, "assents")) {
        (Ok(c), Ok(a)) => (c, a),
        (Err(o), _) | (_, Err(o)) => return o,
    };
    let Some(assents) = assents.as_array() else { return Outcome::harness_error("assents: expected array") };
    let env = Env::new(case);
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let bundles = OriginBundles::from_inputs(case.input("origin_bundle"), case.input("origin_bundles_by_oid"), case.input("origin_bundles"));
    let opts = CoverageOptions {
        anchor_height: case.input_u64("anchor_height"),
        anchor_time: case.input_u64("anchor_time"),
        contract_anchor_txid: case.input_str("contract_anchor_txid"),
        assent_anchors: AssentAnchors::from_value(case.input("assent_anchors"), assents),
    };
    match verify_contract_assents(&env.ctx(), contract, assents, &bundles, &opts, journal.as_mut()) {
        Ok(v) => Outcome::admit().with_detail(format!("{} parties covered", v.len())),
        Err(r) => refusal(r),
    }
}

/// `termination`: `verify_termination(...)` (strict `termination_branch` signer separation,
/// `0x08` evidence).
fn run_termination(case: &Case) -> Outcome {
    let (contract, termination) = match (required(case, "contract"), required(case, "termination")) {
        (Ok(c), Ok(t)) => (c, t),
        (Err(o), _) | (_, Err(o)) => return o,
    };
    let env = Env::new(case);
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let bundles = OriginBundles::from_inputs(case.input("origin_bundle"), case.input("origin_bundles_by_oid"), None);
    match verify_termination(&env.ctx(), contract, termination, case.input_str("spend_txid"), &bundles, journal.as_mut()) {
        Ok(v) => Outcome::admit().with_detail(format!("branch {} by {:?}", v.branch, v.signer)),
        Err(r) => refusal(r),
    }
}

/// `verdict`: `verify_verdict(...)` (moderator violation verdict chain, `0x03` evidence).
fn run_verdict(case: &Case) -> Outcome {
    let (contract, verdict) = match (required(case, "contract"), required(case, "verdict")) {
        (Ok(c), Ok(v)) => (c, v),
        (Err(o), _) | (_, Err(o)) => return o,
    };
    let env = Env::new(case);
    match verify_verdict(&env.ctx(), contract, verdict, case.input("prev_verdict").filter(|v| !v.is_null()), case.input_str("anchor_txid")) {
        Ok(v) => Outcome::admit().with_detail(format!("verdict ordinal {}", v.ordinal)),
        Err(r) => refusal(r),
    }
}
