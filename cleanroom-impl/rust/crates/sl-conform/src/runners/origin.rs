//! Runners for SPEC-04 origin & guardianship (sl-origin), RUNNERS.md §4.4:
//!
//! * `origin_status` (both suites): `verify_origin_and_status(chain, origin_bundle, ...)` with
//!   `forbid_ward = false` (RUNNERS.md §3.2); returns `ADMIT_WARD` / `ADMIT_AUTONOMOUS` or
//!   `REFUSE`, then checks the optional post-condition assertions `expect_active_name`,
//!   `expect_rebind_outcome`, `expect_recovery_burned`, `expect_recovery_outcome`. A failed
//!   post-condition is a harness failure (it never equals an expected outcome).
//!
//! [`origin_config`] builds the SPEC-04 verifier configuration of a case for every other
//! origin-aware runner.

use crate::case::Case;
use crate::config::VerifierConfig;
use crate::outcome::Outcome;
use crate::registry::Registry;
use crate::runners::chain::{chain_config, journal_input, refusal};
use sl_core::Value;
use sl_origin::{verify_origin_and_status, Capacity, OriginConfig, OriginOptions, OriginStatus};

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("origin_status", run_origin_status);
}

/// The SPEC-04 verifier configuration of a case (RUNNERS.md §2 defaults + overrides).
pub fn origin_config(cfg: &VerifierConfig) -> OriginConfig {
    OriginConfig {
        chain: chain_config(cfg),
        trusted_origin_issuer_pins: cfg.trusted_origin_issuer_pins.clone(),
        required_depth: cfg.required_depth,
        max_automaton_steps: cfg.max_automaton_steps,
        enabled_modules: cfg.enabled_modules.clone(),
        allowed_fido2_origins: cfg.allowed_fido2_origins.clone(),
    }
}

/// Check the optional post-conditions against a verified status; `Err` names the first mismatch.
fn postconditions(case: &Case, st: &OriginStatus) -> Result<(), String> {
    if let Some(want) = case.input("expect_active_name") {
        let want = want.as_str().ok_or("expect_active_name must be a string")?;
        if st.active_name() != want {
            return Err(format!("active name {:?} != expected {want:?}", st.active_name()));
        }
    }
    if let Some(want) = case.input("expect_recovery_burned") {
        let want = want.as_bool().ok_or("expect_recovery_burned must be boolean")?;
        if st.recovery_burned != want {
            return Err(format!("recovery_burned {} != expected {want}", st.recovery_burned));
        }
    }
    if let Some(want) = case.input("expect_recovery_outcome") {
        let want = want.as_str().ok_or("expect_recovery_outcome must be a string")?;
        let got = st.recovery_outcome.map(|o| o.as_str());
        if got != Some(want) {
            return Err(format!("recovery_outcome {got:?} != expected {want:?}"));
        }
    }
    if let Some(want) = case.input("expect_rebind_outcome") {
        let want = want.as_str().ok_or("expect_rebind_outcome must be a string")?;
        let got = st.rebind_outcome.map(|o| o.as_str());
        if got != Some(want) {
            return Err(format!("rebind_outcome {got:?} != expected {want:?}"));
        }
    }
    Ok(())
}

/// `origin_status`: `verify_origin_and_status(...)` -> `ADMIT_WARD` / `ADMIT_AUTONOMOUS`.
fn run_origin_status(case: &Case) -> Outcome {
    let vc = case.config();
    if !vc.input_errors.is_empty() {
        return Outcome::harness_error(format!("{}: bad inputs: {:?}", case.id, vc.input_errors));
    }
    let cfg = origin_config(&vc);
    let view = sl_chain::ChainView::from_value(case.input("chain").unwrap_or(&Value::Null));
    let bundle = case.input("origin_bundle").unwrap_or(&Value::Null);
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let opts = OriginOptions {
        at_height: case.input_u64("at_height"),
        at_time: case.input_u64("at_time"),
        historical_existence_only: case.input_bool_or("historical_existence_only", false),
        forbid_ward: false,
        assert_binding_id: case.input_str("assert_binding_id").map(String::from),
    };
    match verify_origin_and_status(&view, &cfg, bundle, &opts, journal.as_mut()) {
        Ok(st) => match postconditions(case, &st) {
            Ok(()) => {
                let o = match st.capacity {
                    Capacity::Ward => Outcome::admit_ward(),
                    Capacity::Autonomous => Outcome::admit_autonomous(),
                };
                o.with_detail(format!("{} {} via {}", st.origin_class, st.capacity, st.active_name()))
            }
            Err(e) => Outcome::harness_error(format!("post-condition failed: {e}")),
        },
        Err(r) => refusal(r),
    }
}
