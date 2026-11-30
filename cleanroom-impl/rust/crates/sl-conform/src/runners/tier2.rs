//! Runners for PROFILE-artifact Tier-2 SPV name history (sl-tier2), RUNNERS.md §4.5:
//!
//! * `tier2_name_history` (security): module `artifact-notarization`, calls
//!   `verify_tier2_name_history_page(page, expected_owner_policy, cfg)` with the §2 defaults
//!   (`pinned_network`, `pinned_genesis`, `minimum_chainwork`, §2.1 modules) plus the optional
//!   `trusted_checkpoint`, `current_time` and `allow_unresolved_voluntary_rebind` inputs.
//!
//! `ADMIT` iff the page verifies and every supplied post-condition holds:
//! `expect_owner_authored` (per-update flags), `expect_next_cursor_owner_policy` (owner policy of
//! the latest name output), `expect_next_header_checkpoint` (verified header state at
//! `headers[-1]`), `expect_final_owner_policy_is_none`. A failed post-condition is a harness
//! failure (it never equals an expected outcome).

use crate::case::Case;
use crate::outcome::Outcome;
use crate::registry::Registry;
use sl_core::Value;
use sl_ledger::ScriptPolicy;
use sl_tier2::{verify_tier2_name_history_page, Tier2Config, Tier2PageResult, TrustedHeaderCheckpoint};

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("tier2_name_history", run_tier2_name_history);
}

fn config(case: &Case) -> Result<Tier2Config, String> {
    let vc = case.config();
    if !vc.input_errors.is_empty() {
        return Err(format!("{}: bad inputs: {:?}", case.id, vc.input_errors));
    }
    let current_time = match case.input("current_time") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().ok_or_else(|| format!("{}: current_time must be a non-negative integer", case.id))?),
    };
    let allow = match case.input("allow_unresolved_voluntary_rebind") {
        None => false,
        Some(v) => v.as_bool().ok_or_else(|| format!("{}: allow_unresolved_voluntary_rebind must be boolean", case.id))?,
    };
    Ok(Tier2Config {
        pinned_network: vc.pinned_network.clone(),
        pinned_genesis: vc.pinned_genesis.clone(),
        enabled_modules: vc.enabled_modules.clone(),
        trusted_checkpoint: case.input("trusted_checkpoint").cloned(),
        minimum_chainwork: vc.minimum_chainwork,
        current_time,
        allow_unresolved_voluntary_rebind: allow,
    })
}

/// Check the optional post-conditions against a verified page; `Err` names the first mismatch.
fn postconditions(case: &Case, r: &Tier2PageResult) -> Result<(), String> {
    if let Some(want) = case.input("expect_owner_authored") {
        let want: Option<Vec<bool>> = want.as_array().map(|a| a.iter().filter_map(Value::as_bool).collect());
        if want.as_deref() != Some(&r.owner_authored[..]) {
            return Err(format!("owner_authored {:?} != expected {want:?}", r.owner_authored));
        }
    }
    if let Some(want) = case.input("expect_next_cursor_owner_policy") {
        let want = ScriptPolicy::from_json(want).map_err(|e| format!("expect_next_cursor_owner_policy: {e}"))?;
        if r.next_cursor_owner_policy.as_ref() != Some(&want) {
            return Err(format!("next_cursor_owner_policy {:?} != expected {want:?}", r.next_cursor_owner_policy));
        }
    }
    if let Some(want) = case.input("expect_next_header_checkpoint") {
        let want = TrustedHeaderCheckpoint::from_json(want).map_err(|e| format!("expect_next_header_checkpoint: {e}"))?;
        if r.next_header_checkpoint != want {
            return Err(format!("next_header_checkpoint {:?} != expected {want:?}", r.next_header_checkpoint));
        }
    }
    if let Some(want) = case.input("expect_final_owner_policy_is_none") {
        let want = want.as_bool().ok_or("expect_final_owner_policy_is_none must be boolean")?;
        if r.final_owner_policy.is_none() != want {
            return Err(format!("final_owner_policy {:?}, expected is_none == {want}", r.final_owner_policy));
        }
    }
    Ok(())
}

fn run_tier2_name_history(case: &Case) -> Outcome {
    let cfg = match config(case) {
        Ok(c) => c,
        Err(e) => return Outcome::harness_error(e),
    };
    let (page, policy) = match (case.require("page"), case.require("expected_owner_policy")) {
        (Ok(p), Ok(e)) => (p, e),
        (Err(e), _) | (_, Err(e)) => return Outcome::harness_error(e),
    };
    if !case.has("pinned_network") {
        return Outcome::harness_error(format!("{}: missing required input \"pinned_network\"", case.id));
    }
    match verify_tier2_name_history_page(page, policy, &cfg) {
        Ok(r) => match postconditions(case, &r) {
            Ok(()) => Outcome::admit().with_detail(format!(
                "tip {} owner_authored {:?} next_owner {:?}",
                r.verified_tip_height, r.owner_authored, r.next_cursor_owner_policy
            )),
            Err(e) => Outcome::harness_error(format!("post-condition failed: {e}")),
        },
        Err(e) => Outcome::refuse(e.code).with_detail(e.detail),
    }
}
