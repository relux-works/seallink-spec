//! Runners for SPEC-05 contracts: assent, termination, verdicts (sl-contracts).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `assent`
//! - `contract_assents`
//! - `termination`
//! - `verdict`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("assent", run_assent);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
