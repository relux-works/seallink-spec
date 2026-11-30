//! Runners for SPEC-06 invocation admission & two-phase execution (sl-exec).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `invocation`
//! - `two_phase_commit`
//! - `commit_edge`
//! - `single_use_anti_dos`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("invocation", run_invocation);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
