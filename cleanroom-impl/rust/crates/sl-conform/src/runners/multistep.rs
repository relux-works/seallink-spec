//! Runners for multi-step stateful runners.
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `multi_step_journal`
//! - `sibling_rows_replay`
//! - `restart_recovery`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("multi_step_journal", run_multi_step_journal);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
