//! Runners for PROFILE-artifact Tier-2 SPV name history (sl-tier2).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `tier2_name_history`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("tier2_name_history", run_tier2_name_history);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
