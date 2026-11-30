//! Runners for SPEC-07 migration & federation (sl-services).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `migration`
//! - `federation`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("migration", run_migration);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
