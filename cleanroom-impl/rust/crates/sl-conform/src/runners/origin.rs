//! Runners for SPEC-04 origin & guardianship (sl-origin).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `origin_status`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("origin_status", run_origin_status);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
