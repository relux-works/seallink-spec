//! Runners for SPEC-01 §7 wire pipeline (sl-wire).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `wire_raw`
//! - `raw_wire`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("wire_raw", run_wire_raw);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
