//! Runners for SPEC-02 script / OP_RETURN primitives (sl-ledger).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `script_parse`
//! - `opreturn_decode`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("script_parse", run_script_parse);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
