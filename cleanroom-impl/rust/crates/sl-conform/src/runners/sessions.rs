//! Runners for SPEC-06 §5 bearer sessions (module bearer-sessions).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `bearer_session`
//! - `session_lifecycle`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("bearer_session", run_bearer_session);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
