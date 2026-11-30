//! Runners for SPEC-05 credentials, notary acts, releases, 0x14 logs; PROFILE-artifact tickets (sl-logs).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `credential`
//! - `notary_act`
//! - `release`
//! - `log_checkpoint`
//! - `log_fraud`
//! - `artifact_ticket`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("credential", run_credential);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
