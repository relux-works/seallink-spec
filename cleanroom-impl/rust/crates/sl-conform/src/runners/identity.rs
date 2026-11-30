//! Runners for SPEC-03 identity, custody, sets, auth & owner control (sl-identity).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `set_entry`
//! - `cert_entry_proof`
//! - `member_entry_proof`
//! - `statement`
//! - `auth_challenge`
//! - `auth_upgrade`
//! - `owner_command`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("set_entry", run_set_entry);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
