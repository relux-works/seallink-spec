//! Runners for SPEC-02 ChainView, seals, names, issuer roles (sl-chain).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `init_verifier`
//! - `chain_obs`
//! - `seal`
//! - `single_use_seal`
//! - `name_resolve`
//! - `issuer_role`
//! - `historical_rereg`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("init_verifier", run_init_verifier);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
