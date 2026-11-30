//! Runners for SPEC-06 §6 FencedJournal (sl-journal).
//!
//! Suggested runners for this area (RUNNERS.md §4; any area may register any runner, once):
//! - `continuity`
//! - `replay_journal_tamper`
//! - `journal_cas_fence`
//! - `journal_entry_wire`

use crate::registry::Registry;

/// Register this area's runners, e.g. `reg.register("continuity", run_continuity);`.
pub fn register(reg: &mut Registry) {
    let _ = reg;
}
