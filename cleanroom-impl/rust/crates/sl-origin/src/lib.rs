//! # sl-origin — SealLink v1.0.0-draft.16 SPEC-04 origin and guardianship
//!
//! | Item | Scope |
//! | --- | --- |
//! | [`verify_origin_and_status`] | `seallink-origin/1` certificate (wire, trusted issuer `NamePin`, `link.cred` at `h_origin`, `0x09` anchor, seals), status spine (`capacity/1`, `end/1`), name binding automaton (initial `0x0c`, `dual_party_delayed` recovery + `0x10` cancels + burns, `0x13` voluntary rebind), roster revisions (`0x0f`), slot walks (`0x12` / `0x0d` / `0x0e` / halts / burns), majority time boundary and admission state. |
//! | [`origin_gate`] | The universal gate every origin-aware entry point calls (origin detection, bundle verification, effective binding match, `forbid_ward`). |
//! | [`verify_guardian_approvals`] | SL-ORIG-006 ward approvals with the canonical refusal precedence. |
//! | [`derive_event_class`] / [`required_slots`] | `GuardianEventClass` derivation and `required(E)`. |
//!
//! Every refusal is an [`sl_chain::Refusal`] with the exact registry code.
//!
//! ```ignore
//! let cfg = OriginConfig::new(chain_cfg, trusted_pins);
//! // origin_status runner:
//! let st = verify_origin_and_status(&view, &cfg, bundle, &OriginOptions::default(), journal)?;
//! // any origin-aware entry point (forbid_ward per RUNNERS.md §3.2):
//! match origin_gate(&view, &cfg, Some(&resolved), bundle, &GateOptions::live(true), journal)? {
//!     GateOutcome::NotOriginBound => { /* ordinary name */ }
//!     GateOutcome::Origin(st) => { /* st.capacity, st.binding, st.roster, st.slots */ }
//! }
//! // ward carrier objects (grant / assent / termination / identity-link statement):
//! verify_guardian_approvals(&view, &cfg, &st, envelope, &ApprovalOptions::default(), journal)?;
//! ```

pub mod approvals;
mod approvals_impl;
mod automaton;
mod engine;
pub mod event_class;
pub mod gate;
mod gate_impl;
mod roster;
pub mod status;
pub mod types;
mod util;

pub use approvals::{verify_guardian_approvals, ApprovalOptions, ApprovalResult};
pub use event_class::{action_class, derive_event_class, required_slots, EventClass};
pub use gate::{detect_origin_id, gate_origin_options, origin_gate, GateOptions, GateOutcome};
pub use status::verify_origin_and_status;
pub use types::{BindingMode, Capacity, EffectiveBinding, GuardianInfo, OriginConfig, OriginOptions, OriginStatus, RebindOutcome, RecoveryOutcome, RosterState, SlotPhase, SlotState};
