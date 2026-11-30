//! Ward guardian approvals (SPEC-04 §3.3 `SL-ORIG-006`, §3.1 items 3–4): the single canonical
//! refusal precedence every ward-action verifier enforces.

use crate::event_class::EventClass;
use crate::types::{OriginConfig, OriginStatus};
use sl_chain::{ChainView, FencedJournal, RResult};
use sl_core::Value;

/// Options of [`verify_guardian_approvals`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApprovalOptions {
    /// Required class; `None` derives it from the envelope ([`crate::derive_event_class`]).
    pub derived_class: Option<EventClass>,
    /// Historical evaluation at a verified anchor height `h_anchor` (anchored contracts): slots,
    /// roster and each approving guardian's `link.grant` are evaluated at that height and a
    /// `0x0b` break survives iff `h_anchor < h_c`. `None` = live evaluation at tip.
    pub anchor_height: Option<u64>,
    /// Live grants: `recent_block` height for approving guardians' `link.grant` continuity.
    pub recent_block_height: Option<u64>,
    /// Evaluation time for calendar guardian terms (`None` = the snapshot's `now`; pass the
    /// anchor block time for anchored historical evaluation).
    pub eval_time: Option<u64>,
    /// Durably journal newly observed `0x0b` / role closures.
    pub write_closures: bool,
}

/// Result of [`verify_guardian_approvals`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalResult {
    pub class: EventClass,
    /// `required(class)` against `revision_size`.
    pub required: u64,
    /// Distinct satisfied slots.
    pub satisfied_slots: Vec<u64>,
}

/// Verify a ward carrier's `payload.guardian_context` + `guardian_approvals[]` against a
/// verified ward [`OriginStatus`] (evaluated at tip, or at `opts.anchor_height`), in the exact
/// SL-ORIG-006 order:
///
/// 1. missing `guardian_context`, or top-level `signatures` instead of `guardian_approvals[]`
///    -> `WARD_AUTONOMOUS_FORBIDDEN`;
/// 2. `guardian_context.origin_id` / `ward_name` mismatch -> `ORIGIN_UNVERIFIED`;
/// 3. `guardian_context.revision` != latest effective roster revision, or any
///    `guardian_approvals[i].revision` != `guardian_context.revision` -> `GUARDIAN_QUORUM_UNMET`;
/// 4. Pass 1 over all entries (slot in revision, not closed, `active`, guardian name, term,
///    guardian name live and writer-verified with `link.grant`, distinct guardians, disjoint
///    signer keys) -> `GUARDIAN_INACTIVE`;
/// 5. Pass 2: `signatures.policy == link.grant` (`WIRE_SIGNATURE`), `0x0b` for `grant`
///    (`CRED_ISSUER_CLOSED`), BIP-340 over the slot-bound digest (`WIRE_SIGNATURE`);
/// 6. `event_class != derived class` or satisfied slots `< required` -> `GUARDIAN_QUORUM_UNMET`.
pub fn verify_guardian_approvals(view: &ChainView, cfg: &OriginConfig, status: &OriginStatus, envelope: &Value, opts: &ApprovalOptions, journal: Option<&mut FencedJournal>) -> RResult<ApprovalResult> {
    crate::approvals_impl::verify(view, cfg, status, envelope, opts, journal)
}
