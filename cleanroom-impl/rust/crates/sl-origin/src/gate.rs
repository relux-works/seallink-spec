//! The universal origin gate other verifiers call (RUNNERS.md §3, SPEC-06 §4 step 7b,
//! SPEC-03 §3, SPEC-05 §2/§4, SPEC-07 §2): history/binding-based origin detection, bundle
//! verification, effective-binding match and `forbid_ward`.

use crate::types::{OriginConfig, OriginOptions, OriginStatus};
use sl_chain::{ChainView, FencedJournal, RResult, ResolvedName};
use sl_core::Value;

/// Options of [`origin_gate`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GateOptions {
    /// Entry point `forbid_ward` (RUNNERS.md §3.2): a verified ward refuses
    /// `WARD_AUTONOMOUS_FORBIDDEN` (after every status check).
    pub forbid_ward: bool,
    /// Historical evaluation height (`None` = live at tip).
    pub at_height: Option<u64>,
    /// Historical evaluation time (majority boundary).
    pub at_time: Option<u64>,
    /// Existence-only verification (eternal / log-tracked credential subjects).
    pub historical_existence_only: bool,
    /// The subject MUST be origin-certified (e.g. credential `subject.mode = "origin"`):
    /// no bundle / no origin refuses `ORIGIN_UNVERIFIED`.
    pub require_origin: bool,
    /// Expected `origin_id` (e.g. `subject.origin_id`, `guardian_context.origin_id` is checked
    /// separately by the approvals pass): mismatch refuses `ORIGIN_UNVERIFIED`.
    pub expected_origin_id: Option<String>,
}

impl GateOptions {
    /// Live gate with the given `forbid_ward`.
    pub fn live(forbid_ward: bool) -> GateOptions {
        GateOptions { forbid_ward, ..Default::default() }
    }
}

/// Result of [`origin_gate`].
#[derive(Clone, Debug, PartialEq)]
pub enum GateOutcome {
    /// The subject carries no effective `link.origin`, no `registered_bindings` entry and no
    /// unresolved `0x13`, and no bundle was presented: an ordinary (uncertified) name.
    NotOriginBound,
    /// A verified origin-certified subject (ward or autonomous) whose effective binding equals
    /// the subject `(name, registration)`.
    Origin(Box<OriginStatus>),
}

impl GateOutcome {
    /// The verified status, if origin-bound.
    pub fn status(&self) -> Option<&OriginStatus> {
        match self {
            GateOutcome::Origin(s) => Some(s),
            GateOutcome::NotOriginBound => None,
        }
    }
    /// `true` iff a verified ward.
    pub fn is_ward(&self) -> bool {
        self.status().is_some_and(OriginStatus::is_ward)
    }
}

/// The effective origin id detected from a resolved name's history (`link.origin` on a
/// self-funded `FIRSTUPDATE` / owner-authored update, or a confirmed `0x0c` in
/// `registered_bindings`; SL-ORIG-003 item 3).
pub fn detect_origin_id(resolved: &ResolvedName) -> Option<&str> {
    resolved.origin_ids.first().map(String::as_str)
}

/// The origin gate: given a subject (resolved name, if any), its optional `origin_bundle` and
/// the entry point's options, verify origin and status and return the effective binding,
/// policy, capacity, slots and revision.
///
/// Order:
/// 1. no bundle: an origin-bound subject (detected origin id or deferred `0x13` frames) or
///    `require_origin` refuses `ORIGIN_UNVERIFIED`; otherwise [`GateOutcome::NotOriginBound`];
/// 2. [`crate::verify_origin_and_status`] (`ORIGIN_UNVERIFIED`, `ORIGIN_BINDING_INVALID`,
///    `ORIGIN_STATUS_INCOMPLETE`, `SUBJECT_ENDED`, `GUARDIAN_TRANSFER_PENDING`,
///    `GUARDIAN_TIME_BOUNDARY`, ...);
/// 3. detected / expected origin id != verified `origin_id` -> `ORIGIN_UNVERIFIED`;
/// 4. subject `(name, registration)` != effective binding -> `ORIGIN_BINDING_INVALID`;
/// 5. `forbid_ward` and ward -> `WARD_AUTONOMOUS_FORBIDDEN`.
pub fn origin_gate(view: &ChainView, cfg: &OriginConfig, subject: Option<&ResolvedName>, bundle: Option<&Value>, opts: &GateOptions, journal: Option<&mut FencedJournal>) -> RResult<GateOutcome> {
    crate::gate_impl::gate(view, cfg, subject, bundle, opts, journal)
}

/// [`OriginOptions`] for a gate call.
pub fn gate_origin_options(opts: &GateOptions) -> OriginOptions {
    OriginOptions { at_height: opts.at_height, at_time: opts.at_time, historical_existence_only: opts.historical_existence_only, forbid_ward: false, assert_binding_id: None }
}
