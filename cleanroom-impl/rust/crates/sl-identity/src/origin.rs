//! The universal origin / rebind / end gate as SPEC-03 entry points use it (SPEC-04, SPEC-06
//! §4 step 7b, RUNNERS.md §3.2 `forbid_ward`), delegating to `sl-origin`.
//!
//! History- and binding-based origin detection comes from `sl_chain::resolve_name`
//! (`ResolvedName::origin_ids`). An origin-bound subject must present its `origin_bundle`
//! (`ORIGIN_UNVERIFIED` otherwise) and pass `sl_origin::verify_origin_and_status`, which yields
//! its capacity (`ward` / `autonomous`) or refuses (`ORIGIN_BINDING_INVALID`,
//! `ORIGIN_STATUS_INCOMPLETE`, `SUBJECT_ENDED`, `GUARDIAN_TRANSFER_PENDING`, ...).

use crate::config::IdentityConfig;
use sl_chain::{ChainView, FencedJournal, RResult, Refusal, ResolvedName};
use sl_core::{codes, Value};
use sl_origin::{ApprovalOptions, EventClass, GateOptions, GateOutcome, OriginConfig, OriginStatus};

/// Presented origin material (RUNNERS.md §3.1 `OriginBundle`).
#[derive(Clone, Copy, Debug, Default)]
pub struct OriginInputs<'a> {
    /// `origin_bundle` of the subject.
    pub origin_bundle: Option<&'a Value>,
    /// `origin_bundles_by_oid`: `{origin_id: OriginBundle}` for multi-actor flows.
    pub origin_bundles_by_oid: Option<&'a Value>,
}

impl<'a> OriginInputs<'a> {
    /// The bundle presented for `origin_id` (by-oid map first, then the single bundle).
    pub fn bundle_for(&self, origin_id: Option<&str>) -> Option<&'a Value> {
        origin_id.and_then(|o| self.origin_bundles_by_oid.and_then(|m| m.get(o))).or(self.origin_bundle).filter(|b| !b.is_null())
    }
}

/// Capacity of a resolved subject after the origin gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capacity {
    /// No effective `link.origin` / `0x0c` binding: an ordinary autonomous actor.
    NotOriginBound,
    /// Verified origin-certified autonomous subject (no `guardian_policy`, or State 4).
    Autonomous,
    /// Verified ward (State 1 / 2).
    Ward,
}

/// Result of [`origin_gate`].
#[derive(Clone, Debug)]
pub struct OriginGate {
    pub capacity: Capacity,
    /// The verified origin status (origin-bound subjects).
    pub status: Option<Box<OriginStatus>>,
}

impl OriginGate {
    /// `true` iff the subject is a verified ward.
    pub fn is_ward(&self) -> bool {
        self.capacity == Capacity::Ward
    }
    /// Verified `origin_id`, if origin-bound.
    pub fn origin_id(&self) -> Option<&str> {
        self.status.as_ref().map(|s| s.origin_id.as_str())
    }
}

/// The `sl-origin` configuration of this verifier.
pub fn origin_config(cfg: &IdentityConfig) -> OriginConfig {
    OriginConfig {
        chain: cfg.chain.clone(),
        trusted_origin_issuer_pins: cfg.trusted_origin_issuer_pins.clone(),
        required_depth: cfg.required_depth,
        max_automaton_steps: cfg.max_automaton_steps,
        enabled_modules: cfg.enabled_modules.clone(),
        allowed_fido2_origins: cfg.allowed_fido2_origins.clone(),
    }
}

/// Run the origin gate for `resolved` (live evaluation at tip). With `forbid_ward`, a verified
/// ward refuses `WARD_AUTONOMOUS_FORBIDDEN` (RUNNERS.md §3.2).
pub fn origin_gate(view: &ChainView, cfg: &IdentityConfig, resolved: &ResolvedName, inputs: &OriginInputs<'_>, forbid_ward: bool, journal: Option<&mut FencedJournal>) -> RResult<OriginGate> {
    let bundle = inputs.bundle_for(sl_origin::detect_origin_id(resolved));
    match sl_origin::origin_gate(view, &origin_config(cfg), Some(resolved), bundle, &GateOptions::live(forbid_ward), journal)? {
        GateOutcome::NotOriginBound => Ok(OriginGate { capacity: Capacity::NotOriginBound, status: None }),
        GateOutcome::Origin(st) => {
            let capacity = if st.is_ward() { Capacity::Ward } else { Capacity::Autonomous };
            Ok(OriginGate { capacity, status: Some(st) })
        }
    }
}

/// Ward `identity-link` authorized by `guardian_approvals[]` (SPEC-04 §3.3, RUNNERS.md §3.2):
/// the issuer must be a verified ward (an autonomous or non-origin issuer cannot be bound by
/// guardian approvals, `GUARDIAN_QUORUM_UNMET`); approvals are verified against the active
/// guardian quorum with the verifier-derived `event_class = contract_assent`
/// (`ORIGIN_UNVERIFIED`, `GUARDIAN_QUORUM_UNMET`, `GUARDIAN_INACTIVE`, `WIRE_SIGNATURE`,
/// `CRED_ISSUER_CLOSED`).
pub fn verify_ward_approvals(view: &ChainView, cfg: &IdentityConfig, gate: &OriginGate, envelope: &Value, journal: Option<&mut FencedJournal>) -> RResult<()> {
    let Some(st) = gate.status.as_deref().filter(|_| gate.is_ward()) else {
        return Err(Refusal::new(codes::GUARDIAN_QUORUM_UNMET, "guardian_approvals[] presented for a non-ward issuer"));
    };
    // SPEC-GAP IDEN-G12
    // The quorum authorizes the statement's own issuer only: `guardian_context.ward_name`
    // naming another ward leaves the issuer's quorum unmet.
    let p = sl_core::payload_of(envelope);
    let issuer_name = p.get("issuer").and_then(|i| i.str_of("name"));
    if p.get("guardian_context").and_then(|g| g.str_of("ward_name")) != issuer_name {
        return Err(Refusal::new(codes::GUARDIAN_QUORUM_UNMET, "guardian_context.ward_name != statement issuer.name"));
    }
    let opts = ApprovalOptions { derived_class: Some(EventClass::ContractAssent), write_closures: true, ..Default::default() };
    sl_origin::verify_guardian_approvals(view, &origin_config(cfg), st, envelope, &opts, journal)?;
    Ok(())
}
