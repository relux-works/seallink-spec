//! Origin and guardianship integration (SPEC-04 via `sl-origin`): ward parties signing through
//! `guardian_approvals[]`, and history/binding-based origin detection on autonomous
//! `name_pin` parties (SPEC-05 §2.1 item 1, §2.2 item 1, §2.3 item 3).

use crate::contract::{NamePin, Party};
use crate::ctx::{Ctx, OriginBundles};
use sl_chain::{FencedJournal, ResolvedName};
use sl_core::{codes, Value};
use sl_journal::{refuse, RResult};
use sl_origin::{origin_gate, verify_guardian_approvals, verify_origin_and_status, ApprovalOptions, ApprovalResult, GateOptions, GateOutcome, OriginOptions, OriginStatus};

/// Where ward state is evaluated: live at tip, or historically at a verified contract anchor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WardEval {
    /// `h_anchor` (`None` = live at tip).
    pub anchor_height: Option<u64>,
    /// Evaluation time for the majority boundary (`anchor_time` when anchored).
    pub at_time: Option<u64>,
}

/// A ward party's verified origin.
#[derive(Clone, Debug, PartialEq)]
pub struct WardParty {
    pub status: OriginStatus,
    /// Present iff the subject is (still) a ward and its approvals were verified.
    pub approvals: Option<ApprovalResult>,
}

/// Verify a ward party's `origin_bundle` (keyed by `party.ward_origin_id`) at `eval`:
///
/// 1. no bundle for `ward_origin_id` -> `ORIGIN_UNVERIFIED`;
/// 2. `verify_origin_and_status` (`ORIGIN_*`, `SUBJECT_ENDED`, `GUARDIAN_TRANSFER_PENDING`,
///    `GUARDIAN_TIME_BOUNDARY`, ...);
/// 3. verified `origin_id != ward_origin_id` -> `ORIGIN_UNVERIFIED`.
///
/// The party's `name_pin` is checked separately ([`check_ward_binding`]).
pub fn verify_ward_origin(ctx: &Ctx<'_>, party: &Party, bundles: &OriginBundles<'_>, eval: WardEval, journal: Option<&mut FencedJournal>) -> RResult<OriginStatus> {
    let Some(oid) = party.ward_origin_id() else {
        return refuse(codes::ORIGIN_UNVERIFIED, format!("party {} is not a ward party", party.party_id));
    };
    let Some(bundle) = bundles.for_origin(oid) else {
        return refuse(codes::ORIGIN_UNVERIFIED, format!("ward party {} ({oid}) without a verified matching origin_bundle", party.party_id));
    };
    let opts = OriginOptions { at_height: eval.anchor_height, at_time: eval.at_time, ..Default::default() };
    let status = verify_origin_and_status(ctx.view, ctx.origin, bundle, &opts, journal)?;
    if status.origin_id != oid {
        return refuse(codes::ORIGIN_UNVERIFIED, format!("verified origin {} != party.ward_origin_id {oid}", status.origin_id));
    }
    Ok(status)
}

/// A ward party's `name_pin` equals the verified effective binding `(name, registration,
/// owner_policy)` (`ORIGIN_BINDING_INVALID`; no effective binding: `ORIGIN_UNVERIFIED`).
pub fn check_ward_binding(party: &Party, status: &OriginStatus) -> RResult<()> {
    let Some(b) = &status.binding else {
        return refuse(codes::ORIGIN_UNVERIFIED, format!("origin {} has no effective name binding", status.origin_id));
    };
    if let Some(pin) = &party.name_pin {
        if !pin.matches_policy(&b.name, &b.registration, &b.owner_policy) {
            return refuse(codes::ORIGIN_BINDING_INVALID, format!("ward party {} name_pin != effective binding {} of origin {}", party.party_id, b.name, status.origin_id));
        }
    }
    Ok(())
}

/// SL-ORIG-006 guardian approvals of a ward carrier (`seallink-assent/1` /
/// `seallink-termination/1`) against a verified ward status, evaluated at `eval`
/// (`derived_event_class` = `contract_assent` for both carriers, derived by `sl-origin`).
pub fn verify_ward_approvals(ctx: &Ctx<'_>, status: &OriginStatus, envelope: &Value, eval: WardEval, journal: Option<&mut FencedJournal>) -> RResult<ApprovalResult> {
    let opts = ApprovalOptions { derived_class: None, anchor_height: eval.anchor_height, eval_time: eval.at_time, ..Default::default() };
    verify_guardian_approvals(ctx.view, ctx.origin, status, envelope, &opts, journal)
}

/// History/binding-based origin detection for an autonomous `name_pin` party (SPEC-05 §2.1
/// item 1, `SL-ORIG-003`, `SL-ORIG-017` item 4): an origin-bound name requires its matching
/// `origin_bundle` (`ORIGIN_UNVERIFIED`), a verified ward refuses `WARD_AUTONOMOUS_FORBIDDEN`,
/// and the effective binding must equal the party's exact `NamePin` (`ORIGIN_BINDING_INVALID`).
/// Returns the verified status of an origin-bound (autonomous) subject.
pub fn check_autonomous_origin(ctx: &Ctx<'_>, pin: &NamePin, resolved: &ResolvedName, bundles: &OriginBundles<'_>, eval: WardEval, journal: Option<&mut FencedJournal>) -> RResult<Option<OriginStatus>> {
    let detected = sl_origin::detect_origin_id(resolved);
    let origin_bound = detected.is_some() || !resolved.rebind_frames.is_empty();
    let bundle = if origin_bound {
        match detected {
            Some(oid) => bundles.for_origin(oid),
            None => bundles.single.or_else(|| bundles.list.first().copied()).or_else(|| bundles.by_oid.values().next().copied()),
        }
    } else {
        None
    };
    let gopts = GateOptions { forbid_ward: true, at_height: eval.anchor_height, at_time: eval.at_time, ..Default::default() };
    match origin_gate(ctx.view, ctx.origin, Some(resolved), bundle, &gopts, journal)? {
        GateOutcome::NotOriginBound => Ok(None),
        GateOutcome::Origin(st) => {
            if let Some(b) = &st.binding {
                if !pin.matches_policy(&b.name, &b.registration, &b.owner_policy) {
                    return refuse(codes::ORIGIN_BINDING_INVALID, format!("party name_pin {} != effective binding {} of origin {}", pin.name, b.name, st.origin_id));
                }
            }
            Ok(Some(*st))
        }
    }
}
