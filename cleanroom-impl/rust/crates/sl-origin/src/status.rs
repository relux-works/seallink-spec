//! `verify_origin_and_status` (RUNNERS.md §4.4 `origin_status`): stage order and the SPEC-04
//! §5.1 admission state.

use crate::automaton::{self, AutoOutcome};
use crate::engine::{self, Bind, Ctx, Spine};
use crate::roster::{self, RosterOutcome};
use crate::types::{BindingMode, Capacity, EffectiveBinding, OriginConfig, OriginOptions, OriginStatus, SlotPhase};
use crate::util;
use sl_chain::{refuse, ChainView, FencedJournal, RResult, Refusal};
use sl_core::{codes, Value};

/// Verify an `origin_bundle` (RUNNERS.md §3.1) against the chain and return the subject's
/// verified status (`Ward` / `Autonomous`), or refuse.
///
/// Stage order:
/// 1. certificate: bundle shape / trusted pins / `origin` present (`ORIGIN_UNVERIFIED`), wire
///    pipeline (its code), network (`CHAIN_MISMATCH`), trusted issuer `NamePin`, `0x09` anchor
///    and `h_origin <= eval_h` (`ORIGIN_UNVERIFIED`), depth (`CHAIN_DEPTH_INSUFFICIENT`),
///    `link.cred` at `h_origin` (`WIRE_SIGNATURE`, `CRED_ISSUER_CLOSED`, else
///    `ORIGIN_UNVERIFIED`);
/// 2. declared seals confirmed at `<= eval_h` with their compiled scripts;
/// 3. persisted origin closure (`SUBJECT_ENDED`);
/// 4. majority disclosure (`ORIGIN_STATUS_INCOMPLETE` / `ORIGIN_UNVERIFIED`);
/// 5. initial `0x0c` binding (`ORIGIN_BINDING_INVALID`, `CHAIN_MISMATCH`, ...);
/// 6. status spine (`SUBJECT_ENDED`, `ORIGIN_STATUS_INCOMPLETE`, `CRED_ISSUER_CLOSED`, ...);
/// 7. roster revisions and slot walks (wards);
/// 8. binding automaton (`RECOVERY_FORBIDDEN`, `ORIGIN_STATUS_INCOMPLETE`,
///    `ORIGIN_BINDING_INVALID`, ...);
/// 9. admission state (`GUARDIAN_TRANSFER_PENDING`, `GUARDIAN_TIME_BOUNDARY`);
/// 10. effective binding live at `eval_h`, card, `assert_binding_id`.
pub fn verify_origin_and_status(view: &ChainView, cfg: &OriginConfig, bundle: &Value, opts: &OriginOptions, journal: Option<&mut FencedJournal>) -> RResult<OriginStatus> {
    let mut ctx = engine::verify_cert(view, cfg, bundle, opts, journal)?;
    engine::verify_seals(&ctx)?;
    if let Some(j) = ctx.journal.as_deref() {
        if j.state().id_closure(sl_journal::IdKind::Origin, &ctx.origin_id).is_some_and(|c| c.cause_is(codes::SUBJECT_ENDED)) {
            return refuse(codes::SUBJECT_ENDED, "origin durably closed in the journal");
        }
    }
    if opts.historical_existence_only {
        return existence_only(&mut ctx);
    }
    engine::verify_majority(&mut ctx)?;
    let (initial, h_bind) = engine::verify_initial_binding(&ctx)?;
    let spine = engine::walk_status(&mut ctx)?;
    let roster = roster::walk(&mut ctx)?;
    let auto = automaton::run(&ctx, &spine, initial, h_bind)?;
    finalize(&mut ctx, &spine, roster, auto)
}

/// `historical_existence_only`: certificate + seals at `<= eval_h` + optional binding claims.
// SPEC-GAP ORIG-G23: no 0x0c anchor / status / roster / automaton evaluation in this mode.
fn existence_only(ctx: &mut Ctx<'_>) -> RResult<OriginStatus> {
    let mut binding = None;
    if let Some(v) = ctx.bundle.get("name_binding").filter(|v| v.is_object()) {
        let b = Bind::parse(ctx.cfg, v);
        let claims = ctx.p.get("claims").unwrap_or(&Value::Null);
        let intended = util::policy_of(claims, "intended_owner_policy");
        let ok = b.wire_ok
            && v.str_of("origin_id") == Some(ctx.origin_id.as_str())
            && claims.str_of("intended_name") == Some(b.name.as_str())
            && matches!((&intended, &b.owner_policy), (Some(x), Some(y)) if util::same_policy(x, y));
        if !ok {
            return refuse(codes::ORIGIN_BINDING_INVALID, "name_binding does not match the origin claims");
        }
        binding = Some(effective(&b, b.policy().clone(), ctx.h_origin));
    }
    let capacity = if ctx.gp.is_some() { Capacity::Ward } else { Capacity::Autonomous };
    if ctx.opts.forbid_ward && capacity == Capacity::Ward {
        return refuse(codes::WARD_AUTONOMOUS_FORBIDDEN, "ward cannot act autonomously at this entry point");
    }
    Ok(status(ctx, capacity, binding, None, false, None, None))
}

fn effective(b: &Bind, owner_policy: sl_ledger::ScriptPolicy, since: u64) -> EffectiveBinding {
    EffectiveBinding {
        binding: b.v.clone(),
        binding_id: b.id.clone(),
        seq: b.seq,
        mode: b.mode.unwrap_or(BindingMode::Initial),
        name: b.name.clone(),
        registration: b.reg().clone(),
        binding_owner_policy: b.policy().clone(),
        owner_policy,
        since_height: since,
    }
}

fn status(ctx: &Ctx<'_>, capacity: Capacity, binding: Option<EffectiveBinding>, roster: Option<RosterOutcome>, closed: bool, auto: Option<&AutoOutcome>, majority: Option<u64>) -> OriginStatus {
    let (roster_state, mut slots) = match roster {
        Some(r) => (Some(r.latest.state()), r.slots),
        None => (None, Vec::new()),
    };
    if closed {
        for s in &mut slots {
            s.phase = SlotPhase::Closed;
            s.guardian = None;
            s.detail = "guardianship closed (State 4)".into();
        }
    }
    OriginStatus {
        origin_id: ctx.origin_id.clone(),
        origin: ctx.origin.clone(),
        origin_class: ctx.class.clone(),
        issuer: ctx.p.get("issuer").cloned().unwrap_or(Value::Null),
        origin_height: ctx.h_origin,
        eval_height: ctx.eval_h,
        live: ctx.live,
        capacity,
        binding,
        roster: roster_state,
        slots,
        majority_unix: majority,
        recovery_burned: auto.is_some_and(|a| a.recovery_burned),
        recovery_outcome: auto.and_then(|a| a.recovery_outcome),
        rebind_outcome: auto.and_then(|a| a.rebind_outcome),
    }
}

/// SPEC-04 §4 majority boundary for a ward with an opened `majority_unix = T`:
/// `Ok(true)` = calendar majority reached (`t_low >= T`), `Ok(false)` = strictly before `T`
/// with `tip_median_time_past < T`, `Err(GUARDIAN_TIME_BOUNDARY)` otherwise.
fn majority_reached(ctx: &Ctx<'_>, t: u64) -> RResult<bool> {
    let boundary = |d: &str| Refusal::new(codes::GUARDIAN_TIME_BOUNDARY, d.to_string());
    // SPEC-GAP ORIG-G11: historical `at_time` is a point interval [at_time, at_time] and the
    // MTP; otherwise the snapshot's credible_utc_interval and tip_median_time_past are used.
    let (lo, hi, mtp) = match ctx.opts.at_time {
        Some(at) => (at, at, Some(at)),
        None => {
            let (lo, hi) = ctx.view.credible_utc_interval.ok_or_else(|| boundary("credible UTC interval unavailable"))?;
            (lo, hi, ctx.view.tip_median_time_past)
        }
    };
    if lo > hi {
        return Err(boundary("credible UTC interval malformed"));
    }
    if lo >= t {
        return Ok(true);
    }
    if hi >= t {
        return Err(boundary("credible UTC interval straddles majority_unix"));
    }
    // SPEC-GAP ORIG-G16: "tip is fresh under SPEC-02" uses the fail-safe Class-1 cutoff
    // (3600 s); OriginConfig carries no risk_class.
    if ctx.opts.at_time.is_none() && ctx.live {
        let v = ctx.view;
        let fresh = match (v.now, v.tip_header_time, v.tip_first_sight) {
            (Some(n), Some(h), Some(f)) => sl_chain::check_freshness(n, h, f, 1).is_ok(),
            _ => false,
        };
        if !fresh {
            return Err(boundary("tip not fresh under SPEC-02 §4"));
        }
    }
    match mtp {
        Some(m) if m < t => Ok(false),
        Some(_) => Err(boundary("tip_median_time_past >= majority_unix while t_low < majority_unix")),
        None => Err(boundary("tip_median_time_past missing for a ward with majority_commitment")),
    }
}

fn finalize(ctx: &mut Ctx<'_>, spine: &Spine, roster: Option<RosterOutcome>, auto: AutoOutcome) -> RResult<OriginStatus> {
    if let Some(r) = &auto.refusal {
        return Err(r.clone());
    }
    let b = &auto.binds[auto.active];
    // SPEC-GAP ORIG-G20: assert_binding_id must be the effective binding; superseded ->
    // ORIGIN_BINDING_INVALID, pending / cancelled candidate or burned line -> RECOVERY_FORBIDDEN;
    // checked before the admission state (a cancelled candidate stays forbidden after T).
    if let Some(a) = &ctx.opts.assert_binding_id {
        if a != &b.id {
            if auto.superseded.contains(a) {
                return refuse(codes::ORIGIN_BINDING_INVALID, "asserted binding is superseded");
            }
            if auto.forbidden.contains(a) || auto.recovery_burned {
                return refuse(codes::RECOVERY_FORBIDDEN, "asserted binding is a pending / cancelled / forbidden recovery candidate");
            }
            return refuse(codes::ORIGIN_BINDING_INVALID, "asserted binding is not the effective binding");
        }
    }
    // Admission state.
    let ward_origin = ctx.gp.is_some();
    let emancipated = auto.emancipated_at.is_some();
    let capacity = if !ward_origin || emancipated { Capacity::Autonomous } else { Capacity::Ward };
    if capacity == Capacity::Ward {
        if spine.capacity.is_some() {
            return refuse(codes::GUARDIAN_TRANSFER_PENDING, "capacity/1 confirmed; authenticated handover incomplete");
        }
        if let Some(t) = ctx.majority {
            if majority_reached(ctx, t)? {
                return refuse(codes::GUARDIAN_TRANSFER_PENDING, "calendar majority reached; authenticated handover incomplete");
            }
        }
    }
    // Effective binding live at eval_h.
    let (current, writer_verified) = live_binding(ctx, b)?;
    if capacity == Capacity::Ward && !util::same_policy(&current, b.policy()) {
        return refuse(codes::ORIGIN_BINDING_INVALID, format!("{}: current owner_policy != binding owner_policy", b.name));
    }
    // SPEC-GAP ORIG-G12: a Step-3-activated voluntary binding must stay writer-verified
    // through eval_h; other autonomous bindings follow the current owner policy.
    if auto.voluntary_active && !writer_verified {
        return refuse(codes::ORIGIN_BINDING_INVALID, format!("{}: B_2 not writer-verified at evaluation height", b.name));
    }
    let owner_policy = if capacity == Capacity::Autonomous { current } else { b.policy().clone() };
    let binding = effective(b, owner_policy, auto.active_since);
    // Card.
    if let Some(card) = ctx.bundle.get("card") {
        if !card.is_object() {
            return refuse(codes::ORIGIN_UNVERIFIED, "card is not an object");
        }
        let card_p = sl_core::payload_of(card);
        if card_p.str_of("kind") != Some(ctx.class.as_str()) || card_p.str_of("name") != Some(binding.name.as_str()) {
            return refuse(codes::ORIGIN_UNVERIFIED, "card kind / name != origin_class / bound name");
        }
    }
    if ctx.opts.forbid_ward && capacity == Capacity::Ward {
        return refuse(codes::WARD_AUTONOMOUS_FORBIDDEN, format!("ward {} cannot act autonomously at this entry point", binding.name));
    }
    let majority = ctx.majority;
    Ok(status(ctx, capacity, Some(binding), roster, emancipated, Some(&auto), majority))
}

/// The effective binding's registration at `eval_h` (SPEC-04 §6.1 item 4, §5.1 State 1):
/// complete history (`ORIGIN_STATUS_INCOMPLETE`), `SLNK` frames in effect (`CHAIN_FRAME_INVALID`
/// / `ORIGIN_STATUS_INCOMPLETE`), no foreign `link.origin` (`ORIGIN_UNVERIFIED`), live
/// (`ORIGIN_BINDING_INVALID`). Returns the current owner policy and `writer_verified`.
fn live_binding(ctx: &Ctx<'_>, b: &Bind) -> RResult<(sl_ledger::ScriptPolicy, bool)> {
    let bad = |d: String| Refusal::new(codes::ORIGIN_BINDING_INVALID, d);
    let reg = b.reg().clone();
    let lin = automaton::scan(ctx, &b.name, &reg).ok_or_else(|| bad(format!("{}: registration {reg} not found", b.name)))?;
    let eval = ctx.eval_h;
    if !lin.complete_below(eval + 1) {
        return refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("{}: history truncated at or below the evaluation height", b.name));
    }
    let upds: Vec<&automaton::Upd> = lin.upds.iter().filter(|u| u.height <= eval).collect();
    let (Some(first), Some(last)) = (upds.first(), upds.last()) else {
        return Err(bad(format!("{}: no confirmed update at or below {eval}", b.name)));
    };
    if first.outpoint.as_ref() != Some(&reg) {
        return Err(bad(format!("{}: updates[0] is not the registration outpoint", b.name)));
    }
    for u in &upds {
        if let Some(e) = &u.frame_err {
            return Err(e.clone());
        }
        if u.authored {
            if let Some(o) = u.value.as_ref().and_then(|v| v.origin.as_deref()) {
                if o != ctx.origin_id {
                    return refuse(codes::ORIGIN_UNVERIFIED, format!("{}: link.origin names another origin", b.name));
                }
            }
        }
    }
    let expiry = ctx.cfg.chain.name_expiry_blocks();
    if eval >= last.height.saturating_add(expiry) || (ctx.live && lin.lineage.expired == Some(true)) {
        return Err(bad(format!("{}: name expired (last update {})", b.name, last.height)));
    }
    let policy = last.policy.clone().ok_or_else(|| Refusal::new(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("{}: current owner_policy unsupported", b.name)))?;
    let writer_verified = if upds.len() == 1 { last.authored } else { last.self_update };
    Ok((policy, writer_verified))
}
