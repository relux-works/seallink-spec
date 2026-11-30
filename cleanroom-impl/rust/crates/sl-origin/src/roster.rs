//! Roster revisions (`0x0f`, SPEC-04 §3.5) and per-slot walks (`0x12` / `0x0d` / `0x0e` /
//! halts / burns, §3.4) with the SL-ORIG-016 consistency invariants.

use crate::engine::{frame_parts, Ctx, A_ACTIVATE, A_APPOINT, A_INITIAL, A_ROSTER, WALK_BOUND};
use crate::types::{GuardianInfo, RosterState, SlotPhase, SlotState};
use crate::util::{self, observe_spend, SpendObs};
use sl_chain::{refuse, Outpoint, RResult, Refusal, Tx};
use sl_core::{codes, Value};
use sl_ledger::{ScriptPolicy, SpendPath};

/// How a slot of a revision starts.
#[derive(Clone, Debug)]
pub(crate) enum SlotStart {
    /// Revision 1: `initial_vacant` at `vacant_utxo`.
    InitialVacant(Outpoint),
    /// `new_vacant` created by the `0x0f` at `(txid, vout)`.
    NewVacant(Outpoint),
    /// `retain_active` / `retain_vacant` carry-over.
    RetainActive { outpoint: Outpoint, guardian_id: String },
    RetainVacant(Outpoint),
}

/// One confirmed roster revision.
#[derive(Clone, Debug)]
pub(crate) struct Revision {
    pub revision: u64,
    pub revision_size: u64,
    /// `guardian_policy` (revision 1) or the roster payload.
    pub def: Value,
    pub delay: u64,
    /// `h_roster + effective_delay_blocks` (`h_origin` for revision 1).
    pub eff_h: u64,
    pub record: Option<Value>,
    pub slots: Vec<(u64, SlotStart)>,
}

impl Revision {
    fn disposer(&self) -> &Value {
        self.def.get("disposer_pk").unwrap_or(&Value::Null)
    }
    fn arbiter(&self) -> &Value {
        self.def.get("arbiter_pk").unwrap_or(&Value::Null)
    }
    fn challenger(&self) -> &Value {
        self.def.get("challenger_pk").unwrap_or(&Value::Null)
    }
    /// Public roster state.
    pub(crate) fn state(&self) -> RosterState {
        RosterState {
            revision: self.revision,
            revision_size: self.revision_size,
            disposer_pk: self.disposer().clone(),
            arbiter_pk: self.arbiter().clone(),
            challenger_pk: self.challenger().clone(),
            quorums: self.def.get("quorums").cloned().unwrap_or(Value::Null),
            delay_blocks: self.delay,
            effective_height: self.eff_h,
            record: self.record.clone(),
        }
    }
}

/// Result of the roster stage: every confirmed revision, and the slots of the latest
/// effective one traced to the evaluation height.
pub(crate) struct RosterOutcome {
    pub latest: Revision,
    pub slots: Vec<SlotState>,
}

fn incomplete(d: impl Into<String>) -> Refusal {
    Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, d.into())
}

/// Walk the roster spine, verify every confirmed `0x0f`, then trace the slots of each effective
/// revision in order (revision `R` up to `roster_eff_h(R + 1)`, the latest up to `eval_h`).
pub(crate) fn walk(ctx: &mut Ctx<'_>) -> RResult<Option<RosterOutcome>> {
    let Some(gp) = ctx.gp else { return Ok(None) };
    if let Some(v) = ctx.bundle.get("roster_records") {
        if !v.is_array() {
            return Err(incomplete("origin_bundle.roster_records is not a list"));
        }
    }
    let rev1 = Revision {
        revision: 1,
        revision_size: gp.u64_of("revision_size").unwrap_or(0),
        def: gp.clone(),
        delay: gp.u64_of("appointment_delay_blocks").unwrap_or(0),
        eff_h: ctx.h_origin,
        record: None,
        slots: gp.arr_of("slots").iter().filter_map(|s| Some((s.u64_of("slot")?, SlotStart::InitialVacant(util::outpoint_of(s, "vacant_utxo")?)))).collect(),
    };
    let mut revs = vec![rev1];
    let mut cur = util::outpoint_of(gp, "roster_seal").ok_or_else(|| incomplete("roster_seal malformed"))?;
    let mut steps = 0usize;
    loop {
        if steps > WALK_BOUND {
            return Err(incomplete("roster walk bound exhausted"));
        }
        steps += 1;
        match observe_spend(ctx.view, &cur, ctx.eval_h, ctx.live) {
            SpendObs::Unspent => break,
            // SPEC-GAP ORIG-G28: an unconfirmed / unattributed roster_seal spend fails closed.
            SpendObs::Pending { detail } => return Err(incomplete(format!("roster_seal: {detail}"))),
            SpendObs::Confirmed { tx, height, .. } => {
                ctx.check_depth(tx, "roster_seal spend")?;
                let Some((A_ROSTER, com)) = ctx.frame(tx).and_then(|f| frame_parts(&f)) else {
                    return Err(incomplete("roster_seal spent without a 0x0f frame"));
                };
                let rec = ctx.bundle.arr_of("roster_records").iter().find(|r| sl_core::content_addr(r) == com).cloned();
                let Some(rec) = rec else {
                    return Err(incomplete("roster_seal 0x0f commitment matches no presented seallink-guardian-roster/1"));
                };
                let prev = revs.last().expect("revision 1");
                let next = verify_roster(ctx, &rec, prev, &cur, tx, height)?;
                cur = Outpoint::new(tx.txid.clone(), next.def.u64_of("next_roster_vout").unwrap_or(0));
                revs.push(next);
            }
        }
    }
    // Trace slots revision by revision.
    let mut states: Vec<SlotState> = Vec::new();
    let mut latest = 0usize;
    for ri in 0..revs.len() {
        if revs[ri].eff_h > ctx.eval_h {
            break;
        }
        let until = match revs.get(ri + 1) {
            Some(n) if n.eff_h <= ctx.eval_h => n.eff_h,
            _ => ctx.eval_h,
        };
        let starts: Vec<(u64, SlotStart)> = revs[ri].slots.clone();
        let mut next_states = Vec::new();
        let mut used: Vec<Outpoint> = Vec::new();
        for (slot, start) in starts {
            let init = resolve_start(&states, &start, &mut used, ctx);
            let st = trace_slot(ctx, &revs[ri], slot, init, until)?;
            next_states.push(st);
        }
        states = next_states;
        latest = ri;
    }
    let latest = revs.swap_remove(latest);
    Ok(Some(RosterOutcome { latest, slots: states }))
}

/// A `seallink-guardian-roster/1` spending `spent` in `tx` at `h` (SPEC-04 §3.5, SL-ORIG-016).
fn verify_roster(ctx: &mut Ctx<'_>, rec: &Value, prev: &Revision, spent: &Outpoint, tx: &Tx, h: u64) -> RResult<Revision> {
    util::wire(ctx.cfg, rec, "seallink-guardian-roster/1")?;
    let rp = sl_core::payload_of(rec);
    util::check_network(ctx.cfg, rp, "seallink-guardian-roster/1")?;
    if rp.str_of("origin_id") != Some(ctx.origin_id.as_str()) {
        return Err(incomplete("roster origin_id != id(origin)"));
    }
    let revision = rp.u64_of("revision").unwrap_or(0);
    if rp.u64_of("prev_revision") != Some(prev.revision) || revision != prev.revision + 1 {
        return Err(incomplete(format!("roster revision {revision} / prev_revision does not follow revision {}", prev.revision)));
    }
    if util::outpoint_of(rp, "prev_roster_outpoint").as_ref() != Some(spent) {
        return Err(incomplete("prev_roster_outpoint != spent roster_seal"));
    }
    sl_wire::check_guardian_consistency(rp, Some(&prev.def)).map_err(|e| Refusal::new(e.code, e.detail))?;
    let delay = rp.u64_of("effective_delay_blocks").unwrap_or(0);
    let min_delay = ctx.gp.and_then(|g| g.u64_of("appointment_delay_blocks")).unwrap_or(0);
    if delay < min_delay {
        return Err(incomplete(format!("effective_delay_blocks {delay} < appointment_delay_blocks {min_delay}")));
    }
    if !ctx.is_governance_issuer(rp.get("issuer").unwrap_or(&Value::Null)) {
        return Err(incomplete("roster issuer is neither origin.issuer nor capacity_authority"));
    }
    // SPEC-GAP ORIG-G3: roster issuer resolution failures are ORIGIN_STATUS_INCOMPLETE;
    // WIRE_SIGNATURE / CRED_ISSUER_CLOSED keep their codes.
    ctx.issuer_role(rec, h).map_err(|r| util::map_except(r, &[codes::WIRE_SIGNATURE, codes::CRED_ISSUER_CLOSED], codes::ORIGIN_STATUS_INCOMPLETE))?;
    let next_vout = rp.u64_of("next_roster_vout").unwrap_or(u64::MAX);
    let next_pol = util::policy_of(rp, "next_roster_policy").ok_or_else(|| incomplete("next_roster_policy invalid"))?;
    if !util::output_matches(tx, next_vout, &next_pol) {
        return Err(incomplete("0x0f next_roster_vout output != compile(next_roster_policy)"));
    }
    let mut slots = Vec::new();
    for s in rp.arr_of("slots") {
        let slot = s.u64_of("slot").unwrap_or(0);
        let start = match s.str_of("action") {
            Some("new_vacant") => {
                let vout = s.u64_of("new_vacant_vout").unwrap_or(u64::MAX);
                let pol = util::policy_of(s, "new_vacant_policy").ok_or_else(|| incomplete("new_vacant_policy invalid"))?;
                if !util::output_matches(tx, vout, &pol) {
                    return Err(incomplete(format!("0x0f new_vacant_vout {vout} output != compile(new_vacant_policy)")));
                }
                SlotStart::NewVacant(Outpoint::new(tx.txid.clone(), vout))
            }
            Some("retain_active") => SlotStart::RetainActive {
                outpoint: util::outpoint_of(s, "active_outpoint").ok_or_else(|| incomplete("retain_active outpoint"))?,
                guardian_id: s.str_of("guardian_id").unwrap_or("").to_string(),
            },
            Some("retain_vacant") => SlotStart::RetainVacant(util::outpoint_of(s, "vacant_outpoint").ok_or_else(|| incomplete("retain_vacant outpoint"))?),
            _ => return Err(incomplete("unknown roster slot action")),
        };
        slots.push((slot, start));
    }
    Ok(Revision {
        revision,
        revision_size: rp.u64_of("revision_size").unwrap_or(0),
        def: rp.clone(),
        delay,
        eff_h: h.saturating_add(delay),
        record: Some(rec.clone()),
        slots,
    })
}

/// Initial trace state of a slot of a revision from its start action and the previous
/// revision's traced slots at `roster_eff_h`.
fn resolve_start(prev: &[SlotState], start: &SlotStart, used: &mut Vec<Outpoint>, _ctx: &Ctx<'_>) -> SlotState {
    let mk = |phase, outpoint: Option<Outpoint>, guardian, detail: &str| SlotState { slot: 0, phase, outpoint, guardian, detail: detail.to_string() };
    match start {
        SlotStart::InitialVacant(op) => mk(SlotPhase::InitialVacant, Some(op.clone()), None, ""),
        SlotStart::NewVacant(op) => mk(SlotPhase::Vacant, Some(op.clone()), None, "new_vacant"),
        SlotStart::RetainActive { outpoint, guardian_id } => {
            if used.contains(outpoint) {
                return mk(SlotPhase::Unknown, None, None, "carried-forward outpoint referenced twice");
            }
            used.push(outpoint.clone());
            // SPEC-GAP ORIG-G4: an ineligible carry-over leaves the slot without authority.
            match prev.iter().find(|s| s.phase == SlotPhase::Active && s.outpoint.as_ref() == Some(outpoint)) {
                Some(s) if s.guardian.as_ref().is_some_and(|g| util::id_hex(&g.record) == *guardian_id) => mk(SlotPhase::Active, Some(outpoint.clone()), s.guardian.clone(), "retain_active"),
                _ => mk(SlotPhase::Unknown, None, None, "retain_active outpoint was not active in the previous revision at roster_eff_h"),
            }
        }
        SlotStart::RetainVacant(op) => {
            if used.contains(op) {
                return mk(SlotPhase::Unknown, None, None, "carried-forward outpoint referenced twice");
            }
            used.push(op.clone());
            match prev.iter().find(|s| matches!(s.phase, SlotPhase::Vacant | SlotPhase::InitialVacant) && s.outpoint.as_ref() == Some(op)) {
                Some(_) => mk(SlotPhase::Vacant, Some(op.clone()), None, "retain_vacant"),
                None => mk(SlotPhase::Unknown, None, None, "retain_vacant outpoint was not vacant in the previous revision at roster_eff_h"),
            }
        }
    }
}

/// Pending appointment of a slot being traced.
struct PendingApp {
    record: Value,
    h_app: u64,
}

/// Trace one slot from `init` through every confirmed transition at `<= until`
/// (`ORIGIN_STATUS_INCOMPLETE` if the 256-transition bound is exhausted).
fn trace_slot(ctx: &mut Ctx<'_>, rev: &Revision, slot: u64, init: SlotState, until: u64) -> RResult<SlotState> {
    let mut st = init;
    st.slot = slot;
    let new_vacant_from = match rev.slots.iter().find(|(s, _)| *s == slot) {
        Some((_, SlotStart::NewVacant(op))) => Some(op.clone()),
        _ => None,
    };
    let mut pending: Option<PendingApp> = None;
    let live = ctx.live && until == ctx.eval_h;
    let mut transitions = 0usize;
    loop {
        let Some(cur) = st.outpoint.clone() else { return Ok(st) };
        if matches!(st.phase, SlotPhase::ContestedBurned | SlotPhase::Closed | SlotPhase::Unknown) {
            return Ok(st);
        }
        let obs = observe_spend(ctx.view, &cur, until, live);
        let (tx, h) = match obs {
            SpendObs::Unspent => return Ok(st),
            SpendObs::Pending { detail } => {
                if st.phase == SlotPhase::Active {
                    halt(ctx, &mut st, &cur, format!("halted: {detail}"));
                }
                return Ok(st);
            }
            SpendObs::Confirmed { tx, height, .. } => (tx, height),
        };
        if ctx.view.depth(tx) < ctx.depth() {
            // Below the confirmation floor: an active slot's authority already ended; vacant /
            // pending transitions are ignored until confirmed.
            if st.phase == SlotPhase::Active {
                halt(ctx, &mut st, &cur, "spent (below required depth)".to_string());
            }
            return Ok(st);
        }
        transitions += 1;
        if transitions > WALK_BOUND {
            return refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("slot {slot}: walk bound exhausted"));
        }
        let frame = ctx.frame(tx).and_then(|f| frame_parts(&f));
        match st.phase {
            SlotPhase::InitialVacant | SlotPhase::Vacant => {
                let initial_ok = st.phase == SlotPhase::InitialVacant && rev.revision == 1;
                match frame {
                    Some((A_INITIAL, com)) if initial_ok => match find_record(ctx, &com).map(|g| verify_initial(ctx, rev, slot, &cur, &g, tx, h).map(|i| (g, i))) {
                        Some(Ok((g, (vout, info)))) => {
                            let _ = g;
                            st = SlotState { slot, phase: SlotPhase::Active, outpoint: Some(Outpoint::new(tx.txid.clone(), vout)), guardian: Some(info), detail: String::new() };
                        }
                        Some(Err(d)) => return Ok(burn(ctx, st, &cur, format!("invalid 0x12: {d}"), false)),
                        None => return Ok(burn(ctx, st, &cur, "0x12 commitment matches no presented guardian record".into(), false)),
                    },
                    Some((A_APPOINT, com)) => match find_record(ctx, &com).map(|g| verify_appointed(ctx, rev, slot, &cur, &g, tx, h, new_vacant_from.as_ref()).map(|v| (g, v))) {
                        Some(Ok((g, vout))) => {
                            st = SlotState { slot, phase: SlotPhase::PendingDelay, outpoint: Some(Outpoint::new(tx.txid.clone(), vout)), guardian: None, detail: String::new() };
                            pending = Some(PendingApp { record: g, h_app: h });
                        }
                        Some(Err(d)) => return Ok(burn(ctx, st, &cur, format!("invalid 0x0d: {d}"), false)),
                        None => return Ok(burn(ctx, st, &cur, "0x0d commitment matches no presented guardian record".into(), false)),
                    },
                    _ => return Ok(burn(ctx, st, &cur, "vacant slot spent without a valid 0x12 / 0x0d".into(), false)),
                }
            }
            SlotPhase::PendingDelay => {
                let Some(app) = pending.take() else {
                    return Ok(burn(ctx, st, &cur, "pending slot without its appointment record".into(), false));
                };
                match frame {
                    Some((A_ACTIVATE, com)) if com == sl_core::object_id(&app.record) => match verify_activation(ctx, rev, &cur, &app, tx, h) {
                        Ok(info) => st = SlotState { slot, phase: SlotPhase::Active, outpoint: Some(Outpoint::new(tx.txid.clone(), 0)), guardian: Some(info), detail: String::new() },
                        Err(d) => return Ok(burn(ctx, st, &cur, format!("invalid 0x0e: {d}"), false)),
                    },
                    _ => {
                        // Disposer / challenger veto: vacant iff both_of_2(disposer, arbiter) at vout 0.
                        let pol = util::policy_of(sl_core::payload_of(&app.record), "pending_policy");
                        let veto_path = match (tx.input_spending(&cur).and_then(|(_, i)| i.witness.as_deref()), &pol) {
                            (Some(w), Some(p)) => matches!(p.match_witness(w).map(|m| m.path), Some(SpendPath::Disposer | SpendPath::Challenger)),
                            _ => true,
                        };
                        if veto_path && vacant_output(tx, rev) {
                            st = SlotState { slot, phase: SlotPhase::Vacant, outpoint: Some(Outpoint::new(tx.txid.clone(), 0)), guardian: None, detail: "vetoed".into() };
                        } else {
                            return Ok(burn(ctx, st, &cur, "pending slot spent by a malformed transaction".into(), false));
                        }
                    }
                }
            }
            SlotPhase::Active => {
                // SPEC-GAP ORIG-G26: a for-cause 0x0a halt is not distinguished (no ruling object
                // is defined to lift its re-appointment bar).
                if vacant_output(tx, rev) {
                    st = SlotState { slot, phase: SlotPhase::Vacant, outpoint: Some(Outpoint::new(tx.txid.clone(), 0)), guardian: None, detail: "halted to vacant".into() };
                } else {
                    return Ok(burn(ctx, st, &cur, "active slot seal spent to a non-vacant script (slot burn)".into(), true));
                }
            }
            _ => return Ok(st),
        }
    }
}

/// `true` iff `tx` creates `both_of_2(disposer_pk, arbiter_pk)` of the revision at `vout = 0`.
fn vacant_output(tx: &Tx, rev: &Revision) -> bool {
    let Some(spk) = util::output_script(tx, 0) else { return false };
    let Ok(pol) = vacant_policy(rev) else { return false };
    spk == pol.script_pubkey().as_slice()
}

/// `both_of_2(disposer_pk, arbiter_pk)` of a revision.
fn vacant_policy(rev: &Revision) -> RResult<ScriptPolicy> {
    let v = sl_core::obj! {
        "kind" => "branch",
        "template" => "both_of_2",
        "keys" => sl_core::obj! { "a" => rev.disposer().clone(), "b" => rev.arbiter().clone() }
    };
    ScriptPolicy::from_json(&v).or_else(|_| {
        let v2 = sl_core::obj! {
            "kind" => "branch",
            "template" => "both_of_2",
            "keys" => sl_core::obj! { "a" => rev.arbiter().clone(), "b" => rev.disposer().clone() }
        };
        ScriptPolicy::from_json(&v2)
    })
    .map_err(Refusal::from)
}

/// Contested burn (or halt) of a slot; active-slot burns record a durable slot closure.
fn burn(ctx: &mut Ctx<'_>, mut st: SlotState, cur: &Outpoint, detail: String, close: bool) -> SlotState {
    if close {
        record_slot_closure(ctx, st.slot, cur);
    }
    st.phase = SlotPhase::ContestedBurned;
    st.guardian = None;
    st.detail = detail;
    st
}

fn halt(ctx: &mut Ctx<'_>, st: &mut SlotState, cur: &Outpoint, detail: String) {
    record_slot_closure(ctx, st.slot, cur);
    st.phase = SlotPhase::Unknown;
    st.guardian = None;
    st.detail = detail;
}

fn record_slot_closure(ctx: &mut Ctx<'_>, slot: u64, op: &Outpoint) {
    if let Some(j) = ctx.journal.as_deref_mut() {
        let subject = sl_journal::ClosureSubject::GuardianSlot { origin_id: ctx.origin_id.clone(), slot, txid: op.txid.clone(), vout: op.vout };
        let _ = j.record_closure(subject, codes::GUARDIAN_INACTIVE, ctx.view.now.unwrap_or(0), ctx.view.tip_height, None);
    }
}

fn find_record(ctx: &Ctx<'_>, ca: &[u8; 32]) -> Option<Value> {
    ctx.bundle.arr_of("guardian_records").iter().find(|g| &sl_core::content_addr(g) == ca).cloned()
}

/// Shared `seallink-guardian/1` checks.
// SPEC-GAP ORIG-G27: a transition whose record violates SL-ORIG-016 (pending / active policy
// keys, delay) is invalid: the slot is contested_burned (GUARDIAN_INACTIVE on use) rather than
// the origin refusing CHAIN_SCRIPT_UNSUPPORTED.
fn verify_record_common(ctx: &mut Ctx<'_>, rev: &Revision, slot: u64, cur: &Outpoint, g: &Value, mode: &str, h: u64) -> Result<(), String> {
    util::wire(ctx.cfg, g, "seallink-guardian/1").map_err(|r| r.to_string())?;
    let gp = sl_core::payload_of(g);
    util::check_network(ctx.cfg, gp, "seallink-guardian/1").map_err(|r| r.to_string())?;
    if gp.str_of("activation_mode") != Some(mode) {
        return Err(format!("activation_mode != {mode}"));
    }
    if gp.str_of("origin_id") != Some(ctx.origin_id.as_str()) || gp.u64_of("slot") != Some(slot) || gp.u64_of("revision") != Some(rev.revision) {
        return Err("origin_id / slot / revision mismatch".into());
    }
    if util::outpoint_of(gp, "prev_outpoint").as_ref() != Some(cur) {
        return Err("prev_outpoint != current slot outpoint".into());
    }
    if !ctx.is_governance_issuer(gp.get("issuer").unwrap_or(&Value::Null)) {
        return Err("issuer is neither origin.issuer nor capacity_authority".into());
    }
    ctx.issuer_role(g, h).map_err(|r| format!("issuer role: {r}"))?;
    Ok(())
}

/// Guardian info of a record.
fn guardian_info(g: &Value, h: u64) -> Result<GuardianInfo, String> {
    let gp = sl_core::payload_of(g);
    let pin = gp.get("guardian").cloned().unwrap_or(Value::Null);
    Ok(GuardianInfo {
        name: pin.str_of("name").ok_or("guardian name")?.to_string(),
        registration: util::outpoint_of(&pin, "registration").ok_or("guardian registration")?,
        owner_policy: util::policy_of(&pin, "owner_policy").ok_or("guardian owner_policy")?,
        name_pin: pin,
        term: gp.get("term").cloned().unwrap_or(Value::Null),
        record: g.clone(),
        activated_height: h,
    })
}

/// The incoming guardian's `seallink-assent/1` (`target_type = "seallink-guardian/1"`,
/// `target_id = id(record)`) signed under the guardian's `link.grant` at height `h`.
fn verify_guardian_assent(ctx: &Ctx<'_>, g: &Value, h: u64) -> Result<(), String> {
    let info = guardian_info(g, h)?;
    let gid = util::id_hex(g);
    let mut last_err = "no seallink-assent/1 of the incoming guardian".to_string();
    for a in ctx.bundle.arr_of("guardian_assents") {
        let ap = sl_core::payload_of(a);
        if ap.str_of("target_type") != Some("seallink-guardian/1") || ap.str_of("target_id") != Some(gid.as_str()) {
            continue;
        }
        match check_assent(ctx, a, &info, h) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn check_assent(ctx: &Ctx<'_>, a: &Value, info: &GuardianInfo, h: u64) -> Result<(), String> {
    util::wire(ctx.cfg, a, "seallink-assent/1").map_err(|r| r.to_string())?;
    let ap = sl_core::payload_of(a);
    util::check_network(ctx.cfg, ap, "assent").map_err(|r| r.to_string())?;
    if ap.str_of("party_name") != Some(info.name.as_str()) {
        return Err("assent party_name != guardian name".into());
    }
    // SPEC-GAP ORIG-G5: incoming-guardian assent validity interval `expires_at > issued_at`
    // (no anchor block_time is defined for slot transitions).
    match (ap.u64_of("issued_at"), ap.u64_of("expires_at")) {
        (Some(i), Some(e)) if e > i => {}
        _ => return Err("assent validity interval empty".into()),
    }
    let ropts = sl_chain::ResolveOptions {
        at_height: Some(h),
        expected_registration: Some(info.registration.clone()),
        expected_owner_policy: Some(info.owner_policy.to_json()),
        defer_rebind_frames: true,
        ..Default::default()
    };
    let resolved = sl_chain::resolve_name(ctx.view, &ctx.cfg.chain, &info.name, &ropts).map_err(|r| format!("guardian name: {r}"))?;
    let role = sl_chain::resolve_role_policy(ctx.view, &resolved, "grant", &sl_chain::RoleOptions { skip_mempool: true, ..Default::default() }, None, false).map_err(|r| format!("guardian link.grant: {r}"))?;
    let sig_pol = a.get("signatures").and_then(|s| s.get("policy"));
    if sig_pol.map(Value::to_jcs) != Some(role.policy.to_jcs()) {
        return Err("assent signatures.policy != guardian link.grant".into());
    }
    let expected = sl_crypto::policy_from_value(&role.policy).map_err(|c| c.as_str().to_string())?;
    sl_crypto::verify_envelope(a, Some(&expected), &sl_crypto::SetOpts::default()).map_err(|c| format!("assent signature: {}", c.as_str()))?;
    Ok(())
}

/// `0x12` initial activation (SPEC-04 §3.4 item 1). Returns `(active_vout, guardian)`.
fn verify_initial(ctx: &mut Ctx<'_>, rev: &Revision, slot: u64, cur: &Outpoint, g: &Value, tx: &Tx, h: u64) -> Result<(u64, GuardianInfo), String> {
    verify_record_common(ctx, rev, slot, cur, g, "initial", h)?;
    let gp = sl_core::payload_of(g);
    // Disclosed initial guardian commitment.
    let commitment = rev.def.arr_of("slots").iter().find(|s| s.u64_of("slot") == Some(slot)).and_then(|s| s.str_of("initial_guardian_commitment")).ok_or("slot commitment missing")?;
    let disc = ctx.bundle.get("initial_guardian_disclosures").and_then(|d| d.get(&slot.to_string())).ok_or("initial guardian disclosure withheld")?;
    let salt = disc.str_of("salt_hex").and_then(util::hex32).ok_or("disclosure salt_hex malformed")?;
    let pin = gp.get("guardian").ok_or("guardian missing")?;
    if util::hex(&sl_core::clause_commit(&salt, pin)) != commitment {
        return Err("commit(salt, guardian NamePin) != initial_guardian_commitment".into());
    }
    if let Some(dp) = disc.get("name_pin") {
        if !util::same_name_pin(dp, pin) {
            return Err("disclosed name_pin != record guardian".into());
        }
    }
    let active = util::policy_of(gp, "active_policy").ok_or("active_policy invalid")?;
    if util::either_of_2_other(&active, rev.disposer()).is_none() {
        return Err("active_policy != either_of_2(guardian_seal_pk, disposer_pk)".into());
    }
    let vout = gp.u64_of("active_vout").ok_or("active_vout")?;
    if !util::output_matches(tx, vout, &active) {
        return Err("active_vout output != compile(active_policy)".into());
    }
    verify_guardian_assent(ctx, g, h)?;
    Ok((vout, guardian_info(g, h)?))
}

/// `0x0d` Stage 1 appointment (SPEC-04 §3.4 item 2). Returns `pending_vout`.
#[allow(clippy::too_many_arguments)]
fn verify_appointed(ctx: &mut Ctx<'_>, rev: &Revision, slot: u64, cur: &Outpoint, g: &Value, tx: &Tx, h: u64, new_vacant: Option<&Outpoint>) -> Result<u64, String> {
    verify_record_common(ctx, rev, slot, cur, g, "appointed", h)?;
    let gp = sl_core::payload_of(g);
    let eff = gp.u64_of("effective_delay_blocks").ok_or("effective_delay_blocks")?;
    let min_delay = ctx.gp.and_then(|x| x.u64_of("appointment_delay_blocks")).unwrap_or(0);
    if eff < min_delay {
        return Err(format!("effective_delay_blocks {eff} < appointment_delay_blocks {min_delay}"));
    }
    let pending = util::policy_of(gp, "pending_policy").ok_or("pending_policy invalid")?;
    let ScriptPolicy::GuardianSlotPending { disposer, challenger, guardian, delay_blocks } = &pending else {
        return Err("pending_policy is not guardian_slot_pending".into());
    };
    let spec = |v: &Value| util::spec_jcs(v);
    if Some(disposer.canonical_jcs()) != spec(rev.disposer()) || Some(challenger.canonical_jcs()) != spec(rev.challenger()) || *delay_blocks as u64 != eff {
        return Err("pending_policy disposer / challenger / delay_blocks mismatch".into());
    }
    let active = util::policy_of(gp, "active_policy").ok_or("active_policy invalid")?;
    match util::either_of_2_other(&active, rev.disposer()) {
        Some(sl_ledger::BranchKeySpec::Key(k)) if k == *guardian => {}
        _ => return Err("active_policy != either_of_2(guardian_seal_pk, disposer_pk)".into()),
    }
    let vout = gp.u64_of("pending_vout").ok_or("pending_vout")?;
    if !util::output_matches(tx, vout, &pending) {
        return Err("pending_vout output != compile(pending_policy)".into());
    }
    if new_vacant == Some(cur) && h < rev.eff_h {
        return Err(format!("0x0d at {h} before the roster takes effect at {}", rev.eff_h));
    }
    verify_guardian_assent(ctx, g, h)?;
    Ok(vout)
}

/// `0x0e` Stage 2 activation (SPEC-04 §3.4 item 3).
fn verify_activation(_ctx: &Ctx<'_>, _rev: &Revision, cur: &Outpoint, app: &PendingApp, tx: &Tx, h: u64) -> Result<GuardianInfo, String> {
    let gp = sl_core::payload_of(&app.record);
    let pending = util::policy_of(gp, "pending_policy").ok_or("pending_policy invalid")?;
    let ScriptPolicy::GuardianSlotPending { delay_blocks, .. } = &pending else { return Err("pending_policy".into()) };
    let delay = *delay_blocks as u64;
    if h < app.h_app.saturating_add(delay) {
        return Err(format!("0x0e at {h} < h_app {} + delay {delay}", app.h_app));
    }
    let (_, input) = tx.input_spending(cur).ok_or("0x0e input spending the pending outpoint not reported")?;
    let w = input.witness.as_deref().ok_or("0x0e witness missing")?;
    let m = pending.match_witness(w).ok_or("0x0e witness does not match compile(pending_policy)")?;
    if m.path != SpendPath::CsvGuardian {
        return Err("0x0e does not use the CSV <guardian> branch".into());
    }
    if !m.signature_indices.iter().all(|i| w.get(*i).is_some_and(|s| sl_ledger::witness::is_strict_der_sighash_all(s))) {
        return Err("0x0e guardian signature not strict DER SIGHASH_ALL".into());
    }
    let seq = input.sequence.ok_or("0x0e input sequence missing")?;
    if seq & (1 << 31) != 0 || seq & (1 << 22) != 0 || (seq & 0xffff) < delay {
        return Err(format!("0x0e input sequence {seq:#x} does not satisfy BIP-68 CSV {delay}"));
    }
    let active = util::policy_of(gp, "active_policy").ok_or("active_policy invalid")?;
    if !util::output_matches(tx, 0, &active) {
        return Err("0x0e output 0 != compile(active_policy)".into());
    }
    guardian_info(&app.record, h)
}
