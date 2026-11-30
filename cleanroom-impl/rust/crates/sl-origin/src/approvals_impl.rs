//! Implementation of [`crate::verify_guardian_approvals`] (SPEC-04 §3.3 SL-ORIG-006).

use crate::approvals::{ApprovalOptions, ApprovalResult};
use crate::event_class::{derive_event_class, required_slots};
use crate::types::{OriginConfig, OriginStatus, SlotState};
use sl_chain::{refuse, ChainView, FencedJournal, RResult, ResolveOptions, ResolvedName, RoleOptions};
use sl_core::{codes, Value};
use std::collections::BTreeSet;

fn inactive<T>(d: impl Into<String>) -> RResult<T> {
    refuse(codes::GUARDIAN_INACTIVE, d)
}

/// One approval entry that passed Pass 1.
struct Approved<'a> {
    entry: &'a Value,
    resolved: ResolvedName,
}

pub(crate) fn verify(view: &ChainView, cfg: &OriginConfig, status: &OriginStatus, envelope: &Value, opts: &ApprovalOptions, mut journal: Option<&mut FencedJournal>) -> RResult<ApprovalResult> {
    let p = sl_core::payload_of(envelope);
    // 1. guardian_context + guardian_approvals[] instead of top-level signatures.
    let Some(gc) = p.get("guardian_context").filter(|g| g.is_object()) else {
        return refuse(codes::WARD_AUTONOMOUS_FORBIDDEN, "ward carrier without payload.guardian_context");
    };
    if envelope.has("signatures") || !envelope.get("guardian_approvals").is_some_and(Value::is_array) {
        return refuse(codes::WARD_AUTONOMOUS_FORBIDDEN, "ward carrier must carry guardian_approvals[] instead of top-level signatures");
    }
    let approvals = envelope.arr_of("guardian_approvals");
    // 2. origin / ward name. SPEC-GAP ORIG-G29: ORIGIN_UNVERIFIED per SL-ORIG-006 step 2 (the
    // identity-link statement vectors expect GUARDIAN_QUORUM_UNMET; callers pre-check).
    if gc.str_of("origin_id") != Some(status.origin_id.as_str()) || gc.str_of("ward_name") != Some(status.active_name()) {
        return refuse(codes::ORIGIN_UNVERIFIED, "guardian_context origin_id / ward_name != verified ward");
    }
    // 3. revision.
    let Some(roster) = status.roster.as_ref().filter(|_| status.is_ward()) else {
        return refuse(codes::GUARDIAN_QUORUM_UNMET, "guardian approvals presented for a subject without an active guardian roster");
    };
    let rev = gc.u64_of("revision");
    if rev != Some(roster.revision) || approvals.iter().any(|a| a.u64_of("revision") != rev) {
        return refuse(codes::GUARDIAN_QUORUM_UNMET, format!("guardian_context / approval revision != latest effective roster revision {}", roster.revision));
    }
    let eval_h = opts.anchor_height.unwrap_or(status.eval_height);
    let live = opts.anchor_height.is_none() && status.live;
    let eval_time = opts.eval_time.or(view.now);
    // 4. Pass 1: every slot state before any signature / 0x0b check.
    let mut approved: Vec<Approved<'_>> = Vec::new();
    let mut guardians: BTreeSet<String> = BTreeSet::new();
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for a in approvals {
        let slot = a.u64_of("slot").unwrap_or(0);
        let name = a.str_of("guardian_name").unwrap_or("");
        let Some(st) = status.slot(slot) else { return inactive(format!("slot {slot} not in roster revision {}", roster.revision)) };
        if slot_closed(journal.as_deref(), &status.origin_id, st) {
            return inactive(format!("slot {slot} durably closed in the journal"));
        }
        let Some(g) = st.guardian.as_ref().filter(|_| st.is_active()) else {
            return inactive(format!("slot {slot} is {} ({})", st.phase.as_str(), st.detail));
        };
        if g.name != name {
            return inactive(format!("slot {slot} guardian {} != approval guardian_name {name}", g.name));
        }
        check_term(&g.term, status.majority_unix, eval_h, eval_time).map_err(|d| sl_chain::Refusal::new(codes::GUARDIAN_INACTIVE, format!("slot {slot}: {d}")))?;
        let ropts = ResolveOptions {
            at_height: if live { None } else { Some(eval_h) },
            expected_registration: Some(g.registration.clone()),
            expected_owner_policy: Some(g.owner_policy.to_json()),
            ..Default::default()
        };
        let resolved = match sl_chain::resolve_name(view, &cfg.chain, &g.name, &ropts) {
            Ok(r) => r,
            Err(r) => return inactive(format!("slot {slot} guardian {}: {r}", g.name)),
        };
        if resolved.value().role("grant").is_none() {
            return inactive(format!("slot {slot} guardian {}: link.grant absent", g.name));
        }
        let role_opts = RoleOptions { recent_block_height: if live { opts.recent_block_height } else { None }, skip_mempool: !live, ..Default::default() };
        if let Err((r, _)) = sl_chain::role_continuity(view, &resolved, "grant", &role_opts) {
            return inactive(format!("slot {slot} guardian {}: {r}", g.name));
        }
        // SPEC-GAP ORIG-G15: approving guardians must differ in name AND in registration (one
        // registration outpoint is one Namecoin name).
        if !guardians.insert(format!("n:{}", g.name)) || !guardians.insert(format!("r:{}", g.registration.key())) {
            return inactive(format!("guardian {} ({}) approves for two slots", g.name, g.registration));
        }
        for s in a.get("signatures").map(|s| s.arr_of("sigs")).unwrap_or(&[]) {
            if let Some(pk) = s.str_of("pk") {
                if !keys.insert(pk.to_string()) {
                    return inactive(format!("signer key {pk} shared across approving slots"));
                }
            }
        }
        approved.push(Approved { entry: a, resolved });
    }
    // 5. Pass 2: link.grant policy, 0x0b, BIP-340 over the slot-bound digest.
    let genesis = view.genesis.clone().unwrap_or_else(|| cfg.chain.pinned_genesis.clone());
    let mut satisfied = Vec::new();
    for ap in &approved {
        let presented = ap.entry.get("signatures").and_then(|s| s.get("policy")).cloned();
        let pin = ap.resolved.value().role("grant").expect("checked in pass 1");
        let policy = pin.resolve(presented.as_ref())?;
        if presented.as_ref().map(Value::to_jcs) != Some(policy.to_jcs()) {
            return refuse(codes::WIRE_SIGNATURE, "approval signatures.policy != guardian link.grant");
        }
        let lineage = sl_chain::select_lineage(view, &ap.resolved.name, Some(&ap.resolved.registration))?;
        sl_chain::check_compromise(view, &genesis, &ap.resolved.name, lineage, "grant", &policy, eval_h, journal.as_deref_mut(), opts.write_closures)?;
        let expected = sl_crypto::policy_from_value(&policy).map_err(sl_chain::Refusal::from)?;
        sl_crypto::verify_guardian_approval(envelope, ap.entry, Some(&expected)).map_err(|c| sl_chain::Refusal::new(c.as_str(), "guardian approval signature"))?;
        satisfied.push(ap.entry.u64_of("slot").unwrap_or(0));
    }
    // 6. event class and quorum.
    let class = opts.derived_class.unwrap_or_else(|| derive_event_class(envelope));
    if gc.str_of("event_class") != Some(class.as_str()) {
        return refuse(codes::GUARDIAN_QUORUM_UNMET, format!("guardian_context.event_class != derived class {class}"));
    }
    let required = required_slots(&roster.quorums, class, roster.revision_size).ok_or_else(|| sl_chain::Refusal::new(codes::GUARDIAN_QUORUM_UNMET, "quorum entry missing"))?;
    if (satisfied.len() as u64) < required {
        return refuse(codes::GUARDIAN_QUORUM_UNMET, format!("{} distinct satisfied slots < required({class}) = {required}", satisfied.len()));
    }
    Ok(ApprovalResult { class, required, satisfied_slots: satisfied })
}

/// A persisted `guardian_slot` closure of the slot's current outpoint.
fn slot_closed(journal: Option<&FencedJournal>, origin_id: &str, st: &SlotState) -> bool {
    let Some(j) = journal else { return false };
    let closures = j.state().guardian_slot_closures(origin_id, st.slot);
    match &st.outpoint {
        Some(op) => closures.iter().any(|c| matches!(&c.subject, Some(sl_journal::ClosureSubject::GuardianSlot { txid, vout, .. }) if txid == &op.txid && *vout == op.vout)),
        None => !closures.is_empty(),
    }
}

/// `GuardianTerm` at the evaluation point (SPEC-04 §4, SL-ORIG-016 item 4): a calendar term
/// ends at `now >= not_after_unix` or `eval_h >= ceiling_height`, and `not_after_unix` must not
/// exceed the opened `majority_unix`.
fn check_term(term: &Value, majority: Option<u64>, eval_h: u64, now: Option<u64>) -> Result<(), String> {
    match term.str_of("mode") {
        Some("indefinite") => Ok(()),
        Some("calendar") => {
            let na = term.u64_of("not_after_unix").ok_or("calendar term without not_after_unix")?;
            let ceil = term.u64_of("ceiling_height").ok_or("calendar term without ceiling_height")?;
            if majority.is_some_and(|t| na > t) {
                return Err(format!("term.not_after_unix {na} > opened majority_unix"));
            }
            if eval_h >= ceil {
                return Err(format!("term ceiling_height {ceil} reached at {eval_h}"));
            }
            // SPEC-GAP ORIG-G14: the calendar term is evaluated against the verifier clock
            // (`now`, or the caller's evaluation time); an unknown clock fails closed.
            match now {
                Some(n) if n < na => Ok(()),
                Some(n) => Err(format!("term not_after_unix {na} reached at {n}")),
                None => Err("evaluation time unknown for a calendar term".into()),
            }
        }
        _ => Err("unknown guardian term mode".into()),
    }
}
