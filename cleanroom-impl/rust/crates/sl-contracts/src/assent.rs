//! Symmetric native assent `seallink-assent/1` (SPEC-05 §2.2, `SL-CONT-004`): autonomous
//! parties (`signatures` == `party.signing_policy`, `name_pin` chain checks) and ward parties
//! (`guardian_context` + `guardian_approvals[]`, historical evaluation at `h_anchor`).

use crate::anchor::{check_freshness, check_ward_assent_binding, AssentBinding, AssentClock};
use crate::contract::{check_chain_pin, Contract, NamePin, Party, PartyKind, CONTRACT_TYPE};
use crate::ctx::{Ctx, OriginBundles};
use crate::util::{jcs_eq, wire_check};
use crate::ward::{check_autonomous_origin, check_ward_binding, verify_ward_approvals, verify_ward_origin, WardEval};
use sl_chain::{check_compromise, resolve_name, resolve_role_policy, FencedJournal, ResolveOptions, RoleOptions};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult, Refusal};
use sl_origin::{ApprovalResult, OriginStatus};

/// `seallink-assent/1`.
pub const ASSENT_TYPE: &str = "seallink-assent/1";

/// Options of [`verify_assent`] (RUNNERS.md §4.4 `assent` optional inputs).
#[derive(Clone, Copy, Debug, Default)]
pub struct AssentOptions<'a> {
    /// Confirmed contract anchor height `h_anchor` (`None` = live, unanchored verification at tip).
    pub anchor_height: Option<u64>,
    /// Confirmed `block_time` of the contract anchor (freshness reference). Absent with
    /// `anchor_height` present: `block_times[h_anchor]` (else `CHAIN_FRAME_INVALID`); absent
    /// without `anchor_height`: the decision clock `chain.now`.
    pub anchor_time: Option<u64>,
    /// On-chain ward assent binding inputs (anchored contracts with ward parties).
    pub binding: AssentBinding<'a>,
}

/// A verified assent.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedAssent {
    pub party_id: String,
    /// Index of the party in `contract.parties[]`.
    pub party_index: usize,
    /// `id(assent)`.
    pub object_id: Hash32,
    /// `content_addr(assent)`.
    pub content_addr: Hash32,
    /// Freshness reference time used.
    pub assent_time: u64,
    /// Verified origin of a ward party, or of an origin-bound autonomous `name_pin` party.
    pub origin: Option<OriginStatus>,
    /// Ward approvals result (ward parties still in ward status).
    pub approvals: Option<ApprovalResult>,
}

/// Verify one `seallink-assent/1` against a contract (RUNNERS.md §4.4 `assent`).
///
/// Order:
/// 1. contract and assent wire pipeline (`WIRE_*`; `target_type = seallink-migration/1` on a
///    core-only verifier -> `ACTION_UNSUPPORTED`);
/// 2. assent and contract `(network, genesis)` pins (`CHAIN_MISMATCH`);
/// 3. `target_type == seallink-contract/1`, `target_id == contract_id`, `party_id` listed,
///    `party_role == party.role` (`CONTRACT_ASSENT_INVALID`);
/// 4. freshness at the anchor `block_time` (or live `now`) (`CONTRACT_ASSENT_INVALID`;
///    unavailable anchor time `CHAIN_FRAME_INVALID`);
/// 5. party:
///    * autonomous: `party_name == name_pin.name`, `signatures.policy == party.signing_policy`
///      (`CONTRACT_ASSENT_INVALID`); with `name_pin`: name resolution at `h_anchor` / tip
///      (`NAME_*`), origin detection (`ORIGIN_UNVERIFIED` / `ORIGIN_BINDING_INVALID` /
///      `WARD_AUTONOMOUS_FORBIDDEN` / ...), `link.grant == signing_policy`
///      (`CONTRACT_ASSENT_INVALID`), `0x0b` for `grant` at `h_anchor` / tip
///      (`CRED_ISSUER_CLOSED`);
///    * ward: origin bundle by `ward_origin_id` and status at `h_anchor` / tip
///      (`ORIGIN_UNVERIFIED`, ...); `guardian_approvals[]` for an origin no longer a ward
///      (`GUARDIAN_QUORUM_UNMET`); exact `name_pin` vs effective binding
///      (`ORIGIN_BINDING_INVALID`); `party_name` vs binding name (`CONTRACT_ASSENT_INVALID`);
///      emancipated with an ordinary envelope: no static `signing_policy` to bind
///      (`CONTRACT_ASSENT_INVALID`); still a ward: SL-ORIG-006 approvals at `h_anchor` / tip,
///      then (anchored) on-chain assent binding (`CONTRACT_ASSENT_INVALID`).
pub fn verify_assent(ctx: &Ctx<'_>, contract: &Value, assent: &Value, bundles: &OriginBundles<'_>, opts: &AssentOptions<'_>, journal: Option<&mut FencedJournal>) -> RResult<VerifiedAssent> {
    let c = Contract::verify(contract, ctx.wire)?;
    verify_assent_for(ctx, &c, assent, bundles, opts, journal)
}

/// [`verify_assent`] against an already wire-verified [`Contract`] (no contract wire check).
pub fn verify_assent_for(ctx: &Ctx<'_>, c: &Contract, assent: &Value, bundles: &OriginBundles<'_>, opts: &AssentOptions<'_>, journal: Option<&mut FencedJournal>) -> RResult<VerifiedAssent> {
    let obj = wire_check(assent, ctx.wire, ASSENT_TYPE, "assent")?;
    let p = obj.payload();
    check_chain_pin(p.str_of("network"), p.str_of("genesis"), ctx.chain(), "assent")?;
    c.check_chain(ctx.chain())?;
    let party = assent_party(c, p)?;
    let clock = AssentClock::resolve(ctx.view, opts.anchor_height, opts.anchor_time)?;
    check_freshness(p, clock.time)?;
    let eval = WardEval { anchor_height: clock.anchor_height, at_time: clock.anchor_height.map(|_| clock.time) };
    let mut out = VerifiedAssent {
        party_id: party.party_id.clone(),
        party_index: party.index,
        object_id: obj.object_id(),
        content_addr: obj.content_addr(),
        assent_time: clock.time,
        origin: None,
        approvals: None,
    };
    match &party.kind {
        PartyKind::Autonomous { signing_policy } => {
            out.origin = verify_autonomous_party(ctx, party, signing_policy, assent, bundles, eval, journal)?;
        }
        PartyKind::Ward { .. } => {
            let mut journal = journal;
            let status = verify_ward_origin(ctx, party, bundles, eval, journal.as_deref_mut())?;
            if !status.is_ward() && assent.has("guardian_approvals") {
                // SPEC-GAP CONT-G4
                return refuse(codes::GUARDIAN_QUORUM_UNMET, format!("guardian_approvals[] for non-ward origin {}", status.origin_id));
            }
            check_ward_binding(party, &status)?;
            check_party_name(p, status.active_name(), &party.party_id)?;
            if !status.is_ward() {
                // SPEC-GAP CONT-G5
                return refuse(codes::CONTRACT_ASSENT_INVALID, format!("ward-mode party {} has no static signing_policy to bind an ordinary assent", party.party_id));
            }
            let r = verify_ward_approvals(ctx, &status, assent, eval, journal)?;
            if let Some(h) = clock.anchor_height {
                check_ward_assent_binding(ctx.view, c, assent, h, &opts.binding)?;
            }
            out.approvals = Some(r);
            out.origin = Some(status);
        }
    }
    Ok(out)
}

/// Step 3: target and party binding (`CONTRACT_ASSENT_INVALID`).
fn assent_party<'c>(c: &'c Contract, p: &Value) -> RResult<&'c Party> {
    let invalid = |d: String| Refusal::new(codes::CONTRACT_ASSENT_INVALID, d);
    if p.str_of("target_type") != Some(CONTRACT_TYPE) {
        return Err(invalid(format!("assent target_type {:?} is not {CONTRACT_TYPE}", p.str_of("target_type"))));
    }
    if p.str_of("target_id") != Some(c.id_hex().as_str()) {
        return Err(invalid("assent target_id != contract_id".into()));
    }
    let pid = p.str_of("party_id").unwrap_or_default();
    let party = c.party(pid).ok_or_else(|| invalid(format!("assent party_id {pid:?} is not a contract party")))?;
    if p.str_of("party_role") != Some(party.role.as_str()) {
        return Err(invalid(format!("assent party_role {:?} != party.role {:?}", p.str_of("party_role"), party.role)));
    }
    Ok(party)
}

/// `payload.party_name` (when present) equals `expected` (`CONTRACT_ASSENT_INVALID`).
fn check_party_name(p: &Value, expected: &str, party_id: &str) -> RResult<()> {
    match p.str_of("party_name") {
        Some(n) if n != expected => refuse(codes::CONTRACT_ASSENT_INVALID, format!("assent party_name {n:?} != {expected:?} for party {party_id}")),
        _ => Ok(()),
    }
}

/// Autonomous party: name, policy binding, and (with `name_pin`) the on-chain checks.
fn verify_autonomous_party(ctx: &Ctx<'_>, party: &Party, signing_policy: &Value, assent: &Value, bundles: &OriginBundles<'_>, eval: WardEval, journal: Option<&mut FencedJournal>) -> RResult<Option<OriginStatus>> {
    let p = sl_core::payload_of(assent);
    if let Some(pin) = &party.name_pin {
        check_party_name(p, &pin.name, &party.party_id)?;
    }
    let Some(sigs) = assent.get("signatures") else {
        // SPEC-GAP CONT-G6
        return refuse(codes::CONTRACT_ASSENT_INVALID, format!("autonomous party {} must assent with signatures (not guardian_approvals)", party.party_id));
    };
    // SPEC-GAP CONT-G3
    if !sigs.get("policy").is_some_and(|sp| jcs_eq(sp, signing_policy)) {
        return refuse(codes::CONTRACT_ASSENT_INVALID, format!("assent signatures.policy != party {} signing_policy", party.party_id));
    }
    match &party.name_pin {
        None => Ok(None),
        Some(pin) => verify_named_party(ctx, pin, signing_policy, bundles, eval, journal),
    }
}

/// SPEC-05 §2.1 item 1 / §2.2 item 1: an autonomous party's `name_pin` resolved at `h_anchor`
/// (or tip), origin detection, `link.grant == signing_policy`, and the `0x0b` compromise check
/// for `grant` at the same height.
pub fn verify_named_party(ctx: &Ctx<'_>, pin: &NamePin, signing_policy: &Value, bundles: &OriginBundles<'_>, eval: WardEval, journal: Option<&mut FencedJournal>) -> RResult<Option<OriginStatus>> {
    let mut journal = journal;
    let ropts = ResolveOptions {
        at_height: eval.anchor_height,
        expected_registration: Some(pin.registration.clone()),
        expected_owner_policy: Some(pin.owner_policy.clone()),
        max_history_steps: Some(ctx.chain().max_history_steps),
        defer_rebind_frames: bundles.any(),
        ..Default::default()
    };
    let resolved = resolve_name(ctx.view, ctx.chain(), &pin.name, &ropts)?;
    let origin = check_autonomous_origin(ctx, pin, &resolved, bundles, eval, journal.as_deref_mut())?;
    // SPEC-GAP CONT-G7
    let role = resolve_role_policy(ctx.view, &resolved, "grant", &RoleOptions { presented_role_policy: Some(signing_policy.clone()), ..Default::default() }, None, false)
        .map_err(|r| Refusal::new(codes::CONTRACT_ASSENT_INVALID, format!("party signing_policy vs {} link.grant: {r}", pin.name)))?;
    if !jcs_eq(&role.policy, signing_policy) {
        return refuse(codes::CONTRACT_ASSENT_INVALID, format!("party signing_policy != {} link.grant", pin.name));
    }
    let lineage = ctx.view.lineage_by_registration(&pin.name, &resolved.registration).ok_or_else(|| Refusal::new(codes::NAME_NOT_FOUND, format!("{}: lineage vanished", pin.name)))?;
    let eval_h = eval.anchor_height.unwrap_or(resolved.eval_height);
    check_compromise(ctx.view, &ctx.chain().pinned_genesis, &pin.name, lineage, "grant", &role.policy, eval_h, journal, false)?;
    Ok(origin)
}
