//! SPEC-06 §4: the deterministic 12-step invocation admission pipeline and Phase-1
//! `admit_and_reserve` (`SL-GRNT-012`, `SL-GRNT-007` item 1).

use crate::action::ActionProfile;
use crate::backing::{self, BackingOutcome, BackingRequest};
use crate::bundle::Bundle;
use crate::chain::{check_root_shape, locate_chain, wire_check_presented, GrantChain};
use crate::config::{ExecOptions, ExecutorConfig};
use crate::grant::Grant;
use crate::quota::{self, QuotaLine};
use crate::revocation::SingleUseCtx;
use sl_chain::ChainView;
use sl_core::{codes, Value};
use sl_crypto::{Policy, Presence, SetOpts};
use sl_journal::{refuse, FencedJournal, RResult, Refusal, ReservationStatus};

/// The invocation object type.
pub const INVOCATION_TYPE: &str = "seallink-invocation/1";

/// Fault injection between the final continuity check and the reservation append
/// (`invocation` runner `write_race`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteFault {
    /// Another replica fences the shared witness (`JOURNAL_FENCED`).
    Fence,
    /// The witness head drifts (another writer advances it) (`JOURNAL_LOST`).
    Drift,
    /// An unregistered host error is raised inside `append` (mapped fail-closed).
    HostError,
}

/// One invocation request: the signed invocation plus its untrusted transport companions.
#[derive(Clone, Copy, Debug, Default)]
pub struct InvocationRequest<'a> {
    /// `seallink-invocation/1` envelope.
    pub invocation: Option<&'a Value>,
    /// Presentation bundle.
    pub bundle: Option<&'a Value>,
    /// Delivered `use_txid` for a single-use grant (`None` = derive from the observed spend).
    pub use_txid: Option<&'a str>,
    /// Executor-loaded server-side message metadata (`mail/read`).
    pub actual_message_meta: Option<&'a Value>,
    /// Raw message bytes travelling with an `agent/guardian-message`.
    pub raw_message: Option<&'a [u8]>,
    /// Test-only fault injection.
    pub fault: Option<WriteFault>,
}

/// A durable Phase-1 reservation.
#[derive(Clone, Debug, PartialEq)]
pub struct Reservation {
    pub invocation_id: String,
    pub grant_id: String,
    pub action: String,
    pub nonce: String,
    pub expires_at: u64,
    pub recorded_at: u64,
    pub lines: Vec<QuotaLine>,
    /// `use_txid` of a single-use backing grant.
    pub use_txid: Option<String>,
    /// The verified authority path.
    pub chain: GrantChain,
    /// Journal position of the `reservation` entry.
    pub pos: u64,
}

/// Outcome of a successful `admit_and_reserve`.
#[derive(Clone, Debug, PartialEq)]
pub enum Admission {
    /// Fresh admission: the atomic `reservation` entry was appended.
    Reserved(Box<Reservation>),
    /// Idempotent replay of a settled invocation: the stored signed receipt (zero writes).
    Cached(Value),
    /// An unsettled or `uncertain` reservation exists: `outcome = "uncertain"` (zero writes).
    Uncertain,
}

/// Effective `presence` required by a `recipient` / `recipient_rule` (`omitted` = none).
pub fn presence_of(v: Option<&str>) -> Presence {
    v.and_then(Presence::from_name).unwrap_or_default()
}

/// The `DeviceThresholdPolicy` (and required presence) a `key` / `group` recipient authorizes.
pub fn recipient_policy(leaf: &Grant) -> RResult<(Policy, Presence)> {
    let r = leaf.recipient().ok_or_else(|| Refusal::new(codes::WIRE_SIGNATURE, "leaf grant without recipient"))?;
    match r.str_of("mode") {
        Some("key") => Ok((Policy::single_key(r.str_of("alg"), r.str_of("key").unwrap_or_default(), r.str_of("rp_id")), presence_of(r.str_of("presence")))),
        Some("group") => {
            let p = sl_crypto::policy_from_value(r.get("threshold").unwrap_or(&Value::Null)).map_err(Refusal::from)?;
            Ok((p, presence_of(r.str_of("presence"))))
        }
        m => refuse(codes::WIRE_SIGNATURE, format!("recipient mode {m:?} has no direct key policy")),
    }
}

/// Verify a `DeviceSignatureSet` envelope under an authoritative expected policy with required
/// presence (`WIRE_SIGNATURE` on policy mismatch, failed signature or unmet `UP`/`UV`).
pub fn verify_signer(env: &Value, expected: &Policy, presence: Presence, opts: &ExecOptions) -> RResult<()> {
    let so = SetOpts { fido2_enabled: opts.fido2_enabled(), required_presence: presence, allowed_origins: opts.allowed_fido2_origins.clone(), ..Default::default() };
    sl_crypto::verify_envelope(env, Some(expected), &so).map(|_| ()).map_err(|c| Refusal::new(c.as_str(), "request signer does not match the authoritative recipient policy"))
}

/// Step 3c replay / crash-recovery check: a settled `invocation_id` returns its stored receipt
/// (`INVOKE_REPLAY` if the blob is missing or corrupted); an unsettled or `uncertain`
/// reservation returns `uncertain`; a `nonce` already consumed by a different `invocation_id`
/// refuses `INVOKE_REPLAY`.
pub fn replay_check(journal: &FencedJournal, invocation_id: &str, nonce: &str) -> RResult<Option<Admission>> {
    if let Some(rec) = journal.reservation(invocation_id) {
        return match rec.status {
            ReservationStatus::Settled(_) => match journal.cached_receipt(invocation_id) {
                Some(Ok(env)) => Ok(Some(Admission::Cached(env.clone()))),
                _ => refuse(codes::INVOKE_REPLAY, "terminal settlement exists but the receipt blob is missing or corrupted"),
            },
            ReservationStatus::Pending | ReservationStatus::Uncertain => Ok(Some(Admission::Uncertain)),
        };
    }
    if let Some(c) = journal.cached_receipt(invocation_id) {
        return match c {
            Ok(env) => Ok(Some(Admission::Cached(env.clone()))),
            Err(()) => refuse(codes::INVOKE_REPLAY, "settlement exists but the receipt blob is missing or corrupted"),
        };
    }
    if let Some(owner) = journal.nonce_owner(nonce) {
        if owner != invocation_id {
            return refuse(codes::INVOKE_REPLAY, "nonce already used by a different invocation");
        }
    }
    Ok(None)
}

/// Step 4 with the object pins of Step 4b: bracket (`CHAIN_OBSERVATION_VOID`), binding profile
/// and chain / genesis pin of the chain view **and of every presented signed object**
/// (`CHAIN_MISMATCH`), node health (`CHAIN_UNHEALTHY`), peers (`CHAIN_UNHEALTHY` /
/// `CHAIN_NODE_DISAGREEMENT`), clock (`CHAIN_CLOCK_ERROR`), freshness (`CHAIN_TIP_STALE`).
/// Returns the decision clock `now`.
// SPEC-GAP EXEC-G12
pub fn observe(view: &ChainView, opts: &ExecOptions, risk_class: u64, objects: &[&Value]) -> RResult<u64> {
    sl_chain::check_bracket(view, &opts.chain)?;
    let profile = sl_chain::check_binding(view, &opts.chain)?;
    for o in objects {
        let p = sl_core::payload_of(o);
        if p.str_of("network") != Some(opts.chain.pinned_network.as_str()) || p.str_of("genesis") != Some(opts.chain.pinned_genesis.as_str()) {
            return refuse(codes::CHAIN_MISMATCH, format!("{:?} bound to ({:?}, {:?}) != pinned chain", p.str_of("type"), p.str_of("network"), p.str_of("genesis")));
        }
    }
    sl_chain::check_node_health(view, &opts.chain)?;
    sl_chain::check_peers(view)?;
    let (now, ht, first) = sl_chain::check_clock(view, &opts.chain, &profile, view.now, view.tip_header_time, view.tip_first_sight)?;
    sl_chain::check_freshness(now, ht, first, risk_class)?;
    Ok(now)
}

/// Step 5: `(network, genesis)` partition (`CHAIN_MISMATCH`) and continuity
/// (`JOURNAL_LOST` / `JOURNAL_FENCED`).
// SPEC-GAP EXEC-G13
pub fn check_journal(journal: &mut FencedJournal, opts: &ExecOptions) -> RResult<()> {
    journal.check_partition(&opts.chain.pinned_network, &opts.chain.pinned_genesis)?;
    journal.check_continuity()?;
    Ok(())
}

/// Inject a [`WriteFault`] into the journal's shared witness.
pub fn inject_fault(journal: &mut FencedJournal, f: WriteFault) -> RResult<()> {
    match f {
        WriteFault::Fence => {
            journal.witness().fence();
            Ok(())
        }
        WriteFault::Drift => {
            if let Some(h) = journal.witness().read() {
                let from = h.commitment.unwrap_or([0; 32]);
                let to = sl_core::sha256(&from);
                journal.witness().advance(&h.journal_id, h.write_token, h.pos, &from, &to)?;
            }
            Ok(())
        }
        // SPEC-GAP EXEC-G14
        WriteFault::HostError => refuse(codes::WIRE_SIZE, "unregistered host error during journal append (mapped fail-closed)"),
    }
}

/// `admit_and_reserve` / `verify_invocation`: the full SPEC-06 §4 pipeline (Steps 1–12) ending
/// in ONE atomic `reservation` entry, or an idempotent replay outcome.
pub fn admit_and_reserve(view: &ChainView, exec: &ExecutorConfig, opts: &ExecOptions, journal: &mut FencedJournal, req: &InvocationRequest<'_>) -> RResult<Admission> {
    let null = Value::Null;
    let inv = req.invocation.unwrap_or(&null);
    // Step 1.
    sl_wire::verify_wire_value(inv, &opts.wire_typed(INVOCATION_TYPE)).map_err(|e| Refusal::from(e).context("step 1 invocation"))?;
    let p = sl_core::payload_of(inv);
    let invocation_id = sl_core::to_hex(&sl_core::object_id(inv));
    let content_addr = sl_core::content_addr(inv);
    let nonce = p.str_of("nonce").unwrap_or_default().to_string();
    let action = p.str_of("action").unwrap_or_default().to_string();
    let target = p.str_of("target").unwrap_or_default().to_string();
    let args = p.get("arguments").cloned().unwrap_or(Value::Null);
    let (iat, exp) = (p.u64_of("iat").unwrap_or(u64::MAX), p.u64_of("exp").unwrap_or(0));
    // Step 2.
    let now0 = view.now.unwrap_or(0);
    if !(iat <= now0 && now0 < exp) {
        return refuse(codes::INVOKE_TIME_INVALID, format!("now {now0} outside [iat {iat}, exp {exp})"));
    }
    let ex = p.get("executor");
    if !exec.is(ex.and_then(|e| e.str_of("name")), ex.and_then(|e| e.str_of("key"))) {
        return refuse(codes::GRANT_EXECUTOR_MISMATCH, "invocation.executor != this executor");
    }
    // Step 3a.
    let bundle = Bundle::new(req.bundle.unwrap_or(&null));
    wire_check_presented(&bundle, opts)?;
    let chain = locate_chain(&bundle, p.arr_of("proof_path"), opts)?;
    check_root_shape(&chain)?;
    // Step 3b / 3c.
    let leaf = chain.leaf().clone();
    let early = matches!(leaf.recipient_mode(), Some("key" | "group"));
    if early {
        let (pol, pres) = recipient_policy(&leaf)?;
        verify_signer(inv, &pol, pres, opts)?;
        if let Some(a) = replay_check(journal, &invocation_id, &nonce)? {
            return Ok(a);
        }
    }
    // Step 4.
    let profile = ActionProfile::resolve(&action, Some(exec));
    let risk = profile.as_ref().map(ActionProfile::risk_class).unwrap_or(1);
    let mut objs: Vec<&Value> = vec![inv];
    objs.extend(chain.grants.iter().map(|g| &g.env));
    objs.extend([bundle.contract(), bundle.framework_contract()].into_iter().flatten());
    let now = observe(view, opts, risk, &objs)?;
    // Step 5.
    check_journal(journal, opts)?;
    // Steps 6–10.
    let breq = BackingRequest {
        action: Some(&action),
        profile: profile.as_ref(),
        now,
        single_use: Some(SingleUseCtx { invocation_id: &invocation_id, invocation_content_addr: content_addr, use_txid: req.use_txid }),
        signed_request: Some(inv),
        arguments: Some(&args),
        require_contract: profile.as_ref().is_some_and(|p| p.flag("requires_contract")),
        runtime_config: action == "agent/session" && args.str_of("op") == Some("start"),
        live_contract: false,
        skip_anchors: false,
    };
    let backed: BackingOutcome = backing::verify_backing_steps_6_to_10(view, opts, exec, &chain, &bundle, journal, &breq)?;
    // Step 11a.
    if !early {
        backing::authenticate_named_recipient(view, opts, &leaf, &bundle, inv, journal)?;
        if let Some(a) = replay_check(journal, &invocation_id, &nonce)? {
            return Ok(a);
        }
    }
    // Steps 11b–11e.
    let cap = backing::verify_action_and_constraints(view, exec, &chain, &backed, profile.as_ref(), &action, &target, &args, &bundle, req.actual_message_meta, req.raw_message, journal)?;
    // Step 12: pre-effect recheck.
    let decision_now = backing::pre_effect_recheck(view, opts, risk, &chain, &bundle, now)?;
    if decision_now >= exp {
        return refuse(codes::INVOKE_TIME_INVALID, format!("decision clock {decision_now} >= exp {exp}"));
    }
    backing::recheck_calendar(&chain, &bundle, decision_now)?;
    quota::check_required_quotas(profile.as_ref(), cap.arr_of("quotas"), &target)?;
    quota::check_quota_clock(journal, &quota::plan_clock_keys(&cap), decision_now)?;
    let tip = view.tip_height.unwrap_or(0);
    let lines = quota::plan_lines(&cap, &leaf, chain.root(), backed.row.as_ref(), &action, &args, tip, decision_now)?;
    quota::check_balances(journal, &lines, None)?;
    // Atomic reservation entry.
    let mut body = sl_core::Map::new();
    body.insert("invocation_id", Value::from(invocation_id.as_str()));
    body.insert("grant_id", Value::from(leaf.id.as_str()));
    body.insert("action", Value::from(action.as_str()));
    body.insert("nonce", Value::from(nonce.as_str()));
    body.insert("expires_at", Value::from(exp));
    body.insert("recorded_at", Value::from(decision_now));
    body.insert("reservations", Value::Array(lines.iter().map(QuotaLine::to_value).collect()));
    if leaf.is_single_use() {
        let u = backed.use_txid.clone().ok_or_else(|| Refusal::new(codes::SEAL_UNAVAILABLE, "single-use grant without attributed use_txid"))?;
        body.insert("single_use", Value::Bool(true));
        body.insert("use_txid", Value::from(u.as_str()));
    }
    if let Some(f) = req.fault {
        inject_fault(journal, f)?;
    }
    let ap = journal.append("reservation", Value::Object(body))?;
    Ok(Admission::Reserved(Box::new(Reservation {
        invocation_id,
        grant_id: leaf.id.clone(),
        action,
        nonce,
        expires_at: exp,
        recorded_at: decision_now,
        lines,
        use_txid: if leaf.is_single_use() { backed.use_txid.clone() } else { None },
        chain,
        pos: ap.pos,
    })))
}
