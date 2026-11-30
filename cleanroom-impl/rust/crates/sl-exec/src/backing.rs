//! Reusable **backing-grant chain verification** (SPEC-06 §4 Steps 6–11 and the Step 12
//! calendar recheck), shared by invocation admission ([`crate::invoke`]), bearer sessions
//! ([`crate::session`]) and SPEC-07 services (federation / migration).
//!
//! # Using it from another verifier
//!
//! ```ignore
//! use sl_exec::{backing, chain, Bundle, ExecOptions, ExecutorConfig};
//! let bundle = Bundle::new(bundle_value);
//! let ch = chain::locate_chain(&bundle, proof_path, &opts)?;          // Step 3a (WIRE_MEMBER, WIRE_*)
//! chain::check_root_shape(&ch)?;                                      // GRANT_NOT_DELEGABLE
//! let now = sl_exec::invoke::observe(&view, &opts, risk_class, &[&ch.root().env])?; // Step 4
//! let out = backing::verify_backing_chain(&view, &opts, &exec, &ch, &bundle, &mut journal,
//!     &backing::BackingRequest { action: Some("mail/read"), profile: None, now, single_use: None,
//!                                signed_request: None, arguments: None })?;   // Steps 6–10
//! // out.issuer / out.status / out.row / out.anchors / out.use_txid
//! ```
//!
//! [`verify_backing_chain`] runs, in the exact SPEC-06 §4 order and returning the first
//! failure: Step 6 durable closures, Step 7 issuer identity / origin / guardianship, Step 8
//! contract & framework, Step 9 depth-2 re-delegation, Step 10 windows, `window_only`, issuance
//! anchors and seals, and executor binding. It writes durable closures (`SEAL_SPENT`,
//! `NAME_ROLE_CHANGED`, `CRED_ISSUER_CLOSED`, `GRANT_ROW_STOPPED`) into the journal before
//! refusing, exactly as the invocation pipeline does. Single-use grants need a
//! [`SingleUseCtx`]; without one they refuse `SEAL_UNAVAILABLE` (callers that forbid single-use,
//! e.g. sessions, check that first).

use crate::action::ActionProfile;
use crate::binding::{check_target_authority, resolve_pin, verify_executor_binding, WardFacts};
use crate::bundle::Bundle;
use crate::chain::{check_delegation_rights, GrantChain};
use crate::closures::{check_durable_closures, ClosureScope};
use crate::config::{ExecOptions, ExecutorConfig};
use crate::delegation::{self, presence_rank, RowBinding};
use crate::deps::{self, IssuerStatus};
use crate::grant::Grant;
use crate::invoke::{presence_of, verify_signer};
use crate::issuer::{resolve_root_issuer, verify_autonomous_role, RootIssuer};
use crate::revocation::{self, IssuanceAnchor, SingleUseCtx};
use sl_chain::ChainView;
use sl_core::{codes, Value};
use sl_crypto::Policy;
use sl_journal::{refuse, FencedJournal, RResult, Refusal};

/// What is being authorized through the backing chain.
#[derive(Clone, Copy, Debug, Default)]
pub struct BackingRequest<'a> {
    /// Action being authorized (contract requirement, executor-ref and event-class rules).
    pub action: Option<&'a str>,
    /// Its resolved profile (`None` = unknown action).
    pub profile: Option<&'a ActionProfile>,
    /// Decision clock `now` of the observation.
    pub now: u64,
    /// Single-use context (invocations only).
    pub single_use: Option<SingleUseCtx<'a>>,
    /// The signed request envelope (invocation / session-open), for diagnostics.
    pub signed_request: Option<&'a Value>,
    /// Request `arguments` (runtime configuration checks).
    pub arguments: Option<&'a Value>,
    /// Step 8: the authorized action(s) require a contract-bound grant (`GRANT_CONTRACT_REQUIRED`).
    pub require_contract: bool,
    /// Step 8 runtime `config_sha256` check (the executor launches a configured agent).
    pub runtime_config: bool,
    /// Bearer-use live contract re-verification instead of the full Step 8 (no assents).
    pub live_contract: bool,
    /// Skip Step 10c issuance-anchor re-verification (the anchors of the authority path are not
    /// known, e.g. a bearer session whose `proof_path` was not persisted at open).
    pub skip_anchors: bool,
}

/// Everything Steps 6–10 established.
#[derive(Clone, Debug)]
pub struct BackingOutcome {
    /// Verified root issuer.
    pub issuer: RootIssuer,
    /// Autonomous or ward (verified guardian quorum).
    pub status: IssuerStatus,
    /// Parent row of a depth-2 child.
    pub row: Option<RowBinding>,
    /// Verified issuance anchors (one per seal-revocable grant, root first).
    pub anchors: Vec<IssuanceAnchor>,
    /// Attributed `use_txid` of a single-use grant.
    pub use_txid: Option<String>,
}

/// Steps 6–10 (see the module docs).
#[allow(clippy::too_many_arguments)]
pub fn verify_backing_chain(view: &ChainView, opts: &ExecOptions, exec: &ExecutorConfig, chain: &GrantChain, bundle: &Bundle, journal: &mut FencedJournal, req: &BackingRequest<'_>) -> RResult<BackingOutcome> {
    verify_backing_steps_6_to_10(view, opts, exec, chain, bundle, journal, req)
}

/// Steps 6–10 (alias kept for the invocation pipeline).
#[allow(clippy::too_many_arguments)]
pub fn verify_backing_steps_6_to_10(view: &ChainView, opts: &ExecOptions, exec: &ExecutorConfig, chain: &GrantChain, bundle: &Bundle, journal: &mut FencedJournal, req: &BackingRequest<'_>) -> RResult<BackingOutcome> {
    let tip = view.tip_height.unwrap_or(0);
    let root = chain.root();
    // Step 6.
    let rb_h = root.recent_block().and_then(|h| view.block_height(h));
    let scope = ClosureScope::for_chain(chain, bundle.contract(), bundle.framework_contract(), rb_h, tip);
    check_durable_closures(journal, chain, &scope).map_err(|r| r.context("step 6"))?;
    // Step 7.
    // SPEC-GAP EXEC-G19: for an origin-certified issuer, origin status (7b) decides whether it
    // is autonomous before the autonomous `link.grant` checks of 7a run.
    let mut issuer = resolve_root_issuer(view, opts, root).map_err(|r| r.context("step 7a"))?;
    let event_class = req.profile.and_then(ActionProfile::guardian_event_class);
    let status = if issuer.origin_certified() {
        let st = deps::issuer_origin_status(view, opts, exec, chain, &issuer, bundle, event_class, journal).map_err(|r| r.context("step 7b"))?;
        if st == IssuerStatus::Autonomous {
            verify_autonomous_role(view, opts, root, &mut issuer, journal).map_err(|r| r.context("step 7a"))?;
        }
        st
    } else {
        verify_autonomous_role(view, opts, root, &mut issuer, journal).map_err(|r| r.context("step 7a"))?;
        deps::issuer_origin_status(view, opts, exec, chain, &issuer, bundle, event_class, journal).map_err(|r| r.context("step 7b"))?
    };
    // Step 8.
    if req.require_contract && chain.leaf().contract_id().is_none() {
        return refuse(codes::GRANT_CONTRACT_REQUIRED, "action requires a contract-bound grant");
    }
    if chain.grants.iter().any(|g| g.contract_id().is_some()) {
        if req.live_contract {
            deps::verify_contract_live(view, opts, exec, chain, bundle, req, journal).map_err(|r| r.context("step 8"))?;
        } else {
            deps::verify_contract_binding(view, opts, exec, chain, bundle, req, journal).map_err(|r| r.context("step 8"))?;
        }
    }
    // Step 9.
    let row = verify_delegation(view, opts, chain, bundle, journal).map_err(|r| r.context("step 9"))?;
    // Step 10a / 10b.
    for (g, e) in chain.grants.iter().zip(&chain.entries) {
        let ah = revocation::anchor_height_hint(view, e);
        revocation::check_window(view, opts, g, req.now, Some(&issuer.resolved), ah).map_err(|r| r.context("step 10a"))?;
    }
    for g in &chain.grants {
        revocation::check_window_only(opts, g, req.profile).map_err(|r| r.context("step 10b"))?;
    }
    // Step 10c.
    let mut anchors = Vec::new();
    let mut use_txid = None;
    for (i, (g, e)) in chain.grants.iter().zip(&chain.entries).enumerate() {
        if g.revocation_mode() != Some("seal") {
            continue;
        }
        let r = if i == 1 { row.as_ref() } else { None };
        if !req.skip_anchors {
                anchors.push(revocation::verify_issuance_anchor(view, opts, g, e, r).map_err(|r| r.context(format!("step 10c anchor[{i}]")))?);
        }
        if let Some(u) = revocation::evaluate_grant_seal(view, opts, g, journal, req.single_use).map_err(|r| r.context(format!("step 10c seal[{i}]")))? {
            use_txid = Some(u);
        }
    }
    // Step 10d.
    verify_executor_binding(view, opts, exec, chain, &issuer, bundle, journal).map_err(|r| r.context("step 10d"))?;
    Ok(BackingOutcome { issuer, status, row, anchors, use_txid })
}

/// Step 9 in strict order (see [`crate::delegation`]). Returns the child's row.
pub fn verify_delegation(view: &ChainView, opts: &ExecOptions, chain: &GrantChain, bundle: &Bundle, journal: &mut FencedJournal) -> RResult<Option<RowBinding>> {
    check_delegation_rights(chain)?;
    let Some(child) = chain.child() else { return Ok(None) };
    let root = chain.root();
    delegation::check_pool_budget(root)?;
    delegation::check_row_disjointness(root)?;
    let (_, ord) = child.parent().ok_or_else(|| Refusal::new(codes::GRANT_NOT_DELEGABLE, "child without parent"))?;
    let row = delegation::locate_row(root, ord)?;
    delegation::check_row_coin(view, root, &row)?;
    delegation::check_child_anchor_spends(view, child, chain.entries[1].issuance_txid.as_deref(), &row)?;
    delegation::check_stop_coin(view, opts, &row, journal)?;
    if row.notary_mode == "required_act" {
        deps::verify_child_notary_act(view, opts, root, child, &row, bundle, journal)?;
    }
    delegation::check_child_signer(root, child)?;
    if delegation::check_child_narrowing(root, child, &row)? {
        deps::verify_member_class(view, opts, child, &row, bundle, journal)?;
    }
    Ok(Some(row))
}

/// Step 11a for `recipient.mode = "name"`: resolve the recipient name pinned to
/// `(registration, owner_policy)` with writer-verified history (`NAME_NOT_FOUND` /
/// `NAME_EXPIRED` / `NAME_OWNER_MISMATCH` / ...), require `recipient_auth_proof`
/// (`WIRE_SIGNATURE`), verify it against the confirmed `sets.auth` (`MANIFEST_*` /
/// `AUTH_KEY_UNPINNED` / `SEAL_SPENT` / `SEAL_UNAVAILABLE`), then require the request's
/// `signatures.policy` to equal the enrolled key and its presence to satisfy
/// `max(entry.presence, recipient.min_presence)` with asserted `UP`/`UV` (`WIRE_SIGNATURE`).
pub fn authenticate_named_recipient(view: &ChainView, opts: &ExecOptions, leaf: &Grant, bundle: &Bundle, signed: &Value, journal: &mut FencedJournal) -> RResult<Value> {
    let rec = leaf.recipient().cloned().unwrap_or(Value::Null);
    if rec.str_of("mode") != Some("name") {
        return refuse(codes::WIRE_SIGNATURE, "not a named recipient");
    }
    let resolved = resolve_pin(view, opts, &rec).map_err(|r| r.context("step 11a recipient"))?;
    if !bundle.get("recipient_auth_proof").is_some_and(Value::is_object) {
        return refuse(codes::WIRE_SIGNATURE, "named recipient without recipient_auth_proof");
    }
    let entry = deps::verify_recipient_auth_entry(view, opts, &resolved, bundle, journal)?;
    let pol = Policy::single_key(entry.str_of("alg"), entry.str_of("key").unwrap_or_default(), entry.str_of("rp_id"));
    let min = rec.str_of("min_presence");
    if presence_rank(entry.str_of("presence")) < presence_rank(min) {
        return refuse(codes::WIRE_SIGNATURE, "enrolled auth key presence below recipient.min_presence");
    }
    let req = presence_of(entry.str_of("presence")).max(presence_of(min));
    verify_signer(signed, &pol, req, opts)?;
    Ok(entry)
}

/// Step 11b–11e. Returns the matched capability of the leaf grant.
///
/// * 11b: action registered (or locally configured), supported by this executor, present in the
///   leaf grant's capabilities (`INVOKE_ACTION_DENIED`);
/// * 11c: mechanical effect text ban on every grant of the chain (`GRANT_TEXT_FORBIDDEN`);
/// * 11d: target authority ([`check_target_authority`]);
/// * 11e: a capability with exactly this `(action, target)` whose `where` predicates match the
///   signed `arguments`, plus server-side profile checks — `mail/read` `actual_message_meta`
///   and `agent/guardian-message` pinned origin, ward name and raw message hash
///   (`INVOKE_CONSTRAINT_FAILED`), roster revision (`GUARDIAN_QUORUM_UNMET`).
#[allow(clippy::too_many_arguments)]
pub fn verify_action_and_constraints(
    view: &ChainView,
    exec: &ExecutorConfig,
    chain: &GrantChain,
    backed: &BackingOutcome,
    profile: Option<&ActionProfile>,
    action: &str,
    target: &str,
    args: &Value,
    bundle: &Bundle,
    meta: Option<&Value>,
    raw_message: Option<&[u8]>,
    journal: &mut FencedJournal,
) -> RResult<Value> {
    let leaf = chain.leaf();
    let denied = |m: String| refuse(codes::INVOKE_ACTION_DENIED, m);
    let Some(profile) = profile else { return denied(format!("action {action:?} neither registered nor locally configured")) };
    if !exec.supports(action) {
        return denied(format!("executor does not support {action:?}"));
    }
    if !leaf.capabilities().iter().any(|c| c.str_of("action") == Some(action)) {
        return denied(format!("{action:?} not present in grant.capabilities"));
    }
    if profile.mechanical() && chain.grants.iter().any(Grant::has_terms_text) {
        return refuse(codes::GRANT_TEXT_FORBIDDEN, "mechanical effect executor refuses grants carrying terms_text");
    }
    let ward = match &backed.status {
        IssuerStatus::Ward { origin_id, .. } => WardFacts { is_ward: true, origin_id: Some(origin_id.clone()) },
        IssuerStatus::Autonomous => WardFacts::default(),
    };
    check_target_authority(view, exec, profile, target, chain.root(), &backed.issuer, &ward, bundle, journal).map_err(|r| r.context("step 11d"))?;
    match_capability(exec, leaf, &backed.status, action, target, args, meta, raw_message)
}

fn cfail<T>(m: impl Into<String>) -> RResult<T> {
    refuse(codes::INVOKE_CONSTRAINT_FAILED, m)
}

/// Step 11e (see [`verify_action_and_constraints`]).
#[allow(clippy::too_many_arguments)]
pub fn match_capability(exec: &ExecutorConfig, leaf: &Grant, status: &IssuerStatus, action: &str, target: &str, args: &Value, meta: Option<&Value>, raw_message: Option<&[u8]>) -> RResult<Value> {
    let candidates: Vec<&Value> = leaf.capabilities().iter().filter(|c| c.str_of("action") == Some(action) && c.str_of("target") == Some(target)).collect();
    if candidates.is_empty() {
        return cfail(format!("no capability for ({action}, {target})"));
    }
    if !args.is_object() {
        return cfail("arguments is not an object");
    }
    if action == "agent/guardian-message" {
        check_guardian_message(exec, status, args, raw_message)?;
    }
    let mut last = String::from("no capability matched");
    for c in candidates {
        let w = c.get("where");
        // SPEC-GAP EXEC-G20: mail/read `folder` / `sender_domain` / `max_bytes` constrain the
        // server-observed message: a supplied argument is still checked, an omitted one is
        // satisfied only by `actual_message_meta`.
        let arg_where = if action == "mail/read" { w.map(|w| strip_mail_server_keys(w, args)) } else { w.cloned() };
        match sl_wire::where_first_failure(arg_where.as_ref(), args) {
            Ok(None) => {}
            Ok(Some(k)) => {
                last = format!("where.{k} not satisfied by arguments");
                continue;
            }
            Err(e) => {
                last = e.to_string();
                continue;
            }
        }
        if action == "mail/read" {
            if let Err(r) = check_mail_meta(w, meta) {
                last = r.detail;
                continue;
            }
        }
        return Ok(c.clone());
    }
    cfail(last)
}

/// `where` without the `mail/read` server-side keys whose argument is omitted.
fn strip_mail_server_keys(w: &Value, args: &Value) -> Value {
    match w.as_object() {
        Some(m) => {
            let mut o = m.clone();
            for k in MAIL_SERVER_KEYS {
                if !args.has(k.0) {
                    o.remove(k.0);
                }
            }
            Value::Object(o)
        }
        None => w.clone(),
    }
}

/// `mail/read` server-side `where` keys and the `actual_message_meta` member each constrains.
pub const MAIL_SERVER_KEYS: [(&str, &str); 3] = [("folder", "folder"), ("sender_domain", "sender_domain"), ("max_bytes", "size_bytes")];

/// `mail/read` server-side metadata (PROFILE-mail §4.1): when `where` constrains `folder`,
/// `sender_domain` or `max_bytes`, `actual_message_meta` must be present and its `folder`,
/// `sender_domain` and `size_bytes` satisfy the predicates (`INVOKE_CONSTRAINT_FAILED`).
pub fn check_mail_meta(where_: Option<&Value>, meta: Option<&Value>) -> RResult<()> {
    let Some(w) = where_.and_then(Value::as_object) else { return Ok(()) };
    let keys = MAIL_SERVER_KEYS;
    if !keys.iter().any(|(k, _)| w.contains_key(k)) {
        return Ok(());
    }
    let Some(m) = meta.filter(|m| m.is_object()) else {
        return cfail("mail/read constrained by folder/sender_domain/max_bytes without actual_message_meta");
    };
    for (k, mk) in keys {
        if let Some(p) = w.get(k) {
            let ok = sl_wire::predicate_matches(p, m.get(mk)).unwrap_or(false);
            if !ok {
                return cfail(format!("actual_message_meta.{mk} violates where.{k}"));
            }
        }
    }
    Ok(())
}

/// `agent/guardian-message` (PROFILE-agent §5 item 3).
pub fn check_guardian_message(exec: &ExecutorConfig, status: &IssuerStatus, args: &Value, raw: Option<&[u8]>) -> RResult<()> {
    if args.str_of("origin_id") != exec.pinned_ward_origin_id.as_deref() {
        return cfail("arguments.origin_id != pinned_ward_origin_id");
    }
    if let IssuerStatus::Ward { ward_name, revision, .. } = status {
        if args.str_of("subject_ward_name") != Some(ward_name.as_str()) {
            return cfail("arguments.subject_ward_name != ward name");
        }
        if args.u64_of("revision") != Some(*revision) {
            return refuse(codes::GUARDIAN_QUORUM_UNMET, "arguments.revision != verified roster revision");
        }
    }
    let Some(raw) = raw else { return cfail("raw_message_bytes not supplied") };
    if Some(sl_core::to_hex(&sl_core::sha256(raw)).as_str()) != args.str_of("message_sha256") {
        return cfail("SHA256(raw_message_bytes) != arguments.message_sha256");
    }
    Ok(())
}

/// Step 12 closed-bracket `pre_effect_recheck`: when the observation carries a closing
/// `rebracket_tip`, re-verify bracket, binding, health, peers, clock and freshness on the
/// unified decision clock (`CHAIN_*`); returns the decision clock.
// SPEC-GAP EXEC-G15
pub fn pre_effect_recheck(view: &ChainView, opts: &ExecOptions, risk_class: u64, _chain: &GrantChain, _bundle: &Bundle, now: u64) -> RResult<u64> {
    if view.rebracket_tip.is_none() {
        return Ok(now);
    }
    let o = sl_chain::check_rebracket(view, &opts.chain, risk_class)?;
    Ok(o.now)
}

/// Step 12 calendar recheck: `decision_now >= not_after_unix` of the leaf grant, the root grant,
/// the bound contract and its framework refuses `GRANT_WINDOW_CLOSED`.
pub fn recheck_calendar(chain: &GrantChain, bundle: &Bundle, decision_now: u64) -> RResult<()> {
    let mut cutoffs: Vec<(&str, u64)> = Vec::new();
    if let Some(u) = chain.leaf().not_after_unix() {
        cutoffs.push(("leaf grant", u));
    }
    if let Some(u) = chain.root().not_after_unix() {
        cutoffs.push(("root grant", u));
    }
    if chain.grants.iter().any(|g| g.contract_id().is_some()) {
        for (k, d) in [("contract", bundle.contract()), ("framework", bundle.framework_contract())] {
            if let Some(u) = d.and_then(|d| sl_core::payload_of(d).get("window")).and_then(|w| w.u64_of("not_after_unix")) {
                cutoffs.push((k, u));
            }
        }
    }
    for (k, u) in cutoffs {
        if decision_now >= u {
            return refuse(codes::GRANT_WINDOW_CLOSED, format!("decision clock {decision_now} >= {k} not_after_unix {u}"));
        }
    }
    Ok(())
}
