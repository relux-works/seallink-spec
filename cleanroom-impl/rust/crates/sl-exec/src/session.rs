//! SPEC-06 §5: optional module `bearer-sessions` (`SL-GRNT-013`): `seallink-session-open/1`
//! (`open` / `extend` / `close`) and per-use bearer verification with durable `session-use`
//! debits.

use crate::action::ActionProfile;
use crate::backing::{self, BackingOutcome, BackingRequest};
use crate::binding::{check_target_authority, WardFacts};
use crate::bundle::Bundle;
use crate::chain::{check_root_shape, locate_chain, wire_check_presented, GrantChain, PathEntry};
use crate::config::{ExecOptions, ExecutorConfig};
use crate::delegation::quota_tuple;
use crate::deps::IssuerStatus;
use crate::grant::Grant;
use crate::invoke::{observe, recipient_policy, verify_signer};
use crate::quota::{self, QuotaLine};
use sl_chain::ChainView;
use sl_core::{codes, Value};
use sl_journal::{refuse, FencedJournal, RResult, Refusal};

/// The module tag.
pub const MODULE: &str = "bearer-sessions";
/// The session-open object type.
pub const SESSION_OPEN_TYPE: &str = "seallink-session-open/1";
/// Maximum session lifetime (`exp <= now + 3600`).
pub const MAX_SESSION_SECS: u64 = 3600;

fn invalid<T>(m: impl Into<String>) -> RResult<T> {
    refuse(codes::SESSION_INVALID, m)
}

/// `true` iff `t` is strictly 64 lowercase hex ASCII characters.
pub fn is_token(t: &str) -> bool {
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A fresh 32-byte CSPRNG bearer token, 64 lowercase hex.
pub fn mint_token() -> RResult<String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| Refusal::new(codes::SESSION_INVALID, format!("CSPRNG unavailable: {e}")))?;
    Ok(sl_core::to_hex(&b))
}

/// `SHA256(UTF8(token))` hex.
pub fn token_sha256(token: &str) -> String {
    sl_core::to_hex(&sl_core::sha256(token.as_bytes()))
}

/// Constant-time byte equality.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A `seallink-session-open/1` request.
#[derive(Clone, Copy, Debug, Default)]
pub struct SessionOpenRequest<'a> {
    pub session_open: Option<&'a Value>,
    pub bundle: Option<&'a Value>,
    /// Deterministic bearer token to issue instead of a CSPRNG token (conformance harness).
    pub bearer_token: Option<&'a str>,
}

/// Outcome of a successful session-open request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionOutcome {
    /// `open`: the bearer token is returned exactly once.
    Opened { session_id: String, bearer_token: String },
    Extended { session_id: String },
    Closed { session_id: String },
}

/// Risk class of a session: the strictest (lowest) class among its capabilities' actions.
// SPEC-GAP EXEC-G23
fn session_risk(chain: &GrantChain, exec: &ExecutorConfig) -> u64 {
    chain.leaf().capabilities().iter().filter_map(|c| c.str_of("action")).map(|a| crate::action::risk_class_of(a, Some(exec))).min().unwrap_or(1)
}

/// Active `not_after_unix` cutoffs of the leaf grant, root grant, contract and framework.
fn active_unix_cutoffs(chain: &GrantChain, bundle: &Bundle) -> Vec<u64> {
    let mut v: Vec<u64> = chain.grants.iter().filter_map(Grant::not_after_unix).collect();
    if chain.grants.iter().any(|g| g.contract_id().is_some()) {
        for d in [bundle.contract(), bundle.framework_contract()].into_iter().flatten() {
            if let Some(u) = sl_core::payload_of(d).get("window").and_then(|w| w.u64_of("not_after_unix")) {
                v.push(u);
            }
        }
    }
    v
}

/// Every `required_quotas` entry of every capability action of the backing grant is present on
/// that capability and on `session.quotas` with exact `resource == target` (`QUOTA_EXCEEDED`).
fn check_session_required_quotas(chain: &GrantChain, exec: &ExecutorConfig, session_quotas: &[Value]) -> RResult<()> {
    for c in chain.leaf().capabilities() {
        let (Some(a), Some(t)) = (c.str_of("action"), c.str_of("target")) else { continue };
        let p = ActionProfile::resolve(a, Some(exec));
        quota::check_required_quotas(p.as_ref(), c.arr_of("quotas"), t)?;
        quota::check_required_quotas(p.as_ref(), session_quotas, t)?;
    }
    Ok(())
}

/// Every session quota must narrow a matching quota of the backing grant (same tuple,
/// `max <=`) (`SESSION_INVALID`).
fn check_session_quota_ceiling(chain: &GrantChain, session_quotas: &[Value]) -> RResult<()> {
    for q in session_quotas {
        let t = quota_tuple(q);
        let smax = q.str_of("max").and_then(sl_core::parse_uint64_str);
        let ok = chain.leaf().capabilities().iter().flat_map(|c| c.arr_of("quotas")).any(|gq| quota_tuple(gq) == t && gq.str_of("max").and_then(sl_core::parse_uint64_str).zip(smax).is_some_and(|(g, s)| s <= g));
        if !ok {
            return invalid(format!("session quota {t:?} exceeds (or is absent from) the backing grant"));
        }
    }
    Ok(())
}

/// `verify_session_open`: the `open` / `extend` / `close` lifecycle (SPEC-06 §5 item 1).
///
/// Order: module gate (`ACTION_UNSUPPORTED`, zero writes); wire (`WIRE_*`); executor binding
/// (`GRANT_EXECUTOR_MISMATCH`); authority path (missing grant `SESSION_INVALID`, grant wire,
/// `GRANT_NOT_DELEGABLE`); `single_use` / `window_only` / `allows_bearer_session = false`
/// (`SESSION_INVALID`); request signer (recipient, or for `close` also the root issuer's
/// `link.grant`; `WIRE_SIGNATURE`); nonce replay (`INVOKE_REPLAY`); observation (`CHAIN_*`);
/// journal (`JOURNAL_*`); the complete §4 backing-grant chain (Steps 6–10), named recipient
/// (11a), every capability's action / text ban / target authority (11b–11d); required quotas
/// (`QUOTA_EXCEEDED`); quota ceilings and `exp` bounds (`SESSION_INVALID`); then the
/// operation's own checks and ONE `session-state` entry.
pub fn verify_session_open(view: &ChainView, exec: &ExecutorConfig, opts: &ExecOptions, journal: &mut FencedJournal, req: &SessionOpenRequest<'_>) -> RResult<SessionOutcome> {
    if !opts.module_enabled(MODULE) {
        return refuse(codes::ACTION_UNSUPPORTED, "bearer-sessions module not declared by this executor");
    }
    let null = Value::Null;
    let so = req.session_open.unwrap_or(&null);
    sl_wire::verify_wire_value(so, &opts.wire_typed(SESSION_OPEN_TYPE)).map_err(|e| Refusal::from(e).context("session-open"))?;
    let p = sl_core::payload_of(so);
    let op = p.str_of("op").unwrap_or_default().to_string();
    let ex = p.get("executor");
    if !exec.is(ex.and_then(|e| e.str_of("name")), ex.and_then(|e| e.str_of("key"))) {
        return refuse(codes::GRANT_EXECUTOR_MISMATCH, "session-open executor != this executor");
    }
    let bundle = Bundle::new(req.bundle.unwrap_or(&null));
    // SPEC-GAP EXEC-G16
    wire_check_presented(&bundle, opts)?;
    let chain = locate_chain(&bundle, p.arr_of("proof_path"), opts).map_err(|r| if r.is(codes::WIRE_MEMBER) && r.detail.contains("not presented") { Refusal::new(codes::SESSION_INVALID, r.detail) } else { r })?;
    check_root_shape(&chain)?;
    if chain.grants.iter().any(|g| g.is_single_use() || g.is_window_only()) {
        return invalid("bearer sessions forbid single_use and window_only backing grants");
    }
    for c in chain.leaf().capabilities() {
        if let Some(pr) = c.str_of("action").and_then(|a| ActionProfile::resolve(a, Some(exec))) {
            if !pr.flag("allows_bearer_session") {
                return invalid(format!("action {} does not allow bearer sessions", pr.action));
            }
        }
    }
    let leaf = chain.leaf().clone();
    let early = matches!(leaf.recipient_mode(), Some("key" | "group"));
    // SPEC-GAP EXEC-G21: the "fresh session_id" minted at open is id(seallink-session-open/1).
    let session_id = match op.as_str() {
        "open" => sl_core::to_hex(&sl_core::object_id(so)),
        _ => p.str_of("session_id").unwrap_or_default().to_string(),
    };
    let mut issuer_signed = false;
    if early {
        let (pol, pres) = recipient_policy(&leaf)?;
        match verify_signer(so, &pol, pres, opts) {
            Ok(()) => {}
            Err(r) if op == "close" => {
                let rp = chain.root().issuer().and_then(|i| i.get("role_policy")).cloned();
                let ok = rp.as_ref().and_then(|rp| sl_crypto::policy_from_value(rp).ok()).is_some_and(|ip| verify_signer(so, &ip, Default::default(), opts).is_ok());
                if !ok {
                    return Err(r);
                }
                issuer_signed = true;
            }
            Err(r) => return Err(r),
        }
    }
    let nonce = p.str_of("nonce").unwrap_or_default();
    if journal.state().sessions.values().any(|s| s.str_of("nonce") == Some(nonce)) || journal.nonce_owner(nonce).is_some() {
        return refuse(codes::INVOKE_REPLAY, "session-open nonce already used");
    }
    let risk = session_risk(&chain, exec);
    let mut objs: Vec<&Value> = vec![so];
    objs.extend(chain.grants.iter().map(|g| &g.env));
    objs.extend([bundle.contract(), bundle.framework_contract()].into_iter().flatten());
    let now = observe(view, opts, risk, &objs)?;
    crate::invoke::check_journal(journal, opts)?;
    let require_contract = leaf.capabilities().iter().filter_map(|c| c.str_of("action")).filter_map(|a| ActionProfile::resolve(a, Some(exec))).any(|p| p.flag("requires_contract"));
    let runtime_config = leaf.capabilities().iter().any(|c| c.str_of("action") == Some("agent/session"));
    let breq = BackingRequest { action: None, profile: None, now, single_use: None, signed_request: Some(so), arguments: None, require_contract, runtime_config, live_contract: false, skip_anchors: false };
    let backed = backing::verify_backing_steps_6_to_10(view, opts, exec, &chain, &bundle, journal, &breq)?;
    if !early && !issuer_signed {
        backing::authenticate_named_recipient(view, opts, &leaf, &bundle, so, journal)?;
    }
    check_capabilities(view, exec, &chain, &backed, &bundle, journal)?;
    let quotas = p.arr_of("quotas").to_vec();
    if op != "close" {
        check_session_required_quotas(&chain, exec, &quotas)?;
        check_session_quota_ceiling(&chain, &quotas)?;
        // SPEC-GAP EXEC-G22: `exp` must lie in `(now, now + 3600]` (SESSION_INVALID).
        let exp = p.u64_of("exp").unwrap_or(0);
        if exp <= now || exp > now + MAX_SESSION_SECS {
            return invalid(format!("session exp {exp} outside (now {now}, now + {MAX_SESSION_SECS}]"));
        }
        if let Some(u) = active_unix_cutoffs(&chain, &bundle).into_iter().min() {
            if exp > u {
                return invalid(format!("session exp {exp} > active not_after_unix {u}"));
            }
        }
    }
    let rb_h = chain.root().recent_block().and_then(|h| view.block_height(h));
    let mut body = sl_core::Map::new();
    body.insert("session_id", Value::from(session_id.as_str()));
    body.insert("grant_id", Value::from(leaf.id.as_str()));
    body.insert("slot_binding", Value::from(p.str_of("slot_binding").unwrap_or_default()));
    body.insert("op", Value::from(op.as_str()));
    let outcome = match op.as_str() {
        "open" => {
            let token = match req.bearer_token {
                Some(t) => t.to_string(),
                None => mint_token()?,
            };
            if !is_token(&token) {
                return invalid("bearer token must be 64 lowercase hex characters");
            }
            body.insert("token_sha256", Value::from(token_sha256(&token)));
            SessionOutcome::Opened { session_id: session_id.clone(), bearer_token: token }
        }
        "extend" | "close" => {
            let Some(s) = journal.state().sessions.get(&session_id).cloned() else {
                return invalid("session_id does not reference an existing session");
            };
            if s.bool_of("closed") == Some(true) {
                return invalid("session already closed");
            }
            if s.str_of("grant_id") != Some(leaf.id.as_str()) || s.str_of("slot_binding") != p.str_of("slot_binding") {
                return invalid("session grant_id / slot_binding mismatch");
            }
            if op == "extend" {
                for q in &quotas {
                    let t = quota_tuple(q);
                    let nm = q.str_of("max").and_then(sl_core::parse_uint64_str);
                    let ok = s.arr_of("quotas").iter().any(|o| quota_tuple(o) == t && o.str_of("max").and_then(sl_core::parse_uint64_str).zip(nm).is_some_and(|(om, nm)| nm <= om));
                    if !ok {
                        return invalid(format!("extend widens session quota {t:?}"));
                    }
                }
                SessionOutcome::Extended { session_id: session_id.clone() }
            } else {
                SessionOutcome::Closed { session_id: session_id.clone() }
            }
        }
        o => return invalid(format!("unknown op {o:?}")),
    };
    if op != "close" {
        body.insert("nonce", Value::from(nonce));
        body.insert("quotas", Value::Array(quotas));
        body.insert("proof_path", chain.proof_path_value());
        if let Some(r) = rb_h {
            body.insert("root_recent_height", Value::from(r));
        }
    }
    body.insert("expires_at", Value::from(p.u64_of("exp").unwrap_or(0)));
    body.insert("recorded_at", Value::from(now));
    journal.append("session-state", Value::Object(body))?;
    Ok(outcome)
}

/// Step 11b–11d over every capability of the backing grant: action registered / supported
/// (`INVOKE_ACTION_DENIED`), mechanical text ban (`GRANT_TEXT_FORBIDDEN`), target authority.
fn check_capabilities(view: &ChainView, exec: &ExecutorConfig, chain: &GrantChain, backed: &BackingOutcome, bundle: &Bundle, journal: &mut FencedJournal) -> RResult<()> {
    let ward = ward_facts(&backed.status);
    for c in chain.leaf().capabilities() {
        let a = c.str_of("action").unwrap_or_default();
        let Some(p) = ActionProfile::resolve(a, Some(exec)).filter(|_| exec.supports(a)) else {
            return refuse(codes::INVOKE_ACTION_DENIED, format!("action {a:?} not registered or not supported by this executor"));
        };
        if p.mechanical() && chain.grants.iter().any(Grant::has_terms_text) {
            return refuse(codes::GRANT_TEXT_FORBIDDEN, "mechanical effect executor refuses grants carrying terms_text");
        }
        check_target_authority(view, exec, &p, c.str_of("target").unwrap_or_default(), chain.root(), &backed.issuer, &ward, bundle, journal)?;
    }
    Ok(())
}

fn ward_facts(s: &IssuerStatus) -> WardFacts {
    match s {
        IssuerStatus::Ward { origin_id, .. } => WardFacts { is_ward: true, origin_id: Some(origin_id.clone()) },
        IssuerStatus::Autonomous => WardFacts::default(),
    }
}

/// One unsigned in-session request (SPEC-06 §5 item 2).
#[derive(Clone, Copy, Debug, Default)]
pub struct BearerRequest<'a> {
    pub token: Option<&'a str>,
    pub slot_binding: Option<&'a str>,
    pub action: Option<&'a str>,
    pub target: Option<&'a str>,
    pub arguments: Option<&'a Value>,
    pub actual_message_meta: Option<&'a Value>,
    /// Live backing grant envelope (the session's grant).
    pub grant_env: Option<&'a Value>,
    /// Live parent (root) grant envelope of a depth-2 backing grant.
    pub parent_grant_env: Option<&'a Value>,
    pub contract_env: Option<&'a Value>,
    pub framework_contract_env: Option<&'a Value>,
    pub disclosed_clauses: Option<&'a Value>,
    /// Inline manifests (channel 0).
    pub manifests: Option<&'a Value>,
    pub origin_bundle: Option<&'a Value>,
    pub origin_bundles_by_oid: Option<&'a Value>,
}

impl BearerRequest<'_> {
    fn bundle(&self) -> Bundle {
        let mut m = sl_core::Map::new();
        let grants: Vec<Value> = [self.parent_grant_env, self.grant_env].into_iter().flatten().cloned().collect();
        m.insert("grants", Value::Array(grants));
        for (k, v) in [
            ("contract", self.contract_env),
            ("framework_contract", self.framework_contract_env),
            ("disclosed_clauses", self.disclosed_clauses),
            ("manifests", self.manifests),
            ("origin_bundle", self.origin_bundle),
            ("origin_bundles_by_oid", self.origin_bundles_by_oid),
        ] {
            if let Some(v) = v {
                m.insert(k, v.clone());
            }
        }
        Bundle::new(&Value::Object(m))
    }
}

/// A successful bearer use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerUse {
    pub session_id: String,
    /// The durable `session-use` debit lines (session -> own -> [row] per quota).
    pub debits: Vec<QuotaLine>,
    pub pos: u64,
}

/// `verify_bearer_session`: per-use in-session verification and ONE durable `session-use` entry.
///
/// Order: module gate (`ACTION_UNSUPPORTED`, zero writes); token format and mandatory
/// `(action, target, arguments)` (`SESSION_INVALID`); `check_chain_observation` at the action's
/// risk class (`CHAIN_*`); constant-time token lookup, `state == open`, `now < exp`, slot
/// binding (`SESSION_INVALID`); live §4 backing-grant re-verification against the presented
/// `grant_env` (+ `parent_grant_env`, `contract_env`, ...): every liveness failure of Steps
/// 6–10c refuses `SESSION_INVALID`, while executor binding (10d), argument schema
/// (`WIRE_MEMBER`), capability / `where` / metadata (`INVOKE_CONSTRAINT_FAILED`), runtime
/// configuration (`CONTRACT_CONFIG_MISMATCH`) and quotas (`QUOTA_EXCEEDED`,
/// `QUOTA_CLOCK_REGRESSION`) keep their codes.
pub fn verify_bearer_session(view: &ChainView, exec: &ExecutorConfig, opts: &ExecOptions, journal: &mut FencedJournal, req: &BearerRequest<'_>) -> RResult<BearerUse> {
    if !opts.module_enabled(MODULE) {
        return refuse(codes::ACTION_UNSUPPORTED, "bearer-sessions module not declared by this executor");
    }
    let token = req.token.unwrap_or_default();
    if !is_token(token) {
        return invalid("bearer token must be 64 lowercase hex characters");
    }
    let (Some(action), Some(target), Some(args)) = (req.action, req.target, req.arguments.filter(|a| a.is_object())) else {
        return invalid("in-session request requires action, target and an arguments object");
    };
    let profile = ActionProfile::resolve(action, Some(exec));
    let risk = profile.as_ref().map(ActionProfile::risk_class).unwrap_or(1);
    let obs = sl_chain::check_chain_observation(view, &opts.chain, risk)?;
    let now = obs.now;
    let th = token_sha256(token);
    let session = journal
        .state()
        .sessions
        .iter()
        .find(|(k, s)| ct_eq(k.as_bytes(), th.as_bytes()) || s.str_of("token_sha256").is_some_and(|t| ct_eq(t.as_bytes(), th.as_bytes())))
        .map(|(_, s)| s.clone());
    let Some(session) = session else { return invalid("unknown bearer token") };
    if session.bool_of("closed") == Some(true) || session.str_of("op") == Some("close") {
        return invalid("session closed");
    }
    match session.u64_of("exp") {
        Some(e) if now < e => {}
        e => return invalid(format!("session expired (exp {e:?}, now {now})")),
    }
    if session.str_of("slot_binding") != req.slot_binding {
        return invalid("slot_binding mismatch");
    }
    let session_id = session.str_of("session_id").unwrap_or(th.as_str()).to_string();
    // Live backing-grant chain.
    let Some(genv) = req.grant_env.filter(|g| g.is_object()) else { return invalid("grant_env required on every use") };
    let leaf = Grant::new(genv.clone());
    if session.str_of("grant_id") != Some(leaf.id.as_str()) {
        return invalid("grant_env does not match the session's backing grant");
    }
    let bundle = req.bundle();
    let persisted: Vec<Value> = session.arr_of("proof_path").to_vec();
    let mut entries: Vec<PathEntry> = Vec::new();
    let mut grants: Vec<Grant> = Vec::new();
    if let Some((pid, _)) = leaf.parent() {
        let Some(penv) = req.parent_grant_env.filter(|g| g.is_object()) else { return invalid("depth-2 backing grant requires parent_grant_env") };
        let parent = Grant::new(penv.clone());
        if parent.id != pid {
            return invalid("parent_grant_env does not match child.parent.grant_id");
        }
        entries.push(persisted.iter().map(PathEntry::from_value).find(|e| e.grant_id == parent.id).unwrap_or(PathEntry { grant_id: parent.id.clone(), issuance_txid: None, batch_proof: None }));
        grants.push(parent);
    }
    entries.push(persisted.iter().map(PathEntry::from_value).find(|e| e.grant_id == leaf.id).unwrap_or(PathEntry { grant_id: leaf.id.clone(), issuance_txid: None, batch_proof: None }));
    grants.push(leaf.clone());
    let chain = GrantChain { entries, grants };
    let live = |r: Refusal| Refusal::new(codes::SESSION_INVALID, format!("live backing-grant re-verification: {r}"));
    // SPEC-GAP EXEC-G17
    let wopts = opts.wire_typed(crate::chain::GRANT_TYPE);
    for g in &chain.grants {
        sl_wire::verify_wire_value(&g.env, &wopts).map_err(|e| live(Refusal::from(e)))?;
    }
    check_root_shape(&chain).map_err(live)?;
    if let Some(rrh) = session.u64_of("root_recent_height") {
        if chain.root().recent_block().and_then(|h| view.block_height(h)) != Some(rrh) {
            return invalid("root recent_block height moved since session open (reorg)");
        }
    }
    if chain.grants.iter().any(|g| g.contract_id().is_some()) && bundle.contract().is_none() {
        return invalid("contract-bound backing grant requires contract_env");
    }
    crate::invoke::check_journal(journal, opts)?;
    let breq = BackingRequest {
        action: Some(action),
        profile: profile.as_ref(),
        now,
        single_use: None,
        signed_request: None,
        arguments: Some(args),
        require_contract: profile.as_ref().is_some_and(|p| p.flag("requires_contract")),
        // SPEC-06 §5 item 2: "Whenever `contract_id` is present ... verify
        // `runtime_config_sha256 == contract.config_sha256`".
        runtime_config: true,
        live_contract: true,
        skip_anchors: persisted.is_empty(),
    };
    let backed = verify_live_chain(view, opts, exec, &chain, &bundle, journal, &breq)?;
    // Arguments, capability, constraints, target authority.
    if let Some(schema) = profile.as_ref().and_then(ActionProfile::args_schema) {
        sl_core::schemas().validate(schema, args).map_err(|e| Refusal::new(codes::WIRE_MEMBER, format!("arguments vs {schema}: {e}")))?;
    }
    let cap = backing::verify_action_and_constraints(view, exec, &chain, &backed, profile.as_ref(), action, target, args, &bundle, req.actual_message_meta, None, journal)?;
    // Quotas.
    let squotas = session.arr_of("quotas").to_vec();
    quota::check_required_quotas(profile.as_ref(), cap.arr_of("quotas"), target)?;
    quota::check_required_quotas(profile.as_ref(), &squotas, target)?;
    let lines = session_debits(&cap, &squotas, &chain, &backed, action, args, view.tip_height.unwrap_or(0), now)?;
    quota::check_quota_clock(journal, &lines, now)?;
    quota::check_balances(journal, &lines, Some(&session_id))?;
    let mut body = sl_core::Map::new();
    body.insert("session_id", Value::from(session_id.as_str()));
    body.insert("grant_id", Value::from(leaf.id.as_str()));
    body.insert("action", Value::from(action));
    body.insert("recorded_at", Value::from(now));
    body.insert("debits", Value::Array(lines.iter().map(QuotaLine::to_value).collect()));
    let ap = journal.append("session-use", Value::Object(body))?;
    Ok(BearerUse { session_id, debits: lines, pos: ap.pos })
}

/// Live Steps 6–10 for a bearer use: liveness failures of Steps 6–10c refuse `SESSION_INVALID`;
/// executor binding (10d) and contract configuration keep their codes.
// SPEC-GAP EXEC-G17
fn verify_live_chain(view: &ChainView, opts: &ExecOptions, exec: &ExecutorConfig, chain: &GrantChain, bundle: &Bundle, journal: &mut FencedJournal, req: &BackingRequest<'_>) -> RResult<BackingOutcome> {
    match backing::verify_backing_steps_6_to_10(view, opts, exec, chain, bundle, journal, req) {
        Ok(b) => Ok(b),
        Err(r) => {
            let keep = r.detail.starts_with("step 10d")
                || [codes::CONTRACT_CONFIG_MISMATCH, codes::CONTRACT_TERMS_MISMATCH, codes::CHAIN_UNHEALTHY, codes::JOURNAL_FENCED, codes::JOURNAL_LOST, codes::ACTION_UNSUPPORTED].contains(&r.code);
            if keep {
                Err(r)
            } else {
                Err(Refusal::new(codes::SESSION_INVALID, format!("live backing-grant re-verification: {r}")))
            }
        }
    }
}

/// Debit lines of one bearer use: ONLY `session.quotas` entries belonging to the matched
/// capability, per quota in `session -> own -> [row]` order.
#[allow(clippy::too_many_arguments)]
fn session_debits(cap: &Value, squotas: &[Value], chain: &GrantChain, backed: &BackingOutcome, action: &str, args: &Value, tip: u64, now: u64) -> RResult<Vec<QuotaLine>> {
    let leaf = chain.leaf();
    let plan = quota::plan_lines(cap, leaf, chain.root(), backed.row.as_ref(), action, args, tip, now)?;
    let mut out = Vec::new();
    for sq in squotas {
        let Some(t) = quota_tuple(sq) else { continue };
        let own: Vec<&QuotaLine> = plan.iter().filter(|l| (l.kind.as_str(), l.resource.as_str(), l.unit.as_str(), l.window.as_str()) == (t.0.as_str(), t.1.as_str(), t.2.as_str(), t.3.as_str())).collect();
        let Some(first) = own.first() else { continue };
        let smax = sq.str_of("max").and_then(sl_core::parse_uint64_str).map(u128::from).unwrap_or(0);
        out.push(QuotaLine { account: "session", row_ordinal: None, grant_id: leaf.id.clone(), max: smax, ..(*first).clone() });
        for l in own {
            out.push(l.clone());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let t = mint_token().unwrap();
        assert!(is_token(&t));
        assert!(!is_token(&t.to_uppercase()));
        assert!(!is_token("not-64-hex"));
        assert_eq!(token_sha256("abc"), sl_core::to_hex(&sl_core::sha256(b"abc")));
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"ab", b"abc"));
    }
}
