//! SPEC-07 §3 federated screening and progressive PII disclosure (`SL-SERV-004`):
//! `verify_federation_disclosure` for `phase = "screening"` (Phase 1) and
//! `phase = "pii_disclosure"` (Phase 2, Contour A).
//!
//! # Inputs
//!
//! * `grant`: the `seallink-grant/1` envelope backing the request (a root grant naming a
//!   concrete `executor`);
//! * `peer_ctx`: `{phase, peer_id?, peer_tier?, issuance_txid?, batch_proof?, contract?,
//!   framework_contract?, disclosed_clauses?, origin_bundle?, origin_bundles_by_oid?,
//!   manifests?, approval_command?, device_proof?, fields_sha256?, route_mode?, route_hops?}`;
//! * `policy`: the pinned local trust policy `{trusted_peers?, peer_min_tier?, local_executor?,
//!   expected_target_executor?, peer_policies?, pii_contour?, ...}`.
//!
//! # Order ([`verify_federation_disclosure`])
//!
//! 1. optional module `federated-screening` enabled, else `ACTION_UNSUPPORTED` with zero journal
//!    writes ([`federation_gate`]);
//! 2. grant (and presented contract / framework / manifests) wire pipeline (`WIRE_*`) and
//!    `(network, genesis)` pins (`CHAIN_MISMATCH`); root grant shape (`GRANT_NOT_DELEGABLE`);
//! 3. BOTH a live `ChainView` and a `FencedJournal` (`FEDERATION_POLICY_DENIED`);
//! 4. `phase ∈ {"screening", "pii_disclosure"}` (`FEDERATION_POLICY_DENIED`);
//! 5. concrete `executor` (`executor_ref` -> `FEDERATION_POLICY_DENIED`) equal to the pinned
//!    `policy.local_executor` / `policy.expected_target_executor` (`GRANT_EXECUTOR_MISMATCH`);
//! 6. SPEC-06 §4 Step 4 consistent observation (`CHAIN_*`) and Step 5 journal continuity
//!    (`JOURNAL_*`);
//! 7. Step 6 durable closures (`GRANT_CLOSED`, `CRED_ISSUER_CLOSED`, `NAME_ROLE_CHANGED`,
//!    `SEAL_SPENT`, ...);
//! 8. Step 7 issuer identity, `link.grant` continuity, `0x0b`, origin and ward verification
//!    (`NAME_*`, `CRED_ISSUER_CLOSED`, `NAME_ROLE_CHANGED`, `WIRE_SIGNATURE`, `ORIGIN_*`,
//!    guardian codes); a ward in Phase 2 refuses `WARD_AUTONOMOUS_FORBIDDEN` (deferred SLIP);
//! 9. Step 10a height / calendar window and expiry bound (`GRANT_WINDOW_CLOSED`);
//! 10. `revocation.mode == "seal"` and not `single_use` (`FEDERATION_POLICY_DENIED`);
//! 11. Step 10c mandatory issuance anchor via `peer_ctx.issuance_txid` (`CHAIN_FRAME_INVALID`,
//!     `CHAIN_RECENCY_INVALID`, `CHAIN_TX_CONSTRUCTION`, `CHAIN_DEPTH_INSUFFICIENT`) and the live
//!     revocation seal against journal closures (`SEAL_SPENT` / `SEAL_UNAVAILABLE`);
//! 12. full `contract_id` / `framework_id` verification when the grant carries `contract_id`
//!     ([`verify_federation_contract`]);
//! 13. phase policy: Phase 1 trusted peer, peer tier, named-recipient binding and explicit
//!     quotas; Phase 2 named recipient, `approve-pii-disclosure` L2 command arguments,
//!     `fields_sha256` and Contour A direct single-hop routing (`FEDERATION_POLICY_DENIED`);
//! 14. Phase 2: the owner command verified read-only (`sl_identity::verify_owner_command`:
//!     `DEVICE_UNAUTHORIZED`, `MANIFEST_*`, `WIRE_SIGNATURE`, `INVOKE_TIME_INVALID`,
//!     `INVOKE_REPLAY`), then ONE durable `nonce` entry (`scope = "owner-command"`).
// SPEC-GAP SERV-G2

use crate::util::{fail, present};
use sl_chain::ChainView;
use sl_core::{codes, Value};
use sl_exec::chain::{check_root_shape, locate_chain, wire_check_presented, GrantChain};
use sl_exec::closures::{check_durable_closures, ClosureScope};
use sl_exec::grant::Grant;
use sl_exec::issuer::{resolve_root_issuer, verify_autonomous_role, RootIssuer};
use sl_exec::revocation::{anchor_height_hint, check_window, evaluate_grant_seal};
use sl_exec::{ActionProfile, Bundle, ExecOptions, ExecutorConfig, FencedJournal, IssuerStatus};
use sl_identity::{OriginInputs, OwnerCommandOptions, OwnerOptions};
use sl_journal::{RResult, Refusal};

/// The optional module tag.
pub const FEDERATION_MODULE: &str = "federated-screening";

/// Route hop roles that can never carry Contour A PII.
pub const FORBIDDEN_HOP_ROLES: [&str; 3] = ["screening_agent", "hub", "relay"];

/// Federation phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FederationPhase {
    /// Phase 1: zero-PII screening within explicit per-peer quotas.
    Screening,
    /// Phase 2: targeted PII disclosure (Contour A).
    PiiDisclosure,
}

impl FederationPhase {
    pub fn parse(s: &str) -> Option<FederationPhase> {
        match s {
            "screening" => Some(FederationPhase::Screening),
            "pii_disclosure" => Some(FederationPhase::PiiDisclosure),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            FederationPhase::Screening => "screening",
            FederationPhase::PiiDisclosure => "pii_disclosure",
        }
    }
}

/// Inputs of [`verify_federation_disclosure`] (RUNNERS.md §4.6 `federation`).
#[derive(Clone, Copy, Debug)]
pub struct FederationRequest<'a> {
    pub grant: &'a Value,
    pub peer_ctx: &'a Value,
    pub policy: &'a Value,
}

/// A verified federation request.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedFederation {
    pub phase: FederationPhase,
    /// `id(seallink-grant/1)` hex.
    pub grant_id: String,
    /// Autonomous or ward issuer.
    pub issuer_status: IssuerStatus,
    /// Decision clock.
    pub now: u64,
    /// Phase 2: `id(approve-pii-disclosure command)` and the journal position of its `nonce`.
    pub approval_id: Option<String>,
    pub nonce_pos: Option<u64>,
}

fn denied<T>(d: impl Into<String>) -> RResult<T> {
    fail(codes::FEDERATION_POLICY_DENIED, d)
}

/// Step 1 module gate: `ACTION_UNSUPPORTED` (fail closed, zero journal writes) unless the
/// verifier declares `federated-screening` (SPEC-07 §3, CONFORMANCE.md §1.1).
pub fn federation_gate(opts: &ExecOptions) -> RResult<()> {
    if !opts.module_enabled(FEDERATION_MODULE) {
        return fail(codes::ACTION_UNSUPPORTED, "federated-screening module not enabled");
    }
    Ok(())
}

/// The presentation bundle of a federation request (`grants = [grant]` plus the peer-supplied
/// contract, framework, clauses, manifests and origin material).
pub fn federation_bundle(grant: &Value, peer_ctx: &Value) -> Value {
    let mut m = sl_core::Map::new();
    m.insert("grants", Value::Array(vec![grant.clone()]));
    for k in ["contract", "framework_contract", "contract_assents", "disclosed_clauses", "manifests", "origin_bundle", "origin_bundles_by_oid"] {
        if let Some(v) = present(peer_ctx.get(k)) {
            m.insert(k, v.clone());
        }
    }
    Value::Object(m)
}

/// The `proof_path` of a federation request: `[{grant_id, issuance_txid?, batch_proof?}]`.
fn proof_path(grant: &Value, peer_ctx: &Value) -> Vec<Value> {
    let mut e = sl_core::Map::new();
    e.insert("grant_id", Value::from(sl_core::to_hex(&sl_core::object_id(grant)).as_str()));
    if let Some(t) = peer_ctx.str_of("issuance_txid") {
        e.insert("issuance_txid", Value::from(t));
    }
    if let Some(b) = present(peer_ctx.get("batch_proof")) {
        e.insert("batch_proof", b.clone());
    }
    vec![Value::Object(e)]
}

/// Verify a federated screening / PII disclosure request (see the module docs for the order).
pub fn verify_federation_disclosure(view: Option<&ChainView>, opts: &ExecOptions, journal: Option<&mut FencedJournal>, req: &FederationRequest<'_>) -> RResult<VerifiedFederation> {
    federation_gate(opts)?;
    let pc = req.peer_ctx;
    let policy = req.policy;
    // Step 2: wire + pins of the presented objects.
    let bundle_v = federation_bundle(req.grant, pc);
    let bundle = Bundle::new(&bundle_v);
    wire_check_presented(&bundle, opts)?;
    let chain = locate_chain(&bundle, &proof_path(req.grant, pc), opts)?;
    check_root_shape(&chain)?;
    // Step 3: live ChainView + FencedJournal.
    let (Some(view), Some(journal)) = (view, journal) else {
        return denied("federated screening requires BOTH a live ChainView and a FencedJournal");
    };
    // Step 4: phase.
    let Some(phase) = pc.str_of("phase").and_then(FederationPhase::parse) else {
        return denied(format!("unknown federation phase {:?}", pc.str_of("phase")));
    };
    let grant = chain.root().clone();
    // Step 5: concrete executor pinned locally.
    let exec = local_executor(&grant, policy)?;
    // Step 6: observation and journal continuity (SPEC-06 §4 Steps 4-5).
    let caps: Vec<ActionProfile> = grant.capabilities().iter().filter_map(|c| c.str_of("action")).filter_map(|a| ActionProfile::resolve(a, Some(&exec))).collect();
    let risk = caps.iter().map(ActionProfile::risk_class).min().unwrap_or(1);
    let mut objs: Vec<&Value> = vec![&grant.env];
    objs.extend([bundle.contract(), bundle.framework_contract()].into_iter().flatten());
    let now = sl_exec::invoke::observe(view, opts, risk, &objs)?;
    sl_exec::invoke::check_journal(journal, opts)?;
    // Step 7: durable closures (Step 6).
    let tip = view.tip_height.unwrap_or(0);
    let rb_h = grant.recent_block().and_then(|h| view.block_height(h));
    let scope = ClosureScope::for_chain(&chain, bundle.contract(), bundle.framework_contract(), rb_h, tip);
    check_durable_closures(journal, &chain, &scope)?;
    // Step 8: issuer, link.grant, 0x0b, origin / ward (Step 7).
    let (issuer, status) = verify_issuer(view, opts, &exec, &chain, &bundle, journal)?;
    if phase == FederationPhase::PiiDisclosure && status.is_ward() {
        return fail(codes::WARD_AUTONOMOUS_FORBIDDEN, "Phase-2 PII disclosure is defined for autonomous holders only (ward guardian-quorum disclosure deferred to a post-v1.0 SLIP)");
    }
    // Step 9: window (Step 10a).
    let ah = anchor_height_hint(view, &chain.entries[0]);
    check_window(view, opts, &grant, now, Some(&issuer.resolved), ah)?;
    // Step 10: revocable UTXO seal only.
    if grant.revocation_mode() != Some("seal") {
        return denied(format!("federation requires revocation.mode = \"seal\" (got {:?})", grant.revocation_mode()));
    }
    if grant.is_single_use() {
        return denied("federation forbids single_use grants (revocable UTXO seal only)");
    }
    // Step 11: issuance anchor + live seal (Step 10c).
    crate::anchor::verify_federation_anchor(view, opts, &grant, &chain.entries[0])?;
    evaluate_grant_seal(view, opts, &grant, journal, None)?;
    // Step 12: contract / framework.
    if let Some(cid) = grant.contract_id() {
        verify_federation_contract(view, opts, &grant, cid, pc, now, journal)?;
    }
    // Step 13 / 14: phase policy.
    let mut out = VerifiedFederation { phase, grant_id: grant.id.clone(), issuer_status: status, now, approval_id: None, nonce_pos: None };
    match phase {
        FederationPhase::Screening => check_screening_policy(&grant, pc, policy)?,
        FederationPhase::PiiDisclosure => {
            let (id, pos) = verify_pii_disclosure(view, opts, &grant, pc, policy, journal)?;
            out.approval_id = Some(id);
            out.nonce_pos = Some(pos);
        }
    }
    Ok(out)
}

/// Step 5: a concrete `executor` (never `executor_ref`, `FEDERATION_POLICY_DENIED`) equal to
/// the verifier's pinned `policy.local_executor` `(name, key)` and `policy.expected_target_executor`
/// (`GRANT_EXECUTOR_MISMATCH`). Returns the executor configuration of this verifier.
// SPEC-GAP SERV-G3
fn local_executor(grant: &Grant, policy: &Value) -> RResult<ExecutorConfig> {
    let Some(e) = grant.executor().filter(|e| e.is_object()) else {
        return denied(if grant.executor_ref().is_some() { "federation requires a concrete executor (executor_ref forbidden)" } else { "grant names no concrete executor" });
    };
    let (name, key) = (e.str_of("name").unwrap_or_default(), e.str_of("key").unwrap_or_default());
    if let Some(le) = present(policy.get("local_executor")) {
        if le.str_of("name") != Some(name) || le.str_of("key") != Some(key) {
            return fail(codes::GRANT_EXECUTOR_MISMATCH, "grant.executor != pinned policy.local_executor");
        }
    }
    if let Some(t) = policy.str_of("expected_target_executor") {
        if t != name {
            return fail(codes::GRANT_EXECUTOR_MISMATCH, format!("grant.executor.name {name:?} != expected_target_executor {t:?}"));
        }
    }
    Ok(ExecutorConfig::from_value(&sl_core::obj! { "name" => name, "key" => key }))
}

/// Step 8: SPEC-06 §4 Step 7 for the root grant (the origin-certified issuer's status decides
/// whether the autonomous `link.grant` checks run, as in admission).
fn verify_issuer(view: &ChainView, opts: &ExecOptions, exec: &ExecutorConfig, chain: &GrantChain, bundle: &Bundle, journal: &mut FencedJournal) -> RResult<(RootIssuer, IssuerStatus)> {
    let root = chain.root();
    let mut issuer = resolve_root_issuer(view, opts, root)?;
    let class = root.capabilities().iter().filter_map(|c| c.str_of("action")).filter_map(|a| ActionProfile::resolve(a, Some(exec))).filter_map(|p| p.guardian_event_class().map(String::from)).next();
    if issuer.origin_certified() {
        let st = sl_exec::deps::issuer_origin_status(view, opts, exec, chain, &issuer, bundle, class.as_deref(), journal)?;
        if st == IssuerStatus::Autonomous {
            verify_autonomous_role(view, opts, root, &mut issuer, journal)?;
        }
        Ok((issuer, st))
    } else {
        verify_autonomous_role(view, opts, root, &mut issuer, journal)?;
        // SPEC-GAP SERV-G5: a presented origin bundle must verify and bind to the issuer even
        // when the issuer's history carries no origin certification.
        if let Some(ob) = bundle.origin_bundle_for(None).filter(|b| !b.is_null()) {
            sl_origin::origin_gate(view, &opts.origin_config(), Some(&issuer.resolved), Some(ob), &sl_origin::GateOptions::live(false), Some(journal))?;
        }
        let st = sl_exec::deps::issuer_origin_status(view, opts, exec, chain, &issuer, bundle, class.as_deref(), journal)?;
        Ok((issuer, st))
    }
}

/// Step 12: full `contract_id` / `framework_id` verification in the SPEC-07 §3 order —
/// presentation (`FEDERATION_POLICY_DENIED`), id recomputation (`CONTRACT_ID_MISMATCH`), chain
/// pins (`CHAIN_MISMATCH`), live contract / framework seal (`CONTRACT_SEAL_MISSING`,
/// `SEAL_SPENT`, `SEAL_UNAVAILABLE`), contract window & `not_after_unix`
/// (`FEDERATION_POLICY_DENIED`), disclosed `machine_clause_indices` and narrowing
/// (`CONTRACT_TERMS_MISMATCH` / `CONTRACT_CONFIG_MISMATCH`).
// SPEC-GAP SERV-G9
pub fn verify_federation_contract(view: &ChainView, opts: &ExecOptions, grant: &Grant, contract_id: &str, pc: &Value, now: u64, journal: &mut FencedJournal) -> RResult<()> {
    let wire = opts.wire();
    let ocfg = opts.origin_config();
    let ctx = sl_contracts::Ctx::new(view, &ocfg, &wire);
    let Some(cv) = present(pc.get("contract")).filter(|v| v.is_object()) else {
        return denied("grant binds contract_id but no contract is presented");
    };
    let c = sl_contracts::Contract::verify(cv, &wire)?;
    let fv = present(pc.get("framework_contract")).filter(|v| v.is_object());
    if c.framework_id().is_some() && fv.is_none() {
        return denied("contract binds framework_id but no framework_contract is presented");
    }
    if c.id_hex() != contract_id {
        return fail(codes::CONTRACT_ID_MISMATCH, "id(contract) != grant.contract_id");
    }
    c.check_chain(&opts.chain)?;
    let f = match (c.framework_id(), fv) {
        (Some(fid), Some(fv)) => {
            let f = sl_contracts::Contract::verify(fv, &wire)?;
            if f.id_hex() != fid {
                return fail(codes::CONTRACT_ID_MISMATCH, "id(framework_contract) != contract.framework_id");
            }
            f.check_chain(&opts.chain)?;
            Some(f)
        }
        _ => None,
    };
    sl_contracts::check_contract_seal(&ctx, &c, Some(journal), true, now)?;
    if let Some(f) = &f {
        sl_contracts::check_contract_seal(&ctx, f, Some(journal), true, now)?;
    }
    let tip = view.tip_height.unwrap_or(0);
    for (what, k) in [("contract", Some(&c)), ("framework contract", f.as_ref())] {
        let Some(k) = k else { continue };
        let w = &k.window;
        if tip < w.not_before_height || w.not_after_height.is_some_and(|na| tip >= na) {
            return denied(format!("tip {tip} outside the {what} height window"));
        }
        if w.not_after_unix.is_some_and(|u| now >= u) {
            return denied(format!("{what} calendar window closed (now {now} >= not_after_unix)"));
        }
    }
    let mcs = sl_contracts::verify_machine_clauses(&c, present(pc.get("disclosed_clauses")))?;
    sl_contracts::check_machine_terms(&c, &mcs, grant.payload())?;
    Ok(())
}

/// Phase 1 policy: pinned trusted peer (`policy.trusted_peers`), optional tier floor
/// (`policy.peer_min_tier` vs `peer_ctx.peer_tier`), a named recipient bound to the peer
/// (`peer_id == grant.recipient.name`) and explicit quotas on every capability
/// (`FEDERATION_POLICY_DENIED`).
pub fn check_screening_policy(grant: &Grant, pc: &Value, policy: &Value) -> RResult<()> {
    let Some(peer) = pc.str_of("peer_id") else {
        return denied("screening requires a verified peer_id");
    };
    if !policy.arr_of("trusted_peers").iter().any(|p| p.as_str() == Some(peer)) {
        return denied(format!("peer {peer} not in policy.trusted_peers"));
    }
    if let Some(min) = policy.u64_of("peer_min_tier") {
        if pc.u64_of("peer_tier").is_none_or(|t| t < min) {
            return denied(format!("peer tier {:?} < policy.peer_min_tier {min}", pc.u64_of("peer_tier")));
        }
    }
    if grant.recipient_mode() == Some("name") {
        let rn = grant.recipient().and_then(|r| r.str_of("name"));
        if rn != Some(peer) {
            return denied(format!("peer_id {peer} != grant.recipient.name {rn:?}"));
        }
    }
    let caps = grant.capabilities();
    if caps.is_empty() || caps.iter().any(|c| c.arr_of("quotas").is_empty()) {
        return denied("screening grant lacks explicit per-peer quotas");
    }
    Ok(())
}

/// Phase 2 (Contour A): named recipient, the L2 `approve-pii-disclosure` command's arguments,
/// `fields_sha256`, direct single-hop routing (`FEDERATION_POLICY_DENIED`); then the command
/// verified read-only against the holder's confirmed manifest and `sets.devices`, and one durable
/// `nonce` entry. Returns `(id(command), nonce entry pos)`.
fn verify_pii_disclosure(view: &ChainView, opts: &ExecOptions, grant: &Grant, pc: &Value, policy: &Value, journal: &mut FencedJournal) -> RResult<(String, u64)> {
    if policy.str_of("pii_contour").is_some_and(|c| c != "A") {
        return denied(format!("policy.pii_contour {:?}: only Contour A is defined in v1.0", policy.str_of("pii_contour")));
    }
    if grant.recipient_mode() != Some("name") {
        return denied(format!("Contour A requires grant.recipient.mode = \"name\" (got {:?})", grant.recipient_mode()));
    }
    let recipient = grant.recipient().and_then(|r| r.str_of("name")).unwrap_or_default().to_string();
    let peer = pc.str_of("peer_id").unwrap_or(recipient.as_str());
    if policy.get("peer_policies").and_then(|m| m.get(peer)).and_then(|p| p.bool_of("allow_pii")) == Some(false) {
        return denied(format!("policy.peer_policies[{peer}].allow_pii = false"));
    }
    let Some(cmd) = present(pc.get("approval_command")).filter(|c| c.is_object()) else {
        return denied("Contour A disclosure requires an approve-pii-disclosure owner command");
    };
    let cp = sl_core::payload_of(cmd);
    if cp.str_of("command") != Some("approve-pii-disclosure") || cp.u64_of("level") != Some(2) {
        return denied(format!("approval must be an L2 approve-pii-disclosure command (got {:?}, level {:?})", cp.str_of("command"), cp.get("level")));
    }
    let args = cp.get("arguments").cloned().unwrap_or(Value::Null);
    let Some(fields) = args.str_of("fields_sha256") else {
        return denied("approval arguments carry no fields_sha256");
    };
    if pc.str_of("fields_sha256") != Some(fields) {
        return denied("peer_ctx.fields_sha256 missing or != approval arguments.fields_sha256");
    }
    if args.str_of("grant_id") != Some(grant.id.as_str()) {
        return denied("approval arguments.grant_id != id(grant)");
    }
    if args.str_of("recipient_name") != Some(recipient.as_str()) {
        return denied("approval arguments.recipient_name != grant.recipient.name");
    }
    if args.str_of("route_mode") != Some("direct") || pc.str_of("route_mode").is_some_and(|m| m != "direct") {
        return denied("Contour A requires route_mode = \"direct\"");
    }
    let hops = pc.arr_of("route_hops");
    if hops.len() != 1 {
        return denied(format!("Contour A requires exactly one direct hop (got {})", hops.len()));
    }
    let hop = &hops[0];
    if hop.str_of("actor") != Some(recipient.as_str()) || hop.str_of("role").is_some_and(|r| FORBIDDEN_HOP_ROLES.contains(&r)) {
        return denied(format!("route hop {:?} ({:?}) is not the authorized recipient {recipient}", hop.str_of("actor"), hop.str_of("role")));
    }
    let holder = grant.issuer().and_then(|i| i.str_of("name")).unwrap_or_default();
    if cp.str_of("owner") != Some(holder) {
        return fail(codes::DEVICE_UNAUTHORIZED, "approval owner != grant issuer (the autonomous holder)");
    }
    let target = grant.executor().and_then(|e| e.str_of("name")).unwrap_or_default();
    let icfg = opts.identity_config();
    let oo = OwnerCommandOptions {
        expected_target_executor: Some(target),
        owner: OwnerOptions {
            manifests: present(pc.get("manifests")),
            record_manifest_head: false,
            origin: OriginInputs { origin_bundle: present(pc.get("origin_bundle")), origin_bundles_by_oid: present(pc.get("origin_bundles_by_oid")) },
            ..Default::default()
        },
        read_only: true,
    };
    let v = sl_identity::verify_owner_command(view, &icfg, cmd, present(pc.get("device_proof")), journal, &oo)?;
    let body = sl_core::obj! { "scope" => "owner-command", "nonce" => v.nonce.as_str(), "invocation_id" => v.id.as_str(), "expires_at" => cp.u64_of("exp").unwrap_or(0) };
    let a = journal.append("nonce", body).map_err(|r: Refusal| r.context("approval nonce"))?;
    Ok((v.id, a.pos))
}
