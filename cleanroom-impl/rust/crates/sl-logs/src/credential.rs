//! `verify_credential` (SPEC-05 §4, `SL-CONT-008..010`; RUNNERS.md §4.5 `credential`).

use crate::env::{check_object_chain, frame_invalid, hex32_of, Budget, LogsConfig};
use crate::head::log_closed;
use crate::item::{check_item_denials, verify_log_item, DenialCheck, LogCtx, LogItem, LogItemOptions, VerifiedItem};
use crate::record::{anchor_record, check_record_closure, check_revocable_seal, check_windows, verify_subject, ACTION_ANCHOR, ACTION_CRED_WITHDRAW};
use crate::signer::{verify_signer, SignerCheck};
use sl_chain::{ChainView, FencedJournal, Outpoint};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult, Refusal};
use sl_merkle::smt::{denial_key, DenialKind};

/// Object type.
pub const CREDENTIAL_TYPE: &str = "seallink-credential/1";

/// Inputs of [`verify_credential`].
#[derive(Clone, Debug, Default)]
pub struct CredentialRequest<'a> {
    pub credential: Option<&'a Value>,
    /// Signed-form `0x09` anchor (`eternal` / `revocable`).
    pub anchor_txid: Option<&'a str>,
    /// `log_tracked` placement (`log_ctx`).
    pub log_ctx: Option<&'a Value>,
    /// Verifier-supported `credential_kind`s (`None` = any).
    pub supported_kinds: Option<Vec<String>>,
    pub expected_log_id: Option<Hash32>,
    pub heartbeat_max_blocks: Option<u64>,
    /// Subject `origin_bundle` (`subject.mode = "origin"`, or an origin-bound name subject).
    pub origin_bundle: Option<&'a Value>,
    /// Optional `seallink-credential-withdrawal/1` cause record for a `0x0a` spend.
    pub withdrawal_doc: Option<&'a Value>,
}

/// A verified credential.
#[derive(Clone, Debug)]
pub struct VerifiedCredential {
    /// `credential_id = object_id(credential.payload)`.
    pub credential_id: Hash32,
    pub lifecycle: String,
    /// `h_anchor` (`0x09` anchor height or `h_cp`).
    pub h_anchor: u64,
    pub log: Option<VerifiedItem>,
}

/// `cred:<credential_id>|*`.
pub fn credential_denial_key(credential_id: &Hash32) -> String {
    denial_key(DenialKind::Cred, credential_id)
}

/// `verify_credential(...)` in the SPEC-05 §4.2 order:
///
/// 1. wire pipeline (`WIRE_*`);
/// 2. `supported_kinds` (`WIRE_TYPE`);
/// 3. `(network, genesis)` (`CHAIN_MISMATCH`);
/// 4. `eternal` / `revocable`: confirmed `0x09` anchor (`CRED_ANCHOR_MISSING`,
///    `CHAIN_DEPTH_INSUFFICIENT`); `log_tracked`: durable log closure (`LOG_COMPROMISED`), then
///    `log_ctx` (`CHAIN_FRAME_INVALID` if absent), `0x14` inclusion at `h_anchor = h_cp`, head,
///    heartbeat (`CRED_WINDOW_CLOSED`), `expected_log_id`, and the `cred:<id>|*` SMT denial proof
///    (non-closing `LOG_ENTRY_REVOKED`);
/// 5. subject at `h_anchor` (`eternal` / `log_tracked`) or tip (`revocable`);
/// 6. issuer `link.cred` at `h_anchor` (tip for `revocable`) and `0x0b` at `h_anchor`
///    (`CRED_ISSUER_CLOSED`);
/// 7. height and calendar windows (`CRED_WINDOW_CLOSED`);
/// 8. persisted `credential` closure, revocable seal (`CRED_REVOKED_FOR_CAUSE`, `SEAL_SPENT`,
///    `SEAL_UNAVAILABLE`).
pub fn verify_credential(view: &ChainView, cfg: &LogsConfig, req: &CredentialRequest<'_>, mut journal: Option<&mut FencedJournal>, budget: &mut Budget) -> RResult<VerifiedCredential> {
    let env = req.credential.ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "credential missing"))?;
    sl_wire::verify_wire_value(env, &cfg.wire_options().expect_type(CREDENTIAL_TYPE)).map_err(Refusal::from)?;
    let p = env.get("payload").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "credential without payload"))?;
    if let Some(kinds) = &req.supported_kinds {
        let k = p.str_of("credential_kind").unwrap_or_default();
        if !kinds.iter().any(|s| s == k) {
            return refuse(codes::WIRE_TYPE, format!("unsupported credential_kind {k:?}"));
        }
    }
    check_object_chain(view, cfg, env)?;
    let id = sl_core::object_id(env);
    let ca = sl_core::content_addr(env);
    let lifecycle = p.str_of("lifecycle").unwrap_or_default().to_string();
    let issuer = p.get("issuer").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "credential.issuer missing"))?;
    let (h_anchor, log) = match lifecycle.as_str() {
        "log_tracked" => {
            let log_id = hex32_of(p, "log_id").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "log_id missing"))?;
            let topts = TrackedOptions { expected_log_id: req.expected_log_id, heartbeat_max_blocks: req.heartbeat_max_blocks, ..Default::default() };
            let v = verify_tracked(view, cfg, "cred", issuer, &ca, &log_id, credential_denial_key(&id), req.log_ctx, &topts, journal.as_deref_mut(), budget)?;
            (v.h_cp, Some(v))
        }
        _ => (anchor_record(view, cfg, req.anchor_txid, ACTION_ANCHOR, &ca)?.height, None),
    };
    let revocable = lifecycle == "revocable";
    let at = if revocable { None } else { Some(h_anchor) };
    if let Some(subject) = p.get("subject") {
        verify_subject(view, cfg, subject, at, req.origin_bundle, journal.as_deref_mut())?;
    }
    let check = SignerCheck { pin: issuer, env, role: "cred", at, compromise_height: h_anchor };
    verify_signer(view, cfg, &check, journal.as_deref_mut())?;
    check_windows(view, p)?;
    check_record_closure(journal.as_deref(), &id)?;
    if revocable {
        let seal = p.get("revocation_seal").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "revocable credential without revocation_seal"))?;
        check_revocable_seal(view, cfg, seal, ACTION_CRED_WITHDRAW, &id, req.withdrawal_doc, journal)?;
    }
    Ok(VerifiedCredential { credential_id: id, lifecycle, h_anchor, log })
}

/// Options of [`verify_tracked`].
#[derive(Clone, Debug, Default)]
pub struct TrackedOptions<'a> {
    pub expected_log_id: Option<Hash32>,
    pub heartbeat_max_blocks: Option<u64>,
    /// Additional denial keys (e.g. the notary `target:<target_id>|*` veto).
    pub extra_denials: Vec<DenialCheck<'a>>,
    /// Override of `allow_reinstatement` (e.g. `GatekeeperPolicy.allow_reinstatement`).
    pub allow_reinstatement: Option<bool>,
}

/// The `log_tracked` placement shared by credentials, notary acts and releases: durable log
/// closure of `payload.log_id` first (`LOG_COMPROMISED`, even without `log_ctx`), then
/// `log_ctx` (`CHAIN_FRAME_INVALID` when absent), [`verify_log_item`], and the primary denial key
/// (`LOG_ENTRY_REVOKED`).
#[allow(clippy::too_many_arguments)]
pub fn verify_tracked(view: &ChainView, cfg: &LogsConfig, role: &str, issuer: &Value, ca: &Hash32, log_id: &Hash32, key: String, log_ctx: Option<&Value>, opts: &TrackedOptions<'_>, mut journal: Option<&mut FencedJournal>, budget: &mut Budget) -> RResult<VerifiedItem> {
    if log_closed(journal.as_deref(), &sl_core::to_hex(log_id)) {
        return refuse(codes::LOG_COMPROMISED, format!("log {} is closed (LOG_COMPROMISED)", sl_core::to_hex(log_id)));
    }
    let lc = log_ctx.ok_or_else(|| frame_invalid("log_tracked record without log_ctx"))?;
    let ctx = LogCtx::from_value(lc, "")?;
    let item = LogItem {
        role,
        content_addr: *ca,
        log_id: *log_id,
        issuer_name: issuer.str_of("name").unwrap_or_default().to_string(),
        issuer_registration: issuer.get("registration").and_then(Outpoint::from_value).ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "issuer.registration"))?,
    };
    let iopts = LogItemOptions { expected_log_id: opts.expected_log_id, heartbeat_max_blocks: opts.heartbeat_max_blocks };
    let v = verify_log_item(view, cfg, &item, &ctx, &iopts, journal.as_deref_mut(), budget)?;
    let mut ds = vec![DenialCheck { key, proof: lc.get("smt_proof"), record: lc.get("state_record"), inclusion: lc.get("state_record_inclusion"), required: true }];
    ds.extend(opts.extra_denials.iter().cloned());
    check_item_denials(view, cfg, &v, &ds, opts.allow_reinstatement.unwrap_or(cfg.allow_reinstatement), journal)?;
    Ok(v)
}
