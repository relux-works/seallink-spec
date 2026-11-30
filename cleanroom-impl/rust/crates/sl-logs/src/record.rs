//! Pieces shared by credentials, notary acts and releases: signed-form `SLNK` anchors, the
//! persisted `credential` closure, revocable seals with cause records, subject verification
//! (`key` / `name` / `origin`, SPEC-05 §4.1 item 3), and the origin gate configuration.

use crate::env::{confirmed_tx, depth, LogsConfig};
use sl_chain::{evaluate_seal, resolve_name, slnk_frame, ChainView, FencedJournal, Outpoint, ResolveOptions, SealState};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, ClosureSubject, IdKind, RResult, Refusal};
use sl_ledger::SlnkFrame;
use sl_origin::{origin_gate, GateOptions, OriginConfig};

/// `0x09 ANCHOR` (credentials, releases).
pub const ACTION_ANCHOR: u8 = 0x09;
/// `0x04 NOTARY_ANCHOR`.
pub const ACTION_NOTARY_ANCHOR: u8 = 0x04;
/// `0x05` notary act withdrawal-for-cause.
pub const ACTION_NOTARY_WITHDRAW: u8 = 0x05;
/// `0x0a` credential withdrawal-for-cause.
pub const ACTION_CRED_WITHDRAW: u8 = 0x0a;
/// `seallink-credential-withdrawal/1`.
pub const WITHDRAWAL_TYPE: &str = "seallink-credential-withdrawal/1";

/// A confirmed signed-form anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordAnchor {
    /// `h_anchor`.
    pub height: u64,
    pub depth: u64,
}

/// Presenter-supplied signed-form anchor (`0x09` / `0x04`): `anchor_txid` confirmed on the active
/// chain carrying a well-formed `SLNK` frame of `action` committing `content_addr`
/// (`CRED_ANCHOR_MISSING`; a malformed frame `CHAIN_FRAME_INVALID`), at depth
/// `>= max(required_depth, operator_min_depth)` (`CHAIN_DEPTH_INSUFFICIENT`).
pub fn anchor_record(view: &ChainView, cfg: &LogsConfig, anchor_txid: Option<&str>, action: u8, content_addr: &Hash32) -> RResult<RecordAnchor> {
    let missing = |d: String| Refusal::new(codes::CRED_ANCHOR_MISSING, d);
    let txid = anchor_txid.ok_or_else(|| missing("no anchor_txid presented".into()))?;
    let tx = confirmed_tx(view, txid).ok_or_else(|| missing(format!("anchor {txid} not confirmed on the active chain")))?;
    let lf = slnk_frame(tx)?.ok_or_else(|| missing(format!("anchor {txid} carries no SLNK frame")))?;
    match lf.frame {
        SlnkFrame::Standard { action: a, commitment, .. } if a == action && &commitment == content_addr => {}
        f => return Err(missing(format!("anchor {txid} frame 0x{:02x} does not commit content_addr with action 0x{action:02x}", f.action()))),
    }
    let d = depth(view, tx);
    let eff = cfg.effective_depth();
    if d < eff {
        return refuse(codes::CHAIN_DEPTH_INSUFFICIENT, format!("anchor {txid} depth {d} < {eff}"));
    }
    Ok(RecordAnchor { height: tx.confirmed_height.unwrap_or(0), depth: d })
}

/// Persisted journal `credential` closure of `record_id` (credentials, notary acts, releases):
/// refuses with the closure's cause (`CRED_REVOKED_FOR_CAUSE` by default).
pub fn check_record_closure(journal: Option<&FencedJournal>, record_id: &Hash32) -> RResult<()> {
    let Some(j) = journal else { return Ok(()) };
    let id = sl_core::to_hex(record_id);
    if let Some(c) = j.state().id_closure(IdKind::Credential, &id) {
        let code = c.cause.as_deref().and_then(registered_code).unwrap_or(codes::CRED_REVOKED_FOR_CAUSE);
        return refuse(code, format!("record {id} durably closed in the journal"));
    }
    Ok(())
}

fn registered_code(c: &str) -> Option<&'static str> {
    codes::ALL.iter().copied().find(|k| *k == c)
}

/// Revocable seal state at `>= operator_min_depth` (SPEC-05 §4.2 step 8 / §5 item 3.4):
/// unspent admits; a spend carrying the `cause_action` frame (`0x0a` / `0x05`) is a withdrawal for
/// cause (an optional presented `seallink-credential-withdrawal/1` must match the frame exactly,
/// else `CHAIN_FRAME_INVALID`) that writes a durable `credential` closure and refuses
/// `CRED_REVOKED_FOR_CAUSE`; any other spend refuses `SEAL_SPENT` (durable seal closure); an
/// unavailable seal refuses `SEAL_UNAVAILABLE`.
pub fn check_revocable_seal(view: &ChainView, cfg: &LogsConfig, seal: &Value, cause_action: u8, record_id: &Hash32, withdrawal_doc: Option<&Value>, journal: Option<&mut FencedJournal>) -> RResult<()> {
    let st = evaluate_seal(view, &cfg.chain, seal, cfg.chain.operator_min_depth.max(1))?;
    match st {
        SealState::Unspent { .. } => Ok(()),
        SealState::Unavailable(r) => Err(r),
        SealState::Revoked(sp) => {
            let cause = match &sp.frame {
                Some(SlnkFrame::Standard { action, commitment, .. }) if *action == cause_action => Some(*commitment),
                _ => None,
            };
            let now = view.now.unwrap_or(0);
            match cause {
                Some(digest) => {
                    if let Some(doc) = withdrawal_doc {
                        check_withdrawal_doc(cfg, doc, record_id, &digest)?;
                    }
                    if let Some(j) = journal {
                        let subject = ClosureSubject::Id { kind: Some(IdKind::Credential), id: sl_core::to_hex(record_id) };
                        j.record_closure(subject, codes::CRED_REVOKED_FOR_CAUSE, now, view.tip_height, sp.spend_txid.as_deref())?;
                    }
                    refuse(codes::CRED_REVOKED_FOR_CAUSE, format!("revocation seal spent for cause (0x{cause_action:02x}) by {:?}", sp.spend_txid))
                }
                None => {
                    if let (Some(j), Some(op)) = (journal, Outpoint::from_value(seal)) {
                        j.record_closure(ClosureSubject::Seal { txid: op.txid, vout: op.vout }, codes::SEAL_SPENT, now, view.tip_height, sp.spend_txid.as_deref())?;
                    }
                    refuse(codes::SEAL_SPENT, format!("revocation seal spent by {:?}", sp.spend_txid))
                }
            }
        }
    }
}

/// `seallink-credential-withdrawal/1` cause record: closed schema, `genesis`, exact
/// `credential_id`, and `typed_digest == frame commitment` (`CHAIN_FRAME_INVALID`).
pub fn check_withdrawal_doc(cfg: &LogsConfig, doc: &Value, record_id: &Hash32, frame_digest: &Hash32) -> RResult<()> {
    let bad = |d: &str| Refusal::new(codes::CHAIN_FRAME_INVALID, format!("withdrawal_doc: {d}"));
    sl_core::schemas().validate("schemas/credential.schema.json#/$defs/CredentialWithdrawal", doc).map_err(|e| bad(&e.to_string()))?;
    if doc.str_of("genesis") != Some(cfg.chain.pinned_genesis.as_str()) {
        return Err(bad("genesis mismatch"));
    }
    if doc.str_of("credential_id") != Some(sl_core::to_hex(record_id).as_str()) {
        return Err(bad("credential_id mismatch"));
    }
    if &sl_core::typed_digest(WITHDRAWAL_TYPE, doc) != frame_digest {
        return Err(bad("typed_digest does not match the withdrawal frame commitment"));
    }
    Ok(())
}

/// The SPEC-04 configuration of this verifier.
pub fn origin_config(cfg: &LogsConfig) -> OriginConfig {
    OriginConfig {
        chain: cfg.chain.clone(),
        trusted_origin_issuer_pins: cfg.trusted_origin_issuer_pins.clone(),
        required_depth: cfg.required_depth,
        max_automaton_steps: cfg.max_automaton_steps,
        enabled_modules: cfg.enabled_modules.clone(),
        allowed_fido2_origins: cfg.allowed_fido2_origins.clone(),
    }
}

/// Subject verification (SPEC-05 §4.1 item 3 / §4.2 step 5) at `at` (`None` = live, e.g.
/// revocable credentials; `Some(h_anchor)` for eternal / `log_tracked` with
/// `historical_existence_only`):
///
/// * `key`: nothing to resolve;
/// * `name`: `subject.name_pin` resolved at `at` (`NAME_NOT_FOUND`, `NAME_OWNER_MISMATCH`, ...),
///   then the origin gate (an origin-bound name needs its `origin_bundle`; the effective binding
///   must be the pinned name: `ORIGIN_BINDING_INVALID`);
/// * `origin`: a verified `origin_bundle` whose `id(origin) == subject.origin_id`
///   (`ORIGIN_UNVERIFIED` if missing / invalid / mismatched).
pub fn verify_subject(view: &ChainView, cfg: &LogsConfig, subject: &Value, at: Option<u64>, origin_bundle: Option<&Value>, journal: Option<&mut FencedJournal>) -> RResult<()> {
    let ocfg = origin_config(cfg);
    let bundle = origin_bundle.filter(|b| !b.is_null());
    let gopts = GateOptions { forbid_ward: false, at_height: at, historical_existence_only: at.is_some(), ..Default::default() };
    match subject.str_of("mode") {
        Some("key") => Ok(()),
        Some("name") => {
            let pin = subject.get("name_pin").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "subject.name_pin missing"))?;
            let name = pin.str_of("name").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "subject.name_pin.name missing"))?;
            let ropts = ResolveOptions {
                at_height: at,
                expected_registration: pin.get("registration").and_then(Outpoint::from_value),
                expected_owner_policy: pin.get("owner_policy").cloned(),
                max_history_steps: Some(cfg.chain.max_history_steps),
                defer_rebind_frames: bundle.is_some(),
                ..Default::default()
            };
            let resolved = resolve_name(view, &cfg.chain, name, &ropts)?;
            // SPEC-GAP LOGS-G12
            // A name subject is verified at `at` with its full origin status (SPEC-04 §6.1 item 4:
            // exact NamePin equality with the effective binding); existence-only applies to
            // `subject.mode = "origin"`.
            let g = GateOptions { historical_existence_only: false, ..gopts };
            origin_gate(view, &ocfg, Some(&resolved), bundle, &g, journal).map(|_| ())
        }
        Some("origin") => {
            let oid = subject.str_of("origin_id").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "subject.origin_id missing"))?;
            let g = GateOptions { require_origin: true, expected_origin_id: Some(oid.to_string()), ..gopts };
            origin_gate(view, &ocfg, None, bundle, &g, journal).map(|_| ())
        }
        _ => refuse(codes::WIRE_MEMBER, "unknown subject.mode"),
    }
}

/// Height window `not_before_height <= tip < not_after_height` and calendar window
/// `now < not_after_unix` (`CRED_WINDOW_CLOSED`).
// SPEC-GAP LOGS-G13
pub fn check_windows(view: &ChainView, payload: &Value) -> RResult<()> {
    let tip = view.tip_height.unwrap_or(0);
    if let Some(nb) = payload.u64_of("not_before_height") {
        if tip < nb {
            return refuse(codes::CRED_WINDOW_CLOSED, format!("tip {tip} < not_before_height {nb}"));
        }
    }
    if let Some(na) = payload.u64_of("not_after_height") {
        if tip >= na {
            return refuse(codes::CRED_WINDOW_CLOSED, format!("tip {tip} >= not_after_height {na}"));
        }
    }
    if let Some(nu) = payload.u64_of("not_after_unix") {
        let now = view.now.unwrap_or(u64::MAX);
        if now >= nu {
            return refuse(codes::CRED_WINDOW_CLOSED, format!("now {now} >= not_after_unix {nu}"));
        }
    }
    Ok(())
}
