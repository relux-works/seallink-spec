//! `log_tracked` items (SPEC-05 §4.2 step 4, §5 item 3.2, §7 item 2): `0x14` batch inclusion of a
//! credential / notary act / release at its confirming checkpoint (`h_anchor = h_cp`), the
//! ancestor chain into a fresh head checkpoint (or an authenticated predecessor terminal),
//! heartbeat freshness, `expected_log_id`, and canonical SMT denial proofs.

use crate::checkpoint::{anchor_checkpoint, check_object_chain_cp, verify_log_signer, Checkpoint};
use crate::env::{frame_err, frame_invalid, Budget, LogsConfig};
use crate::logcp::{verify_log_checkpoint, CheckpointRequest, VerifiedCheckpoint};
use crate::records::{check_batch_inclusion, verify_leaf_record, LogScope, RecordKind, VerifiedRecord};
use sl_chain::{ChainView, FencedJournal, Outpoint};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult, Refusal};
use sl_merkle::log::LogEntryKind;
use sl_merkle::smt::{SmtProof, SmtState};

/// The `log_ctx` / ticket-entry members describing where an item is logged.
#[derive(Clone, Copy, Debug)]
pub struct LogCtx<'a> {
    pub checkpoint: &'a Value,
    pub checkpoint_txid: &'a str,
    pub batch_proof: Option<&'a Value>,
    pub head_checkpoint: Option<&'a Value>,
    pub head_checkpoint_txid: Option<&'a str>,
    pub checkpoints_proof: Option<&'a Value>,
    pub predecessor_chain: &'a [Value],
}

impl<'a> LogCtx<'a> {
    /// Read the members of a `log_ctx` object (or a `NotarizationTicketEntry` / ticket release
    /// prefix via `prefix`, e.g. `"release_"`). Missing `checkpoint` / `checkpoint_txid`, or a
    /// `head_checkpoint` without its txid, refuses `CHAIN_FRAME_INVALID`.
    // SPEC-GAP LOGS-G2
    pub fn from_value(v: &'a Value, prefix: &str) -> RResult<LogCtx<'a>> {
        let k = |s: &str| format!("{prefix}{s}");
        let checkpoint = v.get(&k("checkpoint")).ok_or_else(|| frame_invalid("log context without checkpoint"))?;
        let checkpoint_txid = v.str_of(&k("checkpoint_txid")).ok_or_else(|| frame_invalid("log context without checkpoint_txid"))?;
        let head_checkpoint = v.get(&k("head_checkpoint"));
        let head_checkpoint_txid = v.str_of(&k("head_checkpoint_txid"));
        if head_checkpoint.is_some() != head_checkpoint_txid.is_some() {
            return frame_err("head_checkpoint and head_checkpoint_txid must be supplied together");
        }
        Ok(LogCtx {
            checkpoint,
            checkpoint_txid,
            batch_proof: v.get(&k("batch_proof")),
            head_checkpoint,
            head_checkpoint_txid,
            checkpoints_proof: v.get(&k("checkpoints_proof")),
            predecessor_chain: v.get(&k("predecessor_chain")).and_then(Value::as_array).map(|a| a.as_slice()).unwrap_or(&[]),
        })
    }
}

/// One SMT denial key to check against the head's `denials_root`.
#[derive(Clone, Debug)]
pub struct DenialCheck<'a> {
    /// `act:<id>|*`, `rel:<id>|*`, `cred:<id>|*`, `target:<id>|*`.
    pub key: String,
    pub proof: Option<&'a Value>,
    pub record: Option<&'a Value>,
    pub inclusion: Option<&'a Value>,
    /// A missing proof refuses `CHAIN_FRAME_INVALID` (else the key is skipped).
    pub required: bool,
}

/// Outcome of one denial key.
#[derive(Clone, Debug)]
pub enum DenialState {
    /// No proof supplied for an optional key.
    Unchecked,
    Absent,
    /// Included at a reinstatement record (admitted iff `allow_reinstatement`).
    Reinstated(Box<VerifiedRecord>),
    /// Included at a revocation record.
    Revoked(Box<VerifiedRecord>),
}

impl DenialState {
    /// `true` iff the key is actively denied under `allow_reinstatement`.
    pub fn denied(&self, allow_reinstatement: bool) -> bool {
        match self {
            DenialState::Revoked(_) => true,
            DenialState::Reinstated(_) => !allow_reinstatement,
            _ => false,
        }
    }
}

/// Verify one SMT denial proof against `root` (`CHAIN_FRAME_INVALID` for a missing required /
/// malformed / non-canonical proof or a key / root mismatch) and its leaf record.
pub fn check_denial(view: &ChainView, cfg: &LogsConfig, scope: &LogScope<'_>, d: &DenialCheck<'_>, journal: Option<&mut FencedJournal>) -> RResult<DenialState> {
    let Some(pv) = d.proof else {
        if d.required {
            return frame_err(format!("SMT proof for {} missing", d.key));
        }
        return Ok(DenialState::Unchecked);
    };
    sl_core::schemas().validate("schemas/log.schema.json#/$defs/SmtProof", pv).map_err(|e| frame_invalid(format!("SmtProof malformed: {e}")))?;
    let p = SmtProof::from_json(pv).map_err(|e| frame_invalid(format!("SmtProof: {e}")))?;
    if p.key_str != d.key {
        return frame_err(format!("SmtProof key {} != expected {}", p.key_str, d.key));
    }
    p.verify_against(&scope.head.cp.denials_root).map_err(|e| frame_invalid(format!("SmtProof {} against head denials_root: {e}", d.key)))?;
    match p.state {
        SmtState::Absent => Ok(DenialState::Absent),
        SmtState::Included(v) => {
            let r = verify_leaf_record(view, cfg, scope, d.record, d.inclusion, &d.key, &v, journal)?;
            Ok(match r.record.kind {
                RecordKind::Revocation => DenialState::Revoked(Box::new(r)),
                RecordKind::Reinstatement => DenialState::Reinstated(Box::new(r)),
            })
        }
    }
}

/// A `log_tracked` item.
#[derive(Clone, Debug)]
pub struct LogItem<'a> {
    /// `cred`, `notary`, `release`.
    pub role: &'a str,
    /// `content_addr` of the item (batched as `0x01`).
    pub content_addr: Hash32,
    /// `payload.log_id` of the item.
    pub log_id: Hash32,
    /// `(issuer.name, issuer.registration)` of the item.
    pub issuer_name: String,
    pub issuer_registration: Outpoint,
}

/// Options of [`verify_log_item`].
#[derive(Clone, Debug, Default)]
pub struct LogItemOptions {
    /// Verifier-pinned `expected_log_id` (shadow-log defense).
    pub expected_log_id: Option<Hash32>,
    /// `heartbeat_max_blocks` for non-terminal heads.
    pub heartbeat_max_blocks: Option<u64>,
}

/// A verified `log_tracked` item.
#[derive(Clone, Debug)]
pub struct VerifiedItem {
    /// The confirming checkpoint (`h_anchor = h_cp`).
    pub item_cp: Checkpoint,
    pub h_cp: u64,
    /// The verified head.
    pub head: VerifiedCheckpoint,
}

impl VerifiedItem {
    /// The log scope (head + lineage).
    pub fn scope(&self) -> LogScope<'_> {
        LogScope::new(&self.head)
    }
}

/// Verify a `log_tracked` item's log placement (in order):
///
/// 1. the confirming checkpoint: wire (`CHAIN_FRAME_INVALID`), `(network, genesis)`, same
///    `log_id` / `role` / issuer `(name, registration)` as the item (`CHAIN_FRAME_INVALID`),
///    `0x01 || content_addr(item)` in its `batch_root` (`CHAIN_FRAME_INVALID`);
/// 2. the head (`head_checkpoint`, else the confirming checkpoint itself) through
///    [`verify_log_checkpoint`] as the current head (anchor, signer, lineage via
///    `predecessor_chain`, walk, freshness, persisted head);
/// 3. a distinct confirming checkpoint is anchored (`CRED_ANCHOR_MISSING`), signed at its own
///    height, and proven in scope (`checkpoints_proof`, `CHAIN_FRAME_INVALID`);
/// 4. `expected_log_id` names the head log or an authenticated predecessor
///    (`CHAIN_FRAME_INVALID`); heartbeat `tip - h_head <= heartbeat_max_blocks` unless the head
///    is terminal (`CRED_WINDOW_CLOSED`).
pub fn verify_log_item(view: &ChainView, cfg: &LogsConfig, item: &LogItem<'_>, ctx: &LogCtx<'_>, opts: &LogItemOptions, mut journal: Option<&mut FencedJournal>, budget: &mut Budget) -> RResult<VerifiedItem> {
    let item_cp = Checkpoint::verify_wire(ctx.checkpoint, cfg).map_err(|r| frame_invalid(format!("log_ctx checkpoint: {r}")))?;
    check_object_chain_cp(view, cfg, &item_cp)?;
    if item_cp.log_id != item.log_id || item_cp.role != item.role || item_cp.issuer_name != item.issuer_name || item_cp.issuer_registration != item.issuer_registration {
        return frame_err("log_ctx checkpoint log_id / role / issuer differs from the item");
    }
    check_batch_inclusion(ctx.batch_proof, LogEntryKind::Issue, &item.content_addr, &item_cp.batch_root)?;
    let nested = |r: Refusal| if r.code.starts_with("WIRE_") { frame_invalid(format!("head checkpoint: {r}")) } else { r };
    let (head_env, head_txid) = match (ctx.head_checkpoint, ctx.head_checkpoint_txid) {
        (Some(h), Some(t)) => (h, t),
        _ => (ctx.checkpoint, ctx.checkpoint_txid),
    };
    let req = CheckpointRequest { predecessor_chain: ctx.predecessor_chain, ..CheckpointRequest::head(head_env, head_txid) };
    let head = verify_log_checkpoint(view, cfg, &req, journal.as_deref_mut(), budget).map_err(nested)?;
    let h_cp = if head.cp.object_id == item_cp.object_id && head_txid == ctx.checkpoint_txid {
        head.anchor.height
    } else {
        let a = anchor_checkpoint(view, cfg, &item_cp, ctx.checkpoint_txid, codes::CRED_ANCHOR_MISSING)?;
        verify_log_signer(view, cfg, &item_cp.issuer, &item_cp.env, &item_cp.role, a.height, journal)?;
        LogScope::new(&head).prove_member(&item_cp, ctx.checkpoints_proof)?;
        if a.height > head.anchor.height {
            return frame_err("confirming checkpoint confirmed after the head");
        }
        a.height
    };
    if let Some(e) = &opts.expected_log_id {
        if !LogScope::new(&head).contains(e) {
            return frame_err(format!("expected_log_id {} is neither the head log nor an authenticated predecessor", sl_core::to_hex(e)));
        }
    }
    if let Some(hb) = opts.heartbeat_max_blocks {
        if !head.cp.terminal {
            let tip = view.tip_height.unwrap_or(0);
            let age = tip.saturating_sub(head.anchor.height);
            if age > hb {
                return refuse(codes::CRED_WINDOW_CLOSED, format!("log head age {age} blocks > heartbeat_max_blocks {hb}"));
            }
        }
    }
    Ok(VerifiedItem { item_cp, h_cp, head })
}

/// `true` iff an SMT `DenialState` list denies under `allow_reinstatement`.
pub fn first_denied(states: &[DenialState], allow_reinstatement: bool) -> Option<&DenialState> {
    states.iter().find(|s| s.denied(allow_reinstatement))
}

/// Check `denials` against the verified item's head; an active revocation (or a reinstatement
/// with `allow_reinstatement == false`) refuses non-closing `LOG_ENTRY_REVOKED` (zero closure).
pub fn check_item_denials(view: &ChainView, cfg: &LogsConfig, v: &VerifiedItem, denials: &[DenialCheck<'_>], allow_reinstatement: bool, mut journal: Option<&mut FencedJournal>) -> RResult<Vec<DenialState>> {
    let scope = v.scope();
    let mut out = Vec::new();
    for d in denials {
        let st = check_denial(view, cfg, &scope, d, journal.as_deref_mut())?;
        if st.denied(allow_reinstatement) {
            return refuse(codes::LOG_ENTRY_REVOKED, format!("{} is {} in the log denials_root", d.key, if matches!(st, DenialState::Revoked(_)) { "revoked" } else { "reinstated (reinstatement disallowed)" }));
        }
        out.push(st);
    }
    Ok(out)
}
