//! Log scope membership (RFC 9162 `checkpoints_proof` into the verified head or an authenticated
//! predecessor terminal), batch inclusion, and `seallink-log-revocation/1` /
//! `seallink-log-reinstatement/1` state records with optional `StateRecordInclusion`
//! (SPEC-05 §6 items 2–3).

use crate::checkpoint::{anchor_checkpoint, check_object_chain_cp, verify_log_signer, Checkpoint};
use crate::env::{check_object_chain, frame_err, frame_invalid, remap_except_propagated, LogsConfig};
use crate::logcp::VerifiedCheckpoint;
use sl_chain::{ChainView, FencedJournal, Outpoint};
use sl_core::{codes, Hash32, Value};
use sl_journal::{RResult, Refusal};
use sl_merkle::batch::verify_batch_inclusion;
use sl_merkle::log::{log_entry_digest, LogEntryKind};
use sl_merkle::rfc9162::{checkpoint_leaf, CheckpointsInclusionProof};
use sl_merkle::MerkleProof;

/// Revocation record type.
pub const REVOCATION_TYPE: &str = "seallink-log-revocation/1";
/// Reinstatement record type.
pub const REINSTATEMENT_TYPE: &str = "seallink-log-reinstatement/1";

/// The verified head of a log and its authenticated handover lineage: the set of logs whose
/// entries a proof may reference.
#[derive(Clone, Copy, Debug)]
pub struct LogScope<'a> {
    pub head: &'a VerifiedCheckpoint,
}

/// `(log_id, terminal seq, terminal object_id, checkpoints_root)` of one log in scope.
struct ScopeEntry {
    seq: Option<u64>,
    object_id: Option<Hash32>,
    checkpoints_root: Option<Hash32>,
    height: Option<u64>,
}

impl<'a> LogScope<'a> {
    /// New scope.
    pub fn new(head: &'a VerifiedCheckpoint) -> LogScope<'a> {
        LogScope { head }
    }
    /// `true` iff `log_id` is the head's log or an authenticated predecessor.
    pub fn contains(&self, log_id: &Hash32) -> bool {
        &self.head.cp.log_id == log_id || self.head.lineage.contains(log_id)
    }
    /// Every log id in scope (head first).
    pub fn log_ids(&self) -> Vec<Hash32> {
        let mut v = vec![self.head.cp.log_id];
        v.extend(self.head.lineage.preds.iter().map(|p| p.log_id));
        v
    }
    /// Head confirmation height `h_head`.
    pub fn head_height(&self) -> u64 {
        self.head.anchor.height
    }
    /// Issuer identity of the log.
    pub fn issuer(&self) -> (&str, &Outpoint) {
        self.head.cp.issuer_id()
    }
    /// Role of the log.
    pub fn role(&self) -> &str {
        &self.head.cp.role
    }

    fn entry(&self, log_id: &Hash32) -> Option<ScopeEntry> {
        if &self.head.cp.log_id == log_id {
            let c = &self.head.cp;
            return Some(ScopeEntry { seq: Some(c.seq), object_id: Some(c.object_id), checkpoints_root: Some(c.checkpoints_root), height: Some(self.head.anchor.height) });
        }
        self.head.lineage.find(log_id).map(|p| ScopeEntry { seq: p.seq, object_id: p.object_id, checkpoints_root: p.checkpoints_root, height: p.height })
    }

    /// Prove that `cp` is the head, an authenticated predecessor terminal, or an ancestor of one
    /// via `proof` (`CheckpointsInclusionProof`: `leaf_index == cp.seq - 1`, `tree_size ==
    /// terminal.seq - 1`, leaf `C = H_tag(ckpt-leaf, be64(seq) || object_id(cp.payload))`)
    /// (`CHAIN_FRAME_INVALID`).
    pub fn prove_member(&self, cp: &Checkpoint, proof: Option<&Value>) -> RResult<()> {
        let e = self.entry(&cp.log_id).ok_or_else(|| frame_invalid(format!("checkpoint log {} is not the head log or an authenticated predecessor", cp.log_id_hex())))?;
        if e.object_id == Some(cp.object_id) && e.seq == Some(cp.seq) {
            return Ok(());
        }
        let (Some(seq), Some(root)) = (e.seq, e.checkpoints_root) else { return frame_err("log in scope without a checkpoints_root") };
        if cp.seq >= seq {
            return frame_err(format!("checkpoint seq {} is not an ancestor of seq {seq}", cp.seq));
        }
        let p = proof.ok_or_else(|| frame_invalid("checkpoints_proof missing for an ancestor checkpoint"))?;
        let p = CheckpointsInclusionProof::from_json(p).map_err(|e| frame_invalid(format!("checkpoints_proof: {e}")))?;
        if p.leaf_index + 1 != cp.seq || p.tree_size + 1 != seq {
            return frame_err(format!("checkpoints_proof (leaf {}, size {}) does not place seq {} under seq {seq}", p.leaf_index, p.tree_size, cp.seq));
        }
        p.verify(&checkpoint_leaf(cp.seq, &cp.object_id), &root).map_err(|e| frame_invalid(format!("checkpoints_proof: {e}")))
    }

    /// Confirmation height of the scope entry of `log_id` (head or predecessor terminal).
    pub fn entry_height(&self, log_id: &Hash32) -> Option<u64> {
        self.entry(log_id).and_then(|e| e.height)
    }
}

/// `batch_proof` (`BatchMerkleProof`) proves `H_tag(log-entry, kind || content_addr)` in
/// `batch_root` (`CHAIN_FRAME_INVALID`).
pub fn check_batch_inclusion(proof: Option<&Value>, kind: LogEntryKind, content_addr: &Hash32, batch_root: &Hash32) -> RResult<()> {
    let p = proof.ok_or_else(|| frame_invalid("batch_proof missing"))?;
    let p = MerkleProof::from_json(p).map_err(|e| frame_invalid(format!("batch_proof: {e}")))?;
    verify_batch_inclusion(&p, &log_entry_digest(kind, content_addr), batch_root).map_err(|e| frame_invalid(format!("batch_proof: {e}")))
}

/// Kind of a verified state record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    Revocation,
    Reinstatement,
}

/// A wire-valid state record.
#[derive(Clone, Debug)]
pub struct StateRecord {
    pub env: Value,
    pub kind: RecordKind,
    pub content_addr: Hash32,
    pub log_id: Hash32,
    pub role: String,
    pub denial_key: String,
    pub state_seq: u64,
    pub prev_record_id: Option<Hash32>,
    pub issuer: Value,
    pub issuer_name: String,
    pub issuer_registration: Outpoint,
}

impl StateRecord {
    /// SPEC-01 §7 pipeline over a `LogStateRecord` (`WIRE_*`) and parse.
    pub fn verify_wire(env: &Value, cfg: &LogsConfig) -> RResult<StateRecord> {
        let ty = env.get("payload").and_then(|p| p.str_of("type")).unwrap_or_default();
        let kind = match ty {
            REVOCATION_TYPE => RecordKind::Revocation,
            REINSTATEMENT_TYPE => RecordKind::Reinstatement,
            _ => return Err(Refusal::new(codes::WIRE_TYPE, format!("state record type {ty:?}"))),
        };
        sl_wire::verify_wire_value(env, &cfg.wire_options().expect_type(ty)).map_err(Refusal::from)?;
        let p = env.get("payload").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "state record without payload"))?;
        let bad = |m: &str| Refusal::new(codes::WIRE_MEMBER, format!("state record {m}"));
        let issuer = p.get("issuer").cloned().ok_or_else(|| bad("issuer"))?;
        Ok(StateRecord {
            kind,
            content_addr: sl_core::content_addr(env),
            log_id: p.str_of("log_id").and_then(sl_core::hex32).ok_or_else(|| bad("log_id"))?,
            role: p.str_of("role").ok_or_else(|| bad("role"))?.to_string(),
            denial_key: p.str_of("denial_key").ok_or_else(|| bad("denial_key"))?.to_string(),
            state_seq: p.u64_of("state_seq").ok_or_else(|| bad("state_seq"))?,
            prev_record_id: p.str_of("prev_record_id").and_then(sl_core::hex32),
            issuer_name: issuer.str_of("name").ok_or_else(|| bad("issuer.name"))?.to_string(),
            issuer_registration: issuer.get("registration").and_then(Outpoint::from_value).ok_or_else(|| bad("issuer.registration"))?,
            issuer,
            env: env.clone(),
        })
    }
    /// Batch entry kind (`0x02` / `0x03`).
    pub fn entry_kind(&self) -> LogEntryKind {
        match self.kind {
            RecordKind::Revocation => LogEntryKind::Revocation,
            RecordKind::Reinstatement => LogEntryKind::Reinstatement,
        }
    }
}

/// A verified `StateRecordInclusion`: the introducing checkpoint and its height `h_intro`.
#[derive(Clone, Debug)]
pub struct Inclusion {
    pub checkpoint: Checkpoint,
    pub txid: String,
    pub height: u64,
}

/// Verify a `StateRecordInclusion` of `rec` (`CHAIN_FRAME_INVALID` unless a propagated code):
/// closed shape, a confirmed signed checkpoint in scope (`checkpoints_proof` membership) whose
/// `batch_root` includes `H_tag(log-entry, 0x02|0x03 || content_addr(rec))`, at
/// `h_intro <= h_head`.
pub fn verify_inclusion(view: &ChainView, cfg: &LogsConfig, scope: &LogScope<'_>, rec: &StateRecord, inc: &Value, only_log: Option<&Hash32>) -> RResult<Inclusion> {
    sl_core::schemas().validate("schemas/log.schema.json#/$defs/StateRecordInclusion", inc).map_err(|e| frame_invalid(format!("state_record_inclusion malformed: {e}")))?;
    let cp = Checkpoint::verify_wire(inc.get("checkpoint").unwrap_or(&Value::Null), cfg).map_err(|r| frame_invalid(format!("state_record_inclusion checkpoint: {r}")))?;
    let txid = inc.str_of("checkpoint_txid").unwrap_or_default().to_string();
    if let Some(l) = only_log {
        if &cp.log_id != l {
            return frame_err("state_record_inclusion checkpoint belongs to another log");
        }
    }
    let ctx = |r: Refusal| remap_except_propagated(r.context("state_record_inclusion"), codes::CHAIN_FRAME_INVALID);
    check_object_chain_cp(view, cfg, &cp).map_err(ctx)?;
    if cp.role != scope.role() || cp.issuer_id() != scope.issuer() {
        return frame_err("state_record_inclusion checkpoint has another role / issuer");
    }
    let a = anchor_checkpoint(view, cfg, &cp, &txid, codes::CHAIN_FRAME_INVALID).map_err(ctx)?;
    verify_log_signer(view, cfg, &cp.issuer, &cp.env, &cp.role, a.height, None).map_err(ctx)?;
    check_batch_inclusion(inc.get("batch_proof"), rec.entry_kind(), &rec.content_addr, &cp.batch_root)?;
    scope.prove_member(&cp, inc.get("checkpoints_proof"))?;
    if a.height > scope.head_height() {
        return frame_err("state_record_inclusion confirmed after the head checkpoint");
    }
    Ok(Inclusion { checkpoint: cp, txid, height: a.height })
}

/// A verified SMT leaf record.
#[derive(Clone, Debug)]
pub struct VerifiedRecord {
    pub record: StateRecord,
    /// Height its signature was verified at (`h_intro` or `h_head`).
    pub signed_at: u64,
    pub inclusion: Option<Inclusion>,
}

/// Verify the record committed by an `included` SMT leaf (`value == content_addr(rec)`), its
/// binding to the key, role, issuer and a log in scope (`CHAIN_FRAME_INVALID`), its optional
/// inclusion, and its `link.<role>` signature / `0x0b` at `h_intro` (else `h_head`), whose
/// refusals propagate.
#[allow(clippy::too_many_arguments)]
pub fn verify_leaf_record(view: &ChainView, cfg: &LogsConfig, scope: &LogScope<'_>, env: Option<&Value>, inclusion: Option<&Value>, key_str: &str, value: &Hash32, journal: Option<&mut FencedJournal>) -> RResult<VerifiedRecord> {
    let env = env.ok_or_else(|| frame_invalid("included SMT leaf without its state record"))?;
    let rec = StateRecord::verify_wire(env, cfg).map_err(|r| frame_invalid(format!("state record: {r}")))?;
    if &rec.content_addr != value {
        return frame_err("SMT leaf value != content_addr(state record)");
    }
    check_object_chain(view, cfg, env).map_err(|r| frame_invalid(format!("state record: {r}")))?;
    if rec.denial_key != key_str || rec.role != scope.role() || !scope.contains(&rec.log_id) || (rec.issuer_name.as_str(), &rec.issuer_registration) != scope.issuer() {
        return frame_err("state record does not bind this key / role / log lineage / issuer");
    }
    let inc = match inclusion {
        Some(i) => Some(verify_inclusion(view, cfg, scope, &rec, i, None)?),
        None => None,
    };
    let h = inc.as_ref().map(|i| i.height).unwrap_or(scope.head_height());
    verify_log_signer(view, cfg, &rec.issuer, &rec.env, &rec.role, h, journal)?;
    Ok(VerifiedRecord { record: rec, signed_at: h, inclusion: inc })
}
