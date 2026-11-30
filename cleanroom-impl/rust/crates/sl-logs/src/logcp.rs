//! `verify_log_checkpoint` (RUNNERS.md §4.5 `log_checkpoint`, SPEC-05 §6 items 1–2).

use crate::checkpoint::{anchor_checkpoint, check_genesis_seal, check_head_fresh, check_layout, check_object_chain_cp, check_prev_checkpoint, verify_log_signer, walk_seal_chain, Anchored, Checkpoint, WalkEnd};
use crate::env::{frame_err, Budget, LogsConfig};
use crate::head::{apply_head, log_closed, HeadEffect, LogHead};
use crate::lineage::{authenticate_lineage, Lineage};
use sl_chain::{ChainView, FencedJournal};
use sl_core::{codes, Value};
use sl_journal::{refuse, RResult};

/// Inputs of [`verify_log_checkpoint`].
#[derive(Clone, Debug, Default)]
pub struct CheckpointRequest<'a> {
    /// The `seallink-log-checkpoint/1` envelope.
    pub checkpoint: Option<&'a Value>,
    /// Anchoring transaction id.
    pub txid: &'a str,
    /// Verified as the current log head (head freshness applies). Default `true`.
    pub is_head: bool,
    /// Walk the `log_seal` chain back to genesis / the persisted head. Default `true`.
    pub walk: bool,
    /// Persist the head into the journal (when one is supplied). Default `true`.
    pub persist_head: bool,
    /// Optional `genesis_seal` (`Seal`) for `seq == 1`.
    pub genesis_seal: Option<&'a Value>,
    /// Optional `prev_checkpoint` (+ txid).
    pub prev_checkpoint: Option<&'a Value>,
    pub prev_checkpoint_txid: Option<&'a str>,
    /// `predecessor_chain[]` (`PredecessorTerminalCheckpoint` objects, nearest first).
    pub predecessor_chain: &'a [Value],
    /// Code for a checkpoint transaction that is not confirmed (default `CRED_ANCHOR_MISSING`).
    pub missing_code: Option<&'static str>,
}

impl<'a> CheckpointRequest<'a> {
    /// A head-verification request for `(checkpoint, txid)` with the defaults.
    pub fn head(checkpoint: &'a Value, txid: &'a str) -> CheckpointRequest<'a> {
        CheckpointRequest { checkpoint: Some(checkpoint), txid, is_head: true, walk: true, persist_head: true, ..Default::default() }
    }
}

/// A verified checkpoint.
#[derive(Clone, Debug)]
pub struct VerifiedCheckpoint {
    pub cp: Checkpoint,
    pub anchor: Anchored,
    pub lineage: Lineage,
    pub walk: Option<WalkEnd>,
    pub head_effect: HeadEffect,
}

impl VerifiedCheckpoint {
    /// Confirmation height `h_cp`.
    pub fn height(&self) -> u64 {
        self.anchor.height
    }
}

/// `verify_log_checkpoint(...)`, in order:
///
/// 1. SPEC-01 §7 wire pipeline (`WIRE_*`); `(network, genesis)` (`CHAIN_MISMATCH`);
/// 2. durable log closure of `log_id` (`LOG_COMPROMISED`);
/// 3. confirmed `0x14` anchor at `vout 0` committing `content_addr(cp)` (`CRED_ANCHOR_MISSING` /
///    `CHAIN_FRAME_INVALID`), depth `>= max(required_depth, operator_min_depth)`
///    (`CHAIN_DEPTH_INSUFFICIENT`);
/// 4. `link.<role>` signer and `issuer.owner_policy` at `h_cp`, `0x0b` (`NAME_*`,
///    `WIRE_SIGNATURE`, `CRED_ISSUER_CLOSED`);
/// 5. root invariants, handover lineage (`LOG_COMPROMISED` on a closed predecessor) and the
///    unconditional `log_id` recomputation (`CHAIN_FRAME_INVALID`);
/// 6. output layout, optional `genesis_seal` / `prev_checkpoint` cross-checks, the `log_seal`
///    walk (budgeted), head freshness (`CHAIN_FRAME_INVALID`);
/// 7. persisted head: advancing past a terminal head, stale `seq`, same-`seq` equivocation
///    (durable `LOG_COMPROMISED`), honest RBF / reorg re-anchoring, persistence
///    (`CHAIN_UNHEALTHY` without `block_hash`).
pub fn verify_log_checkpoint(view: &ChainView, cfg: &LogsConfig, req: &CheckpointRequest<'_>, mut journal: Option<&mut FencedJournal>, budget: &mut Budget) -> RResult<VerifiedCheckpoint> {
    let env = req.checkpoint.ok_or_else(|| sl_journal::Refusal::new(codes::CHAIN_FRAME_INVALID, "checkpoint missing"))?;
    let cp = Checkpoint::verify_wire(env, cfg)?;
    check_object_chain_cp(view, cfg, &cp)?;
    let lid = cp.log_id_hex();
    if log_closed(journal.as_deref(), &lid) {
        return refuse(codes::LOG_COMPROMISED, format!("log {lid} is closed (LOG_COMPROMISED)"));
    }
    let anchor = anchor_checkpoint(view, cfg, &cp, req.txid, req.missing_code.unwrap_or(codes::CRED_ANCHOR_MISSING))?;
    verify_log_signer(view, cfg, &cp.issuer, &cp.env, &cp.role, anchor.height, journal.as_deref_mut())?;
    cp.check_roots()?;
    let lineage = authenticate_lineage(view, cfg, &cp, req.predecessor_chain, journal.as_deref(), budget)?;
    let pred = cp.predecessor_log_id.map(|p| (p, lineage.pred_term_dr().expect("authenticated lineage is non-empty")));
    if cp.expected_log_id(pred)? != cp.log_id {
        return frame_err("log_id does not recompute from (genesis, genesis_seal_outpoint, issuer, network, role, predecessor)");
    }
    check_layout(view, &cp, req.txid)?;
    if let Some(gs) = req.genesis_seal {
        check_genesis_seal(view, &cp, gs)?;
    }
    if let Some(pc) = req.prev_checkpoint {
        check_prev_checkpoint(view, cfg, &cp, pc, req.prev_checkpoint_txid)?;
    }
    let ex_head = LogHead::lookup(journal.as_deref(), &lid);
    if let Some(h) = &ex_head {
        if h.is_terminal() && h.max_seq.is_some_and(|m| cp.seq > m) {
            return frame_err(format!("log {lid} already ended at terminal seq {:?}", h.max_seq));
        }
    }
    let walk = if req.walk { Some(walk_seal_chain(view, &cp, req.txid, ex_head.as_ref(), budget)?) } else { None };
    if req.is_head {
        check_head_fresh(view, cfg, &cp, req.txid)?;
    }
    let head_effect = match journal {
        Some(j) if req.is_head => apply_head(j, view, &cp, &anchor, req.persist_head)?,
        _ => HeadEffect::None,
    };
    Ok(VerifiedCheckpoint { cp, anchor, lineage, walk, head_effect })
}
