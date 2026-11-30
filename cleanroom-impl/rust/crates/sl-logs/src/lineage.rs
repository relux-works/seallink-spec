//! Authenticated log handover (SPEC-05 §6 items 1–2): iterative, bottom-up authentication of the
//! `predecessor_chain` (`<= 64` hops, no trailing unused entries) and/or persisted terminal
//! `journal.log_heads`, yielding `pred_term_dr` for `log_id` recomputation.

use crate::checkpoint::{anchor_checkpoint, check_layout, check_object_chain_cp, verify_log_signer, walk_seal_chain, Checkpoint};
use crate::env::{frame_err, frame_invalid, remap_except_propagated, Budget, LogsConfig};
use crate::head::{log_closed, LogHead};
use sl_chain::{ChainView, FencedJournal, Outpoint};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult};
use std::collections::BTreeSet;

/// Maximum handover hops (`predecessor_chain.maxItems`).
pub const MAX_HOPS: usize = 64;

/// One authenticated predecessor log (nearest first in [`Lineage::preds`]).
#[derive(Clone, Debug)]
pub struct PredLink {
    pub log_id: Hash32,
    /// `denials_root` of its terminal checkpoint (`pred_term_dr` for its successor).
    pub terminal_denials_root: Hash32,
    /// `checkpoints_root` of its terminal checkpoint.
    pub checkpoints_root: Option<Hash32>,
    /// Terminal checkpoint `seq` and `object_id`.
    pub seq: Option<u64>,
    pub object_id: Option<Hash32>,
    /// The terminal checkpoint, when presented (not journal-sourced).
    pub checkpoint: Option<Checkpoint>,
    pub txid: Option<String>,
    /// Confirmation height of the terminal checkpoint (when known).
    pub height: Option<u64>,
}

impl PredLink {
    /// Hex `log_id`.
    pub fn log_id_hex(&self) -> String {
        sl_core::to_hex(&self.log_id)
    }
}

/// The authenticated handover lineage of a checkpoint.
#[derive(Clone, Debug, Default)]
pub struct Lineage {
    pub preds: Vec<PredLink>,
}

impl Lineage {
    /// `pred_term_dr` of the immediate predecessor.
    pub fn pred_term_dr(&self) -> Option<Hash32> {
        self.preds.first().map(|p| p.terminal_denials_root)
    }
    /// The authenticated predecessor with this log id.
    pub fn find(&self, log_id: &Hash32) -> Option<&PredLink> {
        self.preds.iter().find(|p| &p.log_id == log_id)
    }
    /// `true` iff `log_id` is an authenticated predecessor.
    pub fn contains(&self, log_id: &Hash32) -> bool {
        self.find(log_id).is_some()
    }
}

enum Source<'a> {
    Presented(Checkpoint, &'a str),
    Journal(LogHead),
}

fn parse_presented<'a>(cfg: &LogsConfig, item: &'a Value) -> RResult<(Checkpoint, &'a str)> {
    let m = item.as_object().ok_or_else(|| frame_invalid("predecessor_chain entry is not an object"))?;
    if m.keys().any(|k| k != "checkpoint" && k != "checkpoint_txid") {
        return frame_err("predecessor_chain entry carries unknown members");
    }
    let txid = item.str_of("checkpoint_txid").filter(|t| sl_core::is_lower_hex(t, 64)).ok_or_else(|| frame_invalid("predecessor_chain entry without checkpoint_txid"))?;
    let cp = item.get("checkpoint").ok_or_else(|| frame_invalid("predecessor_chain entry without checkpoint"))?;
    let cp = Checkpoint::verify_wire(cp, cfg).map_err(|r| frame_invalid(format!("predecessor checkpoint: {r}")))?;
    Ok((cp, txid))
}


/// Authenticate the handover lineage of `succ` (`CHAIN_FRAME_INVALID` unless stated):
///
/// 1. no `predecessor_log_id`: `presented` must be empty;
/// 2. resolve `predecessor_log_id` iteratively: next presented entry (its `log_id` must equal the
///    expected id) else a persisted terminal log head, refusing closed logs (`LOG_COMPROMISED`),
///    cycles, more than 64 hops, unresolvable ids, and trailing unused entries;
/// 3. authenticate bottom-up: every presented predecessor is a confirmed, signed, handover
///    terminal checkpoint of the same `(issuer.name, issuer.registration, role)` whose `log_id`
///    recomputes under its own authenticated predecessor, whose seal chain walks back to its
///    genesis, and whose successor's `genesis_seal_outpoint == (T_terminal, 1)`.
pub fn authenticate_lineage(view: &ChainView, cfg: &LogsConfig, succ: &Checkpoint, presented: &[Value], journal: Option<&FencedJournal>, budget: &mut Budget) -> RResult<Lineage> {
    authenticate_lineage_with(view, cfg, succ, presented, journal, budget, true)
}

/// [`authenticate_lineage`]; with `strict_succ == false` the successor's own `seq == 1`
/// `predecessor_terminal_denials_root` / `denials_root` invariants are not enforced (fraud
/// proofs, where that very violation is what is being proven), only its genesis seal link.
pub fn authenticate_lineage_with(view: &ChainView, cfg: &LogsConfig, succ: &Checkpoint, presented: &[Value], journal: Option<&FencedJournal>, budget: &mut Budget, strict_succ: bool) -> RResult<Lineage> {
    let Some(first) = succ.predecessor_log_id else {
        if !presented.is_empty() {
            return frame_err("predecessor_chain supplied for a log without predecessor_log_id");
        }
        return Ok(Lineage::default());
    };
    // Resolution (nearest first).
    let mut seen: BTreeSet<Hash32> = BTreeSet::new();
    seen.insert(succ.log_id);
    let mut sources: Vec<Source<'_>> = Vec::new();
    let mut expected = Some(first);
    let mut idx = 0usize;
    while let Some(id) = expected {
        if sources.len() >= MAX_HOPS {
            return frame_err(format!("handover chain exceeds {MAX_HOPS} predecessor hops"));
        }
        if !seen.insert(id) {
            return frame_err("cyclic predecessor_log_id chain");
        }
        let hex = sl_core::to_hex(&id);
        if log_closed(journal, &hex) {
            return refuse(codes::LOG_COMPROMISED, format!("predecessor log {hex} is closed (LOG_COMPROMISED)"));
        }
        if idx < presented.len() {
            let (cp, txid) = parse_presented(cfg, &presented[idx])?;
            idx += 1;
            if cp.log_id != id {
                return frame_err(format!("predecessor_chain entry log_id {} != expected predecessor {hex}", cp.log_id_hex()));
            }
            expected = cp.predecessor_log_id;
            sources.push(Source::Presented(cp, txid));
        } else if let Some(h) = LogHead::lookup(journal, &hex) {
            expected = h.predecessor_log_id.as_deref().and_then(sl_core::hex32);
            if h.predecessor_log_id.is_some() && expected.is_none() {
                return frame_err("persisted predecessor_log_id malformed");
            }
            sources.push(Source::Journal(h));
        } else {
            return frame_err(format!("predecessor log {hex} not authenticated (no predecessor_chain entry or persisted terminal head)"));
        }
    }
    if idx < presented.len() {
        return frame_err(format!("{} trailing unused predecessor_chain entries", presented.len() - idx));
    }
    // Bottom-up authentication (oldest first).
    let mut links_rev: Vec<PredLink> = Vec::new();
    for src in sources.into_iter().rev() {
        let older = links_rev.last();
        let link = match src {
            Source::Presented(cp, txid) => authenticate_presented(view, cfg, succ, cp, txid, older, budget)?,
            Source::Journal(h) => {
                if !h.is_terminal() {
                    return frame_err(format!("persisted predecessor head {} is not terminal", h.log_id));
                }
                if h.issuer_name.as_deref() != Some(succ.issuer_name.as_str()) || h.issuer_registration.as_ref() != Some(&succ.issuer_registration) {
                    return frame_err(format!("persisted predecessor head {} belongs to another issuer", h.log_id));
                }
                if h.role.as_deref().is_some_and(|r| r != succ.role) {
                    return frame_err("persisted predecessor head has another role");
                }
                let log_id = sl_core::hex32(&h.log_id).ok_or_else(|| frame_invalid("persisted predecessor log_id malformed"))?;
                let dr = h.denials_root.as_deref().and_then(sl_core::hex32).ok_or_else(|| frame_invalid("persisted predecessor head without denials_root"))?;
                PredLink {
                    log_id,
                    terminal_denials_root: dr,
                    checkpoints_root: h.checkpoints_root.as_deref().and_then(sl_core::hex32),
                    seq: h.max_seq,
                    object_id: h.checkpoint_object_id.as_deref().and_then(sl_core::hex32),
                    checkpoint: None,
                    txid: h.checkpoint_txid.clone(),
                    height: h.confirmed_height,
                }
            }
        };
        links_rev.push(link);
    }
    let preds: Vec<PredLink> = links_rev.into_iter().rev().collect();
    // The successor's own handover link.
    let p0 = &preds[0];
    if strict_succ {
        check_handover_link(succ, p0)?;
    } else if let Some(t) = &p0.txid {
        if succ.genesis_seal_outpoint != Outpoint::new(t.as_str(), 1) {
            return frame_err("successor genesis_seal_outpoint != (predecessor terminal tx, 1)");
        }
    }
    Ok(Lineage { preds })
}

/// `succ.genesis_seal_outpoint == (T_pred_terminal, 1)`; at `seq == 1`
/// `predecessor_terminal_denials_root == denials_root == pred_term_dr`.
fn check_handover_link(succ: &Checkpoint, pred: &PredLink) -> RResult<()> {
    if let Some(t) = &pred.txid {
        if succ.genesis_seal_outpoint != Outpoint::new(t.as_str(), 1) {
            return frame_err("successor genesis_seal_outpoint != (predecessor terminal tx, 1)");
        }
    }
    if succ.seq == 1 {
        if succ.predecessor_terminal_denials_root != Some(pred.terminal_denials_root) {
            return frame_err("predecessor_terminal_denials_root != authenticated predecessor terminal denials_root");
        }
        if succ.denials_root != pred.terminal_denials_root {
            return frame_err("handover seq == 1 denials_root != predecessor_terminal_denials_root");
        }
    }
    Ok(())
}

fn authenticate_presented(view: &ChainView, cfg: &LogsConfig, succ: &Checkpoint, cp: Checkpoint, txid: &str, older: Option<&PredLink>, budget: &mut Budget) -> RResult<PredLink> {
    let lid = cp.log_id_hex();
    let ctx = |r: sl_journal::Refusal| remap_except_propagated(r.context(format!("predecessor {lid}")), codes::CHAIN_FRAME_INVALID);
    if !cp.is_handover() {
        return frame_err(format!("predecessor {lid} is not a handover terminal checkpoint"));
    }
    if cp.issuer_name != succ.issuer_name || cp.issuer_registration != succ.issuer_registration || cp.role != succ.role {
        return frame_err(format!("predecessor {lid} belongs to another issuer / role"));
    }
    check_object_chain_cp(view, cfg, &cp).map_err(ctx)?;
    let a = anchor_checkpoint(view, cfg, &cp, txid, codes::CHAIN_FRAME_INVALID).map_err(ctx)?;
    verify_log_signer(view, cfg, &cp.issuer, &cp.env, &cp.role, a.height, None).map_err(ctx)?;
    cp.check_roots().map_err(ctx)?;
    let pred = match (cp.predecessor_log_id, older) {
        (None, None) => None,
        (Some(p), Some(o)) if p == o.log_id => Some((p, o.terminal_denials_root)),
        _ => return frame_err(format!("predecessor {lid}: lineage mismatch")),
    };
    if cp.expected_log_id(pred)? != cp.log_id {
        return frame_err(format!("predecessor {lid}: log_id does not recompute"));
    }
    if let Some(o) = older {
        check_handover_link(&cp, o)?;
    }
    check_layout(view, &cp, txid).map_err(ctx)?;
    walk_seal_chain(view, &cp, txid, None, budget).map_err(ctx)?;
    Ok(PredLink {
        log_id: cp.log_id,
        terminal_denials_root: cp.denials_root,
        checkpoints_root: Some(cp.checkpoints_root),
        seq: Some(cp.seq),
        object_id: Some(cp.object_id),
        txid: Some(txid.to_string()),
        height: Some(a.height),
        checkpoint: Some(cp),
    })
}

/// `true` iff `log_id` names `head_log_id` or an authenticated predecessor in `lineage`.
pub fn in_lineage(head_log_id: &Hash32, lineage: &Lineage, log_id: &Hash32) -> bool {
    head_log_id == log_id || lineage.contains(log_id)
}
