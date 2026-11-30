//! `SLNK` anchor transactions, confirmation depth and recency (SPEC-02 §4 items 2 and 4, §5.2).

use crate::config::ChainConfig;
use crate::view::{opreturn_refs, opreturns_well_formed, ChainView, Tx};
use sl_core::{codes, Hash32};
use sl_journal::{refuse, RResult, Refusal};
use sl_ledger::{scan_slnk_outputs, LocatedFrame};

/// The single `SLNK` frame of a transaction (`Ok(None)` if it carries none). More than one
/// `SLNK` output, a non-zero / unreported value, malformed hex, or a malformed frame refuses
/// `CHAIN_FRAME_INVALID`; `SLSC` and foreign `OP_RETURN`s are ignored.
pub fn slnk_frame(tx: &Tx) -> RResult<Option<LocatedFrame>> {
    if !opreturns_well_formed(&tx.opreturns) {
        return refuse(codes::CHAIN_FRAME_INVALID, format!("tx {}: malformed OP_RETURN hex", tx.txid));
    }
    let f = scan_slnk_outputs(&opreturn_refs(&tx.opreturns)).map_err(|e| Refusal::from(e).context(format!("tx {}", tx.txid)))?;
    if let (Some(lf), Some(h)) = (&f, tx.confirmed_height) {
        lf.frame.check_confirmed_height(h)?;
    }
    Ok(f)
}

/// A confirmed anchoring transaction and its frame.
#[derive(Clone, Debug)]
pub struct Anchor<'a> {
    pub tx: &'a Tx,
    /// Confirmed height `h_anchor`.
    pub height: u64,
    /// Confirmation depth `H - h + 1`.
    pub depth: u64,
    pub frame: LocatedFrame,
}

impl Anchor<'_> {
    /// Action byte of the frame.
    pub fn action(&self) -> u8 {
        self.frame.frame.action()
    }
    /// Commitment of the frame.
    pub fn commitment(&self) -> Option<Hash32> {
        self.frame.frame.commitment()
    }
    /// BIP-113 `mediantime` of the anchor block (`tx.block_time`, else `block_times[h]`).
    pub fn block_time(&self, view: &ChainView) -> Option<u64> {
        self.tx.block_time.or_else(|| view.block_time(self.height))
    }
    /// Require `action ∈ actions` and `commitment == expected` (`CHAIN_FRAME_INVALID`).
    pub fn expect(&self, actions: &[u8], expected: &Hash32) -> RResult<()> {
        if !actions.contains(&self.action()) {
            return refuse(codes::CHAIN_FRAME_INVALID, format!("anchor {} carries action 0x{:02x}, expected {actions:02x?}", self.tx.txid, self.action()));
        }
        if self.commitment().as_ref() != Some(expected) {
            return refuse(codes::CHAIN_FRAME_INVALID, format!("anchor {} commitment mismatch", self.tx.txid));
        }
        Ok(())
    }
}

/// Locate a presenter-named anchor: the transaction must be confirmed on the active chain
/// (`missing_code` otherwise, e.g. `CRED_ANCHOR_MISSING`) and carry exactly one well-formed
/// `SLNK` frame (`CHAIN_FRAME_INVALID`).
pub fn confirmed_anchor<'a>(view: &'a ChainView, txid: &str, missing_code: &'static str) -> RResult<Anchor<'a>> {
    let tx = view.confirmed_tx(txid).ok_or_else(|| Refusal::new(missing_code, format!("anchor {txid} not confirmed on the active chain")))?;
    let frame = slnk_frame(tx)?.ok_or_else(|| Refusal::new(codes::CHAIN_FRAME_INVALID, format!("anchor {txid} carries no SLNK frame")))?;
    Ok(Anchor { tx, height: tx.confirmed_height.unwrap_or(0), depth: view.depth(tx), frame })
}

/// `depth >= max(required_depth, operator_min_depth)` (`CHAIN_DEPTH_INSUFFICIENT`).
pub fn check_depth(cfg: &ChainConfig, depth: u64, required_depth: u64) -> RResult<()> {
    let eff = cfg.effective_depth(required_depth);
    if depth < eff {
        return refuse(codes::CHAIN_DEPTH_INSUFFICIENT, format!("confirmation depth {depth} < {eff}"));
    }
    Ok(())
}

/// Recency (SPEC-02 §4 item 4): the `recent_block` hash must lie on the active chain
/// (`blocks[hash]`, at or below the tip) and the anchor height `A` must satisfy
/// `R < A <= R + K` (`CHAIN_RECENCY_INVALID`). Returns `R`.
pub fn check_recency(view: &ChainView, recent_block_hash: &str, anchor_height: u64, k: u64) -> RResult<u64> {
    let r = view
        .block_height(recent_block_hash)
        .filter(|r| view.tip_height.is_none_or(|t| *r <= t))
        .ok_or_else(|| Refusal::new(codes::CHAIN_RECENCY_INVALID, format!("recent_block {recent_block_hash} not on the active chain")))?;
    if !(r < anchor_height && anchor_height <= r.saturating_add(k)) {
        return refuse(codes::CHAIN_RECENCY_INVALID, format!("anchor height {anchor_height} outside ({r}, {r} + {k}]"));
    }
    Ok(r)
}
