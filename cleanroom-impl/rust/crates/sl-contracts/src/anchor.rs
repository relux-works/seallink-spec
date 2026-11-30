//! Contract anchoring (`0x07`), assent freshness at conclusion, and on-chain ward assent
//! binding (SPEC-05 §2.2 items 1–3).

use crate::contract::Contract;
use sl_chain::{confirmed_anchor, Anchor, ChainView, Outpoint};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult, Refusal};

/// `0x01 GRANT_ISSUANCE` (also the individual `content_addr` anchor of an assent).
pub const ACTION_ISSUANCE: u8 = 0x01;
/// `0x02` Merkle batch anchor.
pub const ACTION_BATCH: u8 = 0x02;
/// `0x03` verdict evidence.
pub const ACTION_VERDICT: u8 = 0x03;
/// `0x07 CONTRACT_ANCHOR`.
pub const ACTION_CONTRACT: u8 = 0x07;
/// `0x08` termination evidence.
pub const ACTION_TERMINATION: u8 = 0x08;

/// Maximum assent lifetime and staleness: 72 hours.
pub const MAX_ASSENT_SECS: u64 = 259_200;

/// Where a contract's assents are evaluated: at a confirmed contract anchor (historical) or live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssentClock {
    /// Confirmed contract anchor height `h_anchor` (`None` = live, unanchored: evaluated at tip).
    pub anchor_height: Option<u64>,
    /// Freshness reference time: the anchor's confirmed `block_time`, or the decision clock `now`
    /// for live (unanchored) verification.
    pub time: u64,
}

impl AssentClock {
    /// Resolve the clock from runner-style inputs: an explicit `anchor_time`; else the
    /// `block_times[anchor_height]` of an anchored contract (missing => `CHAIN_FRAME_INVALID`,
    /// never falling back to wall-clock `now`); else live at the decision clock `now`.
    // SPEC-GAP CONT-G1
    pub fn resolve(view: &ChainView, anchor_height: Option<u64>, anchor_time: Option<u64>) -> RResult<AssentClock> {
        let time = match (anchor_time, anchor_height) {
            (Some(t), _) => t,
            (None, Some(h)) => view.block_time(h).ok_or_else(|| Refusal::new(codes::CHAIN_FRAME_INVALID, format!("contract anchor block_time at height {h} unavailable")))?,
            (None, None) => view.now.ok_or_else(|| Refusal::new(codes::CHAIN_CLOCK_ERROR, "no decision clock `now` for live assent verification"))?,
        };
        Ok(AssentClock { anchor_height, time })
    }

    /// Clock of a verified `0x07` anchor (its confirmed `block_time` is mandatory).
    pub fn of_anchor(view: &ChainView, a: &Anchor<'_>) -> RResult<AssentClock> {
        let t = a.block_time(view).ok_or_else(|| Refusal::new(codes::CHAIN_FRAME_INVALID, format!("contract anchor {} has no confirmed block_time", a.tx.txid)))?;
        Ok(AssentClock { anchor_height: Some(a.height), time: t })
    }
}

/// `issued_at <= T < expires_at`, `expires_at - issued_at <= 72h`, `T - issued_at <= 72h`
/// (`CONTRACT_ASSENT_INVALID`).
pub fn check_freshness(payload: &Value, t: u64) -> RResult<()> {
    let (Some(iat), Some(exp)) = (payload.u64_of("issued_at"), payload.u64_of("expires_at")) else {
        return refuse(codes::CONTRACT_ASSENT_INVALID, "assent issued_at / expires_at missing");
    };
    if iat > t {
        return refuse(codes::CONTRACT_ASSENT_INVALID, format!("assent post-dated: issued_at {iat} > {t}"));
    }
    if t >= exp {
        return refuse(codes::CONTRACT_ASSENT_INVALID, format!("assent expired: {t} >= expires_at {exp}"));
    }
    if exp - iat > MAX_ASSENT_SECS {
        return refuse(codes::CONTRACT_ASSENT_INVALID, format!("assent lifetime {} > {MAX_ASSENT_SECS}s", exp - iat));
    }
    if t - iat > MAX_ASSENT_SECS {
        return refuse(codes::CONTRACT_ASSENT_INVALID, format!("assent stale: {}s after issued_at", t - iat));
    }
    Ok(())
}

/// A presenter-named `0x07` anchor: confirmed, one well-formed `SLNK` frame with action `0x07`
/// committing `contract_id` (`CHAIN_FRAME_INVALID`).
pub fn contract_anchor<'a>(view: &'a ChainView, txid: &str, contract_id: &Hash32) -> RResult<Anchor<'a>> {
    let a = confirmed_anchor(view, txid, codes::CHAIN_FRAME_INVALID)?;
    a.expect(&[ACTION_CONTRACT], contract_id)?;
    Ok(a)
}

/// On-chain inputs proving a ward party's assent existed at or before `h_anchor`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AssentBinding<'a> {
    /// Confirmed `0x07` transaction (spends `contract.assent_output` for route (a)).
    pub contract_anchor_txid: Option<&'a str>,
    /// Confirmed `0x01` (or `0x02`) anchor committing `content_addr(assent)` (route (b)).
    pub assent_anchor_txid: Option<&'a str>,
    /// `BatchMerkleProof` for a `0x02` anchor.
    pub assent_batch_proof: Option<&'a Value>,
}

/// SPEC-05 §2.2 item 3: for an anchored contract, a ward party's assent MUST be bound on chain
/// at or before `h_anchor` via (a) `contract.assent_output` spent inside the confirmed `0x07`
/// anchor transaction, or (b) a confirmed `0x01` / `0x02` anchor of `content_addr(assent)` at
/// `h_assent <= h_anchor` (`CONTRACT_ASSENT_INVALID` if neither; a presented anchor whose frame
/// is malformed or commits something else refuses `CHAIN_FRAME_INVALID`).
pub fn check_ward_assent_binding(view: &ChainView, contract: &Contract, assent: &Value, h_anchor: u64, b: &AssentBinding<'_>) -> RResult<()> {
    // (a) assent_output spent by the 0x07 anchor transaction.
    if let (Some(txid), Some(ao)) = (b.contract_anchor_txid, contract.assent_output()) {
        let a = contract_anchor(view, txid, &contract.id)?;
        // SPEC-GAP CONT-G2
        if a.height != h_anchor {
            return refuse(codes::CHAIN_FRAME_INVALID, format!("0x07 anchor {txid} confirmed at {} != anchor_height {h_anchor}", a.height));
        }
        let op = Outpoint::from_value(ao).ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "assent_output outpoint malformed"))?;
        if a.tx.input_spending(&op).is_some() {
            return Ok(());
        }
    }
    // (b) individual 0x01 or batch 0x02 anchor of content_addr(assent).
    if let Some(txid) = b.assent_anchor_txid {
        let a = confirmed_anchor(view, txid, codes::CONTRACT_ASSENT_INVALID)?;
        let ca = sl_core::content_addr(assent);
        match a.action() {
            ACTION_ISSUANCE => a.expect(&[ACTION_ISSUANCE], &ca)?,
            ACTION_BATCH => {
                let proof = b.assent_batch_proof.ok_or_else(|| Refusal::new(codes::CHAIN_FRAME_INVALID, "0x02 assent anchor without assent_batch_proof"))?;
                let p = sl_merkle::MerkleProof::from_json(proof).map_err(|e| Refusal::new(codes::CHAIN_FRAME_INVALID, format!("assent_batch_proof: {e}")))?;
                if p.leaf_digest != ca || p.computed_root() != p.root {
                    return refuse(codes::CHAIN_FRAME_INVALID, "assent_batch_proof does not prove content_addr(assent)");
                }
                a.expect(&[ACTION_BATCH], &p.root)?;
            }
            x => return refuse(codes::CHAIN_FRAME_INVALID, format!("assent anchor {txid} carries action 0x{x:02x}")),
        }
        if a.height > h_anchor {
            return refuse(codes::CONTRACT_ASSENT_INVALID, format!("ward assent anchored at {} > h_anchor {h_anchor}", a.height));
        }
        return Ok(());
    }
    refuse(codes::CONTRACT_ASSENT_INVALID, "anchored contract: ward assent bound neither via assent_output spent by the 0x07 anchor nor via a 0x01/0x02 anchor at h <= h_anchor")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(iat: u64, exp: u64) -> Value {
        sl_core::obj! { "issued_at" => iat, "expires_at" => exp }
    }

    #[test]
    fn freshness_bounds() {
        let t = 1_000_000;
        assert!(check_freshness(&p(t, t + 1), t).is_ok());
        assert!(check_freshness(&p(t, t + MAX_ASSENT_SECS), t).is_ok());
        assert!(check_freshness(&p(t, t + MAX_ASSENT_SECS + 1), t).is_err()); // overlong
        assert!(check_freshness(&p(t, t), t).is_err()); // exp == iat
        assert!(check_freshness(&p(t - 10, t), t).is_err()); // now == exp
        assert!(check_freshness(&p(t + 1, t + 10), t).is_err()); // post-dated
        assert!(check_freshness(&p(t - MAX_ASSENT_SECS + 1, t + 1), t).is_ok());
        assert!(check_freshness(&p(t - MAX_ASSENT_SECS, t + 1), t).is_err()); // overlong (staleness is implied)
        let e = check_freshness(&p(t, t), t).unwrap_err();
        assert_eq!(e.code, codes::CONTRACT_ASSENT_INVALID);
    }
}
