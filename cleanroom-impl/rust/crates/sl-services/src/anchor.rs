//! The MANDATORY live issuance anchor of a federation grant (SPEC-07 §3: "active-chain
//! `0x01`/`0x02` anchor + `batch_proof` + Witness `W` + `(seal_txid, seal_vout + 1)` linkage
//! verification via `issuance_txid`"), i.e. SPEC-06 §4 Step 10c for a root grant with two
//! federation-specific readings forced by the vectors:
//!
//! * an anchor confirmed at or below the grant's `recent_block` height cannot be that grant's
//!   issuance frame (`CHAIN_FRAME_INVALID`, SPEC-GAP SERV-G10); a `recent_block` that is not on
//!   the active chain, or an anchor beyond `R + K`, stays `CHAIN_RECENCY_INVALID`;
//! * when the snapshot does not report `T`'s output at `seal_vout + 1`, the linkage output's
//!   native SegWit v0 `scriptPubKey` is reconstructed from the witness of `A`'s input spending
//!   it (P2WPKH `[sig, pk]` -> `OP_0 HASH160(pk)`, P2WSH -> `OP_0 SHA256(witness_script)`), as
//!   Witness Profile `W` already infers unknown prevouts from the witness shape
//!   (SPEC-GAP SERV-G11).
//!
//! Everything else is exactly Step 10c: presenter-named confirmed anchor with one `SLNK` frame,
//! `0x01` with the `typed_digest(seallink-issuance/1)` commitment or root-only `0x02` with a
//! `batch_proof` (`CHAIN_FRAME_INVALID`), recency `R < A <= R + K` (`CHAIN_RECENCY_INVALID`),
//! construction `W`, Profile `W` on `T` and `A`, exact linkage and funding inputs `< A`
//! (`CHAIN_TX_CONSTRUCTION`), depth `>= max(min_depth, operator_min_depth)`
//! (`CHAIN_DEPTH_INSUFFICIENT`).

use sl_chain::{check_depth, check_recency, confirmed_anchor, ChainView, Outpoint, Tx};
use sl_core::codes;
use sl_exec::chain::PathEntry;
use sl_exec::grant::Grant;
use sl_exec::revocation::{check_tx_profile_w, IssuanceAnchor};
use sl_exec::ExecOptions;
use sl_journal::{RResult, Refusal};
use sl_ledger::{AnchorInput, AnchoredSeal};

/// The native SegWit v0 `scriptPubKey` implied by a witness stack spending it.
fn witness_implied_spk(witness: &[Vec<u8>]) -> Option<Vec<u8>> {
    match witness {
        [_, pk] if pk.len() == 33 && matches!(pk[0], 0x02 | 0x03) => {
            let mut s = vec![0x00, 0x14];
            s.extend_from_slice(&sl_ledger::hashes::hash160(pk));
            Some(s)
        }
        [.., script] if !script.is_empty() => {
            let mut s = vec![0x00, 0x20];
            s.extend_from_slice(&sl_core::sha256(script));
            Some(s)
        }
        _ => None,
    }
}

/// The linkage output's `scriptPubKey`: as reported by the snapshot, else implied by the witness
/// of `A`'s input spending `(seal_txid, seal_vout + 1)` (empty `scriptSig` only).
// SPEC-GAP SERV-G11
fn linkage_spk(view: &ChainView, a: &Tx, seal_txid: &str, link_vout: u64) -> Option<Vec<u8>> {
    let op = Outpoint::new(seal_txid.to_string(), link_vout);
    if let Some(o) = view.output(&op) {
        return o.script_pubkey.bytes().map(<[u8]>::to_vec);
    }
    let i = a.inputs.iter().find(|i| i.prev.as_ref() == Some(&op))?;
    let empty_sig = match &i.script_sig {
        sl_chain::HexField::Bytes(b) => b.is_empty(),
        _ => false,
    };
    if !empty_sig {
        return None;
    }
    witness_implied_spk(i.witness.as_deref().unwrap_or(&[]))
}

/// Verify the live issuance anchor of a federation root grant (see the module docs).
pub fn verify_federation_anchor(view: &ChainView, opts: &ExecOptions, grant: &Grant, entry: &PathEntry) -> RResult<IssuanceAnchor> {
    let frame_invalid = |m: String| Refusal::new(codes::CHAIN_FRAME_INVALID, m);
    let txid = entry.issuance_txid.as_deref().ok_or_else(|| frame_invalid(format!("grant {}: peer_ctx names no issuance_txid", grant.id)))?;
    let a = confirmed_anchor(view, txid, codes::CHAIN_FRAME_INVALID)?;
    let digest = grant.issuance_digest();
    match a.action() {
        0x01 => a.expect(&[0x01], &digest)?,
        0x02 => {
            let bp = entry.batch_proof.as_ref().ok_or_else(|| frame_invalid("0x02 batch anchor without batch_proof".into()))?;
            let proof = sl_merkle::proof::MerkleProof::from_json(bp).map_err(|e| frame_invalid(format!("batch_proof malformed: {e}")))?;
            if proof.steps.len() > 16 {
                return Err(frame_invalid("batch_proof has more than 16 steps".into()));
            }
            if proof.leaf_digest != digest {
                return Err(frame_invalid("batch_proof leaf_digest != typed_digest(seallink-issuance/1)".into()));
            }
            let commitment = a.commitment().ok_or_else(|| frame_invalid("0x02 frame without commitment".into()))?;
            sl_merkle::batch::verify_batch_proof(&proof, &commitment).map_err(|e| frame_invalid(format!("batch_proof does not verify: {e}")))?;
        }
        other => return Err(frame_invalid(format!("issuance anchor carries action 0x{other:02x}"))),
    }
    let rb = grant.recent_block().unwrap_or_default();
    // SPEC-GAP SERV-G10
    if let Some(r) = view.block_height(rb).filter(|r| view.tip_height.is_none_or(|t| *r <= t)) {
        if a.height <= r {
            return Err(frame_invalid(format!("issuance anchor height {} <= recent_block height {r} (requires r_h < a_h)", a.height)));
        }
    }
    check_recency(view, rb, a.height, opts.grant_recency_blocks)?;
    let construction = grant.revocation().and_then(|r| r.str_of("construction")).unwrap_or("W");
    sl_ledger::check_construction_profile(construction).map_err(Refusal::from)?;
    let (seal_txid, seal_vout) = grant.seal_outpoint().ok_or_else(|| Refusal::new(codes::CHAIN_TX_CONSTRUCTION, "grant seal outpoint missing"))?;
    let t_confirmed = view.confirmed_tx(&seal_txid).is_some();
    if let Some(t) = view.tx(&seal_txid).filter(|_| t_confirmed) {
        check_tx_profile_w(view, t, false)?;
    }
    check_tx_profile_w(view, a.tx, true)?;
    if !t_confirmed {
        // An unknown / unconfirmed `T` is a seal-state question (SEAL_UNAVAILABLE at the seal check).
        check_depth(&opts.chain, a.depth, grant.min_depth())?;
        return Ok(IssuanceAnchor { txid: a.tx.txid.clone(), height: a.height, depth: a.depth, action: a.action() });
    }
    let inputs: Vec<AnchorInput<String>> = a
        .tx
        .inputs
        .iter()
        .filter_map(|i| i.prev.as_ref())
        .map(|p| AnchorInput { txid: p.txid.clone(), vout: p.vout as u32, prev_confirmed_height: view.confirmed_tx(&p.txid).and_then(|t| t.confirmed_height) })
        .collect();
    let link = linkage_spk(view, a.tx, &seal_txid, seal_vout + 1);
    let seals = [AnchoredSeal { seal_txid: seal_txid.clone(), seal_vout: seal_vout as u32, linkage_script_pubkey: link.as_deref() }];
    sl_ledger::check_w_linkage(&inputs, &seals, None, a.height).map_err(|e| Refusal::from(e).context(format!("anchor {}", a.tx.txid)))?;
    check_depth(&opts.chain, a.depth, grant.min_depth())?;
    Ok(IssuanceAnchor { txid: a.tx.txid.clone(), height: a.height, depth: a.depth, action: a.action() })
}
