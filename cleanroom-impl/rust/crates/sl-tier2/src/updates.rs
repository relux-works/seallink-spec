//! `SegWitNameUpdateProof` chain verification (PROFILE-artifact §3 "Unbroken name-UTXO chain",
//! checks 1–7, cold rotation, `owner_authored`, name values and Tier-1 `SLNK` parity).

use crate::error::{Tier2Error, Tier2Result};
use crate::headers::VerifiedHeaders;
use crate::namevalue::{check_role_owner_disjointness, parse_name_value};
use sl_core::{codes, Value};
use sl_ledger::hashes::{hash_from_display_hex, hash_to_display_hex};
use sl_ledger::opreturn::{evaluate_name_history_slnk, LocatedFrame, OutputRef, SlnkFrame};
use sl_ledger::sighash::{bip143_script_code, verify_checkmultisig, verify_witness_signature};
use sl_ledger::{
    classify_output, name_new_commitment, verify_segwit_inclusion, NameOp, NameScript, NamecoinParams, OutputClass,
    ScriptPolicy, SegWitProofData, Transaction, VerifiedInclusion,
};

/// `0x13 VOLUNTARY_REBIND` action byte.
pub const ACTION_VOLUNTARY_REBIND: u8 = 0x13;
/// `SIGHASH_ALL`.
const SIGHASH_ALL_BYTE: u8 = 0x01;

/// Where the first update of a page must attach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainStart {
    /// First page (no cursor): `updates[0]` is the registration's `OP_NAME_FIRSTUPDATE` or an
    /// `OP_NAME_UPDATE` spending the registration outpoint.
    Registration {
        /// Registration txid (internal order).
        txid: [u8; 32],
        /// Registration output index.
        vout: u32,
    },
    /// Continuation page: `updates[0]` spends the cursor outpoint confirmed at `height`.
    Cursor {
        /// Cursor txid (internal order).
        txid: [u8; 32],
        /// Cursor output index.
        vout: u32,
        /// Cursor confirmation height.
        height: u64,
    },
}

/// One verified name update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdate {
    /// `OP_NAME_FIRSTUPDATE` or `OP_NAME_UPDATE`.
    pub op: NameOp,
    /// Confirmation height.
    pub block_height: u64,
    /// Block hash (display hex).
    pub block_hash: String,
    /// Position in the block.
    pub tx_index: u64,
    /// Update txid (display hex).
    pub txid: String,
    /// Output index of the new name output.
    pub name_vout: u32,
    /// Raw name value bytes.
    pub value_bytes: Vec<u8>,
    /// Decoded name value.
    pub value: Value,
    /// Policy whose witness signed the spent name input (the owner policy active when the
    /// update was evaluated; for a registrar-funded `OP_NAME_FIRSTUPDATE`, the funding policy).
    pub signing_policy: ScriptPolicy,
    /// The signer is the tracked owner (false only for a registrar-funded `OP_NAME_FIRSTUPDATE`).
    pub signed_by_owner: bool,
    /// Every signature of the name input used `SIGHASH_ALL` (`0x01`).
    pub sighash_all: bool,
    /// The update moved the name to a different trailing `scriptPubKey`.
    pub transfer: bool,
    /// `owner_authored` (PROFILE-artifact §3 / `SL-LDGR-007`).
    pub owner_authored: bool,
    /// Trailing `scriptPubKey` of the new name output.
    pub new_trailing_script_pubkey: Vec<u8>,
    /// `SLNK` frame in effect for this update (only when owner-signed with `SIGHASH_ALL`).
    pub slnk_frame: Option<LocatedFrame>,
}

/// Result of walking `updates[]`.
#[derive(Debug, Clone)]
pub struct UpdateWalk {
    /// Verified updates, in page order.
    pub updates: Vec<VerifiedUpdate>,
    /// Owner policy controlling the latest name output (`None` right after a transfer: the new
    /// policy is only revealed when it next spends).
    pub current_policy: Option<ScriptPolicy>,
    /// Trailing `scriptPubKey` of the latest name output.
    pub current_script_pubkey: Vec<u8>,
}

fn proof(i: usize, m: impl std::fmt::Display) -> Tier2Error {
    Tier2Error::proof(format!("updates[{i}]: {m}"))
}

/// The unique name output of `tx`: `(vout, script)`.
fn name_output(i: usize, tx: &Transaction) -> Tier2Result<(u32, NameScript)> {
    let mut found = None;
    for (vout, o) in tx.outputs.iter().enumerate() {
        match classify_output(&o.script_pubkey) {
            Ok(OutputClass::Name(ns)) => {
                if found.is_some() {
                    return Err(proof(i, "tx carries more than one name output"));
                }
                found = Some((vout as u32, ns));
            }
            Ok(_) => {}
            Err(e) => return Err(proof(i, format!("malformed name output {vout}: {}", e.detail))),
        }
    }
    found.ok_or_else(|| proof(i, "tx carries no name output"))
}

/// Verify the name-input witness against `policy` (check 7): normative witness layout, strict
/// BIP-66 DER, BIP-143 sighash over the stripped `scriptCode` (any consensus sighash type,
/// high-S accepted). Returns the sighash bytes of every signature.
fn verify_spend(i: usize, inc: &VerifiedInclusion, spent_spk: &[u8], amount: u64, policy: &ScriptPolicy) -> Tier2Result<Vec<u8>> {
    let ni = inc.name_input_index;
    let witness = &inc.tx.inputs[ni].witness;
    let compiled = policy.script_pubkey();
    if compiled != spent_spk {
        return Err(proof(i, "spent name output is not controlled by the signing policy"));
    }
    let m = policy
        .match_witness(witness)
        .ok_or_else(|| proof(i, format!("witness does not match the {} policy layout", policy.kind())))?;
    let script_code = bip143_script_code(spent_spk, witness).map_err(|e| proof(i, e.detail))?;
    match policy {
        ScriptPolicy::Key { pk } => {
            let sig = &witness[m.signature_indices[0]];
            let ht = verify_witness_signature(&inc.tx, ni, &script_code, amount, &pk.0, sig).map_err(|e| proof(i, e.detail))?;
            Ok(vec![ht])
        }
        ScriptPolicy::Multisig { pks, .. } => {
            let keys: Vec<Vec<u8>> = pks.iter().map(|k| k.0.to_vec()).collect();
            let sigs: Vec<Vec<u8>> = m.signature_indices.iter().map(|j| witness[*j].clone()).collect();
            verify_checkmultisig(&inc.tx, ni, &script_code, amount, &keys, &sigs).map_err(|e| proof(i, e.detail))
        }
        _ => Err(proof(i, "Tier-2 SPV is scoped to key/multisig policies")),
    }
}

/// Recover the `key` / `multisig` policy revealed by the witness spending `spent_spk`.
fn revealed_policy(i: usize, inc: &VerifiedInclusion, spent_spk: &[u8], canonical: bool) -> Tier2Result<ScriptPolicy> {
    let witness = &inc.tx.inputs[inc.name_input_index].witness;
    let p = ScriptPolicy::from_spend_witness(spent_spk, witness)
        .ok_or_else(|| proof(i, "witness does not reveal a key/multisig policy for the spent output"))?;
    if canonical {
        // SPEC-GAP T2-G7: a newly revealed owner policy must be a canonical OwnerScriptPolicy.
        p.validate().map_err(|e| proof(i, format!("revealed owner policy is not canonical: {}", e.detail)))?;
    }
    Ok(p)
}

/// Inputs of [`walk_updates`].
pub struct WalkInput<'a> {
    /// Namecoin parameters (`name_expiry_blocks`).
    pub params: &'a NamecoinParams,
    /// `page.name` bytes.
    pub name: &'a [u8],
    /// Attachment point of `updates[0]`.
    pub start: ChainStart,
    /// Owner policy controlling the starting name output.
    pub start_policy: ScriptPolicy,
    /// Verified page headers.
    pub headers: &'a VerifiedHeaders,
    /// Surface owner-authored `0x13` frames instead of refusing `ORIGIN_STATUS_INCOMPLETE`.
    pub allow_unresolved_voluntary_rebind: bool,
}

/// Verify `updates[]` in order.
pub fn walk_updates(updates: &[Value], w: &WalkInput<'_>) -> Tier2Result<UpdateWalk> {
    let expiry = w.params.name_expiry_blocks;
    let mut cur_policy = Some(w.start_policy.clone());
    let mut cur_spk = w.start_policy.script_pubkey();
    let mut out: Vec<VerifiedUpdate> = Vec::with_capacity(updates.len());
    for (i, u) in updates.iter().enumerate() {
        let data = SegWitProofData::from_json(u).map_err(|e| proof(i, e.detail))?;
        // Header binding: the proof's block must be a verified page header.
        // SPEC-GAP T2-G10: updates are bound to this page's verified headers[].
        match w.headers.hash_at(data.block_height) {
            Some(h) if *h == data.block_hash => {}
            Some(_) => return Err(proof(i, "block_hash differs from the verified header at block_height")),
            None => return Err(proof(i, "block_height not covered by the verified headers")),
        }
        // Checks 1-5.
        let inc = verify_segwit_inclusion(&data).map_err(|e| proof(i, e.detail))?;
        let txid = inc.txid;
        let (name_vout, new_ns) = name_output(i, &inc.tx)?;
        let spent_txid = inc.prevout_tx.txid();
        let spent_vout = inc.spent_vout;
        // Ordering, liveness between consecutive operations, and outpoint linkage.
        match out.last() {
            None => match &w.start {
                ChainStart::Registration { txid: rtx, vout: rv } => {
                    let own_fu = new_ns.op == NameOp::NameFirstUpdate && txid == *rtx && name_vout == *rv;
                    let spends_reg = new_ns.op == NameOp::NameUpdate && spent_txid == *rtx && spent_vout == *rv;
                    if !(own_fu || spends_reg) {
                        return Err(proof(
                            i,
                            "first update is neither the registration OP_NAME_FIRSTUPDATE nor an OP_NAME_UPDATE spending it",
                        ));
                    }
                }
                ChainStart::Cursor { txid: ctx, vout: cv, height } => {
                    if new_ns.op != NameOp::NameUpdate {
                        return Err(proof(i, "a continuation page must resume with OP_NAME_UPDATE"));
                    }
                    if spent_txid != *ctx || spent_vout != *cv {
                        return Err(proof(i, "first update does not spend (cursor_txid, cursor_vout)"));
                    }
                    if data.block_height < *height || data.block_height >= height.saturating_add(expiry) {
                        return Err(proof(i, "first update outside [cursor_height, cursor_height + name_expiry_blocks)"));
                    }
                }
            },
            Some(prev) => {
                let prev_txid = hash_from_display_hex(&prev.txid).unwrap_or_default();
                if spent_txid != prev_txid || spent_vout != prev.name_vout {
                    return Err(proof(i, "update does not spend the previous update's name output"));
                }
                if data.block_height < prev.block_height || data.block_height >= prev.block_height.saturating_add(expiry) {
                    return Err(proof(i, "update height outside [prev_height, prev_height + name_expiry_blocks)"));
                }
                if data.block_height == prev.block_height
                    && (hash_to_display_hex(&data.block_hash) != prev.block_hash || data.tx_index <= prev.tx_index)
                {
                    return Err(proof(i, "same-height updates need one block_hash and strictly increasing tx_index"));
                }
            }
        }
        // Check 6: name scripts of the spent and new outputs.
        if new_ns.name != w.name {
            return Err(proof(i, "name output names a different name"));
        }
        let spent_out = &inc.prevout_tx.outputs[spent_vout as usize];
        let spent_ns = match classify_output(&spent_out.script_pubkey) {
            Ok(OutputClass::Name(ns)) => ns,
            _ => return Err(proof(i, "spent output is not a name output")),
        };
        let amount = spent_out.value;
        let spent_spk = spent_ns.trailing_script_pubkey.clone();
        let new_spk = new_ns.trailing_script_pubkey.clone();
        let (signing_policy, signed_by_owner, sighashes, transfer) = match new_ns.op {
            NameOp::NameFirstUpdate => {
                if spent_ns.op != NameOp::NameNew {
                    return Err(proof(i, "OP_NAME_FIRSTUPDATE must spend an OP_NAME_NEW output"));
                }
                if spent_ns.hash20 != Some(name_new_commitment(&new_ns.rand, &new_ns.name)) {
                    return Err(proof(i, "HASH160(rand || name) != OP_NAME_NEW hash"));
                }
                if new_spk != cur_spk {
                    return Err(proof(i, "OP_NAME_FIRSTUPDATE output is not compile(expected_owner_policy)"));
                }
                let owner = cur_policy.clone().ok_or_else(|| proof(i, "owner policy unknown"))?;
                if spent_spk == cur_spk {
                    // Self-funded registration.
                    let sh = verify_spend(i, &inc, &spent_spk, amount, &owner)?;
                    (owner, true, sh, false)
                } else {
                    // Registrar / funding script (SL-LDGR-007 item 3): verify, never owner-authored.
                    // SPEC-GAP T2-G7: only key / multisig funding scripts can be verified.
                    let funder = revealed_policy(i, &inc, &spent_spk, false)?;
                    let sh = verify_spend(i, &inc, &spent_spk, amount, &funder)?;
                    (funder, false, sh, false)
                }
            }
            NameOp::NameUpdate => {
                if !matches!(spent_ns.op, NameOp::NameFirstUpdate | NameOp::NameUpdate) {
                    return Err(proof(i, "OP_NAME_UPDATE must spend an OP_NAME_FIRSTUPDATE / OP_NAME_UPDATE output"));
                }
                if spent_ns.name != w.name {
                    return Err(proof(i, "spent name output names a different name"));
                }
                // The registration outpoint is the name's OP_NAME_FIRSTUPDATE output (SPEC-04 §2.2 item 2).
                if out.is_empty() && matches!(w.start, ChainStart::Registration { .. }) && spent_ns.op != NameOp::NameFirstUpdate {
                    return Err(proof(i, "registration outpoint is not an OP_NAME_FIRSTUPDATE output"));
                }
                if spent_spk != cur_spk {
                    return Err(proof(i, "spent name output is not controlled by the current owner_policy"));
                }
                let owner = match &cur_policy {
                    Some(p) => p.clone(),
                    None => revealed_policy(i, &inc, &spent_spk, true)?,
                };
                let sh = verify_spend(i, &inc, &spent_spk, amount, &owner)?;
                (owner, true, sh, new_spk != spent_spk)
            }
            NameOp::NameNew => return Err(proof(i, "OP_NAME_NEW is not a name update")),
        };
        let sighash_all = sighashes.iter().all(|b| *b == SIGHASH_ALL_BYTE);
        let owner_authored = signed_by_owner && sighash_all && !transfer;
        // Name value: Restricted JCS + closed schema always; SL-IDEN-003 when owner-authored.
        // SPEC-GAP T2-G6: JCS / schema apply to every decoded value, disjointness only when owner_authored.
        let value = parse_name_value(&new_ns.value).map_err(|e| proof(i, e))?;
        if owner_authored {
            check_role_owner_disjointness(&value, &signing_policy).map_err(|e| proof(i, e))?;
        }
        // SLNK frames: evaluated only when the tracked owner signed with SIGHASH_ALL.
        // SPEC-GAP T2-G8: an owner-signed SIGHASH_ALL transfer evaluates its frames (SL-LDGR-007).
        let refs: Vec<OutputRef<'_>> = inc
            .tx
            .outputs
            .iter()
            .enumerate()
            .map(|(v, o)| OutputRef { vout: v as u32, script_pubkey: &o.script_pubkey, value_sat: Some(o.value) })
            .collect();
        let slnk_frame = evaluate_name_history_slnk(&refs, data.block_height, None, signed_by_owner && sighash_all)
            .map_err(|e| Tier2Error::from_page_ledger(e).prefixed(i))?;
        if let Some(lf) = &slnk_frame {
            // SPEC-GAP T2-G13: `allow_unresolved_voluntary_rebind` surfaces instead of refusing.
            if lf.frame.action() == ACTION_VOLUNTARY_REBIND && !w.allow_unresolved_voluntary_rebind {
                return Err(Tier2Error::new(
                    codes::ORIGIN_STATUS_INCOMPLETE,
                    format!("updates[{i}]: unresolved owner-authored 0x13 VOLUNTARY_REBIND"),
                ));
            }
        }
        // Advance the owner state.
        if transfer {
            cur_policy = None;
            cur_spk = new_spk.clone();
        } else if signed_by_owner {
            cur_policy = Some(signing_policy.clone());
        }
        out.push(VerifiedUpdate {
            op: new_ns.op,
            block_height: data.block_height,
            block_hash: hash_to_display_hex(&data.block_hash),
            tx_index: data.tx_index,
            txid: hash_to_display_hex(&txid),
            name_vout,
            value_bytes: new_ns.value.clone(),
            value,
            signing_policy,
            signed_by_owner,
            sighash_all,
            transfer,
            owner_authored,
            new_trailing_script_pubkey: new_spk,
            slnk_frame,
        });
    }
    Ok(UpdateWalk { updates: out, current_policy: cur_policy, current_script_pubkey: cur_spk })
}

/// `0x0b` compromise-break heights `(update height, h_c)` recorded by a walk.
pub fn compromise_breaks(updates: &[VerifiedUpdate]) -> Vec<(u64, u64)> {
    updates
        .iter()
        .filter_map(|u| match u.slnk_frame.as_ref().map(|f| &f.frame) {
            Some(SlnkFrame::CompromiseBreak { h_c, .. }) => Some((u.block_height, *h_c)),
            _ => None,
        })
        .collect()
}

/// Heights of owner-authored `0x13 VOLUNTARY_REBIND` frames surfaced by a walk.
pub fn voluntary_rebinds(updates: &[VerifiedUpdate]) -> Vec<u64> {
    updates
        .iter()
        .filter(|u| u.slnk_frame.as_ref().map(|f| f.frame.action()) == Some(ACTION_VOLUNTARY_REBIND))
        .map(|u| u.block_height)
        .collect()
}
