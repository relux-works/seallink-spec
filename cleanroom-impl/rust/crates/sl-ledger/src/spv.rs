//! SegWit transaction-inclusion mechanics for Tier-2 `SegWitNameUpdateProof` (PROFILE-artifact
//! §3 checks 1–5): anti-64-byte rules, coinbase shape and Merkle depth, txid / wtxid branches
//! with the CVE-2012-2459 guard, and the BIP-141 witness commitment. Checks 6–7 (name-script and
//! owner-policy semantics) are built by callers from [`crate::names`], [`crate::sighash`] and
//! [`crate::policy`].

use crate::error::{LedgerError, LedgerResult};
use crate::hashes::{hash_from_display_hex, sha256d};
use crate::header::BlockHeader;
use crate::names::{classify_output, OutputClass, NAMECOIN_TX_VERSION};
use crate::tx::{fold_merkle_branch_strict, Transaction};
use sl_core::Value;

/// Wire `SegWitNameUpdateProof` fields, decoded (hashes in internal order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegWitProofData {
    /// `block_height`.
    pub block_height: u64,
    /// `block_hash` (internal order).
    pub block_hash: [u8; 32],
    /// `block_header_hex`.
    pub block_header: BlockHeader,
    /// `tx_index`.
    pub tx_index: u64,
    /// Raw `tx_hex`.
    pub tx: Vec<u8>,
    /// Raw `prevout_tx_hex`.
    pub prevout_tx: Vec<u8>,
    /// Raw `coinbase_tx_hex`.
    pub coinbase_tx: Vec<u8>,
    /// `coinbase_merkle_branch`.
    pub coinbase_merkle_branch: Vec<[u8; 32]>,
    /// `txid_branch`.
    pub txid_branch: Vec<[u8; 32]>,
    /// `wtxid_branch`.
    pub wtxid_branch: Vec<[u8; 32]>,
    /// `wtxid_coinbase_branch`.
    pub wtxid_coinbase_branch: Vec<[u8; 32]>,
}

impl SegWitProofData {
    /// Decode the JSON object (`TICKET_PROOF_INVALID` on malformed fields).
    pub fn from_json(v: &Value) -> LedgerResult<SegWitProofData> {
        let o = v
            .as_object()
            .ok_or_else(|| LedgerError::proof("SegWitNameUpdateProof must be an object"))?;
        let st = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| LedgerError::proof(format!("{k} missing")))
        };
        let raw = |k: &str| -> LedgerResult<Vec<u8>> {
            crate::hashes::from_hex(st(k)?)
                .ok_or_else(|| LedgerError::proof(format!("{k} not hex")))
        };
        let u = |k: &str| {
            o.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| LedgerError::proof(format!("{k} missing")))
        };
        let br = |k: &str| -> LedgerResult<Vec<[u8; 32]>> {
            o.get(k)
                .and_then(Value::as_array)
                .ok_or_else(|| LedgerError::proof(format!("{k} missing")))?
                .iter()
                .map(|x| {
                    x.as_str()
                        .and_then(hash_from_display_hex)
                        .ok_or_else(|| LedgerError::proof(format!("{k} item")))
                })
                .collect()
        };
        Ok(SegWitProofData {
            block_height: u("block_height")?,
            block_hash: hash_from_display_hex(st("block_hash")?)
                .ok_or_else(|| LedgerError::proof("block_hash"))?,
            block_header: BlockHeader::from_hex(st("block_header_hex")?)?,
            tx_index: u("tx_index")?,
            tx: raw("tx_hex")?,
            prevout_tx: raw("prevout_tx_hex")?,
            coinbase_tx: raw("coinbase_tx_hex")?,
            coinbase_merkle_branch: br("coinbase_merkle_branch")?,
            txid_branch: br("txid_branch")?,
            wtxid_branch: br("wtxid_branch")?,
            wtxid_coinbase_branch: br("wtxid_coinbase_branch")?,
        })
    }
}

/// Outcome of [`verify_segwit_inclusion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedInclusion {
    /// Parsed name-update transaction.
    pub tx: Transaction,
    /// Parsed previous transaction (owner of the spent name output).
    pub prevout_tx: Transaction,
    /// Parsed coinbase.
    pub coinbase: Transaction,
    /// txid of `tx` (internal order).
    pub txid: [u8; 32],
    /// Index of the input of `tx` that spends the name output of `prevout_tx`.
    pub name_input_index: usize,
    /// Output index (in `prevout_tx`) of the spent name output.
    pub spent_vout: u32,
    /// Merkle depth `D_tree`.
    pub depth: usize,
}

/// PROFILE-artifact §3 checks 1–5 for one proof. The block header hash must equal
/// `block_hash`. Every failure refuses `TICKET_PROOF_INVALID`.
pub fn verify_segwit_inclusion(p: &SegWitProofData) -> LedgerResult<VerifiedInclusion> {
    let bad = |m: &str| Err(LedgerError::proof(m.to_string()));
    if p.block_header.hash() != p.block_hash {
        return bad("block_header hash != block_hash");
    }
    // 1. Anti-64-byte leaf forgery, SegWit marker, nVersion, empty scriptSig on the name input.
    let tx = Transaction::parse(&p.tx)?;
    let prevout_tx = Transaction::parse(&p.prevout_tx)?;
    let coinbase = Transaction::parse(&p.coinbase_tx)?;
    if [
        tx.non_witness_size(),
        prevout_tx.non_witness_size(),
        coinbase.non_witness_size(),
        p.tx.len(),
    ]
    .contains(&64)
    {
        return bad("64-byte transaction serialization");
    }
    if !tx.has_witness_flag {
        return bad("tx lacks SegWit marker/flag 00 01");
    }
    if tx.version != NAMECOIN_TX_VERSION {
        return bad("tx nVersion != 0x7100");
    }
    let prev_txid = prevout_tx.txid();
    let mut name_inputs = Vec::new();
    for (i, inp) in tx.inputs.iter().enumerate() {
        if inp.prevout.txid != prev_txid {
            continue;
        }
        let out = prevout_tx
            .outputs
            .get(inp.prevout.vout as usize)
            .ok_or_else(|| LedgerError::proof("prevout index out of range"))?;
        if matches!(
            classify_output(&out.script_pubkey),
            Ok(OutputClass::Name(_)) | Err(_)
        ) {
            name_inputs.push(i);
        }
    }
    if name_inputs.len() != 1 {
        return bad("tx must spend exactly one name output of prevout_tx");
    }
    let ni = name_inputs[0];
    if !tx.inputs[ni].script_sig.is_empty() {
        return bad("name input scriptSig must be empty");
    }
    // 2. Coinbase structure and exact depth.
    if !coinbase.is_coinbase_shape() {
        return bad("coinbase must have one null-prevout input");
    }
    let depth = p.coinbase_merkle_branch.len();
    if depth < 1 {
        return bad("coinbase_merkle_branch must be non-empty");
    }
    if fold_merkle_branch_strict(coinbase.txid(), &p.coinbase_merkle_branch, 0)
        != Some(p.block_header.merkle_root)
    {
        return bad("coinbase not committed at index 0 of hashMerkleRoot");
    }
    // 3. Depth equality, tx_index >= 1, CVE-2012-2459 guard, txid inclusion.
    if p.tx_index < 1 {
        return bad("tx_index must be >= 1");
    }
    if p.txid_branch.len() != depth
        || p.wtxid_branch.len() != depth
        || p.wtxid_coinbase_branch.len() != depth
    {
        return bad("branch lengths must all equal D_tree");
    }
    let txid = tx.txid();
    if fold_merkle_branch_strict(txid, &p.txid_branch, p.tx_index)
        != Some(p.block_header.merkle_root)
    {
        return bad("txid_branch does not prove tx at tx_index");
    }
    // 4. BIP-141 witness commitment.
    let commitment = coinbase
        .witness_commitment()
        .ok_or_else(|| LedgerError::proof("coinbase lacks witness commitment"))?;
    let reserved = coinbase
        .witness_reserved_value()
        .ok_or_else(|| LedgerError::proof("coinbase witness must be one 32-byte reserved value"))?;
    // 5. Witness tree binding.
    let wroot = fold_merkle_branch_strict(tx.wtxid(), &p.wtxid_branch, p.tx_index)
        .ok_or_else(|| LedgerError::proof("bad wtxid_branch"))?;
    let wroot_cb = fold_merkle_branch_strict([0u8; 32], &p.wtxid_coinbase_branch, 0)
        .ok_or_else(|| LedgerError::proof("bad wtxid_coinbase_branch"))?;
    if wroot != wroot_cb {
        return bad("wtxid branches disagree on witness root");
    }
    let mut m = wroot.to_vec();
    m.extend_from_slice(&reserved);
    if sha256d(&m) != commitment {
        return bad("witness commitment mismatch");
    }
    let spent_vout = tx.inputs[ni].prevout.vout;
    Ok(VerifiedInclusion {
        tx,
        prevout_tx,
        coinbase,
        txid,
        name_input_index: ni,
        spent_vout,
        depth,
    })
}
