//! Namecoin merged-mining proof (`CAuxPow::check`, PROFILE-artifact §3.1 `SL-ARTF-006`) over the
//! wire `AuxPowProof` (`schemas/profile-artifact.schema.json#/$defs/AuxPowProof`).

use crate::error::{LedgerError, LedgerResult};
use crate::hashes::{from_hex, hash_from_display_hex};
use crate::header::{BlockHeader, NamecoinParams, VERSION_AUXPOW};
use crate::tx::{fold_merkle_branch, Transaction};
use sl_core::Value;
use std::fmt;

/// Merged-mining header magic `fa be 6d 6d`.
pub const MERGED_MINING_MAGIC: [u8; 4] = [0xfa, 0xbe, 0x6d, 0x6d];
/// Maximum `len(chain_branch)`.
pub const MAX_CHAIN_BRANCH_LEN: usize = 30;
/// Without the magic, the chain root must start at offset `<= 20` of the coinbase scriptSig.
pub const MAX_ROOT_OFFSET_WITHOUT_MAGIC: usize = 20;

/// A parsed `AuxPowProof`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxPow {
    /// Parent (e.g. Bitcoin) block header.
    pub parent_header: BlockHeader,
    /// Raw parent coinbase transaction bytes.
    pub parent_coinbase: Vec<u8>,
    /// Coinbase Merkle branch in the parent block (internal order).
    pub coinbase_branch: Vec<[u8; 32]>,
    /// Chain Merkle branch for this block hash (internal order).
    pub chain_branch: Vec<[u8; 32]>,
    /// `chain_merkle_nonce`.
    pub chain_merkle_nonce: u32,
    /// `chain_merkle_size`.
    pub chain_merkle_size: u32,
}

/// `CAuxPow::check` failure reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuxPowError {
    /// Parent header carries `VERSION_AUXPOW` (`!parentBlock.IsAuxpow()` violated).
    ParentIsAuxpow,
    /// Parent header has our chain id (`fStrictChainId`).
    ParentHasOurChainId,
    /// `len(chain_branch) > 30`.
    ChainBranchTooLong,
    /// Coinbase branch does not fold to `parent_header.hashMerkleRoot`.
    CoinbaseNotInParent,
    /// Parent coinbase unparseable.
    BadCoinbase,
    /// Parent coinbase has no inputs.
    CoinbaseNoInputs,
    /// Chain Merkle root not found in the coinbase scriptSig.
    MissingChainRoot,
    /// More than one merged-mining magic.
    MultipleMagic,
    /// Magic not immediately before the chain root.
    MagicNotBeforeRoot,
    /// No magic and the root starts after offset 20.
    RootTooLate,
    /// Fewer than 8 bytes (size + nonce) after the root.
    MissingSizeNonce,
    /// `merkle_size != 1 << len(chain_branch)` or mismatching the proof's `chain_merkle_size`.
    BadMerkleSize,
    /// Coinbase nonce differs from the proof's `chain_merkle_nonce`.
    NonceMismatch,
}

impl fmt::Display for AuxPowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Namecoin `CAuxPow::getExpectedIndex(nNonce, nChainId, h)`: LCG slot in a `2^h` chain tree.
// SPEC-GAP SL-LEDGER-G2: the slot formula is not written out in PROFILE-artifact §3.1.
pub fn expected_chain_index(nonce: u32, chain_id: u32, h: u32) -> u32 {
    let mut r = nonce;
    r = r.wrapping_mul(1_103_515_245).wrapping_add(12345);
    r = r.wrapping_add(chain_id);
    r = r.wrapping_mul(1_103_515_245).wrapping_add(12345);
    if h >= 32 {
        r
    } else {
        r % (1u32 << h)
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

impl AuxPow {
    /// Parse a JSON `AuxPowProof` (hex fields; branch hashes in display order). Structural
    /// failures refuse `TICKET_PROOF_INVALID`.
    pub fn from_json(v: &Value) -> LedgerResult<AuxPow> {
        let o = v
            .as_object()
            .ok_or_else(|| LedgerError::proof("auxpow must be an object"))?;
        let s = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| LedgerError::proof(format!("auxpow.{k} missing")))
        };
        let branch = |k: &str| -> LedgerResult<Vec<[u8; 32]>> {
            o.get(k)
                .and_then(Value::as_array)
                .ok_or_else(|| LedgerError::proof(format!("auxpow.{k} missing")))?
                .iter()
                .map(|x| {
                    x.as_str()
                        .and_then(hash_from_display_hex)
                        .ok_or_else(|| LedgerError::proof(format!("auxpow.{k} item")))
                })
                .collect()
        };
        let u = |k: &str| -> LedgerResult<u32> {
            o.get(k)
                .and_then(Value::as_u64)
                .and_then(|x| u32::try_from(x).ok())
                .ok_or_else(|| LedgerError::proof(format!("auxpow.{k} missing")))
        };
        Ok(AuxPow {
            parent_header: BlockHeader::from_hex(s("parent_header_hex")?)?,
            parent_coinbase: from_hex(s("parent_coinbase_hex")?)
                .ok_or_else(|| LedgerError::proof("parent_coinbase_hex"))?,
            coinbase_branch: branch("coinbase_branch")?,
            chain_branch: branch("chain_branch")?,
            chain_merkle_nonce: u("chain_merkle_nonce")?,
            chain_merkle_size: u("chain_merkle_size")?,
        })
    }

    /// `CAuxPow::check(aux_block_hash, chain_id)` (PROFILE-artifact §3.1), excluding the parent
    /// PoW (checked by [`crate::header::check_header_standalone`]). `aux_block_hash` is the
    /// merged-mined Namecoin header hash (internal order).
    pub fn check(
        &self,
        aux_block_hash: &[u8; 32],
        chain_id: u32,
        params: &NamecoinParams,
    ) -> Result<(), AuxPowError> {
        if self.parent_header.version & VERSION_AUXPOW != 0 {
            return Err(AuxPowError::ParentIsAuxpow);
        }
        if params.strict_chain_id && self.parent_header.chain_id() == chain_id {
            return Err(AuxPowError::ParentHasOurChainId);
        }
        if self.chain_branch.len() > MAX_CHAIN_BRANCH_LEN {
            return Err(AuxPowError::ChainBranchTooLong);
        }
        let h = self.chain_branch.len() as u32;
        let index = expected_chain_index(self.chain_merkle_nonce, chain_id, h);
        let mut root = fold_merkle_branch(*aux_block_hash, &self.chain_branch, index as u64);
        root.reverse(); // coinbase carries the root in display byte order
        let coinbase = Transaction::parse(&self.parent_coinbase)
            .or_else(|_| Transaction::parse_legacy(&self.parent_coinbase))
            .map_err(|_| AuxPowError::BadCoinbase)?;
        if fold_merkle_branch(coinbase.txid(), &self.coinbase_branch, 0)
            != self.parent_header.merkle_root
        {
            return Err(AuxPowError::CoinbaseNotInParent);
        }
        let first = coinbase
            .inputs
            .first()
            .ok_or(AuxPowError::CoinbaseNoInputs)?;
        let script = &first.script_sig;
        let pc = find(script, &root).ok_or(AuxPowError::MissingChainRoot)?;
        match find(script, &MERGED_MINING_MAGIC) {
            Some(head) => {
                if find(&script[head + 1..], &MERGED_MINING_MAGIC).is_some() {
                    return Err(AuxPowError::MultipleMagic);
                }
                if head + MERGED_MINING_MAGIC.len() != pc {
                    return Err(AuxPowError::MagicNotBeforeRoot);
                }
            }
            None => {
                // SPEC-GAP SL-LEDGER-G3: "starts within the first 20 bytes" (offset <= 20).
                if pc > MAX_ROOT_OFFSET_WITHOUT_MAGIC {
                    return Err(AuxPowError::RootTooLate);
                }
            }
        }
        let after = &script[pc + 32..];
        if after.len() < 8 {
            return Err(AuxPowError::MissingSizeNonce);
        }
        let size = u32::from_le_bytes(after[0..4].try_into().unwrap());
        let nonce = u32::from_le_bytes(after[4..8].try_into().unwrap());
        // SPEC-GAP SL-LEDGER-G1: proof-level chain_merkle_size / chain_merkle_nonce must equal the
        // values committed in the parent coinbase.
        let expected_size = if h >= 32 { 0 } else { 1u32 << h };
        if size != expected_size || self.chain_merkle_size != size {
            return Err(AuxPowError::BadMerkleSize);
        }
        if nonce != self.chain_merkle_nonce {
            return Err(AuxPowError::NonceMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_index_small_trees() {
        assert_eq!(expected_chain_index(0, 1, 0), 0);
        assert!(expected_chain_index(7, 1, 4) < 16);
    }
}
