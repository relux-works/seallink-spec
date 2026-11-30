//! `0x02 BATCH_ANCHOR` Merkle batch tree (SPEC-02 §5.3 `SL-LDGR-014`), also used for the
//! `0x14` log `batch_root` (SPEC-05 §6.2):
//! dedupe + sort the 32-byte item digests ascending, `L_i = H_tag(merkle-leaf, d_i)`,
//! `node(l, r) = H_tag(merkle-node, l || r)`, odd last node promoted unchanged, `N == 1 -> root = L_0`.

use crate::proof::{fold_steps, merkle_leaf, merkle_node, MerkleProof, ProofStep, Side};
use crate::{Hash32, MerkleError};

/// Maximum distinct item digests in one batch (`1 <= N <= 65536`).
pub const MAX_BATCH_ITEMS: usize = 65536;
/// Maximum `steps[]` length of a batch `MerkleProof` (`len <= 16`).
pub const MAX_BATCH_PROOF_STEPS: usize = 16;

/// Deduplicate and sort item digests in strictly ascending unsigned byte order.
pub fn sort_dedup(items: &[Hash32]) -> Vec<Hash32> {
    let mut v = items.to_vec();
    v.sort_unstable();
    v.dedup();
    v
}

/// A built batch tree (all levels retained so proofs can be produced).
#[derive(Debug, Clone)]
pub struct BatchTree {
    digests: Vec<Hash32>,
    levels: Vec<Vec<Hash32>>,
}

impl BatchTree {
    /// Build from (unsorted, possibly duplicated) item digests; requires `1 <= distinct N <= 65536`.
    pub fn build(items: &[Hash32]) -> Result<Self, MerkleError> {
        let digests = sort_dedup(items);
        if digests.is_empty() || digests.len() > MAX_BATCH_ITEMS {
            return Err(MerkleError::BadBatchSize(digests.len()));
        }
        let mut levels = vec![digests.iter().map(merkle_leaf).collect::<Vec<_>>()];
        while levels.last().map_or(0, Vec::len) > 1 {
            let cur = levels.last().unwrap();
            let mut next = Vec::with_capacity(cur.len().div_ceil(2));
            for pair in cur.chunks(2) {
                next.push(if pair.len() == 2 {
                    merkle_node(&pair[0], &pair[1])
                } else {
                    pair[0]
                });
            }
            levels.push(next);
        }
        Ok(BatchTree { digests, levels })
    }

    /// The batch root (`op_return.commitment` for `0x02`).
    pub fn root(&self) -> Hash32 {
        self.levels.last().unwrap()[0]
    }

    /// The sorted, deduplicated item digests (`d_0 < d_1 < ...`).
    pub fn digests(&self) -> &[Hash32] {
        &self.digests
    }

    /// Inclusion proof for the item at sorted position `index`.
    pub fn proof(&self, index: usize) -> Result<MerkleProof, MerkleError> {
        if index >= self.digests.len() {
            return Err(MerkleError::IndexOutOfRange);
        }
        let mut steps = Vec::new();
        let mut i = index;
        for level in &self.levels[..self.levels.len() - 1] {
            if i % 2 == 1 {
                steps.push(ProofStep {
                    side: Side::L,
                    hash: level[i - 1],
                });
            } else if i + 1 < level.len() {
                steps.push(ProofStep {
                    side: Side::R,
                    hash: level[i + 1],
                });
            } // else: odd last node promoted, no step at this level.
            i /= 2;
        }
        Ok(MerkleProof {
            root: self.root(),
            leaf_digest: self.digests[index],
            steps,
        })
    }

    /// Inclusion proof for item digest `d`, if present.
    pub fn proof_for(&self, d: &Hash32) -> Option<MerkleProof> {
        let idx = self.digests.binary_search(d).ok()?;
        self.proof(idx).ok()
    }
}

/// Root of the batch over `items` (dedupe + sort applied); errors on empty or oversize batches.
pub fn batch_root(items: &[Hash32]) -> Result<Hash32, MerkleError> {
    Ok(BatchTree::build(items)?.root())
}

/// SPEC-02 §5.3 step 5: `len(steps) <= 16`, fold == `proof.root`, `proof.root == commitment`.
pub fn verify_batch_proof(proof: &MerkleProof, commitment: &Hash32) -> Result<(), MerkleError> {
    if proof.steps.len() > MAX_BATCH_PROOF_STEPS {
        return Err(MerkleError::TooManySteps {
            max: MAX_BATCH_PROOF_STEPS,
            got: proof.steps.len(),
        });
    }
    if fold_steps(&proof.leaf_digest, &proof.steps) != proof.root {
        return Err(MerkleError::ProofRootMismatch);
    }
    if &proof.root != commitment {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}

/// [`verify_batch_proof`] plus `proof.leaf_digest == item_digest`.
pub fn verify_batch_inclusion(
    proof: &MerkleProof,
    item_digest: &Hash32,
    commitment: &Hash32,
) -> Result<(), MerkleError> {
    if &proof.leaf_digest != item_digest {
        return Err(MerkleError::LeafMismatch);
    }
    verify_batch_proof(proof, commitment)
}
