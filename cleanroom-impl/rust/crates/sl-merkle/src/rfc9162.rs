//! RFC 9162 §2.1 Merkle Tree Hash over the `0x14` log checkpoint chain (SPEC-05 §6.2):
//! `C_i = H_tag(log-ckpt-leaf, be_u64(i + 1) || object_id(cp_{i+1}.payload))`,
//! `M(L, R) = H_tag(log-ckpt-node, L || R)`, empty tree = `H_tag(log-ckpt-empty, b"")`.
//! `checkpoints_root(cp_k) = MTH([C_0 .. C_{k-2}])`.
//!
//! Also: RFC 9162 §2.1.3 inclusion paths (`CheckpointsInclusionProof`), and the
//! peaks / `append_rfc9162_leaf` used by `invalid_checkpoint_chain` fraud proofs.

use crate::hash::{tagged_hash, tagged_hash_parts, tags};
use crate::proof::{closed_object, u64_member};
use crate::{hash_from_hex, hash_to_hex, Hash32, MerkleError};
use sl_core::Value;

/// Maximum `CheckpointsInclusionProof.hashes` / fraud `peaks` length (schema `maxItems: 64`).
pub const MAX_PATH_HASHES: usize = 64;

// SPEC-GAP MERKLE-G7: leaf input is object_id(cp_seq.payload), prefixed by be_u64(seq).
/// Checkpoint leaf `C_{seq-1} = H_tag(log-ckpt-leaf, be_u64(seq) || object_id)` for checkpoint `seq >= 1`.
pub fn checkpoint_leaf(seq: u64, checkpoint_object_id: &Hash32) -> Hash32 {
    tagged_hash_parts(
        tags::LOG_CKPT_LEAF,
        &[&seq.to_be_bytes(), checkpoint_object_id],
    )
}

/// Node `M(L, R) = H_tag(log-ckpt-node, L || R)`.
pub fn checkpoint_node(left: &Hash32, right: &Hash32) -> Hash32 {
    tagged_hash_parts(tags::LOG_CKPT_NODE, &[left, right])
}

/// Empty tree root `H_tag(log-ckpt-empty, b"")` (`checkpoints_root` at `seq == 1`).
pub fn empty_root() -> Hash32 {
    tagged_hash(tags::LOG_CKPT_EMPTY, b"")
}

/// Largest power of two strictly less than `n` (`n >= 2`).
fn split_point(n: usize) -> usize {
    let mut k = 1usize;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// RFC 9162 `MTH(D[n])` over already-hashed leaves (empty -> [`empty_root`], one -> the leaf).
pub fn mth(leaves: &[Hash32]) -> Hash32 {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let k = split_point(n);
            checkpoint_node(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// Leaves `C_0..C_{n-1}` from the payload object ids of `cp_1..cp_n` (in seq order).
pub fn checkpoint_leaves(object_ids: &[Hash32]) -> Vec<Hash32> {
    object_ids
        .iter()
        .enumerate()
        .map(|(i, id)| checkpoint_leaf(i as u64 + 1, id))
        .collect()
}

/// Expected `checkpoints_root` of `cp_k` given `object_id(cp_1.payload) .. object_id(cp_{k-1}.payload)`.
pub fn checkpoints_root(prev_object_ids: &[Hash32]) -> Hash32 {
    mth(&checkpoint_leaves(prev_object_ids))
}

/// RFC 9162 §2.1.3.1 `PATH(m, D[n])` audit path for leaf `m`.
pub fn inclusion_path(leaves: &[Hash32], m: usize) -> Result<Vec<Hash32>, MerkleError> {
    if m >= leaves.len() {
        return Err(MerkleError::IndexOutOfRange);
    }
    fn path(m: usize, d: &[Hash32], out: &mut Vec<Hash32>) {
        let n = d.len();
        if n <= 1 {
            return;
        }
        let k = split_point(n);
        if m < k {
            path(m, &d[..k], out);
            out.push(mth(&d[k..]));
        } else {
            path(m - k, &d[k..], out);
            out.push(mth(&d[..k]));
        }
    }
    let mut out = Vec::new();
    path(m, leaves, &mut out);
    Ok(out)
}

/// RFC 9162 §2.1.3.2: root implied by `(leaf_index, tree_size, leaf_hash, path)`.
pub fn root_from_inclusion_path(
    leaf_index: u64,
    tree_size: u64,
    leaf_hash: &Hash32,
    path: &[Hash32],
) -> Result<Hash32, MerkleError> {
    if leaf_index >= tree_size {
        return Err(MerkleError::IndexOutOfRange);
    }
    if path.len() > MAX_PATH_HASHES {
        return Err(MerkleError::TooManySteps {
            max: MAX_PATH_HASHES,
            got: path.len(),
        });
    }
    let (mut fn_, mut sn) = (leaf_index, tree_size - 1);
    let mut r = *leaf_hash;
    for p in path {
        if sn == 0 {
            return Err(MerkleError::BadPathLength);
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = checkpoint_node(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = checkpoint_node(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err(MerkleError::BadPathLength);
    }
    Ok(r)
}

/// RFC 9162 §2.1.3.2 inclusion verification against `root`.
pub fn verify_inclusion(
    leaf_index: u64,
    tree_size: u64,
    leaf_hash: &Hash32,
    path: &[Hash32],
    root: &Hash32,
) -> Result<(), MerkleError> {
    if &root_from_inclusion_path(leaf_index, tree_size, leaf_hash, path)? != root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}

/// `CheckpointsInclusionProof` (`{leaf_index, tree_size, hashes}`, `schemas/log.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointsInclusionProof {
    /// 0-based leaf index (`seq_a - 1`).
    pub leaf_index: u64,
    /// Tree size (`seq_b - 1`).
    pub tree_size: u64,
    /// Audit path.
    pub hashes: Vec<Hash32>,
}

impl CheckpointsInclusionProof {
    /// Parse the closed JSON shape (`hashes` `maxItems: 64`, `tree_size >= 1`).
    pub fn from_json(v: &Value) -> Result<Self, MerkleError> {
        let o = closed_object(v, &["leaf_index", "tree_size", "hashes"], &[])?;
        let leaf_index = u64_member(o, "leaf_index")?;
        let tree_size = u64_member(o, "tree_size")?;
        if tree_size == 0 {
            return Err(MerkleError::BadJson("tree_size must be >= 1".into()));
        }
        let hv = o
            .get("hashes")
            .and_then(Value::as_array)
            .ok_or_else(|| MerkleError::BadJson("hashes must be an array".into()))?;
        if hv.len() > MAX_PATH_HASHES {
            return Err(MerkleError::TooManySteps {
                max: MAX_PATH_HASHES,
                got: hv.len(),
            });
        }
        let hashes = hv
            .iter()
            .map(|h| {
                h.as_str()
                    .ok_or_else(|| MerkleError::BadJson("hash must be a string".into()))
                    .and_then(hash_from_hex)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(CheckpointsInclusionProof {
            leaf_index,
            tree_size,
            hashes,
        })
    }

    /// Serialize to the JSON wire shape.
    pub fn to_json(&self) -> Value {
        Value::object([
            ("leaf_index", Value::from(self.leaf_index)),
            ("tree_size", Value::from(self.tree_size)),
            (
                "hashes",
                Value::from(
                    self.hashes
                        .iter()
                        .map(|h| Value::from(hash_to_hex(h)))
                        .collect::<Vec<_>>(),
                ),
            ),
        ])
    }

    /// Verify that `leaf_hash` sits at `leaf_index` of the size-`tree_size` tree with root `root`.
    pub fn verify(&self, leaf_hash: &Hash32, root: &Hash32) -> Result<(), MerkleError> {
        verify_inclusion(
            self.leaf_index,
            self.tree_size,
            leaf_hash,
            &self.hashes,
            root,
        )
    }
}

// SPEC-GAP MERKLE-G4: peaks order / bagging / append are inferred (left-to-right, right fold).
/// Perfect-subtree peaks of `MTH(leaves)`, left to right (largest first; `popcount(n)` entries).
pub fn peaks(leaves: &[Hash32]) -> Vec<Hash32> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut rem = leaves.len();
    while rem > 0 {
        let size = 1usize << (usize::BITS - 1 - rem.leading_zeros());
        out.push(mth(&leaves[start..start + size]));
        start += size;
        rem -= size;
    }
    out
}

/// Bag peaks into the RFC 9162 root: right fold `M(p0, M(p1, ... p_last))`; no peaks -> [`empty_root`].
pub fn bag_peaks(peaks: &[Hash32]) -> Hash32 {
    match peaks.split_last() {
        None => empty_root(),
        Some((last, rest)) => rest
            .iter()
            .rev()
            .fold(*last, |acc, p| checkpoint_node(p, &acc)),
    }
}

/// Check `peaks.len() == popcount(n)` and that the peaks bag to `root`.
pub fn verify_peaks(peaks: &[Hash32], n: u64, root: &Hash32) -> Result<(), MerkleError> {
    if peaks.len() != n.count_ones() as usize {
        return Err(MerkleError::BadPeaks {
            expected: n.count_ones() as usize,
            got: peaks.len(),
        });
    }
    if &bag_peaks(peaks) != root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}

/// Append `leaf` to a size-`n` tree given its peaks; returns the size-`n+1` peaks.
pub fn append_leaf_peaks(
    peaks: &[Hash32],
    n: u64,
    leaf: &Hash32,
) -> Result<Vec<Hash32>, MerkleError> {
    if peaks.len() != n.count_ones() as usize {
        return Err(MerkleError::BadPeaks {
            expected: n.count_ones() as usize,
            got: peaks.len(),
        });
    }
    let mut out = peaks.to_vec();
    out.push(*leaf);
    let mut m = n;
    while m & 1 == 1 {
        let right = out.pop().unwrap();
        let left = out.pop().unwrap();
        out.push(checkpoint_node(&left, &right));
        m >>= 1;
    }
    Ok(out)
}

/// `append_rfc9162_leaf(peaks, n, leaf)`: root of the size-`n+1` tree.
pub fn append_rfc9162_leaf(peaks: &[Hash32], n: u64, leaf: &Hash32) -> Result<Hash32, MerkleError> {
    Ok(bag_peaks(&append_leaf_peaks(peaks, n, leaf)?))
}
