//! Size-hiding sparse masked salted Merkle set trees for `sets.{auth,devices,certs,members}`
//! (`seallink-set-head/1`, SPEC-03 §3.1 item 1):
//!
//! * `leaf_digest = H_tag(entry.type, JCS(entry))`, leaf `L = H_tag(merkle-leaf, leaf_digest)`;
//! * slot `= be_u64(H_tag(set-slot, seed || leaf_digest || be_u32(ctr))[0..8]) & (2^D - 1)`,
//!   `ctr = 0, 1, ...` skipping collisions;
//! * empty subtree at `(level, prefix)` = `M(level, prefix) = H_tag(set-mask, seed || u8(level) || be_u64(prefix))`
//!   (`level 0` = leaf slot, `level D` = root; empty set root = `M(D, 0)`);
//! * internal node `H_tag(merkle-node, left || right)`, left child = prefix bit 0.
//!
//! Proofs are `SetEntryMerkleProof` = [`MerkleProof`] with exactly `D` bottom-up steps.

use crate::hash::{tagged_hash, tagged_hash_parts, tags};
use crate::proof::{fold_steps, merkle_leaf, merkle_node, MerkleProof, ProofStep, Side};
use crate::{Hash32, MerkleError};
use sl_core::Value;
use std::collections::BTreeMap;

/// The four entry-based set kinds sharing `seallink-set-head/1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetKind {
    /// `sets.auth`, `seallink-auth-entry/1`, depth 16.
    Auth,
    /// `sets.devices`, `seallink-device-entry/1`, depth 16.
    Devices,
    /// `sets.certs`, `seallink-cert-entry/1`, depth 20.
    Certs,
    /// `sets.members`, `seallink-member-entry/1`, depth 34.
    Members,
}

impl SetKind {
    /// Parse a `set_kind` wire value (`"auth" | "devices" | "certs" | "members"`).
    pub fn from_set_kind(s: &str) -> Option<Self> {
        Some(match s {
            "auth" => SetKind::Auth,
            "devices" => SetKind::Devices,
            "certs" => SetKind::Certs,
            "members" => SetKind::Members,
            _ => return None,
        })
    }

    /// Parse an entry `type` (`seallink-auth-entry/1`, ...).
    pub fn from_entry_type(t: &str) -> Option<Self> {
        Some(match t {
            "seallink-auth-entry/1" => SetKind::Auth,
            "seallink-device-entry/1" => SetKind::Devices,
            "seallink-cert-entry/1" => SetKind::Certs,
            "seallink-member-entry/1" => SetKind::Members,
            _ => return None,
        })
    }

    /// `set_kind` wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            SetKind::Auth => "auth",
            SetKind::Devices => "devices",
            SetKind::Certs => "certs",
            SetKind::Members => "members",
        }
    }

    /// Entry object type (also the leaf-digest domain tag).
    pub fn entry_type(self) -> &'static str {
        match self {
            SetKind::Auth => "seallink-auth-entry/1",
            SetKind::Devices => "seallink-device-entry/1",
            SetKind::Certs => "seallink-cert-entry/1",
            SetKind::Members => "seallink-member-entry/1",
        }
    }

    /// Fixed tree depth `D` (= exact proof step count).
    pub fn depth(self) -> u32 {
        match self {
            SetKind::Auth | SetKind::Devices => 16,
            SetKind::Certs => 20,
            SetKind::Members => 34,
        }
    }
}

/// `leaf_digest = H_tag(entry_type, entry_jcs)` from already-canonical entry bytes.
pub fn set_leaf_digest_jcs(entry_type: &str, entry_jcs: &[u8]) -> Hash32 {
    tagged_hash(entry_type, entry_jcs)
}

/// `leaf_digest = H_tag(entry.type, JCS(entry))` from a parsed entry object.
pub fn set_leaf_digest(entry: &Value) -> Result<Hash32, MerkleError> {
    let t = entry
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| MerkleError::BadJson("set entry has no string type".into()))?;
    Ok(set_leaf_digest_jcs(t, &entry.to_jcs()))
}

/// Positional empty-subtree mask `M(level, prefix)`.
pub fn set_mask(mask_seed: &Hash32, level: u8, prefix: u64) -> Hash32 {
    tagged_hash_parts(
        tags::SET_MASK,
        &[mask_seed, &[level], &prefix.to_be_bytes()],
    )
}

/// Keyed PRF slot candidate `slot(entry, ctr)` for depth `depth` (`1..=64`).
pub fn set_slot(mask_seed: &Hash32, leaf_digest: &Hash32, ctr: u32, depth: u32) -> u64 {
    let h = tagged_hash_parts(
        tags::SET_SLOT,
        &[mask_seed, leaf_digest, &ctr.to_be_bytes()],
    );
    u64::from_be_bytes(h[..8].try_into().unwrap()) & slot_mask(depth)
}

fn slot_mask(depth: u32) -> u64 {
    if depth >= 64 {
        u64::MAX
    } else {
        (1u64 << depth) - 1
    }
}

/// Slot index implied by a proof's sides (bit `i` = 1 iff step `i` has `side == L`).
pub fn slot_from_steps(steps: &[ProofStep]) -> u64 {
    steps.iter().take(64).enumerate().fold(0u64, |acc, (i, s)| {
        if s.side == Side::L {
            acc | (1u64 << i)
        } else {
            acc
        }
    })
}

/// Publisher-side sparse set builder (also used to recompute roots in tests).
#[derive(Debug, Clone)]
pub struct SparseSet {
    depth: u32,
    seed: Hash32,
    slots: BTreeMap<u64, Hash32>,
}

impl SparseSet {
    /// Empty set of depth `D` (`1..=64`) keyed by `mask_seed`.
    pub fn new(depth: u32, mask_seed: Hash32) -> Result<Self, MerkleError> {
        if !(1..=64).contains(&depth) {
            return Err(MerkleError::BadDepth(depth));
        }
        Ok(SparseSet {
            depth,
            seed: mask_seed,
            slots: BTreeMap::new(),
        })
    }

    /// Empty set for `kind` (depth fixed by kind).
    pub fn for_kind(kind: SetKind, mask_seed: Hash32) -> Self {
        Self::new(kind.depth(), mask_seed).expect("kind depths are valid")
    }

    /// Tree depth `D`.
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// Number of real entries.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True when no entries.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Place `leaf_digest` at its keyed-PRF slot (skipping collisions); returns the slot.
    pub fn insert(&mut self, leaf_digest: Hash32) -> Result<u64, MerkleError> {
        if let Some(s) = self.slot_of(&leaf_digest) {
            return Err(MerkleError::SlotOccupied(s));
        }
        if self.depth < 64 && self.slots.len() as u64 >= (1u64 << self.depth) {
            return Err(MerkleError::BadBatchSize(self.slots.len() + 1));
        }
        let mut ctr = 0u32;
        loop {
            let s = set_slot(&self.seed, &leaf_digest, ctr, self.depth);
            if let std::collections::btree_map::Entry::Vacant(e) = self.slots.entry(s) {
                e.insert(leaf_digest);
                return Ok(s);
            }
            ctr = ctr.checked_add(1).ok_or(MerkleError::SlotOccupied(s))?;
        }
    }

    /// Place `leaf_digest` at an explicit slot ("equivalent CSPRNG sampling without replacement").
    pub fn insert_at(&mut self, slot: u64, leaf_digest: Hash32) -> Result<(), MerkleError> {
        if slot & !slot_mask(self.depth) != 0 {
            return Err(MerkleError::IndexOutOfRange);
        }
        if self.slots.contains_key(&slot) {
            return Err(MerkleError::SlotOccupied(slot));
        }
        if let Some(s) = self.slot_of(&leaf_digest) {
            return Err(MerkleError::SlotOccupied(s));
        }
        self.slots.insert(slot, leaf_digest);
        Ok(())
    }

    /// Slot currently holding `leaf_digest`.
    pub fn slot_of(&self, leaf_digest: &Hash32) -> Option<u64> {
        self.slots
            .iter()
            .find(|(_, d)| *d == leaf_digest)
            .map(|(s, _)| *s)
    }

    /// Occupied `(slot, leaf_digest)` pairs in slot order.
    pub fn entries(&self) -> impl Iterator<Item = (u64, &Hash32)> {
        self.slots.iter().map(|(s, d)| (*s, d))
    }

    /// Non-empty node hashes per level (`levels[l][prefix]`, `l = 0..=D`).
    // SPEC-GAP MERKLE-G2: node = H_tag(merkle-node, N(l-1, 2p) || N(l-1, 2p+1)).
    fn levels(&self) -> Vec<BTreeMap<u64, Hash32>> {
        let mut levels = Vec::with_capacity(self.depth as usize + 1);
        let mut cur: BTreeMap<u64, Hash32> = self
            .slots
            .iter()
            .map(|(s, d)| (*s, merkle_leaf(d)))
            .collect();
        for level in 0..self.depth {
            let mut next = BTreeMap::new();
            for &prefix in cur.keys() {
                let parent = prefix >> 1;
                if next.contains_key(&parent) {
                    continue;
                }
                let (l, r) = (parent << 1, (parent << 1) | 1);
                let lh = cur
                    .get(&l)
                    .copied()
                    .unwrap_or_else(|| set_mask(&self.seed, level as u8, l));
                let rh = cur
                    .get(&r)
                    .copied()
                    .unwrap_or_else(|| set_mask(&self.seed, level as u8, r));
                next.insert(parent, merkle_node(&lh, &rh));
            }
            levels.push(cur);
            cur = next;
        }
        levels.push(cur);
        levels
    }

    /// `merkle_root` of the set (`M(D, 0)` when empty).
    pub fn root(&self) -> Hash32 {
        if self.slots.is_empty() {
            return set_mask(&self.seed, self.depth as u8, 0);
        }
        self.levels()[self.depth as usize][&0]
    }

    /// `SetEntryMerkleProof` (exactly `D` steps) for the entry at `slot`.
    pub fn proof(&self, slot: u64) -> Result<MerkleProof, MerkleError> {
        let leaf_digest = *self.slots.get(&slot).ok_or(MerkleError::IndexOutOfRange)?;
        let levels = self.levels();
        let mut steps = Vec::with_capacity(self.depth as usize);
        for level in 0..self.depth {
            let p = slot >> level;
            let sib = p ^ 1;
            let hash = levels[level as usize]
                .get(&sib)
                .copied()
                .unwrap_or_else(|| set_mask(&self.seed, level as u8, sib));
            // SPEC-GAP MERKLE-G2: step i = sibling at level i; side R iff slot bit i == 0.
            let side = if p & 1 == 0 { Side::R } else { Side::L };
            steps.push(ProofStep { side, hash });
        }
        Ok(MerkleProof {
            root: levels[self.depth as usize][&0],
            leaf_digest,
            steps,
        })
    }
}

/// Verify a `SetEntryMerkleProof`: exactly `depth` steps, `proof.leaf_digest == leaf_digest`,
/// fold == `proof.root`, `proof.root == head_merkle_root`.
pub fn verify_set_entry_proof(
    proof: &MerkleProof,
    depth: u32,
    leaf_digest: &Hash32,
    head_merkle_root: &Hash32,
) -> Result<(), MerkleError> {
    if proof.steps.len() != depth as usize {
        return Err(MerkleError::WrongStepCount {
            expected: depth as usize,
            got: proof.steps.len(),
        });
    }
    if &proof.leaf_digest != leaf_digest {
        return Err(MerkleError::LeafMismatch);
    }
    if fold_steps(&proof.leaf_digest, &proof.steps) != proof.root {
        return Err(MerkleError::ProofRootMismatch);
    }
    if &proof.root != head_merkle_root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}

/// Verify `entry` (whose `type` must be `kind.entry_type()`) against `head.merkle_root` via `proof`.
pub fn verify_set_entry(
    kind: SetKind,
    entry: &Value,
    proof: &MerkleProof,
    head_merkle_root: &Hash32,
) -> Result<(), MerkleError> {
    if entry.get("type").and_then(Value::as_str) != Some(kind.entry_type()) {
        return Err(MerkleError::BadJson(format!(
            "entry type is not {}",
            kind.entry_type()
        )));
    }
    verify_set_entry_proof(
        proof,
        kind.depth(),
        &set_leaf_digest(entry)?,
        head_merkle_root,
    )
}
