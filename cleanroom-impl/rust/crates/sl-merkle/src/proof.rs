//! The shared `{root, leaf_digest, steps[{side, hash}]}` proof shape used by
//! `MerkleProof` / `BatchMerkleProof` (SPEC-02 §5.3) and `SetEntryMerkleProof` (SPEC-03 §3.1),
//! and its fold: `cur = H_tag("seallink-merkle-leaf/1", leaf_digest)`, then per step
//! `L: cur = node(hash, cur)`, `R: cur = node(cur, hash)`.

use crate::hash::{tagged_hash, tagged_hash_parts, tags};
use crate::{hash_from_hex, hash_to_hex, Hash32, MerkleError};
use sl_core::{Map, Value};

/// Which side the step's sibling `hash` sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Sibling is the LEFT child: `cur = node(hash, cur)`.
    L,
    /// Sibling is the RIGHT child: `cur = node(cur, hash)`.
    R,
}

impl Side {
    /// Wire string (`"L"` / `"R"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Side::L => "L",
            Side::R => "R",
        }
    }
}

/// One audit-path step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofStep {
    /// Side of the sibling.
    pub side: Side,
    /// Sibling hash.
    pub hash: Hash32,
}

/// `{root, leaf_digest, steps}` inclusion proof (batch `MerkleProof` or `SetEntryMerkleProof`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    /// Claimed root.
    pub root: Hash32,
    /// Item digest `d` (batch) or entry `leaf_digest` (sets); the leaf is `H_tag(merkle-leaf, d)`.
    pub leaf_digest: Hash32,
    /// Bottom-up audit path.
    pub steps: Vec<ProofStep>,
}

/// `H_tag("seallink-merkle-leaf/1", d)`.
pub fn merkle_leaf(d: &Hash32) -> Hash32 {
    tagged_hash(tags::MERKLE_LEAF, d)
}

/// `H_tag("seallink-merkle-node/1", left || right)`.
pub fn merkle_node(left: &Hash32, right: &Hash32) -> Hash32 {
    tagged_hash_parts(tags::MERKLE_NODE, &[left, right])
}

/// Fold `steps` starting from `merkle_leaf(leaf_digest)`; returns the computed root.
pub fn fold_steps(leaf_digest: &Hash32, steps: &[ProofStep]) -> Hash32 {
    let mut cur = merkle_leaf(leaf_digest);
    for s in steps {
        cur = match s.side {
            Side::L => merkle_node(&s.hash, &cur),
            Side::R => merkle_node(&cur, &s.hash),
        };
    }
    cur
}

impl MerkleProof {
    /// Root computed by folding this proof (does not compare anything).
    pub fn computed_root(&self) -> Hash32 {
        fold_steps(&self.leaf_digest, &self.steps)
    }

    /// Parse the closed JSON shape `{root, leaf_digest, steps:[{side, hash}]}` (no step-count limit).
    pub fn from_json(v: &Value) -> Result<Self, MerkleError> {
        let o = closed_object(v, &["root", "leaf_digest", "steps"], &[])?;
        let root = hex_member(o, "root")?;
        let leaf_digest = hex_member(o, "leaf_digest")?;
        let steps_v = o
            .get("steps")
            .and_then(Value::as_array)
            .ok_or_else(|| MerkleError::BadJson("steps must be an array".into()))?;
        let mut steps = Vec::with_capacity(steps_v.len());
        for s in steps_v {
            let so = closed_object(s, &["side", "hash"], &[])?;
            let side = match so.get("side").and_then(Value::as_str) {
                Some("L") => Side::L,
                Some("R") => Side::R,
                _ => return Err(MerkleError::BadJson("side must be \"L\" or \"R\"".into())),
            };
            steps.push(ProofStep {
                side,
                hash: hex_member(so, "hash")?,
            });
        }
        Ok(MerkleProof {
            root,
            leaf_digest,
            steps,
        })
    }

    /// Serialize to the JSON wire shape.
    pub fn to_json(&self) -> Value {
        let steps: Vec<Value> = self
            .steps
            .iter()
            .map(|s| {
                Value::object([
                    ("side", Value::from(s.side.as_str())),
                    ("hash", Value::from(hash_to_hex(&s.hash))),
                ])
            })
            .collect();
        Value::object([
            ("root", Value::from(hash_to_hex(&self.root))),
            ("leaf_digest", Value::from(hash_to_hex(&self.leaf_digest))),
            ("steps", Value::from(steps)),
        ])
    }
}

/// Require `v` to be an object with exactly `required` members plus any of `optional`.
pub(crate) fn closed_object<'a>(
    v: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map, MerkleError> {
    let o = v
        .as_object()
        .ok_or_else(|| MerkleError::BadJson("expected object".into()))?;
    for r in required {
        if !o.contains_key(r) {
            return Err(MerkleError::BadJson(format!("missing member {r}")));
        }
    }
    for k in o.keys() {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return Err(MerkleError::BadJson(format!("unexpected member {k}")));
        }
    }
    Ok(o)
}

/// Read a required `Hex64` member.
pub(crate) fn hex_member(o: &Map, k: &str) -> Result<Hash32, MerkleError> {
    let s = o
        .get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| MerkleError::BadJson(format!("{k} must be a Hex64 string")))?;
    hash_from_hex(s)
}

/// Read a required canonical non-negative integer member (no fraction / exponent forms).
pub(crate) fn u64_member(o: &Map, k: &str) -> Result<u64, MerkleError> {
    match o.get(k) {
        Some(Value::Number(sl_core::Number::UInt(n))) => Ok(*n),
        _ => Err(MerkleError::BadJson(format!(
            "{k} must be a non-negative integer"
        ))),
    }
}
