//! Canonical Fixed-Depth-256 Logical Binary SMT (`denials_root`, SPEC-05 §6 item 3):
//! key `k = SHA256(UTF8(denial_key))`, MSB-first path (`d = 0` at root, `d = 255` at leaf, bit 0 = left),
//! `D[0] = H_tag(smt-empty, b"")`, `D[h] = H_tag(smt-node, D[h-1] || D[h-1])`,
//! leaf `L(k, v) = H_tag(smt-leaf, k || v)`, node `H_tag(smt-node, left || right)`.
//!
//! `SmtProof`: MSB-first 32-byte `bitmap` (bit `d` set iff the sibling at that depth is non-default),
//! bottom-up `siblings` (`h = 1..256`, i.e. `d = 255..0`), `len == popcount(bitmap)`, canonical
//! `sib != D[h-1]` for every 1-bit.

use crate::hash::{sha256, tagged_hash, tagged_hash_parts, tags};
use crate::proof::{closed_object, hex_member};
use crate::{hash_from_hex, hash_to_hex, Hash32, MerkleError};
use sl_core::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Tree depth.
pub const SMT_DEPTH: usize = 256;

fn defaults() -> &'static [Hash32; SMT_DEPTH + 1] {
    static D: OnceLock<[Hash32; SMT_DEPTH + 1]> = OnceLock::new();
    D.get_or_init(|| {
        let mut d = [[0u8; 32]; SMT_DEPTH + 1];
        d[0] = tagged_hash(tags::SMT_EMPTY, b"");
        for h in 1..=SMT_DEPTH {
            d[h] = smt_node(&d[h - 1], &d[h - 1]);
        }
        d
    })
}

/// Default (empty) subtree hash `D[h]` for height `h` in `0..=256`.
pub fn smt_default(h: usize) -> Hash32 {
    defaults()[h]
}

/// Empty tree root `D[256]` (`SMT_EMPTY_ROOT`).
pub fn smt_empty_root() -> Hash32 {
    defaults()[SMT_DEPTH]
}

/// SMT key hash `k = SHA256(UTF8(denial_key))`.
pub fn smt_key(denial_key: &str) -> Hash32 {
    sha256(denial_key.as_bytes())
}

/// Leaf `L(k, v) = H_tag(smt-leaf, k || v)`.
// SPEC-GAP MERKLE-G6: `v` is opaque here; vectors use v = content_addr(state_record).
pub fn smt_leaf(key: &Hash32, value: &Hash32) -> Hash32 {
    tagged_hash_parts(tags::SMT_LEAF, &[key, value])
}

/// Node `H_tag(smt-node, left || right)`.
pub fn smt_node(left: &Hash32, right: &Hash32) -> Hash32 {
    tagged_hash_parts(tags::SMT_NODE, &[left, right])
}

/// MSB-first bit `d` of a 32-byte string.
pub fn bit(b: &Hash32, d: usize) -> bool {
    (b[d / 8] >> (7 - (d % 8))) & 1 == 1
}

fn set_bit(b: &mut Hash32, d: usize) {
    b[d / 8] |= 1 << (7 - (d % 8));
}

/// The four `DenialKeyStr` prefixes (`^(act|rel|cred|target):<hex64>|*$`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialKind {
    /// `act:<object_id(notary.payload)>|*`
    Act,
    /// `rel:<object_id(release.payload)>|*`
    Rel,
    /// `cred:<object_id(credential.payload)>|*`
    Cred,
    /// `target:<target_sha256>|*`
    Target,
}

impl DenialKind {
    /// Wire prefix without the colon.
    pub fn prefix(self) -> &'static str {
        match self {
            DenialKind::Act => "act",
            DenialKind::Rel => "rel",
            DenialKind::Cred => "cred",
            DenialKind::Target => "target",
        }
    }
}

/// Build the `DenialKeyStr` `<prefix>:<hex64>|*`.
pub fn denial_key(kind: DenialKind, id: &Hash32) -> String {
    format!("{}:{}|*", kind.prefix(), hash_to_hex(id))
}

/// Parse a strict `DenialKeyStr` into `(kind, id)`.
pub fn parse_denial_key(s: &str) -> Option<(DenialKind, Hash32)> {
    let (p, rest) = s.split_once(':')?;
    let kind = match p {
        "act" => DenialKind::Act,
        "rel" => DenialKind::Rel,
        "cred" => DenialKind::Cred,
        "target" => DenialKind::Target,
        _ => return None,
    };
    let hex = rest.strip_suffix("|*")?;
    Some((kind, hash_from_hex(hex).ok()?))
}

/// Proven state of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtState {
    /// Key present with this 32-byte value.
    Included(Hash32),
    /// Key absent (leaf is `D[0]`).
    Absent,
}

// SPEC-GAP MERKLE-G5: key bit 0 -> left child; bitmap bit d <-> sibling at step h = 256 - d.
/// Root implied by a proof for key hash `key` (enforces popcount and canonical-sibling rules).
pub fn smt_root_from_proof(
    key: &Hash32,
    state: &SmtState,
    bitmap: &Hash32,
    siblings: &[Hash32],
) -> Result<Hash32, MerkleError> {
    let pop = bitmap
        .iter()
        .map(|b| b.count_ones() as usize)
        .sum::<usize>();
    if siblings.len() != pop {
        return Err(MerkleError::BitmapMismatch {
            popcount: pop,
            siblings: siblings.len(),
        });
    }
    let d = defaults();
    let mut cur = match state {
        SmtState::Included(v) => smt_leaf(key, v),
        SmtState::Absent => d[0],
    };
    let mut next = 0usize;
    for h in 1..=SMT_DEPTH {
        let depth = SMT_DEPTH - h;
        let sib = if bit(bitmap, depth) {
            let s = siblings[next];
            next += 1;
            if s == d[h - 1] {
                return Err(MerkleError::NonCanonicalSibling { height: h });
            }
            s
        } else {
            d[h - 1]
        };
        cur = if bit(key, depth) {
            smt_node(&sib, &cur)
        } else {
            smt_node(&cur, &sib)
        };
    }
    Ok(cur)
}

/// `SmtProof` (`schemas/log.schema.json#/$defs/SmtProof`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtProof {
    /// Claimed root (`denials_root`).
    pub root: Hash32,
    /// The `DenialKeyStr`.
    pub key_str: String,
    /// `included` (with value) or `absent`.
    pub state: SmtState,
    /// MSB-first 256-bit sibling bitmap.
    pub bitmap: Hash32,
    /// Bottom-up non-default siblings.
    pub siblings: Vec<Hash32>,
}

impl SmtProof {
    /// Parse the closed JSON shape (`value` required iff `state == "included"`, `siblings <= 256`).
    /// `key_str` is taken verbatim (callers validate `DenialKeyStr` / role scoping).
    pub fn from_json(v: &Value) -> Result<Self, MerkleError> {
        let o = closed_object(
            v,
            &["root", "key_str", "state", "bitmap_hex", "siblings"],
            &["value"],
        )?;
        let root = hex_member(o, "root")?;
        let key_str = o
            .get("key_str")
            .and_then(Value::as_str)
            .ok_or_else(|| MerkleError::BadJson("key_str must be a string".into()))?
            .to_string();
        let state = match (
            o.get("state").and_then(Value::as_str),
            o.contains_key("value"),
        ) {
            (Some("included"), true) => SmtState::Included(hex_member(o, "value")?),
            (Some("absent"), false) => SmtState::Absent,
            (Some("included"), false) | (Some("absent"), true) => {
                return Err(MerkleError::BadState)
            }
            _ => return Err(MerkleError::BadJson("state must be included|absent".into())),
        };
        let bitmap = hex_member(o, "bitmap_hex")?;
        let sv = o
            .get("siblings")
            .and_then(Value::as_array)
            .ok_or_else(|| MerkleError::BadJson("siblings must be an array".into()))?;
        if sv.len() > SMT_DEPTH {
            return Err(MerkleError::TooManySteps {
                max: SMT_DEPTH,
                got: sv.len(),
            });
        }
        let siblings = sv
            .iter()
            .map(|h| {
                h.as_str()
                    .ok_or_else(|| MerkleError::BadJson("sibling must be a string".into()))
                    .and_then(hash_from_hex)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(SmtProof {
            root,
            key_str,
            state,
            bitmap,
            siblings,
        })
    }

    /// Serialize to the JSON wire shape.
    pub fn to_json(&self) -> Value {
        let mut m = sl_core::Map::new();
        m.insert("root", Value::from(hash_to_hex(&self.root)));
        m.insert("key_str", Value::from(self.key_str.as_str()));
        m.insert(
            "state",
            Value::from(match self.state {
                SmtState::Included(_) => "included",
                SmtState::Absent => "absent",
            }),
        );
        m.insert("bitmap_hex", Value::from(hash_to_hex(&self.bitmap)));
        m.insert(
            "siblings",
            Value::from(
                self.siblings
                    .iter()
                    .map(|h| Value::from(hash_to_hex(h)))
                    .collect::<Vec<_>>(),
            ),
        );
        if let SmtState::Included(val) = &self.state {
            m.insert("value", Value::from(hash_to_hex(val)));
        }
        Value::Object(m)
    }

    /// Key hash `SHA256(UTF8(key_str))`.
    pub fn key(&self) -> Hash32 {
        smt_key(&self.key_str)
    }

    /// Root computed from this proof (canonical checks applied, `root` not compared).
    pub fn computed_root(&self) -> Result<Hash32, MerkleError> {
        smt_root_from_proof(&self.key(), &self.state, &self.bitmap, &self.siblings)
    }

    /// Verify the proof is canonical and folds to `self.root`.
    pub fn verify(&self) -> Result<(), MerkleError> {
        if self.computed_root()? != self.root {
            return Err(MerkleError::ProofRootMismatch);
        }
        Ok(())
    }

    /// [`SmtProof::verify`] plus `self.root == expected_root` (e.g. `checkpoint.denials_root`).
    pub fn verify_against(&self, expected_root: &Hash32) -> Result<(), MerkleError> {
        self.verify()?;
        if &self.root != expected_root {
            return Err(MerkleError::RootMismatch);
        }
        Ok(())
    }
}

/// In-memory logical SMT (publisher side / test oracle).
#[derive(Debug, Clone, Default)]
pub struct Smt {
    leaves: BTreeMap<Hash32, Hash32>,
}

impl Smt {
    /// Empty tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set `key -> value` (key is the 32-byte key hash).
    pub fn insert(&mut self, key: Hash32, value: Hash32) -> Option<Hash32> {
        self.leaves.insert(key, value)
    }

    /// Set `SHA256(denial_key) -> value`.
    pub fn insert_str(&mut self, denial_key: &str, value: Hash32) -> Option<Hash32> {
        self.insert(smt_key(denial_key), value)
    }

    /// Remove a key.
    pub fn remove(&mut self, key: &Hash32) -> Option<Hash32> {
        self.leaves.remove(key)
    }

    /// Value at `key`.
    pub fn get(&self, key: &Hash32) -> Option<&Hash32> {
        self.leaves.get(key)
    }

    /// Number of non-empty leaves.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Tree root.
    pub fn root(&self) -> Hash32 {
        let items: Vec<(Hash32, Hash32)> = self.leaves.iter().map(|(k, v)| (*k, *v)).collect();
        subtree(0, &items)
    }

    /// Proof for `denial_key` against the current root.
    pub fn prove_str(&self, denial_key: &str) -> SmtProof {
        let key = smt_key(denial_key);
        let items: Vec<(Hash32, Hash32)> = self.leaves.iter().map(|(k, v)| (*k, *v)).collect();
        let mut bitmap = [0u8; 32];
        let mut top_down = Vec::new();
        let mut cur: &[(Hash32, Hash32)] = &items;
        for d in 0..SMT_DEPTH {
            let split = cur.partition_point(|(k, _)| !bit(k, d));
            let (left, right) = cur.split_at(split);
            let (same, other) = if bit(&key, d) {
                (right, left)
            } else {
                (left, right)
            };
            if !other.is_empty() {
                set_bit(&mut bitmap, d);
                top_down.push(subtree(d + 1, other));
            }
            cur = same;
        }
        let state = match cur.first() {
            Some((k, v)) if *k == key => SmtState::Included(*v),
            _ => SmtState::Absent,
        };
        top_down.reverse();
        SmtProof {
            root: self.root(),
            key_str: denial_key.to_string(),
            state,
            bitmap,
            siblings: top_down,
        }
    }
}

/// Hash of the subtree rooted at depth `d` holding `items` (sorted by key, sharing the first `d` bits).
fn subtree(d: usize, items: &[(Hash32, Hash32)]) -> Hash32 {
    if items.is_empty() {
        return defaults()[SMT_DEPTH - d];
    }
    if d == SMT_DEPTH {
        return smt_leaf(&items[0].0, &items[0].1);
    }
    let split = items.partition_point(|(k, _)| !bit(k, d));
    smt_node(
        &subtree(d + 1, &items[..split]),
        &subtree(d + 1, &items[split..]),
    )
}
