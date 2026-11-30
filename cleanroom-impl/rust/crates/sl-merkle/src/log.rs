//! `0x14` transparency / denial log digests (SPEC-05 §6 items 1–2):
//! `log_id`, batch entry digests, `batch_root` (incl. the empty-batch root), and
//! `checkpoint_state_id`. The checkpoint chain tree lives in [`crate::rfc9162`], the
//! `denials_root` SMT in [`crate::smt`].

use crate::batch::BatchTree;
use crate::hash::{sha256, tagged_hash, tagged_hash_parts, tags};
use crate::{hash_to_hex, Hash32, MerkleError};
use sl_core::Value;

/// `kind_byte` of a log batch entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogEntryKind {
    /// `0x01` issue (credential / notary act / release).
    Issue = 0x01,
    /// `0x02` `seallink-log-revocation/1`.
    Revocation = 0x02,
    /// `0x03` `seallink-log-reinstatement/1`.
    Reinstatement = 0x03,
}

impl LogEntryKind {
    /// From the wire byte.
    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0x01 => LogEntryKind::Issue,
            0x02 => LogEntryKind::Revocation,
            0x03 => LogEntryKind::Reinstatement,
            _ => return None,
        })
    }
}

/// Batch entry digest `H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)`.
pub fn log_entry_digest(kind: LogEntryKind, content_addr: &Hash32) -> Hash32 {
    tagged_hash_parts(tags::LOG_ENTRY, &[&[kind as u8], content_addr])
}

/// `batch_root` when `batch_count == 0`: `H_tag("seallink-batch-empty/1", b"")`.
pub fn batch_empty_root() -> Hash32 {
    tagged_hash(tags::BATCH_EMPTY, b"")
}

/// `batch_root` over log entry digests: SPEC-02 §5.3 tree with `d_i` = entry digest,
/// or [`batch_empty_root`] for an empty batch.
// SPEC-GAP MERKLE-G3: the entry digest is the item digest d_i (then wrapped in merkle-leaf).
pub fn log_batch_root(entry_digests: &[Hash32]) -> Result<Hash32, MerkleError> {
    if entry_digests.is_empty() {
        return Ok(batch_empty_root());
    }
    Ok(BatchTree::build(entry_digests)?.root())
}

/// Build the log batch tree (for producing `BatchMerkleProof`s whose `leaf_digest` is the entry digest).
pub fn log_batch_tree(entry_digests: &[Hash32]) -> Result<BatchTree, MerkleError> {
    BatchTree::build(entry_digests)
}

/// An `Outpoint` `{txid, vout}`; `txid` holds the bytes of the wire hex string as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outpoint {
    /// Transaction id (wire hex order).
    pub txid: Hash32,
    /// Output index.
    pub vout: u64,
}

impl Outpoint {
    /// JSON `{"txid": <hex>, "vout": <n>}`.
    pub fn to_json(&self) -> Value {
        Value::object([
            ("txid", Value::from(hash_to_hex(&self.txid))),
            ("vout", Value::from(self.vout)),
        ])
    }
}

/// Handover predecessor binding inside `log_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogPredecessor {
    /// `predecessor_log_id`.
    pub log_id: Hash32,
    /// `predecessor_terminal_denials_root`.
    pub terminal_denials_root: Hash32,
}

/// Inputs of `log_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogIdParams {
    /// Chain genesis hash.
    pub genesis: Hash32,
    /// Genesis seal outpoint of this log.
    pub genesis_seal_outpoint: Outpoint,
    /// `issuer.name`.
    pub issuer_name: String,
    /// `issuer.registration` outpoint.
    pub issuer_registration: Outpoint,
    /// Network (`"main"`, ...).
    pub network: String,
    /// Log role (`"notary" | "release" | "cred"`).
    pub role: String,
    /// Present iff the log hands over from a predecessor.
    pub predecessor: Option<LogPredecessor>,
}

impl LogIdParams {
    /// The JSON object hashed by `log_id`.
    pub fn preimage(&self) -> Value {
        let mut m = sl_core::Map::new();
        m.insert("genesis", Value::from(hash_to_hex(&self.genesis)));
        m.insert(
            "genesis_seal_outpoint",
            self.genesis_seal_outpoint.to_json(),
        );
        m.insert("issuer_name", Value::from(self.issuer_name.as_str()));
        m.insert("issuer_registration", self.issuer_registration.to_json());
        m.insert("network", Value::from(self.network.as_str()));
        m.insert("role", Value::from(self.role.as_str()));
        if let Some(p) = &self.predecessor {
            m.insert("predecessor_log_id", Value::from(hash_to_hex(&p.log_id)));
            m.insert(
                "predecessor_terminal_denials_root",
                Value::from(hash_to_hex(&p.terminal_denials_root)),
            );
        }
        Value::Object(m)
    }

    /// `log_id = H_tag("seallink-log-id/1", JCS(preimage))`.
    pub fn log_id(&self) -> Hash32 {
        tagged_hash(tags::LOG_ID, &self.preimage().to_jcs())
    }
}

/// `log_id` (see [`LogIdParams`]).
pub fn log_id(params: &LogIdParams) -> Hash32 {
    params.log_id()
}

/// `checkpoint_state_id = SHA256(JCS(cp.payload minus prev_log_outpoint))`.
pub fn checkpoint_state_id(checkpoint_payload: &Value) -> Result<Hash32, MerkleError> {
    let mut p = checkpoint_payload.clone();
    p.as_object_mut()
        .ok_or_else(|| MerkleError::BadJson("checkpoint payload must be an object".into()))?
        .remove("prev_log_outpoint");
    Ok(sha256(&p.to_jcs()))
}
