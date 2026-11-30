//! SHA-256 and the BIP-340 tagged hash `H_tag(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)`
//! (SPEC-01 §3 `SL-WIRE-011`, re-exported from `sl-core`), plus every internal domain tag used by
//! this crate (`registry/object-types.json` `reserved_internal_domains`).

pub use sl_core::{sha256, tagged_hash, tagged_hash_parts};

/// Domain tags (exact ASCII bytes fed to `H_tag`).
pub mod tags {
    /// SPEC-02 §5.3 / SPEC-03 §3.1 Merkle leaf `L = H_tag(.., d)`.
    pub const MERKLE_LEAF: &str = "seallink-merkle-leaf/1";
    /// SPEC-02 §5.3 / SPEC-03 §3.1 Merkle internal node `node(l, r) = H_tag(.., l || r)`.
    pub const MERKLE_NODE: &str = "seallink-merkle-node/1";
    /// SPEC-03 §3.1 positional empty-subtree mask `M(level, prefix)`.
    pub const SET_MASK: &str = "seallink-set-mask/1";
    /// SPEC-03 §3.1 keyed slot PRF.
    pub const SET_SLOT: &str = "seallink-set-slot/1";
    /// SPEC-05 §6.1 `log_id`.
    pub const LOG_ID: &str = "seallink-log-id/1";
    /// SPEC-05 §6.2 log batch entry `H_tag(.., kind_byte || content_addr)`.
    pub const LOG_ENTRY: &str = "seallink-log-entry/1";
    /// SPEC-05 §6.2 empty `batch_root` (`batch_count == 0`).
    pub const BATCH_EMPTY: &str = "seallink-batch-empty/1";
    /// SPEC-05 §6.2 RFC 9162 checkpoints tree leaf `C_i`.
    pub const LOG_CKPT_LEAF: &str = "seallink-log-ckpt-leaf/1";
    /// SPEC-05 §6.2 RFC 9162 checkpoints tree node `M(L, R)`.
    pub const LOG_CKPT_NODE: &str = "seallink-log-ckpt-node/1";
    /// SPEC-05 §6.2 `checkpoints_root` at `seq == 1`.
    pub const LOG_CKPT_EMPTY: &str = "seallink-log-ckpt-empty/1";
    /// SPEC-05 §6.3 SMT empty leaf `D[0]`.
    pub const SMT_EMPTY: &str = "seallink-smt-empty/1";
    /// SPEC-05 §6.3 SMT leaf `L(k, v)`.
    pub const SMT_LEAF: &str = "seallink-smt-leaf/1";
    /// SPEC-05 §6.3 SMT node.
    pub const SMT_NODE: &str = "seallink-smt-node/1";
    /// SPEC-06 §6 FencedJournal commitment chain.
    pub const JOURNAL: &str = "seallink-journal/1";
    /// SPEC-05 §7 / PROFILE-artifact canonical artifact `target_id`.
    pub const ARTIFACT_ID: &str = "seallink-artifact-id/1";
}
