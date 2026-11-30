//! `sl-merkle`: every Merkle / commitment construction of SealLink v1.0.0-draft.16.
//!
//! | Module | Construction | Spec |
//! | --- | --- | --- |
//! | [`hash`] | SHA-256, BIP-340 tagged hash `H_tag`, domain-tag constants | SPEC-01 §3 |
//! | [`proof`] | `MerkleProof` / `SetEntryMerkleProof` / `BatchMerkleProof` step folding | SPEC-02 §5.3 |
//! | [`batch`] | `0x02 BATCH_ANCHOR` sorted, odd-promotion batch tree and proofs | SPEC-02 §5.3 |
//! | [`sparse_set`] | size-hiding masked salted sparse set trees (`sets.*`) | SPEC-03 §3.1 |
//! | [`rfc9162`] | `checkpoints_root` MTH, inclusion proofs, peaks, append | SPEC-05 §6.2 |
//! | [`smt`] | Fixed-Depth-256 logical binary SMT (`denials_root`) and `SmtProof` | SPEC-05 §6.3 |
//! | [`log`] | `log_id`, log entry digests, `batch_root`, `checkpoint_state_id` | SPEC-05 §6.1–6.2 |
//! | [`journal`] | FencedJournal hash-chain commitment `c(n)` | SPEC-06 §6 |
//! | [`fsverity`] | Linux `FS_IOC_MEASURE_VERITY` SHA-256 digest | SPEC-05 §7, PROFILE-artifact |
//! | [`artifact`] | canonical artifact `target_id` | SPEC-05 §7, PROFILE-artifact |
//!
//! All verification functions return `Result<_, MerkleError>`; callers map errors onto the
//! refusal code their context requires (`CHAIN_FRAME_INVALID`, `AUTH_KEY_UNPINNED`, ...).

pub mod artifact;
pub mod batch;
pub mod fsverity;
pub mod hash;
pub mod journal;
pub mod log;
pub mod proof;
pub mod rfc9162;
pub mod smt;
pub mod sparse_set;

use std::fmt;

/// A 32-byte digest (SHA-256 output, tagged hash, node hash, ...); same alias as `sl_core::Hash32`.
pub use sl_core::Hash32;

/// Errors returned by sl-merkle constructors and verifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerkleError {
    /// A hex field is not exactly 64 lowercase hex characters (or otherwise malformed hex).
    BadHex(String),
    /// A JSON proof object is malformed (missing / extra / wrongly typed member).
    BadJson(String),
    /// A batch was empty or exceeded its item ceiling.
    BadBatchSize(usize),
    /// A proof carries more steps / siblings than allowed.
    TooManySteps { max: usize, got: usize },
    /// A fixed-depth proof carries the wrong number of steps.
    WrongStepCount { expected: usize, got: usize },
    /// The proof's `leaf_digest` differs from the expected leaf digest.
    LeafMismatch,
    /// The folded root differs from `proof.root`.
    ProofRootMismatch,
    /// `proof.root` differs from the authoritative root / commitment.
    RootMismatch,
    /// An index is outside its tree / slot range.
    IndexOutOfRange,
    /// A sparse-set slot is already occupied, or an entry is inserted twice.
    SlotOccupied(u64),
    /// Unsupported tree depth.
    BadDepth(u32),
    /// RFC 9162 path is too short / too long for `(leaf_index, tree_size)`.
    BadPathLength,
    /// `peaks.len() != popcount(n)`.
    BadPeaks { expected: usize, got: usize },
    /// SMT: `len(siblings) != popcount(bitmap)`.
    BitmapMismatch { popcount: usize, siblings: usize },
    /// SMT: a sibling for a 1-bit equals the default `D[h-1]` (non-canonical proof).
    NonCanonicalSibling { height: usize },
    /// SMT: `state`/`value` inconsistency (included without value, absent with value).
    BadState,
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for MerkleError {}

/// Decode a 64-char lowercase hex string into a [`Hash32`] (strict `Hex64`).
pub fn hash_from_hex(s: &str) -> Result<Hash32, MerkleError> {
    sl_core::hex32(s).ok_or_else(|| MerkleError::BadHex(s.to_string()))
}

/// Encode a [`Hash32`] as 64 lowercase hex characters.
pub fn hash_to_hex(h: &Hash32) -> String {
    sl_core::to_hex(h)
}

pub use hash::{sha256, tagged_hash};
pub use proof::{MerkleProof, ProofStep, Side};
