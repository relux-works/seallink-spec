//! Linux fs-verity SHA-256 file digest (`FS_IOC_MEASURE_VERITY`), as fixed by SPEC-05 §7 and
//! PROFILE-artifact `SL-ARTF-002`: 4096-byte blocks, no salt, SHA-256.
//!
//! Merkle tree: hash every zero-padded 4096-byte data block; while more than one hash remains,
//! concatenate, split into zero-padded 4096-byte blocks and hash each. Root = the single remaining
//! hash (`00*32` for an empty file). Digest = `SHA256(descriptor)` with the 256-byte descriptor
//! `version=1 | hash_algorithm=1 | log_blocksize=12 | salt_size=0 | 4B 0 | data_size LE64 | root(32) | 208B 0`.

use crate::hash::sha256;
use crate::Hash32;
use sl_core::Value;

/// fs-verity block size (`log_blocksize = 12`).
pub const BLOCK_SIZE: usize = 4096;

/// Digest of the empty file (normative constant).
pub const EMPTY_FILE_DIGEST_HEX: &str =
    "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95";

fn hash_blocks(data: &[u8]) -> Vec<Hash32> {
    data.chunks(BLOCK_SIZE)
        .map(|c| {
            if c.len() == BLOCK_SIZE {
                sha256(c)
            } else {
                let mut b = [0u8; BLOCK_SIZE];
                b[..c.len()].copy_from_slice(c);
                sha256(&b)
            }
        })
        .collect()
}

/// fs-verity Merkle root hash of `data` (`00*32` for empty input).
pub fn fsverity_root_hash(data: &[u8]) -> Hash32 {
    if data.is_empty() {
        return [0u8; 32];
    }
    let mut level = hash_blocks(data);
    while level.len() > 1 {
        let cat: Vec<u8> = level.iter().flat_map(|h| h.iter().copied()).collect();
        level = hash_blocks(&cat);
    }
    level[0]
}

/// The canonical 256-byte `fsverity_descriptor`.
pub fn fsverity_descriptor(data_size: u64, root_hash: &Hash32) -> [u8; 256] {
    let mut d = [0u8; 256];
    d[0] = 1; // version
    d[1] = 1; // hash_algorithm = SHA-256
    d[2] = 12; // log_blocksize
    d[3] = 0; // salt_size
              // d[4..8] reserved = 0
    d[8..16].copy_from_slice(&data_size.to_le_bytes());
    d[16..48].copy_from_slice(root_hash);
    d
}

/// `fsverity-sha256` digest of `data`.
pub fn fsverity_digest(data: &[u8]) -> Hash32 {
    sha256(&fsverity_descriptor(
        data.len() as u64,
        &fsverity_root_hash(data),
    ))
}

/// The only permitted `ArtifactIdentity.params` for `scheme = "fsverity-sha256"`.
pub fn fsverity_params() -> Value {
    Value::object([
        ("version", Value::from(1u64)),
        ("hash_alg", Value::from("sha256")),
        ("block_size", Value::from(4096u64)),
        ("salt_hex", Value::from("")),
    ])
}

/// True iff `params` equals [`fsverity_params`] exactly.
pub fn is_canonical_fsverity_params(params: &Value) -> bool {
    sl_core::json_eq(params, &fsverity_params())
}
