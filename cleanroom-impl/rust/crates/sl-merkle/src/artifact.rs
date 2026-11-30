//! Canonical artifact identity (SPEC-05 §7 item 1, PROFILE-artifact `SL-ARTF-002`,
//! `registry/artifact-schemes.json`):
//! `target_id = target_sha256 = H_tag("seallink-artifact-id/1", JCS({"digest", "scheme"}))`,
//! strictly excluding `params`.

use crate::hash::{tagged_hash, tags};
use crate::{hash_from_hex, Hash32, MerkleError};
use sl_core::Value;

/// `target_id` from `(scheme, digest_hex)`; `digest_hex` must be a strict lowercase `Hex64`.
pub fn artifact_target_id(scheme: &str, digest_hex: &str) -> Result<Hash32, MerkleError> {
    hash_from_hex(digest_hex)?;
    let pre = Value::object([
        ("digest", Value::from(digest_hex)),
        ("scheme", Value::from(scheme)),
    ]);
    Ok(tagged_hash(tags::ARTIFACT_ID, &pre.to_jcs()))
}

/// `target_id` of an `ArtifactIdentity` object (reads `scheme` and `digest`, ignores `params`).
pub fn artifact_target_id_of(identity: &Value) -> Result<Hash32, MerkleError> {
    let scheme = identity
        .get("scheme")
        .and_then(Value::as_str)
        .ok_or_else(|| MerkleError::BadJson("artifact_identity.scheme must be a string".into()))?;
    let digest = identity
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| MerkleError::BadJson("artifact_identity.digest must be a string".into()))?;
    artifact_target_id(scheme, digest)
}
