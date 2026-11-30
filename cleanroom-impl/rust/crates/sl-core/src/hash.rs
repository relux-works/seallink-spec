//! SPEC-01 hashes, ids and digests (`SL-WIRE-011`, `SL-WIRE-013`, `SL-WIRE-014`).
//!
//! * `id = SHA256(payload_bytes)` — [`object_id`]
//! * `digest = H_tag(payload.type, payload_bytes)` — [`signing_digest`] / [`typed_digest`]
//! * `content_addr = SHA256(signed_bytes)` — [`content_addr`]
//! * `H_tag(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)` — [`tagged_hash`]
//! * `commit(salt, obj) = H_tag("seallink-clause/1", salt || JCS(obj))` — [`clause_commit`]
//! * guardian `approval_digest` — [`guardian_approval_digest`]
//!
//! `payload_bytes` is the JCS of `payload` for a signed envelope (root object
//! with an object-valued `payload` member) or of the whole document otherwise.

use crate::jcs::to_jcs;
use crate::value::Value;
use sha2::{Digest, Sha256, Sha512};

/// A 32-byte hash.
pub type Hash32 = [u8; 32];

/// Tag of the SPEC-01 §5 clause commitment.
pub const TAG_CLAUSE: &str = "seallink-clause/1";
/// Tag of the SPEC-01 §4.2 rule 5 guardian approval digest.
pub const TAG_GUARDIAN_APPROVAL: &str = "seallink-guardian-approval/1";

/// `SHA256(data)`.
pub fn sha256(data: &[u8]) -> Hash32 {
    Sha256::digest(data).into()
}

/// `SHA256(p0 || p1 || ...)`.
pub fn sha256_parts(parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `SHA512(data)`.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// BIP-340 tagged hash `H_tag(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub fn tagged_hash(tag: &str, msg: &[u8]) -> Hash32 {
    tagged_hash_parts(tag, &[msg])
}

/// `H_tag(tag, p0 || p1 || ...)`.
pub fn tagged_hash_parts(tag: &str, parts: &[&[u8]]) -> Hash32 {
    let t = sha256(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `SHA256(JCS(v))`.
pub fn jcs_sha256(v: &Value) -> Hash32 {
    sha256(&to_jcs(v))
}

/// `true` iff `doc` is a signed envelope: an object with an object-valued `payload`.
pub fn is_signed_envelope(doc: &Value) -> bool {
    doc.get("payload").is_some_and(Value::is_object)
}

/// The value whose JCS is `payload_bytes`: `doc.payload` for envelopes, else `doc`.
pub fn payload_of(doc: &Value) -> &Value {
    match doc.get("payload") {
        Some(p) if p.is_object() => p,
        _ => doc,
    }
}

/// `payload_bytes` (SL-WIRE-011).
pub fn payload_bytes(doc: &Value) -> Vec<u8> {
    to_jcs(payload_of(doc))
}

/// Object identifier `id = SHA256(payload_bytes)`.
pub fn object_id(doc: &Value) -> Hash32 {
    sha256(&payload_bytes(doc))
}

/// Typed digest `H_tag(tag, JCS(v))` for an explicit tag (e.g. `typed_digest("seallink-issuance/1", prep)`).
pub fn typed_digest(tag: &str, v: &Value) -> Hash32 {
    tagged_hash(tag, &to_jcs(v))
}

/// Typed signing digest `H_tag(payload.type, payload_bytes)`; `None` if the
/// payload (or unsigned document) has no string `type`.
pub fn signing_digest(doc: &Value) -> Option<Hash32> {
    let p = payload_of(doc);
    let ty = p.str_of("type")?;
    Some(tagged_hash(ty, &to_jcs(p)))
}

/// Content address `SHA256(signed_bytes)` = `SHA256(JCS(doc))` (whole envelope).
pub fn content_addr(doc: &Value) -> Hash32 {
    jcs_sha256(doc)
}

/// All three SL-WIRE-011 hashes plus the two byte strings they cover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectHashes {
    pub payload_bytes: Vec<u8>,
    pub signed_bytes: Vec<u8>,
    pub object_id: Hash32,
    pub signing_digest: Option<Hash32>,
    pub content_addr: Hash32,
}

/// Compute [`ObjectHashes`] for `doc` in one pass.
pub fn object_hashes(doc: &Value) -> ObjectHashes {
    let p = payload_of(doc);
    let payload_bytes = to_jcs(p);
    let signed_bytes = to_jcs(doc);
    ObjectHashes {
        object_id: sha256(&payload_bytes),
        signing_digest: p.str_of("type").map(|t| tagged_hash(t, &payload_bytes)),
        content_addr: sha256(&signed_bytes),
        payload_bytes,
        signed_bytes,
    }
}

/// Clause commitment `H_tag("seallink-clause/1", salt_32B || JCS(obj))` (SL-WIRE-014).
pub fn clause_commit(salt: &[u8; 32], obj: &Value) -> Hash32 {
    tagged_hash_parts(TAG_CLAUSE, &[salt, &to_jcs(obj)])
}

/// Raw-body clause commitment `H_tag("seallink-clause/1", salt_32B || body_bytes)`.
pub fn clause_commit_bytes(salt: &[u8; 32], body: &[u8]) -> Hash32 {
    tagged_hash_parts(TAG_CLAUSE, &[salt, body])
}

/// Guardian approval digest (SPEC-01 §4.2 rule 5):
/// `H_tag("seallink-guardian-approval/1", signing_digest(payload) || uint32_be(slot) || UTF8(guardian_name))`.
pub fn guardian_approval_digest(signing_digest: &Hash32, slot: u32, guardian_name: &str) -> Hash32 {
    tagged_hash_parts(TAG_GUARDIAN_APPROVAL, &[signing_digest, &slot.to_be_bytes(), guardian_name.as_bytes()])
}

/// `base64url` without padding (RFC 4648 §5), e.g. the WebAuthn `challenge` of a digest.
pub fn base64url_nopad(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        let chars = chunk.len() + 1;
        for k in 0..chars {
            out.push(A[((n >> (18 - 6 * k)) & 0x3f) as usize] as char);
        }
    }
    out
}

/// Strict `base64url` without padding decode (rejects `=`, `+`, `/`, and non-zero pad bits).
pub fn base64url_nopad_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32)
    }
    let b = s.as_bytes();
    if b.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() * 3 / 4);
    for chunk in b.chunks(4) {
        let mut n = 0u32;
        for (k, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * k);
        }
        let bytes = chunk.len() - 1;
        // Bits below the last data byte (but inside the decoded sextets) must be zero.
        let leftover_mask = (1u32 << (24 - 8 * bytes)) - 1;
        if n & leftover_mask != 0 {
            return None;
        }
        out.extend_from_slice(&n.to_be_bytes()[1..1 + bytes]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::to_hex;

    #[test]
    fn clause_reference_vector() {
        // SPEC-01 §5 reference vector.
        let mut salt = [0u8; 32];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = i as u8;
        }
        let obj = crate::json::parse_json(br#"{"text":"Room inspection"}"#).unwrap();
        assert_eq!(to_hex(&clause_commit(&salt, &obj)), "b030a8a82ef79e9d6829f08c2e0bfc74db8b6c259a3b052988027ecc50ffd368");
    }

    #[test]
    fn b64() {
        assert_eq!(base64url_nopad(b""), "");
        assert_eq!(base64url_nopad(b"f"), "Zg");
        assert_eq!(base64url_nopad(b"fo"), "Zm8");
        assert_eq!(base64url_nopad(b"foo"), "Zm9v");
        assert_eq!(base64url_nopad(&[0xfb, 0xff]), "-_8");
        assert_eq!(base64url_nopad(&[0u8; 32]).len(), 43);
        for n in 0..40 {
            let d: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(base64url_nopad_decode(&base64url_nopad(&d)).unwrap(), d);
        }
        assert!(base64url_nopad_decode("Zh").is_none()); // non-zero pad bits
        assert!(base64url_nopad_decode("Zg==").is_none());
    }
}
