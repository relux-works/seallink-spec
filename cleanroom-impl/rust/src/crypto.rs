use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use k256::ecdsa::signature::hazmat::PrehashVerifier as K256PrehashVerifier;
use ripemd::Ripemd160;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

use crate::jcs::{jcs_encode, parse_strict_ijson_object};

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize().into()
}

pub fn hash160(data: &[u8]) -> [u8; 20] {
    let s = sha256(data);
    let mut r = Ripemd160::new();
    r.update(s);
    r.finalize().into()
}

pub fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(tag_hash);
    h.update(tag_hash);
    h.update(msg);
    h.finalize().into()
}

pub fn tagged_hash_hex(tag: &str, msg: &[u8]) -> String {
    hex::encode(tagged_hash(tag, msg))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// Object identifier: SHA256(JCS(payload)) for signed objects or SHA256(JCS(doc)) for unsigned.
pub fn object_id(obj: &Value) -> Result<String, &'static str> {
    let payload = if obj.get("payload").is_some()
        && (obj.get("signatures").is_some() || obj.get("guardian_approvals").is_some())
    {
        obj.get("payload").unwrap()
    } else {
        obj
    };
    let bytes = jcs_encode(payload)?;
    Ok(sha256_hex(bytes.as_bytes()))
}

/// Content address: SHA256(JCS(full_document)).
pub fn content_addr(obj: &Value) -> Result<String, &'static str> {
    let bytes = jcs_encode(obj)?;
    Ok(sha256_hex(bytes.as_bytes()))
}

/// Typed signing digest: H_tag(payload.type, JCS(payload)).
pub fn signing_digest(obj: &Value) -> Result<[u8; 32], &'static str> {
    let payload = if obj.get("payload").is_some()
        && (obj.get("signatures").is_some() || obj.get("guardian_approvals").is_some())
    {
        obj.get("payload").unwrap()
    } else {
        obj
    };
    let obj_type = payload
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or("WIRE_TYPE")?;
    let bytes = jcs_encode(payload)?;
    Ok(tagged_hash(obj_type, bytes.as_bytes()))
}

/// Salted selective disclosure commitment over a JSON object:
/// H_tag("seallink-clause/1", salt_32B || JCS(obj)).
pub fn clause_commit(salt_hex: &str, obj: &Value) -> Result<String, &'static str> {
    let salt = decode_hex32(salt_hex).ok_or("WIRE_MEMBER")?;
    let jcs = jcs_encode(obj)?;
    Ok(clause_commit_bytes(&salt, jcs.as_bytes()))
}

pub fn clause_commit_bytes(salt: &[u8; 32], body_bytes: &[u8]) -> String {
    let mut msg = Vec::with_capacity(32 + body_bytes.len());
    msg.extend_from_slice(salt);
    msg.extend_from_slice(body_bytes);
    tagged_hash_hex("seallink-clause/1", &msg)
}

/// Slot-bound guardian approval signing digest (SPEC-01 §4.2):
/// H_tag("seallink-guardian-approval/1", signing_digest(payload) || uint32_be(slot) || UTF8(guardian_name))
pub fn guardian_approval_digest(
    payload_digest: &[u8; 32],
    slot: u32,
    guardian_name: &str,
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + 4 + guardian_name.len());
    msg.extend_from_slice(payload_digest);
    msg.extend_from_slice(&slot.to_be_bytes());
    msg.extend_from_slice(guardian_name.as_bytes());
    tagged_hash("seallink-guardian-approval/1", &msg)
}

/// Canonical artifact target_id (SPEC-05 §7, PROFILE-artifact-v1):
/// H_tag("seallink-artifact-id/1", JCS({"digest": digest, "scheme": scheme})) strictly excluding params.
pub fn artifact_target_id(scheme: &str, digest: &str) -> Result<String, &'static str> {
    let obj = json!({"digest": digest, "scheme": scheme});
    let bytes = jcs_encode(&obj)?;
    Ok(tagged_hash_hex("seallink-artifact-id/1", bytes.as_bytes()))
}

/// Immutable 0x14 log_id (SPEC-05 §6):
pub fn compute_log_id(
    network: &str,
    genesis: &str,
    role: &str,
    issuer_name: &str,
    issuer_registration: &Value,
    genesis_seal_outpoint: &Value,
    predecessor_log_id: Option<&str>,
    predecessor_terminal_denials_root: Option<&str>,
) -> Result<String, &'static str> {
    let mut map = serde_json::Map::new();
    map.insert("genesis".into(), Value::String(genesis.into()));
    map.insert("genesis_seal_outpoint".into(), genesis_seal_outpoint.clone());
    map.insert("issuer_name".into(), Value::String(issuer_name.into()));
    map.insert("issuer_registration".into(), issuer_registration.clone());
    map.insert("network".into(), Value::String(network.into()));
    map.insert("role".into(), Value::String(role.into()));
    if let (Some(pid), Some(pdr)) = (predecessor_log_id, predecessor_terminal_denials_root) {
        map.insert("predecessor_log_id".into(), Value::String(pid.into()));
        map.insert(
            "predecessor_terminal_denials_root".into(),
            Value::String(pdr.into()),
        );
    }
    let jcs = jcs_encode(&Value::Object(map))?;
    Ok(tagged_hash_hex("seallink-log-id/1", jcs.as_bytes()))
}

/// Log batch entry digest (SPEC-05 §6):
/// H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)
pub fn log_entry_digest(kind_byte: u8, content_addr_hex: &str) -> Result<[u8; 32], &'static str> {
    let ca = decode_hex32(content_addr_hex).ok_or("CHAIN_FRAME_INVALID")?;
    let mut msg = [0u8; 33];
    msg[0] = kind_byte;
    msg[1..33].copy_from_slice(&ca);
    Ok(tagged_hash("seallink-log-entry/1", &msg))
}

/// Journal initial commitment c(0) = H_tag("seallink-journal/1", journal_id_32B).
pub fn journal_c0(journal_id_hex: &str) -> Result<String, &'static str> {
    let jid = decode_hex32(journal_id_hex).ok_or("JOURNAL_LOST")?;
    Ok(tagged_hash_hex("seallink-journal/1", &jid))
}

/// Journal step commitment c(n) = H_tag("seallink-journal/1", c(n-1)_32B || canonical_JCS(entry_n)).
pub fn journal_next_commit(prev_commit_hex: &str, entry: &Value) -> Result<String, &'static str> {
    let prev = decode_hex32(prev_commit_hex).ok_or("JOURNAL_LOST")?;
    let jcs = jcs_encode(entry)?;
    let mut msg = Vec::with_capacity(32 + jcs.len());
    msg.extend_from_slice(&prev);
    msg.extend_from_slice(jcs.as_bytes());
    Ok(tagged_hash_hex("seallink-journal/1", &msg))
}

pub fn decode_hex_strict(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex::decode(s).ok()
}

pub fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let v = decode_hex_strict(s)?;
    v.try_into().ok()
}

pub fn decode_hex33(s: &str) -> Option<[u8; 33]> {
    if s.len() != 66 {
        return None;
    }
    let v = decode_hex_strict(s)?;
    v.try_into().ok()
}

pub fn decode_hex64(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 {
        return None;
    }
    let v = decode_hex_strict(s)?;
    v.try_into().ok()
}

// ============================================================================
// Public Key Validators (WIRE_KEY)
// ============================================================================

pub fn is_valid_bip340_pk(hex_str: &str) -> bool {
    let Some(bytes) = decode_hex32(hex_str) else {
        return false;
    };
    k256::schnorr::VerifyingKey::from_bytes(&bytes).is_ok()
}

pub fn is_valid_secp256k1_compressed_pk(hex_str: &str) -> bool {
    let Some(bytes) = decode_hex33(hex_str) else {
        return false;
    };
    if bytes[0] != 0x02 && bytes[0] != 0x03 {
        return false;
    }
    k256::PublicKey::from_sec1_bytes(&bytes).is_ok()
}

pub fn is_valid_p256_compressed_pk(hex_str: &str) -> bool {
    let Some(bytes) = decode_hex33(hex_str) else {
        return false;
    };
    if bytes[0] != 0x02 && bytes[0] != 0x03 {
        return false;
    }
    p256::PublicKey::from_sec1_bytes(&bytes).is_ok()
}

/// Strictly decode canonical non-small-order Ed25519 point (y < 2^255 - 19, canonical sign bit,
/// valid curve point, not one of the 8 small-order points).
pub fn decode_strict_ed25519_point(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    // Check y < p = 2^255 - 19 (little-endian, with top bit of byte 31 cleared).
    // p in LE is: [0xed, 0xff, ..., 0xff, 0x7f]
    let mut y = *bytes;
    y[31] &= 0x7F;
    let p_le: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    // Compare little-endian y >= p_le (from MSB byte 31 down to 0)
    let mut lt = false;
    for idx in (0..32).rev() {
        if y[idx] < p_le[idx] {
            lt = true;
            break;
        } else if y[idx] > p_le[idx] {
            return None;
        }
    }
    if !lt {
        return None; // y == p
    }
    let compressed = CompressedEdwardsY(*bytes);
    let point = compressed.decompress()?;
    // Enforce canonical sign bit (rejects x == 0 with sign bit 1)
    if point.compress().to_bytes() != *bytes {
        return None;
    }
    // Reject all 8 small-order points (including identity)
    if point.is_small_order() {
        return None;
    }
    Some(point)
}

pub fn is_valid_ed25519_pk(hex_str: &str) -> bool {
    let Some(bytes) = decode_hex32(hex_str) else {
        return false;
    };
    decode_strict_ed25519_point(&bytes).is_some()
}

/// Strictly canonical X25519 u-coordinate (SPEC-01 §4.1):
/// bit 255 == 0, little-endian u < 2^255 - 19, and NOT one of the 12 RFC 7748 low-order u-coordinates.
pub fn is_valid_x25519_pk(hex_str: &str) -> bool {
    let Some(bytes) = decode_hex32(hex_str) else {
        return false;
    };
    if (bytes[31] & 0x80) != 0 {
        return false;
    }
    // Check little-endian u < p = 2^255 - 19
    let p_le: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    let mut lt = false;
    for idx in (0..32).rev() {
        if bytes[idx] < p_le[idx] {
            lt = true;
            break;
        } else if bytes[idx] > p_le[idx] {
            return false;
        }
    }
    if !lt {
        return false;
    }
    // All RFC 7748 low-order u-coordinates with u < p and bit 255 == 0:
    const LOW_ORDER_HEX: [&str; 5] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    !LOW_ORDER_HEX.contains(&hex_str)
}

pub fn is_valid_device_pk(alg: &str, pk_hex: &str) -> bool {
    match alg {
        "bip340" => is_valid_bip340_pk(pk_hex),
        "p256" | "fido2-es256" => is_valid_p256_compressed_pk(pk_hex),
        "ed25519" | "ssh-ed25519" | "fido2-eddsa" => is_valid_ed25519_pk(pk_hex),
        _ => false,
    }
}

// ============================================================================
// Signature Verifiers (WIRE_SIGNATURE)
// ============================================================================

pub fn verify_bip340(pk_hex: &str, digest32: &[u8; 32], sig_hex: &str) -> bool {
    let Some(pk_bytes) = decode_hex32(pk_hex) else {
        return false;
    };
    let Some(sig_bytes) = decode_hex64(sig_hex) else {
        return false;
    };
    let Ok(vk) = k256::schnorr::VerifyingKey::from_bytes(&pk_bytes) else {
        return false;
    };
    let Ok(sig) = k256::schnorr::Signature::try_from(sig_bytes.as_slice()) else {
        return false;
    };
    vk.verify_raw(digest32, &sig).is_ok()
}

/// P-256 curve order n/2 (big-endian) for strict low-S check.
/// n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
/// n/2 = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8
const P256_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

pub fn verify_p256_low_s(pk_hex: &str, digest32: &[u8; 32], sig_hex: &str) -> bool {
    let Some(pk_bytes) = decode_hex33(pk_hex) else {
        return false;
    };
    let Some(sig_bytes) = decode_hex64(sig_hex) else {
        return false;
    };
    if pk_bytes[0] != 0x02 && pk_bytes[0] != 0x03 {
        return false;
    }
    // Check strict low-S: s <= n/2 (and s != 0 checked by Signature::from_slice)
    let s_slice = &sig_bytes[32..64];
    if s_slice > &P256_HALF_N[..] {
        return false;
    }
    let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&pk_bytes) else {
        return false;
    };
    let Ok(sig) = p256::ecdsa::Signature::from_slice(&sig_bytes) else {
        return false;
    };
    if sig.normalize_s().is_some() {
        return false;
    }
    vk.verify_prehash(digest32, &sig).is_ok()
}

/// Strict non-small-order cofactorless PureEdDSA (RFC 8032 + SPEC-01 §4.1):
/// Canonical non-small-order A & R, canonical S < L, strict equation [S]B == R + [k]A.
pub fn verify_ed25519_strict(pk_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let Some(pk_bytes) = decode_hex32(pk_hex) else {
        return false;
    };
    let Some(sig_bytes) = decode_hex64(sig_hex) else {
        return false;
    };
    verify_ed25519_strict_bytes(&pk_bytes, msg, &sig_bytes)
}

pub fn verify_ed25519_strict_bytes(pk_bytes: &[u8; 32], msg: &[u8], sig_bytes: &[u8; 64]) -> bool {
    let Some(a_point) = decode_strict_ed25519_point(pk_bytes) else {
        return false;
    };
    let r_bytes: [u8; 32] = sig_bytes[0..32].try_into().unwrap();
    let s_bytes: [u8; 32] = sig_bytes[32..64].try_into().unwrap();
    let Some(r_point) = decode_strict_ed25519_point(&r_bytes) else {
        return false;
    };
    // Canonical 0 <= S < L
    let s_opt = Scalar::from_canonical_bytes(s_bytes);
    if s_opt.is_none().into() {
        return false;
    }
    let s_scalar = s_opt.unwrap();

    // k = SHA512(R || A || M) mod L
    let mut h = Sha512::new();
    h.update(r_bytes);
    h.update(pk_bytes);
    h.update(msg);
    let h_bytes: [u8; 64] = h.finalize().into();
    let k_scalar = Scalar::from_bytes_mod_order_wide(&h_bytes);

    // Strict cofactorless equation: [S]B == R + [k]A
    let lhs = EdwardsPoint::mul_base(&s_scalar);
    let rhs = r_point + (a_point * k_scalar);
    lhs == rhs
}

/// Build the exact 103-byte OpenSSH PROTOCOL.sshsig preimage (SPEC-01 §4.1):
/// b"SSHSIG" || string("seallink-v1") || string("") || string("sha512") || string(SHA512(digest))
pub fn build_sshsig_preimage(digest32: &[u8; 32]) -> [u8; 103] {
    let mut out = [0u8; 103];
    let mut pos = 0;
    // "SSHSIG" (6B)
    out[pos..pos + 6].copy_from_slice(b"SSHSIG");
    pos += 6;
    // string("seallink-v1") (4 + 11 = 15B)
    out[pos..pos + 4].copy_from_slice(&11u32.to_be_bytes());
    pos += 4;
    out[pos..pos + 11].copy_from_slice(b"seallink-v1");
    pos += 11;
    // string("") (4B)
    out[pos..pos + 4].copy_from_slice(&0u32.to_be_bytes());
    pos += 4;
    // string("sha512") (4 + 6 = 10B)
    out[pos..pos + 4].copy_from_slice(&6u32.to_be_bytes());
    pos += 4;
    out[pos..pos + 6].copy_from_slice(b"sha512");
    pos += 6;
    // string(SHA512(digest32)) (4 + 64 = 68B)
    let h = sha512(digest32);
    out[pos..pos + 4].copy_from_slice(&64u32.to_be_bytes());
    pos += 4;
    out[pos..pos + 64].copy_from_slice(&h);
    pos += 64;
    debug_assert_eq!(pos, 103);
    out
}

pub fn verify_ssh_ed25519(pk_hex: &str, digest32: &[u8; 32], sig_hex: &str) -> bool {
    let preimage = build_sshsig_preimage(digest32);
    verify_ed25519_strict(pk_hex, &preimage, sig_hex)
}

// ============================================================================
// WebAuthn / FIDO2 Verification (Optional Module `webauthn-fido2`)
// ============================================================================

/// Validate strict RFC-1035 lowercase multi-label rp_id (or "localhost").
pub fn is_valid_rp_id(rp_id: &str) -> bool {
    if rp_id == "localhost" {
        return true;
    }
    if rp_id.len() < 3 || rp_id.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = rp_id.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let b = label.as_bytes();
        if !b[0].is_ascii_lowercase() && !b[0].is_ascii_digit() {
            return false;
        }
        if !b[b.len() - 1].is_ascii_lowercase() && !b[b.len() - 1].is_ascii_digit() {
            return false;
        }
        if !b
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return false;
        }
    }
    true
}

/// Validate strict FIDO2 origin against rp_id or explicit native allowlist (SPEC-01 §4.1).
pub fn is_valid_fido2_origin(origin: &str, rp_id: &str, allowed_origins: &[String]) -> bool {
    if origin.is_empty() {
        return false;
    }
    if allowed_origins.iter().any(|o| o == origin) {
        return true;
    }
    // Check scheme
    let rest = if rp_id == "localhost" {
        if let Some(r) = origin.strip_prefix("https://") {
            r
        } else if let Some(r) = origin.strip_prefix("http://") {
            r
        } else {
            return false;
        }
    } else if let Some(r) = origin.strip_prefix("https://") {
        r
    } else {
        return false;
    };

    // Forbid path, query, fragment, backslash, userinfo, whitespace, non-ASCII
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| !b.is_ascii() || b <= 0x20 || matches!(b, b'/' | b'?' | b'#' | b'\\' | b'@'))
    {
        return false;
    }

    // Split optional :port
    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.starts_with('0')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
        let Ok(port) = port_str.parse::<u32>() else {
            return false;
        };
        if !(1..=65535).contains(&port) {
            return false;
        }
    }

    // Validate host matches rp_id (exact or subdomain)
    if host == rp_id {
        return true;
    }
    if rp_id == "localhost" {
        return false;
    }
    if !is_valid_rp_id(host) {
        return false;
    }
    host.ends_with(&format!(".{}", rp_id))
}

/// Validate a bounded-depth RFC 8949 CBOR map consuming the exact slice with zero trailing bytes.
pub fn validate_cbor_map_exact(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    // Root item MUST have major type 5 (map)
    if (data[0] >> 5) != 5 {
        return false;
    }
    let mut pos = 0usize;
    if !parse_cbor_item(data, &mut pos, 0) {
        return false;
    }
    pos == data.len()
}

fn read_cbor_arg(data: &[u8], pos: &mut usize, ai: u8) -> Option<u64> {
    match ai {
        0..=23 => Some(ai as u64),
        24 => {
            if *pos + 1 > data.len() {
                return None;
            }
            let v = data[*pos] as u64;
            *pos += 1;
            Some(v)
        }
        25 => {
            if *pos + 2 > data.len() {
                return None;
            }
            let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos += 2;
            Some(v)
        }
        26 => {
            if *pos + 4 > data.len() {
                return None;
            }
            let v = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]])
                as u64;
            *pos += 4;
            Some(v)
        }
        27 => {
            if *pos + 8 > data.len() {
                return None;
            }
            let v = u64::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
                data[*pos + 4],
                data[*pos + 5],
                data[*pos + 6],
                data[*pos + 7],
            ]);
            *pos += 8;
            Some(v)
        }
        _ => None,
    }
}

fn parse_cbor_item(data: &[u8], pos: &mut usize, depth: usize) -> bool {
    if depth > 16 || *pos >= data.len() {
        return false;
    }
    let ib = data[*pos];
    *pos += 1;
    let mt = ib >> 5;
    let ai = ib & 0x1f;
    match mt {
        0 | 1 => read_cbor_arg(data, pos, ai).is_some(),
        2 | 3 => {
            if ai == 31 {
                // Indefinite-length byte/text string: sequence of definite chunks of same mt ending in 0xff
                loop {
                    if *pos >= data.len() {
                        return false;
                    }
                    if data[*pos] == 0xff {
                        *pos += 1;
                        return true;
                    }
                    let ch_ib = data[*pos];
                    if (ch_ib >> 5) != mt || (ch_ib & 0x1f) == 31 {
                        return false;
                    }
                    if !parse_cbor_item(data, pos, depth + 1) {
                        return false;
                    }
                }
            }
            let Some(len_u64) = read_cbor_arg(data, pos, ai) else {
                return false;
            };
            let Ok(len) = usize::try_from(len_u64) else {
                return false;
            };
            if *pos + len > data.len() {
                return false;
            }
            if mt == 3 && std::str::from_utf8(&data[*pos..*pos + len]).is_err() {
                return false;
            }
            *pos += len;
            true
        }
        4 => {
            if ai == 31 {
                loop {
                    if *pos >= data.len() {
                        return false;
                    }
                    if data[*pos] == 0xff {
                        *pos += 1;
                        return true;
                    }
                    if !parse_cbor_item(data, pos, depth + 1) {
                        return false;
                    }
                }
            }
            let Some(count) = read_cbor_arg(data, pos, ai) else {
                return false;
            };
            if count > 1024 {
                return false;
            }
            for _ in 0..count {
                if !parse_cbor_item(data, pos, depth + 1) {
                    return false;
                }
            }
            true
        }
        5 => {
            if ai == 31 {
                loop {
                    if *pos >= data.len() {
                        return false;
                    }
                    if data[*pos] == 0xff {
                        *pos += 1;
                        return true;
                    }
                    if !parse_cbor_item(data, pos, depth + 1) {
                        return false;
                    }
                    if !parse_cbor_item(data, pos, depth + 1) {
                        return false;
                    }
                }
            }
            let Some(pairs) = read_cbor_arg(data, pos, ai) else {
                return false;
            };
            if pairs > 1024 {
                return false;
            }
            for _ in 0..pairs {
                if !parse_cbor_item(data, pos, depth + 1) {
                    return false;
                }
                if !parse_cbor_item(data, pos, depth + 1) {
                    return false;
                }
            }
            true
        }
        6 => {
            if read_cbor_arg(data, pos, ai).is_none() {
                return false;
            }
            parse_cbor_item(data, pos, depth + 1)
        }
        7 => match ai {
            0..=23 => true,
            24 => {
                if *pos + 1 > data.len() {
                    return false;
                }
                let v = data[*pos];
                *pos += 1;
                v >= 32
            }
            25 => {
                if *pos + 2 > data.len() {
                    return false;
                }
                *pos += 2;
                true
            }
            26 => {
                if *pos + 4 > data.len() {
                    return false;
                }
                *pos += 4;
                true
            }
            27 => {
                if *pos + 8 > data.len() {
                    return false;
                }
                *pos += 8;
                true
            }
            _ => false, // 28..30 reserved, 31 unexpected break
        },
        _ => false,
    }
}

/// Verify a WebAuthn / FIDO2 assertion (fido2-es256 or fido2-eddsa) per SPEC-01 §4.1.
/// Returns `Ok(flags_byte)` on success so callers can inspect UP/UV flags, or `Err("WIRE_SIGNATURE")`.
pub fn verify_fido2_signature(
    alg: &str,
    pk_hex: &str,
    rp_id: &str,
    required_presence: Option<&str>,
    digest32: &[u8; 32],
    sig_hex: &str,
    authenticator_data_hex: &str,
    client_data_hex: &str,
    allowed_origins: &[String],
) -> Result<u8, &'static str> {
    if !is_valid_rp_id(rp_id) {
        return Err("WIRE_SIGNATURE");
    }
    let ad = decode_hex_strict(authenticator_data_hex).ok_or("WIRE_SIGNATURE")?;
    let cd = decode_hex_strict(client_data_hex).ok_or("WIRE_SIGNATURE")?;

    // 1. authenticatorData checks
    if ad.len() < 37 {
        return Err("WIRE_SIGNATURE");
    }
    let expected_rp_hash = sha256(rp_id.as_bytes());
    if ad[0..32] != expected_rp_hash {
        return Err("WIRE_SIGNATURE");
    }
    let flags = ad[32];
    // UP = 1 unconditional
    if (flags & 0x01) != 0x01 {
        return Err("WIRE_SIGNATURE");
    }
    // UV = 1 if required_presence == "uv"
    if required_presence == Some("uv") && (flags & 0x04) != 0x04 {
        return Err("WIRE_SIGNATURE");
    }
    // AT = 0 forbidden on webauthn.get
    if (flags & 0x40) != 0x00 {
        return Err("WIRE_SIGNATURE");
    }
    // ED bit
    if (flags & 0x80) == 0x00 {
        if ad.len() != 37 {
            return Err("WIRE_SIGNATURE");
        }
    } else if !validate_cbor_map_exact(&ad[37..]) {
        return Err("WIRE_SIGNATURE");
    }

    // 2. Strict I-JSON clientDataJSON checks
    let cd_map = parse_strict_ijson_object(&cd)?;
    if cd_map.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err("WIRE_SIGNATURE");
    }
    let expected_challenge = URL_SAFE_NO_PAD.encode(digest32);
    if cd_map.get("challenge").and_then(|v| v.as_str()) != Some(expected_challenge.as_str()) {
        return Err("WIRE_SIGNATURE");
    }
    if let Some(co) = cd_map.get("crossOrigin") {
        if co != &Value::Bool(false) {
            return Err("WIRE_SIGNATURE");
        }
    }
    if cd_map.contains_key("topOrigin") {
        return Err("WIRE_SIGNATURE");
    }
    let origin = cd_map
        .get("origin")
        .and_then(|v| v.as_str())
        .ok_or("WIRE_SIGNATURE")?;
    if !is_valid_fido2_origin(origin, rp_id, allowed_origins) {
        return Err("WIRE_SIGNATURE");
    }

    // 3. Cryptographic signature check over authenticatorData || SHA256(clientDataJSON)
    let cd_hash = sha256(&cd);
    let mut signed_msg = Vec::with_capacity(ad.len() + 32);
    signed_msg.extend_from_slice(&ad);
    signed_msg.extend_from_slice(&cd_hash);

    let ok = match alg {
        "fido2-es256" => {
            let msg_hash = sha256(&signed_msg);
            verify_p256_low_s(pk_hex, &msg_hash, sig_hex)
        }
        "fido2-eddsa" => verify_ed25519_strict(pk_hex, &signed_msg, sig_hex),
        _ => false,
    };
    if !ok {
        return Err("WIRE_SIGNATURE");
    }
    Ok(flags)
}

// ============================================================================
// BIP-66 Strict DER ECDSA over secp256k1 (L1 Namecoin consensus / Tier-2 SPV)
// ============================================================================

/// secp256k1 curve order N (big-endian).
const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Validate strict BIP-66 DER encoding (without sighash byte) and return raw 64-byte (r || s).
pub fn parse_strict_bip66_der(der: &[u8]) -> Option<[u8; 64]> {
    if der.len() < 8 || der.len() > 72 {
        return None;
    }
    if der[0] != 0x30 {
        return None;
    }
    if der[1] as usize != der.len() - 2 {
        return None;
    }
    if der[2] != 0x02 {
        return None;
    }
    let len_r = der[3] as usize;
    if len_r == 0 || 4 + len_r + 2 >= der.len() {
        return None;
    }
    let r_raw = &der[4..4 + len_r];
    if (r_raw[0] & 0x80) != 0 {
        return None;
    }
    if len_r > 1 && r_raw[0] == 0x00 && (r_raw[1] & 0x80) == 0 {
        return None;
    }
    let s_tag_pos = 4 + len_r;
    if der[s_tag_pos] != 0x02 {
        return None;
    }
    let len_s = der[s_tag_pos + 1] as usize;
    if len_s == 0 || s_tag_pos + 2 + len_s != der.len() {
        return None;
    }
    let s_raw = &der[s_tag_pos + 2..s_tag_pos + 2 + len_s];
    if (s_raw[0] & 0x80) != 0 {
        return None;
    }
    if len_s > 1 && s_raw[0] == 0x00 && (s_raw[1] & 0x80) == 0 {
        return None;
    }

    let r_trimmed = if r_raw[0] == 0x00 { &r_raw[1..] } else { r_raw };
    let s_trimmed = if s_raw[0] == 0x00 { &s_raw[1..] } else { s_raw };
    if r_trimmed.len() > 32 || s_trimmed.len() > 32 {
        return None;
    }
    let mut out = [0u8; 64];
    out[32 - r_trimmed.len()..32].copy_from_slice(r_trimmed);
    out[64 - s_trimmed.len()..64].copy_from_slice(s_trimmed);
    // Enforce 1 <= r < N and 1 <= s < N
    let zero = [0u8; 32];
    if out[0..32] == zero[..] || out[0..32] >= SECP256K1_N[..] {
        return None;
    }
    if out[32..64] == zero[..] || out[32..64] >= SECP256K1_N[..] {
        return None;
    }
    Some(out)
}

/// Verify strict BIP-66 DER ECDSA signature over secp256k1 (without trailing sighash byte).
/// If `require_low_s == false`, consensus-valid high-S signatures are accepted (Namecoin nc28.0).
pub fn verify_secp256k1_bip66_der(
    pk33: &[u8],
    sighash32: &[u8; 32],
    der: &[u8],
    require_low_s: bool,
) -> bool {
    let Some(rs) = parse_strict_bip66_der(der) else {
        return false;
    };
    let Ok(vk) = k256::ecdsa::VerifyingKey::from_sec1_bytes(pk33) else {
        return false;
    };
    let Ok(sig) = k256::ecdsa::Signature::from_slice(&rs) else {
        return false;
    };
    let effective_sig = match sig.normalize_s() {
        Some(norm) => {
            if require_low_s {
                return false;
            }
            norm
        }
        None => sig,
    };
    vk.verify_prehash(sighash32, &effective_sig).is_ok()
}

/// Check if an arbitrary witness signature item (DER + 1-byte sighash) is valid strict BIP-66 DER
/// ending with `0x01` (`SIGHASH_ALL`), per SPEC-02 §5.1 Witness Profile W.
pub fn is_valid_der_sighash_all(sig_with_sighash: &[u8]) -> bool {
    if sig_with_sighash.len() < 9 || sig_with_sighash.len() > 73 {
        return false;
    }
    if *sig_with_sighash.last().unwrap() != 0x01 {
        return false;
    }
    parse_strict_bip66_der(&sig_with_sighash[..sig_with_sighash.len() - 1]).is_some()
}

/// Verify a standard BIP-340 `SignatureSet` (`policy.alg` omitted) over `digest32`.
pub fn verify_bip340_signature_set(
    sig_set: &Value,
    digest32: &[u8; 32],
) -> Result<(), &'static str> {
    let policy = sig_set.get("policy").ok_or("WIRE_SIGNATURE")?;
    if policy.get("alg").is_some() {
        return Err("WIRE_SIGNATURE");
    }
    let m = policy
        .get("m")
        .and_then(|v| v.as_u64())
        .ok_or("WIRE_SIGNATURE")? as usize;
    let pks_arr = policy
        .get("pks")
        .and_then(|v| v.as_array())
        .ok_or("WIRE_SIGNATURE")?;
    if m < 1 || m > pks_arr.len() || pks_arr.len() > 32 {
        return Err("WIRE_SIGNATURE");
    }
    let mut pks: Vec<&str> = Vec::with_capacity(pks_arr.len());
    for item in pks_arr {
        let s = item.as_str().ok_or("WIRE_SIGNATURE")?;
        if let Some(prev) = pks.last() {
            if s <= *prev {
                return Err("WIRE_SIGNATURE");
            }
        }
        pks.push(s);
    }

    let sigs_arr = sig_set
        .get("sigs")
        .and_then(|v| v.as_array())
        .ok_or("WIRE_SIGNATURE")?;
    let mut prev_pk: Option<&str> = None;
    let mut verified_count = 0usize;
    for entry in sigs_arr {
        let pk = entry
            .get("pk")
            .and_then(|v| v.as_str())
            .ok_or("WIRE_SIGNATURE")?;
        let sig = entry
            .get("sig")
            .and_then(|v| v.as_str())
            .ok_or("WIRE_SIGNATURE")?;
        if let Some(prev) = prev_pk {
            if pk <= prev {
                return Err("WIRE_SIGNATURE");
            }
        }
        prev_pk = Some(pk);
        if !pks.contains(&pk) {
            return Err("WIRE_SIGNATURE");
        }
        if !verify_bip340(pk, digest32, sig) {
            return Err("WIRE_SIGNATURE");
        }
        verified_count += 1;
    }
    if verified_count < m {
        return Err("WIRE_SIGNATURE");
    }
    Ok(())
}

/// Verify a `DeviceSignatureSet` (`bip340`, `p256`, `ed25519`, `ssh-ed25519`, `fido2-es256`, `fido2-eddsa`).
pub fn verify_device_signature_set(
    sig_set: &Value,
    digest32: &[u8; 32],
    required_fido2_presence: &str,
    allowed_fido2_origins: &[String],
) -> Result<(), &'static str> {
    let policy = sig_set.get("policy").ok_or("WIRE_SIGNATURE")?;
    let alg = policy
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or("bip340");
    let rp_id = policy.get("rp_id").and_then(|v| v.as_str());
    let m = policy
        .get("m")
        .and_then(|v| v.as_u64())
        .ok_or("WIRE_SIGNATURE")? as usize;
    let pks_arr = policy
        .get("pks")
        .and_then(|v| v.as_array())
        .ok_or("WIRE_SIGNATURE")?;
    if m < 1 || m > pks_arr.len() || pks_arr.len() > 32 {
        return Err("WIRE_SIGNATURE");
    }
    let mut pks: Vec<&str> = Vec::with_capacity(pks_arr.len());
    for item in pks_arr {
        let s = item.as_str().ok_or("WIRE_SIGNATURE")?;
        if let Some(prev) = pks.last() {
            if s <= *prev {
                return Err("WIRE_SIGNATURE");
            }
        }
        pks.push(s);
    }

    let sigs_arr = sig_set
        .get("sigs")
        .and_then(|v| v.as_array())
        .ok_or("WIRE_SIGNATURE")?;
    let mut prev_pk: Option<&str> = None;
    let mut verified_count = 0usize;
    for entry in sigs_arr {
        let pk = entry
            .get("pk")
            .and_then(|v| v.as_str())
            .ok_or("WIRE_SIGNATURE")?;
        let sig = entry
            .get("sig")
            .and_then(|v| v.as_str())
            .ok_or("WIRE_SIGNATURE")?;
        if let Some(prev) = prev_pk {
            if pk <= prev {
                return Err("WIRE_SIGNATURE");
            }
        }
        prev_pk = Some(pk);
        if !pks.contains(&pk) {
            return Err("WIRE_SIGNATURE");
        }
        let ok = match alg {
            "bip340" => verify_bip340(pk, digest32, sig),
            "p256" => verify_p256_low_s(pk, digest32, sig),
            "ed25519" => verify_ed25519_strict(pk, digest32, sig),
            "ssh-ed25519" => verify_ssh_ed25519(pk, digest32, sig),
            "fido2-es256" | "fido2-eddsa" => {
                let rp = rp_id.ok_or("WIRE_SIGNATURE")?;
                let auth_hex = entry
                    .get("authenticator_data_hex")
                    .and_then(|v| v.as_str())
                    .ok_or("WIRE_SIGNATURE")?;
                let client_hex = entry
                    .get("client_data_hex")
                    .and_then(|v| v.as_str())
                    .ok_or("WIRE_SIGNATURE")?;
                verify_fido2_signature(
                    alg,
                    pk,
                    rp,
                    Some(required_fido2_presence),
                    digest32,
                    sig,
                    auth_hex,
                    client_hex,
                    allowed_fido2_origins,
                )
                .is_ok()
            }
            _ => false,
        };
        if !ok {
            return Err("WIRE_SIGNATURE");
        }
        verified_count += 1;
    }
    if verified_count < m {
        return Err("WIRE_SIGNATURE");
    }
    Ok(())
}
