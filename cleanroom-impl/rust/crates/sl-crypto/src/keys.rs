//! SPEC-01 §4.1 public-key encodings and canonicality checks (`WIRE_KEY`, Step 9b.3).

use crate::code::{CResult, Code};
use crate::hexs;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};

/// The typed key encodings SealLink validates at Step 9b.3 (one per `common.schema.json` key `$def`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// `XOnlyPubkey64`: BIP-340 x-only secp256k1 key (32 bytes, even-Y lift).
    XOnlySecp256k1,
    /// `CompressedPubkey66`: SEC 1 compressed secp256k1 point (33 bytes, `02`/`03`).
    CompressedSecp256k1,
    /// `P256Pubkey66`: SEC 1 compressed NIST P-256 point (33 bytes, `02`/`03`).
    CompressedP256,
    /// `Ed25519Pubkey64`: strictly canonical, non-small-order Ed25519 point (32 bytes).
    Ed25519,
    /// `X25519Pubkey64`: canonical, non-low-order X25519 u-coordinate (32 bytes).
    X25519,
}

impl KeyKind {
    /// Encoded length in bytes.
    pub fn byte_len(&self) -> usize {
        match self {
            KeyKind::CompressedSecp256k1 | KeyKind::CompressedP256 => 33,
            _ => 32,
        }
    }

    /// Map a `schemas/common.schema.json` `$defs` name (e.g. `"P256Pubkey66"`) to its key kind.
    pub fn from_schema_def(name: &str) -> Option<KeyKind> {
        Some(match name {
            "XOnlyPubkey64" => KeyKind::XOnlySecp256k1,
            "CompressedPubkey66" => KeyKind::CompressedSecp256k1,
            "P256Pubkey66" => KeyKind::CompressedP256,
            "Ed25519Pubkey64" => KeyKind::Ed25519,
            "X25519Pubkey64" => KeyKind::X25519,
            _ => return None,
        })
    }

    /// The schema `$defs` name of this key kind.
    pub fn schema_def(&self) -> &'static str {
        match self {
            KeyKind::XOnlySecp256k1 => "XOnlyPubkey64",
            KeyKind::CompressedSecp256k1 => "CompressedPubkey66",
            KeyKind::CompressedP256 => "P256Pubkey66",
            KeyKind::Ed25519 => "Ed25519Pubkey64",
            KeyKind::X25519 => "X25519Pubkey64",
        }
    }

    /// True iff `s` matches the schema *pattern* of this kind (syntax only, no curve check).
    pub fn hex_syntax_ok(&self, s: &str) -> bool {
        if s.len() != self.byte_len() * 2 || !hexs::is_lower_hex(s) {
            return false;
        }
        match self {
            KeyKind::CompressedSecp256k1 | KeyKind::CompressedP256 => s.starts_with("02") || s.starts_with("03"),
            _ => true,
        }
    }
}

/// Validate a hex key field: `WIRE_MEMBER` if it violates the schema pattern, `WIRE_KEY` if it is not a valid key.
pub fn validate_key_hex(kind: KeyKind, s: &str) -> CResult<()> {
    if !kind.hex_syntax_ok(s) {
        return Err(Code::WireMember);
    }
    let bytes = hexs::decode(s).ok_or(Code::WireMember)?;
    validate_key_bytes(kind, &bytes)
}

/// Validate raw key bytes of the given kind (`WIRE_KEY` on wrong length or invalid key).
pub fn validate_key_bytes(kind: KeyKind, b: &[u8]) -> CResult<()> {
    if b.len() != kind.byte_len() {
        return Err(Code::WireKey);
    }
    match kind {
        KeyKind::XOnlySecp256k1 => validate_bip340_xonly(b.try_into().unwrap()),
        KeyKind::CompressedSecp256k1 => validate_secp256k1_compressed(b.try_into().unwrap()),
        KeyKind::CompressedP256 => validate_p256_compressed(b.try_into().unwrap()),
        KeyKind::Ed25519 => validate_ed25519_pubkey(b.try_into().unwrap()).map(|_| ()),
        KeyKind::X25519 => validate_x25519(b.try_into().unwrap()),
    }
}

/// BIP-340 x-only key: `x < p` and `x^3 + 7` is a square mod `p` (`WIRE_KEY` otherwise).
pub fn validate_bip340_xonly(x: &[u8; 32]) -> CResult<()> {
    k256::schnorr::VerifyingKey::from_bytes(x).map(|_| ()).map_err(|_| Code::WireKey)
}

/// Compressed secp256k1 point: prefix `02`/`03`, `x < p`, on curve (`WIRE_KEY` otherwise).
pub fn validate_secp256k1_compressed(b: &[u8; 33]) -> CResult<()> {
    if b[0] != 0x02 && b[0] != 0x03 {
        return Err(Code::WireKey);
    }
    k256::PublicKey::from_sec1_bytes(b).map(|_| ()).map_err(|_| Code::WireKey)
}

/// Compressed NIST P-256 point: prefix `02`/`03`, `x < p`, on curve (`WIRE_KEY` otherwise).
pub fn validate_p256_compressed(b: &[u8; 33]) -> CResult<()> {
    if b[0] != 0x02 && b[0] != 0x03 {
        return Err(Code::WireKey);
    }
    p256::PublicKey::from_sec1_bytes(b).map(|_| ()).map_err(|_| Code::WireKey)
}

/// Decode a strictly canonical compressed Edwards point (`y < p`, canonical sign bit), any order.
pub(crate) fn decompress_canonical(b: &[u8; 32]) -> Option<EdwardsPoint> {
    let p = CompressedEdwardsY(*b).decompress()?;
    // curve25519-dalek reduces y mod p and accepts sign bit on x == 0; re-encoding exposes both.
    if p.compress().as_bytes() != b {
        return None;
    }
    Some(p)
}

/// Ed25519 public key: strictly canonical encoding and NOT one of the 8 small-order points (`WIRE_KEY`).
pub fn validate_ed25519_pubkey(b: &[u8; 32]) -> CResult<EdwardsPoint> {
    let p = decompress_canonical(b).ok_or(Code::WireKey)?;
    if p.is_small_order() {
        return Err(Code::WireKey);
    }
    Ok(p)
}

/// The 12 X25519 low-order u-coordinate encodings: every 256-bit little-endian integer
/// congruent mod `p = 2^255 - 19` to a u-coordinate of a point of order dividing 8
/// (`0`, `1`, `p - 1`, and the two order-8 u-coordinates).
pub const X25519_LOW_ORDER: [[u8; 32]; 12] = [
    hex32("0000000000000000000000000000000000000000000000000000000000000000"),
    hex32("0100000000000000000000000000000000000000000000000000000000000000"),
    hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex32("cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880"),
    hex32("4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7"),
    hex32("d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    hex32("daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    hex32("dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
];

/// X25519 key: `(raw[31] & 0x80) == 0`, little-endian `u < 2^255 - 19`, and not a low-order u (`WIRE_KEY`).
pub fn validate_x25519(raw: &[u8; 32]) -> CResult<()> {
    // SPEC-GAP SLCRYPTO-G6: the "12 low-order u-coordinates" are taken as X25519_LOW_ORDER.
    if raw[31] & 0x80 != 0 {
        return Err(Code::WireKey);
    }
    if !lt_le(raw, &X25519_P_LE) {
        return Err(Code::WireKey);
    }
    if X25519_LOW_ORDER.iter().any(|lo| lo == raw) {
        return Err(Code::WireKey);
    }
    Ok(())
}

/// `p = 2^255 - 19`, little-endian.
const X25519_P_LE: [u8; 32] = hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");

/// Little-endian `a < b`.
fn lt_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

pub(crate) const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (cnib(b[2 * i]) << 4) | cnib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn cnib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex constant"),
    }
}
