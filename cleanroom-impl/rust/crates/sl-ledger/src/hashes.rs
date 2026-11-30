//! Hash primitives used by ledger code (SHA-256, SHA-256d, HASH160, BIP-340 tagged hash) and
//! strict lowercase hex helpers, including Bitcoin "display order" (byte-reversed) hash hex.

use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// `SHA256(data)`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `SHA256(SHA256(data))` (Bitcoin/Namecoin txid, block hash and Merkle node hash).
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

/// `RIPEMD160(SHA256(data))` (P2WPKH program, Namecoin `OP_NAME_NEW` commitment).
pub fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(sha256(data)).into()
}

/// BIP-340 tagged hash `SHA256(SHA256(tag) || SHA256(tag) || msg)` (SPEC-01 `H_tag`).
pub fn tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let t = sha256(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(msg);
    h.finalize().into()
}

/// Lowercase hex encoding.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Strict lowercase hex decoding (`^([0-9a-f]{2})*$`); `None` on any other input.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    fn nib(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Some(out)
}

/// Strict lowercase hex decoding into a fixed-size array.
pub fn from_hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    let v = from_hex(s)?;
    v.try_into().ok()
}

/// Parse a 64-hex hash given in Bitcoin display order (txid / block hash / Merkle sibling) into
/// internal (little-endian, as-hashed) byte order.
pub fn hash_from_display_hex(s: &str) -> Option<[u8; 32]> {
    let mut a: [u8; 32] = from_hex_array(s)?;
    a.reverse();
    Some(a)
}

/// Render an internal-order 32-byte hash in Bitcoin display order (byte-reversed hex).
pub fn hash_to_display_hex(h: &[u8; 32]) -> String {
    let mut r = *h;
    r.reverse();
    to_hex(&r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_and_strictness() {
        assert_eq!(from_hex("00ff7a").unwrap(), vec![0, 255, 0x7a]);
        assert_eq!(to_hex(&[0, 255, 0x7a]), "00ff7a");
        assert!(from_hex("0").is_none());
        assert!(from_hex("FF").is_none());
        assert!(from_hex("zz").is_none());
        assert_eq!(from_hex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn known_hashes() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // HASH160 of the empty string.
        assert_eq!(
            to_hex(&hash160(b"")),
            "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"
        );
    }

    #[test]
    fn display_order() {
        let h = hash_from_display_hex(
            "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
        )
        .unwrap();
        assert_eq!(h[31], 0x00);
        assert_eq!(h[0], 0x70);
        assert_eq!(
            hash_to_display_hex(&h),
            "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
        );
    }
}
