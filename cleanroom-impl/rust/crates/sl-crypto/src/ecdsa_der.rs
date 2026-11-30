//! secp256k1 ECDSA with strict BIP-66 DER (ledger `ScriptPolicy` witnesses, SPEC-02 / PROFILE-artifact),
//! plus the WebAuthn ES256 client DER -> raw low-S `r || s` normalization (SPEC-01 §4.1 FIDO2 rule 4).

use crate::schemes::{P256_HALF_N, P256_N};

/// Why an ECDSA/DER check failed (callers map this to their domain refusal code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaError {
    /// Not strict BIP-66 DER (or `r`/`s` longer than 32 bytes after the sign pad).
    Encoding,
    /// Public key is not a valid SEC 1 secp256k1 point.
    Key,
    /// Signature does not verify (includes `r`/`s` outside `[1, n-1]`).
    Verify,
}

/// A parsed BIP-66 witness signature: 32-byte big-endian `r`, `s` and the trailing sighash byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerSig {
    /// `r`, left-padded to 32 bytes.
    pub r: [u8; 32],
    /// `s`, left-padded to 32 bytes.
    pub s: [u8; 32],
    /// Sighash type byte (`0x01` = `SIGHASH_ALL`).
    pub sighash_type: u8,
}

/// Exact BIP-66 `IsValidSignatureEncoding` over `DER || sighash_byte`.
pub fn is_valid_bip66_encoding(sig: &[u8]) -> bool {
    let len = sig.len();
    if !(9..=73).contains(&len) {
        return false;
    }
    if sig[0] != 0x30 || sig[1] as usize != len - 3 {
        return false;
    }
    let len_r = sig[3] as usize;
    if 5 + len_r >= len {
        return false;
    }
    let len_s = sig[5 + len_r] as usize;
    if len_r + len_s + 7 != len {
        return false;
    }
    if sig[2] != 0x02 || len_r == 0 || sig[4] & 0x80 != 0 {
        return false;
    }
    if len_r > 1 && sig[4] == 0x00 && sig[5] & 0x80 == 0 {
        return false;
    }
    if sig[len_r + 4] != 0x02 || len_s == 0 || sig[len_r + 6] & 0x80 != 0 {
        return false;
    }
    if len_s > 1 && sig[len_r + 6] == 0x00 && sig[len_r + 7] & 0x80 == 0 {
        return false;
    }
    true
}

/// Parse `DER || sighash_byte` under strict BIP-66 (`None` if the encoding is invalid or `r`/`s` exceed 32 bytes).
pub fn parse_bip66(sig: &[u8]) -> Option<DerSig> {
    if !is_valid_bip66_encoding(sig) {
        return None;
    }
    let len_r = sig[3] as usize;
    let r = &sig[4..4 + len_r];
    let len_s = sig[5 + len_r] as usize;
    let s = &sig[6 + len_r..6 + len_r + len_s];
    Some(DerSig { r: left_pad32(r)?, s: left_pad32(s)?, sighash_type: sig[sig.len() - 1] })
}

/// Strip one DER sign pad and left-pad to 32 bytes (`None` if the integer does not fit).
fn left_pad32(x: &[u8]) -> Option<[u8; 32]> {
    let x = if x.len() > 1 && x[0] == 0 { &x[1..] } else { x };
    if x.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - x.len()..].copy_from_slice(x);
    Some(out)
}

/// secp256k1 ECDSA verification of `(r, s)` over the 32-byte message hash `z`
/// (`allow_high_s = true` gives Namecoin consensus semantics, which accept `s > n/2`).
pub fn verify_secp256k1(pubkey_sec1: &[u8], z: &[u8; 32], r: &[u8; 32], s: &[u8; 32], allow_high_s: bool) -> Result<(), EcdsaError> {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    // Only SEC 1 compressed (02/03, 33 B) or uncompressed (04, 65 B); the `sec1` crate would also
    // accept its non-standard "compact" 0x05 tag, which secp256k1 consensus code never does.
    let form_ok = match pubkey_sec1.len() {
        33 => matches!(pubkey_sec1[0], 0x02 | 0x03),
        65 => pubkey_sec1[0] == 0x04,
        _ => false,
    };
    if !form_ok {
        return Err(EcdsaError::Key);
    }
    let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(pubkey_sec1).map_err(|_| EcdsaError::Key)?;
    let sig = k256::ecdsa::Signature::from_scalars(*r, *s).map_err(|_| EcdsaError::Verify)?;
    let sig = match sig.normalize_s() {
        Some(low) if allow_high_s => low,
        Some(_) => return Err(EcdsaError::Verify),
        None => sig,
    };
    vk.verify_prehash(z, &sig).map_err(|_| EcdsaError::Verify)
}

/// Verify a witness signature item `DER || sighash_byte` (strict BIP-66) and return its sighash type.
pub fn verify_secp256k1_der(pubkey_sec1: &[u8], z: &[u8; 32], sig_with_hashtype: &[u8], allow_high_s: bool) -> Result<u8, EcdsaError> {
    let d = parse_bip66(sig_with_hashtype).ok_or(EcdsaError::Encoding)?;
    verify_secp256k1(pubkey_sec1, z, &d.r, &d.s, allow_high_s)?;
    Ok(d.sighash_type)
}

/// Client-side WebAuthn ES256 normalization: strict DER `SEQUENCE{INTEGER r, INTEGER s}` -> raw low-S `r || s`.
pub fn p256_der_to_raw_low_s(der: &[u8]) -> Option<[u8; 64]> {
    // Reuse the BIP-66 structural rules by appending a dummy hashtype byte.
    let mut tmp = der.to_vec();
    tmp.push(0x01);
    let d = parse_bip66(&tmp)?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&d.r);
    let in_range = |x: &[u8; 32]| x.iter().any(|&b| b != 0) && x < &P256_N;
    if !in_range(&d.r) || !in_range(&d.s) {
        return None;
    }
    let s = if d.s > P256_HALF_N { sub_be(&P256_N, &d.s) } else { d.s };
    out[32..].copy_from_slice(&s);
    Some(out)
}

/// Big-endian `a - b` for `a >= b`.
fn sub_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = a[i] as i16 - b[i] as i16 - borrow;
        borrow = if d < 0 {
            d += 256;
            1
        } else {
            0
        };
        out[i] = d as u8;
    }
    out
}
