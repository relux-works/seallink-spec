//! SPEC-01 §4.1 `mti_v1` signature primitives: `bip340`, `p256`, `ed25519`, `ssh-ed25519`.
//!
//! Each verifier returns `WIRE_KEY` when the public key itself is invalid (Step 9b.3 precedence)
//! and `WIRE_SIGNATURE` for every signature-side failure.

use crate::code::{CResult, Code};
use crate::hash::sha512;
use crate::keys::{decompress_canonical, validate_ed25519_pubkey, validate_p256_compressed};
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;

/// BIP-340 Schnorr verification of `sig` over the raw message bytes `msg` (SealLink: the 32-byte digest).
pub fn verify_bip340(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> CResult<()> {
    let vk = k256::schnorr::VerifyingKey::from_bytes(pk).map_err(|_| Code::WireKey)?;
    // Parsing enforces r < p and 0 < s < n (s == 0 can never verify against a hash challenge).
    let s = k256::schnorr::Signature::try_from(&sig[..]).map_err(|_| Code::WireSignature)?;
    vk.verify_raw(msg, &s).map_err(|_| Code::WireSignature)
}

/// `floor(n / 2)` for NIST P-256, big-endian (strict low-S bound `s <= n/2`).
pub const P256_HALF_N: [u8; 32] = be32("7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8");
/// NIST P-256 group order `n`, big-endian.
pub const P256_N: [u8; 32] = be32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

/// True iff the raw `r || s` signature has `1 <= r < n` and `1 <= s <= n/2` (P-256 strict low-S).
pub fn p256_sig_is_canonical_low_s(sig: &[u8; 64]) -> bool {
    let (r, s) = (&sig[..32], &sig[32..]);
    let nonzero = |x: &[u8]| x.iter().any(|&b| b != 0);
    nonzero(r) && r < &P256_N[..] && nonzero(s) && s <= &P256_HALF_N[..]
}

/// Raw P-256 ECDSA over the pre-hashed `e = big_endian_uint256(prehash)` (no double hashing), strict low-S.
pub fn verify_p256_prehash(pk: &[u8; 33], prehash: &[u8; 32], sig: &[u8; 64]) -> CResult<()> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    validate_p256_compressed(pk)?;
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(pk).map_err(|_| Code::WireKey)?;
    if !p256_sig_is_canonical_low_s(sig) {
        return Err(Code::WireSignature);
    }
    let s = p256::ecdsa::Signature::from_slice(sig).map_err(|_| Code::WireSignature)?;
    vk.verify_prehash(prehash, &s).map_err(|_| Code::WireSignature)
}

/// Strict cofactorless RFC 8032 PureEdDSA verification: canonical non-small-order `A` and `R`,
/// `0 <= S < L`, and exactly `[S]B == R + [k]A` with `k = SHA512(R || A || msg) mod L`.
pub fn verify_ed25519_strict(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> CResult<()> {
    let a = validate_ed25519_pubkey(pk)?;
    let r_bytes: [u8; 32] = sig[..32].try_into().unwrap();
    let s_bytes: [u8; 32] = sig[32..].try_into().unwrap();
    let r = decompress_canonical(&r_bytes).ok_or(Code::WireSignature)?;
    if r.is_small_order() {
        return Err(Code::WireSignature);
    }
    let s: Scalar = Option::from(Scalar::from_canonical_bytes(s_bytes)).ok_or(Code::WireSignature)?;
    let mut h = Vec::with_capacity(64 + msg.len());
    h.extend_from_slice(&r_bytes);
    h.extend_from_slice(pk);
    h.extend_from_slice(msg);
    let k = Scalar::from_bytes_mod_order_wide(&sha512(&h));
    // [S]B - [k]A == R  (no cofactor multiplication).
    let r_check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a), &s);
    if r_check != r {
        return Err(Code::WireSignature);
    }
    Ok(())
}

/// OpenSSH `SSHSIG` namespace used by SealLink.
pub const SSHSIG_NAMESPACE: &str = "seallink-v1";
/// OpenSSH `SSHSIG` hash algorithm used by SealLink.
pub const SSHSIG_HASH_ALG: &str = "sha512";

/// The exact 103-byte `SSHSIG` preimage
/// `b"SSHSIG" || string("seallink-v1") || string("") || string("sha512") || string(SHA512(digest))`.
pub fn sshsig_preimage(digest: &[u8; 32]) -> [u8; 103] {
    let mut v = Vec::with_capacity(103);
    v.extend_from_slice(b"SSHSIG");
    put_string(&mut v, SSHSIG_NAMESPACE.as_bytes());
    put_string(&mut v, b"");
    put_string(&mut v, SSHSIG_HASH_ALG.as_bytes());
    put_string(&mut v, &sha512(digest));
    v.try_into().expect("SSHSIG preimage is 103 bytes")
}

/// `ssh-ed25519`: strict cofactorless Ed25519 over [`sshsig_preimage`]`(digest)`.
pub fn verify_ssh_ed25519(pk: &[u8; 32], digest: &[u8; 32], sig: &[u8; 64]) -> CResult<()> {
    verify_ed25519_strict(pk, &sshsig_preimage(digest), sig)
}

fn put_string(v: &mut Vec<u8>, s: &[u8]) {
    v.extend_from_slice(&(s.len() as u32).to_be_bytes());
    v.extend_from_slice(s);
}

/// A decoded OpenSSH `SSHSIG` signature blob (`ssh-keygen -Y sign` output) carrying an `ssh-ed25519` key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSig {
    /// Raw 32-byte Ed25519 public key from the embedded `ssh-ed25519` public-key blob.
    pub public_key: [u8; 32],
    /// Signing namespace (SealLink requires `"seallink-v1"`).
    pub namespace: String,
    /// Reserved field (SealLink requires empty).
    pub reserved: Vec<u8>,
    /// Hash algorithm (SealLink requires `"sha512"`).
    pub hash_algorithm: String,
    /// Raw 64-byte Ed25519 signature (the SealLink wire `sig`).
    pub signature: [u8; 64],
}

impl SshSig {
    /// True iff namespace/reserved/hash match SealLink's fixed `SSHSIG` parameters.
    pub fn is_seallink_profile(&self) -> bool {
        self.namespace == SSHSIG_NAMESPACE && self.reserved.is_empty() && self.hash_algorithm == SSHSIG_HASH_ALG
    }
}

/// Parse an armored `-----BEGIN SSH SIGNATURE-----` block into an [`SshSig`] (`WIRE_SIGNATURE` if malformed).
pub fn parse_sshsig_armored(text: &str) -> CResult<SshSig> {
    use base64::Engine;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    if lines.next() != Some("-----BEGIN SSH SIGNATURE-----") {
        return Err(Code::WireSignature);
    }
    let mut b64 = String::new();
    let mut ended = false;
    for l in lines.by_ref() {
        if l == "-----END SSH SIGNATURE-----" {
            ended = true;
            break;
        }
        b64.push_str(l);
    }
    if !ended || lines.next().is_some() {
        return Err(Code::WireSignature);
    }
    let blob = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).map_err(|_| Code::WireSignature)?;
    parse_sshsig_blob(&blob)
}

/// Parse a binary `SSHSIG` blob (`PROTOCOL.sshsig` §"Signature format", version 1, `ssh-ed25519` only).
pub fn parse_sshsig_blob(blob: &[u8]) -> CResult<SshSig> {
    let mut r = Reader { b: blob, p: 0 };
    if r.take(6)? != b"SSHSIG" || r.u32()? != 1 {
        return Err(Code::WireSignature);
    }
    let pk_blob = r.string()?;
    let namespace = String::from_utf8(r.string()?.to_vec()).map_err(|_| Code::WireSignature)?;
    let reserved = r.string()?.to_vec();
    let hash_algorithm = String::from_utf8(r.string()?.to_vec()).map_err(|_| Code::WireSignature)?;
    let sig_blob = r.string()?;
    r.end()?;

    let mut pr = Reader { b: pk_blob, p: 0 };
    if pr.string()? != b"ssh-ed25519" {
        return Err(Code::WireSignature);
    }
    let public_key: [u8; 32] = pr.string()?.try_into().map_err(|_| Code::WireSignature)?;
    pr.end()?;

    let mut sr = Reader { b: sig_blob, p: 0 };
    if sr.string()? != b"ssh-ed25519" {
        return Err(Code::WireSignature);
    }
    let signature: [u8; 64] = sr.string()?.try_into().map_err(|_| Code::WireSignature)?;
    sr.end()?;
    Ok(SshSig { public_key, namespace, reserved, hash_algorithm, signature })
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> CResult<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or(Code::WireSignature)?;
        if end > self.b.len() {
            return Err(Code::WireSignature);
        }
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn u32(&mut self) -> CResult<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn string(&mut self) -> CResult<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn end(&self) -> CResult<()> {
        if self.p == self.b.len() {
            Ok(())
        } else {
            Err(Code::WireSignature)
        }
    }
}

pub(crate) const fn be32(s: &str) -> [u8; 32] {
    crate::keys::hex32(s)
}
