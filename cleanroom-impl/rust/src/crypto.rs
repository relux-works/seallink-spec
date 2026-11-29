//! Signature and key primitives (SPEC-01 §4.1, SL-WIRE-012).
//!
//! `mti_v1`: bip340, p256 (low-S, pre-hashed), ed25519 (strict cofactorless), ssh-ed25519
//! (103-byte SSHSIG preimage). Optional module `webauthn-fido2`: fido2-es256 / fido2-eddsa.
//! Ledger: compressed secp256k1 keys, strict BIP-66 DER ECDSA (tier-2 SPV).

use crate::hash::{b64url_nopad, sha256, sha512};
use crate::json::{self, ParseOpts, Value};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;

// ------------------------------------------------------------------------------------------
// secp256k1
// ------------------------------------------------------------------------------------------

/// Valid BIP-340 x-only public key (x on curve, lift_x succeeds).
pub fn xonly_valid(pk: &[u8]) -> bool {
    pk.len() == 32 && k256::schnorr::VerifyingKey::from_bytes(pk).is_ok()
}

/// BIP-340 Schnorr verification over an arbitrary message (SealLink signs the 32-byte digest).
pub fn bip340_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 32 || sig.len() != 64 {
        return false;
    }
    let vk = match k256::schnorr::VerifyingKey::from_bytes(pk) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let s = match k256::schnorr::Signature::try_from(sig) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.verify_raw(msg, &s).is_ok()
}

/// Valid compressed SEC 1 secp256k1 point (`02`/`03` + 32B X).
pub fn secp_compressed_valid(pk: &[u8]) -> bool {
    pk.len() == 33 && (pk[0] == 2 || pk[0] == 3) && k256::PublicKey::from_sec1_bytes(pk).is_ok()
}

/// Strict BIP-66 DER signature parse -> (r, s) as 32-byte big-endian arrays.
pub fn parse_der_bip66(der: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    // 0x30 len 0x02 rlen r 0x02 slen s
    if der.len() < 8 || der.len() > 72 {
        return None;
    }
    if der[0] != 0x30 || der[1] as usize != der.len() - 2 {
        return None;
    }
    if der[2] != 0x02 {
        return None;
    }
    let rlen = der[3] as usize;
    if rlen == 0 || 5 + rlen >= der.len() {
        return None;
    }
    if der[4 + rlen] != 0x02 {
        return None;
    }
    let slen = der[5 + rlen] as usize;
    if slen == 0 || rlen + slen + 6 != der.len() {
        return None;
    }
    let r = &der[4..4 + rlen];
    let s = &der[6 + rlen..6 + rlen + slen];
    for x in [r, s] {
        if x[0] & 0x80 != 0 {
            return None; // negative
        }
        if x.len() > 1 && x[0] == 0 && x[1] & 0x80 == 0 {
            return None; // excessive padding
        }
    }
    let to32 = |x: &[u8]| -> Option<[u8; 32]> {
        let x = if x[0] == 0 { &x[1..] } else { x };
        if x.len() > 32 {
            return None;
        }
        let mut o = [0u8; 32];
        o[32 - x.len()..].copy_from_slice(x);
        Some(o)
    };
    Some((to32(r)?, to32(s)?))
}

/// Consensus ECDSA verification over secp256k1 (accepts high-S, as Namecoin consensus does).
pub fn secp_ecdsa_verify_prehash(pk33: &[u8], digest: &[u8; 32], r: &[u8; 32], s: &[u8; 32]) -> bool {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    let vk = match k256::ecdsa::VerifyingKey::from_sec1_bytes(pk33) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig = match k256::ecdsa::Signature::from_scalars(*r, *s) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let sig = sig.normalize_s().unwrap_or(sig);
    vk.verify_prehash(digest, &sig).is_ok()
}

// ------------------------------------------------------------------------------------------
// NIST P-256
// ------------------------------------------------------------------------------------------

pub fn p256_compressed_valid(pk: &[u8]) -> bool {
    pk.len() == 33 && (pk[0] == 2 || pk[0] == 3) && p256::PublicKey::from_sec1_bytes(pk).is_ok()
}

/// Raw `r||s` low-S ECDSA over a pre-hashed 32-byte digest (`e = digest`, no double hashing).
pub fn p256_verify_prehash(pk33: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    if sig.len() != 64 || digest.len() != 32 || !p256_compressed_valid(pk33) {
        return false;
    }
    let vk = match p256::ecdsa::VerifyingKey::from_sec1_bytes(pk33) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let s = match p256::ecdsa::Signature::from_slice(sig) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if s.normalize_s().is_some() {
        return false; // high-S forbidden (s <= n/2)
    }
    vk.verify_prehash(digest, &s).is_ok()
}

// ------------------------------------------------------------------------------------------
// Ed25519 (strict cofactorless profile)
// ------------------------------------------------------------------------------------------

fn ed_point_strict(bytes: &[u8]) -> Option<EdwardsPoint> {
    if bytes.len() != 32 {
        return None;
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(bytes);
    let p = CompressedEdwardsY(b).decompress()?;
    if p.compress().to_bytes() != b {
        return None; // non-canonical y >= p or non-canonical sign bit
    }
    if p.is_small_order() {
        return None;
    }
    Some(p)
}

/// Strictly canonical, non-small-order Ed25519 public key.
pub fn ed25519_pk_valid(pk: &[u8]) -> bool {
    ed_point_strict(pk).is_some()
}

/// Strict cofactorless PureEdDSA: canonical non-small-order A and R, `0 <= S < L`,
/// `[S]B == R + [k]A`.
pub fn ed25519_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let a = match ed_point_strict(pk) {
        Some(a) => a,
        None => return false,
    };
    let r = match ed_point_strict(&sig[..32]) {
        Some(r) => r,
        None => return false,
    };
    let mut sb = [0u8; 32];
    sb.copy_from_slice(&sig[32..]);
    let s: Scalar = match Option::<Scalar>::from(Scalar::from_canonical_bytes(sb)) {
        Some(s) => s,
        None => return false,
    };
    let mut pre = Vec::with_capacity(64 + msg.len());
    pre.extend_from_slice(&sig[..32]);
    pre.extend_from_slice(pk);
    pre.extend_from_slice(msg);
    let k = Scalar::from_bytes_mod_order_wide(&sha512(&pre));
    // [S]B - [k]A == R
    let lhs = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-k), &a, &s);
    lhs == r
}

/// The exact 103-byte OpenSSH `SSHSIG` preimage for a 32-byte signing digest.
pub fn sshsig_preimage(digest: &[u8]) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, x: &[u8]) {
        out.extend_from_slice(&(x.len() as u32).to_be_bytes());
        out.extend_from_slice(x);
    }
    let mut out = Vec::with_capacity(103);
    out.extend_from_slice(b"SSHSIG");
    put(&mut out, b"seallink-v1");
    put(&mut out, b"");
    put(&mut out, b"sha512");
    put(&mut out, &sha512(digest));
    out
}

pub fn ssh_ed25519_verify(pk: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    ed25519_verify(pk, &sshsig_preimage(digest), sig)
}

// ------------------------------------------------------------------------------------------
// X25519 public key hygiene
// ------------------------------------------------------------------------------------------

/// Canonical (`bit 255 == 0`, `u < 2^255 - 19`) and not a low-order u-coordinate.
pub fn x25519_pk_valid(pk: &[u8]) -> bool {
    if pk.len() != 32 {
        return false;
    }
    if pk[31] & 0x80 != 0 {
        return false;
    }
    // little-endian compare with p = 2^255 - 19
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    let mut lt = false;
    for i in (0..32).rev() {
        if pk[i] != p[i] {
            lt = pk[i] < p[i];
            break;
        }
    }
    if !lt {
        return false;
    }
    // The canonical members of the 12 RFC 7748 low-order encodings: 0, 1, the two order-8
    // points, and p - 1. (The other 7 encodings are non-canonical and already rejected.)
    const LOW: [&str; 5] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    let h = crate::hash::hex(pk);
    !LOW.contains(&h.as_str())
}

// ------------------------------------------------------------------------------------------
// WebAuthn / FIDO2 (optional module `webauthn-fido2`)
// ------------------------------------------------------------------------------------------

/// Skip exactly one well-formed definite-length CBOR data item (RFC 8949) with bounded depth.
fn cbor_skip(b: &[u8], mut i: usize, depth: usize) -> Option<usize> {
    const MAX_DEPTH: usize = 16;
    if depth > MAX_DEPTH || i >= b.len() {
        return None;
    }
    let ib = b[i];
    i += 1;
    let major = ib >> 5;
    let ai = ib & 0x1f;
    let (arg, ni): (u64, usize) = match ai {
        0..=23 => (ai as u64, i),
        24 => {
            if i + 1 > b.len() {
                return None;
            }
            (b[i] as u64, i + 1)
        }
        25 => {
            if i + 2 > b.len() {
                return None;
            }
            (u16::from_be_bytes([b[i], b[i + 1]]) as u64, i + 2)
        }
        26 => {
            if i + 4 > b.len() {
                return None;
            }
            (u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as u64, i + 4)
        }
        27 => {
            if i + 8 > b.len() {
                return None;
            }
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[i..i + 8]);
            (u64::from_be_bytes(a), i + 8)
        }
        _ => return None, // 28..30 reserved; 31 indefinite-length rejected (strict profile)
    };
    i = ni;
    match major {
        0 | 1 => Some(i),
        2 | 3 => {
            let n = usize::try_from(arg).ok()?;
            let end = i.checked_add(n)?;
            if end > b.len() {
                return None;
            }
            if major == 3 && std::str::from_utf8(&b[i..end]).is_err() {
                return None;
            }
            Some(end)
        }
        4 => {
            for _ in 0..arg {
                i = cbor_skip(b, i, depth + 1)?;
            }
            Some(i)
        }
        5 => {
            for _ in 0..arg {
                i = cbor_skip(b, i, depth + 1)?;
                i = cbor_skip(b, i, depth + 1)?;
            }
            Some(i)
        }
        6 => cbor_skip(b, i, depth + 1),
        7 => {
            // simple values / floats: ai 24 must encode >= 32
            if ai == 24 && arg < 32 {
                return None;
            }
            Some(i)
        }
        _ => None,
    }
}

/// Exactly one well-formed bounded-depth CBOR map consuming all bytes.
pub fn cbor_single_map(b: &[u8]) -> bool {
    if b.is_empty() || b[0] >> 5 != 5 {
        return false;
    }
    cbor_skip(b, 0, 1) == Some(b.len())
}

fn valid_port(p: &str) -> bool {
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) || p.starts_with('0') {
        return false;
    }
    matches!(p.parse::<u32>(), Ok(v) if (1..=65535).contains(&v))
}

/// Strict web-origin check against `rp_id` (SPEC-01 §4.1 rule 3).
pub fn fido2_origin_ok(origin: &str, rp_id: &str, allowed_origins: &[String]) -> bool {
    if origin.is_empty() {
        return false;
    }
    if allowed_origins.iter().any(|a| a == origin) {
        return true;
    }
    let (scheme_https, rest) = if let Some(r) = origin.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = origin.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    if rest.bytes().any(|c| matches!(c, b'/' | b'?' | b'#' | b'\\' | b'@')) {
        return false;
    }
    let (host, port) = match rest.rfind(':') {
        Some(ix) => (&rest[..ix], Some(&rest[ix + 1..])),
        None => (rest, None),
    };
    if let Some(p) = port {
        if !valid_port(p) {
            return false;
        }
    }
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
    {
        return false;
    }
    if !scheme_https {
        // cleartext is tolerated only for the exact `localhost` RP on host `localhost`
        return rp_id == "localhost" && host == "localhost";
    }
    host == rp_id || host.ends_with(&format!(".{}", rp_id))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fido2Alg {
    Es256,
    EdDsa,
}

pub struct Fido2Ctx<'a> {
    pub rp_id: &'a str,
    pub require_uv: bool,
    pub allowed_origins: &'a [String],
}

/// Returns the authenticator flags byte on structural success of authenticatorData.
pub fn fido2_authdata_flags(auth_data: &[u8], rp_id: &str) -> Option<u8> {
    if auth_data.len() < 37 {
        return None;
    }
    if auth_data[..32] != sha256(rp_id.as_bytes()) {
        return None;
    }
    let flags = auth_data[32];
    if flags & 0x01 == 0 {
        return None; // UP unconditional
    }
    if flags & 0x40 != 0 {
        return None; // AT forbidden on assertions
    }
    if flags & 0x80 == 0 {
        if auth_data.len() != 37 {
            return None;
        }
    } else if !cbor_single_map(&auth_data[37..]) {
        return None;
    }
    Some(flags)
}

fn client_data_ok(client_data: &[u8], digest: &[u8], ctx: &Fido2Ctx) -> bool {
    if client_data.starts_with(&[0xef, 0xbb, 0xbf]) {
        return false;
    }
    if std::str::from_utf8(client_data).is_err() {
        return false;
    }
    let v = match json::parse_with(
        client_data,
        &ParseOpts {
            reject_duplicates: true,
            max_depth: 32,
        },
    ) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if !v.is_obj() {
        return false;
    }
    if v.str_at("type") != Some("webauthn.get") {
        return false;
    }
    if v.str_at("challenge") != Some(b64url_nopad(digest).as_str()) {
        return false;
    }
    match v.get("crossOrigin") {
        None => {}
        Some(Value::Bool(false)) => {}
        Some(_) => return false,
    }
    if v.has("topOrigin") {
        return false;
    }
    match v.str_at("origin") {
        Some(o) => fido2_origin_ok(o, ctx.rp_id, ctx.allowed_origins),
        None => false,
    }
}

/// Full `webauthn-fido2` assertion verification (SPEC-01 §4.1 rules 1–3).
pub fn fido2_verify(
    alg: Fido2Alg,
    pk: &[u8],
    digest: &[u8],
    sig: &[u8],
    auth_data: &[u8],
    client_data: &[u8],
    ctx: &Fido2Ctx,
) -> bool {
    if !rp_id_syntax_ok(ctx.rp_id) {
        return false;
    }
    let flags = match fido2_authdata_flags(auth_data, ctx.rp_id) {
        Some(f) => f,
        None => return false,
    };
    if ctx.require_uv && flags & 0x04 == 0 {
        return false;
    }
    if !client_data_ok(client_data, digest, ctx) {
        return false;
    }
    let cdh = sha256(client_data);
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(auth_data);
    signed.extend_from_slice(&cdh);
    match alg {
        Fido2Alg::Es256 => p256_verify_prehash(pk, &sha256(&signed), sig),
        Fido2Alg::EdDsa => ed25519_verify(pk, &signed, sig),
    }
}

/// `RpIdStr`: "localhost" or strict lowercase RFC-1035 multi-label name (>= 2 labels, <= 253).
pub fn rp_id_syntax_ok(rp: &str) -> bool {
    if rp == "localhost" {
        return true;
    }
    if rp.len() < 3 || rp.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = rp.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|l| {
        let b = l.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && b.iter().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
    })
}

// ------------------------------------------------------------------------------------------
// Algorithm dispatch
// ------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Alg {
    Bip340,
    P256,
    Ed25519,
    SshEd25519,
    Fido2Es256,
    Fido2EdDsa,
}

impl Alg {
    /// `None` => canonical omitted `alg` (bip340).
    pub fn from_wire(alg: Option<&str>) -> Option<Alg> {
        match alg {
            None => Some(Alg::Bip340),
            Some("bip340") => Some(Alg::Bip340),
            Some("p256") => Some(Alg::P256),
            Some("ed25519") => Some(Alg::Ed25519),
            Some("ssh-ed25519") => Some(Alg::SshEd25519),
            Some("fido2-es256") => Some(Alg::Fido2Es256),
            Some("fido2-eddsa") => Some(Alg::Fido2EdDsa),
            _ => None,
        }
    }
    pub fn is_fido2(self) -> bool {
        matches!(self, Alg::Fido2Es256 | Alg::Fido2EdDsa)
    }
    pub fn key_valid(self, key_hex: &str) -> bool {
        let b = match crate::hash::unhex(key_hex) {
            Some(b) => b,
            None => return false,
        };
        match self {
            Alg::Bip340 => xonly_valid(&b),
            Alg::P256 | Alg::Fido2Es256 => p256_compressed_valid(&b),
            Alg::Ed25519 | Alg::SshEd25519 | Alg::Fido2EdDsa => ed25519_pk_valid(&b),
        }
    }
}
