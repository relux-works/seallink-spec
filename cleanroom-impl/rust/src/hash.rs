//! Hash primitives and the three SealLink hashes (SPEC-01 §3, SL-WIRE-011).

use crate::json::{jcs, Value};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};

pub type H32 = [u8; 32];

pub fn sha256(data: &[u8]) -> H32 {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256d(data: &[u8]) -> H32 {
    sha256(&sha256(data))
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize().into()
}

pub fn hash160(data: &[u8]) -> [u8; 20] {
    let mut r = Ripemd160::new();
    r.update(sha256(data));
    r.finalize().into()
}

/// BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg).
pub fn tagged(tag: &str, msg: &[u8]) -> H32 {
    let t = sha256(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(msg);
    h.finalize().into()
}

pub fn tagged_parts(tag: &str, parts: &[&[u8]]) -> H32 {
    let t = sha256(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn hex(b: &[u8]) -> String {
    const T: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(T[(x >> 4) as usize] as char);
        s.push(T[(x & 15) as usize] as char);
    }
    s
}

/// Strict lowercase/uppercase hex decode (even length).
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    let d = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for i in (0..b.len()).step_by(2) {
        out.push((d(b[i])? << 4) | d(b[i + 1])?);
    }
    Some(out)
}

pub fn unhex32(s: &str) -> Option<H32> {
    let v = unhex(s)?;
    if v.len() != 32 {
        return None;
    }
    let mut o = [0u8; 32];
    o.copy_from_slice(&v);
    Some(o)
}

pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// `id = SHA256(payload_bytes)` where payload is `obj.payload` for signed envelopes, or the
/// whole document for unsigned objects.
pub fn object_id(obj: &Value) -> H32 {
    match obj.get("payload") {
        Some(p) if is_envelope(obj) => sha256(&jcs(p)),
        _ => sha256(&jcs(obj)),
    }
}

/// A signed envelope has exactly `{payload, signatures}` or `{guardian_approvals, payload}`.
pub fn is_envelope(obj: &Value) -> bool {
    match obj {
        Value::Obj(o) => {
            o.get("payload").map(|p| p.is_obj()).unwrap_or(false)
                && (o.contains_key("signatures") || o.contains_key("guardian_approvals"))
                && !o.contains_key("type")
        }
        _ => false,
    }
}

/// Payload view: `obj.payload` for signed envelopes else `obj` itself.
pub fn payload_of(obj: &Value) -> &Value {
    if is_envelope(obj) {
        obj.get("payload").unwrap()
    } else {
        obj
    }
}

/// Typed signing digest `H_tag(payload.type, JCS(payload))`.
pub fn signing_digest(payload: &Value) -> H32 {
    let ty = payload.str_at("type").unwrap_or("");
    tagged(ty, &jcs(payload))
}

/// Typed digest of an unsigned typed object: `H_tag(obj.type, JCS(obj))`.
pub fn typed_digest(obj: &Value) -> H32 {
    signing_digest(obj)
}

/// `content_addr = SHA256(signed_bytes)` (full document JCS bytes).
pub fn content_addr(obj: &Value) -> H32 {
    sha256(&jcs(obj))
}

/// Salted clause commitment (SL-WIRE-014).
pub fn clause_commit(salt: &[u8], body: &[u8]) -> H32 {
    tagged_parts("seallink-clause/1", &[salt, body])
}

pub fn b64url_nopad(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        s.push(T[((n >> 18) & 63) as usize] as char);
        s.push(T[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            s.push(T[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            s.push(T[(n & 63) as usize] as char);
        }
    }
    s
}

pub fn b64_std_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}
