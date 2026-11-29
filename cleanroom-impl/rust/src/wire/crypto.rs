//! Cryptographic primitives operate only on public verification material.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use curve25519_dalek::{edwards::CompressedEdwardsY, montgomery::MontgomeryPoint};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::io::Cursor;

pub fn tagged(tag: &str, msg: &[u8]) -> Vec<u8> {
    let t = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(msg);
    h.finalize().to_vec()
}
pub(crate) fn bytes(v: &Value) -> Vec<u8> {
    v.as_str()
        .and_then(|s| hex::decode(s).ok())
        .unwrap_or_default()
}
fn ed_key(pk: &[u8]) -> bool {
    let Ok(a) = <[u8; 32]>::try_from(pk) else {
        return false;
    };
    CompressedEdwardsY(a)
        .decompress()
        .is_some_and(|p| p.compress().to_bytes() == a && !p.is_small_order())
}
pub(crate) fn key(alg: &str, pk: &[u8]) -> bool {
    match alg {
        "bip340" => k256::schnorr::VerifyingKey::from_bytes(pk).is_ok(),
        "compressed" => {
            pk.len() == 33 && matches!(pk[0], 2 | 3) && k256::PublicKey::from_sec1_bytes(pk).is_ok()
        }
        "fido2-es256" | "p256" => {
            pk.len() == 33 && matches!(pk[0], 2 | 3) && p256::PublicKey::from_sec1_bytes(pk).is_ok()
        }
        "ed25519" | "ssh-ed25519" | "fido2-eddsa" => ed_key(pk),
        "x25519" => {
            let Ok(u) = <[u8; 32]>::try_from(pk) else {
                return false;
            };
            let mut p = [255u8; 32];
            p[0] = 237;
            p[31] = 127;
            u.iter().rev().lt(p.iter().rev())
                && MontgomeryPoint(u).mul_clamped([1; 32]).to_bytes() != [0; 32]
        }
        _ => false,
    }
}
pub(crate) fn ed(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    if sig.len() != 64 || !ed_key(pk) || !ed_key(&sig[..32]) {
        return false;
    }
    let Ok(k) = ed25519_dalek::VerifyingKey::try_from(pk) else {
        return false;
    };
    let Ok(s) = ed25519_dalek::Signature::try_from(sig) else {
        return false;
    };
    k.verify_strict(msg, &s).is_ok()
}
fn es(pk: &[u8], sig: &[u8], digest: &[u8]) -> bool {
    let (Ok(k), Ok(s)) = (
        p256::ecdsa::VerifyingKey::from_sec1_bytes(pk),
        p256::ecdsa::Signature::from_slice(sig),
    ) else {
        return false;
    };
    s.normalize_s().is_none() && k.verify_prehash(digest, &s).is_ok()
}
pub(crate) fn ssh(d: &[u8]) -> Vec<u8> {
    let mut msg = b"SSHSIG".to_vec();
    let hash = Sha512::digest(d);
    for s in [&b"seallink-v1"[..], b"", b"sha512", &hash[..]] {
        msg.extend_from_slice(&(s.len() as u32).to_be_bytes());
        msg.extend_from_slice(s)
    }
    msg
}
fn label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
fn origin(x: &str, rp: &str, allowed: &Value) -> bool {
    if x.is_empty() {
        return false;
    }
    if allowed.as_array().is_some_and(|a| a.iter().any(|v| v == x)) {
        return true;
    }
    let Some(h) = x.strip_prefix("https://").or_else(|| {
        if rp == "localhost" {
            x.strip_prefix("http://")
        } else {
            None
        }
    }) else {
        return false;
    };
    let host = if let Some((h, p)) = h.split_once(':') {
        if p.is_empty()
            || !p.bytes().all(|c| c.is_ascii_digit())
            || p.parse::<u16>().ok().filter(|n| *n > 0).is_none()
        {
            return false;
        }
        h
    } else {
        h
    };
    host.len() <= 253
        && host.split('.').all(label)
        && (host == rp || rp != "localhost" && host.ends_with(&format!(".{rp}")))
}
fn fido(alg: &str, e: &Value, p: &Value, d: &[u8], cfg: &Value) -> bool {
    let a = bytes(&e["authenticator_data_hex"]);
    let c = bytes(&e["client_data_hex"]);
    let pk = bytes(&e["pk"]);
    let sig = bytes(&e["sig"]);
    let Some(rp) = p["rp_id"].as_str() else {
        return false;
    };
    if rp.len() > 253 || (!(rp == "localhost" || rp.contains('.'))) || !rp.split('.').all(label) {
        return false;
    }
    if a.len() < 37
        || a.len() > 1024
        || c.len() > 2048
        || a[..32] != Sha256::digest(rp.as_bytes())[..]
        || a[32] & 0x01 == 0
        || a[32] & 0x40 != 0
    {
        return false;
    }
    if cfg["required_presence"] == "uv" && a[32] & 0x04 == 0 {
        return false;
    }
    if a[32] & 0x80 == 0 {
        if a.len() != 37 {
            return false;
        }
    } else {
        let mut cursor = Cursor::new(&a[37..]);
        if !matches!(
            ciborium::de::from_reader_with_recursion_limit::<ciborium::Value, _>(&mut cursor, 16),
            Ok(ciborium::Value::Map(_))
        ) || cursor.position() as usize != a.len() - 37
        {
            return false;
        }
    }
    let Ok(data) = super::jcs::client(&c) else {
        return false;
    };
    if data["type"] != "webauthn.get"
        || data["challenge"] != URL_SAFE_NO_PAD.encode(d)
        || data.get("crossOrigin").is_some_and(|x| x != false)
        || data.get("topOrigin").is_some()
    {
        return false;
    }
    if !data["origin"].as_str().is_some_and(|s| {
        origin(
            s,
            rp,
            cfg.get("allowed_origins")
                .unwrap_or(&cfg["allowed_fido2_origins"]),
        )
    }) {
        return false;
    }
    let mut msg = a;
    msg.extend_from_slice(&Sha256::digest(c));
    if alg == "fido2-es256" {
        es(&pk, &sig, &Sha256::digest(msg))
    } else {
        ed(&pk, &sig, &msg)
    }
}
pub fn signatures(set: &Value, expected: &Value, d: &[u8], cfg: &Value) -> Result<(), String> {
    let fail = || "WIRE_SIGNATURE".to_owned();
    let p = &set["policy"];
    if p != expected {
        return Err(fail());
    }
    let alg = p["alg"].as_str().unwrap_or("bip340");
    let keys = p["pks"].as_array().ok_or_else(fail)?;
    let sigs = set["sigs"].as_array().ok_or_else(fail)?;
    let m = p["m"].as_u64().ok_or_else(fail)? as usize;
    if m == 0
        || keys.len() > 32
        || m > keys.len()
        || m > sigs.len()
        || !keys.windows(2).all(|p| p[0].as_str() < p[1].as_str())
        || !sigs
            .windows(2)
            .all(|p| p[0]["pk"].as_str() < p[1]["pk"].as_str())
    {
        return Err(fail());
    }
    if !keys.iter().all(|v| key(alg, &bytes(v))) {
        return Err("WIRE_KEY".into());
    }
    for e in sigs {
        if !keys.contains(&e["pk"]) {
            return Err(fail());
        }
        let pk = bytes(&e["pk"]);
        let s = bytes(&e["sig"]);
        if e.as_object().map_or(0, |x| x.len()) != if alg.starts_with("fido2-") { 4 } else { 2 } {
            return Err(fail());
        }
        let ok = match alg {
            "bip340" => k256::schnorr::VerifyingKey::from_bytes(&pk)
                .ok()
                .zip(k256::schnorr::Signature::try_from(s.as_slice()).ok())
                .is_some_and(|(k, s)| k.verify_raw(d, &s).is_ok()),
            "p256" => es(&pk, &s, d),
            "ed25519" => ed(&pk, &s, d),
            "ssh-ed25519" => ed(&pk, &s, &ssh(d)),
            "fido2-es256" | "fido2-eddsa" => fido(alg, e, p, d, cfg),
            _ => false,
        };
        if !ok {
            return Err(fail());
        }
    }
    Ok(())
}
