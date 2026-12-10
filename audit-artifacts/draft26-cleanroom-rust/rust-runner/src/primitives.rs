use base64::Engine;
use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

mod direct;
mod trees;
mod webauthn;
pub use direct::direct;
pub(crate) use webauthn::native_origins;
pub use webauthn::valid_rp;

pub fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
pub fn tagged(tag: &str, bytes: &[u8]) -> [u8; 32] {
    let t = sha(tag.as_bytes());
    Sha256::new()
        .chain_update(t)
        .chain_update(t)
        .chain_update(bytes)
        .finalize()
        .into()
}
pub fn jcs(v: &Value) -> Vec<u8> {
    fn emit(v: &Value, buf: &mut Vec<u8>) {
        match v {
            Value::Object(map) => {
                buf.push(b'{');
                let mut keys: Vec<_> = map.keys().collect();
                keys.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        buf.push(b',')
                    }
                    serde_json::to_writer(&mut *buf, k).unwrap();
                    buf.push(b':');
                    emit(&map[k], buf);
                }
                buf.push(b'}');
            }
            Value::Array(items) => {
                buf.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        buf.push(b',')
                    }
                    emit(item, buf)
                }
                buf.push(b']');
            }
            _ => serde_json::to_writer(buf, v).unwrap(),
        }
    }
    let mut bytes = Vec::new();
    emit(v, &mut bytes);
    bytes
}
pub fn object_id(payload: &Value) -> String {
    hex::encode(sha(&jcs(payload)))
}
pub fn signing_digest(payload: &Value) -> [u8; 32] {
    tagged(payload["type"].as_str().unwrap_or(""), &jcs(payload))
}
fn decode(s: &str) -> Option<Vec<u8>> {
    if s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        hex::decode(s).ok()
    } else {
        None
    }
}
fn bytes(v: &Value) -> Option<Vec<u8>> {
    decode(v.as_str()?)
}
fn edpoint(key: &[u8]) -> Option<EdwardsPoint> {
    let comp = CompressedEdwardsY(key.try_into().ok()?);
    let p = comp.decompress()?;
    (p.compress() == comp && !p.is_small_order() && p.is_torsion_free()).then_some(p)
}
pub fn valid_key(alg: &str, pk: &str) -> bool {
    let Some(key) = decode(pk) else { return false };
    match alg {
        "bip340" => key.len() == 32 && k256::schnorr::VerifyingKey::from_bytes(&key).is_ok(),
        "secp256k1" | "compressed_secp256k1" => {
            key.len() == 33 && k256::PublicKey::from_sec1_bytes(&key).is_ok()
        }
        "p256" | "fido2-es256" => {
            key.len() == 33 && p256::ecdsa::VerifyingKey::from_sec1_bytes(&key).is_ok()
        }
        "ed25519" | "ssh-ed25519" | "fido2-eddsa" => edpoint(&key).is_some(),
        "x25519" => {
            let Ok(a): Result<[u8; 32], _> = key.try_into() else {
                return false;
            };
            let mut modulus = [255u8; 32];
            modulus[0] = 237;
            modulus[31] = 127;
            a.iter().rev().cmp(modulus.iter().rev()).is_lt()
                && curve25519_dalek::montgomery::MontgomeryPoint(a)
                    .mul_clamped([0x22; 32])
                    .to_bytes()
                    != [0; 32]
        }
        "sha256-spki" | "sha256-fingerprint" => key.len() == 32,
        _ => false,
    }
}
fn ed_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Some(a) = edpoint(pk) else { return false };
    if sig.len() != 64 {
        return false;
    }
    let Some(r) = edpoint(&sig[..32]) else {
        return false;
    };
    let Some(s) =
        Option::<Scalar>::from(Scalar::from_canonical_bytes(sig[32..].try_into().unwrap()))
    else {
        return false;
    };
    let wide: [u8; 64] = Sha512::new()
        .chain_update(&sig[..32])
        .chain_update(pk)
        .chain_update(msg)
        .finalize()
        .into();
    let k = Scalar::from_bytes_mod_order_wide(&wide);
    s * ED25519_BASEPOINT_POINT == r + k * a
}
fn ssh_string(data: &[u8]) -> Vec<u8> {
    [&(data.len() as u32).to_be_bytes()[..], data].concat()
}
fn ssh_preimage(msg: &[u8]) -> Vec<u8> {
    [
        b"SSHSIG".to_vec(),
        ssh_string(b"seallink-v1"),
        ssh_string(&[]),
        ssh_string(b"sha512"),
        ssh_string(&Sha512::digest(msg)),
    ]
    .concat()
}
fn p256_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if key.len() != 33 {
        return false;
    }
    let (Ok(key), Ok(sig)) = (
        p256::ecdsa::VerifyingKey::from_sec1_bytes(key),
        p256::ecdsa::Signature::from_slice(sig),
    ) else {
        return false;
    };
    sig.normalize_s().is_none() && key.verify_prehash(msg, &sig).is_ok()
}
pub(crate) fn distinct_policy_points(alg: &str, keys: &[Value]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    keys.iter().all(|key| {
        let Some(mut point) = bytes(key) else {
            return false;
        };
        let identity = match alg {
            "p256" | "fido2-es256" if point.len() == 33 => &point[1..],
            "ed25519" | "ssh-ed25519" | "fido2-eddsa" if point.len() == 32 => {
                point[31] &= 0x7f;
                &point[..]
            }
            _ => &point[..],
        };
        seen.insert(identity.to_vec())
    })
}

pub fn check_set(set: &Value, digest: &[u8], ctx: &Value) -> bool {
    let policy = &set["policy"];
    let (Some(pks), Some(m), Some(sigs)) = (
        policy["pks"].as_array(),
        policy["m"].as_u64(),
        set["sigs"].as_array(),
    ) else {
        return false;
    };
    let alg = policy["alg"].as_str().unwrap_or("bip340");
    if m == 0
        || pks.len() > 32
        || m as usize > pks.len()
        || !distinct_policy_points(alg, pks)
        || sigs.len() < m as usize
        || !pks
            .iter()
            .all(|v| v.as_str().is_some_and(|pk| valid_key(alg, pk)))
        || !pks.windows(2).all(|w| w[0].as_str() < w[1].as_str())
        || !sigs
            .windows(2)
            .all(|w| w[0]["pk"].as_str() < w[1]["pk"].as_str())
    {
        return false;
    }
    sigs.iter().all(|entry| {
        if !pks.contains(&entry["pk"]) {
            return false;
        }
        let (Some(pk), Some(sig)) = (bytes(&entry["pk"]), bytes(&entry["sig"])) else {
            return false;
        };
        match alg {
            "bip340" => {
                let (Ok(key), Ok(signature)) = (
                    k256::schnorr::VerifyingKey::from_bytes(&pk),
                    k256::schnorr::Signature::try_from(sig.as_slice()),
                ) else {
                    return false;
                };
                key.verify_raw(digest, &signature).is_ok()
            }
            "p256" => p256_verify(&pk, digest, &sig),
            "ed25519" => ed_verify(&pk, digest, &sig),
            "ssh-ed25519" => ed_verify(&pk, &ssh_preimage(digest), &sig),
            "fido2-es256" | "fido2-eddsa" => {
                let Some(msg) = webauthn::signed_message(policy, entry, digest, ctx) else {
                    return false;
                };
                if alg == "fido2-es256" {
                    p256_verify(&pk, &sha(&msg), &sig)
                } else {
                    ed_verify(&pk, &msg, &sig)
                }
            }
            _ => false,
        }
    })
}
