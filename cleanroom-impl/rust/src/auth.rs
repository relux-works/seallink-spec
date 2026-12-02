//! Verification of the embedded signing policy and cryptographic signatures.
//! Domain callers must independently derive and match the authoritative policy.
mod cbor;
mod client_json;

use crate::wire::{decode, h_tag, jcs, sha};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    montgomery::MontgomeryPoint,
    scalar::Scalar,
};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use serde_json::Value;
use sha2::{Digest, Sha512};

type Check = Result<(), &'static str>;
const SIG: &str = "WIRE_SIGNATURE";
const MEMBER: &str = "WIRE_MEMBER";

fn ed_point(bytes: &[u8]) -> Option<EdwardsPoint> {
    let encoded = CompressedEdwardsY(bytes.try_into().ok()?);
    let p = encoded.decompress()?;
    (p.compress() == encoded && !p.is_small_order()).then_some(p)
}
pub fn ed25519(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Some(a) = ed_point(pk) else {
        return false;
    };
    let Ok(sbytes): Result<[u8; 64], _> = sig.try_into() else {
        return false;
    };
    let Some(r) = ed_point(&sbytes[..32]) else {
        return false;
    };
    let mut scalar = [0; 32];
    scalar.copy_from_slice(&sbytes[32..]);
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(scalar)) else {
        return false;
    };
    let hash = Sha512::new()
        .chain_update(&sbytes[..32])
        .chain_update(pk)
        .chain_update(msg)
        .finalize();
    let k = Scalar::from_bytes_mod_order_wide(&hash.into());
    EdwardsPoint::mul_base(&s) == r + k * a
}
pub fn x25519_valid(bytes: &[u8]) -> bool {
    let Ok(u): Result<[u8; 32], _> = bytes.try_into() else {
        return false;
    };
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    u.iter().rev().cmp(p.iter().rev()).is_lt() &&
        // A fixed clamped scalar clears the cofactor of both curve and twist.
        MontgomeryPoint(u).mul_clamped([0;32]).to_bytes() != [0u8;32]
}
pub fn ssh_preimage(msg: &[u8]) -> Vec<u8> {
    let mut bytes = b"SSHSIG".to_vec();
    for field in [
        b"seallink-v1".as_slice(),
        b"",
        b"sha512",
        &Sha512::digest(msg),
    ] {
        bytes.extend((field.len() as u32).to_be_bytes());
        bytes.extend(field);
    }
    bytes
}
pub fn key_valid(alg: &str, pk: &[u8]) -> bool {
    match alg {
        "bip340" => pk.len() == 32 && k256::schnorr::VerifyingKey::from_bytes(pk).is_ok(),
        "p256" | "fido2-es256" => {
            pk.len() == 33 && matches!(pk[0], 2 | 3) && p256::PublicKey::from_sec1_bytes(pk).is_ok()
        }
        "secp256k1" => {
            pk.len() == 33 && matches!(pk[0], 2 | 3) && k256::PublicKey::from_sec1_bytes(pk).is_ok()
        }
        "ed25519" | "ssh-ed25519" | "fido2-eddsa" => ed_point(pk).is_some(),
        "x25519" => x25519_valid(pk),
        "sha256-spki" | "sha256-fingerprint" => pk.len() == 32,
        _ => false,
    }
}
fn bip340(pk: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use k256::elliptic_curve::{
        bigint::U256,
        ops::{LinearCombination, Reduce},
        sec1::ToEncodedPoint,
        PrimeField,
    };
    use k256::{ProjectivePoint, Scalar};
    if pk.len() != 32 || signature.len() != 64 {
        return false;
    }
    let Ok(pubkey) = k256::schnorr::VerifyingKey::from_bytes(pk) else {
        return false;
    };
    let mut scalar = k256::FieldBytes::default();
    scalar.copy_from_slice(&signature[32..]);
    // BIP-340 bounds s by 0 <= s < n, including the field element zero.
    let Some(s) = Option::<Scalar>::from(Scalar::from_repr(scalar)) else {
        return false;
    };
    let mut challenge = Vec::with_capacity(64 + message.len());
    challenge.extend(&signature[..32]);
    challenge.extend(pk);
    challenge.extend(message);
    let e = <Scalar as Reduce<U256>>::reduce_bytes(&h_tag("BIP0340/challenge", &challenge).into());
    let public = ProjectivePoint::from(*pubkey.as_affine());
    let nonce = ProjectivePoint::lincomb(&ProjectivePoint::GENERATOR, &s, &public, &(-e))
        .to_affine()
        .to_encoded_point(true);
    nonce.as_bytes().first() == Some(&2) && nonce.as_bytes().get(1..) == Some(&signature[..32])
}
fn p256_verify(pk: &[u8], prehash: &[u8], sig: &[u8]) -> bool {
    let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(pk) else {
        return false;
    };
    let Ok(signature) = p256::ecdsa::Signature::from_slice(sig) else {
        return false;
    };
    signature.normalize_s().is_none() && key.verify_prehash(prehash, &signature).is_ok()
}
pub(crate) fn valid_rp(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    host.len() <= 253
        && host.contains('.')
        && host
            .rsplit('.')
            .next()
            .is_some_and(|s| s.bytes().any(|b| b.is_ascii_lowercase()))
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn host_port(authority: &str, default: u16) -> Option<(&str, u16)> {
    let (host, port) = match authority.split_once(':') {
        Some((h, p))
            if !p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (h, p.parse::<u16>().ok()?)
        }
        Some(_) => return None,
        None => (authority, default),
    };
    (port > 0 && valid_rp(host)).then_some((host, port))
}
fn origin_ok(origin: &str, rp: &str, allowed: &[&str], hosts: &[&str]) -> bool {
    if !origin.is_empty() && allowed.contains(&origin) {
        return true;
    }
    let (authority, default) = if let Some(s) = origin.strip_prefix("https://") {
        (s, 443)
    } else if let Some(s) = origin.strip_prefix("http://").filter(|_| rp == "localhost") {
        (s, 80)
    } else {
        return false;
    };
    let Some((host, port)) = host_port(authority, default) else {
        return false;
    };
    if host != rp
        && (rp == "localhost"
            || !host
                .strip_suffix(rp)
                .is_some_and(|prefix| prefix.ends_with('.')))
    {
        return false;
    }
    hosts.is_empty()
        || hosts
            .iter()
            .any(|expected| host_port(expected, default) == Some((host, port)))
}

struct FidoContext<'a> {
    allowed_origins: &'a [&'a str],
    expected_hosts: &'a [&'a str],
    require_uv: bool,
}
fn assertion_message(
    entry: &Value,
    rp: &str,
    digest: &[u8],
    context: &FidoContext,
) -> Option<Vec<u8>> {
    let mut data = decode(entry["authenticator_data_hex"].as_str()?).ok()?;
    let client = decode(entry["client_data_hex"].as_str()?).ok()?;
    let flags = *data.get(32)?;
    if data.len() < 37
        || data[..32] != sha(rp.as_bytes())
        || flags & 1 == 0
        || flags & 0x40 != 0
        || context.require_uv && flags & 4 == 0
    {
        return None;
    }
    if flags & 0x80 == 0 && data.len() != 37
        || flags & 0x80 != 0 && !cbor::extension_map(&data[37..])
    {
        return None;
    }
    let doc = client_json::parse(&client)?;
    if doc["type"] != "webauthn.get"
        || doc["challenge"] != URL_SAFE_NO_PAD.encode(digest)
        || doc.get("crossOrigin").is_some_and(|v| v != false)
        || doc.get("topOrigin").is_some()
        || !origin_ok(
            doc["origin"].as_str()?,
            rp,
            context.allowed_origins,
            context.expected_hosts,
        )
    {
        return None;
    }
    data.extend(sha(&client));
    Some(data)
}
fn verify_set(set: &Value, msg: &[u8], allow_device: bool, context: &FidoContext) -> Check {
    let policy = &set["policy"];
    let alg = policy
        .get("alg")
        .map(|v| v.as_str().ok_or(MEMBER))
        .transpose()?
        .unwrap_or("bip340");
    if policy.get("alg").is_some() && (!allow_device || alg == "bip340") {
        return Err(MEMBER);
    }
    let m = policy["m"].as_u64().ok_or(MEMBER)?;
    let pks = policy["pks"].as_array().ok_or(MEMBER)?;
    let signatures = set["sigs"].as_array().ok_or(MEMBER)?;
    let fido = matches!(alg, "fido2-es256" | "fido2-eddsa");
    let rp = policy["rp_id"].as_str().unwrap_or("");
    if fido && !valid_rp(rp) || !fido && policy.get("rp_id").is_some() {
        return Err(MEMBER);
    }
    let mut keys = Vec::new();
    for key in pks {
        let k = key.as_str().ok_or(MEMBER)?;
        if !key_valid(alg, &decode(k).map_err(|_| "WIRE_KEY")?) {
            return Err("WIRE_KEY");
        }
        keys.push(k);
    }
    if m == 0
        || m > keys.len() as u64
        || keys.len() > 32
        || signatures.len() < m as usize
        || keys.windows(2).any(|p| p[0] >= p[1])
    {
        return Err(SIG);
    }
    let mut prev = None;
    for entry in signatures {
        let object = entry.as_object().ok_or(MEMBER)?;
        if object.len() != if fido { 4 } else { 2 } {
            return Err(MEMBER);
        }
        let k = entry["pk"].as_str().ok_or(MEMBER)?;
        if keys.binary_search(&k).is_err() || prev.is_some_and(|p| p >= k) {
            return Err(SIG);
        }
        prev = Some(k);
        let pk = decode(k).map_err(|_| "WIRE_KEY")?;
        let sig = decode(entry["sig"].as_str().ok_or(MEMBER)?).map_err(|_| SIG)?;
        let valid = match alg {
            "bip340" => bip340(&pk, msg, &sig),
            "p256" => p256_verify(&pk, msg, &sig),
            "ed25519" => ed25519(&pk, msg, &sig),
            "ssh-ed25519" => ed25519(&pk, &ssh_preimage(msg), &sig),
            "fido2-es256" | "fido2-eddsa" => {
                let data = assertion_message(entry, rp, msg, context).ok_or(SIG)?;
                if alg == "fido2-es256" {
                    p256_verify(&pk, &sha(&data), &sig)
                } else {
                    ed25519(&pk, &data, &sig)
                }
            }
            _ => return Err(MEMBER),
        };
        if !valid {
            return Err(SIG);
        }
    }
    Ok(())
}

pub fn signature_set_with(
    env: &Value,
    allowed_origins: &[&str],
    expected_hosts: &[&str],
    require_uv: bool,
) -> Check {
    let context = FidoContext {
        allowed_origins,
        expected_hosts,
        require_uv,
    };
    let Some(p) = env.get("payload") else {
        return Ok(());
    };
    let kind = p["type"].as_str().ok_or("WIRE_TYPE")?;
    let digest = h_tag(kind, &jcs(p));
    if let Some(approvals) = env.get("guardian_approvals") {
        if env.get("signatures").is_some() || p.get("guardian_context").is_none() {
            return Err(MEMBER);
        }
        let mut prev = 0;
        let entries = approvals.as_array().ok_or(MEMBER)?;
        if !(1..=32).contains(&entries.len()) {
            return Err(MEMBER);
        }
        for entry in entries {
            let slot = entry["slot"].as_u64().ok_or(MEMBER)?;
            if slot <= prev || slot > 32 {
                return Err(SIG);
            }
            prev = slot;
            let mut body = digest.to_vec();
            body.extend((slot as u32).to_be_bytes());
            body.extend(entry["guardian_name"].as_str().ok_or(MEMBER)?.as_bytes());
            verify_set(
                &entry["signatures"],
                &h_tag("seallink-guardian-approval/1", &body),
                false,
                &context,
            )?;
        }
        return Ok(());
    }
    let set = env.get("signatures").ok_or(MEMBER)?;
    let device = matches!(
        kind,
        "seallink-owner-command/1"
            | "seallink-statement/1"
            | "seallink-auth-challenge/1"
            | "seallink-auth-upgrade/1"
            | "seallink-invocation/1"
            | "seallink-session-open/1"
    );
    verify_set(set, &digest, device, &context)?;
    if matches!(
        kind,
        "seallink-auth-challenge/1" | "seallink-auth-upgrade/1"
    ) && set["policy"]["alg"]
        .as_str()
        .is_some_and(|a| a.starts_with("fido2-"))
        && p["rp_id"] != set["policy"]["rp_id"]
    {
        return Err(SIG);
    }
    Ok(())
}
pub fn signature_set(env: &Value) -> Check {
    signature_set_with(env, &[], &[], false)
}

mod domain;
pub use domain::{run, run_with_journal};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_host_port_and_localhost() {
        assert!(origin_ok(
            "https://example.org:443",
            "example.org",
            &[],
            &["example.org"]
        ));
        assert!(!origin_ok(
            "https://example.org:8443",
            "example.org",
            &[],
            &["example.org"]
        ));
        assert!(!origin_ok("https://evil.localhost", "localhost", &[], &[]));
        assert!(origin_ok(
            "http://localhost:8080",
            "localhost",
            &[],
            &["localhost:8080"]
        ));
    }
    #[test]
    fn client_json_keeps_valid_fraction_and_rejects_duplicate_nested_keys() {
        assert!(client_json::parse(br#"{"test":[-2.5e1]}"#).is_some());
        assert!(client_json::parse(br#"{"test":[{"x":1,"x":2}]}"#).is_none());
        assert!(client_json::parse(br#"{"test":"\uFFFF"}"#).is_none());
        assert!(client_json::parse(br#"{"test":1e9999}"#).is_none());
    }
}

/// Enforce local relying-party configuration after the caller binds the signature
/// policy to the recipient or enrolled key. Entry ceilings remain a domain check.
pub fn check_presence(env: &Value, cfg: &Value, required: &str) -> Result<(), String> {
    let p = &env["signatures"]["policy"];
    let alg = p["alg"].as_str().unwrap_or("bip340");
    if !matches!(alg, "fido2-es256" | "fido2-eddsa") {
        return if matches!(required, "none" | "declared") {
            Ok(())
        } else {
            Err(SIG.into())
        };
    }
    if !matches!(required, "none" | "declared" | "up" | "uv") {
        return Err(SIG.into());
    }
    let relying_party = cfg["expected_rp_id"].as_str().ok_or(SIG)?;
    if p["rp_id"] != relying_party {
        return Err(SIG.into());
    }
    fn list<'a>(cfg: &'a Value, key: &str) -> Result<Vec<&'a str>, String> {
        match cfg.get(key) {
            Some(v) => v
                .as_array()
                .and_then(|a| a.iter().map(Value::as_str).collect())
                .ok_or_else(|| SIG.to_owned()),
            None => Ok(Vec::new()),
        }
    }
    let mut hosts = list(cfg, "expected_hosts")?;
    if hosts.is_empty() {
        hosts.push(relying_party);
    }
    let origins = list(cfg, "allowed_fido2_origins")?;
    signature_set_with(env, &origins, &hosts, required == "uv").map_err(str::to_owned)
}
