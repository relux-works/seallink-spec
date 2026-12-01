use super::{cbor, jcs, json::ijson, sha, tagged, unhex};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use serde_json::Value;
use sha2::{Digest, Sha512};

fn point(bytes: &[u8]) -> Option<EdwardsPoint> {
    let repr = CompressedEdwardsY(bytes.try_into().ok()?);
    let p = repr.decompress()?;
    (p.compress() == repr && !p.is_small_order()).then_some(p)
}

pub(super) fn ed25519(pk: &[u8], sig: &[u8], m: &[u8]) -> bool {
    let Some(a) = point(pk) else { return false };
    if sig.len() != 64 {
        return false;
    }
    let Some(r) = point(&sig[..32]) else {
        return false;
    };
    let Some(s) =
        Option::<Scalar>::from(Scalar::from_canonical_bytes(sig[32..].try_into().unwrap()))
    else {
        return false;
    };
    let h = Sha512::new()
        .chain_update(&sig[..32])
        .chain_update(pk)
        .chain_update(m)
        .finalize();
    let k = Scalar::from_bytes_mod_order_wide(&h.into());
    EdwardsPoint::mul_base(&s) == r + k * a
}

pub fn key_valid(alg: &str, key: &str) -> bool {
    let Some(b) = unhex(key) else { return false };
    match alg {
        "bip340" => k256::schnorr::VerifyingKey::from_bytes(&b).is_ok(),
        "p256" | "fido2-es256" => b.len() == 33 && p256::PublicKey::from_sec1_bytes(&b).is_ok(),
        "ed25519" | "ssh-ed25519" | "fido2-eddsa" => point(&b).is_some(),
        "secp256k1" | "compressed_66hex" => {
            b.len() == 33 && k256::PublicKey::from_sec1_bytes(&b).is_ok()
        }
        "x25519" => {
            let Ok(arr) = <[u8; 32]>::try_from(b.as_slice()) else {
                return false;
            };
            let mut p = [0xff; 32];
            p[0] = 0xed;
            p[31] = 0x7f;
            arr.iter().rev().cmp(p.iter().rev()).is_lt()
                && curve25519_dalek::montgomery::MontgomeryPoint(arr)
                    .mul_clamped([0; 32])
                    .as_bytes()
                    != &[0; 32]
        }
        "sha256-spki" | "sha256-fingerprint" => b.len() == 32,
        _ => false,
    }
}

pub(super) fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}
pub(super) fn ssh_preimage(digest: &[u8]) -> Vec<u8> {
    let mut m = b"SSHSIG".to_vec();
    for part in [
        b"seallink-v1".as_slice(),
        b"",
        b"sha512",
        &Sha512::digest(digest),
    ] {
        ssh_string(&mut m, part)
    }
    m
}
fn p256_verify(pk: &[u8], sig: &[u8], m: &[u8]) -> bool {
    let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(pk) else {
        return false;
    };
    let Ok(sig) = p256::ecdsa::Signature::from_slice(sig) else {
        return false;
    };
    sig.normalize_s().is_none() && key.verify_prehash(m, &sig).is_ok()
}

fn dns(name: &str) -> bool {
    if name == "localhost" {
        return true;
    }
    let Some((_, tld)) = name.rsplit_once('.') else {
        return false;
    };
    name.len() <= 253
        && matches!(url::Host::parse(name),Ok(url::Host::Domain(host)) if host==name)
        && tld.bytes().any(|b| b.is_ascii_lowercase())
        && name.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn web_origin(origin: &str, rp: &str, hosts: &[String]) -> bool {
    let hostport = if let Some(x) = origin.strip_prefix("https://") {
        x
    } else if rp == "localhost" {
        if let Some(x) = origin.strip_prefix("http://") {
            x
        } else {
            return false;
        }
    } else {
        return false;
    };
    let host = if let Some((h, p)) = hostport.split_once(':') {
        if p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err()
        {
            return false;
        }
        h
    } else {
        hostport
    };
    dns(host)
        && (host == rp
            || (rp != "localhost" && host.strip_suffix(rp).is_some_and(|s| s.ends_with('.'))))
        && (hosts.is_empty() || hosts.iter().any(|x| x == host))
}

pub(super) struct Context<'a> {
    pub(super) rp: Option<&'a str>,
    pub(super) local: bool,
    pub(super) hosts: &'a [String],
    pub(super) allowed: &'a [String],
    pub(super) presence: Option<&'a str>,
}

fn fido_message(entry: &Value, policy: &Value, digest: &[u8], ctx: &Context) -> Option<Vec<u8>> {
    let rp = policy["rp_id"].as_str()?;
    if !dns(rp) || (ctx.local && ctx.rp != Some(rp)) {
        return None;
    }
    let auth = unhex(entry["authenticator_data_hex"].as_str()?)?;
    let client = unhex(entry["client_data_hex"].as_str()?)?;
    if auth.len() < 37 || auth[..32] != sha(rp.as_bytes()) {
        return None;
    }
    let flags = auth[32];
    if flags & 1 == 0 || flags & 0x40 != 0 || (ctx.presence == Some("uv") && flags & 4 == 0) {
        return None;
    }
    let tail = &auth[37..];
    if (flags & 128 == 0 && !tail.is_empty()) || (flags & 128 != 0 && !cbor::valid_map(tail)) {
        return None;
    }
    let cd = ijson(&client)?;
    if cd["type"] != "webauthn.get"
        || cd["challenge"] != URL_SAFE_NO_PAD.encode(digest)
        || cd.get("crossOrigin").is_some_and(|x| x != false)
        || cd.get("topOrigin").is_some()
    {
        return None;
    }
    let origin = cd["origin"].as_str()?;
    if origin.is_empty()
        || (!ctx.allowed.iter().any(|o| o == origin) && !web_origin(origin, rp, ctx.hosts))
    {
        return None;
    }
    let mut bytes = auth;
    bytes.extend_from_slice(&sha(&client));
    Some(bytes)
}

pub(super) fn signatures(
    set: &Value,
    digest: &[u8],
    device: bool,
    ctx: &Context,
) -> Result<(), &'static str> {
    let policy = &set["policy"];
    let alg = policy["alg"].as_str().unwrap_or("bip340");
    if policy.get("alg").is_some()
        && (!device
            || !matches!(
                alg,
                "ed25519" | "ssh-ed25519" | "fido2-eddsa" | "p256" | "fido2-es256"
            ))
    {
        return Err("WIRE_MEMBER");
    }
    let pks = policy["pks"].as_array().ok_or("WIRE_MEMBER")?;
    let keys = pks
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or("WIRE_MEMBER")?;
    for pk in &keys {
        if !key_valid(alg, pk) {
            return Err("WIRE_KEY");
        }
    }
    let m = policy["m"].as_u64().ok_or("WIRE_MEMBER")?;
    if m == 0 || m as usize > keys.len() || keys.len() > 32 || keys.windows(2).any(|p| p[0] >= p[1])
    {
        return Err("WIRE_SIGNATURE");
    }
    let sigs = set["sigs"].as_array().ok_or("WIRE_MEMBER")?;
    if sigs.len() < m as usize {
        return Err("WIRE_SIGNATURE");
    }
    let mut previous = None;
    for entry in sigs {
        let pk = entry["pk"].as_str().ok_or("WIRE_MEMBER")?;
        if previous.is_some_and(|p| p >= pk) || keys.binary_search(&pk).is_err() {
            return Err("WIRE_SIGNATURE");
        }
        previous = Some(pk);
        let pk = unhex(pk).ok_or("WIRE_KEY")?;
        let sig = unhex(entry["sig"].as_str().ok_or("WIRE_MEMBER")?).ok_or("WIRE_MEMBER")?;
        let valid = match alg {
            "bip340" => k256::schnorr::VerifyingKey::from_bytes(&pk)
                .ok()
                .zip(k256::schnorr::Signature::try_from(sig.as_slice()).ok())
                .is_some_and(|(key, s)| key.verify_raw(digest, &s).is_ok()),
            "ed25519" => ed25519(&pk, &sig, digest),
            "ssh-ed25519" => ed25519(&pk, &sig, &ssh_preimage(digest)),
            "p256" => p256_verify(&pk, &sig, digest),
            "fido2-es256" | "fido2-eddsa" => {
                fido_message(entry, policy, digest, ctx).is_some_and(|m| {
                    if alg == "fido2-es256" {
                        p256_verify(&pk, &sig, &sha(&m))
                    } else {
                        ed25519(&pk, &sig, &m)
                    }
                })
            }
            _ => false,
        };
        if !valid {
            return Err("WIRE_SIGNATURE");
        }
    }
    Ok(())
}

/// Checks cryptographic self-consistency. Domain callers additionally bind the
/// policy to authoritative state (SPEC-01 §4.2 rule 4).
pub fn verify_envelope(
    env: &Value,
    rp: Option<&str>,
    origins: &[String],
    presence: Option<&str>,
) -> Result<(), &'static str> {
    verify_envelope_hosts(env, rp, &[], origins, presence)
}

pub fn verify_envelope_hosts(
    env: &Value,
    rp: Option<&str>,
    hosts: &[String],
    origins: &[String],
    presence: Option<&str>,
) -> Result<(), &'static str> {
    let fallback = rp.into_iter().map(str::to_owned).collect::<Vec<_>>();
    let hosts = if hosts.is_empty() { &fallback } else { hosts };
    envelope(
        env,
        &Context {
            rp,
            local: true,
            hosts,
            allowed: origins,
            presence,
        },
    )
}

pub(super) fn envelope(env: &Value, ctx: &Context) -> Result<(), &'static str> {
    let p = &env["payload"];
    let t = p["type"].as_str().ok_or("WIRE_TYPE")?;
    let digest = tagged(t, &jcs(p));
    if let Some(approvals) = env.get("guardian_approvals") {
        if env.get("signatures").is_some() {
            return Err("WIRE_MEMBER");
        }
        let mut last = 0;
        for a in approvals.as_array().ok_or("WIRE_MEMBER")? {
            let slot = a["slot"]
                .as_u64()
                .filter(|s| *s <= 32)
                .ok_or("WIRE_MEMBER")?;
            if slot <= last {
                return Err("WIRE_SIGNATURE");
            }
            last = slot;
            let mut msg = digest.to_vec();
            msg.extend_from_slice(&(slot as u32).to_be_bytes());
            msg.extend_from_slice(a["guardian_name"].as_str().ok_or("WIRE_MEMBER")?.as_bytes());
            signatures(
                &a["signatures"],
                &tagged("seallink-guardian-approval/1", &msg),
                false,
                ctx,
            )?;
        }
        Ok(())
    } else {
        let set = &env["signatures"];
        let pol = &set["policy"];
        if matches!(t, "seallink-auth-upgrade/1" | "seallink-auth-challenge/1")
            && pol["alg"].as_str().is_some_and(|s| s.starts_with("fido2-"))
            && p["rp_id"] != pol["rp_id"]
        {
            return Err("WIRE_SIGNATURE");
        }
        let device = matches!(
            t,
            "seallink-owner-command/1"
                | "seallink-statement/1"
                | "seallink-auth-challenge/1"
                | "seallink-auth-upgrade/1"
                | "seallink-invocation/1"
                | "seallink-session-open/1"
        );
        signatures(set, &digest, device, ctx)
    }
}
