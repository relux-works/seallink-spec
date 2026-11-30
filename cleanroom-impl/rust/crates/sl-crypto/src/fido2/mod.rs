//! Optional module `webauthn-fido2` (SPEC-01 §4.1 "Optional Module `webauthn-fido2` Normative
//! Verification Rules"): `fido2-es256` / `fido2-eddsa` assertion verification.
//!
//! Every failure is `WIRE_SIGNATURE`; the Step 9a `ACTION_UNSUPPORTED` gate is applied by callers
//! ([`crate::verify()`] / [`crate::sigset`]) before any of this runs.

pub mod cbor;
pub mod ijson;
pub mod origin;

use crate::alg::{Alg, Presence};
use crate::code::{CResult, Code};
use crate::hash::sha256;
use crate::schemes::{verify_ed25519_strict, verify_p256_prehash};

/// authenticatorData flag `UP` (user present).
pub const FLAG_UP: u8 = 0x01;
/// authenticatorData flag `UV` (user verified).
pub const FLAG_UV: u8 = 0x04;
/// authenticatorData flag `BE` (backup eligible).
pub const FLAG_BE: u8 = 0x08;
/// authenticatorData flag `BS` (backup state).
pub const FLAG_BS: u8 = 0x10;
/// authenticatorData flag `AT` (attested credential data; forbidden on assertions).
pub const FLAG_AT: u8 = 0x40;
/// authenticatorData flag `ED` (extension data present).
pub const FLAG_ED: u8 = 0x80;

/// Verifier-side FIDO2 policy inputs (from authoritative state / verifier configuration).
#[derive(Debug, Clone, Default)]
pub struct Fido2Policy {
    /// Required presence from the authoritative entry (`Up`/`Uv`; `None`/`Declared` still require `UP = 1`).
    pub required_presence: Presence,
    /// Explicit native-client origin allowlist (`allowed_fido2_origins`, empty by default).
    pub allowed_origins: Vec<String>,
    /// Optional device-bound policy: refuse synced credentials (`BS == 1`). Off by default (MAY).
    pub require_bs_zero: bool,
}

/// What a verified assertion asserted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssertionInfo {
    /// authenticatorData flags byte.
    pub flags: u8,
    /// `signCount` (big-endian `authenticator_data[33..37]`), for optional monotonic tracking.
    pub sign_count: u32,
    /// Presence actually asserted (`Up`, or `Uv` when `UV = 1`).
    pub presence: Presence,
}

/// `base64url_nopad(digest)`: the exact 43-char `clientData.challenge` for a signing digest.
pub fn challenge_for(digest: &[u8; 32]) -> String {
    sl_core::base64url_nopad(digest)
}

/// Check `authenticatorData` layout and flags (FIDO2 rule 2) for `rp_id` and the required presence.
pub fn check_authenticator_data(auth: &[u8], rp_id: &str, pol: &Fido2Policy) -> CResult<AssertionInfo> {
    if auth.len() < 37 {
        return Err(Code::WireSignature);
    }
    if auth[..32] != sha256(rp_id.as_bytes()) {
        return Err(Code::WireSignature);
    }
    let flags = auth[32];
    // SPEC-GAP SLCRYPTO-G5: RFU bits 0x02 / 0x20 and BE/BS consistency are not checked.
    if flags & FLAG_UP == 0 {
        return Err(Code::WireSignature);
    }
    let presence = if flags & FLAG_UV != 0 { Presence::Uv } else { Presence::Up };
    // SPEC-GAP SLCRYPTO-G5: without authoritative presence only UP is required.
    if pol.required_presence == Presence::Uv && flags & FLAG_UV == 0 {
        return Err(Code::WireSignature);
    }
    if flags & FLAG_AT != 0 {
        return Err(Code::WireSignature);
    }
    if flags & FLAG_ED == 0 {
        if auth.len() != 37 {
            return Err(Code::WireSignature);
        }
    } else if !cbor::is_single_wellformed_map(&auth[37..]) {
        return Err(Code::WireSignature);
    }
    if pol.require_bs_zero && flags & FLAG_BS != 0 {
        return Err(Code::WireSignature);
    }
    let sign_count = u32::from_be_bytes(auth[33..37].try_into().unwrap());
    Ok(AssertionInfo { flags, sign_count, presence })
}

/// Check `clientDataJSON` (FIDO2 rule 3): strict I-JSON, `type`, `challenge`, `crossOrigin`, `topOrigin`, `origin`.
pub fn check_client_data(client_data_json: &[u8], digest: &[u8; 32], rp_id: &str, allowed_origins: &[String]) -> CResult<()> {
    let v = ijson::parse_object(client_data_json).ok_or(Code::WireSignature)?;
    let str_member = |k: &str| match v.get(k) {
        Some(ijson::JVal::Str(s)) => Some(s.as_str()),
        _ => None,
    };
    if str_member("type") != Some("webauthn.get") {
        return Err(Code::WireSignature);
    }
    if str_member("challenge") != Some(challenge_for(digest).as_str()) {
        return Err(Code::WireSignature);
    }
    match v.get("crossOrigin") {
        None | Some(ijson::JVal::Bool(false)) => {}
        // SPEC-GAP SLCRYPTO-G4: a present non-boolean crossOrigin is refused ("if present, MUST be false").
        _ => return Err(Code::WireSignature),
    }
    if v.get("topOrigin").is_some() {
        return Err(Code::WireSignature);
    }
    let origin = str_member("origin").ok_or(Code::WireSignature)?;
    if !origin::origin_matches(origin, rp_id, allowed_origins) {
        return Err(Code::WireSignature);
    }
    Ok(())
}

/// Full `fido2-es256` / `fido2-eddsa` assertion verification of `sig` by `pk` over the SealLink `digest`.
///
/// `fido2-es256` verifies low-S P-256 over `SHA256(authData || SHA256(clientDataJSON))`;
/// `fido2-eddsa` verifies strict Ed25519 over `authData || SHA256(clientDataJSON)`.
/// An invalid `pk` yields `WIRE_KEY`; every other failure `WIRE_SIGNATURE`.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    alg: Alg,
    pk: &[u8],
    digest: &[u8; 32],
    sig: &[u8; 64],
    authenticator_data: &[u8],
    client_data_json: &[u8],
    rp_id: &str,
    pol: &Fido2Policy,
) -> CResult<AssertionInfo> {
    if !alg.is_fido2() {
        return Err(Code::WireSignature);
    }
    if pk.len() != alg.key_kind().byte_len() {
        return Err(Code::WireMember);
    }
    crate::keys::validate_key_bytes(alg.key_kind(), pk)?;
    // SPEC-GAP SLCRYPTO-G8: FIDO2 rule 1 -> WIRE_SIGNATURE for an rp_id from authoritative state.
    if !origin::is_valid_rp_id(rp_id) {
        return Err(Code::WireSignature);
    }
    let info = check_authenticator_data(authenticator_data, rp_id, pol)?;
    check_client_data(client_data_json, digest, rp_id, &pol.allowed_origins)?;
    let mut signed = Vec::with_capacity(authenticator_data.len() + 32);
    signed.extend_from_slice(authenticator_data);
    signed.extend_from_slice(&sha256(client_data_json));
    match alg {
        Alg::Fido2Es256 => verify_p256_prehash(pk.try_into().unwrap(), &sha256(&signed), sig)?,
        Alg::Fido2Eddsa => verify_ed25519_strict(pk.try_into().unwrap(), &signed, sig)?,
        _ => unreachable!(),
    }
    Ok(info)
}
