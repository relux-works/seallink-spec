//! Unified single-signature verification over a SealLink signing digest.

use crate::alg::{Alg, Presence};
use crate::code::{CResult, Code};
use crate::fido2::{self, AssertionInfo, Fido2Policy};
use crate::hexs;
use crate::keys::validate_key_bytes;
use crate::schemes::{verify_bip340, verify_ed25519_strict, verify_p256_prehash, verify_ssh_ed25519};

/// Per-signature FIDO2 evidence (`authenticator_data_hex` / `client_data_hex`, decoded).
#[derive(Debug, Clone, Copy)]
pub struct Fido2Evidence<'a> {
    /// Raw authenticatorData bytes.
    pub authenticator_data: &'a [u8],
    /// Raw clientDataJSON bytes.
    pub client_data_json: &'a [u8],
}

/// Verification options for [`verify`].
#[derive(Debug, Clone, Default)]
pub struct VerifyOpts {
    /// `"webauthn-fido2"` is in `enabled_modules` (default `false`: core-only).
    pub fido2_enabled: bool,
    /// `rp_id` for `fido2-*` (from the authoritative policy / key spec).
    pub rp_id: Option<String>,
    /// FIDO2 presence / origin policy; `required_presence >= Up` on a non-FIDO2 algorithm is unsatisfiable.
    pub fido2: Fido2Policy,
}

/// Verify one signature `sig` by `pk` over the SealLink signing `digest` under `alg`.
///
/// Order: Step 9a gate (`ACTION_UNSUPPORTED`) -> encoding (`WIRE_MEMBER`) -> key (`WIRE_KEY`) ->
/// signature / presence / FIDO2 checks (`WIRE_SIGNATURE`). Returns the FIDO2 assertion info, if any.
pub fn verify(alg: Alg, pk: &[u8], digest: &[u8; 32], sig: &[u8; 64], evidence: Option<Fido2Evidence<'_>>, opts: &VerifyOpts) -> CResult<Option<AssertionInfo>> {
    if alg.is_fido2() && !opts.fido2_enabled {
        return Err(Code::ActionUnsupported);
    }
    if pk.len() != alg.key_kind().byte_len() {
        return Err(Code::WireMember);
    }
    if alg.is_fido2() != evidence.is_some() || alg.is_fido2() != opts.rp_id.is_some() {
        return Err(Code::WireMember);
    }
    validate_key_bytes(alg.key_kind(), pk)?;
    match alg {
        Alg::Bip340 | Alg::P256 | Alg::Ed25519 | Alg::SshEd25519 => {
            // Non-FIDO2 keys cannot cryptographically assert UP/UV.
            if opts.fido2.required_presence >= Presence::Up {
                return Err(Code::WireSignature);
            }
        }
        _ => {}
    }
    match alg {
        Alg::Bip340 => verify_bip340(pk.try_into().unwrap(), digest, sig).map(|_| None),
        Alg::P256 => verify_p256_prehash(pk.try_into().unwrap(), digest, sig).map(|_| None),
        Alg::Ed25519 => verify_ed25519_strict(pk.try_into().unwrap(), digest, sig).map(|_| None),
        Alg::SshEd25519 => verify_ssh_ed25519(pk.try_into().unwrap(), digest, sig).map(|_| None),
        Alg::Fido2Es256 | Alg::Fido2Eddsa => {
            let ev = evidence.unwrap();
            let rp_id = opts.rp_id.as_deref().unwrap();
            fido2::verify_assertion(alg, pk, digest, sig, ev.authenticator_data, ev.client_data_json, rp_id, &opts.fido2).map(Some)
        }
    }
}

/// Hex-input form of [`verify`] (`pk_hex`, `sig_hex`, and FIDO2 `(authenticator_data_hex, client_data_hex)`).
pub fn verify_hex(alg: Alg, pk_hex: &str, digest: &[u8; 32], sig_hex: &str, fido2_hex: Option<(&str, &str)>, opts: &VerifyOpts) -> CResult<Option<AssertionInfo>> {
    if alg.is_fido2() && !opts.fido2_enabled {
        return Err(Code::ActionUnsupported);
    }
    if !alg.key_kind().hex_syntax_ok(pk_hex) {
        return Err(Code::WireMember);
    }
    let pk = hexs::decode(pk_hex).ok_or(Code::WireMember)?;
    let sig = hexs::decode_array::<64>(sig_hex).ok_or(Code::WireMember)?;
    let (ad, cd) = match fido2_hex {
        Some((a, c)) => (Some(hexs::decode(a).ok_or(Code::WireMember)?), Some(hexs::decode(c).ok_or(Code::WireMember)?)),
        None => (None, None),
    };
    let ev = match (&ad, &cd) {
        (Some(a), Some(c)) => Some(Fido2Evidence { authenticator_data: a, client_data_json: c }),
        _ => None,
    };
    verify(alg, &pk, digest, &sig, ev, opts)
}
