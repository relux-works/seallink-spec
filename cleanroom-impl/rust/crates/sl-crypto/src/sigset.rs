//! SPEC-01 §4.2 `SignatureSet` / `DeviceSignatureSet` threshold verification over a caller-supplied digest.
//!
//! Check order mirrors the SPEC-01 §7 pipeline so composite callers get the earliest-step code:
//! 1. shape (closed-schema equivalent, Step 8) -> `WIRE_MEMBER`;
//! 2. `webauthn-fido2` module gate (Step 9a) -> `ACTION_UNSUPPORTED`;
//! 3. typed key fields (Step 9b.3) -> `WIRE_KEY`;
//! 4. policy bounds, ordering, membership, policy binding, signatures, threshold (Step 9b.4) -> `WIRE_SIGNATURE`.

use crate::alg::{Alg, Presence};
use crate::code::{CResult, Code};
use crate::fido2::{origin::is_valid_rp_id, AssertionInfo, Fido2Policy};
use crate::hexs;
use crate::keys::{validate_key_hex, KeyKind};
use crate::verify::{verify, Fido2Evidence, VerifyOpts};

/// Maximum `len(policy.pks)` / `len(sigs)` / `m`.
pub const MAX_POLICY_KEYS: usize = 32;

/// A `ThresholdPolicy` / `DeviceThresholdPolicy` exactly as it appears on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Policy {
    /// `alg` member (`None` = omitted = `bip340`).
    pub alg: Option<String>,
    /// Threshold `m`.
    pub m: u64,
    /// Lowercase-hex public keys (must be strictly ascending).
    pub pks: Vec<String>,
    /// `rp_id` member (required iff `fido2-*`).
    pub rp_id: Option<String>,
}

impl Policy {
    /// The 1-of-1 policy a single `DeviceKeySpec` `(alg?, key, rp_id?)` authorizes (e.g. `grant.recipient` mode `key`).
    pub fn single_key(alg: Option<&str>, key: &str, rp_id: Option<&str>) -> Policy {
        Policy { alg: alg.map(str::to_owned), m: 1, pks: vec![key.to_owned()], rp_id: rp_id.map(str::to_owned) }
    }

    /// Effective algorithm (`WIRE_MEMBER` on explicit `"bip340"` or unknown `alg`).
    pub fn effective_alg(&self) -> CResult<Alg> {
        Alg::from_policy_alg(self.alg.as_deref())
    }
}

/// One `SignatureEntry` / `DeviceSignatureEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SigEntry {
    /// Signer public key (lowercase hex).
    pub pk: String,
    /// 64-byte signature (128 lowercase hex).
    pub sig: String,
    /// FIDO2 authenticatorData hex (required iff `fido2-*`).
    pub authenticator_data_hex: Option<String>,
    /// FIDO2 clientDataJSON hex (required iff `fido2-*`).
    pub client_data_hex: Option<String>,
}

impl SigEntry {
    /// A non-FIDO2 `{pk, sig}` entry.
    pub fn new(pk: &str, sig: &str) -> SigEntry {
        SigEntry { pk: pk.to_owned(), sig: sig.to_owned(), authenticator_data_hex: None, client_data_hex: None }
    }
}

/// A `{"policy": ..., "sigs": [...]}` signature set.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignatureSet {
    /// The (untrusted) policy carried outside `payload`.
    pub policy: Policy,
    /// Signature entries (must be strictly ascending by `pk`).
    pub sigs: Vec<SigEntry>,
}

/// Which policy schema applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PolicyKind {
    /// `ThresholdPolicy` + `SignatureSet`: BIP-340 only, `alg` MUST be omitted.
    #[default]
    Threshold,
    /// `DeviceThresholdPolicy` + `DeviceSignatureSet`: any of the six algorithms.
    Device,
}

impl PolicyKind {
    /// Envelope policy kind for a signed object `payload.type` (SPEC-01 §4.2 rule 2).
    pub fn for_envelope_type(payload_type: &str) -> PolicyKind {
        match payload_type {
            "seallink-owner-command/1"
            | "seallink-statement/1"
            | "seallink-auth-challenge/1"
            | "seallink-auth-upgrade/1"
            | "seallink-invocation/1"
            | "seallink-session-open/1" => PolicyKind::Device,
            _ => PolicyKind::Threshold,
        }
    }
}

/// Options for [`verify_signature_set`].
#[derive(Debug, Clone, Default)]
pub struct SetOpts {
    /// Policy schema (envelope type dependent, see [`PolicyKind::for_envelope_type`]).
    pub kind: PolicyKind,
    /// `"webauthn-fido2"` is enabled.
    pub fido2_enabled: bool,
    /// Presence required by authoritative state, applied to EVERY verifying signature.
    pub required_presence: Presence,
    /// Native-client FIDO2 origin allowlist (`allowed_fido2_origins`).
    pub allowed_origins: Vec<String>,
    /// Optional `BS == 0` device-bound policy.
    pub require_bs_zero: bool,
    /// `payload.rp_id` for `auth-challenge` / `auth-upgrade`: must equal `policy.rp_id` on `fido2-*`.
    pub payload_rp_id: Option<String>,
}

/// Result of a successful set verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSet {
    /// Effective algorithm.
    pub alg: Alg,
    /// Verified signer keys, ascending.
    pub signers: Vec<String>,
    /// Per-entry FIDO2 assertion info (`None` for non-FIDO2).
    pub assertions: Vec<Option<AssertionInfo>>,
}

/// Step 8 shape of a policy (closed-schema equivalent): returns its effective algorithm or `WIRE_MEMBER`.
pub fn check_policy_shape(policy: &Policy, kind: PolicyKind) -> CResult<Alg> {
    let alg = match kind {
        PolicyKind::Threshold => {
            if policy.alg.is_some() {
                return Err(Code::WireMember);
            }
            Alg::Bip340
        }
        PolicyKind::Device => policy.effective_alg()?,
    };
    // SPEC-GAP SLCRYPTO-G8: `RpIdStr` is a Step 8 schema check here (WIRE_MEMBER).
    match (&policy.rp_id, alg.is_fido2()) {
        (Some(r), true) if is_valid_rp_id(r) => {}
        (None, false) => {}
        _ => return Err(Code::WireMember),
    }
    if policy.m < 1 || policy.m > MAX_POLICY_KEYS as u64 {
        return Err(Code::WireMember);
    }
    if policy.pks.is_empty() || policy.pks.len() > MAX_POLICY_KEYS {
        return Err(Code::WireMember);
    }
    let kk = alg.key_kind();
    if !policy.pks.iter().all(|k| kk.hex_syntax_ok(k)) {
        return Err(Code::WireMember);
    }
    // `uniqueItems: true` is a schema (Step 8) constraint, so duplicates are WIRE_MEMBER, not WIRE_SIGNATURE.
    // SPEC-GAP SLCRYPTO-G7
    for (i, a) in policy.pks.iter().enumerate() {
        if policy.pks[..i].contains(a) {
            return Err(Code::WireMember);
        }
    }
    Ok(alg)
}

/// Step 9b.3 key validity of every `policy.pks` entry under `alg` (`WIRE_KEY`).
pub fn check_policy_keys(policy: &Policy, alg: Alg) -> CResult<()> {
    for k in &policy.pks {
        validate_key_hex(alg.key_kind(), k)?;
    }
    Ok(())
}

/// Step 9b.4 bounds: `1 <= m <= len(pks) <= 32` and strictly ascending `pks` (`WIRE_SIGNATURE`).
pub fn check_policy_bounds(policy: &Policy) -> CResult<()> {
    let n = policy.pks.len() as u64;
    if policy.m < 1 || policy.m > n || n > MAX_POLICY_KEYS as u64 {
        return Err(Code::WireSignature);
    }
    if !policy.pks.windows(2).all(|w| w[0] < w[1]) {
        return Err(Code::WireSignature);
    }
    Ok(())
}

/// All checks for an embedded (non-envelope) policy, e.g. `role_policy`, `signing_policy`, `recipient.threshold`.
pub fn check_embedded_policy(policy: &Policy, kind: PolicyKind, fido2_enabled: bool) -> CResult<Alg> {
    let alg = check_policy_shape(policy, kind)?;
    if alg.is_fido2() && !fido2_enabled {
        return Err(Code::ActionUnsupported);
    }
    check_policy_keys(policy, alg)?;
    check_policy_bounds(policy)?;
    Ok(alg)
}

fn hex_len_ok(s: &str, min: usize, max: usize) -> bool {
    s.len() >= min && s.len() <= max && hexs::is_lower_hex(s)
}

fn check_entries_shape(sigs: &[SigEntry], alg: Alg, kind: PolicyKind) -> CResult<()> {
    if sigs.is_empty() || sigs.len() > MAX_POLICY_KEYS {
        return Err(Code::WireMember);
    }
    for e in sigs {
        let pk_ok = match kind {
            PolicyKind::Threshold => KeyKind::XOnlySecp256k1.hex_syntax_ok(&e.pk),
            PolicyKind::Device => {
                KeyKind::XOnlySecp256k1.hex_syntax_ok(&e.pk) || KeyKind::CompressedP256.hex_syntax_ok(&e.pk)
            }
        };
        if !pk_ok || e.sig.len() != 128 || !hexs::is_lower_hex(&e.sig) {
            return Err(Code::WireMember);
        }
        let fido_fields = (e.authenticator_data_hex.as_deref(), e.client_data_hex.as_deref());
        match (alg.is_fido2(), fido_fields) {
            (true, (Some(a), Some(c))) => {
                if !hex_len_ok(a, 74, 2048) || !hex_len_ok(c, 4, 4096) {
                    return Err(Code::WireMember);
                }
            }
            (false, (None, None)) => {}
            _ => return Err(Code::WireMember),
        }
    }
    Ok(())
}

/// Verify `set` over `digest` (SPEC-01 §4.2 rules 1–3). Does NOT bind the policy to authoritative
/// state; use [`verify_signature_set_bound`] for that (rule 4).
pub fn verify_signature_set(set: &SignatureSet, digest: &[u8; 32], opts: &SetOpts) -> CResult<VerifiedSet> {
    verify_inner(set, None, digest, opts)
}

/// [`verify_signature_set`] plus exact equality of `set.policy` with the independently derived
/// `expected` policy (`WIRE_SIGNATURE` on mismatch, SPEC-01 §4.2 rule 4).
pub fn verify_signature_set_bound(set: &SignatureSet, expected: &Policy, digest: &[u8; 32], opts: &SetOpts) -> CResult<VerifiedSet> {
    verify_inner(set, Some(expected), digest, opts)
}

fn verify_inner(set: &SignatureSet, expected: Option<&Policy>, digest: &[u8; 32], opts: &SetOpts) -> CResult<VerifiedSet> {
    let policy = &set.policy;
    // 1. Step 8 shape.
    let alg = check_policy_shape(policy, opts.kind)?;
    check_entries_shape(&set.sigs, alg, opts.kind)?;
    // 2. Step 9a module gate.
    if alg.is_fido2() && !opts.fido2_enabled {
        return Err(Code::ActionUnsupported);
    }
    // 3. Step 9b.3 typed keys. `SignatureEntry.pk` is typed `XOnlyPubkey64`; `DeviceSignatureEntry.pk`
    // is an untyped pattern and is covered by policy membership below.
    // SPEC-GAP SLCRYPTO-G1
    check_policy_keys(policy, alg)?;
    if opts.kind == PolicyKind::Threshold {
        for e in &set.sigs {
            validate_key_hex(KeyKind::XOnlySecp256k1, &e.pk)?;
        }
    }
    // 4. Step 9b.4.
    check_policy_bounds(policy)?;
    if !set.sigs.windows(2).all(|w| w[0].pk < w[1].pk) {
        return Err(Code::WireSignature);
    }
    if !set.sigs.iter().all(|e| policy.pks.contains(&e.pk)) {
        return Err(Code::WireSignature);
    }
    if let Some(exp) = expected {
        if exp != policy {
            return Err(Code::WireSignature);
        }
    }
    if alg.is_fido2() {
        if let Some(p) = &opts.payload_rp_id {
            if policy.rp_id.as_ref() != Some(p) {
                return Err(Code::WireSignature);
            }
        }
    }
    let vopts = VerifyOpts {
        fido2_enabled: opts.fido2_enabled,
        rp_id: policy.rp_id.clone(),
        fido2: Fido2Policy {
            required_presence: opts.required_presence,
            allowed_origins: opts.allowed_origins.clone(),
            require_bs_zero: opts.require_bs_zero,
        },
    };
    let mut assertions = Vec::with_capacity(set.sigs.len());
    for e in &set.sigs {
        let pk = hexs::decode(&e.pk).ok_or(Code::WireMember)?;
        let sig = hexs::decode_array::<64>(&e.sig).ok_or(Code::WireMember)?;
        let ad = e.authenticator_data_hex.as_deref().map(hexs::decode).map(|o| o.ok_or(Code::WireMember)).transpose()?;
        let cd = e.client_data_hex.as_deref().map(hexs::decode).map(|o| o.ok_or(Code::WireMember)).transpose()?;
        let ev = match (&ad, &cd) {
            (Some(a), Some(c)) => Some(Fido2Evidence { authenticator_data: a, client_data_json: c }),
            _ => None,
        };
        // Every entry MUST verify (rule 3), not merely m of them.
        let info = verify(alg, &pk, digest, &sig, ev, &vopts).map_err(|c| match c {
            Code::WireKey | Code::WireMember => Code::WireSignature,
            other => other,
        })?;
        assertions.push(info);
    }
    if (set.sigs.len() as u64) < policy.m {
        return Err(Code::WireSignature);
    }
    Ok(VerifiedSet { alg, signers: set.sigs.iter().map(|e| e.pk.clone()).collect(), assertions })
}
