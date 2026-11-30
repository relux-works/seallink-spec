//! `seallink-statement/1` verification (SPEC-03 §3.1 `certs`, `SL-ARCH-006`, `SL-ARCH-012`,
//! SPEC-04 §3.3 for ward `identity-link`, SPEC-07 §2 for `migration-accept` / `migration-fence`).
//!
//! [`verify_statement`] order:
//! 1. SPEC-01 §7 wire pipeline as `seallink-statement/1` (incl. Step 7b `service-migration`
//!    gate for `migration-*`, Step 9a FIDO2 gate, self-consistent signatures);
//! 2. consistent chain observation (`CHAIN_*`);
//! 3. `network` / `genesis` pins (`CHAIN_MISMATCH`);
//! 4. `not_before <= now < not_after` (`INVOKE_TIME_INVALID`);
//! 5. salted private `profile-section` body disclosure, when presented (`MANIFEST_MISMATCH`);
//! 6. signer class ([`SignerClass`]): privileged kinds never accept a device signer, a
//!    non-BIP-340 or `device_proof`-backed signature is a device signer
//!    (`DEVICE_UNAUTHORIZED` where the signer matrix forbids it, always at a foreign verifier);
//! 7. issuer resolution pinned to `issuer` (`NAME_*`) and the origin gate (`forbid_ward = true`
//!    unless the ward `guardian_approvals[]` envelope is used);
//! 8. signer authorization: `link.grant` policy binding (`WIRE_SIGNATURE`, SL-IDEN-003
//!    `NAME_VALUE_INVALID`, `0x0b` `CRED_ISSUER_CLOSED`), the device path
//!    ([`crate::device::verify_device_signer`]), `service.receipt_key` for `migration-fence`, or
//!    the guardian quorum (`event_class = contract_assent`);
//! 9. optional `payload.seal` unspent (`SEAL_SPENT` with durable closure / `SEAL_UNAVAILABLE`).

use crate::config::IdentityConfig;
use crate::device::{verify_device_signer_resolved, DeviceOptions, VerifiedDevice};
use crate::origin::{origin_gate, OriginGate};
use crate::sets::{check_seal, resolve_owner, resolve_owner_manifest, OwnerOptions};
use crate::util::{check_chain_pin, observe, presented_policy, wire_check};
use sl_chain::{check_compromise, check_disjointness, policy_sha256, resolve_role_policy, select_lineage, ChainView, DisclosedKeys, FencedJournal, Outpoint, RResult, Refusal, ResolvedName, RoleOptions, RolePin};
use sl_core::{codes, Value};
use sl_crypto::{Policy, PolicyKind, Presence, SetOpts};
use std::collections::BTreeMap;

/// `seallink-statement/1`.
pub const STATEMENT_TYPE: &str = "seallink-statement/1";

/// The eight `statement_kind` values.
pub const STATEMENT_KINDS: [&str; 8] = ["config-section", "transport-binding", "identity-link", "profile-section", "root-rotate", "root-cancel", "migration-accept", "migration-fence"];

/// Who authorized a statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerClass {
    /// The issuer's on-chain `link.grant` policy (BIP-340 `SignatureSet`).
    Grant,
    /// An enrolled `sets.devices` key (local own host only).
    Device,
    /// The issuer's confirmed manifest `service.receipt_key` (`migration-fence`).
    ReceiptKey,
    /// A ward's guardian quorum (`guardian_approvals[]`, `identity-link` only).
    GuardianQuorum,
}

/// `true` for the privileged BIP-340-only kinds that never accept a device signer.
pub fn is_privileged_kind(kind: &str) -> bool {
    matches!(kind, "root-rotate" | "root-cancel" | "migration-accept" | "migration-fence")
}

/// Device-signer requirements of a statement kind (SPEC-03 §3.1 signer matrix):
/// `(min_ceiling, min_presence)`; `None` if device signers are forbidden.
pub fn device_requirements(kind: &str) -> Option<(u64, Option<Presence>)> {
    match kind {
        "config-section" => Some((2, Some(Presence::Declared))),
        "transport-binding" | "identity-link" | "profile-section" => Some((1, None)),
        _ => None,
    }
}

/// A disclosed private `profile-section` body.
#[derive(Clone, Debug)]
pub struct PrivateBody {
    pub body: Vec<u8>,
    pub salt: [u8; 32],
}

/// Options of [`verify_statement`].
#[derive(Clone, Debug, Default)]
pub struct StatementOptions<'a> {
    /// Issuer manifest (`owner_manifest`), inline `manifests`, origin material.
    pub owner: OwnerOptions<'a>,
    /// `DeviceEntryProof` for a device-signed statement.
    pub device_proof: Option<&'a Value>,
    /// Caller-derived authoritative signing policy: for `migration-fence` it replaces the
    /// issuer manifest's `service.receipt_key`; for `link.grant` signers it must equal the
    /// resolved role policy (`WIRE_SIGNATURE`).
    pub expected_policy: Option<&'a Value>,
    /// Disclosed private `profile-section` body `(body_bytes, body_salt)`.
    pub private_body: Option<PrivateBody>,
}

/// A verified statement.
#[derive(Clone, Debug)]
pub struct VerifiedStatement {
    pub statement_kind: String,
    pub signer: SignerClass,
    /// The resolved issuer.
    pub issuer: ResolvedName,
    /// Origin gate outcome of the issuer.
    pub origin: OriginGate,
    /// `id(statement)` hex.
    pub statement_id: String,
    /// `content_addr(statement)` hex.
    pub content_addr: String,
    /// The verified device signer (device class).
    pub device: Option<VerifiedDevice>,
    /// `(confirmed_height, depth)` of `payload.seal`.
    pub seal: Option<(u64, u64)>,
    /// `(issuer.name, issuer.registration, statement_kind, SHA256(JCS(subject)))` scope of the
    /// monotonic `seq` (callers track the high-water mark per scope, SPEC-03 §3.1).
    pub seq_scope: (String, String, String, String),
    pub seq: u64,
}

/// Verify a `seallink-statement/1` (see the module docs for the exact order).
pub fn verify_statement(view: &ChainView, cfg: &IdentityConfig, statement: &Value, mut journal: Option<&mut FencedJournal>, opts: &StatementOptions<'_>) -> RResult<VerifiedStatement> {
    let w = wire_check(statement, cfg, STATEMENT_TYPE)?;
    let payload = w.payload().clone();
    let obs = observe(view, cfg)?;
    check_chain_pin(&payload, cfg)?;
    let (nb, na) = (payload.u64_of("not_before").unwrap_or(u64::MAX), payload.u64_of("not_after").unwrap_or(0));
    if !(nb <= obs.now && obs.now < na) {
        return Err(Refusal::new(codes::INVOKE_TIME_INVALID, format!("statement window [{nb}, {na}) does not contain now {}", obs.now)));
    }
    let kind = payload.str_of("statement_kind").unwrap_or_default().to_string();
    let subject = payload.get("subject").cloned().unwrap_or(Value::Null);
    if kind == "profile-section" && subject.str_of("visibility") == Some("private") {
        if let Some(pb) = &opts.private_body {
            let c = sl_core::clause_commit_bytes(&pb.salt, &pb.body);
            if payload.str_of("body_sha256") != Some(sl_core::to_hex(&c).as_str()) {
                return Err(Refusal::new(codes::MANIFEST_MISMATCH, "H_tag(seallink-clause/1, salt || body) != body_sha256"));
            }
        }
    }
    // Signer class.
    // SPEC-GAP IDEN-G5
    let ward_envelope = statement.get("guardian_approvals").is_some();
    let policy = if ward_envelope { None } else { Some(presented_policy(statement)?) };
    let device_like = opts.device_proof.is_some() || policy.as_ref().is_some_and(|p| p.alg.is_some());
    let class = if ward_envelope {
        SignerClass::GuardianQuorum
    } else if is_privileged_kind(&kind) {
        if device_like {
            return Err(Refusal::new(codes::DEVICE_UNAUTHORIZED, format!("{kind} statements are never device-signed")));
        }
        if kind == "migration-fence" {
            SignerClass::ReceiptKey
        } else {
            SignerClass::Grant
        }
    } else if device_like {
        if cfg.is_foreign_service {
            return Err(Refusal::new(codes::DEVICE_UNAUTHORIZED, "foreign verifier refuses every device-signed statement (SL-ARCH-006)"));
        }
        if device_requirements(&kind).is_none() {
            return Err(Refusal::new(codes::DEVICE_UNAUTHORIZED, format!("{kind} statements are never device-signed")));
        }
        SignerClass::Device
    } else {
        SignerClass::Grant
    };
    // Issuer.
    let issuer = payload.get("issuer").cloned().unwrap_or(Value::Null);
    let issuer_name = issuer.str_of("name").unwrap_or_default().to_string();
    let mut owner = opts.owner.clone();
    owner.expected_registration = issuer.get("registration").and_then(Outpoint::from_value);
    owner.expected_owner_policy = issuer.get("owner_policy").cloned();
    let resolved = resolve_owner(view, cfg, &issuer_name, &owner)?;
    let forbid_ward = class != SignerClass::GuardianQuorum;
    let gate = origin_gate(view, cfg, &resolved, &owner.origin, forbid_ward, journal.as_deref_mut())?;
    let mut device = None;
    match class {
        SignerClass::Grant => verify_grant_signer(view, cfg, statement, &resolved, &owner, opts.expected_policy, journal.as_deref_mut())?,
        SignerClass::ReceiptKey => {
            let m = resolve_owner_manifest(view, &resolved, &owner, journal.as_deref_mut())?;
            let expected = match opts.expected_policy {
                Some(p) => p.clone(),
                None => match m.manifest.get("service").and_then(|s| s.str_of("receipt_key")) {
                    Some(k) => sl_chain::single_key_policy(k),
                    None => return Err(Refusal::new(codes::WIRE_SIGNATURE, format!("{issuer_name}: confirmed manifest declares no service.receipt_key"))),
                },
            };
            verify_threshold_bound(statement, &expected)?;
        }
        SignerClass::Device => {
            let (min_ceiling, min_presence) = device_requirements(&kind).unwrap_or((u64::MAX, None));
            let dopts = DeviceOptions { owner: owner.clone(), min_ceiling, min_presence };
            device = Some(verify_device_signer_resolved(view, cfg, statement, opts.device_proof, resolved.clone(), gate.clone(), journal.as_deref_mut(), &dopts)?);
        }
        SignerClass::GuardianQuorum => crate::origin::verify_ward_approvals(view, cfg, &gate, statement, journal.as_deref_mut())?,
    }
    let seal = match payload.get("seal") {
        Some(s) => Some(check_seal(view, cfg, s, journal)?),
        None => None,
    };
    let reg_key = resolved.registration.key();
    let seq_scope = (issuer_name, reg_key, kind.clone(), sl_core::to_hex(&sl_core::jcs_sha256(&subject)));
    Ok(VerifiedStatement {
        statement_kind: kind,
        signer: class,
        issuer: resolved,
        origin: gate,
        statement_id: sl_core::to_hex(&w.object_id()),
        content_addr: sl_core::to_hex(&w.content_addr()),
        device,
        seal,
        seq_scope,
        seq: payload.u64_of("seq").unwrap_or(0),
    })
}

/// Exact BIP-340 `SignatureSet` binding of `doc.signatures` to `expected` (`WIRE_SIGNATURE`).
fn verify_threshold_bound(doc: &Value, expected: &Value) -> RResult<()> {
    let sig_policy = doc.get("signatures").and_then(|s| s.get("policy"));
    if sig_policy.map(Value::to_jcs) != Some(expected.to_jcs()) {
        return Err(Refusal::new(codes::WIRE_SIGNATURE, "signatures.policy != authoritative policy"));
    }
    let exp: Policy = sl_crypto::policy_from_value(expected).map_err(|c| Refusal::new(c.as_str(), "authoritative policy"))?;
    sl_crypto::verify_envelope(doc, Some(&exp), &SetOpts { kind: PolicyKind::Threshold, ..Default::default() }).map_err(|c| Refusal::new(c.as_str(), "statement signatures"))?;
    Ok(())
}

/// `link.grant` signer: the presented policy must be BIP-340 and equal the issuer's on-chain
/// `link.grant` policy (a `{"p": H}` pin is expanded from the presented policy or
/// `manifest.role_policies.grant` when it hashes to `H`), the expanded keys must be SL-IDEN-003
/// disjoint (`NAME_VALUE_INVALID`), signatures verify (`WIRE_SIGNATURE`), and the policy is not
/// closed by a `0x0b` break at tip (`CRED_ISSUER_CLOSED`, durably journaled).
fn verify_grant_signer(view: &ChainView, cfg: &IdentityConfig, statement: &Value, resolved: &ResolvedName, owner: &OwnerOptions<'_>, expected_policy: Option<&Value>, mut journal: Option<&mut FencedJournal>) -> RResult<()> {
    let presented = statement.get("signatures").and_then(|s| s.get("policy")).cloned();
    if presented.as_ref().is_some_and(|p| p.get("alg").is_some()) {
        return Err(Refusal::new(codes::DEVICE_UNAUTHORIZED, "non-BIP-340 signer without a DeviceEntryProof"));
    }
    let pin = resolved.value().role("grant").cloned();
    // SPEC-GAP IDEN-G11
    let preimage = match (&pin, &presented) {
        (Some(RolePin::PolicyHash(h)), Some(p)) if &policy_sha256(p) == h => Some(p.clone()),
        (Some(RolePin::PolicyHash(h)), _) => owner.owner_manifest.and_then(|m| m.get("role_policies")).and_then(|r| r.get("grant")).filter(|p| &policy_sha256(p) == h).cloned(),
        _ => None,
    };
    if let (Some(RolePin::PolicyHash(_)), Some(pp)) = (&pin, &preimage) {
        let mut rp = BTreeMap::new();
        rp.insert("grant".to_string(), pp.clone());
        check_disjointness(resolved.value(), Some(resolved.owner_policy()), &DisclosedKeys { role_policies: rp, entry_keys: Vec::new() })?;
    }
    let ropts = RoleOptions { presented_role_policy: preimage.clone(), ..Default::default() };
    let role = resolve_role_policy(view, resolved, "grant", &ropts, journal.as_deref_mut(), true)?;
    if expected_policy.is_some_and(|e| e.to_jcs() != role.policy.to_jcs()) {
        return Err(Refusal::new(codes::WIRE_SIGNATURE, "issuer link.grant policy != caller-derived expected policy"));
    }
    verify_threshold_bound(statement, &role.policy)?;
    let lineage = select_lineage(view, &resolved.name, Some(&resolved.registration))?;
    let genesis = view.genesis.clone().unwrap_or_else(|| cfg.chain.pinned_genesis.clone());
    check_compromise(view, &genesis, &resolved.name, lineage, "grant", &role.policy, resolved.eval_height, journal, true)?;
    Ok(())
}
