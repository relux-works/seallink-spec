//! Device-key authorization through `manifest.sets.devices` (SPEC-03 §2 item 3, §6.1,
//! `SL-IDEN-011`): local `seallink-owner-command/1` and local device-signed
//! `seallink-statement/1`.
//!
//! Order ([`verify_device_signer`]):
//! 1. foreign verifier (`is_foreign_service`) -> `DEVICE_UNAUTHORIZED`;
//! 2. the presented `signatures.policy` is a single key (`m == 1`, one `pk`) and a
//!    `DeviceEntryProof` is presented -> else `DEVICE_UNAUTHORIZED`;
//! 3. proof structure (`WIRE_*`), owner resolution (`NAME_*`), origin gate with
//!    `forbid_ward = true` (`WARD_AUTONOMOUS_FORBIDDEN`, ...), confirmed manifest
//!    (`MANIFEST_MISMATCH`), `sets.devices` pin (`DEVICE_UNAUTHORIZED`) and head / Merkle
//!    inclusion (`MANIFEST_MISMATCH`), SL-IDEN-003 disjointness (`NAME_VALUE_INVALID`);
//! 4. the entry's `(alg, key, rp_id?)` equals the signing policy -> else `DEVICE_UNAUTHORIZED`;
//! 5. `entry.ceiling >= min_ceiling` and the optional presence floor -> else
//!    `DEVICE_UNAUTHORIZED`;
//! 6. `entry.seal` unspent (`SEAL_SPENT` with durable closure / `SEAL_UNAVAILABLE`);
//! 7. signatures re-verified with exact policy equality and the enrolled `presence` (FIDO2
//!    `UP` / `UV`, `WIRE_SIGNATURE`).

use crate::config::IdentityConfig;
use crate::origin::{origin_gate, OriginGate};
use crate::sets::{check_seal, parse_entry_proof, resolve_owner, resolve_owner_manifest, verify_set_entry_anchored, OwnerOptions, SetEntryOptions, SetKind, VerifiedSetEntry};
use crate::util::{key_spec_policy, key_spec_presence, presented_policy, verify_bound};
use sl_chain::{ChainView, FencedJournal, RResult, Refusal, ResolvedName};
use sl_core::{codes, Value};
use sl_crypto::{Presence, VerifiedSet};

/// Options of [`verify_device_signer`].
#[derive(Clone, Debug, Default)]
pub struct DeviceOptions<'a> {
    /// Owner resolution, presented `owner_manifest`, origin material.
    pub owner: OwnerOptions<'a>,
    /// Minimum `DeviceEntry.ceiling` (level of the command / statement kind).
    pub min_ceiling: u64,
    /// Minimum `DeviceEntry.presence` (`declared` for `config-section`), if any.
    pub min_presence: Option<Presence>,
}

/// A verified device signer.
#[derive(Clone, Debug)]
pub struct VerifiedDevice {
    /// The verified `DeviceEntryProof` (owner, manifest, origin gate, seal).
    pub set_entry: VerifiedSetEntry,
    /// The verified signature set.
    pub signatures: VerifiedSet,
}

fn unauthorized(d: impl Into<String>) -> Refusal {
    Refusal::new(codes::DEVICE_UNAUTHORIZED, d)
}

/// Verify that `doc` (an owner command or statement envelope) is signed by an active enrolled
/// device of `owner_name` (see the module docs for the exact order).
pub fn verify_device_signer(view: &ChainView, cfg: &IdentityConfig, doc: &Value, device_proof: Option<&Value>, owner_name: &str, mut journal: Option<&mut FencedJournal>, opts: &DeviceOptions<'_>) -> RResult<VerifiedDevice> {
    if cfg.is_foreign_service {
        return Err(unauthorized("device-signed object presented to a foreign verifier"));
    }
    let policy = presented_policy(doc)?;
    if policy.m != 1 || policy.pks.len() != 1 {
        return Err(unauthorized("device signatures must be a single enrolled device key (1-of-1)"));
    }
    if device_proof.is_none() {
        return Err(unauthorized("no DeviceEntryProof presented"));
    }
    let resolved = resolve_owner(view, cfg, owner_name, &opts.owner)?;
    let gate = origin_gate(view, cfg, &resolved, &opts.owner.origin, true, journal.as_deref_mut())?;
    verify_device_signer_resolved(view, cfg, doc, device_proof, resolved, gate, journal, opts)
}

/// [`verify_device_signer`] for an owner already resolved and gated (`forbid_ward = true`) by
/// the caller (e.g. the statement issuer): steps 1–2, then the proof structure, manifest, set
/// entry and steps 4–7.
#[allow(clippy::too_many_arguments)]
pub fn verify_device_signer_resolved(view: &ChainView, cfg: &IdentityConfig, doc: &Value, device_proof: Option<&Value>, resolved: ResolvedName, gate: OriginGate, mut journal: Option<&mut FencedJournal>, opts: &DeviceOptions<'_>) -> RResult<VerifiedDevice> {
    if cfg.is_foreign_service {
        return Err(unauthorized("device-signed object presented to a foreign verifier"));
    }
    let policy = presented_policy(doc)?;
    if policy.m != 1 || policy.pks.len() != 1 {
        return Err(unauthorized("device signatures must be a single enrolled device key (1-of-1)"));
    }
    let Some(dp) = device_proof else {
        return Err(unauthorized("no DeviceEntryProof presented"));
    };
    let parsed = parse_entry_proof(dp, SetKind::Devices, cfg)?;
    let manifest = resolve_owner_manifest(view, &resolved, &opts.owner, journal.as_deref_mut())?;
    let so = SetEntryOptions { owner: opts.owner.clone(), skip_seal: true, ..Default::default() };
    let mut se = verify_set_entry_anchored(view, cfg, &parsed, resolved, manifest, gate, None, &so)?;
    let entry = &se.entry;
    if key_spec_policy(entry) != policy {
        return Err(unauthorized("signing key (alg, key, rp_id) is not the disclosed DeviceEntry key"));
    }
    let ceiling = entry.u64_of("ceiling").unwrap_or(0);
    if ceiling < opts.min_ceiling {
        return Err(unauthorized(format!("DeviceEntry.ceiling {ceiling} < required {}", opts.min_ceiling)));
    }
    let presence = key_spec_presence(entry);
    if let Some(min) = opts.min_presence {
        if !presence.satisfies(min) {
            return Err(unauthorized(format!("DeviceEntry.presence {} < required {}", presence.name(), min.name())));
        }
    }
    if let Some(s) = entry.get("seal").cloned() {
        se.seal = Some(check_seal(view, cfg, &s, journal)?);
    }
    let signatures = verify_bound(doc, &key_spec_policy(&se.entry), presence, cfg)?;
    Ok(VerifiedDevice { set_entry: se, signatures })
}
