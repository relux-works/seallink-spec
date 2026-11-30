//! Owner control plane (SPEC-03 §6, `SL-IDEN-011`): `seallink-owner-command/1`.
//!
//! [`verify_owner_command`] order:
//! 1. wire pipeline (`WIRE_*`; Step 7b `approve-pii-disclosure` -> `federated-screening`
//!    gate; Step 9a FIDO2 gate -> `ACTION_UNSUPPORTED`; self-consistent signatures);
//! 2. foreign verifier (`is_foreign_service`) -> `DEVICE_UNAUTHORIZED` (device keys never
//!    authenticate to foreign services, §6 item 2);
//! 3. fenced journal continuity; consistent chain observation; `network` / `genesis`
//!    (`CHAIN_MISMATCH`); `iat <= now < exp` (`INVOKE_TIME_INVALID`);
//! 4. `target_executor` equals the local executor's own identity (`DEVICE_UNAUTHORIZED`);
//! 5. the device signer ([`crate::device::verify_device_signer`] with `min_ceiling = level`;
//!    L2 entries carry `presence ∈ {declared, up, uv}` by schema);
//! 6. replayed `nonce` (`INVOKE_REPLAY`), then the durable `nonce` entry
//!    (`scope = "owner-command"`) unless the caller runs a read-only sub-validation.

use crate::config::IdentityConfig;
use crate::device::{verify_device_signer, DeviceOptions, VerifiedDevice};
use crate::sets::OwnerOptions;
use crate::util::{check_chain_pin, check_journal, observe, wire_check};
use sl_chain::{ChainView, FencedJournal, RResult, Refusal};
use sl_core::{codes, Value};

/// `seallink-owner-command/1`.
pub const OWNER_COMMAND_TYPE: &str = "seallink-owner-command/1";

/// Options of [`verify_owner_command`].
#[derive(Clone, Debug, Default)]
pub struct OwnerCommandOptions<'a> {
    /// The local executor's own identity (`expected_target_executor`); `None` = not
    /// configured (no executor check).
    pub expected_target_executor: Option<&'a str>,
    /// Owner manifest (`owner_manifest`), manifest channels, origin material.
    pub owner: OwnerOptions<'a>,
    /// Check replay against the journal but do not append the `nonce` entry (read-only
    /// sub-validation inside a parent flow that commits replay protection itself, e.g.
    /// `verify_federation_disclosure`).
    pub read_only: bool,
}

/// A verified owner command.
#[derive(Clone, Debug)]
pub struct VerifiedOwnerCommand {
    /// `id(command)` hex.
    pub id: String,
    pub command: String,
    pub level: u64,
    pub owner: String,
    pub target_executor: String,
    pub nonce: String,
    pub device: VerifiedDevice,
}

/// Verify a `seallink-owner-command/1` (see the module docs for the exact order).
pub fn verify_owner_command(view: &ChainView, cfg: &IdentityConfig, command: &Value, device_proof: Option<&Value>, journal: &mut FencedJournal, opts: &OwnerCommandOptions<'_>) -> RResult<VerifiedOwnerCommand> {
    let w = wire_check(command, cfg, OWNER_COMMAND_TYPE)?;
    let p = w.payload().clone();
    if cfg.is_foreign_service {
        return Err(Refusal::new(codes::DEVICE_UNAUTHORIZED, "owner commands are never accepted by foreign services"));
    }
    check_journal(Some(journal))?;
    let obs = observe(view, cfg)?;
    check_chain_pin(&p, cfg)?;
    let (iat, exp) = (p.u64_of("iat").unwrap_or(u64::MAX), p.u64_of("exp").unwrap_or(0));
    if !(iat <= obs.now && obs.now < exp) {
        return Err(Refusal::new(codes::INVOKE_TIME_INVALID, format!("owner command window [{iat}, {exp}) does not contain now {}", obs.now)));
    }
    let target = p.str_of("target_executor").unwrap_or_default().to_string();
    // SPEC-GAP IDEN-G10
    if let Some(t) = opts.expected_target_executor {
        if t != target {
            return Err(Refusal::new(codes::DEVICE_UNAUTHORIZED, format!("target_executor {target:?} is not this executor {t:?}")));
        }
    }
    let owner = p.str_of("owner").unwrap_or_default().to_string();
    let level = p.u64_of("level").unwrap_or(u64::MAX);
    let dopts = DeviceOptions { owner: opts.owner.clone(), min_ceiling: level, min_presence: None };
    let device = verify_device_signer(view, cfg, command, device_proof, &owner, Some(journal), &dopts)?;
    let nonce = p.str_of("nonce").unwrap_or_default().to_string();
    if journal.nonce_owner(&nonce).is_some() || journal.state().nonces.contains_key(&nonce) {
        return Err(Refusal::new(codes::INVOKE_REPLAY, "owner command nonce already used"));
    }
    let id = sl_core::to_hex(&w.object_id());
    if !opts.read_only {
        let body = sl_core::obj! { "scope" => "owner-command", "nonce" => nonce.as_str(), "invocation_id" => id.as_str(), "expires_at" => exp };
        journal.append("nonce", body)?;
    }
    Ok(VerifiedOwnerCommand { id, command: p.str_of("command").unwrap_or_default().to_string(), level, owner, target_executor: target, nonce, device })
}
