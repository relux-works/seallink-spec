//! `verify_issuer_role_at_height` (RUNNERS.md §4.2 `issuer_role`): an issuer `RoleIssuerPin`
//! and a record signed under its `link.<role>` policy, verified at a confirmed height
//! (SPEC-05 §4.2 steps 5–6, §5 item 3).

use crate::breaks::check_compromise;
use crate::config::ChainConfig;
use crate::names::{resolve_name, select_lineage, ResolveOptions, ResolvedName};
use crate::role::{resolve_role_policy, ResolvedRole, RoleOptions};
use crate::view::{ChainView, Outpoint};
use sl_core::{codes, Value};
use sl_journal::{refuse, FencedJournal, RResult, Refusal};

/// A parsed `RoleIssuerPin` `{name, registration, owner_policy, role_policy}` (`NamePin` +
/// presented role policy).
#[derive(Clone, Debug, PartialEq)]
pub struct IssuerPin {
    pub name: String,
    pub registration: Outpoint,
    /// Raw `owner_policy` JSON.
    pub owner_policy: Value,
    /// Presented `role_policy` (absent on ward pins).
    pub role_policy: Option<Value>,
}

impl IssuerPin {
    /// Parse a `NamePin` / `RoleIssuerPin` (`WIRE_MEMBER` if malformed).
    pub fn from_value(v: &Value) -> RResult<IssuerPin> {
        let bad = || Refusal::new(codes::WIRE_MEMBER, "malformed issuer pin");
        Ok(IssuerPin {
            name: v.str_of("name").ok_or_else(bad)?.to_string(),
            registration: v.get("registration").and_then(Outpoint::from_value).ok_or_else(bad)?,
            owner_policy: v.get("owner_policy").cloned().ok_or_else(bad)?,
            role_policy: v.get("role_policy").cloned(),
        })
    }
}

/// Result of [`verify_issuer_role_at_height`].
#[derive(Clone, Debug)]
pub struct IssuerRole {
    pub resolved: ResolvedName,
    pub role: ResolvedRole,
}

/// Options of [`verify_issuer_role_at_height`].
#[derive(Clone, Debug, Default)]
pub struct IssuerRoleOptions {
    /// Resolve the issuer live at tip instead of at `anchor_height` (revocable records).
    pub resolve_at_tip: bool,
    /// Verify the envelope's `signatures` against the resolved role policy (default `true`
    /// via [`IssuerRoleOptions::new`]).
    pub verify_signature: bool,
    /// `0x0b` closure writes into the journal.
    pub write_closures: bool,
}

impl IssuerRoleOptions {
    /// Defaults: historical at `anchor_height`, signatures verified, no closure writes.
    pub fn new() -> IssuerRoleOptions {
        IssuerRoleOptions { resolve_at_tip: false, verify_signature: true, write_closures: false }
    }
}

/// `verify_issuer_role_at_height(issuer_pin, envelope, role, anchor_height, chain, ...)`:
///
/// 1. resolve the issuer name at `anchor_height` (or tip) pinned to `(registration,
///    owner_policy)` (`NAME_NOT_FOUND`, `NAME_OWNER_MISMATCH`, `NAME_HISTORY_UNAVAILABLE`, ...);
/// 2. `link.<role>` at that height equals the presented `role_policy` (`NAME_ROLE_CHANGED` if
///    absent, `WIRE_SIGNATURE` on mismatch);
/// 3. `envelope.signatures.policy` equals the role policy and the signatures verify
///    (`WIRE_SIGNATURE`);
/// 4. `0x0b` compromise break / persisted role closure at the evaluation height
///    (`CRED_ISSUER_CLOSED`).
#[allow(clippy::too_many_arguments)]
pub fn verify_issuer_role_at_height(view: &ChainView, cfg: &ChainConfig, issuer_pin: &Value, envelope: &Value, role: &str, anchor_height: u64, mut journal: Option<&mut FencedJournal>, opts: &IssuerRoleOptions) -> RResult<IssuerRole> {
    let pin = IssuerPin::from_value(issuer_pin)?;
    let ropts = ResolveOptions {
        at_height: if opts.resolve_at_tip { None } else { Some(anchor_height) },
        expected_registration: Some(pin.registration.clone()),
        expected_owner_policy: Some(pin.owner_policy.clone()),
        ..Default::default()
    };
    let resolved = resolve_name(view, cfg, &pin.name, &ropts)?;
    let role_opts = RoleOptions { presented_role_policy: pin.role_policy.clone(), ..Default::default() };
    let resolved_role = resolve_role_policy(view, &resolved, role, &role_opts, journal.as_deref_mut(), opts.write_closures)?;
    if opts.verify_signature {
        let sig_policy = envelope.get("signatures").and_then(|s| s.get("policy"));
        if sig_policy.map(Value::to_jcs) != Some(resolved_role.policy.to_jcs()) {
            return refuse(codes::WIRE_SIGNATURE, "signatures.policy != resolved role policy");
        }
        let expected = sl_crypto::policy_from_value(&resolved_role.policy).map_err(Refusal::from)?;
        sl_crypto::verify_envelope(envelope, Some(&expected), &sl_crypto::SetOpts::default()).map_err(|c| Refusal::new(c.as_str(), "issuer envelope signature"))?;
    }
    let lineage = select_lineage(view, &pin.name, Some(&pin.registration))?;
    let genesis = view.genesis.clone().unwrap_or_else(|| cfg.pinned_genesis.clone());
    let eval = if opts.resolve_at_tip { resolved.eval_height } else { anchor_height };
    check_compromise(view, &genesis, &pin.name, lineage, role, &resolved_role.policy, eval, journal, opts.write_closures)?;
    Ok(IssuerRole { resolved, role: resolved_role })
}
