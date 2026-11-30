//! Issuer / notary / publisher binding of a signed record (SPEC-05 §4.2 step 6, §5 item 3.3,
//! §7 item 2): the `RoleIssuerPin` resolved at the evaluation height, `link.<role>` equal to the
//! presented `role_policy`, the envelope signed under it, and the `0x0b` cutoff.

use crate::env::LogsConfig;
use sl_chain::{check_compromise, resolve_name, resolve_role_policy, select_lineage, ChainView, FencedJournal, IssuerPin, ResolveOptions, ResolvedName, RoleOptions};
use sl_core::{codes, Value};
use sl_journal::{refuse, RResult, Refusal};

/// One signer check.
#[derive(Clone, Copy, Debug)]
pub struct SignerCheck<'a> {
    /// `RoleIssuerPin` (`{name, registration, owner_policy, role_policy}`).
    pub pin: &'a Value,
    /// The signed envelope (`{"payload", "signatures"}`).
    pub env: &'a Value,
    /// `cred`, `notary`, `release`.
    pub role: &'a str,
    /// Resolution height (`None` = live at tip).
    pub at: Option<u64>,
    /// `0x0b` evaluation height (`h_anchor`).
    pub compromise_height: u64,
}

/// Verify `check` (in order): name history at the resolution height pinned to `(registration,
/// owner_policy)` (`NAME_NOT_FOUND`, `NAME_OWNER_MISMATCH`, `NAME_HISTORY_UNAVAILABLE`,
/// `NAME_EXPIRED`, ...); `link.<role>` present and equal to `role_policy`
/// (`NAME_ROLE_CHANGED` / `WIRE_SIGNATURE`); `signatures.policy` equal to it and the signatures
/// valid (`WIRE_SIGNATURE`); `0x0b` / persisted role closure at `compromise_height`
/// (`CRED_ISSUER_CLOSED`).
pub fn verify_signer(view: &ChainView, cfg: &LogsConfig, check: &SignerCheck<'_>, mut journal: Option<&mut FencedJournal>) -> RResult<ResolvedName> {
    let pin = IssuerPin::from_value(check.pin)?;
    let ropts = ResolveOptions { at_height: check.at, expected_registration: Some(pin.registration.clone()), expected_owner_policy: Some(pin.owner_policy.clone()), max_history_steps: Some(cfg.chain.max_history_steps), ..Default::default() };
    let resolved = resolve_name(view, &cfg.chain, &pin.name, &ropts)?;
    let role_opts = RoleOptions { presented_role_policy: pin.role_policy.clone(), skip_mempool: true, ..Default::default() };
    let write = cfg.write_issuer_closures && journal.is_some();
    let role = resolve_role_policy(view, &resolved, check.role, &role_opts, journal.as_deref_mut(), write)?;
    let sig_policy = check.env.get("signatures").and_then(|s| s.get("policy"));
    if sig_policy.map(Value::to_jcs) != Some(role.policy.to_jcs()) {
        return refuse(codes::WIRE_SIGNATURE, format!("{}: signatures.policy != link.{} policy", pin.name, check.role));
    }
    let expected = sl_crypto::policy_from_value(&role.policy).map_err(Refusal::from)?;
    sl_crypto::verify_envelope(check.env, Some(&expected), &sl_crypto::SetOpts::default()).map_err(|c| Refusal::new(c.as_str(), format!("{}: link.{} signature", pin.name, check.role)))?;
    let lineage = select_lineage(view, &pin.name, Some(&pin.registration))?;
    let genesis = view.genesis.clone().unwrap_or_else(|| cfg.chain.pinned_genesis.clone());
    check_compromise(view, &genesis, &pin.name, lineage, check.role, &role.policy, check.compromise_height, journal, write)?;
    Ok(resolved)
}
