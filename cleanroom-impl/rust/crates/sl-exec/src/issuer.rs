//! SPEC-06 §4 Step 7a: root issuer identity (`SL-IDEN-004`) and the autonomous `link.grant`
//! role binding.

use crate::config::ExecOptions;
use crate::grant::{jcs_eq, Grant};
use sl_chain::{check_compromise, resolve_name, resolve_role_policy, select_lineage, ChainView, Outpoint, ResolveOptions, ResolvedName, ResolvedRole, RoleOptions};
use sl_core::{codes, Value};
use sl_journal::{refuse, FencedJournal, RResult, Refusal};

/// The verified root issuer.
#[derive(Clone, Debug)]
pub struct RootIssuer {
    /// Live resolution of `(issuer.name, issuer.registration, issuer.owner_policy)`.
    pub resolved: ResolvedName,
    /// The verified `link.grant` policy (ordinary autonomous envelopes only).
    pub role: Option<ResolvedRole>,
    /// Height of the root grant's `recent_block` (if on the active chain).
    pub recent_block_height: Option<u64>,
}

impl RootIssuer {
    /// `true` iff the issuer's confirmed history carries an effective `link.origin`
    /// (or a confirmed `0x0c` binding, or an owner-authored `0x13` frame).
    pub fn origin_certified(&self) -> bool {
        !self.resolved.origin_ids.is_empty() || !self.resolved.rebind_frames.is_empty()
    }
    /// The issuer's effective origin id, if any.
    pub fn origin_id(&self) -> Option<&str> {
        self.resolved.origin_ids.first().map(String::as_str)
    }
}

/// The issuer `NamePin` members of a root grant.
pub fn issuer_pin(root: &Grant) -> RResult<(String, Outpoint, Value)> {
    let bad = || Refusal::new(codes::WIRE_MEMBER, "root grant issuer malformed");
    let iss = root.issuer().ok_or_else(bad)?;
    let name = iss.str_of("name").ok_or_else(bad)?.to_string();
    let reg = iss.get("registration").and_then(Outpoint::from_value).ok_or_else(bad)?;
    let op = iss.get("owner_policy").cloned().ok_or_else(bad)?;
    Ok((name, reg, op))
}

/// Resolve the root issuer live at tip pinned to `(registration, owner_policy)`
/// (`NAME_NOT_FOUND`, `NAME_EXPIRED`, `NAME_HISTORY_UNAVAILABLE`, `NAME_WRITER_UNVERIFIED`,
/// `NAME_OWNER_MISMATCH`, `NAME_VALUE_INVALID`, ...). Owner-authored `0x13` frames are collected
/// for origin-status resolution instead of refusing (SPEC-04 §6.1 item 4).
pub fn resolve_issuer_name(view: &ChainView, opts: &ExecOptions, name: &str, reg: &Outpoint, owner_policy: &Value) -> RResult<ResolvedName> {
    let ropts = ResolveOptions {
        expected_registration: Some(reg.clone()),
        expected_owner_policy: Some(owner_policy.clone()),
        defer_rebind_frames: true,
        max_history_steps: Some(opts.chain.max_history_steps),
        ..Default::default()
    };
    resolve_name(view, &opts.chain, name, &ropts)
}

/// Step 7a part 1: resolve the root issuer (see [`resolve_issuer_name`]).
pub fn resolve_root_issuer(view: &ChainView, opts: &ExecOptions, root: &Grant) -> RResult<RootIssuer> {
    let (name, reg, owner_policy) = issuer_pin(root)?;
    let resolved = resolve_issuer_name(view, opts, &name, &reg, &owner_policy)?;
    let recent_block_height = root.recent_block().and_then(|h| view.block_height(h));
    Ok(RootIssuer { resolved, role: None, recent_block_height })
}

/// Step 7a part 2 for an ordinary (autonomous) envelope carrying `issuer.role_policy`:
/// `root.signatures.policy == issuer.role_policy` (`WIRE_SIGNATURE`, checked first so an
/// unauthenticated grant never reaches the closure-writing checks), live
/// `0x0b` compromise of that policy at tip (`CRED_ISSUER_CLOSED`, which takes precedence over a
/// concurrent rotation, SL-CONT-009 M-8), canonical `link.grant` continuity since
/// `recent_block` incl. owner-authored mempool updates (`NAME_ROLE_CHANGED` /
/// `NAME_OWNER_MISMATCH`), and `issuer.role_policy` matching `link.grant` (`WIRE_SIGNATURE`).
///
/// Durable role closures (`NAME_ROLE_CHANGED`, `CRED_ISSUER_CLOSED`) are written only after the
/// root grant's signature is authenticated against the historical `link.grant` at its
/// `recent_block` (a forged grant never writes a closure).
// SPEC-GAP EXEC-G3
pub fn verify_autonomous_role(view: &ChainView, opts: &ExecOptions, root: &Grant, issuer: &mut RootIssuer, journal: &mut FencedJournal) -> RResult<()> {
    let Some(role_policy) = root.issuer().and_then(|i| i.get("role_policy")).cloned() else {
        return Ok(());
    };
    let resolved = &issuer.resolved;
    let recent_block_height = issuer.recent_block_height;
    let sig_ok = root.signature_policy().is_some_and(|p| jcs_eq(p, &role_policy));
    let hist_ok = recent_block_height
        .and_then(|r| resolved.state_at(r))
        .and_then(|s| s.value.role("grant").cloned())
        .is_some_and(|pin| pin.resolve(Some(&role_policy)).is_ok());
    let authenticated = sig_ok && hist_ok;
    // SPEC-GAP EXEC-G27: an envelope not signed under `issuer.role_policy` is unauthenticated and
    // refuses `WIRE_SIGNATURE` before any `0x0b` / continuity evaluation (never `NAME_ROLE_CHANGED`).
    if !sig_ok {
        return refuse(codes::WIRE_SIGNATURE, "root grant signatures.policy != issuer.role_policy (unauthenticated grant)");
    }
    let tip = resolved.eval_height;
    let lineage = select_lineage(view, &resolved.name, Some(&resolved.registration))?;
    let genesis = view.genesis.clone().unwrap_or_else(|| opts.chain.pinned_genesis.clone());
    check_compromise(view, &genesis, &resolved.name, lineage, "grant", &role_policy, tip, Some(journal), authenticated)?;
    let ropts = RoleOptions { recent_block_height, presented_role_policy: Some(role_policy.clone()), ..Default::default() };
    let role = resolve_role_policy(view, resolved, "grant", &ropts, Some(journal), authenticated)?;
    if !jcs_eq(&role.policy, &role_policy) {
        return refuse(codes::WIRE_SIGNATURE, "issuer.role_policy != link.grant policy");
    }
    issuer.role = Some(role);
    Ok(())
}
