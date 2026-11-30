//! Role policies `link.<role>` and their continuity (SPEC-03 §1.2 `SL-IDEN-003`, `SL-IDEN-004`;
//! SPEC-02 §3.3 item 4 mempool acceleration).

use crate::names::{authored_by_previous, ResolvedName};
use crate::value::{NameValue, RolePin};
use crate::view::{ChainView, MempoolUpdate};
use sl_core::{codes, Value};
use sl_journal::{refuse, ClosureSubject, FencedJournal, RResult, Refusal};
use sl_ledger::parse_name_output;

/// Options of [`resolve_role_policy`].
#[derive(Clone, Debug, Default)]
pub struct RoleOptions {
    /// The grant's `recent_block` height: `owner_policy` and the canonical policy hash of
    /// `link.<role>` must be unchanged by every update confirmed after it.
    pub recent_block_height: Option<u64>,
    /// Presented `ThresholdPolicy` (e.g. `issuer.role_policy`).
    pub presented_role_policy: Option<Value>,
    /// Fallback preimage source for `{"p": H}` pins (`manifest.role_policies`).
    pub manifest_role_policies: Option<Value>,
    /// Inspect `mempool_updates[]` (live evaluation only; default on for live grant roles).
    pub skip_mempool: bool,
}

/// A resolved role policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedRole {
    pub role: String,
    /// The on-chain pin.
    pub pin: RolePin,
    /// Full `ThresholdPolicy` (`{"m","pks"}`).
    pub policy: Value,
    /// Canonical policy hash (`SHA256(JCS(policy))`).
    pub policy_sha256: String,
    /// Height of the update that set the current pin (first step of the current run).
    pub since_height: u64,
}

/// A detected retirement of a role policy (for durable `NAME_ROLE_CHANGED` closures).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleChange {
    /// Canonical hash of the retired policy.
    pub retired_policy_sha256: String,
    /// Height of the update removing it (`tip_height + 1` for a mempool update).
    pub retired_before_height: u64,
}

fn pin_hash(v: &NameValue, role: &str) -> Option<String> {
    v.role(role).map(RolePin::policy_hash)
}

/// The owner-authored mempool `OP_NAME_UPDATE` spending the current name output, if any
/// (SPEC-02 §3.3 item 4). `unparseable: true` => `NAME_HISTORY_UNAVAILABLE`; an owner-authored
/// spend with a bad script / foreign name => `CHAIN_SCRIPT_UNSUPPORTED`; a bad value =>
/// `NAME_VALUE_INVALID` / `WIRE_DUPLICATE`. Non-authored or unrelated spends are ignored.
// SPEC-GAP CHAIN-G11
pub fn mempool_value(view: &ChainView, resolved: &ResolvedName) -> RResult<Option<NameValue>> {
    let Some(lineage) = view.lineage_by_registration(&resolved.name, &resolved.registration) else { return Ok(None) };
    let tgt = resolved.target();
    let mut found = None;
    for m in &lineage.mempool_updates {
        let u = match m {
            MempoolUpdate::Unparseable { txid } => {
                return refuse(codes::NAME_HISTORY_UNAVAILABLE, format!("{}: unparseable mempool update {txid:?}", resolved.name));
            }
            MempoolUpdate::Update(u) => u,
        };
        if u.prev_input.as_ref().and_then(|p| p.outpoint.as_ref()) != Some(&tgt.outpoint) {
            continue;
        }
        if !authored_by_previous(u, &tgt.owner_policy) {
            continue;
        }
        let bad = |d: String| Refusal::new(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("{}: mempool update: {d}", resolved.name));
        let spk = u.output_script.bytes().ok_or_else(|| bad("output script malformed".into()))?;
        let ns = parse_name_output(spk).map_err(|e| bad(e.to_string()))?;
        if ns.name != resolved.name.as_bytes() {
            return Err(bad("names a different name".into()));
        }
        found = Some(NameValue::parse(&ns.value).map_err(|r| r.context(format!("{}: mempool update", resolved.name)))?);
    }
    Ok(found)
}

/// Continuity of `link.<role>` and `owner_policy` from `recent_block_height` through the tip
/// (and the mempool for live evaluation). Returns the first retirement as `Err`
/// (`NAME_OWNER_MISMATCH` refusal or `NAME_ROLE_CHANGED` with its [`RoleChange`]).
pub fn role_continuity(view: &ChainView, resolved: &ResolvedName, role: &str, opts: &RoleOptions) -> Result<(), (Refusal, Option<RoleChange>)> {
    let name = &resolved.name;
    let changed = |d: String, c: Option<RoleChange>| Err((Refusal::new(codes::NAME_ROLE_CHANGED, format!("{name}: {d}")), c));
    if let Some(r) = opts.recent_block_height {
        let Some(base) = resolved.state_at(r) else {
            return changed(format!("link.{role} did not exist at recent_block {r}"), None);
        };
        let base_owner = base.owner_policy.canonical_jcs();
        let base_hash = pin_hash(&base.value, role);
        for s in resolved.steps.iter().filter(|s| s.height > r) {
            if s.owner_policy.canonical_jcs() != base_owner {
                return Err((Refusal::new(codes::NAME_OWNER_MISMATCH, format!("{name}: owner_policy changed at height {} after recent_block {r}", s.height)), None));
            }
            if pin_hash(&s.value, role) != base_hash {
                let c = base_hash.clone().map(|h| RoleChange { retired_policy_sha256: h, retired_before_height: s.height });
                return changed(format!("link.{role} changed at height {} after recent_block {r}", s.height), c);
            }
        }
    }
    if resolved.live && !opts.skip_mempool && role == "grant" {
        let cur = pin_hash(resolved.value(), role);
        match mempool_value(view, resolved) {
            Err(r) => return Err((r, None)),
            Ok(Some(mv)) if pin_hash(&mv, role) != cur => {
                let c = cur.map(|h| RoleChange { retired_policy_sha256: h, retired_before_height: view.tip_height.unwrap_or(0) + 1 });
                return changed(format!("owner-authored mempool update changes link.{role}"), c);
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

/// `resolve_role_policy(...)`: the current `link.<role>` of a resolved name.
///
/// Order: role present at the target (`NAME_ROLE_CHANGED`); continuity since
/// `recent_block_height` (`NAME_OWNER_MISMATCH` / `NAME_ROLE_CHANGED`) incl. the mempool for live
/// `grant`; persisted cause-scoped `NAME_ROLE_CHANGED` closures in `journal`
/// (`retired_before_height > recent_block`); then the policy preimage (`WIRE_SIGNATURE`).
/// With `journal` and `write_closure`, a detected retirement is durably journaled
/// (`closure(role, NAME_ROLE_CHANGED, retired_before_height)`) before refusing.
pub fn resolve_role_policy(view: &ChainView, resolved: &ResolvedName, role: &str, opts: &RoleOptions, journal: Option<&mut FencedJournal>, write_closure: bool) -> RResult<ResolvedRole> {
    let name = &resolved.name;
    // SPEC-GAP CHAIN-G10
    let Some(pin) = resolved.value().role(role).cloned() else {
        return refuse(codes::NAME_ROLE_CHANGED, format!("{name}: link.{role} absent"));
    };
    let mut journal = journal;
    if let Err((r, change)) = role_continuity(view, resolved, role, opts) {
        if let (Some(j), Some(c), true) = (journal.as_deref_mut(), change, write_closure) {
            let subject = ClosureSubject::Role {
                name: name.clone(),
                reg_txid: resolved.registration.txid.clone(),
                reg_vout: resolved.registration.vout,
                role: role.to_string(),
                policy_sha256: c.retired_policy_sha256,
                cutoff_height: None,
                retired_before_height: Some(c.retired_before_height),
            };
            j.record_closure(subject, codes::NAME_ROLE_CHANGED, view.now.unwrap_or(0), view.tip_height, None)?;
        }
        return Err(r);
    }
    let hash = pin.policy_hash();
    if let Some(j) = journal.as_deref() {
        for c in j.state().role_closures(name, &resolved.registration.txid, resolved.registration.vout, role) {
            if !c.cause_is(codes::NAME_ROLE_CHANGED) {
                continue;
            }
            let Some(ClosureSubject::Role { policy_sha256, retired_before_height, .. }) = &c.subject else { continue };
            if policy_sha256 != &hash {
                continue;
            }
            // Cause- and epoch-scoped: closes grants whose recent_block < retired_before_height.
            let closed = match (retired_before_height, opts.recent_block_height) {
                (Some(rb), Some(r)) => r < *rb,
                (None, _) => true,
                (Some(_), None) => false,
            };
            if closed {
                return refuse(codes::NAME_ROLE_CHANGED, format!("{name}: link.{role} policy closed in journal"));
            }
        }
    }
    let presented = opts
        .presented_role_policy
        .clone()
        .or_else(|| opts.manifest_role_policies.as_ref().and_then(|m| m.get(role)).filter(|p| matches!(&pin, RolePin::PolicyHash(h) if &crate::value::policy_sha256(p) == h)).cloned());
    let policy = pin.resolve(presented.as_ref()).map_err(|r| r.context(format!("{name}: link.{role}")))?;
    let since_height = resolved.steps.iter().rev().take_while(|s| s.value.role(role).map(RolePin::policy_hash).as_deref() == Some(hash.as_str())).last().map(|s| s.height).unwrap_or(resolved.target().height);
    Ok(ResolvedRole { role: role.to_string(), pin, policy_sha256: crate::value::policy_sha256(&policy), policy, since_height })
}
