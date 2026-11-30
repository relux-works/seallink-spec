//! SPEC-06 §4 Step 10d (concrete `executor` / dynamic `executor_ref`, `SL-GRNT-003`) and
//! Step 11d target authority (`mailbox:`, `station:`, `ward:`; SPEC-07 §1, PROFILE-mail §4,
//! PROFILE-agent §4).

use crate::action::ActionProfile;
use crate::bundle::Bundle;
use crate::chain::GrantChain;
use crate::config::{ExecOptions, ExecutorConfig};
use crate::delegation::name_pin_eq;
use crate::grant::Grant;
use crate::issuer::RootIssuer;
use sl_chain::{resolve_manifest, resolve_name, ChainView, Outpoint, ResolveOptions, ResolvedManifest, ResolvedName};
use sl_core::{codes, Value};
use sl_journal::{refuse, FencedJournal, RResult, Refusal};

/// Whether manifest heads observed during admission are durably journaled (`manifest-head`).
// SPEC-GAP EXEC-G9
pub const RECORD_MANIFEST_HEADS: bool = false;

/// Resolve a name's confirmed manifest through the inline channel, the adapter cache and the
/// journal's SL-IDEN-008 heads (`MANIFEST_UNAVAILABLE` / `MANIFEST_MISMATCH` / `MANIFEST_ROLLBACK`).
pub fn holder_manifest(view: &ChainView, resolved: &ResolvedName, bundle: &Bundle, journal: &mut FencedJournal) -> RResult<ResolvedManifest> {
    resolve_manifest(view, resolved, bundle.manifests(), Some(journal), RECORD_MANIFEST_HEADS)
}

/// `true` iff the executor-ref form is forbidden for `grant` (`SL-GRNT-003`): delegate,
/// single-use, quotas, or any capability whose action has `external_mutation = true` or
/// `allows_executor_ref = false` (unknown actions count as forbidding).
pub fn executor_ref_forbidden(grant: &Grant, exec: &ExecutorConfig) -> bool {
    if grant.delegate().is_some() || grant.is_single_use() || grant.has_quotas() {
        return true;
    }
    grant.capabilities().iter().any(|c| match c.str_of("action").and_then(|a| ActionProfile::resolve(a, Some(exec))) {
        Some(p) => p.flag("external_mutation") || !p.flag("allows_executor_ref"),
        None => true,
    })
}

/// Step 10d for every grant of the chain: a concrete `executor` must equal this executor's
/// pinned `(name, receipt_key)` (`GRANT_EXECUTOR_MISMATCH`); an `executor_ref` must be permitted
/// (`GRANT_EXECUTOR_REF_FORBIDDEN`), name `provider_of == root.issuer.name`
/// (`GRANT_TARGET_UNAUTHORIZED`), and resolve through the holder's confirmed manifest
/// (`MANIFEST_*`) to a `providers[]` `NamePin` for `(service_type, label)`
/// (`SERVICE_PROVIDER_UNBOUND`) whose confirmed name matches its `owner_policy`
/// (`NAME_NOT_FOUND` / `NAME_OWNER_MISMATCH` / ...) and whose manifest `service.receipt_key`
/// together with its name equals this executor (`MANIFEST_*` / `GRANT_EXECUTOR_MISMATCH`).
#[allow(clippy::too_many_arguments)]
pub fn verify_executor_binding(view: &ChainView, opts: &ExecOptions, exec: &ExecutorConfig, chain: &GrantChain, issuer: &RootIssuer, bundle: &Bundle, journal: &mut FencedJournal) -> RResult<()> {
    for g in &chain.grants {
        if let Some(e) = g.executor() {
            if !exec.is(e.str_of("name"), e.str_of("key")) {
                return refuse(codes::GRANT_EXECUTOR_MISMATCH, format!("grant {} executor != this executor", g.id));
            }
            continue;
        }
        let Some(r) = g.executor_ref() else {
            return refuse(codes::GRANT_EXECUTOR_MISMATCH, "grant names neither executor nor executor_ref");
        };
        if executor_ref_forbidden(g, exec) {
            return refuse(codes::GRANT_EXECUTOR_REF_FORBIDDEN, "executor_ref forbidden for this grant");
        }
        if r.str_of("provider_of") != Some(issuer.resolved.name.as_str()) {
            return refuse(codes::GRANT_TARGET_UNAUTHORIZED, "executor_ref.provider_of != root issuer name");
        }
        let hm = holder_manifest(view, &issuer.resolved, bundle, journal)?;
        let st = r.str_of("service_type");
        let label = r.str_of("label");
        let entry = hm.manifest.arr_of("providers").iter().find(|p| p.str_of("service_type") == st && p.str_of("label") == label).cloned();
        let Some(entry) = entry else {
            return refuse(codes::SERVICE_PROVIDER_UNBOUND, "holder manifest binds no provider for (service_type, label)");
        };
        let pin = entry.get("provider").cloned().unwrap_or(Value::Null);
        let presolved = resolve_pin(view, opts, &pin)?;
        let pm = holder_manifest(view, &presolved, bundle, journal)?;
        let rk = pm.manifest.get("service").and_then(|s| s.str_of("receipt_key"));
        if !exec.is(Some(presolved.name.as_str()), rk) {
            return refuse(codes::GRANT_EXECUTOR_MISMATCH, "executor_ref resolves to a different (name, receipt_key)");
        }
    }
    Ok(())
}

/// Resolve a `NamePin` live (writer-verified, pinned registration and owner policy).
pub fn resolve_pin(view: &ChainView, opts: &ExecOptions, pin: &Value) -> RResult<ResolvedName> {
    let name = pin.str_of("name").ok_or_else(|| Refusal::new(codes::NAME_NOT_FOUND, "pin without name"))?;
    let ropts = ResolveOptions {
        expected_registration: pin.get("registration").and_then(Outpoint::from_value),
        expected_owner_policy: pin.get("owner_policy").cloned(),
        max_history_steps: Some(opts.chain.max_history_steps),
        ..Default::default()
    };
    resolve_name(view, &opts.chain, name, &ropts)
}

/// The issuer `NamePin` `{name, registration, owner_policy}` of a root grant.
pub fn issuer_name_pin(root: &Grant) -> Value {
    let i = root.issuer().cloned().unwrap_or(Value::Null);
    sl_core::obj! {
        "name" => i.get("name").cloned().unwrap_or(Value::Null),
        "registration" => i.get("registration").cloned().unwrap_or(Value::Null),
        "owner_policy" => i.get("owner_policy").cloned().unwrap_or(Value::Null)
    }
}

/// Parsed target `(scheme, part1, part2)` per the action's `target_pattern` (capture groups).
pub fn parse_target(target: &str, pattern: &str) -> Option<Vec<String>> {
    let re = regex::Regex::new(pattern).ok()?;
    let caps = re.captures(target)?;
    if caps.get(0).map(|m| m.as_str()) != Some(target) {
        return None;
    }
    Some(caps.iter().skip(1).map(|m| m.map(|x| x.as_str().to_string()).unwrap_or_default()).collect())
}

/// What the target-authority check needs to know about the authority path's issuer status.
#[derive(Clone, Debug, Default)]
pub struct WardFacts {
    /// The issuer is a verified ward acting via guardian quorum.
    pub is_ward: bool,
    /// The ward's verified origin id.
    pub origin_id: Option<String>,
}

/// Step 11d target authority (fail-closed):
/// * syntax against the action's `target_pattern` (`GRANT_TARGET_UNAUTHORIZED`);
/// * `mailbox_owner`: `root.issuer.name == <owner>` (`GRANT_TARGET_UNAUTHORIZED`) and the
///   owner's confirmed manifest binds this executor's exact structured `NamePin` for
///   `(service_type, <label>)` (`SERVICE_PROVIDER_UNBOUND`);
/// * `station_host`: `<host> == executor.name` and the issuer `NamePin` is listed in
///   `station_slot_bindings[target]` or equals the station owner `NamePin`
///   (`GRANT_TARGET_UNAUTHORIZED`);
/// * `pinned_ward`: a pinned `pinned_ward_origin_id` (`ORIGIN_UNVERIFIED`), equal to the target
///   origin (`GRANT_TARGET_UNAUTHORIZED`), ward issuer (`WARD_AUTONOMOUS_FORBIDDEN`) of that
///   same origin (`GRANT_TARGET_UNAUTHORIZED`).
#[allow(clippy::too_many_arguments)]
pub fn check_target_authority(view: &ChainView, exec: &ExecutorConfig, profile: &ActionProfile, target: &str, root: &Grant, issuer: &RootIssuer, ward: &WardFacts, bundle: &Bundle, journal: &mut FencedJournal) -> RResult<()> {
    let unauth = |m: String| refuse(codes::GRANT_TARGET_UNAUTHORIZED, m);
    let parts = match profile.target_pattern() {
        Some(p) => match parse_target(target, p) {
            Some(x) => x,
            None => return unauth(format!("target {target:?} does not match {p:?}")),
        },
        None => Vec::new(),
    };
    match profile.target_authority().unwrap_or("none") {
        "mailbox_owner" => {
            let (owner, label) = (parts.first().cloned().unwrap_or_default(), parts.get(1).cloned().unwrap_or_default());
            if issuer.resolved.name != owner {
                return unauth(format!("root issuer {} has no authority over mailbox of {owner}", issuer.resolved.name));
            }
            let unbound = |m: &str| refuse(codes::SERVICE_PROVIDER_UNBOUND, m.to_string());
            let Some(pin) = exec.name_pin().cloned() else {
                return unbound("executor_cfg.pin is not a structured NamePin of this executor");
            };
            // SPEC-GAP EXEC-G10
            let hm = match holder_manifest(view, &issuer.resolved, bundle, journal) {
                Ok(m) => m,
                Err(r) if r.is(codes::MANIFEST_UNAVAILABLE) => return unbound("holder manifest unavailable"),
                Err(r) => return Err(r),
            };
            let st = profile.service_type().unwrap_or("mail");
            let bound = hm.manifest.arr_of("providers").iter().any(|p| p.str_of("service_type") == Some(st) && p.str_of("label") == Some(label.as_str()) && p.get("provider").is_some_and(|pp| name_pin_eq(pp, &pin)));
            if !bound {
                return unbound("holder manifest does not bind this provider's NamePin for (service_type, label)");
            }
            Ok(())
        }
        "station_host" => {
            let host = parts.first().cloned().unwrap_or_default();
            if host != exec.name {
                return unauth(format!("station host {host} != executor {}", exec.name));
            }
            let ipin = issuer_name_pin(root);
            let listed = exec.station_slot_bindings.get(target).is_some_and(|pins| pins.iter().any(|p| name_pin_eq(p, &ipin)));
            let owner = issuer.resolved.name == host && exec.pin.as_ref().is_none_or(|p| name_pin_eq(p, &ipin));
            if !(listed || owner) {
                return unauth(format!("issuer {} not bound to station slot {target}", issuer.resolved.name));
            }
            Ok(())
        }
        "pinned_ward" => {
            let Some(pinned) = exec.pinned_ward_origin_id.as_deref() else {
                return refuse(codes::ORIGIN_UNVERIFIED, "executor has no pinned_ward_origin_id");
            };
            let toid = parts.first().cloned().unwrap_or_default();
            if toid != pinned {
                return unauth("ward target origin != pinned_ward_origin_id".into());
            }
            if !ward.is_ward {
                return refuse(codes::WARD_AUTONOMOUS_FORBIDDEN, "agent/guardian-message requires a ward guardian-quorum grant");
            }
            if ward.origin_id.as_deref() != Some(pinned) {
                return unauth("ward grant origin != pinned ward origin".into());
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
