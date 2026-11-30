//! `seallink-manifest/1` resolution against the confirmed `m` pin and monotonic heads
//! (SPEC-03 §3–4, `SL-IDEN-006`, `SL-IDEN-008`, `SL-IDEN-009`).

use crate::names::ResolvedName;
use crate::value::{check_disjointness, policy_sha256, DisclosedKeys, RolePin};
use crate::view::ChainView;
use sl_core::{codes, Map, Value};
use sl_journal::{refuse, FencedJournal, ManifestHead, RResult, Refusal};
use std::collections::BTreeMap;

/// The manifest object type.
pub const MANIFEST_TYPE: &str = "seallink-manifest/1";

/// A verified manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedManifest {
    pub manifest: Value,
    /// `content_addr(manifest)` hex (== `m.h`).
    pub sha256: String,
    pub seq: u64,
    /// Txid of the confirmed update carrying the `m` pin.
    pub anchoring_txid: String,
    /// `role_policies` entries whose hash equals the on-chain `link.<role>.p` pin.
    pub role_policies: BTreeMap<String, Value>,
}

impl ResolvedManifest {
    /// `sets.<kind>` pin `(seq, sha256)`.
    pub fn set_pin(&self, kind: &str) -> Option<(u64, String)> {
        let s = self.manifest.get("sets")?.get(kind)?;
        Some((s.u64_of("seq")?, s.str_of("sha256")?.to_string()))
    }
}

/// Look up manifest bytes for a pin from the non-exclusive channels: the inline `manifests`
/// input (keyed by `content_addr` or by name) then the adapter cache `chain.manifests`. A
/// candidate keyed by the pin hash or the owner name whose content does not hash to the pin is
/// returned as `Err(MANIFEST_MISMATCH)`; nothing found => `MANIFEST_UNAVAILABLE`.
pub fn lookup_manifest<'a>(view: &'a ChainView, inline: Option<&'a Value>, name: &str, h: &str) -> RResult<&'a Value> {
    let hashes = |v: &Value| sl_core::to_hex(&sl_core::content_addr(v)) == h;
    let mut keyed_mismatch = false;
    let chain_map: Option<&BTreeMap<String, Value>> = Some(view.manifests());
    if let Some(m) = inline.and_then(Value::as_object) {
        if let Some(v) = m.get(h) {
            if hashes(v) {
                return Ok(v);
            }
            keyed_mismatch = true;
        }
        if let Some(v) = m.values().find(|v| hashes(v)) {
            return Ok(v);
        }
        if m.get(name).is_some() {
            keyed_mismatch = true;
        }
    }
    if let Some(m) = chain_map {
        if let Some(v) = m.get(h) {
            if hashes(v) {
                return Ok(v);
            }
            keyed_mismatch = true;
        }
        if let Some(v) = m.values().find(|v| hashes(v)) {
            return Ok(v);
        }
    }
    if keyed_mismatch {
        refuse(codes::MANIFEST_MISMATCH, format!("{name}: presented manifest does not hash to the confirmed pin {h}"))
    } else {
        refuse(codes::MANIFEST_UNAVAILABLE, format!("{name}: manifest {h} unavailable"))
    }
}

/// `resolve_manifest(...)`: verify the manifest pinned by the resolved name's current `m`.
///
/// Order: `m` pin present (`MANIFEST_UNAVAILABLE`); bytes located and hashing to `m.h`
/// (`MANIFEST_UNAVAILABLE` / `MANIFEST_MISMATCH`); full wire + closed schema
/// (`MANIFEST_MISMATCH`); `seq == m.s`, `owner == name`, `network == chain network`
/// (`MANIFEST_MISMATCH`); SL-IDEN-003 disjointness with the expanded `role_policies`
/// (`NAME_VALUE_INVALID`); monotonic heads against the journal (`MANIFEST_ROLLBACK`). With
/// `record`, a new head is durably journaled (`manifest-head`).
pub fn resolve_manifest(view: &ChainView, resolved: &ResolvedName, inline: Option<&Value>, journal: Option<&mut FencedJournal>, record: bool) -> RResult<ResolvedManifest> {
    let name = &resolved.name;
    let Some(pin) = resolved.value().manifest.clone() else {
        return refuse(codes::MANIFEST_UNAVAILABLE, format!("{name}: name value carries no m pin"));
    };
    let mf = lookup_manifest(view, inline, name, &pin.h)?;
    let mismatch = |d: String| Refusal::new(codes::MANIFEST_MISMATCH, format!("{name}: {d}"));
    let opts = sl_wire::WireOptions::default().expect_type(MANIFEST_TYPE);
    sl_wire::verify_wire_value(mf, &opts).map_err(|e| mismatch(format!("manifest fails wire validation: {e}")))?;
    let seq = mf.u64_of("seq").ok_or_else(|| mismatch("manifest seq missing".into()))?;
    if seq != pin.s {
        return Err(mismatch(format!("manifest seq {seq} != m.s {}", pin.s)));
    }
    if mf.str_of("owner") != Some(name.as_str()) {
        return Err(mismatch("manifest owner != name".into()));
    }
    if let Some(n) = &view.network {
        if mf.str_of("network") != Some(n.as_str()) {
            return Err(mismatch("manifest network != chain network".into()));
        }
    }
    let mut role_policies = BTreeMap::new();
    if let Some(rp) = mf.get("role_policies").and_then(Value::as_object) {
        for (r, p) in rp.iter() {
            if let Some(RolePin::PolicyHash(h)) = resolved.value().role(r) {
                if &policy_sha256(p) == h {
                    role_policies.insert(r.clone(), p.clone());
                }
            }
        }
    }
    let disclosed = DisclosedKeys { role_policies: role_policies.clone(), entry_keys: Vec::new() };
    check_disjointness(resolved.value(), Some(resolved.owner_policy()), &disclosed)?;
    let anchoring_txid = resolved.steps.iter().rev().find(|s| s.value.manifest.as_ref() == Some(&pin)).map(|s| s.outpoint.txid.clone()).unwrap_or_else(|| resolved.target().outpoint.txid.clone());
    let out = ResolvedManifest { manifest: mf.clone(), sha256: pin.h.clone(), seq, anchoring_txid, role_policies };
    if let Some(j) = journal {
        check_manifest_head(j, resolved, &out)?;
        if record {
            record_manifest_head(j, resolved, &out)?;
        }
    }
    Ok(out)
}

fn sets_of(m: &Value) -> BTreeMap<String, (u64, String)> {
    let mut out = BTreeMap::new();
    if let Some(s) = m.get("sets").and_then(Value::as_object) {
        for (k, v) in s.iter() {
            if let (Some(q), Some(h)) = (v.u64_of("seq"), v.str_of("sha256")) {
                out.insert(k.clone(), (q, h.to_string()));
            }
        }
    }
    out
}

/// SL-IDEN-008 monotonicity against the journal head of `(name, registration)`: while the head's
/// `anchoring_txid` is on the active chain, `seq` must strictly increase (an identical
/// `(seq, sha256)` is idempotent), retained sets must not decrease (equal `seq` with a
/// different `sha256` refuses), and a removed set may only return with a higher `seq`
/// (`MANIFEST_ROLLBACK`). An orphaned anchoring txid lets the new active-chain manifest win.
pub fn check_manifest_head(journal: &FencedJournal, resolved: &ResolvedName, m: &ResolvedManifest) -> RResult<()> {
    let Some(head) = journal.state().manifest_head(&resolved.registration.key()) else { return Ok(()) };
    let rollback = |d: String| refuse(codes::MANIFEST_ROLLBACK, format!("{}: {d}", resolved.name));
    if head.seq == m.seq && head.sha256 == m.sha256 {
        return Ok(());
    }
    let anchored = match head.anchoring_txid_active {
        Some(a) => a,
        None => head.anchoring_txid.as_ref().is_none_or(|t| resolved.steps.iter().any(|s| &s.outpoint.txid == t)),
    };
    if !anchored {
        return Ok(());
    }
    if m.seq <= head.seq {
        return rollback(format!("manifest seq {} <= journaled head seq {}", m.seq, head.seq));
    }
    let new_sets = sets_of(&m.manifest);
    for (k, (old_seq, old_sha)) in &head.sets {
        if let Some((s, h)) = new_sets.get(k) {
            if s < old_seq || (s == old_seq && h != old_sha) {
                return rollback(format!("set {k} rolled back"));
            }
        }
    }
    for (k, mark) in &head.removed_sets {
        if let Some((s, _)) = new_sets.get(k) {
            if s <= mark {
                return rollback(format!("removed set {k} reintroduced without a higher seq"));
            }
        }
    }
    Ok(())
}

/// Journal a new manifest head (no-op if identical to the current head).
pub fn record_manifest_head(journal: &mut FencedJournal, resolved: &ResolvedName, m: &ResolvedManifest) -> RResult<()> {
    let prev: Option<ManifestHead> = journal.state().manifest_head(&resolved.registration.key()).cloned();
    if prev.as_ref().is_some_and(|h| h.seq == m.seq && h.sha256 == m.sha256) {
        return Ok(());
    }
    let new_sets = sets_of(&m.manifest);
    let mut removed: BTreeMap<String, u64> = prev.as_ref().map(|h| h.removed_sets.clone()).unwrap_or_default();
    if let Some(p) = &prev {
        for (k, (s, _)) in &p.sets {
            if !new_sets.contains_key(k) {
                let e = removed.entry(k.clone()).or_insert(*s);
                *e = (*e).max(*s);
            }
        }
    }
    let mut body = Map::new();
    body.insert("name", Value::from(resolved.name.as_str()));
    body.insert("registration", resolved.registration.to_value());
    body.insert("seq", Value::from(m.seq));
    body.insert("manifest_sha256", Value::from(m.sha256.as_str()));
    body.insert("anchoring_txid", Value::from(m.anchoring_txid.as_str()));
    if !new_sets.is_empty() {
        let mut s = Map::new();
        for (k, (q, h)) in &new_sets {
            s.insert(k.clone(), sl_core::obj! { "seq" => *q, "sha256" => h.as_str() });
        }
        body.insert("sets", Value::Object(s));
    }
    if !removed.is_empty() {
        let mut r = Map::new();
        for (k, q) in &removed {
            r.insert(k.clone(), Value::from(*q));
        }
        body.insert("removed_sets", Value::Object(r));
    }
    journal.append("manifest-head", Value::Object(body))?;
    Ok(())
}
