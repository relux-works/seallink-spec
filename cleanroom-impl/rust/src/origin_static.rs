//! Chain-independent structural invariants of origin / guardianship objects
//! (SPEC-04 §2.1 item 4, §3.2 SL-ORIG-016, §3.5 SL-ORIG-015, §6 SL-ORIG-013).

use crate::json::{jcs, Map, Value};
use crate::script::{branch_spec, Branch, Code};
use crate::wire::guardian_integer_invariants;
use std::collections::BTreeSet;

fn branch_policy(template: &str, x: &Value, y: &Value) -> Value {
    let lt = match (x, y) {
        (Value::Str(a), Value::Str(b)) => a < b,
        _ => jcs(x) < jcs(y),
    };
    let (a, b) = if lt { (x, y) } else { (y, x) };
    let mut keys = Map::new();
    keys.insert("a".into(), a.clone());
    keys.insert("b".into(), b.clone());
    let mut p = Map::new();
    p.insert("kind".into(), Value::s("branch"));
    p.insert("template".into(), Value::s(template));
    p.insert("keys".into(), Value::Obj(keys));
    Value::Obj(p)
}

/// Canonical `both_of_2(x, y)` ScriptPolicy with canonical pair ordering.
pub fn both_of_2(x: &Value, y: &Value) -> Value {
    branch_policy("both_of_2", x, y)
}

/// Canonical `either_of_2(x, y)` ScriptPolicy with canonical pair ordering.
pub fn either_of_2(x: &Value, y: &Value) -> Value {
    branch_policy("either_of_2", x, y)
}

fn spec_keys(v: &Value) -> Vec<Vec<u8>> {
    match branch_spec(v) {
        Ok(Branch::Key(k)) => vec![k],
        Ok(Branch::Multi(_, ks)) => ks,
        Err(_) => vec![],
    }
}

/// `disposer_pk != arbiter_pk`: distinct canonical BranchKeySpec AND disjoint key sets
/// (compared by 32-byte x-coordinate).
pub fn independent(disposer: &Value, arbiter: &Value) -> bool {
    if disposer == arbiter {
        return false;
    }
    let d = spec_keys(disposer);
    let a = spec_keys(arbiter);
    !d.iter().any(|x| a.iter().any(|y| x[1..] == y[1..]))
}

fn outpoint_key(o: &Value) -> Option<(String, u64)> {
    Some((o.str_at("txid")?.to_string(), o.u64_at("vout")?))
}

/// SL-ORIG-016 over an origin `guardian_policy` (or a `seallink-guardian-roster/1` payload).
/// `prev` supplies the previous revision's `disposer_pk`/`arbiter_pk` for roster transitions.
pub fn guardian_policy_consistency(policy: &Value, prev: Option<&Value>) -> Result<(), Code> {
    guardian_integer_invariants(policy)?;
    let disposer = policy.get("disposer_pk");
    let arbiter = policy.get("arbiter_pk");
    if let (Some(d), Some(a)) = (disposer, arbiter) {
        if !independent(d, a) {
            return Err("ORIGIN_UNVERIFIED");
        }
    }
    // distinct outpoints inside the policy
    let mut seen = BTreeSet::new();
    if let Some(rs) = policy.get("roster_seal") {
        if let Some(k) = outpoint_key(rs) {
            seen.insert(k);
        }
    }
    if let Some(slots) = policy.arr_at("slots") {
        for s in slots {
            for f in ["vacant_utxo", "active_outpoint", "vacant_outpoint"] {
                if let Some(k) = s.get(f).and_then(outpoint_key) {
                    if !seen.insert(k) {
                        return Err("ORIGIN_UNVERIFIED");
                    }
                }
            }
        }
    }
    if let (Some(d), Some(a)) = (disposer, arbiter) {
        let want = both_of_2(d, a);
        if let Some(rs) = policy.path("roster_seal.script_policy") {
            if rs != &want {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
        }
        if let Some(np) = policy.get("next_roster_policy") {
            if np != &want {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
        }
        let rotated = prev
            .map(|p| p.get("disposer_pk") != Some(d) || p.get("arbiter_pk") != Some(a))
            .unwrap_or(false);
        if let Some(slots) = policy.arr_at("slots") {
            for s in slots {
                if let Some(nv) = s.get("new_vacant_policy") {
                    if nv != &want {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                }
                if rotated && matches!(s.str_at("action"), Some("retain_active") | Some("retain_vacant")) {
                    return Err("CHAIN_SCRIPT_UNSUPPORTED");
                }
            }
        }
    }
    Ok(())
}

/// Chain-independent structural invariants of a `seallink-origin/1` payload beyond Step 9b.
pub fn origin_structure(p: &Value) -> Result<(), Code> {
    // pairwise-distinct declared seal outpoints
    let mut seen = BTreeSet::new();
    let mut seals: Vec<&Value> = Vec::new();
    for f in ["binding_seal", "status_seal"] {
        if let Some(s) = p.get(f) {
            seals.push(s);
        }
    }
    if let Some(s) = p.path("guardian_policy.roster_seal") {
        seals.push(s);
    }
    if let Some(s) = p.path("name_recovery.recovery_seal") {
        seals.push(s);
    }
    for s in seals {
        if let Some(k) = outpoint_key(s) {
            if !seen.insert(k) {
                return Err("ORIGIN_UNVERIFIED");
            }
        }
    }
    if let Some(slots) = p.path("guardian_policy.slots").and_then(|x| x.as_arr()) {
        for s in slots {
            if let Some(k) = s.get("vacant_utxo").and_then(outpoint_key) {
                if !seen.insert(k) {
                    return Err("ORIGIN_UNVERIFIED");
                }
            }
        }
    }
    if let Some(gp) = p.get("guardian_policy") {
        guardian_policy_consistency(gp, None)?;
    }
    if let Some(nr) = p.get("name_recovery") {
        if nr.str_at("mode") == Some("dual_party_delayed") {
            if let (Some(d), Some(a)) = (nr.get("disposer_pk"), nr.get("arbiter_pk")) {
                if !independent(d, a) {
                    return Err("ORIGIN_UNVERIFIED");
                }
                if nr.path("recovery_seal.script_policy") != Some(&both_of_2(d, a)) {
                    return Err("CHAIN_SCRIPT_UNSUPPORTED");
                }
            }
        }
    }
    Ok(())
}

/// Text-vs-effect invariant (SPEC-06 §1.5): mechanical executors refuse `terms_text`.
pub fn grant_text_forbidden(reg: &crate::registry::Registry, grant_payload: &Value) -> bool {
    if !grant_payload.has("terms_text") {
        return false;
    }
    grant_payload
        .arr_at("capabilities")
        .map(|caps| {
            caps.iter().any(|c| {
                c.str_at("action")
                    .map(|a| reg.action(a).map(|p| p.flag("mechanical")).unwrap_or(true))
                    .unwrap_or(true)
            })
        })
        .unwrap_or(false)
}
