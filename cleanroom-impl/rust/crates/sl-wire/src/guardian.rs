//! SPEC-04 §3.2 guardianship consistency invariants (`SL-ORIG-016`) and the origin seal rules
//! of SPEC-04 §2.1 item 4, as pure structural checks over one object (plus, for roster
//! transitions, the previous roster revision).
//!
//! Precedence (SL-ORIG-016 item order):
//! 1. quorum bounds and monotonicity, exact slot coverage → `WIRE_INTEGER` ([`check_quorums_and_slots`]);
//! 2. pairwise-distinct seal outpoints, `disposer_pk != arbiter_pk` → `ORIGIN_UNVERIFIED`;
//! 3. `both_of_2(disposer_pk, arbiter_pk)` script binding and rotation `retain_*` ban → `CHAIN_SCRIPT_UNSUPPORTED`.

use sl_core::{codes, Value, WireError};
use std::collections::BTreeSet;

/// The closed linear `GuardianEventClass` order.
pub const EVENT_CLASSES: [&str; 4] = ["routine_read", "effect_grant", "contract_assent", "custody_change"];

fn wi(msg: impl Into<String>) -> WireError {
    WireError::new(codes::WIRE_INTEGER, msg)
}
fn ou(msg: impl Into<String>) -> WireError {
    WireError::new(codes::ORIGIN_UNVERIFIED, msg)
}
fn cs(msg: impl Into<String>) -> WireError {
    WireError::new(codes::CHAIN_SCRIPT_UNSUPPORTED, msg)
}

/// `required(E) = max(min, ceil(num * revision_size / den))` (SPEC-04 §3.1 item 3).
pub fn required_slots(q: &Value, revision_size: u64) -> Option<u64> {
    let num = q.u64_of("num")?;
    let den = q.u64_of("den")?;
    let min = q.u64_of("min")?;
    if den == 0 {
        return None;
    }
    let prod = num.checked_mul(revision_size)?;
    Some(min.max(prod.div_ceil(den)))
}

/// SL-ORIG-016 items 1–2 (integer part) on a `guardian_policy` / roster payload:
/// `1 <= num <= den <= 32`, `1 <= min <= revision_size`, monotonic `required(E)`,
/// `len(slots) == revision_size`, distinct slot numbers equal to `{1..revision_size}`.
pub fn check_quorums_and_slots(gp: &Value) -> Result<(), WireError> {
    let rs = gp.u64_of("revision_size").ok_or_else(|| wi("revision_size missing"))?;
    let quorums = gp.get("quorums").ok_or_else(|| wi("quorums missing"))?;
    let mut prev_req = 0u64;
    for class in EVENT_CLASSES {
        let q = quorums.get(class).ok_or_else(|| wi(format!("quorum {class} missing")))?;
        let (num, den, min) = (q.u64_of("num"), q.u64_of("den"), q.u64_of("min"));
        let (Some(num), Some(den), Some(min)) = (num, den, min) else {
            return Err(wi(format!("quorum {class} malformed")));
        };
        if !(1 <= num && num <= den && den <= 32) {
            return Err(wi(format!("quorum {class}: need 1 <= num <= den <= 32")));
        }
        if !(1 <= min && min <= rs) {
            return Err(wi(format!("quorum {class}: need 1 <= min <= revision_size")));
        }
        let req = required_slots(q, rs).ok_or_else(|| wi("quorum arithmetic"))?;
        if req < prev_req {
            return Err(wi(format!("quorum {class}: required() not monotonic")));
        }
        prev_req = req;
    }
    let slots = gp.arr_of("slots");
    if slots.len() as u64 != rs {
        return Err(wi(format!("len(slots) {} != revision_size {rs}", slots.len())));
    }
    let nums: BTreeSet<u64> = slots.iter().filter_map(|s| s.u64_of("slot")).collect();
    if nums.len() != slots.len() || nums != (1..=rs).collect() {
        return Err(wi("slot numbers must be exactly {1..revision_size}"));
    }
    Ok(())
}

/// Canonical bytes of a `BranchKeySpec` (string key or `{m, pks}`).
fn spec_jcs(v: &Value) -> Vec<u8> {
    v.to_jcs()
}

/// Every compressed key of a `BranchKeySpec`.
fn spec_keys(v: &Value) -> Vec<&str> {
    match v {
        Value::String(s) => vec![s.as_str()],
        Value::Object(_) => v.arr_of("pks").iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// `disposer != arbiter`: distinct canonical specs and disjoint key sets (`ORIGIN_UNVERIFIED`).
fn check_key_independence(what: &str, disposer: Option<&Value>, arbiter: Option<&Value>) -> Result<(), WireError> {
    let (Some(d), Some(a)) = (disposer, arbiter) else { return Ok(()) };
    if spec_jcs(d) == spec_jcs(a) {
        return Err(ou(format!("{what}: disposer_pk == arbiter_pk")));
    }
    let dk: BTreeSet<&str> = spec_keys(d).into_iter().collect();
    if spec_keys(a).iter().any(|k| dk.contains(k)) {
        return Err(ou(format!("{what}: disposer_pk and arbiter_pk share a key")));
    }
    Ok(())
}

/// `true` iff `policy` is exactly `both_of_2` over `{x, y}` (canonical `a < b` order is the
/// ScriptPolicy rule; here the pair is compared as a set).
pub fn is_both_of_2(policy: &Value, x: &Value, y: &Value) -> bool {
    if policy.str_of("kind") != Some("branch") || policy.str_of("template") != Some("both_of_2") {
        return false;
    }
    let Some(keys) = policy.get("keys") else { return false };
    let (Some(a), Some(b)) = (keys.get("a"), keys.get("b")) else { return false };
    let (a, b, x, y) = (spec_jcs(a), spec_jcs(b), spec_jcs(x), spec_jcs(y));
    (a == x && b == y) || (a == y && b == x)
}

fn outpoint_key(v: &Value) -> Option<(String, u64)> {
    Some((v.str_of("txid")?.to_string(), v.u64_of("vout")?))
}

/// SL-ORIG-016 items 2–3 (non-integer part) on a `guardian_policy` or roster payload:
/// key independence (`ORIGIN_UNVERIFIED`), then `roster_seal.script_policy`,
/// `next_roster_policy` and every `new_vacant_policy` = `both_of_2(disposer_pk, arbiter_pk)`,
/// and (with `prev`) the rotation ban on `retain_active` / `retain_vacant` (`CHAIN_SCRIPT_UNSUPPORTED`).
pub fn check_policy_bindings(gp: &Value, prev: Option<&Value>) -> Result<(), WireError> {
    check_key_independence("guardian_policy", gp.get("disposer_pk"), gp.get("arbiter_pk"))?;
    let (Some(d), Some(a)) = (gp.get("disposer_pk"), gp.get("arbiter_pk")) else {
        return Ok(());
    };
    if let Some(sp) = gp.get("roster_seal").and_then(|s| s.get("script_policy")) {
        if !is_both_of_2(sp, d, a) {
            return Err(cs("roster_seal.script_policy != both_of_2(disposer_pk, arbiter_pk)"));
        }
    }
    if let Some(sp) = gp.get("next_roster_policy") {
        if !is_both_of_2(sp, d, a) {
            return Err(cs("next_roster_policy != both_of_2(disposer_pk, arbiter_pk)"));
        }
    }
    for s in gp.arr_of("slots") {
        if let Some(sp) = s.get("new_vacant_policy") {
            if !is_both_of_2(sp, d, a) {
                return Err(cs("new_vacant_policy != both_of_2(disposer_pk, arbiter_pk)"));
            }
        }
    }
    if let Some(p) = prev {
        let rotated = p.get("disposer_pk").map(spec_jcs) != Some(spec_jcs(d)) || p.get("arbiter_pk").map(spec_jcs) != Some(spec_jcs(a));
        if rotated {
            for s in gp.arr_of("slots") {
                if matches!(s.str_of("action"), Some("retain_active" | "retain_vacant")) {
                    return Err(cs("retain_* forbidden when disposer_pk / arbiter_pk changes"));
                }
            }
        }
    }
    Ok(())
}

/// All SL-ORIG-016 invariants on a `guardian_policy` or roster payload, in precedence order
/// (`WIRE_INTEGER` → `ORIGIN_UNVERIFIED` → `CHAIN_SCRIPT_UNSUPPORTED`). `prev` is the previous
/// roster revision (or the origin `guardian_policy`) for transition checks.
// SPEC-GAP WIRE-G13: item-order precedence.
pub fn check_guardian_consistency(gp: &Value, prev: Option<&Value>) -> Result<(), WireError> {
    check_quorums_and_slots(gp)?;
    let mut seen = BTreeSet::new();
    let mut outs: Vec<&Value> = Vec::new();
    if let Some(r) = gp.get("roster_seal") {
        outs.push(r);
    }
    for s in gp.arr_of("slots") {
        if let Some(v) = s.get("vacant_utxo") {
            outs.push(v);
        }
    }
    for o in outs {
        if let Some(k) = outpoint_key(o) {
            if !seen.insert(k) {
                return Err(ou("duplicate seal outpoint"));
            }
        }
    }
    check_policy_bindings(gp, prev)
}

/// Origin-certificate structural rules (SPEC-04 §2.1 item 4, §3.2 items 2–3) on a
/// `seallink-origin/1` **payload**, excluding the integer part (run in Step 9b.1):
/// pairwise-distinct seal outpoints, key independence on `guardian_policy` and
/// `name_recovery` (`ORIGIN_UNVERIFIED`), then `both_of_2` script binding of `roster_seal` and
/// `recovery_seal` (`CHAIN_SCRIPT_UNSUPPORTED`).
pub fn check_origin_structure(payload: &Value) -> Result<(), WireError> {
    let gp = payload.get("guardian_policy");
    let nr = payload.get("name_recovery");
    let mut outs: Vec<&Value> = Vec::new();
    for k in ["binding_seal", "status_seal"] {
        if let Some(v) = payload.get(k) {
            outs.push(v);
        }
    }
    if let Some(g) = gp {
        if let Some(v) = g.get("roster_seal") {
            outs.push(v);
        }
    }
    if let Some(v) = nr.and_then(|n| n.get("recovery_seal")) {
        outs.push(v);
    }
    if let Some(g) = gp {
        for s in g.arr_of("slots") {
            if let Some(v) = s.get("vacant_utxo") {
                outs.push(v);
            }
        }
    }
    let mut seen = BTreeSet::new();
    for o in outs {
        if let Some(k) = outpoint_key(o) {
            if !seen.insert(k) {
                return Err(ou("origin seals must have pairwise-distinct outpoints"));
            }
        }
    }
    if let Some(g) = gp {
        check_key_independence("guardian_policy", g.get("disposer_pk"), g.get("arbiter_pk"))?;
    }
    if let Some(n) = nr {
        check_key_independence("name_recovery", n.get("disposer_pk"), n.get("arbiter_pk"))?;
    }
    if let Some(g) = gp {
        check_policy_bindings(g, None)?;
    }
    if let Some(n) = nr {
        if let (Some(d), Some(a), Some(sp)) = (n.get("disposer_pk"), n.get("arbiter_pk"), n.get("recovery_seal").and_then(|s| s.get("script_policy"))) {
            if !is_both_of_2(sp, d, a) {
                return Err(cs("recovery_seal.script_policy != both_of_2(disposer_pk, arbiter_pk)"));
            }
        }
    }
    Ok(())
}
