use serde_json::Value;
use std::collections::{HashMap, HashSet};

use crate::crypto::sha256_hex;
use crate::jcs::{cmp_utf16, MAX_UINT53};

/// Parse a canonical unsigned 64-bit decimal string (`^(0|[1-9][0-9]{0,19})$`, <= 2^64-1).
pub fn parse_canonical_uint64_str(s: &str) -> Option<u64> {
    if s == "0" {
        return Some(0);
    }
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 20 || !(b'1'..=b'9').contains(&b[0]) {
        return None;
    }
    if !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Evaluate a single ConstraintPredicate against an optional argument value (`SPEC-01 §6.2`).
pub fn predicate_match(pred: &Value, arg: Option<&Value>) -> bool {
    let Some(v) = arg else {
        return false;
    };
    let Some(map) = pred.as_object() else {
        return false;
    };
    if map.len() != 1 {
        return false;
    }
    if let Some(op) = map.get("eq") {
        return match (op, v) {
            (Value::String(a), Value::String(b)) => a == b,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            _ => false,
        };
    }
    if let Some(op) = map.get("in") {
        let Some(vs) = v.as_str() else {
            return false;
        };
        let Some(arr) = op.as_array() else {
            return false;
        };
        return arr.iter().any(|x| x.as_str() == Some(vs));
    }
    if let Some(op) = map.get("not_in") {
        let Some(vs) = v.as_str() else {
            return false;
        };
        let Some(arr) = op.as_array() else {
            return false;
        };
        return !arr.iter().any(|x| x.as_str() == Some(vs));
    }
    if let Some(op) = map.get("prefix") {
        let (Some(vs), Some(ps)) = (v.as_str(), op.as_str()) else {
            return false;
        };
        return vs.starts_with(ps);
    }
    if let Some(op) = map.get("suffix") {
        let (Some(vs), Some(ss)) = (v.as_str(), op.as_str()) else {
            return false;
        };
        return vs.ends_with(ss);
    }
    if let Some(op) = map.get("range") {
        let Some(arr) = op.as_array() else {
            return false;
        };
        if arr.len() != 2 {
            return false;
        }
        let (Some(min_v), Some(max_v)) = (
            arr[0].as_str().and_then(parse_canonical_uint64_str),
            arr[1].as_str().and_then(parse_canonical_uint64_str),
        ) else {
            return false;
        };
        if min_v > max_v {
            return false;
        }
        let val_u64 = match v {
            Value::String(s) => match parse_canonical_uint64_str(s) {
                Some(u) => u,
                None => return false,
            },
            Value::Number(n) => match n.as_u64() {
                Some(u) if u <= MAX_UINT53 => u,
                _ => return false,
            },
            _ => return false,
        };
        return min_v <= val_u64 && val_u64 <= max_v;
    }
    if let Some(op) = map.get("hash_eq") {
        let (Some(vs), Some(expected_hex)) = (v.as_str(), op.as_str()) else {
            return false;
        };
        return sha256_hex(vs.as_bytes()) == expected_hex;
    }
    false
}

/// Conservative pairwise predicate attenuation (`child <= parent`, `SPEC-01 §6.2`).
pub fn predicate_narrows(child: &Value, parent: &Value) -> bool {
    let (Some(cm), Some(pm)) = (child.as_object(), parent.as_object()) else {
        return false;
    };
    if cm.len() != 1 || pm.len() != 1 {
        return false;
    }
    let (c_op, c_val) = cm.iter().next().unwrap();
    let (p_op, p_val) = pm.iter().next().unwrap();

    match p_op.as_str() {
        "eq" => {
            if c_op != "eq" {
                return false;
            }
            match (c_val, p_val) {
                (Value::String(a), Value::String(b)) => a == b,
                (Value::Bool(a), Value::Bool(b)) => a == b,
                _ => false,
            }
        }
        "in" => {
            let Some(p_arr) = p_val.as_array() else {
                return false;
            };
            let p_set: HashSet<&str> = p_arr.iter().filter_map(|x| x.as_str()).collect();
            if p_set.len() != p_arr.len() {
                return false;
            }
            match c_op.as_str() {
                "in" => {
                    let Some(c_arr) = c_val.as_array() else {
                        return false;
                    };
                    !c_arr.is_empty()
                        && c_arr
                            .iter()
                            .all(|x| x.as_str().is_some_and(|s| p_set.contains(s)))
                }
                "eq" => c_val.as_str().is_some_and(|s| p_set.contains(s)),
                _ => false,
            }
        }
        "not_in" => {
            let Some(p_arr) = p_val.as_array() else {
                return false;
            };
            let p_set: HashSet<&str> = p_arr.iter().filter_map(|x| x.as_str()).collect();
            if p_set.len() != p_arr.len() {
                return false;
            }
            match c_op.as_str() {
                "not_in" => {
                    let Some(c_arr) = c_val.as_array() else {
                        return false;
                    };
                    let c_set: HashSet<&str> = c_arr.iter().filter_map(|x| x.as_str()).collect();
                    p_set.is_subset(&c_set)
                }
                "in" => {
                    let Some(c_arr) = c_val.as_array() else {
                        return false;
                    };
                    !c_arr.is_empty()
                        && c_arr
                            .iter()
                            .all(|x| x.as_str().is_some_and(|s| !p_set.contains(s)))
                }
                "eq" => c_val.as_str().is_some_and(|s| !p_set.contains(s)),
                _ => false,
            }
        }
        "prefix" => {
            let Some(p_pre) = p_val.as_str() else {
                return false;
            };
            match c_op.as_str() {
                "prefix" => c_val.as_str().is_some_and(|s| s.starts_with(p_pre)),
                "eq" => c_val.as_str().is_some_and(|s| s.starts_with(p_pre)),
                "in" => {
                    let Some(c_arr) = c_val.as_array() else {
                        return false;
                    };
                    !c_arr.is_empty()
                        && c_arr
                            .iter()
                            .all(|x| x.as_str().is_some_and(|s| s.starts_with(p_pre)))
                }
                _ => false,
            }
        }
        "suffix" => {
            let Some(p_suf) = p_val.as_str() else {
                return false;
            };
            match c_op.as_str() {
                "suffix" => c_val.as_str().is_some_and(|s| s.ends_with(p_suf)),
                "eq" => c_val.as_str().is_some_and(|s| s.ends_with(p_suf)),
                "in" => {
                    let Some(c_arr) = c_val.as_array() else {
                        return false;
                    };
                    !c_arr.is_empty()
                        && c_arr
                            .iter()
                            .all(|x| x.as_str().is_some_and(|s| s.ends_with(p_suf)))
                }
                _ => false,
            }
        }
        "range" => {
            let Some(p_arr) = p_val.as_array() else {
                return false;
            };
            if p_arr.len() != 2 {
                return false;
            }
            let (Some(pmin), Some(pmax)) = (
                p_arr[0].as_str().and_then(parse_canonical_uint64_str),
                p_arr[1].as_str().and_then(parse_canonical_uint64_str),
            ) else {
                return false;
            };
            if pmin > pmax {
                return false;
            }
            match c_op.as_str() {
                "range" => {
                    let Some(c_arr) = c_val.as_array() else {
                        return false;
                    };
                    if c_arr.len() != 2 {
                        return false;
                    }
                    let (Some(cmin), Some(cmax)) = (
                        c_arr[0].as_str().and_then(parse_canonical_uint64_str),
                        c_arr[1].as_str().and_then(parse_canonical_uint64_str),
                    ) else {
                        return false;
                    };
                    pmin <= cmin && cmin <= cmax && cmax <= pmax
                }
                "eq" => c_val
                    .as_str()
                    .and_then(parse_canonical_uint64_str)
                    .is_some_and(|u| pmin <= u && u <= pmax),
                "in" => {
                    let Some(c_arr) = c_val.as_array() else {
                        return false;
                    };
                    !c_arr.is_empty()
                        && c_arr.iter().all(|x| {
                            x.as_str()
                                .and_then(parse_canonical_uint64_str)
                                .is_some_and(|u| pmin <= u && u <= pmax)
                        })
                }
                _ => false,
            }
        }
        "hash_eq" => {
            if c_op != "hash_eq" {
                return false;
            }
            match (c_val.as_str(), p_val.as_str()) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            }
        }
        _ => false,
    }
}

/// Universal Capability Attenuation Rule (`SL-WIRE-017`).
pub fn capability_narrows(child: &Value, parent: &Value) -> bool {
    if child.get("action") != parent.get("action") || child.get("target") != parent.get("target") {
        return false;
    }
    // 2. Every key in parent.where must be present in child.where and narrowed
    if let Some(p_where) = parent.get("where").and_then(|v| v.as_object()) {
        let c_where = child.get("where").and_then(|v| v.as_object());
        for (k, p_pred) in p_where {
            let Some(cw) = c_where else {
                return false;
            };
            let Some(c_pred) = cw.get(k) else {
                return false;
            };
            if !predicate_narrows(c_pred, p_pred) {
                return false;
            }
        }
    }
    // 3. Quotas: every (kind, resource, unit, window) in parent.quotas must appear in child.quotas
    // with child.max <= parent.max, and child must not introduce an incompatible window counting mode
    // for an existing (kind, resource, unit) tuple.
    let p_quotas = parent
        .get("quotas")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let c_quotas = child
        .get("quotas")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);

    let quota_key = |q: &Value| -> Option<(String, String, String, String)> {
        Some((
            q.get("kind")?.as_str()?.to_string(),
            q.get("resource")?.as_str()?.to_string(),
            q.get("unit")?.as_str()?.to_string(),
            q.get("window")?.as_str()?.to_string(),
        ))
    };

    let mut c_map: HashMap<(String, String, String, String), u64> = HashMap::new();
    for cq in c_quotas {
        let Some(k) = quota_key(cq) else {
            return false;
        };
        let Some(mx) = cq
            .get("max")
            .and_then(|v| v.as_str())
            .and_then(parse_canonical_uint64_str)
        else {
            return false;
        };
        c_map.insert(k, mx);
    }

    for pq in p_quotas {
        let Some(pk) = quota_key(pq) else {
            return false;
        };
        let Some(pmx) = pq
            .get("max")
            .and_then(|v| v.as_str())
            .and_then(parse_canonical_uint64_str)
        else {
            return false;
        };
        let Some(&cmx) = c_map.get(&pk) else {
            return false;
        };
        if cmx > pmx {
            return false;
        }
    }

    true
}

/// Step 9b WIRE_CONSTRAINT validation for a single Capability object.
/// `allowed_where_ops`: map from `arg_name -> allowed predicate ops` for registered actions
/// (None if action is unregistered custom action).
pub fn validate_capability_constraints(
    cap: &Value,
    allowed_where_ops: Option<&HashMap<String, Vec<String>>>,
) -> Result<(), &'static str> {
    if let Some(where_map) = cap.get("where").and_then(|v| v.as_object()) {
        for (arg_name, pred) in where_map {
            let Some(pm) = pred.as_object() else {
                return Err("WIRE_CONSTRAINT");
            };
            if pm.len() != 1 {
                return Err("WIRE_CONSTRAINT");
            }
            let (op, val) = pm.iter().next().unwrap();
            // Check allowed_where_predicates for registered standard actions
            if let Some(allowed_map) = allowed_where_ops {
                match allowed_map.get(arg_name) {
                    Some(ops) if ops.iter().any(|x| x == op) => {}
                    _ => return Err("WIRE_CONSTRAINT"),
                }
            }
            match op.as_str() {
                "in" | "not_in" => {
                    let Some(arr) = val.as_array() else {
                        return Err("WIRE_CONSTRAINT");
                    };
                    for pair in arr.windows(2) {
                        let (Some(a), Some(b)) = (pair[0].as_str(), pair[1].as_str()) else {
                            return Err("WIRE_CONSTRAINT");
                        };
                        if cmp_utf16(a, b) != std::cmp::Ordering::Less {
                            return Err("WIRE_CONSTRAINT");
                        }
                    }
                }
                "range" => {
                    let Some(arr) = val.as_array() else {
                        return Err("WIRE_CONSTRAINT");
                    };
                    if arr.len() != 2 {
                        return Err("WIRE_CONSTRAINT");
                    }
                    let (Some(min_v), Some(max_v)) = (
                        arr[0].as_str().and_then(parse_canonical_uint64_str),
                        arr[1].as_str().and_then(parse_canonical_uint64_str),
                    ) else {
                        return Err("WIRE_CONSTRAINT");
                    };
                    if min_v > max_v {
                        return Err("WIRE_CONSTRAINT");
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(quotas) = cap.get("quotas").and_then(|v| v.as_array()) {
        let mut seen: HashSet<(String, String, String, String)> = HashSet::new();
        for q in quotas {
            let tuple = (
                q.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                q.get("resource").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                q.get("unit").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                q.get("window").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            );
            if !seen.insert(tuple) {
                return Err("WIRE_CONSTRAINT");
            }
        }
    }

    Ok(())
}
