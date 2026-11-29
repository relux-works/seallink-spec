//! Constraint Algebra (SPEC-01 §6): the seven predicates, invocation match, and conservative
//! pairwise attenuation.

use crate::hash::{hex, sha256};
use crate::json::Value;

/// Canonical `uint64_str` (exact grammar, <= 2^64 - 1).
pub fn parse_u64_str(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn op_of(pred: &Value) -> Option<(&str, &Value)> {
    let o = pred.as_obj()?;
    if o.len() != 1 {
        return None;
    }
    let (k, v) = o.iter().next()?;
    Some((k.as_str(), v))
}

fn range_of(v: &Value) -> Option<(u64, u64)> {
    let a = v.as_arr()?;
    if a.len() != 2 {
        return None;
    }
    Some((parse_u64_str(a[0].as_str()?)?, parse_u64_str(a[1].as_str()?)?))
}

fn strs(v: &Value) -> Option<Vec<&str>> {
    v.as_arr()?.iter().map(|x| x.as_str()).collect()
}

/// Does invocation argument `arg` satisfy `pred`? A missing argument never matches.
pub fn matches(pred: &Value, arg: Option<&Value>) -> bool {
    let arg = match arg {
        Some(a) => a,
        None => return false,
    };
    let (op, operand) = match op_of(pred) {
        Some(x) => x,
        None => return false,
    };
    match op {
        "eq" => match (operand, arg) {
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            _ => false,
        },
        "in" => match (strs(operand), arg.as_str()) {
            (Some(set), Some(v)) => set.contains(&v),
            _ => false,
        },
        "not_in" => match (strs(operand), arg.as_str()) {
            (Some(set), Some(v)) => !set.contains(&v),
            _ => false,
        },
        "prefix" => match (operand.as_str(), arg.as_str()) {
            (Some(p), Some(v)) => v.starts_with(p),
            _ => false,
        },
        "suffix" => match (operand.as_str(), arg.as_str()) {
            (Some(p), Some(v)) => v.ends_with(p),
            _ => false,
        },
        "range" => {
            let (lo, hi) = match range_of(operand) {
                Some(r) => r,
                None => return false,
            };
            let n = match arg {
                Value::Str(s) => parse_u64_str(s),
                Value::Int(i) if *i <= crate::json::MAX_UINT53 => Some(*i),
                _ => None,
            };
            matches!(n, Some(n) if lo <= n && n <= hi)
        }
        "hash_eq" => match (operand.as_str(), arg.as_str()) {
            (Some(h), Some(v)) => hex(&sha256(v.as_bytes())) == h,
            _ => false,
        },
        _ => false,
    }
}

/// Conservative attenuation `child <= parent` (SPEC-01 §6.2 table; no syntactic rewriting).
pub fn narrows(child: &Value, parent: &Value) -> bool {
    let (pop, pv) = match op_of(parent) {
        Some(x) => x,
        None => return false,
    };
    let (cop, cv) = match op_of(child) {
        Some(x) => x,
        None => return false,
    };
    match pop {
        "eq" => cop == "eq" && cv == pv && cv.type_name() == pv.type_name(),
        "in" => {
            let ps = match strs(pv) {
                Some(s) => s,
                None => return false,
            };
            match cop {
                "in" => strs(cv).map(|cs| cs.iter().all(|x| ps.contains(x))).unwrap_or(false),
                "eq" => cv.as_str().map(|x| ps.contains(&x)).unwrap_or(false),
                _ => false,
            }
        }
        "not_in" => {
            let ps = match strs(pv) {
                Some(s) => s,
                None => return false,
            };
            match cop {
                "not_in" => strs(cv).map(|cs| ps.iter().all(|x| cs.contains(x))).unwrap_or(false),
                "in" => strs(cv).map(|cs| cs.iter().all(|x| !ps.contains(x))).unwrap_or(false),
                "eq" => cv.as_str().map(|x| !ps.contains(&x)).unwrap_or(false),
                _ => false,
            }
        }
        "prefix" | "suffix" => {
            let p = match pv.as_str() {
                Some(p) => p,
                None => return false,
            };
            let ok = |x: &str| if pop == "prefix" { x.starts_with(p) } else { x.ends_with(p) };
            if cop == pop {
                return cv.as_str().map(ok).unwrap_or(false);
            }
            match cop {
                "eq" => cv.as_str().map(ok).unwrap_or(false),
                "in" => strs(cv).map(|cs| cs.iter().all(|x| ok(x))).unwrap_or(false),
                _ => false,
            }
        }
        "range" => {
            let (lo, hi) = match range_of(pv) {
                Some(r) => r,
                None => return false,
            };
            let inr = |x: &str| matches!(parse_u64_str(x), Some(n) if lo <= n && n <= hi);
            match cop {
                "range" => matches!(range_of(cv), Some((a, b)) if lo <= a && a <= b && b <= hi),
                "eq" => cv.as_str().map(inr).unwrap_or(false),
                "in" => strs(cv).map(|cs| cs.iter().all(|x| inr(x))).unwrap_or(false),
                _ => false,
            }
        }
        "hash_eq" => cop == "hash_eq" && cv == pv,
        _ => false,
    }
}

fn quota_key(q: &Value) -> (String, String, String, String) {
    (
        q.str_at("kind").unwrap_or("").to_string(),
        q.str_at("resource").unwrap_or("").to_string(),
        q.str_at("unit").unwrap_or("").to_string(),
        q.str_at("window").unwrap_or("").to_string(),
    )
}

/// Universal Capability Attenuation Rule (SL-WIRE-017): does `c` narrow `p`?
pub fn capability_narrows(c: &Value, p: &Value) -> bool {
    if c.str_at("action") != p.str_at("action") || c.str_at("target") != p.str_at("target") {
        return false;
    }
    if let Some(Value::Obj(pw)) = p.get("where") {
        for (k, pp) in pw {
            match c.get("where").and_then(|w| w.get(k)) {
                Some(cp) if narrows(cp, pp) => {}
                _ => return false,
            }
        }
    }
    let pq: Vec<&Value> = p.arr_at("quotas").map(|a| a.iter().collect()).unwrap_or_default();
    let cq: Vec<&Value> = c.arr_at("quotas").map(|a| a.iter().collect()).unwrap_or_default();
    for q in &pq {
        let k = quota_key(q);
        let pm = q.str_at("max").and_then(parse_u64_str);
        match cq.iter().find(|x| quota_key(x) == k) {
            Some(m) => match (m.str_at("max").and_then(parse_u64_str), pm) {
                (Some(cm), Some(pm)) if cm <= pm => {}
                _ => return false,
            },
            None => return false,
        }
    }
    // No quota with an incompatible window counting mode for a (kind, resource, unit) the
    // parent already meters.
    for q in &cq {
        let (k, r, u, w) = quota_key(q);
        for pqv in &pq {
            let (pk, pr, pu, pw) = quota_key(pqv);
            if k == pk && r == pr && u == pu && w != pw {
                let mode = |s: &str| s.split(':').next().unwrap_or("").to_string();
                if mode(&w) != mode(&pw) {
                    return false;
                }
            }
        }
    }
    true
}
