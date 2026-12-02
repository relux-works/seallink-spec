use super::schema::ACTIONS;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

fn decimal(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn bounds(v: &Value) -> Option<(u64, u64)> {
    let [a, b] = v.as_array()?.as_slice() else {
        return None;
    };
    let (a, b) = (decimal(a)?, decimal(b)?);
    (a <= b).then_some((a, b))
}

fn operator(p: &Value) -> Option<(&str, &Value)> {
    let map = p.as_object()?;
    if map.len() != 1 {
        return None;
    }
    map.iter().next().map(|(k, v)| (k.as_str(), v))
}

fn valid(op: &str, v: &Value) -> bool {
    match op {
        "in" | "not_in" => v.as_array().is_some_and(|xs| {
            (1..=256).contains(&xs.len())
                && xs.iter().all(Value::is_string)
                && xs.windows(2).all(|w| {
                    w[0].as_str()
                        .unwrap()
                        .encode_utf16()
                        .cmp(w[1].as_str().unwrap().encode_utf16())
                        .is_lt()
                })
        }),
        "range" => bounds(v).is_some(),
        "hash_eq" => v.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }),
        "eq" => v.is_string() || v.is_boolean(),
        "prefix" | "suffix" => v.as_str().is_some_and(|s| !s.is_empty()),
        _ => false,
    }
}

pub fn matches(pred: &Value, arg: &Value) -> bool {
    let Some((op, v)) = operator(pred) else {
        return false;
    };
    if !valid(op, v) {
        return false;
    }
    match op {
        "eq" => arg == v,
        "in" | "not_in" => arg.is_string() && (v.as_array().unwrap().contains(arg) == (op == "in")),
        "prefix" => arg
            .as_str()
            .is_some_and(|s| s.starts_with(v.as_str().unwrap())),
        "suffix" => arg
            .as_str()
            .is_some_and(|s| s.ends_with(v.as_str().unwrap())),
        "range" => {
            let (a, b) = bounds(v).unwrap();
            decimal(arg)
                .or_else(|| arg.as_u64().filter(|n| *n <= (1u64 << 53) - 1))
                .is_some_and(|n| (a..=b).contains(&n))
        }
        "hash_eq" => arg
            .as_str()
            .is_some_and(|s| format!("{:x}", Sha256::digest(s.as_bytes())) == v.as_str().unwrap()),
        _ => false,
    }
}

pub fn narrows(child: &Value, parent: &Value) -> bool {
    let (Some((p, pv)), Some((c, cv))) = (operator(parent), operator(child)) else {
        return false;
    };
    if !(valid(p, pv) && valid(c, cv)) {
        return false;
    }
    match (p, c) {
        ("eq", "eq") | ("hash_eq", "hash_eq") => pv == cv,
        ("not_in", "not_in") => pv
            .as_array()
            .unwrap()
            .iter()
            .all(|x| cv.as_array().unwrap().contains(x)),
        ("prefix", "prefix") | ("suffix", "suffix") => matches(parent, cv),
        ("range", "range") => {
            let (a, b) = bounds(pv).unwrap();
            let (x, y) = bounds(cv).unwrap();
            a <= x && y <= b
        }
        ("in" | "not_in" | "prefix" | "suffix" | "range", "eq") => matches(parent, cv),
        ("in" | "not_in" | "prefix" | "suffix" | "range", "in") => {
            cv.as_array().unwrap().iter().all(|x| matches(parent, x))
        }
        _ => false,
    }
}

pub(super) fn distinct_quota_keys(q: &Value) -> bool {
    let mut seen = HashSet::new();
    q.as_array().into_iter().flatten().all(|x| {
        seen.insert((
            x["kind"].as_str(),
            x["resource"].as_str(),
            x["unit"].as_str(),
            x["window"].as_str(),
        ))
    })
}

pub(super) fn valid_capability(cap: &Value) -> bool {
    if !distinct_quota_keys(&cap["quotas"]) {
        return false;
    }
    let action = ACTIONS["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["action"] == cap["action"]);
    cap["where"]
        .as_object()
        .into_iter()
        .flatten()
        .all(|(key, pred)| {
            let Some((op, v)) = operator(pred) else {
                return false;
            };
            valid(op, v)
                && action.is_none_or(|row| {
                    row["allowed_where_predicates"][key]
                        .as_array()
                        .is_some_and(|ops| ops.iter().any(|x| x == op))
                })
        })
}

pub(super) fn mechanical_terms(p: &Value) -> bool {
    p.get("terms_text").is_some()
        && p["capabilities"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|cap| {
                ACTIONS["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|x| x["action"] == cap["action"] && x["mechanical"] == true)
            })
}
