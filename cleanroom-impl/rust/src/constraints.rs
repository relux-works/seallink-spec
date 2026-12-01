use crate::{schema, wire, Case, Outcome};
use serde_json::Value;
use std::collections::HashSet;

fn operation(pred: &Value) -> Option<(&str, &Value)> {
    let obj = pred.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    obj.iter().next().map(|(k, v)| (k.as_str(), v))
}

fn decimal(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    if s.len() > 1 && s.starts_with('0') || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}
fn range(v: &Value) -> Option<(u64, u64)> {
    let a = v.as_array()?;
    if a.len() != 2 {
        return None;
    }
    let pair = (decimal(&a[0])?, decimal(&a[1])?);
    (pair.0 <= pair.1).then_some(pair)
}
pub fn well_formed(pred: &Value) -> bool {
    let Some((op, v)) = operation(pred) else {
        return false;
    };
    match op {
        "eq" => v.is_boolean() || v.is_string(),
        "in" | "not_in" => v.as_array().is_some_and(|a| {
            !a.is_empty()
                && a.len() <= 256
                && a.iter().all(Value::is_string)
                && a.windows(2).all(|p| {
                    p[0].as_str()
                        .unwrap()
                        .encode_utf16()
                        .cmp(p[1].as_str().unwrap().encode_utf16())
                        .is_lt()
                })
        }),
        "range" => range(v).is_some(),
        "prefix" | "suffix" => v
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.chars().count() <= 512),
        "hash_eq" => v.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        }),
        _ => false,
    }
}
pub fn matches(pred: &Value, arg: &Value) -> bool {
    if !well_formed(pred) {
        return false;
    }
    let (op, v) = operation(pred).unwrap();
    match op {
        "eq" => v == arg,
        "in" | "not_in" => arg.is_string() && (v.as_array().unwrap().contains(arg) == (op == "in")),
        "prefix" => arg
            .as_str()
            .is_some_and(|s| s.starts_with(v.as_str().unwrap())),
        "suffix" => arg
            .as_str()
            .is_some_and(|s| s.ends_with(v.as_str().unwrap())),
        "range" => {
            let (lo, hi) = range(v).unwrap();
            decimal(arg)
                .or_else(|| arg.as_u64().filter(|n| *n <= 9_007_199_254_740_991))
                .is_some_and(|n| (lo..=hi).contains(&n))
        }
        "hash_eq" => arg
            .as_str()
            .is_some_and(|s| wire::hex(&wire::sha(s.as_bytes())) == v.as_str().unwrap()),
        _ => false,
    }
}
pub fn narrows(child: &Value, parent: &Value) -> bool {
    if !well_formed(child) || !well_formed(parent) {
        return false;
    }
    let (cop, c) = operation(child).unwrap();
    let (pop, p) = operation(parent).unwrap();
    match (pop, cop) {
        ("eq", "eq") | ("hash_eq", "hash_eq") => p == c,
        ("not_in", "not_in") | ("in", "in") | ("not_in", "in") => {
            let parent_set: HashSet<_> = p
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            let child_set: HashSet<_> = c
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            if cop == "not_in" {
                parent_set.is_subset(&child_set)
            } else if pop == "in" {
                child_set.is_subset(&parent_set)
            } else {
                child_set.is_disjoint(&parent_set)
            }
        }
        ("prefix", "prefix") | ("suffix", "suffix") => matches(parent, c),
        ("range", "range") => {
            let (a, b) = range(p).unwrap();
            let (x, y) = range(c).unwrap();
            a <= x && y <= b
        }
        ("prefix" | "suffix" | "range", "in") => c
            .as_array()
            .unwrap()
            .iter()
            .all(|item| matches(parent, item)),
        ("in" | "not_in" | "prefix" | "suffix" | "range", "eq") => matches(parent, c),
        _ => false,
    }
}

pub fn unique_tuples(items: &Value, keys: &[&str]) -> bool {
    let mut seen = HashSet::new();
    items
        .as_array()
        .into_iter()
        .flatten()
        .all(|x| seen.insert(keys.iter().map(|&k| x[k].to_string()).collect::<Vec<_>>()))
}

pub fn direct(doc: &Value) -> Vec<Case> {
    let mut out = Vec::new();
    for field in [
        "predicate_matches",
        "predicate_narrowing",
        "negative_schema_fixtures",
        "negative_semantic_fixtures",
        "negative_guardian_consistency_fixtures",
    ] {
        let Some(rows) = doc[field].as_array().filter(|r| !r.is_empty()) else {
            out.push(Case::check(
                field,
                Outcome::Unsupported("missing cases".into()),
                Outcome::Valid,
            ));
            continue;
        };
        for row in rows {
            let id = row["id"].as_str().unwrap_or(field);
            let case = if field.starts_with("predicate_") {
                let actual = if field == "predicate_matches" {
                    matches(&row["pred"], &row["arg"])
                } else {
                    narrows(&row["child"], &row["parent"])
                };
                Case::check(
                    id,
                    Outcome::Value(actual.into()),
                    Outcome::Value(row["expected"].clone()),
                )
            } else {
                let obj = &row["object"];
                let p = &obj["payload"];
                let r = if field == "negative_guardian_consistency_fixtures" {
                    let policy = &row["guardian_policy"];
                    if let Some(prev) = row.get("prev_roster") {
                        crate::origin::guardian_transition(prev, policy)
                    } else {
                        crate::origin::guardian_policy(policy)
                    }
                } else {
                    wire::validate(obj, None, &Value::Null).and_then(|_| {
                        if row["stage"] == "post_wire_mechanical_check"
                            && p.get("terms_text").is_some()
                            && p["capabilities"].as_array().into_iter().flatten().any(|c| {
                                schema::action(&c["action"])
                                    .is_some_and(|s| s["mechanical"] == true)
                            })
                        {
                            Err("GRANT_TEXT_FORBIDDEN")
                        } else {
                            Ok(())
                        }
                    })
                };
                Case::check(
                    id,
                    Outcome::from_check(r),
                    Outcome::Refuse(row["expected_refusal"].as_str().unwrap_or("").into()),
                )
            };
            out.push(case);
        }
    }
    out
}
