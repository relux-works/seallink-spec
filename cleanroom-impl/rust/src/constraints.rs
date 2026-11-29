//! SPEC-01 §6.2 conservative comparison. Validate operands before matching:
//! malformed or missing arguments and ill-formed predicates must never grant access.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
fn decimal(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}
fn bounds(v: &Value) -> Option<(u64, u64)> {
    let a = v.as_array()?;
    if a.len() != 2 {
        return None;
    }
    let (l, h) = (decimal(&a[0])?, decimal(&a[1])?);
    (l <= h).then_some((l, h))
}
fn op_spec(v: &Value) -> Option<(&str, &Value)> {
    let m = v.as_object()?;
    if m.len() != 1 {
        return None;
    }
    let (op, x) = m.iter().next()?;
    let valid = match op.as_str() {
        "eq" => x.is_string() || x.is_boolean(),
        "prefix" | "suffix" => x
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.chars().count() <= 512),
        "range" => bounds(x).is_some(),
        "in" | "not_in" => x.as_array().is_some_and(|a| {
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
        "hash_eq" => x.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }),
        _ => false,
    };
    valid.then_some((op, x))
}
pub fn matches(pred: &Value, arg: &Value) -> bool {
    let Some((op, x)) = op_spec(pred) else {
        return false;
    };
    match op {
        "eq" => x == arg,
        "in" | "not_in" => arg.is_string() && (x.as_array().unwrap().contains(arg) == (op == "in")),
        "prefix" => arg
            .as_str()
            .is_some_and(|s| s.starts_with(x.as_str().unwrap())),
        "suffix" => arg
            .as_str()
            .is_some_and(|s| s.ends_with(x.as_str().unwrap())),
        "range" => {
            let (l, h) = bounds(x).unwrap();
            decimal(arg)
                .or_else(|| arg.as_u64().filter(|n| *n < 1u64 << 53))
                .is_some_and(|n| (l..=h).contains(&n))
        }
        "hash_eq" => arg
            .as_str()
            .is_some_and(|s| hex::encode(Sha256::digest(s.as_bytes())) == x.as_str().unwrap()),
        _ => false,
    }
}
pub fn narrows(child: &Value, parent: &Value) -> bool {
    let (Some((p, op)), Some((c, oc))) = (op_spec(parent), op_spec(child)) else {
        return false;
    };
    match (p, c) {
        ("eq", "eq") | ("hash_eq", "hash_eq") => op == oc,
        ("not_in", "not_in") => op
            .as_array()
            .unwrap()
            .iter()
            .all(|v| oc.as_array().unwrap().contains(v)),
        ("prefix", "prefix") | ("suffix", "suffix") => matches(parent, oc),
        ("range", "range") => {
            let (lo, hi) = bounds(op).unwrap();
            let (l, h) = bounds(oc).unwrap();
            lo <= l && h <= hi
        }
        ("in" | "not_in" | "prefix" | "suffix" | "range", "eq") => {
            oc.is_string() && matches(parent, oc)
        }
        ("in" | "not_in" | "prefix" | "suffix" | "range", "in") => {
            oc.as_array().unwrap().iter().all(|v| matches(parent, v))
        }
        _ => false,
    }
}
type Report = Vec<(String, Result<(), String>)>;
fn asserted(got: Value, want: &Value) -> Result<(), String> {
    if got == *want {
        Ok(())
    } else {
        Err(format!("computed {got}, expected {want}"))
    }
}
fn refused(r: Result<(), String>, want: &Value) -> Result<(), String> {
    match r {
        Ok(()) => Err(format!("accepted, expected {want}")),
        Err(s) => asserted(s.into(), want),
    }
}
pub fn suite(root: &Path, d: &Value) -> Report {
    let mut results = vec![];
    for n in [
        "predicate_matches",
        "predicate_narrowing",
        "negative_guardian_consistency_fixtures",
        "negative_schema_fixtures",
        "negative_semantic_fixtures",
    ] {
        let Some(cases) = d[n].as_array() else {
            results.push((n.into(), Err("missing fixture group".into())));
            continue;
        };
        for c in cases {
            let check = (|| match n {
                "predicate_matches" => {
                    asserted(matches(&c["pred"], &c["arg"]).into(), &c["expected"])
                }
                "predicate_narrowing" => {
                    asserted(narrows(&c["child"], &c["parent"]).into(), &c["expected"])
                }
                "negative_guardian_consistency_fixtures" => refused(
                    crate::verifier::guardian_consistency(&c["guardian_policy"], &c["prev_roster"]),
                    &c["expected_refusal"],
                ),
                _ => {
                    let schema = c["schema"].as_str().ok_or("missing schema")?;
                    let doc = &c["object"];
                    let is_schema_valid = crate::wire::schema_valid(root, schema, doc)?;
                    if is_schema_valid != (n == "negative_semantic_fixtures") {
                        return Err(format!(
                            "unexpected result from named schema: {is_schema_valid}"
                        ));
                    }
                    refused(run_wire(root, doc), &c["expected_refusal"])
                }
            })();
            results.push((c["id"].as_str().unwrap_or("unnamed").into(), check));
        }
    }
    results
}
fn run_wire(root: &Path, doc: &Value) -> Result<(), String> {
    crate::wire::verify(root, &crate::wire::canonical(doc), &serde_json::json!({}))?;
    let grant = &doc["payload"];
    if grant["type"] == "seallink-grant/1" && grant.get("terms_text").is_some() {
        // The fixture has no chosen invocation. A purely mechanical grant is
        // unusable on every authorized action; mixed grants require an action.
        let reg: Value = serde_json::from_str(include_str!("../../../registry/actions.json"))
            .map_err(|e| e.to_string())?;
        if grant["capabilities"].as_array().is_some_and(|caps| {
            !caps.is_empty()
                && caps.iter().all(|cap| {
                    reg["actions"].as_array().is_some_and(|acts| {
                        acts.iter()
                            .any(|act| act["action"] == cap["action"] && act["mechanical"] == true)
                    })
                })
        }) {
            return Err("GRANT_TEXT_FORBIDDEN".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    // JSON numbers and canonical decimal strings share a range only where
    // both the wire integer limits and the supplied interval permit them.
    #[test]
    fn typed_range_edges() {
        let p = json!({"range":["0","18446744073709551615"]});
        for arg in [json!(9007199254740991u64), json!("18446744073709551615")] {
            assert!(matches(&p, &arg));
        }
        for arg in [
            json!(9007199254740992u64),
            json!("00"),
            json!(true),
            json!("18446744073709551616"),
            json!("5\n"),
        ] {
            assert!(!matches(&p, &arg));
        }
    }
}
