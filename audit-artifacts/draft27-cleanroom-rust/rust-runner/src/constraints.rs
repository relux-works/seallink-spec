use crate::{
    wire::{self, list},
    Outcome, Row,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn pair(v: &Value) -> Option<(&str, &Value)> {
    let m = v.as_object()?;
    if m.len() != 1 {
        return None;
    }
    let (k, v) = m.iter().next()?;
    Some((k, v))
}
fn decimal(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    if s.is_empty() || s.len() > 1 && s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        None
    } else {
        s.parse().ok()
    }
}
fn range(v: &Value) -> Option<(u64, u64)> {
    let a = v.as_array()?;
    if a.len() != 2 {
        return None;
    }
    let (lo, hi) = (decimal(&a[0])?, decimal(&a[1])?);
    (lo <= hi).then_some((lo, hi))
}
pub fn valid(p: &Value) -> bool {
    let Some((op, arg)) = pair(p) else {
        return false;
    };
    match op {
        "eq" => arg.is_string() || arg.is_boolean(),
        "prefix" | "suffix" => arg.as_str().is_some_and(|s| !s.is_empty()),
        "range" => range(arg).is_some(),
        "hash_eq" => arg.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }),
        "in" | "not_in" => arg.as_array().is_some_and(|a| {
            !a.is_empty()
                && a.len() <= 256
                && a.iter().all(Value::is_string)
                && a.windows(2).all(|p| {
                    p[0].as_str()
                        .unwrap()
                        .encode_utf16()
                        .lt(p[1].as_str().unwrap().encode_utf16())
                })
        }),
        _ => false,
    }
}
pub fn matches(p: &Value, v: &Value) -> bool {
    if !valid(p) {
        return false;
    }
    let (op, arg) = pair(p).unwrap();
    match op {
        "eq" => {
            arg == v
                || v.as_u64()
                    .filter(|n| *n < (1 << 53))
                    .is_some_and(|n| decimal(arg) == Some(n))
        }
        "in" | "not_in" => {
            let member = if v.is_string() {
                list(arg).contains(v)
            } else if let Some(n) = v.as_u64().filter(|n| *n < 1 << 53) {
                list(arg).iter().any(|x| decimal(x) == Some(n))
            } else {
                return false;
            };
            member == (op == "in")
        }
        "prefix" => v
            .as_str()
            .is_some_and(|v| v.starts_with(arg.as_str().unwrap())),
        "suffix" => v
            .as_str()
            .is_some_and(|v| v.ends_with(arg.as_str().unwrap())),
        "hash_eq" => v
            .as_str()
            .is_some_and(|v| hex::encode(Sha256::digest(v.as_bytes())) == arg.as_str().unwrap()),
        "range" => {
            let (lo, hi) = range(arg).unwrap();
            decimal(v)
                .or_else(|| v.as_u64().filter(|n| *n <= 9_007_199_254_740_991))
                .is_some_and(|x| (lo..=hi).contains(&x))
        }
        _ => false,
    }
}
pub fn narrows(child: &Value, parent: &Value, arg_type: Option<&str>) -> bool {
    if !valid(child) || !valid(parent) {
        return false;
    }
    let (c, cv) = pair(child).unwrap();
    let (p, pv) = pair(parent).unwrap();
    match (p, c) {
        ("eq", "eq") | ("hash_eq", "hash_eq") => cv == pv,
        ("not_in", "not_in") => list(pv).iter().all(|x| list(cv).contains(x)),
        ("range", "range") => {
            let (a, b) = range(cv).unwrap();
            let (lo, hi) = range(pv).unwrap();
            a >= lo && b <= hi
        }
        ("prefix" | "suffix", "eq" | "in") if arg_type != Some("string") => false,
        ("prefix", "prefix") | ("suffix", "suffix") => matches(parent, cv),
        ("range" | "in" | "not_in" | "prefix" | "suffix", "in") => {
            list(cv).iter().all(|v| matches(parent, v))
        }
        ("range" | "in" | "not_in" | "prefix" | "suffix", "eq") => {
            cv.is_string() && matches(parent, cv)
        }
        _ => false,
    }
}
pub fn guardian_integer(policy: &Value) -> Result<(), String> {
    let size = policy["revision_size"].as_u64().unwrap_or(0);
    let slots = list(&policy["slots"]);
    if !(1..=8).contains(&size)
        || slots.len() != size as usize
        || slots
            .iter()
            .filter_map(|v| v["slot"].as_u64())
            .collect::<BTreeSet<_>>()
            != (1..=size).collect()
    {
        return Err("WIRE_INTEGER".into());
    }
    let mut previous = 0;
    for k in [
        "routine_read",
        "effect_grant",
        "contract_assent",
        "custody_change",
    ] {
        let q = &policy["quorums"][k];
        let num = q["num"].as_u64().unwrap_or(0);
        let den = q["den"].as_u64().unwrap_or(0);
        let min = q["min"].as_u64().unwrap_or(0);
        if num == 0 || num > den || den > 8 || min == 0 || min > size {
            return Err("WIRE_INTEGER".into());
        }
        let need = min.max((num * size).div_ceil(den));
        if need < previous {
            return Err("WIRE_INTEGER".into());
        }
        previous = need;
    }
    Ok(())
}
pub(crate) fn xcoords(k: &Value) -> BTreeSet<&str> {
    k.as_str()
        .into_iter()
        .chain(list(&k["pks"]).iter().filter_map(Value::as_str))
        .filter_map(|s| s.get(2..))
        .collect()
}
pub(crate) fn same_policy(actual: &Value, a: &Value, b: &Value) -> bool {
    actual["kind"] == "branch"
        && actual["template"] == "both_of_2"
        && ((actual["keys"]["a"] == *a && actual["keys"]["b"] == *b)
            || (actual["keys"]["a"] == *b && actual["keys"]["b"] == *a))
}
pub(crate) fn guardian_struct(policy: &Value, prev: Option<&Value>) -> Result<(), String> {
    let a = &policy["disposer_pk"];
    let b = &policy["arbiter_pk"];
    if !xcoords(a).is_disjoint(&xcoords(b)) {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    let mut outpoints = BTreeSet::new();
    for e in list(&policy["slots"])
        .iter()
        .filter_map(|s| s.get("vacant_utxo"))
        .chain(policy.get("roster_seal"))
    {
        if !outpoints.insert((e["txid"].as_str(), e["vout"].as_u64())) {
            return Err("ORIGIN_UNVERIFIED".into());
        }
    }
    if !xcoords(a).is_disjoint(&xcoords(&policy["challenger_pk"])) {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    for p in policy["roster_seal"]
        .get("script_policy")
        .into_iter()
        .chain(policy.get("next_roster_policy"))
        .chain(
            list(&policy["slots"])
                .iter()
                .filter_map(|s| s.get("new_vacant_policy")),
        )
    {
        if !same_policy(p, a, b) {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
        }
    }
    if prev.is_some_and(|p| p["disposer_pk"] != *a || p["arbiter_pk"] != *b)
        && list(&policy["slots"])
            .iter()
            .any(|v| v["action"] != "new_vacant")
    {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    }
    Ok(())
}
pub fn run(i: &Value) -> Outcome {
    if let Some(g) = i.get("guardian_policy") {
        guardian_integer(g)?;
        guardian_struct(g, i.get("prev_roster"))?;
        return Ok("ADMIT");
    }
    let o = &i["object"];
    wire::run(&json!({"object":o}))?;
    if i["stage"] == "post_wire_mechanical_check"
        && o["payload"].get("terms_text").is_some()
        && list(&o["payload"]["capabilities"]).iter().any(|c| {
            list(&wire::ACTIONS["actions"])
                .iter()
                .any(|a| a["action"] == c["action"] && a["mechanical"] == true)
        })
    {
        return Err("GRANT_TEXT_FORBIDDEN".into());
    }
    Ok("ADMIT")
}
pub fn direct(v: &Value) -> Vec<Row> {
    let mut rows = Vec::new();
    for (section, cases) in v.as_object().into_iter().flatten() {
        for c in list(cases) {
            let id = c["id"].as_str().unwrap_or(section);
            let actual = match section.as_str() {
                "predicate_matches" => json!(matches(&c["pred"], &c["arg"])),
                "predicate_narrowing" => json!(narrows(
                    &c["child"],
                    &c["parent"],
                    c.get("arg_type").map_or(Some("string"), Value::as_str),
                )),
                "negative_schema_fixtures" | "negative_chainview_schema_fixtures" => {
                    let result = wire::schema(c["schema"].as_str().unwrap_or(""), &c["object"]);
                    match result {
                        Err(e) if e.starts_with("UNIMPLEMENTED:") => {
                            rows.push(Row::unknown(id, e));
                            continue;
                        }
                        Err(e)
                            if e == "WIRE_MEMBER"
                                && section == "negative_chainview_schema_fixtures" =>
                        {
                            json!("CHAIN_UNHEALTHY")
                        }
                        Err(e) => json!(e),
                        Ok(()) => json!("ADMIT"),
                    }
                }
                "negative_semantic_fixtures" | "negative_guardian_consistency_fixtures" => {
                    match run(c) {
                        Ok(v) => v.into(),
                        Err(e) if e.starts_with("UNIMPLEMENTED:") => {
                            rows.push(Row::unknown(id, e));
                            continue;
                        }
                        Err(e) => e.into(),
                    }
                }
                _ => {
                    rows.push(Row::unknown(id, "unknown constraints section"));
                    continue;
                }
            };
            rows.push(Row::check(
                id,
                actual,
                c.get("expected").unwrap_or(&c["expected_refusal"]).clone(),
            ))
        }
    }
    rows
}
