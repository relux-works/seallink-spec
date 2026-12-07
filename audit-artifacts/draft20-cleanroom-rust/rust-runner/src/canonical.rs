//! RUNNERS §7. Arrays retain fixture order. The interpretation of nested object
//! fixtures and matrix ids (which lack the specified "id") is disclosed in REPORT.
use crate::{run_suite, wire, Row};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

#[derive(Debug, Serialize)]
pub struct CanonicalRow {
    pub id: String,
    pub ok: bool,
    pub refusal_code: String,
    pub suite: String,
    pub verdict: String,
}
static CODES: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
    let v: Value =
        serde_json::from_str(include_str!("../contract/registry/refusal-codes.json")).unwrap();
    v["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["code"].as_str().unwrap().to_owned())
        .collect()
});
pub(crate) fn is_refusal(s: &str) -> bool {
    CODES.contains(s)
}
pub fn emit_row(stem: &str, r: &Row) -> Result<CanonicalRow, String> {
    let direct = is_direct(stem);
    let (verdict, code) = if direct {
        if r.actual.get("error").is_some()
            || (r.actual.is_null() && !r.id.starts_with("opreturn_ignored#"))
        {
            return Err("primitive returned no result".into());
        }
        match r.actual.as_str().filter(|s| CODES.contains(*s)) {
            Some(code) => ("REFUSE", code),
            None if r.actual.as_str().is_some_and(|s| {
                !matches!(s, "VALID" | "ADMIT")
                    && (s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()))
            }) =>
            {
                return Err("non-protocol primitive diagnostic".into())
            }
            None => ("PASS", ""), // A computed primitive value, including false; ok tracks comparison.
        }
    } else {
        let v = r.actual["verdict"]
            .as_str()
            .ok_or("no observed protocol verdict")?;
        match v {
            "REFUSE" => {
                let code = r.actual["refusal"]
                    .as_str()
                    .filter(|s| CODES.contains(*s))
                    .ok_or("no registered protocol refusal")?;
                (v, code)
            }
            "ADMIT" | "ADMIT_WARD" | "ADMIT_AUTONOMOUS" | "UNCERTAIN"
                if r.actual["refusal"].is_null() =>
            {
                (v, "")
            }
            _ => return Err("invalid observed protocol verdict/refusal pair".into()),
        }
    };
    Ok(CanonicalRow {
        id: r.id.clone(),
        ok: r.status == "pass",
        refusal_code: code.to_owned(),
        suite: format!("{stem}.json"),
        verdict: verdict.to_owned(),
    })
}
fn is_direct(stem: &str) -> bool {
    matches!(
        stem,
        "wire-jcs-and-hashes" | "constraints-and-schemas" | "ledger-scripts-and-opreturn"
    )
}
pub fn floor() -> Result<Vec<String>, String> {
    let f: Value = serde_json::from_str(include_str!("../contract/conformance/floor.json"))
        .map_err(|e| e.to_string())?;
    let mut suites = Vec::new();
    for x in f["required_vector_suites"]
        .as_array()
        .ok_or("missing suite floor")?
    {
        suites.push(
            x.as_str()
                .and_then(|s| s.strip_suffix(".json"))
                .filter(|s| crate::SUITES.contains(s))
                .ok_or("unknown required suite")?
                .to_owned(),
        );
    }
    suites.sort();
    if suites.len() != crate::SUITES.len() || suites.windows(2).any(|p| p[0] == p[1]) {
        return Err("duplicate or missing floor suites".into());
    }
    Ok(suites)
}
/// Recover fixture order independently of evaluator invocation order. No row may
/// disappear silently: all calculated components are consumed exactly once.
type Plan = Vec<(String, Vec<String>)>;
fn one(p: &mut Plan, id: String, key: String) {
    p.push((id, vec![key]));
}
fn arr(p: &mut Plan, a: &Value, ns: &str) -> Result<(), String> {
    for (i, c) in a
        .as_array()
        .ok_or("expected vector array")?
        .iter()
        .enumerate()
    {
        let id = c["id"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| i.to_string());
        one(p, id.clone(), format!("{ns}{id}"));
    }
    Ok(())
}
fn plan(section: &str, v: &Value) -> Result<Plan, String> {
    let mut p = Vec::new();
    if v.is_array() {
        arr(&mut p, v, "")?;
        return Ok(p);
    }
    match section {
        "clause_commitment" | "claim_obj_golden" | "cpfp_anchor" | "merkle_batch_0x02" => {
            one(&mut p, "0".into(), section.into())
        }
        "namecoin_consensus_retargets" => {
            for (n, c) in wire::list(&v["mainnet_archival"]).iter().enumerate() {
                one(
                    &mut p,
                    n.to_string(),
                    format!("namecoin-retarget-{}", c["height"]),
                );
            }
        }
        "namecoin_prefix_scripts" => {
            for k in ["negative", "positive"] {
                arr(&mut p, &v[k], "")?
            }
        }
        "device_signature_algorithms" | "three_hashes_and_signatureset" => {
            for (k, c) in v.as_object().ok_or("invalid envelopes")? {
                if c.is_array() {
                    arr(&mut p, c, "")?
                } else if c.is_object() {
                    one(&mut p, k.clone(), k.clone())
                }
            }
        }
        "journal_commit_vectors" => {
            one(&mut p, "c0".into(), "journal_commit_vectors/c0".into());
            arr(&mut p, &v["steps"], "")?;
        }
        "artifact_and_log_primitives" => {
            for (k, c) in v.as_object().ok_or("invalid primitives")? {
                match k.as_str() {
                    "rules" => {}
                    "log_entry_digests" => p.push((
                        k.clone(),
                        (1..=3).map(|i| format!("entry_0x{i:02x}")).collect(),
                    )),
                    "rfc9162_checkpoints_tree" => p.push((
                        k.clone(),
                        [
                            "empty_root",
                            "mth_3",
                            "mth_4",
                            "mth_5",
                            "peaks_3",
                            "inclusion_idx2_in_5",
                        ]
                        .map(String::from)
                        .to_vec(),
                    )),
                    "smt256_fixed_depth" | "smt256_multi_leaf" => {
                        let mut keys: Vec<_> = ["root", "D0", "D1", "D256_empty_root"]
                            .iter()
                            .filter(|s| c.get(**s).is_some())
                            .map(|s| format!("{k}/{s}"))
                            .collect();
                        let n = wire::list(&c["proofs"]).len()
                            + ["inclusion_proof", "absence_proof"]
                                .iter()
                                .filter(|s| c.get(**s).is_some())
                                .count();
                        keys.extend((0..n).map(|i| format!("{k}/proof-{i}")));
                        p.push((k.clone(), keys));
                    }
                    "x25519_low_order_rejects" => {
                        for i in 0..wire::list(c).len() {
                            let id = format!("{k}/{i}");
                            one(&mut p, id.clone(), id);
                        }
                    }
                    _ if c.is_array() => arr(&mut p, c, "")?,
                    _ => one(&mut p, k.clone(), k.clone()),
                }
            }
        }
        _ => return Err(format!("unmapped direct section {section}")),
    }
    Ok(p)
}
pub fn evaluate(stem: &str, input: &Value) -> Result<Vec<Row>, String> {
    let mut rows = run_suite(stem, input)?;
    if stem == "refusal-coverage-matrix" {
        for r in &mut rows {
            if !CODES.contains(&r.id) {
                return Err("matrix code not registered".into());
            }
            r.id = format!("rc-{}", r.id.to_ascii_lowercase().replace('_', "-"));
        }
    }
    if !is_direct(stem) {
        return Ok(rows);
    }
    let mut raw = BTreeMap::new();
    for row in rows {
        if raw.insert(row.id.clone(), row).is_some() {
            return Err("duplicate raw primitive ID".into());
        }
    }
    let mut out = Vec::new();
    for (section, v) in input.as_object().ok_or("invalid primitive document")? {
        if matches!(section.as_str(), "description" | "suite" | "version") {
            continue;
        }
        for (id, component_ids) in plan(section, v)? {
            let mut pieces = Vec::new();
            for key in component_ids {
                pieces.push(
                    raw.remove(&key).ok_or_else(|| {
                        format!("{section}#{id}: missing computed component {key}")
                    })?,
                )
            }
            let mut row = if pieces.len() == 1 {
                pieces.pop().unwrap()
            } else {
                if pieces.is_empty() {
                    return Err(format!("empty group {section}#{id}"));
                }
                Row::check(
                    "",
                    json!(pieces.iter().map(|x| &x.actual).collect::<Vec<_>>()),
                    json!(pieces.iter().map(|x| &x.expected).collect::<Vec<_>>()),
                )
            };
            row.id = format!("{section}#{id}");
            out.push(row);
        }
    }
    if !raw.is_empty() {
        return Err(format!(
            "unmapped primitive results: {:?}",
            raw.keys().collect::<Vec<_>>()
        ));
    }
    Ok(out)
}
