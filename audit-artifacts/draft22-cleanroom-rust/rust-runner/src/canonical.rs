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
        let section = r.id.split('#').next().unwrap_or("");
        let negative_bool = match (section, r.actual.as_bool()) {
            ("rfc9162_consistency_proofs", Some(false)) => Some(("REFUSE", "CHAIN_FRAME_INVALID")),
            ("predicate_matches", Some(false)) => Some(("FAIL", "")),
            ("predicate_narrowing", Some(false)) => Some(("REFUSE", "GRANT_CHILD_WIDER")),
            (
                "ed25519_speccheck"
                | "fido2_wire_checks"
                | "artifact_and_log_primitives.ed25519_mixed_order_R_reject",
                Some(false),
            ) => Some(("REFUSE", "WIRE_SIGNATURE")),
            ("artifact_and_log_primitives.x25519_low_order_rejects", Some(false)) => {
                Some(("REFUSE", "WIRE_KEY"))
            }
            _ => None,
        };
        if let Some(pair) = negative_bool {
            pair
        } else {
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
    let mut item =
        |prefix: &str, id: String, keys: Vec<String>| p.push((format!("{prefix}#{id}"), keys));
    let array = |prefix: &str, v: &Value| -> Result<Plan, String> {
        let mut a = Vec::new();
        arr(&mut a, v, "")?;
        Ok(a.into_iter()
            .map(|(id, keys)| (format!("{prefix}#{id}"), keys))
            .collect())
    };
    if v.is_array() {
        return array(section, v);
    }
    match section {
        "clause_commitment" | "claim_obj_golden" => item(section, "0".into(), vec![section.into()]),
        "cpfp_anchor" => (),
        "merkle_batch_0x02" => {
            item(section, "root".into(), vec!["merkle-root".into()]);
            for i in 0..wire::list(&v["proofs"]).len() {
                item(
                    section,
                    format!("proof-{i}"),
                    vec![format!("merkle-proof-{i}")],
                );
            }
            item(
                section,
                "negative_tampered_proof".into(),
                vec!["merkle-negative".into()],
            );
        }
        "namecoin_consensus_retargets" => {
            for c in wire::list(&v["mainnet_archival"]) {
                item(
                    section,
                    c["height"].to_string(),
                    vec![format!("namecoin-retarget-{}", c["height"])],
                );
            }
            if let Some(aux) = v.get("mainnet_auxpow_archival") {
                p.extend(array("mainnet_auxpow_archival", aux)?);
            }
        }
        "namecoin_prefix_scripts" => {
            for k in ["consensus_raw_positive", "negative", "positive"] {
                p.extend(array(&format!("{section}.{k}"), &v[k])?);
            }
        }
        "device_signature_algorithms" => {
            for (k, c) in v.as_object().ok_or("invalid envelopes")? {
                if k == "rule" {
                    continue;
                }
                if !c.is_object() {
                    return Err(format!("invalid device signature fixture {k}"));
                }
                item(section, k.clone(), vec![k.clone()]);
            }
        }
        "three_hashes_and_signatureset" => {
            for suffix in ["ab", "ac"] {
                item(
                    section,
                    format!("2of3_{suffix}"),
                    vec![format!("envelope_2of3_subset_{suffix}")],
                );
            }
            p.extend(array(
                "negative_signaturesets",
                &v["negative_signaturesets"],
            )?);
        }
        "journal_commit_vectors" => {
            item(
                section,
                "init".into(),
                vec!["journal_commit_vectors/c0".into()],
            );
            p.extend(array(section, &v["steps"])?);
        }
        "artifact_and_log_primitives" => {
            for (k, c) in v.as_object().ok_or("invalid primitives")? {
                let prefix = format!("{section}.{k}");
                let mut add =
                    |id: String, keys: Vec<String>| p.push((format!("{prefix}#{id}"), keys));
                match k.as_str() {
                    "rules" => (),
                    "log_entry_digests" => {
                        for key in c
                            .as_object()
                            .ok_or("invalid log-entry digests")?
                            .keys()
                            .filter(|key| key.starts_with("entry_"))
                        {
                            add(key.clone(), vec![key.clone()]);
                        }
                    }
                    "rfc9162_checkpoints_tree" => add(
                        "0".into(),
                        [
                            "empty_root",
                            "mth_3",
                            "mth_4",
                            "mth_5",
                            "peaks_3",
                            "inclusion_idx2_in_5",
                            "consistency_3_in_5",
                        ]
                        .map(String::from)
                        .to_vec(),
                    ),
                    "smt256_fixed_depth" | "smt256_multi_leaf" => {
                        let mut keys: Vec<_> = ["root", "D0", "D1", "D256_empty_root"]
                            .iter()
                            .filter(|s| c.get(**s).is_some())
                            .map(|s| format!("{k}/{s}"))
                            .collect();
                        let count = wire::list(&c["proofs"]).len()
                            + ["inclusion_proof", "absence_proof"]
                                .iter()
                                .filter(|s| c.get(**s).is_some())
                                .count();
                        keys.extend((0..count).map(|i| format!("{k}/proof-{i}")));
                        add("0".into(), keys);
                    }
                    "x25519_low_order_rejects" => {
                        for i in 0..wire::list(c).len() {
                            add(i.to_string(), vec![format!("{k}/{i}")]);
                        }
                    }
                    _ if c.is_array() => p.extend(array(&prefix, c)?),
                    _ => add("0".into(), vec![k.clone()]),
                }
            }
        }
        _ => return Err(format!("unmapped direct section {section}")),
    }
    Ok(p)
}
pub fn evaluate(stem: &str, input: &Value) -> Result<Vec<Row>, String> {
    let rows = run_suite(stem, input)?;
    if !is_direct(stem) {
        return Ok(rows);
    }
    let mut raw = BTreeMap::new();
    for row in rows {
        if raw.insert(row.id.clone(), row).is_some() {
            return Err("duplicate raw primitive ID".into());
        }
    }
    if stem == "ledger-scripts-and-opreturn"
        && raw.remove("cpfp_anchor").is_none_or(|r| r.status != "pass")
    {
        return Err("invalid CPFP constants".into());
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
            row.id = id;
            out.push(row);
        }
    }
    if !raw.is_empty() {
        return Err(format!(
            "unmapped primitive results: {:?}",
            raw.keys().collect::<Vec<_>>()
        ));
    }
    out.sort_by(|a, b| {
        a.id.split_once('#')
            .unwrap()
            .0
            .cmp(b.id.split_once('#').unwrap().0)
    });
    Ok(out)
}
