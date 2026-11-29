//! Fixture driver. Expected answers belong only to the assertion side of this boundary.
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

pub type Checks = Vec<(String, Result<(), String>)>;
pub const SUITES: [&str; 9] = [
    "wire-jcs-and-hashes",
    "ledger-scripts-and-opreturn",
    "constraints-and-schemas",
    "refusal-coverage-matrix",
    "security-conformance",
    "trace-01-mail-offline-revoke",
    "trace-02-guardian-succession-assent",
    "trace-03-delegation-pool-single-use",
    "trace-04-agent-guardian-intake",
];

#[derive(Default, serde::Serialize)]
pub struct SuiteResult {
    pub passed: usize,
    pub failed: usize,
    pub failures: BTreeMap<String, String>,
}
impl SuiteResult {
    fn record(&mut self, checks: Checks) -> Result<()> {
        if checks.is_empty() {
            bail!("suite emitted no assertions")
        }
        let mut seen = BTreeSet::new();
        for (id, result) in checks {
            if !seen.insert(id.clone()) {
                bail!("duplicate assertion id: {id}")
            }
            match result {
                Ok(()) => self.passed += 1,
                Err(detail) => {
                    self.failed += 1;
                    self.failures.insert(id, detail);
                }
            }
        }
        Ok(())
    }
}

pub fn config(module: &str, input: &Value) -> Value {
    // Defaults are from vectors/RUNNERS.md §2. Inputs override only declared config.
    let mut out = json!({
        "pinned_network":"main","pinned_genesis":"000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
        "operator_min_depth":1,"allow_window_only":false,"trusted_origin_issuer_pins":[],
        "max_history_steps":4096,"max_automaton_steps":1024,"max_total_0x14_steps":16384,
        "require_observation_bracket":true,"allowed_fido2_origins":[],"allow_reinstatement":true,
        "is_foreign_service":false,"risk_class":1,"require_writer":true,"require_history":true,
        "mode":"activate","expected_provisional_auth_alg":"bip340","minimum_chainwork":0,
        "require_witness":true,"write_token_active":true,
        "enabled_modules": if module=="core" {vec!["core"]} else {vec!["core",module]}
    });
    for (k, v) in out.as_object_mut().unwrap() {
        if let Some(x) = input.get(k) {
            *v = x.clone()
        }
    }
    out["required_depth"] = input
        .get("required_depth")
        .cloned()
        .unwrap_or_else(|| json!(out["operator_min_depth"].as_u64().unwrap_or(1).max(1)));
    out
}

pub fn dispatch(
    root: &Path,
    runner: &str,
    input: &Value,
    cfg: &Value,
) -> Option<Result<String, String>> {
    let admit = |r: Result<(), String>| r.map(|()| "ADMIT".into());
    match runner {
        "raw_wire" => Some(admit(crate::wire::raw(input, cfg, root))),
        "wire_raw" => {
            let mut args = json!({"raw_bytes_hex":input["raw_hex"]});
            if let Some(x) = input.get("max_bytes") {
                args["max_bytes_override"] = x.clone()
            }
            Some(admit(crate::wire::raw(&args, cfg, root)))
        }
        "multi_step_journal" => Some(
            crate::journal::multi_step(root, input, cfg, crate::workflows::stateful).and_then(
                |v| {
                    v["verdict"]
                        .as_str()
                        .map(String::from)
                        .ok_or_else(|| "missing multi-step verdict".into())
                },
            ),
        ),
        "script_parse" | "opreturn_decode" => {
            let bytes = hex::decode(input["script_hex"].as_str()?).ok()?;
            let result = if runner == "script_parse" {
                crate::ledger::parse_name(&bytes)
            } else {
                crate::ledger::decode_frame(&bytes)
            };
            Some(admit(result.map(|_| ()).map_err(|e| e.to_string())))
        }
        other => crate::journal::dispatch(root, other, input, cfg)
            .map(|r| {
                r.and_then(|v| {
                    v["verdict"]
                        .as_str()
                        .map(String::from)
                        .ok_or_else(|| "journal returned no verdict".to_owned())
                })
            })
            .or_else(|| crate::services::run(root, other, input, cfg))
            .or_else(|| crate::workflows::run(root, other, input, cfg))
            .or_else(|| crate::log_spv::run(root, other, input, cfg))
            .or_else(|| crate::verifier::run(other, input, cfg, root)),
    }
}

fn matrix(root: &Path, doc: &Value, security: bool) -> Result<Checks> {
    let subschema = if security {
        "SecurityConformanceDocument"
    } else {
        "RefusalMatrixDocument"
    };
    let schema_json: Value =
        serde_json::from_slice(&fs::read(root.join("schemas/runner-contract.schema.json"))?)?;
    let contract=jsonschema::options().with_draft(jsonschema::Draft::Draft202012)
        .build(&serde_json::json!({"$ref":format!("#/$defs/{subschema}"),"$defs":schema_json["$defs"]}))?;
    if !contract.is_valid(doc) {
        bail!(
            "invalid {subschema} fixture: {}",
            contract.iter_errors(doc).next().unwrap()
        )
    }
    let mut checks = Vec::new();
    let cases = doc["cases"].as_array().context("runner cases missing")?;
    let total = doc[if security {
        "total_cases"
    } else {
        "total_covered_codes"
    }]
    .as_u64()
    .context("missing case count")?;
    if total as usize != cases.len() {
        bail!("declared/actual case count mismatch")
    }
    let reg: Value = serde_json::from_slice(&fs::read(root.join("registry/refusal-codes.json"))?)?;
    let declared: BTreeSet<_> = reg["codes"]
        .as_array()
        .context("missing refusal registry")?
        .iter()
        .filter_map(|x| x["code"].as_str())
        .collect();
    if !security {
        let covered: BTreeSet<_> = cases.iter().filter_map(|x| x["code"].as_str()).collect();
        if declared != covered
            || doc["total_registered_codes"].as_u64() != Some(declared.len() as u64)
        {
            bail!("refusal matrix is not the exact registered code set")
        }
    }
    for c in cases {
        let runner = c["runner"].as_str().context("missing runner")?;
        let id = c[if security { "id" } else { "code" }]
            .as_str()
            .context("missing fixture ID")?
            .to_string();
        let input = &c["inputs"];
        let cfg = config(c["module"].as_str().context("missing module")?, input);
        let result = dispatch(root, runner, input, &cfg);
        // Never interpret a missing runner as a protocol refusal. A conformant refusal needs a real decision.
        let wanted_verdict = if security {
            c["expected_verdict"]
                .as_str()
                .context("missing expected verdict")?
        } else {
            "REFUSE"
        };
        let wanted_code = c["expected_refusal"].as_str();
        let result = match result {
            None => Err(format!("no complete decision for {runner}")),
            Some(Err(detail)) if !declared.contains(detail.as_str()) => {
                Err(format!("runner or unresolved evidence: {detail}"))
            }
            Some(actual) => {
                let (verdict, code) = match &actual {
                    Ok(v) => (v.as_str(), None),
                    Err(e) => ("REFUSE", Some(e.as_str())),
                };
                if (verdict, code) != (wanted_verdict, wanted_code) {
                    Err(format!(
                        "wanted {wanted_verdict}/{wanted_code:?}; observed {verdict}/{code:?}"
                    ))
                } else if runner == "origin_status"
                    && verdict != "REFUSE"
                    && input.as_object().is_some_and(|m| {
                        m.keys()
                            .any(|k| k.starts_with("expect_") || k == "assert_binding_id")
                    })
                {
                    let state = crate::verifier::observe(runner, input, &cfg, root);
                    [("assert_binding_id","binding_id"),("expect_active_name","active_name"),("expect_rebind_outcome","rebind_outcome"),
                    ("expect_recovery_outcome","recovery_outcome"),("expect_recovery_burned","recovery_burned")].into_iter()
                    .try_for_each(|(wanted,actual)| if let Some(v)=input.get(wanted){
                        if state.as_ref().and_then(|s|s.get(actual))==Some(v){Ok(())}else{Err(format!("origin verdict matched, postcondition {actual} not observed or differs"))}
                    }else{Ok(())})
                } else {
                    Ok(())
                }
            }
        };
        checks.push((id, result));
    }
    Ok(checks)
}

pub fn run(root: &Path, requested: Option<&str>) -> Result<BTreeMap<String, SuiteResult>> {
    if let Some(n) = requested {
        if !SUITES.contains(&n) {
            bail!("unknown suite {n}")
        }
    }
    let mut summary = BTreeMap::new();
    for name in SUITES {
        if requested.is_some_and(|n| n != name) {
            continue;
        }
        let path = root.join("vectors").join(format!("{name}.json"));
        let doc: Value = serde_json::from_slice(
            &fs::read(&path).with_context(|| format!("read {}", path.display()))?,
        )?;
        let checks = match name {
            "refusal-coverage-matrix" => matrix(root, &doc, false)?,
            "security-conformance" => matrix(root, &doc, true)?,
            "wire-jcs-and-hashes" => {
                let mut c = crate::wire::suite(root, &doc);
                c.extend(crate::ledger::wire_suite(&doc));
                c
            }
            "ledger-scripts-and-opreturn" => crate::ledger::suite(&doc),
            "constraints-and-schemas" => crate::constraints::suite(root, &doc),
            _ => crate::traces::suite(root, name, &doc),
        };
        let mut result = SuiteResult::default();
        result.record(checks)?;
        summary.insert(name.to_owned(), result);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Relabeling a case must not change the operation; changing only its claimed
    // verdict must make the assertion fail. No files in the normative suite are altered.
    #[test]
    fn expected_result_is_not_an_instruction_to_the_verifier() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let doc: Value = serde_json::from_slice(
            &fs::read(root.join("vectors/security-conformance.json")).unwrap(),
        )
        .unwrap();
        let case = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["runner"] == "chain_obs" && c["expected_verdict"] == "ADMIT")
            .unwrap();
        let mut sub = json!({"suite":doc["suite"],"version":doc["version"],"description":"Independent assertion-driver control","total_cases":1});
        let mut renamed = case.clone();
        renamed["id"] = json!("independent-oracle-control");
        renamed["note"] = json!("This descriptive text is not a verifier input.");
        sub["cases"] = json!([renamed]);
        assert!(matrix(&root, &sub, true).unwrap()[0].1.is_ok());
        sub["cases"][0]["expected_verdict"] = json!("REFUSE");
        sub["cases"][0]["expected_refusal"] = json!("CHAIN_UNHEALTHY");
        assert!(matrix(&root, &sub, true).unwrap()[0].1.is_err());
    }

    // Missing operations must fail the assertion driver, never return an apparent protocol refusal.
    #[test]
    fn no_result_for_unknown_runner() {
        assert!(
            dispatch(
                Path::new("."),
                "unregistered-fixture-operation",
                &json!({}),
                &json!({})
            )
            .is_none()
        );
    }
}
