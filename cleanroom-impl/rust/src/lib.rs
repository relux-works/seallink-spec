//! Independent verifier and conformance harness for draft.17.
use serde::Serialize;
use serde_json::Value;
pub mod artifacts;
pub mod constraints;
pub mod grants;
pub mod identity;
pub mod ledger;
mod locator;
pub mod origin;
pub mod schema;
pub mod trace;
pub mod wire;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", content = "detail")]
pub enum Outcome {
    Valid,
    Refuse(String),
    Admit,
    Unsupported(String),
    Value(Value),
}
impl Outcome {
    pub fn from_check(check: Result<(), &'static str>) -> Self {
        match check {
            Ok(()) => Self::Admit,
            Err(code) => Self::Refuse(code.to_owned()),
        }
    }
}
#[derive(Debug, Serialize)]
pub struct Case {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub actual: Outcome,
    pub expected: Outcome,
    pub passed: bool,
}
impl Case {
    pub fn check(id: &str, actual: Outcome, expected: Outcome) -> Self {
        let passed = actual == expected && !matches!(actual, Outcome::Unsupported(_));
        Self {
            id: id.to_owned(),
            runner: None,
            module: None,
            actual,
            expected,
            passed,
        }
    }
}
pub fn execute(runner: &str, inputs: &Value) -> Outcome {
    type Runner = fn(&str, &Value) -> Option<Outcome>;
    let handlers: &[Runner] = &[
        wire::run,
        ledger::run,
        identity::run,
        origin::run,
        artifacts::run,
        grants::run,
    ];
    handlers
        .iter()
        .find_map(|f| f(runner, inputs))
        .unwrap_or_else(|| Outcome::Unsupported(format!("runner {runner}")))
}

fn routed_case(case: &Value) -> Result<Case, String> {
    let runner = case["runner"].as_str().ok_or("missing runner")?;
    let module = case["module"].as_str().ok_or("missing module")?;
    let mut inputs = case["inputs"].clone();
    let map = inputs.as_object_mut().ok_or("missing inputs")?;
    map.entry("enabled_modules").or_insert_with(|| {
        if module == "core" {
            serde_json::json!(["core"])
        } else {
            serde_json::json!(["core", module])
        }
    });
    let actual = execute(runner, &inputs);
    let id = case["id"]
        .as_str()
        .or_else(|| case["code"].as_str())
        .ok_or("missing case ID")?;
    let expected = match case["expected_verdict"].as_str().unwrap_or("REFUSE") {
        "ADMIT" => Outcome::Admit,
        "REFUSE" => Outcome::Refuse(
            case["expected_refusal"]
                .as_str()
                .ok_or("missing refusal code")?
                .into(),
        ),
        "UNCERTAIN" => Outcome::Value(serde_json::json!("UNCERTAIN")),
        v @ ("ADMIT_WARD" | "ADMIT_AUTONOMOUS") => Outcome::Value(serde_json::json!(v)),
        v => return Err(format!("unexpected oracle verdict {v}")),
    };
    let mut case = Case::check(id, actual, expected);
    case.runner = Some(runner.into());
    case.module = Some(module.into());
    Ok(case)
}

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

pub fn suite(name: &str, doc: &Value) -> Result<Vec<Case>, String> {
    if doc["suite"] != name || doc["version"] != "1.0.0-draft.17" {
        return Err(format!("suite identity/version mismatch for {name}"));
    }
    let cases = match name {
        "refusal-coverage-matrix" | "security-conformance" => {
            let rows = doc["cases"].as_array().ok_or("missing cases")?;
            let required = if name == "refusal-coverage-matrix" {
                90
            } else {
                1746
            };
            if rows.len() != required {
                return Err(format!(
                    "{name} has {} cases, expected {required}",
                    rows.len()
                ));
            }
            if name == "refusal-coverage-matrix" {
                let codes: std::collections::HashSet<_> =
                    rows.iter().filter_map(|r| r["code"].as_str()).collect();
                let registry: std::collections::HashSet<_> = schema::refusal_codes().collect();
                if codes != registry {
                    return Err("refusal matrix differs from the registered code inventory".into());
                }
            }
            rows.iter().map(routed_case).collect::<Result<_, _>>()?
        }
        "wire-jcs-and-hashes" => {
            let mut results = wire::direct(doc);
            results.extend(artifacts::direct(doc));
            results.extend(grants::direct(doc));
            results
        }
        "ledger-scripts-and-opreturn" => ledger::direct(doc),
        "constraints-and-schemas" => constraints::direct(doc),
        n if SUITES[5..].contains(&n) => trace::direct(n, doc),
        _ => return Err(format!("unrecognized suite {name}")),
    };
    // The published edition fixes the direct inventory. Reject truncation even
    // when the remaining cases happen to agree with their expected values.
    let required = match name {
        "wire-jcs-and-hashes" => 105,
        "ledger-scripts-and-opreturn" => 68,
        "constraints-and-schemas" => 42,
        "refusal-coverage-matrix" => 90,
        "security-conformance" => 1746,
        _ => 1,
    };
    if cases.len() != required {
        return Err(format!(
            "{name}: {} results, expected {required}",
            cases.len()
        ));
    }
    let mut ids = std::collections::HashSet::new();
    if cases
        .iter()
        .any(|case| case.id.is_empty() || !ids.insert(&case.id))
    {
        return Err(format!("{name} has empty or duplicate case identifiers"));
    }
    Ok(cases)
}

#[cfg(test)]
mod harness_controls {
    use super::*;
    use serde_json::json;
    #[test]
    fn matrix_oracle_and_case_label_cannot_determine_computed_refusal() {
        let mut c = json!({"module":"core","code":"WIRE_TYPE","expected_refusal":"WIRE_TYPE",
            "runner":"wire_raw","inputs":{"raw_hex":"7b7d"}});
        let first = routed_case(&c).unwrap();
        assert!(first.passed);
        c["code"] = json!("arbitrary-harness-label");
        c["expected_refusal"] = json!("WIRE_SIZE");
        let corrupted = routed_case(&c).unwrap();
        assert_eq!(corrupted.actual, first.actual);
        assert!(!corrupted.passed);
        c["inputs"]["raw_hex"] = json!(crate::wire::hex(br#"{"x":null}"#));
        let changed = routed_case(&c).unwrap();
        assert_eq!(changed.actual, Outcome::Refuse("WIRE_VALUE".into()));
    }
}
