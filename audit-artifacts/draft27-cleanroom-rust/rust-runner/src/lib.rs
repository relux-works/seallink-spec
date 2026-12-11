use serde::Serialize;
use serde_json::{json, Value};
pub mod canonical;
pub mod constraints;
pub mod identity;
pub mod journal;
pub mod ledger;
pub mod logs;
pub mod origin;
pub mod primitives;
mod services;
mod traces;
pub mod wire;

pub type Outcome = Result<&'static str, String>;
pub const MAIN_GENESIS: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
pub const SECURITY_SHARDS: [&str; 3] = [
    "security-conformance-01-wire-identity-origin",
    "security-conformance-02-logs-contracts-spv",
    "security-conformance-03-grants-sessions-modules",
];
pub const SUITES: [&str; 11] = [
    "constraints-and-schemas",
    "ledger-scripts-and-opreturn",
    "refusal-coverage-matrix",
    SECURITY_SHARDS[0],
    SECURITY_SHARDS[1],
    SECURITY_SHARDS[2],
    "trace-01-mail-offline-revoke",
    "trace-02-guardian-succession-assent",
    "trace-03-delegation-pool-single-use",
    "trace-04-agent-guardian-intake",
    "wire-jcs-and-hashes",
];

#[derive(Debug, Serialize)]
pub struct Row {
    pub id: String,
    pub status: &'static str,
    pub actual: Value,
    pub expected: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
}
impl Row {
    pub fn check(id: impl AsRef<str>, actual: Value, expected: Value) -> Self {
        Self {
            id: id.as_ref().to_owned(),
            status: if actual == expected { "pass" } else { "fail" },
            actual,
            expected,
            runner: None,
        }
    }
    pub fn unknown(id: impl AsRef<str>, detail: impl AsRef<str>) -> Self {
        Self {
            id: id.as_ref().to_owned(),
            status: "unimplemented",
            actual: json!({"error":detail.as_ref()}),
            expected: Value::Null,
            runner: None,
        }
    }
}
pub fn unsupported(detail: &str) -> String {
    format!("UNIMPLEMENTED: {detail}")
}

pub fn dispatch(runner: &str, inputs: &Value) -> Outcome {
    let result = verify_inputs(runner, inputs);
    let Err(diagnostic) = &result else {
        return result;
    };
    if !["POSTCONDITION:", "RUNNER_ASSERTION:", "ASSERTION:"]
        .iter()
        .any(|prefix| diagnostic.starts_with(prefix))
    {
        return result;
    }

    // A fixture postcondition can interrupt the runner after its protocol
    // decision. Recover that decision with the same protocol inputs and a
    // fresh journal, keeping the failed assertion in the observation.
    let mut probe = inputs.clone();
    let remove_expectations = |v: &mut Value| {
        if let Some(map) = v.as_object_mut() {
            map.retain(|k, _| !k.starts_with("expect_"));
        }
    };
    remove_expectations(&mut probe);
    if let Some(steps) = probe.get_mut("steps").and_then(Value::as_array_mut) {
        for step in steps {
            remove_expectations(step);
        }
    }
    if probe == *inputs {
        return result;
    }
    let second = verify_inputs(runner, &probe);
    let observation = observed(second.clone());
    if observation.get("verdict").is_none() {
        return second;
    }
    Err(journal::step_diagnostic(observation, diagnostic.clone()))
}

fn verify_inputs(runner: &str, i: &Value) -> Outcome {
    journal::assert_writes(i, || {
        let verdict = dispatch_inner(runner, i)?;
        ledger::confirmed_records(&i["chain"])?;
        Ok(verdict)
    })
}

fn dispatch_inner(runner: &str, i: &Value) -> Outcome {
    match runner {
        "wire_raw" | "raw_wire" => wire::run(i),
        "chain_obs" | "seal" | "single_use_seal" | "opreturn_decode" | "script_parse" => {
            ledger::run(runner, i)
        }
        "init_verifier" | "origin_status" | "name_resolve" | "issuer_role" | "historical_rereg"
        | "assent" | "contract_assents" | "termination" | "verdict" => origin::run(runner, i),
        "log_checkpoint" | "log_fraud" | "credential" | "notary_act" | "release"
        | "artifact_ticket" | "tier2_name_history" => logs::run(runner, i),
        "auth_challenge" | "auth_upgrade" | "statement" | "set_entry" | "owner_command"
        | "cert_entry_proof" | "member_entry_proof" => identity::run(runner, i),
        "federation" | "migration" => services::run(runner, i),
        "continuity"
        | "replay_journal_tamper"
        | "journal_cas_fence"
        | "journal_entry_wire"
        | "invocation"
        | "two_phase_commit"
        | "commit_edge"
        | "single_use_anti_dos"
        | "sibling_rows_replay"
        | "restart_recovery"
        | "multi_step_journal"
        | "bearer_session"
        | "session_lifecycle" => journal::run(runner, i),
        _ => Err(unsupported(runner)),
    }
}
pub fn observed(result: Outcome) -> Value {
    match result {
        Ok(v) => json!({"verdict":v,"refusal":null}),
        Err(s) if s.starts_with("OBSERVED_STEP: ") => {
            if let Ok(v) = serde_json::from_str::<Value>(&s["OBSERVED_STEP: ".len()..]) {
                let valid = match v["verdict"].as_str() {
                    Some("REFUSE") => v["refusal"].as_str().is_some_and(canonical::is_refusal),
                    Some("ADMIT" | "ADMIT_WARD" | "ADMIT_AUTONOMOUS" | "UNCERTAIN") => {
                        v["refusal"].is_null()
                    }
                    _ => false,
                };
                if valid && v["assertion_error"].is_string() {
                    return v;
                }
            }
            json!({"error":s})
        }
        Err(s) if !canonical::is_refusal(&s) => json!({"error":s}),
        Err(s) => json!({"verdict":"REFUSE","refusal":s}),
    }
}
pub fn run_suite(suite: &str, v: &Value) -> Result<Vec<Row>, String> {
    match suite {
        "wire-jcs-and-hashes" => Ok(primitives::direct(v)),
        "ledger-scripts-and-opreturn" => Ok(ledger::direct(v)),
        "constraints-and-schemas" => Ok(constraints::direct(v)),
        s if SECURITY_SHARDS.contains(&s) || s == "refusal-coverage-matrix" => {
            let cases = v["cases"].as_array().ok_or("missing cases")?;
            let mut rows = Vec::with_capacity(cases.len());
            for c in cases {
                let id = c[if suite == "refusal-coverage-matrix" {
                    "code"
                } else {
                    "id"
                }]
                .as_str()
                .ok_or("missing case identifier")?;
                let runner = c["runner"].as_str().ok_or("missing runner")?;
                let mut inputs = c["inputs"].clone();
                let module = c["module"].as_str().unwrap_or("core");
                if inputs.get("enabled_modules").is_none() {
                    inputs["enabled_modules"] = if module == "core" {
                        json!(["core"])
                    } else {
                        json!(["core", module])
                    };
                }
                let actual = observed(dispatch(runner, &inputs));
                let expected = json!({"verdict":c["expected_verdict"].as_str().unwrap_or("REFUSE"),"refusal":c["expected_refusal"]});
                let mut row = Row::check(id, actual, expected);
                if row.actual["error"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("UNIMPLEMENTED"))
                {
                    row.status = "unimplemented";
                }
                row.runner = Some(runner.to_owned());
                rows.push(row);
            }
            Ok(rows)
        }
        s if SUITES.contains(&s) && s.starts_with("trace-") => traces::steps(s, v),
        _ => Err(format!("unknown suite {suite}")),
    }
}
