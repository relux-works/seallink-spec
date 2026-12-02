//! SealLink draft.18 conformance. Only the harness has access to case oracles.
use serde::Serialize;
use serde_json::{json, Value};

pub mod artifact;
pub mod auth;
pub mod constraints;
pub mod ledger;
pub mod name;
pub mod origin;
pub mod protocol;
pub mod services;
pub mod state;
pub mod trace;
pub mod wire;

#[derive(Debug, Clone)]
pub enum Decision {
    Verdict(String, Option<String>),
    Incomplete(String),
}
impl Decision {
    pub fn admit() -> Self {
        Self::verdict("ADMIT")
    }
    pub fn refuse(code: impl Into<String>) -> Self {
        {
            static REG: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
                serde_json::from_str(include_str!("../../../registry/refusal-codes.json")).unwrap()
            });
            let code = code.into();
            if REG["codes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["code"] == code)
            {
                Self::Verdict("REFUSE".into(), Some(code))
            } else {
                Self::Incomplete(code)
            }
        }
    }
    pub fn verdict(verdict: impl Into<String>) -> Self {
        Self::Verdict(verdict.into(), None)
    }
    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self::Incomplete(reason.into())
    }
}

#[derive(Serialize, Debug)]
pub struct Check {
    pub id: String,
    pub passed: bool,
    pub actual: Value,
    pub expected: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
impl Check {
    pub fn new(id: impl Into<String>, actual: Value, expected: Value) -> Self {
        Self {
            id: id.into(),
            passed: actual == expected,
            actual,
            expected,
            error: None,
        }
    }
    pub fn error(id: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            passed: false,
            actual: Value::Null,
            expected: Value::Null,
            error: Some(msg.into()),
        }
    }
}

pub fn decide(runner: &str, input: &Value, modules: &[&str]) -> Decision {
    state::with_walk_budget(
        input["max_total_0x14_steps"].as_u64().unwrap_or(16384),
        || {
            for dispatch in [
                wire::run,
                ledger::run,
                trace::run,
                origin::run,
                services::run,
                artifact::run,
                state::run,
                auth::run,
                protocol::run,
            ] {
                if let Some(result) = dispatch(runner, input, modules) {
                    return result;
                }
            }
            Decision::unsupported(format!("unimplemented runner: {runner}"))
        },
    )
}

pub fn case(runner: &str, input: &Value, module: &str, id: &str, expected: Value) -> Check {
    let modules = match input.get("enabled_modules") {
        Some(v) => match v
            .as_array()
            .and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
        {
            Some(values) => values,
            None => return Check::error(id, "malformed enabled_modules"),
        },
        None if module == "core" => vec!["core"],
        None => vec!["core", module],
    };
    match decide(runner, input, &modules) {
        Decision::Verdict(verdict, code) => Check::new(id, json!([verdict, code]), expected),
        Decision::Incomplete(reason) => Check {
            expected,
            ..Check::error(id, reason)
        },
    }
}
