//! Runners for SPEC-06 §5 bearer sessions (module `bearer-sessions`), RUNNERS.md §4.6:
//! `bearer_session`, `session_lifecycle`.

use crate::case::Case;
use crate::outcome::{Expected, Outcome};
use crate::registry::Registry;
use crate::runners::exec::{check_balances, exec_options, journal_from, refusal, restart};
use sl_chain::ChainView;
use sl_core::Value;
use sl_exec::session::{verify_bearer_session, verify_session_open, BearerRequest, SessionOpenRequest, SessionOutcome};
use sl_exec::{ExecOptions, ExecutorConfig, FencedJournal};

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("bearer_session", run_bearer_session);
    reg.register("session_lifecycle", run_session_lifecycle);
}

/// A bearer request from an inputs object.
fn bearer_request<'a>(v: &'a Value, token: Option<&'a str>, manifests: Option<&'a Value>) -> BearerRequest<'a> {
    BearerRequest {
        token,
        slot_binding: v.str_of("slot_binding"),
        action: v.str_of("action"),
        target: v.str_of("target"),
        arguments: v.get("arguments"),
        actual_message_meta: v.get("actual_message_meta"),
        grant_env: v.get("grant_env"),
        parent_grant_env: v.get("parent_grant_env"),
        contract_env: v.get("contract_env"),
        framework_contract_env: v.get("framework_contract_env"),
        disclosed_clauses: v.get("disclosed_clauses"),
        manifests,
        origin_bundle: v.get("origin_bundle"),
        origin_bundles_by_oid: v.get("origin_bundles_by_oid"),
    }
}

/// `bearer_session`: `verify_bearer_session(...)`.
fn run_bearer_session(case: &Case) -> Outcome {
    let opts = exec_options(&case.config());
    let view = ChainView::from_value(case.input("chain").unwrap_or(&Value::Null));
    let exec = ExecutorConfig::from_value(case.input("executor_cfg").unwrap_or(&Value::Null));
    let mut j = match journal_from(case.input("journal").unwrap_or(&Value::Null), None, None) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let req = bearer_request(&case.inputs, case.input_str("token"), case.input("manifests"));
    let out = match verify_bearer_session(&view, &exec, &opts, &mut j, &req) {
        Ok(u) => Outcome::admit().with_detail(format!("{} debits at pos {}", u.debits.len(), u.pos)),
        Err(r) => refusal(r),
    };
    if case.input_bool_or("expect_zero_writes", false) && j.writes() != 0 {
        return Outcome::harness_error(format!("expected zero journal writes ({out})"));
    }
    out
}

/// Step-level override: an explicit per-step key (even `null` / `{}`) replaces the top-level one.
fn step_or<'a>(step: &'a Value, case: &'a Case, key: &str) -> Option<&'a Value> {
    if step.has(key) {
        step.get(key)
    } else {
        case.input(key)
    }
}

/// `session_lifecycle`: sequential `session_open` (capturing the issued bearer token for
/// `__FROM_OPEN__`), `bearer_session` and `replay_restart` steps with per-step verdict,
/// debit-count and balance assertions; `ADMIT` iff every step passes.
fn run_session_lifecycle(case: &Case) -> Outcome {
    let opts: ExecOptions = exec_options(&case.config());
    // SPEC-GAP CONF-EX-G4: `journal` is optional; a fresh journal is used when absent.
    let mut j: FencedJournal = match case.input("journal") {
        None | Some(Value::Null) => FencedJournal::new([0u8; 32]),
        Some(jv) => match journal_from(jv, None, None) {
            Ok(j) => j,
            Err(r) => return refusal(r),
        },
    };
    let mut last_token: Option<String> = None;
    for (i, s) in case.input_array("steps").iter().enumerate() {
        let label = s.str_of("label").unwrap_or_default();
        let kind = s.str_of("kind").unwrap_or_default();
        let fail = |m: String| Outcome::harness_error(format!("step {i} {kind} {label}: {m}"));
        if kind == "replay_restart" {
            j = match restart(&j, false) {
                Ok(j) => j,
                Err(r) => return fail(format!("restart refused: {r}")),
            };
            continue;
        }
        let view = ChainView::from_value(step_or(s, case, "chain").unwrap_or(&Value::Null));
        let exec = ExecutorConfig::from_value(step_or(s, case, "executor_cfg").unwrap_or(&Value::Null));
        let w = j.writes();
        let (o, debits) = match kind {
            "session_open" => {
                let req = SessionOpenRequest { session_open: s.get("session_open"), bundle: s.get("bundle"), bearer_token: s.str_of("bearer_token") };
                match verify_session_open(&view, &exec, &opts, &mut j, &req) {
                    Ok(SessionOutcome::Opened { bearer_token, .. }) => {
                        if s.bool_of("expect_bearer_token") == Some(true) && !sl_exec::session::is_token(&bearer_token) {
                            return fail("open did not return a 64-hex bearer token".into());
                        }
                        last_token = Some(bearer_token);
                        (Outcome::admit(), None)
                    }
                    Ok(_) => (Outcome::admit(), None),
                    Err(r) => (refusal(r), None),
                }
            }
            "bearer_session" => {
                let tok = match s.str_of("token") {
                    Some("__FROM_OPEN__") => last_token.clone(),
                    t => t.map(String::from),
                };
                let req = bearer_request(s, tok.as_deref(), step_or(s, case, "manifests"));
                match verify_bearer_session(&view, &exec, &opts, &mut j, &req) {
                    Ok(u) => (Outcome::admit(), Some(u.debits.len())),
                    Err(r) => (refusal(r), None),
                }
            }
            k => return fail(format!("unknown step kind {k:?}")),
        };
        if let Some(want) = Expected::from_members(s, "want_verdict", "want_refusal") {
            if !want.matches(&o) {
                return fail(format!("want {want}, got {o} ({})", o.detail));
            }
        }
        if s.bool_of("expect_zero_writes") == Some(true) && j.writes() != w {
            return fail(format!("expected zero writes, got {}", j.writes() - w));
        }
        if let Some(n) = s.u64_of("expect_debit_count") {
            if debits != Some(n as usize) {
                return fail(format!("debit count {debits:?} != {n}"));
            }
        }
        if let Err(e) = check_balances(&j, s.get("check_balances")) {
            return fail(e);
        }
    }
    Outcome::admit()
}
