//! §4.6 optional `bearer-sessions` module runners: `bearer_session`, `session_lifecycle`.

use super::grants_r::{journal_from, restart};
use super::{inputs, RunnerFn};
use crate::journal::Journal;
use crate::json::Value;
use crate::registry::Registry;
use crate::sessions::{self, OpenReq, UseReq, Used};
use crate::sets::Present;
use crate::verifier::{Code, Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("bearer_session", bearer_session);
    m.insert("session_lifecycle", session_lifecycle);
}

static NULL: Value = Value::Null;

/// A key that is present (even as `null` / `{}`) overrides the default.
fn overridable<'a>(step: &'a Value, top: &'a Value, key: &str) -> Option<&'a Value> {
    match step.get(key) {
        Some(Value::Null) => None,
        Some(v) => Some(v),
        None => top.opt(key),
    }
}

fn use_req<'a>(step: &'a Value, top: &'a Value, token: &'a str) -> UseReq<'a> {
    UseReq {
        token,
        slot_binding: step.opt("slot_binding").and_then(|x| x.as_str()).unwrap_or(""),
        action: step.opt("action").and_then(|x| x.as_str()),
        target: step.opt("target").and_then(|x| x.as_str()),
        arguments: step.opt("arguments"),
        grant_env: step.opt("grant_env"),
        parent_grant_env: step.opt("parent_grant_env"),
        contract_env: step.opt("contract_env"),
        framework_contract_env: step.opt("framework_contract_env"),
        disclosed_clauses: step.opt("disclosed_clauses"),
        present: Present {
            manifests: overridable(step, top, "manifests"),
            origin_bundle: overridable(step, top, "origin_bundle"),
            origin_bundles_by_oid: overridable(step, top, "origin_bundles_by_oid"),
        },
        exec: overridable(step, top, "executor_cfg"),
        actual_message_meta: step.opt("actual_message_meta"),
    }
}

fn use_outcome(r: &Result<Used, Code>) -> Outcome {
    match r {
        Ok(_) => Outcome::admit(),
        Err(c) => Outcome::refuse(c),
    }
}

fn bearer_session(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let c = inp.get("chain").unwrap_or(&NULL);
    let mut j = match journal_from(&cfg, inp) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let token = inp.opt("token").and_then(|x| x.as_str()).unwrap_or("");
    let r = sessions::verify_bearer_session(&cfg, c, &mut j, &use_req(inp, &NULL, token));
    if inp.opt("expect_zero_writes").and_then(|x| x.as_bool()) == Some(true) && j.writes != 0 {
        return Outcome::harness("expect_zero_writes violated");
    }
    use_outcome(&r)
}

fn want_matches(step: &Value, got: &Outcome) -> bool {
    let wv = step.str_at("want_verdict").unwrap_or("ADMIT");
    let wr = step.opt("want_refusal").and_then(|x| x.as_str());
    got.verdict == wv && got.refusal.as_deref() == wr
}

fn check_balances(j: &Journal, checks: Option<&Value>) -> Result<(), String> {
    for b in checks.and_then(|x| x.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) {
        let got = j.used(
            b.str_at("scope").unwrap_or(""),
            b.str_at("qkey").or(b.str_at("quota_key")).unwrap_or(""),
            b.str_at("bucket_id").unwrap_or(""),
        );
        let want = match b.get("expected").or(b.get("used")) {
            Some(Value::Int(i)) => *i as u128,
            Some(Value::Str(s)) => s.parse().unwrap_or(u128::MAX),
            _ => u128::MAX,
        };
        if got != want {
            return Err(format!("balance {:?} got {} want {}", b.str_at("scope"), got, want));
        }
    }
    Ok(())
}

/// A fresh journal identity when the case supplies none.
fn fresh_journal_seed() -> Value {
    use std::io::Read;
    let mut b = [0x5au8; 32];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b));
    let mut v = Value::obj();
    v.set("journal_id", Value::s(&crate::hash::hex(&b)));
    v
}

fn session_lifecycle(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let seeded = inp.opt("journal").is_some() || inp.opt("journal_id").is_some();
    let built = if seeded {
        journal_from(&cfg, inp)
    } else {
        Journal::from_seed(&cfg, &fresh_journal_seed())
    };
    let mut j = match built {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let mut last_token: Option<String> = None;
    for st in inp.arr_at("steps").map(|a| a.as_slice()).unwrap_or(&[]) {
        let label = st.str_at("label").unwrap_or("");
        let c = st.get("chain").unwrap_or(&NULL);
        let zero = st.opt("expect_zero_writes").and_then(|x| x.as_bool()) == Some(true);
        let before = j.writes;
        let got = match st.str_at("kind").unwrap_or("") {
            "replay_restart" => {
                j = match restart(&cfg, &j, false) {
                    Ok(n) => n,
                    Err(e) => return Outcome::harness(&format!("step {}: restart {}", label, e)),
                };
                continue;
            }
            "session_open" => {
                let req = OpenReq {
                    session_open: st.get("session_open").unwrap_or(&NULL),
                    bundle: st.get("bundle").unwrap_or(&NULL),
                    exec: overridable(st, inp, "executor_cfg").unwrap_or(&NULL),
                    token: st.opt("bearer_token").and_then(|x| x.as_str()),
                };
                let r = sessions::verify_session_open(&cfg, c, &mut j, &req);
                if let Ok(o) = &r {
                    if o.op == "open" {
                        last_token = o.bearer_token.clone();
                    }
                    if st.opt("expect_bearer_token").and_then(|x| x.as_bool()) == Some(true)
                        && !o.bearer_token.as_deref().map(sessions::token_ok).unwrap_or(false)
                    {
                        return Outcome::harness(&format!("step {}: no 64-hex bearer token returned", label));
                    }
                }
                match r {
                    Ok(_) => Outcome::admit(),
                    Err(e) => Outcome::refuse(e),
                }
            }
            "bearer_session" => {
                let token = match st.opt("token").and_then(|x| x.as_str()) {
                    Some("__FROM_OPEN__") => last_token.clone().unwrap_or_default(),
                    Some(t) => t.to_string(),
                    None => String::new(),
                };
                let r = sessions::verify_bearer_session(&cfg, c, &mut j, &use_req(st, inp, &token));
                if let (Some(n), Ok(u)) = (st.opt("expect_debit_count").and_then(|x| x.as_u64()), &r) {
                    if u.debits as u64 != n {
                        return Outcome::harness(&format!("step {}: {} debits want {}", label, u.debits, n));
                    }
                }
                use_outcome(&r)
            }
            other => return Outcome::harness(&format!("step {}: unknown kind {}", label, other)),
        };
        if !want_matches(st, &got) {
            return Outcome::harness(&format!("step {}: {} {:?}", label, got.verdict, got.refusal));
        }
        if zero && j.writes != before {
            return Outcome::harness(&format!("step {}: wrote to the journal", label));
        }
        if let Err(m) = check_balances(&j, st.opt("check_balances")) {
            return Outcome::harness(&format!("step {}: {}", label, m));
        }
    }
    Outcome::admit()
}
