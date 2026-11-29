//! §4.5 runner `tier2_name_history` (module `artifact-notarization`).

use super::{inputs, RunnerFn};
use crate::json::Value;
use crate::registry::Registry;
use crate::tier2::{verify_tier2_name_history_page, Tier2Opts};
use crate::verifier::{Outcome, VCfg};
use num_bigint::BigUint;
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("tier2_name_history", tier2_name_history);
}

fn big(v: Option<&Value>) -> Option<BigUint> {
    match v {
        None => Some(BigUint::from(0u32)),
        Some(Value::Int(i)) => Some(BigUint::from(*i)),
        Some(Value::Num(s)) | Some(Value::Str(s)) => {
            if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) {
                BigUint::parse_bytes(s.as_bytes(), 10)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn tier2_name_history(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let (page, expected) = match (inp.get("page"), inp.get("expected_owner_policy")) {
        (Some(p), Some(e)) => (p, e),
        _ => return Outcome::harness("page / expected_owner_policy"),
    };
    let minimum_chainwork = match big(inp.opt("minimum_chainwork")) {
        Some(b) => b,
        None => return Outcome::harness("minimum_chainwork"),
    };
    let opts = Tier2Opts {
        expected_owner_policy: expected,
        trusted_checkpoint: inp.opt("trusted_checkpoint"),
        minimum_chainwork,
        current_time: inp.opt("current_time").and_then(|v| v.as_u64()),
        allow_unresolved_voluntary_rebind: inp.opt("allow_unresolved_voluntary_rebind").and_then(|v| v.as_bool()).unwrap_or(false),
    };
    crate::tier2::clear_reason();
    let res = match verify_tier2_name_history_page(&cfg, &opts, page) {
        Ok(r) => r,
        Err(c) => {
            if std::env::var("SEALLINK_T2_TRACE").is_ok() {
                eprintln!("T2TRACE {} => {} [{}]", case.str_at("id").unwrap_or("?"), c, crate::tier2::last_reason());
            }
            return Outcome::refuse(c);
        }
    };
    // Post-condition assertions on an ADMIT.
    if let Some(want) = inp.opt("expect_owner_authored").and_then(|v| v.as_arr()) {
        let got: Vec<Value> = res.updates.iter().map(|u| Value::Bool(u.owner_authored)).collect();
        if &got != want {
            return Outcome::harness(&format!("postcondition expect_owner_authored: got {:?}", got));
        }
    }
    if let Some(want) = inp.opt("expect_next_cursor_owner_policy") {
        if res.final_owner_policy.as_ref() != Some(want) {
            return Outcome::harness("postcondition expect_next_cursor_owner_policy");
        }
    }
    if let Some(want) = inp.opt("expect_next_header_checkpoint") {
        if res.next_header_checkpoint.as_ref() != Some(want) {
            return Outcome::harness(&format!(
                "postcondition expect_next_header_checkpoint: got {:?}",
                res.next_header_checkpoint.as_ref().map(crate::json::jcs_string)
            ));
        }
    }
    if inp.opt("expect_final_owner_policy_is_none").and_then(|v| v.as_bool()) == Some(true) && res.final_owner_policy.is_some() {
        return Outcome::harness("postcondition expect_final_owner_policy_is_none");
    }
    Outcome::admit()
}
