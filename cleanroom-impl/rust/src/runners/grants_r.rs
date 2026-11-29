//! §4.6 grant / two-phase execution runners.

use super::{inputs, RunnerFn};
use crate::grants::{self, Admission, InvReq};
use crate::hash::{unhex, unhex32};
use crate::journal::Journal;
use crate::json::Value;
use crate::registry::Registry;
use crate::verifier::{Code, Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("invocation", invocation);
}

/// Journal seed + the optional external CAS witness / fault-injection inputs.
pub fn journal_from(cfg: &VCfg, inp: &Value) -> Result<Journal, Code> {
    let seed = inp.opt("journal").cloned().unwrap_or_else(|| {
        let mut v = Value::obj();
        v.set("journal_id", Value::s(inp.str_at("journal_id").unwrap_or("")));
        v
    });
    let mut j = Journal::from_seed(cfg, &seed)?;
    if let Some(w) = inp.opt("external_witness") {
        if let Some(id) = w.str_at("journal_id") {
            j.witness_id = id.to_string();
        }
        if let Some(p) = w.u64_at("pos") {
            j.witness_pos = p;
        }
        if let Some(cm) = w.str_at("commitment").and_then(unhex32) {
            j.witness_commitment = cm;
        }
        if let Some(t) = w.u64_at("active_write_token") {
            j.active_token = t;
        }
    }
    if let Some(t) = inp.opt("write_token").and_then(|x| x.as_u64()) {
        j.write_token = t;
    }
    if let Some(r) = inp.opt("write_race").and_then(|x| x.as_str()) {
        j.write_race = Some(r.to_string());
    }
    Ok(j)
}

pub fn inv_req<'a>(inp: &'a Value, invocation: &'a Value, bundle: &'a Value, exec: &'a Value) -> InvReq<'a> {
    InvReq {
        invocation,
        bundle,
        exec,
        actual_message_meta: inp.opt("actual_message_meta"),
        raw_message: inp.opt("raw_message_hex").and_then(|x| x.as_str()).and_then(unhex),
        use_txid: inp.opt("use_txid").and_then(|x| x.as_str()),
    }
}

pub fn outcome_of(r: Result<Admission, Code>) -> Outcome {
    match r {
        Ok(Admission::Uncertain) => Outcome::verdict("UNCERTAIN"),
        Ok(_) => Outcome::admit(),
        Err(c) => Outcome::refuse(c),
    }
}

fn invocation(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    static NULL: Value = Value::Null;
    let c = inp.get("chain").unwrap_or(&NULL);
    let mut j = match journal_from(&cfg, inp) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let req = inv_req(
        inp,
        inp.get("invocation").unwrap_or(&NULL),
        inp.get("bundle").unwrap_or(&NULL),
        inp.get("executor_cfg").unwrap_or(&NULL),
    );
    let r = grants::verify_invocation(&cfg, c, &mut j, &req, None);
    if inp.opt("expect_zero_writes").and_then(|x| x.as_bool()) == Some(true) && j.writes != 0 {
        return Outcome::harness("expect_zero_writes violated");
    }
    if inp.opt("expect_zero_closures").and_then(|x| x.as_bool()) == Some(true) && j.closure_writes != 0 {
        return Outcome::harness("expect_zero_closures violated");
    }
    outcome_of(r)
}
