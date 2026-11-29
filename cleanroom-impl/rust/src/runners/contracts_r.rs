//! §4.4 contract runners: assent, contract_assents, termination, verdict.

use super::identity_r::{prelude, present};
use super::{inputs, RunnerFn};
use crate::contracts::{self, AssentOpts};
use crate::json::Value;
use crate::registry::Registry;
use crate::verifier::{Code, Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("assent", assent);
    m.insert("contract_assents", contract_assents);
    m.insert("termination", termination);
    m.insert("verdict", verdict);
}

fn assent_opts<'a>(inp: &'a Value) -> AssentOpts<'a> {
    AssentOpts {
        anchor_height: inp.opt("anchor_height").and_then(|v| v.as_u64()),
        anchor_time: inp.opt("anchor_time").and_then(|v| v.as_u64()),
        assent_anchor_txid: inp.opt("assent_anchor_txid").and_then(|v| v.as_str()),
        assent_batch_proof: inp.opt("assent_batch_proof"),
        contract_anchor_txid: inp.opt("contract_anchor_txid").and_then(|v| v.as_str()),
    }
}

fn typed(cfg: &VCfg, v: Option<&Value>, ty: &'static str) -> Result<(), Code> {
    let wc = crate::wire::WireCfg {
        expected_type: Some(ty),
        ..cfg.wire()
    };
    crate::wire::verify_object_wire(&wc, v.unwrap_or(&Value::Null)).map(|_| ())
}

fn assent(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        typed(&cfg, inp.get("assent"), "seallink-assent/1")?;
        let mut journal = prelude(&cfg, inp)?;
        let c = inp.get("chain").unwrap();
        let mut j = journal.as_mut();
        contracts::verify_assent(
            &cfg,
            c,
            &mut j,
            inp.get("assent").unwrap_or(&Value::Null),
            inp.get("contract").unwrap_or(&Value::Null),
            &assent_opts(inp),
            &present(inp),
        )
    })();
    Outcome::from_result(r)
}

fn contract_assents(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let mut journal = prelude(&cfg, inp)?;
        let c = inp.get("chain").unwrap();
        let mut j = journal.as_mut();
        let assents: Vec<Value> = inp.arr_at("assents").cloned().unwrap_or_default();
        contracts::verify_contract_assents(
            &cfg,
            c,
            &mut j,
            &assents,
            inp.get("contract").unwrap_or(&Value::Null),
            &assent_opts(inp),
            inp.opt("assent_anchors"),
            &present(inp),
        )
    })();
    Outcome::from_result(r)
}

fn termination(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        typed(&cfg, inp.get("termination"), "seallink-termination/1")?;
        let mut journal = prelude(&cfg, inp)?;
        let c = inp.get("chain").unwrap();
        let mut j = journal.as_mut();
        contracts::verify_termination(
            &cfg,
            c,
            &mut j,
            inp.get("termination").unwrap_or(&Value::Null),
            inp.get("contract").unwrap_or(&Value::Null),
            inp.opt("spend_txid").and_then(|v| v.as_str()),
            &present(inp),
        )
    })();
    Outcome::from_result(r)
}

fn verdict(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        typed(&cfg, inp.get("verdict"), "seallink-verdict/1")?;
        prelude(&cfg, inp)?;
        contracts::verify_verdict(
            &cfg,
            inp.get("chain").unwrap(),
            inp.get("verdict").unwrap_or(&Value::Null),
            inp.get("contract").unwrap_or(&Value::Null),
            inp.opt("anchor_txid").and_then(|v| v.as_str()),
            inp.opt("prev_verdict"),
        )
    })();
    Outcome::from_result(r)
}
