//! §4.6 optional-module runner: `federation` (module `federated-screening`, SPEC-07 §3).

use super::names_r::journal_of;
use super::{inputs, RunnerFn};
use crate::federation;
use crate::json::Value;
use crate::registry::Registry;
use crate::verifier::{Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("federation", federation_runner);
}

fn federation_runner(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let (grant, peer_ctx, policy) = match (inp.get("grant"), inp.get("peer_ctx"), inp.get("policy")) {
        (Some(g), Some(pc), Some(po)) => (g, pc, po),
        _ => return Outcome::harness("grant / peer_ctx / policy"),
    };
    // a `null` / absent `journal` input means the verifier was given no FencedJournal
    let mut journal = match journal_of(&cfg, inp) {
        Ok(j) => j,
        Err(code) => return Outcome::refuse(code),
    };
    let res = federation::verify_federation_disclosure(&cfg, inp.opt("chain"), journal.as_mut(), grant, peer_ctx, policy);
    Outcome::from_result(res)
}
