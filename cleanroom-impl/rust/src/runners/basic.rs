//! §4.1 wire/script/primitive runners and the chain-observation / seal runners of §4.2.

use super::{inputs, RunnerFn};
use crate::chain::{self, SealState, SingleUse};
use crate::hash::unhex;
use crate::json::{jcs, Value};
use crate::origin_static;
use crate::registry::Registry;
use crate::script;
use crate::verifier::{Code, Outcome, VCfg};
use crate::wire::{self, Parsed, WireCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("wire_raw", wire_raw);
    m.insert("raw_wire", raw_wire);
    m.insert("script_parse", script_parse);
    m.insert("opreturn_decode", opreturn_decode);
    m.insert("chain_obs", chain_obs);
    m.insert("seal", seal);
    m.insert("single_use_seal", single_use_seal);
}

/// Object-specific structural invariants evaluated right after Step 9b (SPEC-GAPS G-011).
pub fn post_wire_structure(p: &Parsed) -> Result<(), Code> {
    if p.type_name == "seallink-origin/1" {
        origin_static::origin_structure(crate::hash::payload_of(&p.value))?;
    }
    Ok(())
}

fn wire_raw(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let bytes = match inp.str_at("raw_hex").and_then(unhex) {
        Some(b) => b,
        None => return Outcome::harness("raw_hex"),
    };
    let wc = WireCfg {
        max_bytes_override: inp.opt("max_bytes").and_then(|v| v.as_u64()).map(|v| v as usize),
        ..cfg.wire()
    };
    Outcome::from_result(wire::verify_wire_bytes(&wc, &bytes).and_then(|p| post_wire_structure(&p)))
}

fn raw_wire(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let wc = WireCfg {
        max_bytes_override: inp.opt("max_bytes_override").and_then(|v| v.as_u64()).map(|v| v as usize),
        expected_type: inp.opt("expected_type").and_then(|v| v.as_str()),
        ..cfg.wire()
    };
    let res = if let Some(s) = inp.opt("raw_bytes_utf8").and_then(|v| v.as_str()) {
        wire::verify_wire_bytes(&wc, s.as_bytes())
    } else if let Some(b) = inp.opt("raw_bytes_hex").and_then(|v| v.as_str()).and_then(unhex) {
        wire::verify_wire_bytes(&wc, &b)
    } else if let Some(o) = inp.get("object") {
        wire::verify_object_wire(&wc, o).and_then(|p| {
            if let Some(max) = inp.opt("max_wire_bytes").and_then(|v| v.as_u64()) {
                if jcs(o).len() as u64 > max {
                    return Err("WIRE_SIZE");
                }
            }
            Ok(p)
        })
    } else {
        return Outcome::harness("no raw input");
    };
    Outcome::from_result(res.and_then(|p| post_wire_structure(&p)))
}

fn script_parse(_reg: &Registry, case: &Value) -> Outcome {
    match inputs(case).str_at("script_hex").and_then(unhex) {
        Some(b) => Outcome::from_result(script::parse_name_output(&b)),
        None => Outcome::harness("script_hex"),
    }
}

fn opreturn_decode(reg: &Registry, case: &Value) -> Outcome {
    match inputs(case).str_at("script_hex").and_then(unhex) {
        Some(b) => Outcome::from_result(script::decode_opreturn(reg, &b)),
        None => Outcome::harness("script_hex"),
    }
}

fn chain_obs(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let chain = match inp.get("chain") {
        Some(c) => c,
        None => return Outcome::harness("chain"),
    };
    let r = if inp.bool_at("rebracket") == Some(true) {
        chain::check_rebracket(&cfg, chain, cfg.risk_class)
    } else {
        chain::check_chain_observation(&cfg, chain, cfg.risk_class)
    };
    Outcome::from_result(r)
}

fn seal(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let (chain, seal) = match (inp.get("chain"), inp.get("seal")) {
        (Some(c), Some(s)) => (c, s),
        _ => return Outcome::harness("chain/seal"),
    };
    let rd = inp.opt("required_depth").and_then(|v| v.as_u64()).unwrap_or(1);
    let r = chain::check_chain_observation(&cfg, chain, cfg.risk_class)
        .and_then(|_| chain::seal_state(&cfg, chain, seal, rd))
        .and_then(|s| match s {
            SealState::Unspent => Ok(()),
            SealState::Revoked => Err("SEAL_SPENT"),
        });
    Outcome::from_result(r)
}

fn single_use_seal(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let (chain, seal) = match (inp.get("chain"), inp.get("seal")) {
        (Some(c), Some(s)) => (c, s),
        _ => return Outcome::harness("chain/seal"),
    };
    let rd = inp.opt("required_depth").and_then(|v| v.as_u64()).unwrap_or(1);
    let ca = inp.str_at("invocation_content_addr").unwrap_or("");
    let use_txid = inp.opt("use_txid").and_then(|v| v.as_str());
    let r = chain::check_chain_observation(&cfg, chain, cfg.risk_class)
        .and_then(|_| chain::single_use_state(&cfg, chain, seal, use_txid, ca, rd))
        .and_then(|s| match s {
            SingleUse::ReadyOnce { .. } => Ok(()),
            SingleUse::Revoked | SingleUse::RevokedNonClosing => Err("SEAL_SPENT"),
        });
    Outcome::from_result(r)
}
