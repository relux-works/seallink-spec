//! §4.4 `origin_status` runner (`verify_origin_and_status` plus optional post-conditions).

use super::{inputs, names_r, RunnerFn};
use crate::json::Value;
use crate::origin::{self, OriginOpts, OriginView};
use crate::registry::Registry;
use crate::verifier::{Code, Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("origin_status", origin_status);
}

/// Options of the `origin_status` contract shared with multi-step runners.
pub fn opts_of(inp: &Value) -> OriginOpts {
    OriginOpts {
        at_height: inp.opt("at_height").and_then(|v| v.as_u64()),
        at_time: inp.opt("at_time").and_then(|v| v.as_u64()),
        historical_existence_only: inp.opt("historical_existence_only").and_then(|v| v.as_bool()).unwrap_or(false),
        assert_binding_id: inp.opt("assert_binding_id").and_then(|v| v.as_str()).map(|s| s.to_string()),
    }
}

/// Optional `expect_*` post-conditions over an admitted view; `Err` names the failed one.
pub fn postconditions(inp: &Value, v: &OriginView) -> Result<(), String> {
    if let Some(want) = inp.opt("expect_active_name").and_then(|x| x.as_str()) {
        if v.name != want {
            return Err(format!("postcondition expect_active_name: want {} got {}", want, v.name));
        }
    }
    if let Some(want) = inp.opt("expect_recovery_burned").and_then(|x| x.as_bool()) {
        if v.recovery_burned != want {
            return Err(format!("postcondition expect_recovery_burned: want {} got {}", want, v.recovery_burned));
        }
    }
    if let Some(want) = inp.opt("expect_recovery_outcome").and_then(|x| x.as_str()) {
        if v.recovery_outcome.as_deref() != Some(want) {
            return Err(format!("postcondition expect_recovery_outcome: want {} got {:?}", want, v.recovery_outcome));
        }
    }
    if let Some(want) = inp.opt("expect_rebind_outcome").and_then(|x| x.as_str()) {
        if v.rebind_outcome.as_deref() != Some(want) {
            return Err(format!("postcondition expect_rebind_outcome: want {} got {:?}", want, v.rebind_outcome));
        }
    }
    Ok(())
}

fn origin_status(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<OriginView, Code> {
        names_r::validate_pins(&cfg, inp.opt("trusted_origin_issuer_pins"))?;
        let chain_v = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        let mut journal = names_r::journal_of(&cfg, inp)?;
        if let Some(j) = &journal {
            j.check_continuity()?;
        }
        // RUNNERS.md §4.4: the runner calls `verify_origin_and_status` directly; the consistent
        // observation gate of SPEC-02 §4 belongs to the effectful entry points (several origin
        // vectors deliberately carry a tip that differs from their observation bracket).
        let bundle = inp.get("origin_bundle").ok_or("ORIGIN_UNVERIFIED")?;
        origin::verify_origin_and_status(&cfg, chain_v, bundle, journal.as_mut(), &opts_of(inp))
    })();
    match r {
        Err(e) => Outcome::refuse(e),
        Ok(v) => match postconditions(inp, &v) {
            Err(msg) => Outcome::harness(&msg),
            Ok(()) => Outcome::verdict(if v.capacity == "ward" { "ADMIT_WARD" } else { "ADMIT_AUTONOMOUS" }),
        },
    }
}
