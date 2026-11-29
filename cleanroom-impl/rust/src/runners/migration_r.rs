//! §4.6 optional-module runner: `migration` (module `service-migration`, SPEC-07 §2).

use super::identity_r::present;
use super::names_r::journal_of;
use super::{inputs, RunnerFn};
use crate::json::Value;
use crate::migration::{self, MigrationReq};
use crate::registry::Registry;
use crate::verifier::{Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("migration", migration_runner);
}

fn migration_runner(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let (mig, bundle) = match (inp.get("migration"), inp.get("export_bundle")) {
        (Some(m), Some(b)) => (m, b),
        _ => return Outcome::harness("migration / export_bundle"),
    };
    let mut journal = match journal_of(&cfg, inp) {
        Ok(j) => j,
        Err(code) => return Outcome::refuse(code),
    };
    let req = MigrationReq {
        migration: mig,
        export_bundle: bundle,
        // RUNNERS.md §2: migration verification mode defaults to "activate"
        mode: match inp.opt("mode") {
            Some(v) => v.as_str().unwrap_or(""),
            None => "activate",
        },
        local_executor_pin: inp.opt("local_executor_pin"),
        holder_assent: inp.opt("holder_assent"),
        dest_accept_stmt: inp.opt("dest_accept_stmt"),
    };
    let res = {
        let mut j = journal.as_mut();
        migration::verify_migration(&cfg, inp.opt("chain"), &mut j, &req, &present(inp))
    };
    let writes = journal.as_ref().map(|j| j.writes).unwrap_or(0);
    // Post-conditions (harness-level): zero writes on request, on every refusal and in stage
    // mode; exactly one `migration-applied` entry on an admitted activation.
    if inp.opt("expect_zero_writes").and_then(|v| v.as_bool()) == Some(true) && writes != 0 {
        return Outcome::harness("postcondition expect_zero_writes");
    }
    match &res {
        Ok(()) if req.mode == "activate" => {
            let applied = journal
                .as_ref()
                .and_then(|j| j.entries.last())
                .map(|e| e.str_at("kind") == Some("migration-applied"))
                .unwrap_or(false);
            if writes != 1 || !applied {
                return Outcome::harness("postcondition: activate must append exactly one migration-applied entry");
            }
        }
        Ok(()) => {
            if writes != 0 {
                return Outcome::harness("postcondition: stage must not write");
            }
        }
        Err(_) => {}
    }
    Outcome::from_result(res)
}
