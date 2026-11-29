//! Runner registry: one function per runner name of `vectors/RUNNERS.md §4`.

pub mod artifact_r;
pub mod basic;
pub mod contracts_r;
pub mod federation_r;
pub mod grants_r;
pub mod identity_r;
pub mod logs_r;
pub mod migration_r;
pub mod origin_r;
pub mod names_r;
pub mod sessions_r;
pub mod tier2_r;

use crate::json::Value;
use crate::registry::Registry;
use crate::verifier::Outcome;
use std::collections::BTreeMap;

/// A runner receives the whole case object (for `module` / `inputs`) and returns an outcome.
pub type RunnerFn = fn(&Registry, &Value) -> Outcome;

pub fn registry() -> BTreeMap<&'static str, RunnerFn> {
    let mut m: BTreeMap<&'static str, RunnerFn> = BTreeMap::new();
    basic::register(&mut m);
    names_r::register(&mut m);
    identity_r::register(&mut m);
    contracts_r::register(&mut m);
    tier2_r::register(&mut m);
    grants_r::register(&mut m);
    logs_r::register(&mut m);
    migration_r::register(&mut m);
    origin_r::register(&mut m);
    sessions_r::register(&mut m);
    federation_r::register(&mut m);
    artifact_r::register(&mut m);
    m
}

pub fn inputs(case: &Value) -> &Value {
    static EMPTY: Value = Value::Null;
    case.get("inputs").unwrap_or(&EMPTY)
}
