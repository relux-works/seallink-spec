//! Vector-driven tests of `sl-services` (independent of the `sl-conform` harness): every
//! `migration` / `federation` case of `vectors/security-conformance.json` and
//! `vectors/refusal-coverage-matrix.json`, plus the stateful Phase-2 nonce replay of
//! `multi_step_journal` `d10-l1-federation-pii-nonce-replay-refuse`.
//!
//! The verifier configuration mirrors RUNNERS.md §2 for the keys these runners use
//! (`operator_min_depth`, `trusted_origin_issuer_pins`, `mode`, §2.1 module selection).

use sl_chain::{ChainConfig, ChainView, FencedJournal};
use sl_core::Value;
use sl_exec::ExecOptions;
use sl_services::{federation_gate, migration_gate, verify_federation_disclosure, verify_migration, FederationRequest, MigrationRequest};
use std::collections::BTreeSet;

fn options(inputs: &Value, module: &str) -> ExecOptions {
    let enabled: BTreeSet<String> = match inputs.get("enabled_modules").and_then(Value::as_array) {
        Some(a) => a.iter().filter_map(|m| m.as_str().map(String::from)).collect(),
        None => ["core", module].iter().filter(|m| !m.is_empty()).map(|m| m.to_string()).collect(),
    };
    let chain = ChainConfig { operator_min_depth: inputs.u64_of("operator_min_depth").unwrap_or(1), ..Default::default() };
    ExecOptions { chain, enabled_modules: enabled, trusted_origin_issuer_pins: inputs.arr_of("trusted_origin_issuer_pins").to_vec(), ..Default::default() }
}

fn opt<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k).filter(|x| !x.is_null())
}

fn journal(v: Option<&Value>) -> Result<Option<FencedJournal>, String> {
    match v.filter(|x| !x.is_null()) {
        None => Ok(None),
        Some(j) => FencedJournal::from_value(j).map(Some).map_err(|r| r.code.to_string()),
    }
}

/// `Ok(())` = admit, `Err(code)` = refuse.
fn run(runner: &str, inputs: &Value, module: &str) -> Result<(), String> {
    let opts = options(inputs, module);
    let view = opt(inputs, "chain").map(ChainView::from_value);
    match runner {
        "migration" => {
            migration_gate(&opts).map_err(|r| r.code.to_string())?;
            let mut j = journal(inputs.get("journal"))?;
            let req = MigrationRequest {
                migration: inputs.get("migration").unwrap(),
                export_bundle: inputs.get("export_bundle").unwrap(),
                mode: inputs.str_of("mode").unwrap_or("activate"),
                local_executor_pin: opt(inputs, "local_executor_pin"),
                holder_assent: opt(inputs, "holder_assent"),
                dest_accept_stmt: opt(inputs, "dest_accept_stmt"),
                manifests: opt(inputs, "manifests"),
                origin_bundle: opt(inputs, "origin_bundle"),
                origin_bundles_by_oid: opt(inputs, "origin_bundles_by_oid"),
            };
            let r = verify_migration(view.as_ref(), &opts, j.as_mut(), &req).map(|_| ()).map_err(|r| r.code.to_string());
            if inputs.bool_of("expect_zero_writes") == Some(true) {
                assert_eq!(j.as_ref().map(FencedJournal::writes).unwrap_or(0), 0, "zero journal writes");
            }
            r
        }
        "federation" => {
            federation_gate(&opts).map_err(|r| r.code.to_string())?;
            let mut j = journal(inputs.get("journal"))?;
            let req = FederationRequest { grant: inputs.get("grant").unwrap(), peer_ctx: inputs.get("peer_ctx").unwrap(), policy: inputs.get("policy").unwrap() };
            verify_federation_disclosure(view.as_ref(), &opts, j.as_mut(), &req).map(|_| ()).map_err(|r| r.code.to_string())
        }
        _ => unreachable!(),
    }
}

#[test]
fn security_and_matrix_cases() {
    let mut fails = Vec::new();
    let mut n = 0;
    for suite in ["security-conformance", "refusal-coverage-matrix"] {
        let doc = sl_core::load_vector(suite).expect("vector suite");
        for c in doc.arr_of("cases") {
            let runner = c.str_of("runner").unwrap_or_default();
            if runner != "migration" && runner != "federation" {
                continue;
            }
            n += 1;
            let id = c.str_of("id").or_else(|| c.str_of("code")).unwrap_or_default();
            let want = match c.str_of("expected_verdict") {
                Some("ADMIT") => Ok(()),
                _ => Err(c.str_of("expected_refusal").unwrap_or_default().to_string()),
            };
            let got = run(runner, c.get("inputs").unwrap(), c.str_of("module").unwrap_or("core"));
            if got != want {
                fails.push(format!("{suite}/{id}: want {want:?} got {got:?}"));
            }
        }
    }
    assert!(n >= 99, "expected >= 99 migration / federation cases, found {n}");
    assert!(fails.is_empty(), "{} failures:\n{}", fails.len(), fails.join("\n"));
}

/// Phase 2 admits once and appends exactly one `nonce` entry; replaying the same
/// `approve-pii-disclosure` on the same journal refuses `INVOKE_REPLAY` with zero entries.
#[test]
fn pii_disclosure_nonce_replay() {
    let doc = sl_core::load_vector("security-conformance").unwrap();
    let case = doc.arr_of("cases").iter().find(|c| c.str_of("id") == Some("d10-l1-federation-pii-nonce-replay-refuse")).expect("multi-step case").clone();
    let inputs = case.get("inputs").unwrap();
    let mut j = FencedJournal::from_value(inputs.get("journal").unwrap()).unwrap();
    for step in inputs.arr_of("steps") {
        let opts = options(step, case.str_of("module").unwrap_or("core"));
        let view = ChainView::from_value(step.get("chain").unwrap());
        let req = FederationRequest { grant: step.get("grant").unwrap(), peer_ctx: step.get("peer_ctx").unwrap(), policy: step.get("policy").unwrap() };
        let before = j.pos();
        let got = verify_federation_disclosure(Some(&view), &opts, Some(&mut j), &req).map(|_| ()).map_err(|r| r.code.to_string());
        let want = match step.str_of("want_verdict") {
            Some("ADMIT") => Ok(()),
            _ => Err(step.str_of("want_refusal").unwrap_or_default().to_string()),
        };
        assert_eq!(got, want, "step {:?}", step.str_of("label"));
        assert_eq!(j.pos() - before, step.u64_of("expect_entries_delta").unwrap(), "entries delta of step {:?}", step.str_of("label"));
    }
}
