//! The 100% conformance gate: every suite must pass completely.
//!
//! Runner-dispatched suites additionally require `executed == len(cases)` (every case
//! reached a registered runner). These tests fail until every runner, direct suite and
//! trace is implemented; they are intentionally not `#[ignore]`d.

use sl_conform::harness::render;
use sl_conform::{run_suite, Registry};

fn gate(name: &str) {
    let reg = Registry::with_all();
    let rep = run_suite(name, &reg, None).unwrap_or_else(|| panic!("unknown suite {name}"));
    eprint!("{}", render(std::slice::from_ref(&rep), &reg, false, 20));
    if let sl_conform::harness::ReportKind::Cases(cs) = rep.kind {
        let n = sl_conform::load_cases(cs).expect("load").len();
        assert_eq!(rep.expected_count, n, "{name}: selected cases");
        assert_eq!(rep.executed, n, "{name}: executed {}/{n} cases (unregistered runners)", rep.executed);
    }
    assert!(rep.ok(), "{name}: {}/{} pass{}", rep.passed, rep.total, rep.error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default());
}

#[test]
fn phase_a_wire_jcs_and_hashes() {
    gate("wire-jcs-and-hashes");
}

#[test]
fn phase_a_ledger_scripts_and_opreturn() {
    gate("ledger-scripts-and-opreturn");
}

#[test]
fn phase_a_constraints_and_schemas() {
    gate("constraints-and-schemas");
}

#[test]
fn phase_b_refusal_coverage_matrix() {
    gate("refusal-coverage-matrix");
}

#[test]
fn phase_b_security_conformance() {
    gate("security-conformance");
}

#[test]
fn phase_b_trace_01() {
    gate("trace-01-mail-offline-revoke");
}

#[test]
fn phase_b_trace_02() {
    gate("trace-02-guardian-succession-assent");
}

#[test]
fn phase_b_trace_03() {
    gate("trace-03-delegation-pool-single-use");
}

#[test]
fn phase_b_trace_04() {
    gate("trace-04-agent-guardian-intake");
}
