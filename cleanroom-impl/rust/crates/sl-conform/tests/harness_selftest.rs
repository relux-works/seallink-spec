//! Self-tests of the harness mechanics (no runner semantics).

use sl_conform::direct::{DirectKind, DirectResult, DirectSuite};
use sl_conform::*;
use sl_core::Value;
use std::collections::BTreeSet;

fn synthetic(suite: CaseSuite, runner: &str, expected: Expected) -> Case {
    Case {
        suite,
        index: 0,
        id: "synthetic".into(),
        runner: runner.into(),
        module: "core".into(),
        inputs: Value::object(Vec::<(String, Value)>::new()),
        expected,
        note: String::new(),
        rules: vec![],
        code: None,
    }
}

fn refuse_member(_: &Case) -> Outcome {
    Outcome::refuse("WIRE_MEMBER").with_detail("d")
}
fn admit(_: &Case) -> Outcome {
    Outcome::admit()
}
fn admit_with_code(_: &Case) -> Outcome {
    Outcome::new(Verdict::Admit, Some("WIRE_MEMBER".into()))
}
fn boom(_: &Case) -> Outcome {
    panic!("runner exploded")
}

#[test]
fn pass_rule_is_exact() {
    let mut reg = Registry::new();
    reg.register("wire_raw", refuse_member);
    reg.register("raw_wire", admit);
    reg.register("seal", admit_with_code);
    let want_member = Expected { verdict: Verdict::Refuse, refusal: Some("WIRE_MEMBER".into()) };
    let want_key = Expected { verdict: Verdict::Refuse, refusal: Some("WIRE_KEY".into()) };
    let want_admit = Expected { verdict: Verdict::Admit, refusal: None };
    assert!(run_case(&reg, &synthetic(CaseSuite::RefusalMatrix, "wire_raw", want_member.clone())).pass);
    assert!(!run_case(&reg, &synthetic(CaseSuite::RefusalMatrix, "wire_raw", want_key)).pass);
    assert!(!run_case(&reg, &synthetic(CaseSuite::RefusalMatrix, "raw_wire", want_member)).pass);
    assert!(run_case(&reg, &synthetic(CaseSuite::SecurityConformance, "raw_wire", want_admit.clone())).pass);
    assert!(!run_case(&reg, &synthetic(CaseSuite::SecurityConformance, "seal", want_admit)).pass, "ADMIT + refusal is not ADMIT");
}

#[test]
fn unregistered_and_panics_fail() {
    let mut reg = Registry::new();
    reg.register("chain_obs", boom);
    let want = Expected { verdict: Verdict::Admit, refusal: None };
    let r = run_case(&reg, &synthetic(CaseSuite::SecurityConformance, "seal", want.clone()));
    assert_eq!(r.status, CaseStatus::Unregistered);
    assert!(!r.pass);
    let r = run_case(&reg, &synthetic(CaseSuite::SecurityConformance, "chain_obs", want));
    assert_eq!(r.status, CaseStatus::Panicked);
    assert!(!r.pass && r.detail.contains("runner exploded"), "{}", r.detail);
    // Panics outside `catch` still propagate normally.
    assert!(std::panic::catch_unwind(|| panic!("outside")).is_err());
}

#[test]
#[should_panic(expected = "registered twice")]
fn duplicate_registration_panics() {
    let mut reg = Registry::new();
    reg.register("seal", admit);
    reg.register("seal", admit);
}

#[test]
#[should_panic(expected = "not a runner")]
fn unknown_runner_name_panics() {
    Registry::new().register("not_a_runner", admit);
}

#[test]
fn known_runners_match_contract() {
    let s = sl_core::schemas();
    let mut contract = BTreeSet::new();
    for def in ["MatrixCase", "SecurityCase"] {
        let e = s.get(&format!("schemas/runner-contract.schema.json#/$defs/{def}/properties/runner/enum")).unwrap();
        contract.extend(e.as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()));
    }
    let known: BTreeSet<String> = KNOWN_RUNNERS.iter().map(|s| s.to_string()).collect();
    assert_eq!(known, contract);
    for r in KNOWN_RUNNERS {
        assert!(sl_conform::runners::suggested_area(r).is_some(), "{r}");
    }
}

#[test]
fn case_loading_and_expected_rule() {
    let m = load_cases(CaseSuite::RefusalMatrix).unwrap();
    assert_eq!(m.len(), 90);
    let ids: BTreeSet<&str> = m.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), 90, "matrix ids (codes) unique");
    assert!(m.iter().all(|c| c.expected.verdict == Verdict::Refuse && c.expected.refusal.is_some()));
    let s = load_cases(CaseSuite::SecurityConformance).unwrap();
    assert_eq!(s.len(), 1399);
    let ids: BTreeSet<&str> = s.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), 1399);
    assert!(s.iter().all(|c| (c.expected.verdict == Verdict::Refuse) == c.expected.refusal.is_some()));
    assert!(s.iter().all(|c| !c.note.is_empty() && !c.rules.is_empty()));
    // Every expected refusal is registered.
    for c in m.iter().chain(s.iter()) {
        if let Some(r) = &c.expected.refusal {
            assert!(sl_core::registry().is_registered_refusal(r), "{}: {r}", c.id);
        }
    }
}

#[test]
fn verifier_config_from_every_case() {
    for suite in CaseSuite::ALL {
        for c in load_cases(suite).unwrap() {
            let cfg = c.config();
            assert!(cfg.input_errors.is_empty(), "{}: {:?}", c.id, cfg.input_errors);
            assert!(MODULE_TAGS.contains(&c.module.as_str()));
            if !c.has("enabled_modules") {
                let mut want: BTreeSet<String> = ["core".to_string()].into();
                want.insert(c.module.clone());
                assert_eq!(cfg.enabled_modules, want, "{}", c.id);
            } else {
                let given: BTreeSet<String> = c.input_strings("enabled_modules").into_iter().collect();
                assert_eq!(cfg.enabled_modules, given, "{}", c.id);
            }
            assert_eq!(cfg.required_depth, c.input_u64("required_depth").unwrap_or(cfg.operator_min_depth.max(1)));
        }
    }
}

fn covers_everything(doc: &Value) -> DirectResult {
    let mut r = DirectResult::default();
    for (k, v) in doc.as_object().unwrap().iter() {
        if v.is_object() || v.is_array() {
            r.pass(k, "x");
        }
    }
    r
}
fn covers_one(doc: &Value) -> DirectResult {
    let mut r = DirectResult::default();
    let _ = doc;
    r.pass("jcs_positive", "x");
    r
}

#[test]
fn direct_coverage_rule() {
    let full = DirectSuite { name: "wire-jcs-and-hashes", kind: DirectKind::Direct, run: covers_everything };
    assert!(run_direct_suite(&full).ok());
    let partial = DirectSuite { name: "wire-jcs-and-hashes", kind: DirectKind::Direct, run: covers_one };
    let rep = run_direct_suite(&partial);
    assert!(!rep.ok());
    assert_eq!(rep.passed, 1);
    let trace = DirectSuite { name: "trace-01-mail-offline-revoke", kind: DirectKind::Trace, run: covers_one };
    assert!(run_direct_suite(&trace).ok());
    assert_eq!(DIRECT_SUITES.len(), 7);
    assert_eq!(suite_names().len(), 9);
}

#[test]
fn empty_filtered_selection_is_not_selected() {
    let mut reg = Registry::new();
    reg.register("wire_raw", refuse_member);
    // `multi_step_journal` has no matrix case: under a runner filter the matrix is "not selected"
    // (neither OK nor FAIL) and does not fail the gate of the filtered run.
    let rep = run_case_suite(CaseSuite::RefusalMatrix, &reg, Some("multi_step_journal"));
    assert_eq!((rep.expected_count, rep.total), (0, 0));
    assert!(rep.not_selected() && rep.gate_ok() && !rep.ok());
    let table = sl_conform::harness::render(std::slice::from_ref(&rep), &reg, true, 5);
    assert!(table.contains("not selected") && !table.contains("FAIL"), "{table}");
    // A filter that does select cases keeps the strict gate.
    let rep = run_case_suite(CaseSuite::RefusalMatrix, &reg, Some("wire_raw"));
    assert!(rep.expected_count > 0 && !rep.not_selected());
    // Unfiltered: zero executed cases (no runner registered for most) still fail.
    let empty = Registry::new();
    let rep = run_case_suite(CaseSuite::RefusalMatrix, &empty, None);
    assert!(!rep.not_selected() && !rep.ok() && !rep.gate_ok());
    assert_eq!(rep.executed, 0);
}

#[test]
fn json_records_match_tallies() {
    let mut reg = Registry::new();
    reg.register("wire_raw", refuse_member);
    let cases = run_case_suite(CaseSuite::RefusalMatrix, &reg, None);
    // One record per executed case (unregistered runners are not executed).
    assert_eq!(cases.records.len(), cases.executed);
    assert!(cases.records.iter().all(|r| r.group == "wire_raw" && r.verdict == "REFUSE" && r.refusal == "WIRE_MEMBER" && r.expected_verdict == "REFUSE"));
    let direct = run_direct_suite(&DirectSuite { name: "wire-jcs-and-hashes", kind: DirectKind::Direct, run: covers_one });
    // One record per tallied check, including the coverage-rule failures.
    assert_eq!(direct.records.len(), direct.total);
    let text = sl_conform::harness::json_lines(&[cases, direct]);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), text.matches('\n').count());
    for l in &lines {
        let v = sl_core::parse_json(l.as_bytes()).expect("json line");
        let keys: BTreeSet<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["expected_refusal", "expected_verdict", "group", "id", "pass", "refusal", "suite", "verdict"].into_iter().collect());
        assert!(v.str_of("suite").unwrap().ends_with(".json"));
    }
}
