//! Whole-suite conformance run plus a control plant for the harness itself.

use seallink::json::{jcs_string, parse_file, Value};
use seallink::registry::{find_repo_root, Registry};
use seallink::suites::{self, Report};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn run_all(root: &Path) -> Vec<Report> {
    let reg = Registry::load(root).expect("registry");
    suites::all().into_iter().map(|(_, f)| f(&reg)).collect()
}

fn failures(r: &Report) -> BTreeSet<String> {
    r.failures.iter().map(|(id, _)| id.clone()).collect()
}

/// Published case counts of the runner-dispatched and direct suites (RUNNERS.md §1).
const EXPECTED_TOTALS: [(&str, usize); 5] = [
    ("wire-jcs-and-hashes.json", 85),
    ("ledger-scripts-and-opreturn.json", 62),
    ("constraints-and-schemas.json", 42),
    ("refusal-coverage-matrix.json", 90),
    ("security-conformance.json", 1399),
];

// Claim: every suite under `vectors/` executes ALL of its cases (the five counted suites match
// their published totals, so nothing is skipped) and every case passes. Limit: the trace suites
// have no published case count; their totals are whatever the record / step walk produces.
#[test]
fn all_suites_pass_with_zero_skips() {
    let reports = run_all(&find_repo_root());
    for (suite, total) in EXPECTED_TOTALS {
        let r = reports.iter().find(|r| r.suite == suite).unwrap_or_else(|| panic!("suite {} not run", suite));
        assert_eq!(r.total, total, "{}: executed case count", suite);
    }
    for want in ["trace-01", "trace-02", "trace-03", "trace-04"] {
        assert!(reports.iter().any(|r| r.suite.starts_with(want) && r.total > 0), "{} not run", want);
    }
    let failed: Vec<String> = reports
        .iter()
        .flat_map(|r| r.failures.iter().map(move |(id, m)| format!("{} :: {} :: {}", r.suite, id, m)))
        .collect();
    assert!(failed.is_empty(), "{} failing cases, first: {:?}", failed.len(), failed.iter().take(5).collect::<Vec<_>>());
}

fn flip_hex(s: &str) -> String {
    let mut c: Vec<char> = s.chars().collect();
    c[0] = if c[0] == '0' { '1' } else { '0' };
    c.into_iter().collect()
}

/// Flip the first string found under `key` (depth-first); returns whether one was found.
fn flip_first(v: &mut Value, key: &str) -> bool {
    match v {
        Value::Obj(m) => {
            if let Some(Value::Str(s)) = m.get_mut(key) {
                *s = flip_hex(s);
                return true;
            }
            m.values_mut().any(|x| flip_first(x, key))
        }
        Value::Arr(a) => a.iter_mut().any(|x| flip_first(x, key)),
        _ => false,
    }
}

fn link(src: &Path, dst: &Path) {
    std::os::unix::fs::symlink(src, dst).unwrap_or_else(|e| panic!("symlink {:?}: {}", dst, e));
}

// Claim: the suite drivers detect a wrong expectation — four planted single-point corruptions of
// the vector files (a matrix refusal code, a security ADMIT verdict, a direct-suite hash, a trace
// journal commitment, a trace-02 origin refusal) each surface as a NEW failure of the planted case (for the sequential
// trace: that step plus the steps depending on its journal state), and nothing else changes. This guards against a harness that passes vacuously (ignored expectations,
// swallowed errors, skipped cases). Limit: one plant per driver family, not an exhaustive
// mutation test of every assertion.
#[test]
fn harness_detects_planted_violations() {
    let root = find_repo_root();
    let baseline = run_all(&root);
    let base_fail = |suite: &str| failures(baseline.iter().find(|r| r.suite == suite).expect("suite"));

    let scratch = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("control-plant-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(scratch.join("vectors")).expect("scratch");
    for d in ["registry", "schemas", "conformance"] {
        link(&root.join(d), &scratch.join(d));
    }
    let planted = [
        "refusal-coverage-matrix.json",
        "security-conformance.json",
        "wire-jcs-and-hashes.json",
        "trace-01-mail-offline-revoke.json",
        "trace-02-guardian-succession-assent.json",
    ];
    for e in std::fs::read_dir(root.join("vectors")).expect("vectors") {
        let p = e.expect("entry").path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if !planted.contains(&name.as_str()) {
            link(&p, &scratch.join("vectors").join(&name));
        }
    }
    let write = |name: &str, v: &Value| std::fs::write(scratch.join("vectors").join(name), jcs_string(v)).expect("write");

    // 1. matrix: a different registered refusal code on the first case
    let mut m = parse_file(&root.join("vectors/refusal-coverage-matrix.json")).expect("matrix");
    let matrix_id = {
        let Value::Obj(top) = &mut m else { panic!("matrix shape") };
        let Some(Value::Arr(cases)) = top.get_mut("cases") else { panic!("matrix cases") };
        // the matrix driver reports a case as `<code>[<runner>] <<runner>>`
        let report_id = |c: &Value| {
            let r = c.str_at("runner").unwrap_or("");
            format!("{}[{}] <{}>", c.str_at("code").unwrap_or(""), r, r)
        };
        let bf = base_fail("refusal-coverage-matrix.json");
        let c = cases.iter_mut().find(|c| !bf.contains(&report_id(c))).expect("a passing matrix case");
        let id = report_id(c);
        let other = if c.str_at("expected_refusal") == Some("WIRE_JSON") { "WIRE_SIZE" } else { "WIRE_JSON" };
        c.set("expected_refusal", Value::s(other));
        id
    };
    write("refusal-coverage-matrix.json", &m);

    // 2. security: a passing ADMIT case now claims REFUSE / WIRE_MEMBER
    let mut s = parse_file(&root.join("vectors/security-conformance.json")).expect("security");
    let security_id = {
        let Value::Obj(top) = &mut s else { panic!("security shape") };
        let Some(Value::Arr(cases)) = top.get_mut("cases") else { panic!("security cases") };
        let report_id = |c: &Value| format!("{} <{}>", c.str_at("id").unwrap_or(""), c.str_at("runner").unwrap_or(""));
        let bf = base_fail("security-conformance.json");
        let c = cases
            .iter_mut()
            .find(|c| c.str_at("expected_verdict") == Some("ADMIT") && !bf.contains(&report_id(c)))
            .expect("a passing ADMIT case");
        c.set("expected_verdict", Value::s("REFUSE"));
        c.set("expected_refusal", Value::s("WIRE_MEMBER"));
        report_id(c)
    };
    write("security-conformance.json", &s);

    // 3. direct suite: one corrupted expected hash
    let mut w = parse_file(&root.join("vectors/wire-jcs-and-hashes.json")).expect("wire");
    assert!(flip_first(&mut w, "content_addr"), "no content_addr member to corrupt");
    write("wire-jcs-and-hashes.json", &w);

    // 4. trace: the head commitment after the first journal write
    let mut t = parse_file(&root.join("vectors/trace-01-mail-offline-revoke.json")).expect("trace-01");
    assert!(flip_first(&mut t, "c_after"), "no c_after member to corrupt");
    write("trace-01-mail-offline-revoke.json", &t);

    // 5. trace-02: the refusal expected when asserting the cancelled recovery candidate
    let mut t2 = parse_file(&root.join("vectors/trace-02-guardian-succession-assent.json")).expect("trace-02");
    {
        let Value::Obj(top) = &mut t2 else { panic!("trace-02 shape") };
        let nr = top.get_mut("name_recovery_positive_traces").expect("name_recovery_positive_traces");
        let Value::Obj(nr) = nr else { panic!("nr shape") };
        let Some(br @ Value::Obj(_)) = nr.get_mut("branch_a_timely_0x10_cancel_restores_b1") else { panic!("branch a") };
        br.set("expected_cancelled_b2_refusal", Value::s("ORIGIN_UNVERIFIED"));
    }
    write("trace-02-guardian-succession-assent.json", &t2);

    let mutated = run_all(&scratch);
    let new_fail = |suite: &str| -> BTreeSet<String> {
        let r = mutated.iter().find(|r| r.suite == suite).expect("suite");
        failures(r).difference(&base_fail(suite)).cloned().collect()
    };
    assert_eq!(new_fail("refusal-coverage-matrix.json"), BTreeSet::from([matrix_id]), "matrix plant");
    assert_eq!(new_fail("security-conformance.json"), BTreeSet::from([security_id]), "security plant");
    assert_eq!(new_fail("wire-jcs-and-hashes.json").len(), 1, "direct-suite plant: {:?}", new_fail("wire-jcs-and-hashes.json"));
    // A trace is sequential: the corrupted first step fails, and later steps that depend on
    // the journal state it would have produced may fail with it. Records are unaffected.
    let trace_new = new_fail("trace-01-mail-offline-revoke.json");
    assert!(trace_new.contains("step:offline_issuer_admit_mail_read"), "trace plant not detected: {:?}", trace_new);
    assert!(trace_new.iter().all(|id| id.starts_with("step:")), "trace plant leaked outside steps: {:?}", trace_new);
    assert_eq!(
        new_fail("trace-02-guardian-succession-assent.json"),
        BTreeSet::from(["name_recovery:branch_a_timely_0x10_cancel_restores_b1".to_string()]),
        "trace-02 plant"
    );
    // untouched suites are unaffected, and no plant made anything start passing
    for b in &baseline {
        let after = mutated.iter().find(|r| r.suite == b.suite).expect("suite");
        assert_eq!(after.total, b.total, "{}: case count changed", b.suite);
        assert!(failures(b).is_subset(&failures(after)), "{}: a baseline failure disappeared", b.suite);
        if !planted.contains(&b.suite.as_str()) {
            assert_eq!(failures(after), failures(b), "{}: untouched suite changed", b.suite);
        }
    }
    std::fs::remove_dir_all(&scratch).expect("cleanup");
}
