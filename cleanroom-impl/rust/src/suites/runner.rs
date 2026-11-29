//! Runner-dispatched suites: refusal-coverage-matrix.json and security-conformance.json.

use super::{load_vectors, Report};
use crate::registry::Registry;
use crate::runners;
use crate::verifier::Outcome;
use std::collections::BTreeMap;

fn judge(want_verdict: &str, want_refusal: Option<&str>, got: &Outcome) -> Result<(), String> {
    if got.verdict == want_verdict && got.refusal.as_deref() == want_refusal {
        Ok(())
    } else {
        Err(format!(
            "got {}/{} want {}/{}",
            got.verdict,
            got.refusal.as_deref().unwrap_or("-"),
            want_verdict,
            want_refusal.unwrap_or("-")
        ))
    }
}

fn run(reg: &Registry, file: &str, matrix: bool) -> Report {
    let mut rep = Report::new(file);
    let d = match load_vectors(reg, file) {
        Ok(d) => d,
        Err(e) => {
            rep.case("load", Err(e));
            return rep;
        }
    };
    let rmap = runners::registry();
    let only_runner = std::env::var("SEALLINK_RUNNER").ok();
    let only_id = std::env::var("SEALLINK_CASE").ok();
    let mut per_runner: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for c in d.arr_at("cases").map(|a| a.as_slice()).unwrap_or(&[]) {
        let runner = c.str_at("runner").unwrap_or("?");
        let id = if matrix {
            format!("{}[{}]", c.str_at("code").unwrap_or("?"), runner)
        } else {
            c.str_at("id").unwrap_or("?").to_string()
        };
        if let Some(r) = &only_runner {
            if r != runner {
                continue;
            }
        }
        if let Some(i) = &only_id {
            if !id.contains(i.as_str()) {
                continue;
            }
        }
        let (wv, wr) = if matrix {
            ("REFUSE", c.str_at("expected_refusal"))
        } else {
            (c.str_at("expected_verdict").unwrap_or("?"), c.str_at("expected_refusal"))
        };
        let res = match rmap.get(runner) {
            Some(f) => {
                let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(reg, c)))
                    .unwrap_or_else(|_| Outcome::harness("panic"));
                judge(wv, wr, &got)
            }
            None => Err(format!("runner `{}` not implemented", runner)),
        };
        let e = per_runner.entry(runner.to_string()).or_insert((0, 0));
        e.0 += 1;
        if res.is_ok() {
            e.1 += 1;
        }
        rep.case(&format!("{} <{}>", id, runner), res);
    }
    if std::env::var("SEALLINK_PER_RUNNER").is_ok() {
        for (r, (t, p)) in &per_runner {
            eprintln!("  [{}] {:<24} {:>4}/{:<4}", file.split('-').next().unwrap_or(""), r, p, t);
        }
    }
    rep
}

pub fn matrix_suite(reg: &Registry) -> Report {
    run(reg, "refusal-coverage-matrix.json", true)
}

pub fn security_suite(reg: &Registry) -> Report {
    run(reg, "security-conformance.json", false)
}
