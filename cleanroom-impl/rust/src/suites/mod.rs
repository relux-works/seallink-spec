//! Conformance suite drivers. One `Report` per `vectors/*.json` file; one "case" per vector item.

pub mod direct;
pub mod runner;
pub mod traces;

use crate::json::{parse_file, Value};
use crate::registry::Registry;
use std::path::Path;

#[derive(Debug, Default, Clone)]
pub struct Report {
    pub suite: String,
    pub total: usize,
    pub passed: usize,
    pub failures: Vec<(String, String)>,
}

impl Report {
    pub fn new(suite: &str) -> Report {
        Report {
            suite: suite.to_string(),
            ..Default::default()
        }
    }
    /// Record one case: `Ok(())` passes, `Err(msg)` fails with a diagnostic.
    pub fn case(&mut self, id: &str, r: Result<(), String>) {
        self.total += 1;
        match r {
            Ok(()) => self.passed += 1,
            Err(m) => self.failures.push((id.to_string(), m)),
        }
    }
    pub fn ok(&self) -> bool {
        self.passed == self.total
    }
}

pub fn load_vectors(reg: &Registry, file: &str) -> Result<Value, String> {
    parse_file(&Path::new(&reg.root).join("vectors").join(file))
}

/// `ensure!(cond, "fmt", args..)` => early `Err(String)`.
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !($cond) {
            return Err(format!($($arg)*));
        }
    };
}

pub fn eq_str(what: &str, got: &str, want: &str) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{}: got {} want {}", what, got, want))
    }
}

pub fn want_refusal<T>(r: Result<T, &'static str>, want: &str) -> Result<(), String> {
    match r {
        Err(c) if c == want => Ok(()),
        Err(c) => Err(format!("refusal {} (want {})", c, want)),
        Ok(_) => Err(format!("admitted (want {})", want)),
    }
}

pub fn want_ok<T>(r: Result<T, &'static str>) -> Result<(), String> {
    match r {
        Ok(_) => Ok(()),
        Err(c) => Err(format!("refused {} (want admit)", c)),
    }
}

pub type SuiteFn = fn(&Registry) -> Report;

/// Every suite in `vectors/` in inventory order (RUNNERS.md §1).
pub fn all() -> Vec<(&'static str, SuiteFn)> {
    vec![
        ("wire-jcs-and-hashes", direct::wire_suite as SuiteFn),
        ("ledger-scripts-and-opreturn", direct::ledger_suite as SuiteFn),
        ("constraints-and-schemas", direct::constraints_suite as SuiteFn),
        ("refusal-coverage-matrix", runner::matrix_suite as SuiteFn),
        ("security-conformance", runner::security_suite as SuiteFn),
        ("trace-01-mail-offline-revoke", traces::trace01 as SuiteFn),
        ("trace-02-guardian-succession-assent", traces::trace02 as SuiteFn),
        ("trace-03-delegation-pool-single-use", traces::trace03 as SuiteFn),
        ("trace-04-agent-guardian-intake", traces::trace04 as SuiteFn),
    ]
}
