//! Direct (Phase A) suites and the shared result types also used by traces.
//!
//! RUNNERS.md defines no pass accounting for direct suites or traces; this harness
//! uses (SPEC-GAP CONF-G3):
//! * **Direct suite:** every top-level *section* of the vector file (keys whose value
//!   is an object or array) must report at least one [`Check`], and all checks pass.
//! * **Trace:** at least one check is reported and all pass.

// SPEC-GAP CONF-G3: coverage rule for direct suites / traces (see module docs).

pub mod constraints_suite;
pub mod ledger_suite;
pub mod wire_suite;

use sl_core::Value;
use std::fmt::Debug;

/// One assertion made by a direct suite or trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// Top-level vector section (e.g. `jcs_negative`) or trace step group.
    pub section: String,
    /// Item id within the section (vector `id`, index, or key).
    pub id: String,
    pub pass: bool,
    /// Diagnostic, shown for failures.
    pub detail: String,
}

/// Everything a direct suite / trace executor reports.
#[derive(Clone, Debug, Default)]
pub struct DirectResult {
    pub checks: Vec<Check>,
}

impl DirectResult {
    /// Record a check.
    pub fn check(&mut self, section: &str, id: impl Into<String>, pass: bool, detail: impl Into<String>) {
        self.checks.push(Check { section: section.to_string(), id: id.into(), pass, detail: detail.into() });
    }
    /// Record a passing check.
    pub fn pass(&mut self, section: &str, id: impl Into<String>) {
        self.check(section, id, true, "");
    }
    /// Record a failing check.
    pub fn fail(&mut self, section: &str, id: impl Into<String>, detail: impl Into<String>) {
        self.check(section, id, false, detail);
    }
    /// Record `got == want`.
    pub fn eq<T: PartialEq + Debug>(&mut self, section: &str, id: impl Into<String>, got: T, want: T) {
        let pass = got == want;
        let detail = if pass { String::new() } else { format!("want {want:?}, got {got:?}") };
        self.check(section, id, pass, detail);
    }
    /// Record a `Result` (Ok = pass, Err = failing detail).
    pub fn result<E: std::fmt::Display>(&mut self, section: &str, id: impl Into<String>, r: Result<(), E>) {
        match r {
            Ok(()) => self.pass(section, id),
            Err(e) => self.fail(section, id, e.to_string()),
        }
    }
}

/// Executor signature: receives the loaded vector document.
pub type SuiteFn = fn(&Value) -> DirectResult;

/// Direct suite vs sequential trace (different coverage rules, see module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectKind {
    Direct,
    Trace,
}

/// A registered direct suite or trace.
#[derive(Clone, Copy)]
pub struct DirectSuite {
    /// Vector file stem under `vectors/`.
    pub name: &'static str,
    pub kind: DirectKind,
    pub run: SuiteFn,
}

/// The suite list: three Phase A direct suites, then the four traces.
pub const DIRECT_SUITES: &[DirectSuite] = &[
    DirectSuite { name: "wire-jcs-and-hashes", kind: DirectKind::Direct, run: wire_suite::run },
    DirectSuite { name: "ledger-scripts-and-opreturn", kind: DirectKind::Direct, run: ledger_suite::run },
    DirectSuite { name: "constraints-and-schemas", kind: DirectKind::Direct, run: constraints_suite::run },
    DirectSuite { name: "trace-01-mail-offline-revoke", kind: DirectKind::Trace, run: crate::traces::trace01::run },
    DirectSuite { name: "trace-02-guardian-succession-assent", kind: DirectKind::Trace, run: crate::traces::trace02::run },
    DirectSuite { name: "trace-03-delegation-pool-single-use", kind: DirectKind::Trace, run: crate::traces::trace03::run },
    DirectSuite { name: "trace-04-agent-guardian-intake", kind: DirectKind::Trace, run: crate::traces::trace04::run },
];

/// Sections that must be covered: for a direct suite, every top-level key whose value
/// is an object or array; for a trace, none (non-empty suffices).
pub fn required_sections(doc: &Value, kind: DirectKind) -> Vec<String> {
    match kind {
        DirectKind::Trace => Vec::new(),
        DirectKind::Direct => doc
            .as_object()
            .map(|m| m.iter().filter(|(_, v)| v.is_object() || v.is_array()).map(|(k, _)| k.clone()).collect())
            .unwrap_or_default(),
    }
}
