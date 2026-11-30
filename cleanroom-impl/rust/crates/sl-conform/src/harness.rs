//! Suite execution, panic isolation and reports.

use crate::case::{load_cases, Case, CaseSuite};
use crate::direct::{required_sections, DirectKind, DirectSuite, DIRECT_SUITES};
use crate::outcome::{Expected, Outcome};
use crate::registry::Registry;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Once;

// ---------------------------------------------------------------------------
// Panic isolation
// ---------------------------------------------------------------------------

thread_local! {
    static CAPTURING: Cell<bool> = const { Cell::new(false) };
    static CAPTURED: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn install_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if CAPTURING.with(Cell::get) {
                let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                    s.to_string()
                } else if let Some(s) = info.payload().downcast_ref::<String>() {
                    s.clone()
                } else {
                    "non-string panic payload".to_string()
                };
                let loc = info.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
                CAPTURED.with(|c| *c.borrow_mut() = Some(format!("{msg}{loc}")));
            } else {
                prev(info);
            }
        }));
    });
}

/// Run `f`, converting a panic into `Err(message)` without printing it.
pub fn catch<R>(f: impl FnOnce() -> R) -> Result<R, String> {
    install_hook();
    let was = CAPTURING.with(|c| c.replace(true));
    CAPTURED.with(|c| c.borrow_mut().take());
    let r = catch_unwind(AssertUnwindSafe(f));
    CAPTURING.with(|c| c.set(was));
    r.map_err(|_| CAPTURED.with(|c| c.borrow_mut().take()).unwrap_or_else(|| "panic".into()))
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/// How a case was handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseStatus {
    /// Dispatched to a registered runner that returned.
    Ran,
    /// No runner registered under `case.runner` (counts as a failure, never a skip).
    Unregistered,
    /// The runner panicked (counts as a failure).
    Panicked,
}

/// Result of one runner-dispatched case.
#[derive(Clone, Debug)]
pub struct CaseResult {
    pub id: String,
    pub runner: String,
    pub module: String,
    pub expected: Expected,
    pub got: Option<Outcome>,
    pub status: CaseStatus,
    pub detail: String,
    pub pass: bool,
}

/// Dispatch one case through the registry (panics caught).
pub fn run_case(reg: &Registry, case: &Case) -> CaseResult {
    let base = |status, got: Option<Outcome>, detail: String, pass| CaseResult {
        id: case.id.clone(),
        runner: case.runner.clone(),
        module: case.module.clone(),
        expected: case.expected.clone(),
        got,
        status,
        detail,
        pass,
    };
    let Some(f) = reg.get(&case.runner) else {
        return base(CaseStatus::Unregistered, None, format!("runner {:?} not registered", case.runner), false);
    };
    match catch(|| f(case)) {
        Ok(o) => {
            let pass = case.expected.matches(&o);
            let d = o.detail.clone();
            base(CaseStatus::Ran, Some(o), d, pass)
        }
        Err(msg) => base(CaseStatus::Panicked, None, format!("panic: {msg}"), false),
    }
}

/// One failing item in a report.
#[derive(Clone, Debug)]
pub struct Failure {
    pub id: String,
    /// Runner (case suites) or section (direct suites / traces).
    pub group: String,
    pub expected: String,
    pub got: String,
    pub detail: String,
}

/// One machine-readable result (one `--json` line): an executed case, or a direct-suite /
/// trace check. Output only; never consulted by the gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultRecord {
    /// Runner (case suites) or section / check group (direct suites and traces).
    pub group: String,
    /// Case id, or check id.
    pub id: String,
    pub pass: bool,
    /// Case suites: the expected and returned `(verdict, refusal)` (`""` when absent).
    /// Direct suites and traces: all `""`.
    pub expected_verdict: String,
    pub expected_refusal: String,
    pub verdict: String,
    pub refusal: String,
}

impl ResultRecord {
    fn check(group: &str, id: &str, pass: bool) -> ResultRecord {
        ResultRecord { group: group.to_string(), id: id.to_string(), pass, expected_verdict: String::new(), expected_refusal: String::new(), verdict: String::new(), refusal: String::new() }
    }
}

/// What a suite report describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportKind {
    Cases(CaseSuite),
    Direct,
    Trace,
}

/// Per-suite summary.
#[derive(Clone, Debug)]
pub struct SuiteReport {
    /// Vector file stem.
    pub name: String,
    pub kind: ReportKind,
    pub passed: usize,
    pub total: usize,
    /// Case suites: cases dispatched to a registered runner. Direct/trace: `total`.
    pub executed: usize,
    /// Case suites: number of cases selected (`len(cases)` without a runner filter).
    pub expected_count: usize,
    /// Runner (case suites) or section (direct/trace) → (pass, total).
    pub groups: BTreeMap<String, (usize, usize)>,
    pub failures: Vec<Failure>,
    /// Suite could not be loaded / executor panicked.
    pub error: Option<String>,
    /// Case suites: the `--runner` filter this report was produced under (`None` = all cases).
    pub runner_filter: Option<String>,
    /// Every executed case (case suites) or tallied check (direct suites / traces), in order.
    pub records: Vec<ResultRecord>,
}

impl SuiteReport {
    fn new(name: &str, kind: ReportKind) -> SuiteReport {
        SuiteReport {
            name: name.to_string(),
            kind,
            passed: 0,
            total: 0,
            executed: 0,
            expected_count: 0,
            groups: BTreeMap::new(),
            failures: Vec::new(),
            error: None,
            runner_filter: None,
            records: Vec::new(),
        }
    }

    /// 100% gate: no load error, at least one item, all pass, and every selected case executed.
    /// Strict: a suite that executes zero items never passes (see [`SuiteReport::gate_ok`] for
    /// filtered runs).
    pub fn ok(&self) -> bool {
        self.error.is_none() && self.total > 0 && self.passed == self.total && self.executed == self.expected_count
    }

    /// `true` iff a `--runner` filter selected zero cases of this (loadable) case suite: the
    /// suite was not selected, which is neither a pass nor a failure. Never true for an
    /// unfiltered run, so the full run still fails on a suite that executes zero cases.
    pub fn not_selected(&self) -> bool {
        self.runner_filter.is_some() && self.expected_count == 0 && self.error.is_none()
    }

    /// Gate of a (possibly filtered) run: [`SuiteReport::ok`], or [`SuiteReport::not_selected`].
    pub fn gate_ok(&self) -> bool {
        self.not_selected() || self.ok()
    }

    fn tally(&mut self, group: &str, pass: bool) {
        let e = self.groups.entry(group.to_string()).or_insert((0, 0));
        e.1 += 1;
        self.total += 1;
        if pass {
            e.0 += 1;
            self.passed += 1;
        }
    }
}

/// Run a case suite (optionally only cases of one runner).
pub fn run_case_suite(suite: CaseSuite, reg: &Registry, runner: Option<&str>) -> SuiteReport {
    let mut rep = SuiteReport::new(suite.name(), ReportKind::Cases(suite));
    rep.runner_filter = runner.map(String::from);
    let cases = match load_cases(suite) {
        Ok(c) => c,
        Err(e) => {
            rep.error = Some(e.to_string());
            return rep;
        }
    };
    for case in cases.iter().filter(|c| runner.is_none_or(|r| c.runner == r)) {
        rep.expected_count += 1;
        let r = run_case(reg, case);
        if r.status != CaseStatus::Unregistered {
            rep.executed += 1;
        }
        rep.tally(&case.runner, r.pass);
        if r.status != CaseStatus::Unregistered {
            rep.records.push(ResultRecord {
                group: r.runner.clone(),
                id: r.id.clone(),
                pass: r.pass,
                expected_verdict: r.expected.verdict.as_str().to_string(),
                expected_refusal: r.expected.refusal.clone().unwrap_or_default(),
                verdict: r.got.as_ref().map(|o| o.verdict.as_str().to_string()).unwrap_or_default(),
                refusal: r.got.as_ref().and_then(|o| o.refusal.clone()).unwrap_or_default(),
            });
        }
        if !r.pass {
            rep.failures.push(Failure {
                id: r.id,
                group: r.runner,
                expected: r.expected.to_string(),
                got: match (&r.got, r.status) {
                    (Some(o), _) => o.to_string(),
                    (None, CaseStatus::Unregistered) => "UNREGISTERED".into(),
                    (None, _) => "PANIC".into(),
                },
                detail: r.detail,
            });
        }
    }
    rep
}

/// Run a direct suite or trace with the coverage rule of [`crate::direct`].
pub fn run_direct_suite(s: &DirectSuite) -> SuiteReport {
    let kind = match s.kind {
        DirectKind::Direct => ReportKind::Direct,
        DirectKind::Trace => ReportKind::Trace,
    };
    let mut rep = SuiteReport::new(s.name, kind);
    let doc = match sl_core::load_vector(s.name) {
        Ok(d) => d,
        Err(e) => {
            rep.error = Some(e.to_string());
            return rep;
        }
    };
    let res = match catch(|| (s.run)(&doc)) {
        Ok(r) => r,
        Err(msg) => {
            rep.error = Some(format!("executor panicked: {msg}"));
            rep.failures.push(Failure { id: "<executor>".into(), group: "<panic>".into(), expected: "no panic".into(), got: "PANIC".into(), detail: msg });
            return rep;
        }
    };
    for c in &res.checks {
        rep.tally(&c.section, c.pass);
        rep.records.push(ResultRecord::check(&c.section, &c.id, c.pass));
        if !c.pass {
            rep.failures.push(Failure { id: c.id.clone(), group: c.section.clone(), expected: "pass".into(), got: "fail".into(), detail: c.detail.clone() });
        }
    }
    // Coverage: every required section must have at least one check.
    for sec in required_sections(&doc, s.kind) {
        if !rep.groups.contains_key(&sec) {
            rep.tally(&sec, false);
            rep.records.push(ResultRecord::check(&sec, &format!("<section {sec}>"), false));
            rep.failures.push(Failure {
                id: format!("<section {sec}>"),
                group: sec.clone(),
                expected: "at least one check".into(),
                got: "no checks".into(),
                detail: "section not exercised".into(),
            });
        }
    }
    if rep.total == 0 {
        rep.tally("<none>", false);
        rep.records.push(ResultRecord::check("<none>", "<suite>", false));
        rep.failures.push(Failure { id: "<suite>".into(), group: "<none>".into(), expected: "at least one check".into(), got: "no checks".into(), detail: "executor reported nothing".into() });
    }
    rep.executed = rep.total;
    rep.expected_count = rep.total;
    rep
}

/// Suite / runner selection.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    /// Keep suites whose name contains this substring.
    pub suite: Option<String>,
    /// Keep only cases of this runner (direct suites and traces are then skipped).
    pub runner: Option<String>,
}

/// All suite names in report order.
pub fn suite_names() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = DIRECT_SUITES.iter().filter(|s| s.kind == DirectKind::Direct).map(|s| s.name).collect();
    v.extend(CaseSuite::ALL.iter().map(|s| s.name()));
    v.extend(DIRECT_SUITES.iter().filter(|s| s.kind == DirectKind::Trace).map(|s| s.name));
    v
}

/// Run one suite by exact name.
pub fn run_suite(name: &str, reg: &Registry, runner: Option<&str>) -> Option<SuiteReport> {
    if let Some(cs) = CaseSuite::ALL.into_iter().find(|s| s.name() == name) {
        return Some(run_case_suite(cs, reg, runner));
    }
    DIRECT_SUITES.iter().find(|s| s.name == name).map(run_direct_suite)
}

/// Run every selected suite: Phase A direct, Phase B case suites, then traces.
pub fn run_all(reg: &Registry, filter: &Filter) -> Vec<SuiteReport> {
    let mut out = Vec::new();
    for name in suite_names() {
        if filter.suite.as_deref().is_some_and(|f| !name.contains(f)) {
            continue;
        }
        let is_case_suite = CaseSuite::ALL.iter().any(|s| s.name() == name);
        if filter.runner.is_some() && !is_case_suite {
            continue;
        }
        if let Some(r) = run_suite(name, reg, filter.runner.as_deref()) {
            out.push(r);
        }
    }
    out
}

/// The `--json` dump: one JSON object per line for every record of every report, with exactly
/// the members `suite` (vector file name, e.g. `security-conformance.json`), `group`, `id`,
/// `pass`, `expected_verdict`, `expected_refusal`, `verdict`, `refusal`.
pub fn json_lines(reports: &[SuiteReport]) -> String {
    let mut out = String::new();
    for r in reports {
        let suite = format!("{}.json", r.name);
        for x in &r.records {
            let mut m = sl_core::Map::new();
            m.insert("suite", sl_core::Value::from(suite.as_str()));
            m.insert("group", sl_core::Value::from(x.group.as_str()));
            m.insert("id", sl_core::Value::from(x.id.as_str()));
            m.insert("pass", sl_core::Value::Bool(x.pass));
            m.insert("expected_verdict", sl_core::Value::from(x.expected_verdict.as_str()));
            m.insert("expected_refusal", sl_core::Value::from(x.expected_refusal.as_str()));
            m.insert("verdict", sl_core::Value::from(x.verdict.as_str()));
            m.insert("refusal", sl_core::Value::from(x.refusal.as_str()));
            out.push_str(&sl_core::Value::Object(m).to_jcs_string());
            out.push('\n');
        }
    }
    out
}

/// Render the `pass / total` table (and optional breakdowns / failure lists).
pub fn render(reports: &[SuiteReport], reg: &Registry, show_groups: bool, fails: usize) -> String {
    let mut s = String::new();
    let (mut p, mut t) = (0, 0);
    s.push_str(&format!("{:<44} {:>6} / {:<6} {}\n", "suite", "pass", "total", "status"));
    for r in reports {
        if r.not_selected() {
            let what = r.runner_filter.as_deref().unwrap_or_default();
            s.push_str(&format!("{:<44} {:>6}   {:<6} not selected (no {what} cases)\n", r.name, "-", "-"));
            continue;
        }
        p += r.passed;
        t += r.total;
        let mut status = if r.ok() { "OK".to_string() } else { "FAIL".to_string() };
        if let ReportKind::Cases(_) = r.kind {
            status.push_str(&format!("  ({}/{} executed)", r.executed, r.expected_count));
        }
        if let Some(e) = &r.error {
            status.push_str(&format!("  error: {}", e.lines().next().unwrap_or("")));
        }
        s.push_str(&format!("{:<44} {:>6} / {:<6} {}\n", r.name, r.passed, r.total, status));
        if show_groups {
            for (g, (gp, gt)) in &r.groups {
                let note = match r.kind {
                    ReportKind::Cases(_) => match reg.entry(g) {
                        Some(e) => format!("[{}]", e.area),
                        None => format!("[unregistered; suggested area {}]", crate::runners::suggested_area(g).unwrap_or("?")),
                    },
                    _ => String::new(),
                };
                s.push_str(&format!("    {:<40} {:>6} / {:<6} {}\n", g, gp, gt, note));
            }
        }
    }
    let selected = reports.iter().filter(|r| !r.not_selected()).count();
    let total_status = if selected == 0 {
        "NONE SELECTED"
    } else if reports.iter().all(SuiteReport::gate_ok) {
        "OK"
    } else {
        "FAIL"
    };
    s.push_str(&format!("{:<44} {:>6} / {:<6} {}\n", "TOTAL", p, t, total_status));
    if fails > 0 {
        for r in reports {
            if r.failures.is_empty() {
                continue;
            }
            s.push_str(&format!("\n{} — first {} of {} failures:\n", r.name, fails.min(r.failures.len()), r.failures.len()));
            for f in r.failures.iter().take(fails) {
                s.push_str(&format!("  {} [{}]: expected {} got {}", f.id, f.group, f.expected, f.got));
                if !f.detail.is_empty() {
                    s.push_str(&format!(" — {}", f.detail));
                }
                s.push('\n');
            }
        }
    }
    s
}
