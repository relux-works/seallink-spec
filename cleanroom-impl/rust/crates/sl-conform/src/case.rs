//! Case model and loader for the runner-dispatched suites
//! (`vectors/refusal-coverage-matrix.json`, `vectors/security-conformance.json`).

use crate::config::VerifierConfig;
use crate::outcome::{Expected, Verdict};
use sl_core::{Map, Value};
use std::fmt;

/// The two runner-dispatched suites.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CaseSuite {
    /// `vectors/refusal-coverage-matrix.json` (`RefusalMatrixDocument`, 90 cases).
    RefusalMatrix,
    /// `vectors/security-conformance.json` (`SecurityConformanceDocument`, 1399 cases).
    SecurityConformance,
}

impl CaseSuite {
    pub const ALL: [CaseSuite; 2] = [CaseSuite::RefusalMatrix, CaseSuite::SecurityConformance];

    /// Vector file stem.
    pub fn name(self) -> &'static str {
        match self {
            CaseSuite::RefusalMatrix => "refusal-coverage-matrix",
            CaseSuite::SecurityConformance => "security-conformance",
        }
    }

    /// Runner-contract `$defs` the document must satisfy.
    pub fn document_schema(self) -> &'static str {
        match self {
            CaseSuite::RefusalMatrix => "schemas/runner-contract.schema.json#/$defs/RefusalMatrixDocument",
            CaseSuite::SecurityConformance => "schemas/runner-contract.schema.json#/$defs/SecurityConformanceDocument",
        }
    }
}

impl fmt::Display for CaseSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// One runner-dispatched case.
#[derive(Clone, Debug)]
pub struct Case {
    pub suite: CaseSuite,
    /// Position in `cases[]`.
    pub index: usize,
    /// Security: `id`. Matrix: the (unique) `code` (matrix cases carry no `id`).
    // SPEC-GAP CONF-G1
    pub id: String,
    pub runner: String,
    /// `case.module` (`core` or an optional module tag).
    pub module: String,
    /// `case.inputs` (always an object), passed verbatim: the harness validates only the
    /// runner-contract key allowlist, never nested ABIs such as `chain`.
    // SPEC-GAP CONF-G5
    pub inputs: Value,
    pub expected: Expected,
    /// Security: `note`. Matrix: empty.
    pub note: String,
    /// Security: `rules[]`. Matrix: `[rule]`.
    pub rules: Vec<String>,
    /// Matrix only: the covered refusal `code`.
    pub code: Option<String>,
}

/// Error while loading a case suite.
#[derive(Clone, Debug)]
pub struct CaseLoadError(pub String);

impl fmt::Display for CaseLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CaseLoadError {}

/// Derive the expected outcome of a raw case per RUNNERS.md §4 "Return convention".
///
/// * Matrix: every case expects `REFUSE` with `refusal_code == expected_refusal`.
/// * Security: `(expected_verdict, expected_refusal)`, `expected_refusal` null on non-`REFUSE`.
pub fn expected_of(suite: CaseSuite, raw: &Value) -> Result<Expected, String> {
    match suite {
        CaseSuite::RefusalMatrix => {
            let r = raw.str_of("expected_refusal").ok_or("matrix case without expected_refusal")?;
            Ok(Expected { verdict: Verdict::Refuse, refusal: Some(r.to_string()) })
        }
        CaseSuite::SecurityConformance => {
            let v = raw.str_of("expected_verdict").ok_or("security case without expected_verdict")?;
            let verdict = Verdict::parse(v).ok_or_else(|| format!("unknown expected_verdict {v:?}"))?;
            let refusal = match raw.get("expected_refusal") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(o) => return Err(format!("bad expected_refusal {o}")),
            };
            if (verdict == Verdict::Refuse) != refusal.is_some() {
                return Err(format!("expected_refusal must be set iff verdict is REFUSE ({v}, {refusal:?})"));
            }
            Ok(Expected { verdict, refusal })
        }
    }
}

/// Parse a suite document (already loaded) into cases. The document is first validated
/// against its `schemas/runner-contract.schema.json` definition.
pub fn cases_from_doc(suite: CaseSuite, doc: &Value) -> Result<Vec<Case>, CaseLoadError> {
    sl_core::schemas()
        .validate(suite.document_schema(), doc)
        .map_err(|e| CaseLoadError(format!("{}: runner-contract violation: {e}", suite.name())))?;
    let mut out = Vec::new();
    for (index, raw) in doc.arr_of("cases").iter().enumerate() {
        let s = |k: &str| raw.str_of(k).unwrap_or_default().to_string();
        let expected = expected_of(suite, raw).map_err(|e| CaseLoadError(format!("{} case {index}: {e}", suite.name())))?;
        let (id, note, rules, code) = match suite {
            CaseSuite::RefusalMatrix => (s("code"), String::new(), vec![s("rule")], Some(s("code"))),
            CaseSuite::SecurityConformance => {
                (s("id"), s("note"), raw.arr_of("rules").iter().filter_map(|r| r.as_str().map(String::from)).collect(), None)
            }
        };
        out.push(Case {
            suite,
            index,
            id,
            runner: s("runner"),
            module: s("module"),
            inputs: raw.get("inputs").cloned().unwrap_or_else(|| Value::Object(Map::new())),
            expected,
            note,
            rules,
            code,
        });
    }
    Ok(out)
}

/// Load and parse a suite from `vectors/`.
pub fn load_cases(suite: CaseSuite) -> Result<Vec<Case>, CaseLoadError> {
    let doc = sl_core::load_vector(suite.name()).map_err(|e| CaseLoadError(e.to_string()))?;
    cases_from_doc(suite, &doc)
}

// ---------------------------------------------------------------------------
// Typed input accessors (all read `case.inputs`)
// ---------------------------------------------------------------------------

impl Case {
    /// Raw input by key.
    pub fn input(&self, key: &str) -> Option<&Value> {
        self.inputs.get(key)
    }
    /// `true` iff `inputs` has `key` (even if its value is `null`).
    pub fn has(&self, key: &str) -> bool {
        self.inputs.has(key)
    }
    /// Required input; `Err` names the missing key (map it with [`crate::Outcome::harness_error`]).
    pub fn require(&self, key: &str) -> Result<&Value, String> {
        self.inputs.get(key).ok_or_else(|| format!("{}: missing required input {key:?}", self.id))
    }
    /// Input as `&str`.
    pub fn input_str(&self, key: &str) -> Option<&str> {
        self.inputs.str_of(key)
    }
    /// Input as `&str`, else `default`.
    pub fn input_str_or<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.inputs.str_of(key).unwrap_or(default)
    }
    /// Input as exact `u64`.
    pub fn input_u64(&self, key: &str) -> Option<u64> {
        self.inputs.u64_of(key)
    }
    /// Input as exact `u64`, else `default`.
    pub fn input_u64_or(&self, key: &str, default: u64) -> u64 {
        self.inputs.u64_of(key).unwrap_or(default)
    }
    /// Input as exact `i64` (some inputs are deliberately negative).
    pub fn input_i64(&self, key: &str) -> Option<i64> {
        self.inputs.get(key).and_then(Value::as_i64)
    }
    /// Input as `bool`.
    pub fn input_bool(&self, key: &str) -> Option<bool> {
        self.inputs.bool_of(key)
    }
    /// Input as `bool`, else `default`.
    pub fn input_bool_or(&self, key: &str, default: bool) -> bool {
        self.inputs.bool_of(key).unwrap_or(default)
    }
    /// Input array (`&[]` if absent / not an array).
    pub fn input_array(&self, key: &str) -> &[Value] {
        self.inputs.arr_of(key)
    }
    /// Input object.
    pub fn input_obj(&self, key: &str) -> Option<&Map> {
        self.inputs.get(key).and_then(Value::as_object)
    }
    /// Input hex string decoded (accepts either case).
    pub fn input_hex(&self, key: &str) -> Option<Vec<u8>> {
        self.inputs.str_of(key).and_then(sl_core::from_hex)
    }
    /// Input array of strings (non-strings skipped).
    pub fn input_strings(&self, key: &str) -> Vec<String> {
        self.input_array(key).iter().filter_map(|v| v.as_str().map(String::from)).collect()
    }
    /// Verifier configuration from RUNNERS.md §2 defaults + §2.1 module selection.
    pub fn config(&self) -> VerifierConfig {
        VerifierConfig::from_case(self)
    }
    /// The §2.1 enabled module set for this case.
    pub fn enabled_modules(&self) -> Vec<String> {
        crate::config::select_modules(&self.inputs, &self.module).into_iter().collect()
    }
    /// `true` iff `module` is enabled for this case (§2.1).
    pub fn module_enabled(&self, module: &str) -> bool {
        crate::config::select_modules(&self.inputs, &self.module).contains(module)
    }
}
