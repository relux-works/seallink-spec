//! Verdicts, runner outcomes, expected outcomes and the pass rule (RUNNERS.md §4).

use std::fmt;

/// A verifier verdict (`schemas/runner-contract.schema.json` `expected_verdict` enum).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Verdict {
    Admit,
    AdmitWard,
    AdmitAutonomous,
    Refuse,
    Uncertain,
}

impl Verdict {
    pub const ALL: [Verdict; 5] = [Verdict::Admit, Verdict::AdmitWard, Verdict::AdmitAutonomous, Verdict::Refuse, Verdict::Uncertain];

    /// Wire spelling (`ADMIT`, `ADMIT_WARD`, `ADMIT_AUTONOMOUS`, `REFUSE`, `UNCERTAIN`).
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Admit => "ADMIT",
            Verdict::AdmitWard => "ADMIT_WARD",
            Verdict::AdmitAutonomous => "ADMIT_AUTONOMOUS",
            Verdict::Refuse => "REFUSE",
            Verdict::Uncertain => "UNCERTAIN",
        }
    }

    pub fn parse(s: &str) -> Option<Verdict> {
        Verdict::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a runner returns for one case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    /// Registered refusal code; `Some` exactly when `verdict == Refuse` for a well-formed outcome.
    pub refusal: Option<String>,
    /// Free-form diagnostic (never compared).
    pub detail: String,
}

impl Outcome {
    pub fn new(verdict: Verdict, refusal: Option<String>) -> Outcome {
        Outcome { verdict, refusal, detail: String::new() }
    }
    pub fn admit() -> Outcome {
        Outcome::new(Verdict::Admit, None)
    }
    pub fn admit_ward() -> Outcome {
        Outcome::new(Verdict::AdmitWard, None)
    }
    pub fn admit_autonomous() -> Outcome {
        Outcome::new(Verdict::AdmitAutonomous, None)
    }
    pub fn uncertain() -> Outcome {
        Outcome::new(Verdict::Uncertain, None)
    }
    /// `REFUSE` with `code`.
    pub fn refuse(code: impl Into<String>) -> Outcome {
        Outcome::new(Verdict::Refuse, Some(code.into()))
    }
    /// Attach a diagnostic.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Outcome {
        self.detail = detail.into();
        self
    }
    /// A harness-level failure (bad inputs, unimplemented branch). It never equals an
    /// expected outcome because its refusal code is not registered.
    pub fn harness_error(detail: impl Into<String>) -> Outcome {
        Outcome { verdict: Verdict::Refuse, refusal: Some("HARNESS_ERROR".into()), detail: detail.into() }
    }
    /// `Ok(())` → `ADMIT`; `Err(code)` → `REFUSE code`.
    pub fn from_result<E: fmt::Display>(r: Result<(), E>) -> Outcome {
        match r {
            Ok(()) => Outcome::admit(),
            Err(e) => Outcome::refuse(e.to_string()),
        }
    }
}

impl From<sl_core::WireError> for Outcome {
    fn from(e: sl_core::WireError) -> Outcome {
        Outcome::refuse(e.code).with_detail(e.detail)
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.refusal {
            Some(r) => write!(f, "{}/{}", self.verdict, r),
            None => write!(f, "{}", self.verdict),
        }
    }
}

/// The expected `(verdict, refusal)` of a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    pub verdict: Verdict,
    pub refusal: Option<String>,
}

impl Expected {
    pub fn new(verdict: Verdict, refusal: Option<&str>) -> Expected {
        Expected { verdict, refusal: refusal.map(String::from) }
    }

    /// The pass rule: verdict and refusal must both match exactly.
    pub fn matches(&self, o: &Outcome) -> bool {
        o.verdict == self.verdict && o.refusal == self.refusal
    }

    /// Read an expectation from an object's members, e.g. a multi-step sub-step's
    /// `(want_verdict, want_refusal)`; a missing or `null` refusal is `None`.
    pub fn from_members(obj: &sl_core::Value, verdict_key: &str, refusal_key: &str) -> Option<Expected> {
        let verdict = Verdict::parse(obj.str_of(verdict_key)?)?;
        let refusal = match obj.get(refusal_key) {
            None | Some(sl_core::Value::Null) => None,
            Some(v) => Some(v.as_str()?.to_string()),
        };
        Some(Expected { verdict, refusal })
    }
}

impl fmt::Display for Expected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.refusal {
            Some(r) => write!(f, "{}/{}", self.verdict, r),
            None => write!(f, "{}", self.verdict),
        }
    }
}
