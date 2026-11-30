pub mod jcs;
pub mod crypto;
pub mod merkle;
pub mod ledger;
pub mod constraints;
pub mod schemas;
pub mod journal;
pub mod chain;
pub mod origin;
pub mod contracts;
pub mod grants;
pub mod modules;
pub mod runners;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Admit,
    AdmitWard,
    AdmitAutonomous,
    Refuse(String),
    Uncertain,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Admit => "ADMIT",
            Verdict::AdmitWard => "ADMIT_WARD",
            Verdict::AdmitAutonomous => "ADMIT_AUTONOMOUS",
            Verdict::Refuse(_) => "REFUSE",
            Verdict::Uncertain => "UNCERTAIN",
        }
    }

    pub fn refusal_code(&self) -> Option<&str> {
        match self {
            Verdict::Refuse(code) => Some(code.as_str()),
            _ => None,
        }
    }
}
