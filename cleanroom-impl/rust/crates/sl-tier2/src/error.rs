//! Refusals raised by the Tier-2 verifier.

use sl_core::codes;
use sl_ledger::LedgerError;
use std::fmt;

/// A Tier-2 refusal: a registered refusal `code` plus a diagnostic `detail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier2Error {
    /// Registered refusal code (`registry/refusal-codes.json`).
    pub code: &'static str,
    /// Human-readable diagnostic (never used for dispatch).
    pub detail: String,
}

impl Tier2Error {
    /// Build an error from a code and a detail message.
    pub fn new(code: &'static str, detail: impl Into<String>) -> Tier2Error {
        Tier2Error { code, detail: detail.into() }
    }

    /// `TICKET_PROOF_INVALID` (PROFILE-artifact §3: "any violation refuses `TICKET_PROOF_INVALID`").
    pub fn proof(detail: impl Into<String>) -> Tier2Error {
        Tier2Error::new(codes::TICKET_PROOF_INVALID, detail)
    }

    /// `CHAIN_MISMATCH`.
    pub fn chain_mismatch(detail: impl Into<String>) -> Tier2Error {
        Tier2Error::new(codes::CHAIN_MISMATCH, detail)
    }

    /// A ledger-primitive refusal raised while verifying page contents. Inside a Tier-2 page
    /// every violation is `TICKET_PROOF_INVALID`, except the fail-closed
    /// `ORIGIN_STATUS_INCOMPLETE` of SPEC-02 §5.2 (critical forward-only frames), which is
    /// preserved.
    pub fn from_page_ledger(e: LedgerError) -> Tier2Error {
        if e.code == codes::ORIGIN_STATUS_INCOMPLETE {
            Tier2Error::new(codes::ORIGIN_STATUS_INCOMPLETE, e.detail)
        } else {
            Tier2Error::proof(format!("{}: {}", e.code, e.detail))
        }
    }

    /// A ledger refusal kept verbatim (policy parsing at configuration level).
    pub fn from_ledger(e: LedgerError) -> Tier2Error {
        Tier2Error::new(e.code, e.detail)
    }

    /// Prefix the detail with the position of the failing page element (`updates[i]`).
    pub fn prefixed(mut self, i: usize) -> Tier2Error {
        self.detail = format!("updates[{i}]: {}", self.detail);
        self
    }

    /// Re-code any error as `TICKET_PROOF_INVALID` (keeping the original code in the detail).
    pub fn into_proof(self) -> Tier2Error {
        if self.code == codes::TICKET_PROOF_INVALID {
            self
        } else {
            Tier2Error::proof(format!("{}: {}", self.code, self.detail))
        }
    }
}

impl fmt::Display for Tier2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for Tier2Error {}

impl From<sl_core::WireError> for Tier2Error {
    fn from(e: sl_core::WireError) -> Tier2Error {
        Tier2Error::new(e.code, e.detail)
    }
}

/// Crate-wide result alias.
pub type Tier2Result<T> = Result<T, Tier2Error>;
