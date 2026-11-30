//! [`Refusal`]: one registered refusal code plus a free-form diagnostic.
//!
//! This is the error type shared by `sl-journal` and `sl-chain` (re-exported as
//! `sl_chain::Refusal`). Conversions exist from every lower-layer error type
//! (`sl_core::WireError`, `sl_ledger::LedgerError`, `sl_crypto::Code`), so `?` works across
//! layers without losing the exact registry code.

use std::fmt;

/// A refusal: `code` is the exact `registry/refusal-codes.json` string (e.g. `"SEAL_SPENT"`).
#[derive(Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Registered refusal code.
    pub code: &'static str,
    /// Human-readable diagnostic (never compared).
    pub detail: String,
}

impl Refusal {
    /// New refusal.
    pub fn new(code: &'static str, detail: impl Into<String>) -> Refusal {
        Refusal { code, detail: detail.into() }
    }
    /// `true` iff this refusal carries `code`.
    pub fn is(&self, code: &str) -> bool {
        self.code == code
    }
    /// Prefix the diagnostic with context.
    pub fn context(mut self, ctx: impl fmt::Display) -> Refusal {
        self.detail = format!("{ctx}: {}", self.detail);
        self
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            f.write_str(self.code)
        } else {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }
}

impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Refusal {}

impl From<sl_core::WireError> for Refusal {
    fn from(e: sl_core::WireError) -> Refusal {
        Refusal { code: e.code, detail: e.detail }
    }
}

impl From<sl_ledger::LedgerError> for Refusal {
    fn from(e: sl_ledger::LedgerError) -> Refusal {
        Refusal { code: e.code, detail: e.detail }
    }
}

impl From<sl_crypto::Code> for Refusal {
    fn from(c: sl_crypto::Code) -> Refusal {
        Refusal { code: c.as_str(), detail: String::new() }
    }
}

/// Result alias.
pub type RResult<T> = Result<T, Refusal>;

/// Shorthand constructor: `refuse(code, detail)`.
pub fn refuse<T>(code: &'static str, detail: impl Into<String>) -> RResult<T> {
    Err(Refusal::new(code, detail))
}
