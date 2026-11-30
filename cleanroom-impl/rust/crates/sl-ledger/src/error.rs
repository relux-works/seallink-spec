//! Refusal codes (exact `registry/refusal-codes.json` spellings) and the crate error type.

use std::fmt;

/// Exact refusal-code strings used by this crate (spelled as in `registry/refusal-codes.json`).
pub mod codes {
    /// Off-curve / invalid compressed secp256k1 key (SPEC-02 §3.1).
    pub const WIRE_KEY: &str = "WIRE_KEY";
    /// Unsupported / malformed / non-canonical `ScriptPolicy` or name script (SPEC-02 §3.1, §3.2).
    pub const CHAIN_SCRIPT_UNSUPPORTED: &str = "CHAIN_SCRIPT_UNSUPPORTED";
    /// Witness Profile `W` / TRUC construction violation (SPEC-02 §5.1, §6.3).
    pub const CHAIN_TX_CONSTRUCTION: &str = "CHAIN_TX_CONSTRUCTION";
    /// Malformed / duplicated / non-zero / reserved `SLNK` frame (SPEC-02 §5.2).
    pub const CHAIN_FRAME_INVALID: &str = "CHAIN_FRAME_INVALID";
    /// Critical forward-only frame (`0x15..=0x1f`) in effect (SPEC-02 §5.2 item 3).
    pub const ORIGIN_STATUS_INCOMPLETE: &str = "ORIGIN_STATUS_INCOMPLETE";
    /// Any Tier-2 SPV proof failure (PROFILE-artifact §3, §3.1).
    pub const TICKET_PROOF_INVALID: &str = "TICKET_PROOF_INVALID";
    /// Unregistered / mismatching network (SPEC-02 §1.2).
    pub const CHAIN_MISMATCH: &str = "CHAIN_MISMATCH";
}

/// A refusal raised by a ledger primitive: the registered `code` plus a human-readable `detail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerError {
    /// Registered refusal code (one of [`codes`]).
    pub code: &'static str,
    /// Diagnostic detail (never used for dispatch).
    pub detail: String,
}

impl LedgerError {
    /// Build an error from a code and a detail message.
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        LedgerError {
            code,
            detail: detail.into(),
        }
    }
    /// `CHAIN_SCRIPT_UNSUPPORTED` shorthand.
    pub fn script(detail: impl Into<String>) -> Self {
        Self::new(codes::CHAIN_SCRIPT_UNSUPPORTED, detail)
    }
    /// `CHAIN_FRAME_INVALID` shorthand.
    pub fn frame(detail: impl Into<String>) -> Self {
        Self::new(codes::CHAIN_FRAME_INVALID, detail)
    }
    /// `CHAIN_TX_CONSTRUCTION` shorthand.
    pub fn tx_construction(detail: impl Into<String>) -> Self {
        Self::new(codes::CHAIN_TX_CONSTRUCTION, detail)
    }
    /// `WIRE_KEY` shorthand.
    pub fn key(detail: impl Into<String>) -> Self {
        Self::new(codes::WIRE_KEY, detail)
    }
    /// `TICKET_PROOF_INVALID` shorthand.
    pub fn proof(detail: impl Into<String>) -> Self {
        Self::new(codes::TICKET_PROOF_INVALID, detail)
    }
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for LedgerError {}

/// Crate-wide result alias.
pub type LedgerResult<T> = Result<T, LedgerError>;
