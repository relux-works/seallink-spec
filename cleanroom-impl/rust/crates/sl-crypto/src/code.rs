//! Refusal codes emitted by `sl-crypto` (subset of `registry/refusal-codes.json`).

use core::fmt;

/// A SealLink refusal code produced by a key or signature check.
///
/// Precedence inside the SPEC-01 §7 pipeline is `WireMember` (Step 8) <
/// `ActionUnsupported` (Step 9a) < `WireKey` (Step 9b.3) < `WireSignature` (Step 9b.4);
/// every composite function in this crate reports the earliest-step failure first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Code {
    /// `WIRE_MEMBER`: encoding/shape violation that the closed schema would catch (Step 8).
    WireMember,
    /// `ACTION_UNSUPPORTED`: FIDO2 construct while `webauthn-fido2` is disabled (Step 9a).
    ActionUnsupported,
    /// `WIRE_KEY`: invalid curve point / forbidden key (Step 9b.3).
    WireKey,
    /// `WIRE_SIGNATURE`: malformed or failing signature, policy mismatch, threshold unmet (Step 9b.4).
    WireSignature,
}

impl Code {
    /// Registry string of this code (e.g. `"WIRE_SIGNATURE"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Code::WireMember => "WIRE_MEMBER",
            Code::ActionUnsupported => "ACTION_UNSUPPORTED",
            Code::WireKey => "WIRE_KEY",
            Code::WireSignature => "WIRE_SIGNATURE",
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for Code {}

/// Result alias used throughout the crate.
pub type CResult<T> = Result<T, Code>;
