//! Pipeline options ([`WireOptions`]).

use sl_core::LfContext;
use std::collections::BTreeSet;

/// The optional v1.0 modules (`CONFORMANCE.md §1.1`), besides `core`.
pub const OPTIONAL_MODULES: &[&str] = &["bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"];

/// Module tag of the optional WebAuthn / FIDO2 module.
pub const FIDO2_MODULE: &str = "webauthn-fido2";

/// Options of one wire-pipeline run.
///
/// The defaults are the fail-closed verifier defaults of `vectors/RUNNERS.md §2`:
/// `enabled_modules = {"core"}`, no expected type, the global 1 MiB Step 1 ceiling, no
/// native FIDO2 origins.
#[derive(Clone, Debug)]
pub struct WireOptions {
    /// Enabled conformance modules (`core` is implicit: core types are never gated).
    pub enabled_modules: BTreeSet<String>,
    /// Caller-expected object `type` (`root.type` / `payload.type`); a different type
    /// refuses `WIRE_TYPE` at Step 6.
    pub expected_type: Option<String>,
    /// Step 1 pre-parse ceiling override (`wire_raw` `max_bytes`, `raw_wire`
    /// `max_bytes_override`); `None` = 1 MiB (`SL-WIRE-001`).
    // SPEC-GAP CORE-G5
    pub max_bytes_override: Option<usize>,
    /// Additional ceiling on `len(JCS(object))` for value inputs (`raw_wire` `max_wire_bytes`).
    // SPEC-GAP WIRE-G3
    pub max_wire_bytes: Option<usize>,
    /// Native-client FIDO2 origin allowlist (`allowed_fido2_origins`).
    pub allowed_fido2_origins: Vec<String>,
    /// LF allowlist context for Step 4d (default: keyed by root `type` / `payload.type`).
    pub lf: LfContext,
    /// Step 9b.4: cryptographically verify the root envelope's `signatures` against its own
    /// (self-declared) `signatures.policy` (default `true`). Policy *binding* to authoritative
    /// state (`SL-WIRE-013` rule 4) is always the caller's.
    pub verify_signatures: bool,
}

impl Default for WireOptions {
    fn default() -> Self {
        WireOptions {
            enabled_modules: std::iter::once("core".to_string()).collect(),
            expected_type: None,
            max_bytes_override: None,
            max_wire_bytes: None,
            allowed_fido2_origins: Vec::new(),
            lf: LfContext::Typed,
            verify_signatures: true,
        }
    }
}

impl WireOptions {
    /// Default options with `enabled_modules` = exactly `modules` (as given; `core` is implicit).
    pub fn with_modules<I, S>(modules: I) -> WireOptions
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        WireOptions { enabled_modules: modules.into_iter().map(Into::into).collect(), ..Default::default() }
    }

    /// Builder: set the expected type.
    pub fn expect_type(mut self, t: impl Into<String>) -> WireOptions {
        self.expected_type = Some(t.into());
        self
    }

    /// `true` iff `module` is enabled (`core` always is).
    pub fn module_enabled(&self, module: &str) -> bool {
        module == "core" || self.enabled_modules.contains(module)
    }

    /// `true` iff `webauthn-fido2` is enabled.
    pub fn fido2_enabled(&self) -> bool {
        self.module_enabled(FIDO2_MODULE)
    }
}
