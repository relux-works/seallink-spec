//! Verifier configuration shared by every SPEC-03 entry point.

use sl_chain::ChainConfig;
use sl_core::Value;
use sl_wire::WireOptions;
use std::collections::BTreeSet;

/// Verifier-local configuration (RUNNERS.md §2 defaults). Never taken from the presented
/// objects or the chain snapshot.
#[derive(Clone, Debug)]
pub struct IdentityConfig {
    /// Chain layer: pinned network / genesis, `operator_min_depth`, `max_history_steps`, ...
    pub chain: ChainConfig,
    /// Risk class for the chain freshness cutoff (default `1`).
    pub risk_class: u64,
    /// Enabled conformance modules (`core` is implicit).
    pub enabled_modules: BTreeSet<String>,
    /// Native-client FIDO2 origin allowlist (`allowed_fido2_origins`, default empty).
    pub allowed_fido2_origins: Vec<String>,
    /// The verifier is a foreign service (`is_foreign_service`, default `false`): every
    /// device-signed object refuses `DEVICE_UNAUTHORIZED` (SPEC-03 §3.1 `SL-ARCH-006`).
    pub is_foreign_service: bool,
    /// `trusted_origin_issuer_pins` (raw `NamePin` JSON).
    pub trusted_origin_issuer_pins: Vec<Value>,
    /// Seal depth requested by the caller (`required_depth`); the enforced depth is
    /// `max(required_depth, operator_min_depth)`.
    pub required_depth: u64,
    /// `max_automaton_steps` (origin `0x13` automaton bound, default 1024).
    pub max_automaton_steps: u64,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        IdentityConfig {
            chain: ChainConfig::default(),
            risk_class: 1,
            enabled_modules: std::iter::once("core".to_string()).collect(),
            allowed_fido2_origins: Vec::new(),
            is_foreign_service: false,
            trusted_origin_issuer_pins: Vec::new(),
            required_depth: 1,
            max_automaton_steps: 1024,
        }
    }
}

impl IdentityConfig {
    /// `true` iff `module` is enabled (`core` always is).
    pub fn module_enabled(&self, module: &str) -> bool {
        module == "core" || self.enabled_modules.contains(module)
    }

    /// `true` iff the optional `webauthn-fido2` module is enabled.
    pub fn fido2_enabled(&self) -> bool {
        self.module_enabled(sl_wire::FIDO2_MODULE)
    }

    /// Wire-pipeline options for this verifier (modules, FIDO2 origins).
    pub fn wire(&self) -> WireOptions {
        WireOptions { enabled_modules: self.enabled_modules.clone(), allowed_fido2_origins: self.allowed_fido2_origins.clone(), ..WireOptions::default() }
    }

    /// Wire-pipeline options expecting `type_name`.
    pub fn wire_expect(&self, type_name: &str) -> WireOptions {
        self.wire().expect_type(type_name)
    }

    /// Enforced seal depth `max(required_depth, operator_min_depth, 1)`.
    pub fn seal_depth(&self) -> u64 {
        self.chain.effective_depth(self.required_depth.max(1))
    }
}
