//! Verifier configuration: RUNNERS.md §2 defaults and §2.1 module selection.
//!
//! Every case instantiates a fresh verifier with these exact defaults unless
//! `case.inputs` carries the corresponding key. Fixed verifier constants (LAG,
//! S, K) are not overridable.

use crate::case::Case;
use sl_core::Value;
use std::collections::BTreeSet;

/// Namecoin mainnet genesis (RUNNERS.md §2 `pinned_genesis` default).
pub const MAINNET_GENESIS: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";

/// The six `case.module` tags (`ModuleTag`).
pub const MODULE_TAGS: &[&str] = &["core", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"];

/// Verifier parameters (RUNNERS.md §2 table, in order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierConfig {
    /// `pinned_network`, default `"main"`.
    pub pinned_network: String,
    /// `pinned_genesis`, default Namecoin mainnet genesis.
    pub pinned_genesis: String,
    /// `operator_min_depth`, default `1`.
    pub operator_min_depth: u64,
    /// `allow_window_only`, default `false`.
    pub allow_window_only: bool,
    /// `trusted_origin_issuer_pins`, default `[]` (entries kept verbatim; runners validate them).
    pub trusted_origin_issuer_pins: Vec<Value>,
    /// Closed Draft 2020-12 schemas: always on.
    pub enforce_closed_schemas: bool,
    /// `max_history_steps`, default `4096`.
    pub max_history_steps: u64,
    /// `max_automaton_steps`, default `1024`.
    pub max_automaton_steps: u64,
    /// `max_total_0x14_steps`, default `16384`.
    pub max_total_0x14_steps: u64,
    /// `require_observation_bracket`, default `true`.
    pub require_observation_bracket: bool,
    /// Reading-node lag limit `LAG` (fixed): 1 block.
    pub lag_blocks: u64,
    /// Future header timestamp bound `S` (fixed): 600 s.
    pub future_header_bound_secs: u64,
    /// Grant recency ceiling `K` (fixed): 432 blocks.
    pub grant_recency_blocks: u64,
    /// `allowed_fido2_origins`, default `[]`.
    pub allowed_fido2_origins: Vec<String>,
    /// `allow_reinstatement`, default `true`.
    pub allow_reinstatement: bool,
    /// `is_foreign_service`, default `false`.
    pub is_foreign_service: bool,
    /// `risk_class`, default `1` (see [`VerifierConfig::max_tip_age_secs`]).
    pub risk_class: u64,
    /// `required_depth`, default `max(1, operator_min_depth)`.
    pub required_depth: u64,
    /// `require_writer`, default `true`.
    pub require_writer: bool,
    /// `require_history`, default `true`.
    pub require_history: bool,
    /// Migration `mode`, default `"activate"` (kept verbatim; the runner validates it).
    // SPEC-GAP CONF-G2: RUNNERS.md lists "fence" | "activate"; SPEC-07 and vectors use "stage" | "activate".
    pub mode: String,
    /// `expected_provisional_auth_alg`, default `"bip340"`.
    pub expected_provisional_auth_alg: String,
    /// Tier-2 `minimum_chainwork`, default `0`.
    pub minimum_chainwork: u128,
    /// Journal `require_witness`, default `true`.
    pub require_witness: bool,
    /// Journal `write_token_active`, default `true`.
    pub write_token_active: bool,
    /// §2.1 enabled module set.
    pub enabled_modules: BTreeSet<String>,
    /// Overrides that were present but had the wrong JSON type (default kept).
    pub input_errors: Vec<String>,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        VerifierConfig::defaults()
    }
}

/// §2.1 module selection:
/// 1. `inputs.enabled_modules` present → exactly that set;
/// 2. else `module == "core"` → `{"core"}`;
/// 3. else → `{"core", module}`.
pub fn select_modules(inputs: &Value, module: &str) -> BTreeSet<String> {
    if let Some(Value::Array(a)) = inputs.get("enabled_modules") {
        return a.iter().filter_map(|m| m.as_str().map(String::from)).collect();
    }
    let mut s = BTreeSet::new();
    s.insert("core".to_string());
    if module != "core" && !module.is_empty() {
        s.insert(module.to_string());
    }
    s
}

impl VerifierConfig {
    /// Pure §2 defaults with `enabled_modules = {"core"}`.
    pub fn defaults() -> VerifierConfig {
        VerifierConfig {
            pinned_network: "main".into(),
            pinned_genesis: MAINNET_GENESIS.into(),
            operator_min_depth: 1,
            allow_window_only: false,
            trusted_origin_issuer_pins: Vec::new(),
            enforce_closed_schemas: true,
            max_history_steps: 4096,
            max_automaton_steps: 1024,
            max_total_0x14_steps: 16384,
            require_observation_bracket: true,
            lag_blocks: 1,
            future_header_bound_secs: 600,
            grant_recency_blocks: 432,
            allowed_fido2_origins: Vec::new(),
            allow_reinstatement: true,
            is_foreign_service: false,
            risk_class: 1,
            required_depth: 1,
            require_writer: true,
            require_history: true,
            mode: "activate".into(),
            expected_provisional_auth_alg: "bip340".into(),
            minimum_chainwork: 0,
            require_witness: true,
            write_token_active: true,
            enabled_modules: std::iter::once("core".to_string()).collect(),
            input_errors: Vec::new(),
        }
    }

    /// Defaults overridden by `case.inputs`, modules per §2.1.
    pub fn from_case(case: &Case) -> VerifierConfig {
        VerifierConfig::from_inputs(&case.inputs, &case.module)
    }

    /// Defaults overridden by an `inputs` object (also usable for per-step inputs of
    /// multi-step runners), modules per §2.1 with `module` as `case.module`.
    pub fn from_inputs(inputs: &Value, module: &str) -> VerifierConfig {
        let mut c = VerifierConfig::defaults();
        let mut errs = Vec::new();
        {
            let mut s = |k: &str, dst: &mut String| match inputs.get(k) {
                None => {}
                Some(Value::String(v)) => *dst = v.clone(),
                Some(o) => errs.push(format!("{k}: expected string, got {o}")),
            };
            s("pinned_network", &mut c.pinned_network);
            s("pinned_genesis", &mut c.pinned_genesis);
            s("mode", &mut c.mode);
            s("expected_provisional_auth_alg", &mut c.expected_provisional_auth_alg);
        }
        {
            let mut u = |k: &str, dst: &mut u64| match inputs.get(k) {
                None => {}
                Some(v) => match v.as_u64() {
                    Some(n) => *dst = n,
                    None => errs.push(format!("{k}: expected non-negative integer, got {v}")),
                },
            };
            u("operator_min_depth", &mut c.operator_min_depth);
            u("max_history_steps", &mut c.max_history_steps);
            u("max_automaton_steps", &mut c.max_automaton_steps);
            u("max_total_0x14_steps", &mut c.max_total_0x14_steps);
            u("risk_class", &mut c.risk_class);
        }
        {
            let mut b = |k: &str, dst: &mut bool| match inputs.get(k) {
                None => {}
                Some(Value::Bool(v)) => *dst = *v,
                Some(o) => errs.push(format!("{k}: expected boolean, got {o}")),
            };
            b("allow_window_only", &mut c.allow_window_only);
            b("require_observation_bracket", &mut c.require_observation_bracket);
            b("allow_reinstatement", &mut c.allow_reinstatement);
            b("is_foreign_service", &mut c.is_foreign_service);
            b("require_writer", &mut c.require_writer);
            b("require_history", &mut c.require_history);
            b("require_witness", &mut c.require_witness);
            b("write_token_active", &mut c.write_token_active);
        }
        // required_depth default depends on operator_min_depth.
        c.required_depth = c.operator_min_depth.max(1);
        match inputs.get("required_depth") {
            None => {}
            Some(v) => match v.as_u64() {
                Some(n) => c.required_depth = n,
                None => errs.push(format!("required_depth: expected non-negative integer, got {v}")),
            },
        }
        match inputs.get("minimum_chainwork") {
            None => {}
            Some(v) => match v.as_u128() {
                Some(n) => c.minimum_chainwork = n,
                None => errs.push(format!("minimum_chainwork: expected non-negative integer, got {v}")),
            },
        }
        match inputs.get("trusted_origin_issuer_pins") {
            None => {}
            Some(Value::Array(a)) => c.trusted_origin_issuer_pins = a.clone(),
            Some(o) => errs.push(format!("trusted_origin_issuer_pins: expected array, got {o}")),
        }
        match inputs.get("allowed_fido2_origins") {
            None => {}
            Some(Value::Array(a)) => {
                for e in a {
                    match e.as_str() {
                        Some(s) => c.allowed_fido2_origins.push(s.to_string()),
                        None => errs.push(format!("allowed_fido2_origins: non-string entry {e}")),
                    }
                }
            }
            Some(o) => errs.push(format!("allowed_fido2_origins: expected array, got {o}")),
        }
        if let Some(v) = inputs.get("enabled_modules") {
            if !v.is_array() {
                errs.push(format!("enabled_modules: expected array, got {v}"));
            }
        }
        c.enabled_modules = select_modules(inputs, module);
        c.input_errors = errs;
        c
    }

    /// `true` iff `module` is in the enabled set.
    pub fn module_enabled(&self, module: &str) -> bool {
        self.enabled_modules.contains(module)
    }

    /// Chain freshness bound for `risk_class` (Class 1: 3600 s, Class 2: 5400 s; others `None`).
    pub fn max_tip_age_secs(&self) -> Option<u64> {
        match self.risk_class {
            1 => Some(3600),
            2 => Some(5400),
            _ => None,
        }
    }

    /// Seal depth actually enforced: `max(required_depth, operator_min_depth)` (RUNNERS.md §4.2 `seal`).
    pub fn effective_required_depth(&self) -> u64 {
        self.required_depth.max(self.operator_min_depth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_modules() {
        let empty = Value::object(Vec::<(String, Value)>::new());
        let c = VerifierConfig::from_inputs(&empty, "core");
        assert_eq!(c, VerifierConfig::defaults());
        assert_eq!(c.required_depth, 1);
        let c = VerifierConfig::from_inputs(&empty, "webauthn-fido2");
        assert!(c.module_enabled("core") && c.module_enabled("webauthn-fido2"));
        let inp = sl_core::parse_json(br#"{"enabled_modules":["core"],"operator_min_depth":6}"#).unwrap();
        let c = VerifierConfig::from_inputs(&inp, "bearer-sessions");
        assert!(!c.module_enabled("bearer-sessions"));
        assert_eq!(c.required_depth, 6);
        assert_eq!(c.effective_required_depth(), 6);
        let inp = sl_core::parse_json(br#"{"required_depth":3,"operator_min_depth":6,"risk_class":"x"}"#).unwrap();
        let c = VerifierConfig::from_inputs(&inp, "core");
        assert_eq!((c.required_depth, c.effective_required_depth()), (3, 6));
        assert_eq!(c.input_errors.len(), 1);
    }
}
