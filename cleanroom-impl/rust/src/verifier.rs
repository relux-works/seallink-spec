//! Verifier configuration with the exact normative defaults of `vectors/RUNNERS.md §2`, and the
//! three-valued outcome type shared by all runners.

use crate::json::Value;
use crate::registry::Registry;
use crate::wire::{Modules, WireCfg};

pub type Code = &'static str;

pub const MAINNET_GENESIS: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
pub const LAG: u64 = 1;
pub const FUTURE_BOUND_S: u64 = 600;
pub const RECENCY_K: u64 = 432;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// "ADMIT" | "ADMIT_WARD" | "ADMIT_AUTONOMOUS" | "REFUSE" | "UNCERTAIN"
    pub verdict: &'static str,
    pub refusal: Option<String>,
}

impl Outcome {
    pub fn admit() -> Outcome {
        Outcome {
            verdict: "ADMIT",
            refusal: None,
        }
    }
    pub fn verdict(v: &'static str) -> Outcome {
        Outcome {
            verdict: v,
            refusal: None,
        }
    }
    pub fn refuse(code: &str) -> Outcome {
        Outcome {
            verdict: "REFUSE",
            refusal: Some(code.to_string()),
        }
    }
    pub fn from_result<T>(r: Result<T, Code>) -> Outcome {
        match r {
            Ok(_) => Outcome::admit(),
            Err(c) => Outcome::refuse(c),
        }
    }
    /// Harness-level failure (malformed vector / unimplemented path): never equals an expectation.
    pub fn harness(msg: &str) -> Outcome {
        Outcome {
            verdict: "HARNESS_ERROR",
            refusal: Some(msg.to_string()),
        }
    }
}

/// A registered ledger binding profile (SPEC-02 §1.2 / §2.1).
#[derive(Clone, Debug)]
pub struct LedgerProfile {
    pub name_expiry_blocks: u64,
    pub voluntary_rebind_max_delay_blocks: u64,
    pub recency_window_blocks: u64,
    pub is_regtest: bool,
    pub supports_tier2: bool,
}

pub fn ledger_profile(network: &str) -> Option<LedgerProfile> {
    match network {
        "main" => Some(LedgerProfile {
            name_expiry_blocks: 36000,
            voluntary_rebind_max_delay_blocks: 35000,
            recency_window_blocks: 432,
            is_regtest: false,
            supports_tier2: true,
        }),
        "regtest" => Some(LedgerProfile {
            name_expiry_blocks: 30,
            voluntary_rebind_max_delay_blocks: 35000,
            recency_window_blocks: 432,
            is_regtest: true,
            supports_tier2: true,
        }),
        _ => None,
    }
}

#[derive(Clone)]
pub struct VCfg<'a> {
    pub reg: &'a Registry,
    pub modules: Modules,
    pub pinned_network: String,
    pub pinned_genesis: String,
    pub operator_min_depth: u64,
    pub allow_window_only: bool,
    pub trusted_origin_issuer_pins: Vec<Value>,
    pub max_history_steps: u64,
    pub max_automaton_steps: u64,
    pub max_total_0x14_steps: u64,
    pub require_observation_bracket: bool,
    pub allowed_fido2_origins: Vec<String>,
    pub allow_reinstatement: bool,
    pub is_foreign_service: bool,
    pub risk_class: u64,
}

impl<'a> VCfg<'a> {
    /// Fresh verifier for one case: RUNNERS.md §2 defaults overridden by explicit `inputs` keys,
    /// module set per §2.1.
    pub fn from_case(reg: &'a Registry, case: &Value) -> VCfg<'a> {
        let empty = Value::obj();
        let inp = case.get("inputs").unwrap_or(&empty);
        let module = case.str_at("module").unwrap_or("core");
        let modules = match inp.opt("enabled_modules").and_then(|m| m.as_arr()) {
            Some(list) => Modules(list.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()),
            None if module == "core" => Modules::core(),
            None => Modules::from_list(&["core", module]),
        };
        let u = |k: &str, d: u64| inp.opt(k).and_then(|v| v.as_u64()).unwrap_or(d);
        let b = |k: &str, d: bool| inp.opt(k).and_then(|v| v.as_bool()).unwrap_or(d);
        VCfg {
            reg,
            modules,
            pinned_network: inp.opt("pinned_network").and_then(|v| v.as_str()).unwrap_or("main").to_string(),
            pinned_genesis: inp
                .opt("pinned_genesis")
                .and_then(|v| v.as_str())
                .unwrap_or(MAINNET_GENESIS)
                .to_string(),
            operator_min_depth: u("operator_min_depth", 1),
            allow_window_only: b("allow_window_only", false),
            trusted_origin_issuer_pins: inp
                .opt("trusted_origin_issuer_pins")
                .and_then(|v| v.as_arr())
                .cloned()
                .unwrap_or_default(),
            max_history_steps: u("max_history_steps", 4096),
            max_automaton_steps: u("max_automaton_steps", 1024),
            max_total_0x14_steps: u("max_total_0x14_steps", 16384),
            require_observation_bracket: b("require_observation_bracket", true),
            allowed_fido2_origins: inp
                .opt("allowed_fido2_origins")
                .and_then(|v| v.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default(),
            allow_reinstatement: b("allow_reinstatement", true),
            is_foreign_service: b("is_foreign_service", false),
            risk_class: u("risk_class", 1),
        }
    }

    pub fn wire(&self) -> WireCfg<'_> {
        WireCfg {
            reg: self.reg,
            modules: &self.modules,
            allowed_fido2_origins: &self.allowed_fido2_origins,
            max_bytes_override: None,
            expected_type: None,
        }
    }

    pub fn profile(&self) -> Option<LedgerProfile> {
        ledger_profile(&self.pinned_network)
    }

    pub fn tip_age_cutoff(&self, risk_class: u64) -> u64 {
        if risk_class == 2 {
            5400
        } else {
            3600
        }
    }
}
