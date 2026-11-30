//! Executor configuration (`executor_cfg`) and verifier options.

use sl_chain::ChainConfig;
use sl_core::Value;
use sl_wire::WireOptions;
use std::collections::{BTreeMap, BTreeSet};

/// The executor's local, read-only configuration (runner input `executor_cfg`).
///
/// | Member | Meaning |
/// | --- | --- |
/// | `name`, `key` | this executor's pinned `(name, receipt_key)` (SPEC-06 §4 Step 2b / 10d) |
/// | `pin` | this executor's own structured `NamePin` (provider binding, station owner) |
/// | `actions` | actions this executor supports (absent = every registered action) |
/// | `station_slot_bindings` | `target -> NamePin[]` explicit station slot bindings (PROFILE-agent §4) |
/// | `action_profiles` | explicit local extension action profiles (`action -> profile`, same members as `registry/actions.json`) |
/// | `runtime_config_sha256` | hash of the runtime the executor is about to launch (SL-CONT-006) |
/// | `pinned_ward_origin_id` | read-only pinned ward origin (PROFILE-agent §5) |
#[derive(Clone, Debug, Default)]
pub struct ExecutorConfig {
    pub name: String,
    pub key: String,
    pub pin: Option<Value>,
    pub actions: Option<Vec<String>>,
    pub station_slot_bindings: BTreeMap<String, Vec<Value>>,
    pub action_profiles: BTreeMap<String, Value>,
    pub runtime_config_sha256: Option<String>,
    pub pinned_ward_origin_id: Option<String>,
    /// The raw object (for diagnostics / pass-through).
    pub raw: Value,
}

impl ExecutorConfig {
    /// Parse an `executor_cfg` object (lenient: unknown members ignored, malformed ones absent).
    pub fn from_value(v: &Value) -> ExecutorConfig {
        let mut ssb = BTreeMap::new();
        if let Some(m) = v.get("station_slot_bindings").and_then(Value::as_object) {
            for (k, pins) in m.iter() {
                ssb.insert(k.clone(), pins.as_array().cloned().unwrap_or_default());
            }
        }
        let mut aps = BTreeMap::new();
        if let Some(m) = v.get("action_profiles").and_then(Value::as_object) {
            for (k, p) in m.iter() {
                aps.insert(k.clone(), p.clone());
            }
        }
        ExecutorConfig {
            name: v.str_of("name").unwrap_or_default().to_string(),
            key: v.str_of("key").unwrap_or_default().to_string(),
            pin: v.get("pin").cloned(),
            actions: v.get("actions").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()),
            station_slot_bindings: ssb,
            action_profiles: aps,
            runtime_config_sha256: v.str_of("runtime_config_sha256").map(String::from),
            pinned_ward_origin_id: v.str_of("pinned_ward_origin_id").map(String::from),
            raw: v.clone(),
        }
    }

    /// `true` iff this executor supports `action` (an absent `actions` list supports all).
    pub fn supports(&self, action: &str) -> bool {
        self.actions.as_ref().is_none_or(|a| a.iter().any(|x| x == action))
    }

    /// `true` iff `(name, key)` equals this executor's pinned `(name, receipt_key)`.
    pub fn is(&self, name: Option<&str>, key: Option<&str>) -> bool {
        name == Some(self.name.as_str()) && key == Some(self.key.as_str())
    }

    /// The structured `NamePin` of this executor, if `pin` is a closed `NamePin` naming it.
    pub fn name_pin(&self) -> Option<&Value> {
        let p = self.pin.as_ref()?;
        sl_chain::validate_name_pin(p).ok()?;
        (p.str_of("name") == Some(self.name.as_str())).then_some(p)
    }
}

/// Verifier-wide options of an executor (RUNNERS.md §2 defaults plus module selection).
#[derive(Clone, Debug)]
pub struct ExecOptions {
    /// Chain-layer configuration (pins, `LAG`, `S`, `operator_min_depth`, history bound).
    pub chain: ChainConfig,
    /// Enabled conformance modules (`core` implicit).
    pub enabled_modules: BTreeSet<String>,
    /// Native-client FIDO2 origin allowlist.
    pub allowed_fido2_origins: Vec<String>,
    /// Executor opt-in for root `window_only` grants (`allow_window_only`, default `false`).
    pub allow_window_only: bool,
    /// `trusted_origin_issuer_pins` (raw `NamePin` objects).
    pub trusted_origin_issuer_pins: Vec<Value>,
    /// `max_automaton_steps` (default 1024).
    pub max_automaton_steps: u64,
    /// `max_total_0x14_steps` (default 16384).
    pub max_total_0x14_steps: u64,
    /// `allow_reinstatement` (default `true`).
    pub allow_reinstatement: bool,
    /// Grant recency ceiling `K` (432 blocks).
    pub grant_recency_blocks: u64,
}

impl Default for ExecOptions {
    fn default() -> Self {
        ExecOptions {
            chain: ChainConfig::default(),
            enabled_modules: std::iter::once("core".to_string()).collect(),
            allowed_fido2_origins: Vec::new(),
            allow_window_only: false,
            trusted_origin_issuer_pins: Vec::new(),
            max_automaton_steps: 1024,
            max_total_0x14_steps: 16384,
            allow_reinstatement: true,
            grant_recency_blocks: 432,
        }
    }
}

impl ExecOptions {
    /// `true` iff `module` is enabled (`core` always is).
    pub fn module_enabled(&self, module: &str) -> bool {
        module == "core" || self.enabled_modules.contains(module)
    }
    /// `true` iff `webauthn-fido2` is enabled.
    pub fn fido2_enabled(&self) -> bool {
        self.module_enabled(sl_wire::FIDO2_MODULE)
    }
    /// Wire-pipeline options for this verifier (modules, FIDO2 origins).
    pub fn wire(&self) -> WireOptions {
        WireOptions { enabled_modules: self.enabled_modules.clone(), allowed_fido2_origins: self.allowed_fido2_origins.clone(), ..WireOptions::default() }
    }
    /// Wire options with an expected type.
    pub fn wire_typed(&self, t: &str) -> WireOptions {
        self.wire().expect_type(t)
    }
    /// SPEC-04 configuration for `sl-origin` / `sl-contracts`.
    pub fn origin_config(&self) -> sl_origin::OriginConfig {
        sl_origin::OriginConfig {
            chain: self.chain.clone(),
            trusted_origin_issuer_pins: self.trusted_origin_issuer_pins.clone(),
            required_depth: 1,
            max_automaton_steps: self.max_automaton_steps,
            enabled_modules: self.enabled_modules.clone(),
            allowed_fido2_origins: self.allowed_fido2_origins.clone(),
        }
    }
    /// SPEC-03 configuration for `sl-identity` (seal depth = `operator_min_depth`).
    pub fn identity_config(&self) -> sl_identity::IdentityConfig {
        sl_identity::IdentityConfig {
            chain: self.chain.clone(),
            enabled_modules: self.enabled_modules.clone(),
            allowed_fido2_origins: self.allowed_fido2_origins.clone(),
            trusted_origin_issuer_pins: self.trusted_origin_issuer_pins.clone(),
            max_automaton_steps: self.max_automaton_steps,
            ..Default::default()
        }
    }
    /// SPEC-05 §4–§6 configuration for `sl-logs`.
    pub fn logs_config(&self) -> sl_logs::LogsConfig {
        sl_logs::LogsConfig {
            chain: self.chain.clone(),
            max_total_0x14_steps: self.max_total_0x14_steps,
            max_automaton_steps: self.max_automaton_steps,
            allow_reinstatement: self.allow_reinstatement,
            enabled_modules: self.enabled_modules.clone(),
            trusted_origin_issuer_pins: self.trusted_origin_issuer_pins.clone(),
            allowed_fido2_origins: self.allowed_fido2_origins.clone(),
            ..Default::default()
        }
    }
    /// `max(required_depth, operator_min_depth)`.
    pub fn effective_depth(&self, required_depth: u64) -> u64 {
        self.chain.effective_depth(required_depth)
    }
}
