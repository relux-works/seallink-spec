//! Action profiles: `registry/actions.json` entries or explicit local extension profiles
//! (`executor_cfg.action_profiles`, SPEC-06 §4 Step 11b "or explicit local extension config").

use crate::config::ExecutorConfig;
use sl_core::Value;

/// One action profile (the orthogonal action properties of SPEC-07 §4.1 plus target rules).
#[derive(Clone, Debug, PartialEq)]
pub struct ActionProfile {
    pub action: String,
    pub raw: Value,
    /// Registered in `registry/actions.json`.
    pub registered: bool,
    /// Supplied by the executor's local extension configuration.
    pub local: bool,
}

impl ActionProfile {
    /// The profile of `action`: the executor's explicit local profile if configured, else the
    /// registry entry. `None` if neither exists (unregistered, unconfigured action).
    // SPEC-GAP EXEC-G1
    pub fn resolve(action: &str, exec: Option<&ExecutorConfig>) -> Option<ActionProfile> {
        let reg = sl_core::registry().action(action).cloned();
        let local = exec.and_then(|e| e.action_profiles.get(action)).cloned();
        match (local, reg) {
            (Some(l), r) => Some(ActionProfile { action: action.to_string(), raw: l, registered: r.is_some(), local: true }),
            (None, Some(r)) => Some(ActionProfile { action: action.to_string(), raw: r, registered: true, local: false }),
            (None, None) => None,
        }
    }

    /// Boolean property (absent = `false`).
    pub fn flag(&self, k: &str) -> bool {
        self.raw.bool_of(k).unwrap_or(false)
    }
    /// Chain freshness risk class (absent = Class 1, the fail-safe default of SPEC-02 §4).
    pub fn risk_class(&self) -> u64 {
        self.raw.u64_of("risk_class").unwrap_or(1)
    }
    /// `required_quotas[]` (`{kind, resource, unit}` templates).
    pub fn required_quotas(&self) -> &[Value] {
        self.raw.arr_of("required_quotas")
    }
    /// Target grammar (`target_pattern`, or a local profile's `target_regex`).
    pub fn target_pattern(&self) -> Option<&str> {
        self.raw.str_of("target_pattern").or_else(|| self.raw.str_of("target_regex"))
    }
    /// Target authority rule (`mailbox_owner`, `station_host`, `pinned_ward`, `none`).
    pub fn target_authority(&self) -> Option<&str> {
        self.raw.str_of("target_authority")
    }
    /// `guardian_event_class`.
    pub fn guardian_event_class(&self) -> Option<&str> {
        self.raw.str_of("guardian_event_class")
    }
    /// `args_schema` reference.
    pub fn args_schema(&self) -> Option<&str> {
        self.raw.str_of("args_schema")
    }
    /// Mechanical effect (refuses `terms_text`).
    pub fn mechanical(&self) -> bool {
        self.flag("mechanical")
    }
    /// `service_type`.
    pub fn service_type(&self) -> Option<&str> {
        self.raw.str_of("service_type")
    }
}

/// Risk class of `action` for chain freshness (Class 1 when the action is unknown).
pub fn risk_class_of(action: &str, exec: Option<&ExecutorConfig>) -> u64 {
    ActionProfile::resolve(action, exec).map(|p| p.risk_class()).unwrap_or(1)
}
