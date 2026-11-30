//! [`ChainConfig`]: the verifier-local parameters the chain layer needs (never taken from the
//! untrusted snapshot).

use sl_ledger::{namecoin_binding_profile, LedgerBindingProfile};

/// Namecoin mainnet genesis (display hex).
pub const MAINNET_GENESIS: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";

/// Verifier-local chain parameters (RUNNERS.md §2; `LAG`, `S` and `K` are fixed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainConfig {
    /// `pinned_network` (default `"main"`).
    pub pinned_network: String,
    /// `pinned_genesis` (default Namecoin mainnet).
    pub pinned_genesis: String,
    /// `require_observation_bracket` (default `true`).
    pub require_observation_bracket: bool,
    /// Reading-node lag limit `LAG` (1 block).
    pub lag_blocks: u64,
    /// Future header bound `S` (600 s).
    pub future_bound_secs: u64,
    /// `operator_min_depth` (default 1).
    pub operator_min_depth: u64,
    /// `max_history_steps` (default 4096).
    pub max_history_steps: u64,
}

impl Default for ChainConfig {
    fn default() -> Self {
        ChainConfig {
            pinned_network: "main".into(),
            pinned_genesis: MAINNET_GENESIS.into(),
            require_observation_bracket: true,
            lag_blocks: 1,
            future_bound_secs: 600,
            operator_min_depth: 1,
            max_history_steps: 4096,
        }
    }
}

impl ChainConfig {
    /// The registered `LedgerBindingProfile` of `pinned_network` (`None` = unregistered).
    pub fn profile(&self) -> Option<LedgerBindingProfile> {
        namecoin_binding_profile(&self.pinned_network)
    }
    /// Name expiry `D` of the pinned profile (36000 on main, 30 on regtest; main if unregistered).
    pub fn name_expiry_blocks(&self) -> u64 {
        self.profile().map(|p| p.name_expiry_blocks).unwrap_or(36_000)
    }
    /// `effective_depth = max(required_depth, operator_min_depth)` (SPEC-02 §6.1).
    pub fn effective_depth(&self, required_depth: u64) -> u64 {
        required_depth.max(self.operator_min_depth)
    }
}

/// Maximum tip age for a risk class (SPEC-02 §4 item 3): Class 2 = 5400 s; Class 1 (and any
/// other / unstated class, fail-safe) = 3600 s.
// SPEC-GAP CHAIN-G2
pub fn max_tip_age_secs(risk_class: u64) -> u64 {
    if risk_class == 2 {
        5400
    } else {
        3600
    }
}

/// Verifier constructor validation (RUNNERS.md §4.2 `init_verifier`, SPEC-02 §1.2, SPEC-04 §2.1):
/// the pinned network must have a registered `LedgerBindingProfile` and a 64-hex genesis equal to
/// the profile's fixed genesis (`CHAIN_MISMATCH`); every `trusted_origin_issuer_pins` entry must
/// be a closed `NamePin` with a valid `OwnerScriptPolicy` — bare strings or any other shape
/// refuse `ORIGIN_UNVERIFIED`.
// SPEC-GAP CHAIN-G15
pub fn validate_verifier_config(cfg: &ChainConfig, trusted_origin_issuer_pins: &[sl_core::Value]) -> sl_journal::RResult<()> {
    use sl_core::codes;
    let Some(profile) = cfg.profile() else {
        return sl_journal::refuse(codes::CHAIN_MISMATCH, format!("no registered LedgerBindingProfile for {:?}", cfg.pinned_network));
    };
    if !sl_core::is_lower_hex(&cfg.pinned_genesis, 64) || profile.genesis_hex.is_some_and(|g| g != cfg.pinned_genesis) {
        return sl_journal::refuse(codes::CHAIN_MISMATCH, "pinned genesis invalid for the pinned network profile");
    }
    for (i, p) in trusted_origin_issuer_pins.iter().enumerate() {
        validate_name_pin(p).map_err(|d| sl_journal::Refusal::new(codes::ORIGIN_UNVERIFIED, format!("trusted_origin_issuer_pins[{i}]: {d}")))?;
    }
    Ok(())
}

/// `true` iff `v` is a closed `NamePin` `{name, registration, owner_policy: OwnerScriptPolicy}`
/// whose owner policy compiles (`Err` describes the defect).
pub fn validate_name_pin(v: &sl_core::Value) -> Result<(), String> {
    sl_core::schemas().validate("schemas/common.schema.json#/$defs/NamePin", v).map_err(|e| e.to_string())?;
    let p = sl_ledger::ScriptPolicy::from_json(v.get("owner_policy").unwrap_or(&sl_core::Value::Null)).map_err(|e| e.to_string())?;
    if !p.is_owner_policy() {
        return Err("owner_policy is not an OwnerScriptPolicy".into());
    }
    Ok(())
}
