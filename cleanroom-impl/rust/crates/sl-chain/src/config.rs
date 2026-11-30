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
