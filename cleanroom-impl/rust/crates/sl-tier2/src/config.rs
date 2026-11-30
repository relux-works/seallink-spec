//! Verifier configuration for Tier-2 page verification.

use crate::checkpoint::TrustedHeaderCheckpoint;
use sl_core::Value;
use std::collections::BTreeSet;

/// Optional conformance module owning `seallink-tier2-name-history/1` (`SL-ARTF-001`).
pub const MODULE_ARTIFACT_NOTARIZATION: &str = "artifact-notarization";
/// Wire type of a Tier-2 page.
pub const PAGE_TYPE: &str = "seallink-tier2-name-history/1";
/// Namecoin mainnet genesis (display hex).
pub const MAINNET_GENESIS: &str = sl_ledger::header::MAINNET_GENESIS_HEX;

/// Local, operator-controlled verifier configuration (never taken from the page).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier2Config {
    /// Pinned network (`"main"` / `"regtest"`; anything else refuses `CHAIN_MISMATCH`).
    pub pinned_network: String,
    /// Pinned genesis hash (display hex); `page.genesis` and any height-0 header must match.
    pub pinned_genesis: String,
    /// Enabled conformance modules (`artifact-notarization` is required, `SL-ARTF-001`).
    pub enabled_modules: BTreeSet<String>,
    /// Operator `trusted_checkpoint` as raw JSON (validated against the closed
    /// `TrustedHeaderCheckpoint` schema by the verifier; malformed → `TICKET_PROOF_INVALID`).
    pub trusted_checkpoint: Option<Value>,
    /// Operator `minimum_chainwork` (`0` = none).
    pub minimum_chainwork: u128,
    /// Wall-clock Unix time for the `+2h` header bound (mandatory on non-regtest networks).
    pub current_time: Option<u64>,
    /// Surface owner-authored `0x13 VOLUNTARY_REBIND` frames in the result instead of refusing
    /// `ORIGIN_STATUS_INCOMPLETE` (the caller resolves them through the subject's origin bundle).
    pub allow_unresolved_voluntary_rebind: bool,
}

impl Tier2Config {
    /// Configuration for `network` with `{core, artifact-notarization}` enabled, the mainnet
    /// genesis pin, no checkpoint, no minimum chain work and no clock.
    pub fn new(network: &str) -> Tier2Config {
        Tier2Config {
            pinned_network: network.to_string(),
            pinned_genesis: MAINNET_GENESIS.to_string(),
            enabled_modules: ["core", MODULE_ARTIFACT_NOTARIZATION].iter().map(|s| s.to_string()).collect(),
            trusted_checkpoint: None,
            minimum_chainwork: 0,
            current_time: None,
            allow_unresolved_voluntary_rebind: false,
        }
    }

    /// Set a typed trusted checkpoint.
    pub fn with_checkpoint(mut self, cp: &TrustedHeaderCheckpoint) -> Tier2Config {
        self.trusted_checkpoint = Some(cp.to_json());
        self
    }

    /// Set the wall clock.
    pub fn with_current_time(mut self, now: u64) -> Tier2Config {
        self.current_time = Some(now);
        self
    }

    /// `true` iff `module` is enabled.
    pub fn module_enabled(&self, module: &str) -> bool {
        self.enabled_modules.contains(module)
    }
}
