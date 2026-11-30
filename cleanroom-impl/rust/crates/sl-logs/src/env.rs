//! Verifier configuration, the cumulative `0x14` walk budget, and the chain helpers shared by
//! every `sl-logs` verifier.

use sl_chain::{ChainConfig, ChainView, Outpoint, Tx};
use sl_core::{codes, Value};
use sl_journal::{refuse, RResult, Refusal};
use std::collections::BTreeSet;

/// Verifier-local parameters of the `sl-logs` verifiers (RUNNERS.md §2 defaults).
#[derive(Clone, Debug)]
pub struct LogsConfig {
    /// Chain-layer configuration (`pinned_network`, `pinned_genesis`, `operator_min_depth`, ...).
    pub chain: ChainConfig,
    /// `required_depth` (default `max(1, operator_min_depth)`).
    pub required_depth: u64,
    /// `max_total_0x14_steps` (default 16384).
    pub max_total_0x14_steps: u64,
    /// `max_automaton_steps` (default 1024).
    pub max_automaton_steps: u64,
    /// `allow_reinstatement` (default `true`).
    pub allow_reinstatement: bool,
    /// Enabled conformance modules (`core` implicit).
    pub enabled_modules: BTreeSet<String>,
    /// `trusted_origin_issuer_pins` (verbatim).
    pub trusted_origin_issuer_pins: Vec<Value>,
    /// Native FIDO2 origins (`allowed_fido2_origins`).
    pub allowed_fido2_origins: Vec<String>,
    /// `0x0b` / role closures are durably journaled before refusing (when a journal is
    /// supplied; default `true`).
    pub write_issuer_closures: bool,
    /// `risk_class` for chain observation (default 1).
    pub risk_class: u64,
}

impl Default for LogsConfig {
    fn default() -> Self {
        LogsConfig {
            chain: ChainConfig::default(),
            required_depth: 1,
            max_total_0x14_steps: 16_384,
            max_automaton_steps: 1024,
            allow_reinstatement: true,
            enabled_modules: std::iter::once("core".to_string()).collect(),
            trusted_origin_issuer_pins: Vec::new(),
            allowed_fido2_origins: Vec::new(),
            write_issuer_closures: true,
            risk_class: 1,
        }
    }
}

impl LogsConfig {
    /// `max(required_depth, operator_min_depth)`.
    pub fn effective_depth(&self) -> u64 {
        self.required_depth.max(self.chain.operator_min_depth)
    }
    /// `true` iff `module` is enabled (`core` always is).
    pub fn module_enabled(&self, module: &str) -> bool {
        module == "core" || self.enabled_modules.contains(module)
    }
    /// Wire options with this verifier's modules and FIDO2 origins.
    pub fn wire_options(&self) -> sl_wire::WireOptions {
        let mut o = sl_wire::WireOptions::with_modules(self.enabled_modules.iter().cloned());
        o.allowed_fido2_origins = self.allowed_fido2_origins.clone();
        o
    }
}

/// Cumulative cold-walk UTXO budget across one verification call (`max_total_0x14_steps`).
#[derive(Clone, Debug)]
pub struct Budget {
    pub used: u64,
    pub max: u64,
}

impl Budget {
    /// A fresh budget of `max` steps.
    pub fn new(max: u64) -> Budget {
        Budget { used: 0, max }
    }
    /// Consume one step (`CHAIN_FRAME_INVALID` when exhausted).
    pub fn step(&mut self) -> RResult<()> {
        self.used += 1;
        if self.used > self.max {
            return refuse(codes::CHAIN_FRAME_INVALID, format!("cumulative 0x14 walk exceeds max_total_0x14_steps = {}", self.max));
        }
        Ok(())
    }
}

/// `CHAIN_FRAME_INVALID` refusal.
pub fn frame_invalid(detail: impl Into<String>) -> Refusal {
    Refusal::new(codes::CHAIN_FRAME_INVALID, detail)
}

/// `Err(CHAIN_FRAME_INVALID)`.
pub fn frame_err<T>(detail: impl Into<String>) -> RResult<T> {
    Err(frame_invalid(detail))
}

/// Confirmed on the active chain, for `sl-logs` anchors and `0x14` transactions:
/// `confirmed_height` present and `<= tip_height`; a reported `block_hash` that `blocks[]` maps
/// to a *different* height is a reorged-out transaction.
// SPEC-GAP LOGS-G1
pub fn on_chain(view: &ChainView, tx: &Tx) -> bool {
    let Some(h) = tx.confirmed_height else { return false };
    if view.tip_height.is_none_or(|t| h > t) {
        return false;
    }
    match tx.block_hash.as_deref().and_then(|bh| view.block_height(bh)) {
        Some(bh) => bh == h,
        None => true,
    }
}

/// Confirmation depth `tip - h + 1` (0 when not [`on_chain`]).
pub fn depth(view: &ChainView, tx: &Tx) -> u64 {
    match (on_chain(view, tx), tx.confirmed_height, view.tip_height) {
        (true, Some(h), Some(t)) => t + 1 - h,
        _ => 0,
    }
}

/// A transaction confirmed on the active chain ([`on_chain`]).
pub fn confirmed_tx<'a>(view: &'a ChainView, txid: &str) -> Option<&'a Tx> {
    view.tx(txid).filter(|t| on_chain(view, t))
}

/// `(network, genesis)` binding of a signed object (SPEC-02 §1.2): the pinned network must have
/// a registered `LedgerBindingProfile` and the object's `network` / `genesis` must equal the
/// pinned values and the observed chain (`CHAIN_MISMATCH`).
pub fn check_chain_binding(view: &ChainView, cfg: &LogsConfig, network: Option<&str>, genesis: Option<&str>) -> RResult<()> {
    let c = &cfg.chain;
    let Some(profile) = c.profile() else {
        return refuse(codes::CHAIN_MISMATCH, format!("no registered LedgerBindingProfile for {:?}", c.pinned_network));
    };
    if profile.genesis_hex.is_some_and(|g| g != c.pinned_genesis) {
        return refuse(codes::CHAIN_MISMATCH, "pinned genesis does not match the network profile");
    }
    if network != Some(c.pinned_network.as_str()) || genesis != Some(c.pinned_genesis.as_str()) {
        return refuse(codes::CHAIN_MISMATCH, format!("object bound to ({network:?}, {genesis:?}), verifier pinned ({}, {})", c.pinned_network, c.pinned_genesis));
    }
    if view.network.as_deref().is_some_and(|n| n != c.pinned_network) || view.genesis.as_deref().is_some_and(|g| g != c.pinned_genesis) {
        return refuse(codes::CHAIN_MISMATCH, "observed chain differs from the pinned (network, genesis)");
    }
    Ok(())
}

/// [`check_chain_binding`] reading `payload.network` / `payload.genesis` of an object.
pub fn check_object_chain(view: &ChainView, cfg: &LogsConfig, obj: &Value) -> RResult<()> {
    let p = sl_core::payload_of(obj);
    check_chain_binding(view, cfg, p.str_of("network"), p.str_of("genesis"))
}

/// Parse a strict `Outpoint` member.
pub fn outpoint_of(v: &Value, key: &str) -> Option<Outpoint> {
    v.get(key).and_then(Outpoint::from_value)
}

/// Strict 64-hex member as bytes.
pub fn hex32_of(v: &Value, key: &str) -> Option<[u8; 32]> {
    v.str_of(key).and_then(sl_core::hex32)
}

/// Map every refusal to `code` except the unconditionally propagated ones (`LOG_COMPROMISED`,
/// `CRED_ISSUER_CLOSED`, `JOURNAL_LOST`, `JOURNAL_FENCED`).
pub fn remap_except_propagated(r: Refusal, code: &'static str) -> Refusal {
    if is_propagated(r.code) {
        r
    } else {
        Refusal::new(code, format!("{}: {}", r.code, r.detail))
    }
}

/// The codes that propagate unconditionally through nested log verification.
pub fn is_propagated(code: &str) -> bool {
    matches!(code, codes::LOG_COMPROMISED | codes::CRED_ISSUER_CLOSED | codes::JOURNAL_LOST | codes::JOURNAL_FENCED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_exhausts() {
        let mut b = Budget::new(2);
        assert!(b.step().is_ok() && b.step().is_ok());
        assert_eq!(b.step().unwrap_err().code, codes::CHAIN_FRAME_INVALID);
    }

    #[test]
    fn confirmation_and_depth() {
        let v = sl_core::parse_json(br#"{"tip_height":100,"blocks":{"bb":90},"txs":{
            "a":{"confirmed_height":91},
            "b":{"confirmed_height":90,"block_hash":"bb"},
            "c":{"confirmed_height":91,"block_hash":"bb"},
            "d":{"confirmed_height":101},
            "e":{"in_mempool":true}}}"#)
        .unwrap();
        let view = ChainView::from_value(&v);
        let d = |t: &str| depth(&view, view.tx(t).unwrap());
        assert_eq!((d("a"), d("b"), d("c"), d("d"), d("e")), (10, 11, 0, 0, 0));
    }

    #[test]
    fn propagated_codes_survive_remap() {
        let r = remap_except_propagated(Refusal::new(codes::LOG_COMPROMISED, "x"), codes::CHAIN_FRAME_INVALID);
        assert_eq!(r.code, codes::LOG_COMPROMISED);
        let r = remap_except_propagated(Refusal::new(codes::CHAIN_DEPTH_INSUFFICIENT, "x"), codes::CHAIN_FRAME_INVALID);
        assert_eq!(r.code, codes::CHAIN_FRAME_INVALID);
    }
}
