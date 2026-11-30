//! Verification context shared by every entry point.

use sl_chain::{ChainConfig, ChainView};
use sl_core::Value;
use sl_origin::OriginConfig;
use sl_wire::WireOptions;
use std::collections::BTreeMap;

/// Verifier configuration and chain observation for one verification.
#[derive(Clone, Copy, Debug)]
pub struct Ctx<'a> {
    /// The verifier's own `ChainView`.
    pub view: &'a ChainView,
    /// SPEC-04 configuration: chain pins / `operator_min_depth` / `max_history_steps`
    /// (`origin.chain`), `trusted_origin_issuer_pins`, `required_depth`, `max_automaton_steps`.
    pub origin: &'a OriginConfig,
    /// Wire pipeline options (enabled modules, FIDO2 origins).
    pub wire: &'a WireOptions,
}

impl<'a> Ctx<'a> {
    /// New context.
    pub fn new(view: &'a ChainView, origin: &'a OriginConfig, wire: &'a WireOptions) -> Ctx<'a> {
        Ctx { view, origin, wire }
    }

    /// Chain-layer configuration.
    pub fn chain(&self) -> &'a ChainConfig {
        &self.origin.chain
    }

    /// Tip height (0 when the view reports none; every chain check then fails closed).
    pub fn tip(&self) -> u64 {
        self.view.tip_height.unwrap_or(0)
    }
}

/// Presented `origin_bundle`s (RUNNERS.md §3.1): a single `origin_bundle`, an
/// `origin_bundles_by_oid` map, and/or an unkeyed `origin_bundles` list.
#[derive(Clone, Debug, Default)]
pub struct OriginBundles<'a> {
    /// `origin_bundle` (a JSON `null` is treated as absent).
    pub single: Option<&'a Value>,
    /// `origin_bundles_by_oid` (`origin_id` hex -> bundle; `null` entries skipped).
    pub by_oid: BTreeMap<String, &'a Value>,
    /// `origin_bundles` (each keyed by `id(bundle.origin)`).
    pub list: Vec<&'a Value>,
}

impl<'a> OriginBundles<'a> {
    /// Empty set.
    pub fn none() -> OriginBundles<'a> {
        OriginBundles::default()
    }

    /// Only a single `origin_bundle`.
    pub fn single(b: Option<&'a Value>) -> OriginBundles<'a> {
        OriginBundles { single: b.filter(|v| !v.is_null()), ..Default::default() }
    }

    /// Build from optional runner-shaped inputs.
    pub fn from_inputs(single: Option<&'a Value>, by_oid: Option<&'a Value>, list: Option<&'a Value>) -> OriginBundles<'a> {
        let mut b = OriginBundles::single(single);
        if let Some(m) = by_oid.and_then(Value::as_object) {
            for (k, v) in m.iter() {
                if !v.is_null() {
                    b.by_oid.insert(k.clone(), v);
                }
            }
        }
        if let Some(a) = list.and_then(Value::as_array) {
            b.list = a.iter().filter(|v| !v.is_null()).collect();
        }
        b
    }

    /// `true` iff any bundle was presented.
    pub fn any(&self) -> bool {
        self.single.is_some() || !self.by_oid.is_empty() || !self.list.is_empty()
    }

    /// The bundle presented for `origin_id`: `by_oid[origin_id]`, else the list entry whose
    /// `id(origin)` equals it, else the single `origin_bundle` (whatever origin it carries; the
    /// verified `origin_id` is compared by the caller).
    pub fn for_origin(&self, origin_id: &str) -> Option<&'a Value> {
        if let Some(b) = self.by_oid.get(origin_id) {
            return Some(b);
        }
        if let Some(b) = self.list.iter().find(|b| b.get("origin").is_some_and(|o| crate::util::object_id_hex(o) == origin_id)) {
            return Some(b);
        }
        self.single
    }
}
