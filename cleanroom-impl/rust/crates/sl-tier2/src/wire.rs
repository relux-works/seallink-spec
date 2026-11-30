//! SPEC-01 §7 wire pipeline for an in-memory `seallink-tier2-name-history/1` page.
//!
//! The page reaches the verifier as a parsed object, so Steps 2–3 (syntax, duplicates) and 5
//! (canonical round trip) hold by construction; the remaining steps that can apply to this
//! closed type run in order:
//!
//! * Step 1: global size of the canonical bytes (`WIRE_SIZE`);
//! * Step 4: whole-tree value scan (`WIRE_VALUE` / `WIRE_NUMBER` / `WIRE_STRING`);
//! * Step 6: registered type, which must be the page type (`WIRE_TYPE`);
//! * Step 7: per-type `max_bytes` (`WIRE_SIZE`);
//! * Step 7b: `artifact-notarization` module gate (`ACTION_UNSUPPORTED`, `SL-ARTF-001`);
//! * Step 8: closed Draft 2020-12 schema (`WIRE_MEMBER`);
//! * Step 9b.3: `WIRE_KEY` pass over every `OwnerScriptPolicy` key;
//! * Step 9b.6: `CHAIN_SCRIPT_UNSUPPORTED` pass (`ScriptPolicy` semantics and the Tier-2
//!   `kind ∈ {"key", "multisig"}` restriction on `cursor_owner_policy`,
//!   `next_cursor.owner_policy` and `final_owner_policy`).
//!
//! The page schema carries no `LocatorUri`, threshold policy, signature, constraint or FIDO2
//! member, so Steps 9a and 9b.1/2/4/5 have nothing to check.

use crate::config::PAGE_TYPE;
use crate::error::{Tier2Error, Tier2Result};
use sl_core::{codes, LfContext, Value, MAX_WIRE_BYTES};
use sl_ledger::ScriptPolicy;
use std::collections::BTreeSet;

/// The three `OwnerScriptPolicy` positions of a page, in document order.
pub fn page_policies(page: &Value) -> Vec<(&'static str, &Value)> {
    let mut out = Vec::new();
    if let Some(p) = page.get("cursor_owner_policy") {
        out.push(("cursor_owner_policy", p));
    }
    if let Some(p) = page.get("next_cursor").and_then(|c| c.get("owner_policy")) {
        out.push(("next_cursor.owner_policy", p));
    }
    if let Some(p) = page.get("final_owner_policy") {
        out.push(("final_owner_policy", p));
    }
    out
}

/// Run the wire pipeline on `page` (see the module docs for the exact step list).
pub fn check_page_wire(page: &Value, enabled_modules: &BTreeSet<String>) -> Tier2Result<()> {
    // Step 1: global size (of the canonical bytes a sender would put on the wire).
    let bytes = page.to_jcs();
    if bytes.len() > MAX_WIRE_BYTES {
        return Err(Tier2Error::new(codes::WIRE_SIZE, format!("{} bytes > {MAX_WIRE_BYTES}", bytes.len())));
    }
    // Steps 2 / 4.
    sl_core::check_value(page, LfContext::Typed)?;
    // Step 6: registered type; this verifier only accepts the page type.
    let ty = page.str_of("type").ok_or_else(|| Tier2Error::new(codes::WIRE_TYPE, "missing type"))?;
    let reg = sl_core::registry();
    let ot = reg.object_type(ty).ok_or_else(|| Tier2Error::new(codes::WIRE_TYPE, format!("unregistered type {ty:?}")))?;
    if ty != PAGE_TYPE {
        return Err(Tier2Error::new(codes::WIRE_TYPE, format!("expected {PAGE_TYPE}, got {ty}")));
    }
    // Step 7: per-type ceiling.
    if bytes.len() as u64 > ot.max_bytes {
        return Err(Tier2Error::new(codes::WIRE_SIZE, format!("{} bytes > max_bytes {}", bytes.len(), ot.max_bytes)));
    }
    // Step 7b: optional-module gate.
    if !enabled_modules.contains(&ot.module) {
        return Err(Tier2Error::new(
            codes::ACTION_UNSUPPORTED,
            format!("{ty} requires disabled module {:?}", ot.module),
        ));
    }
    // Step 8: closed schema.
    sl_core::schemas()
        .validate(&ot.schema, page)
        .map_err(|e| Tier2Error::new(codes::WIRE_MEMBER, e.to_string()))?;
    // Step 9b.3 (whole document first), then 9b.6.
    let mut parsed = Vec::new();
    for (path, v) in page_policies(page) {
        let p = ScriptPolicy::parse_structure(v)
            .map_err(|e| Tier2Error::new(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("{path}: {}", e.detail)))?;
        parsed.push((path, p));
    }
    for (path, p) in &parsed {
        p.check_keys_on_curve().map_err(|e| Tier2Error::new(codes::WIRE_KEY, format!("{path}: {}", e.detail)))?;
    }
    for (path, p) in &parsed {
        p.check_semantics()
            .map_err(|e| Tier2Error::new(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("{path}: {}", e.detail)))?;
        if !p.is_tier2_supported() {
            return Err(Tier2Error::new(
                codes::CHAIN_SCRIPT_UNSUPPORTED,
                format!("{path}: Tier-2 SPV is scoped to kind key/multisig, got {}", p.kind()),
            ));
        }
    }
    Ok(())
}
