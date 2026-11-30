//! Runners for the SPEC-01 §7 wire pipeline (sl-wire), RUNNERS.md §4.1:
//!
//! * `wire_raw` (matrix): `verify_wire_bytes(bytes.fromhex(raw_hex), max_bytes_override=max_bytes)`.
//! * `raw_wire` (security): raw bytes (`raw_bytes_utf8` / `raw_bytes_hex`) → `verify_wire_bytes`;
//!   `object` → `_verify_object_wire(object, expected_type)` + optional `max_wire_bytes` ceiling.
//!
//! Both return `ADMIT` when the whole pipeline (Steps 1–9b) passes, else `REFUSE <code>`.

use crate::case::Case;
use crate::config::VerifierConfig;
use crate::outcome::Outcome;
use crate::registry::Registry;
use sl_wire::WireOptions;

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("wire_raw", run_wire_raw);
    reg.register("raw_wire", run_raw_wire);
}

/// `sl-wire` options for a verifier configuration (RUNNERS.md §2 / §2.1): enabled modules and
/// `allowed_fido2_origins`. Reusable by every runner that wire-checks its inputs.
pub fn wire_options(cfg: &VerifierConfig) -> WireOptions {
    WireOptions {
        enabled_modules: cfg.enabled_modules.clone(),
        allowed_fido2_origins: cfg.allowed_fido2_origins.clone(),
        ..WireOptions::default()
    }
}

fn options(case: &Case) -> WireOptions {
    wire_options(&case.config())
}

fn opt_usize(case: &Case, key: &str) -> Result<Option<usize>, String> {
    match case.input(key) {
        None => Ok(None),
        Some(v) => v.as_u64().map(|n| Some(n as usize)).ok_or_else(|| format!("{}: {key} must be a non-negative integer", case.id)),
    }
}

fn outcome(r: Result<sl_wire::WireObject, sl_core::WireError>) -> Outcome {
    match r {
        Ok(o) => Outcome::admit().with_detail(o.type_name),
        Err(e) => Outcome::from(e),
    }
}

fn run_wire_raw(case: &Case) -> Outcome {
    let Some(bytes) = case.input_hex("raw_hex") else {
        return Outcome::harness_error(format!("{}: raw_hex missing or not hex", case.id));
    };
    let mut o = options(case);
    // SPEC-GAP CORE-G5: `max_bytes` replaces the Step 1 ceiling.
    match opt_usize(case, "max_bytes") {
        Ok(m) => o.max_bytes_override = m,
        Err(e) => return Outcome::harness_error(e),
    }
    outcome(sl_wire::verify_wire_bytes(&bytes, &o))
}

fn run_raw_wire(case: &Case) -> Outcome {
    let mut o = options(case);
    if let Some(t) = case.input_str("expected_type") {
        o.expected_type = Some(t.to_string());
    }
    for (key, dst) in [("max_bytes_override", &mut o.max_bytes_override), ("max_wire_bytes", &mut o.max_wire_bytes)] {
        match opt_usize(case, key) {
            Ok(m) => *dst = m,
            Err(e) => return Outcome::harness_error(e),
        }
    }
    if let Some(s) = case.input_str("raw_bytes_utf8") {
        return outcome(sl_wire::verify_wire_bytes(s.as_bytes(), &o));
    }
    if case.has("raw_bytes_hex") {
        let Some(bytes) = case.input_hex("raw_bytes_hex") else {
            return Outcome::harness_error(format!("{}: raw_bytes_hex is not hex", case.id));
        };
        return outcome(sl_wire::verify_wire_bytes(&bytes, &o));
    }
    match case.input("object") {
        Some(v) => outcome(sl_wire::verify_wire_value(v, &o)),
        None => Outcome::harness_error(format!("{}: one of raw_bytes_utf8, raw_bytes_hex, object is required", case.id)),
    }
}
