//! Small shared helpers.

use sl_core::{Hash32, Value};
use sl_journal::{RResult, Refusal};
use sl_ledger::ScriptPolicy;
use sl_wire::WireOptions;

/// Exact canonical equality (`JCS(a) == JCS(b)`).
pub fn jcs_eq(a: &Value, b: &Value) -> bool {
    a.to_jcs() == b.to_jcs()
}

/// Canonical bytes of a `ScriptPolicy` JSON (its canonical JCS when it parses, else raw JCS).
pub fn policy_jcs(v: &Value) -> Vec<u8> {
    match ScriptPolicy::from_json(v) {
        Ok(p) => p.canonical_jcs(),
        Err(_) => v.to_jcs(),
    }
}

/// SPEC-01 §7 wire pipeline on an in-memory object with `expected_type` (`what` prefixes the
/// diagnostic).
pub fn wire_check(v: &Value, wire: &WireOptions, expected_type: &str, what: &str) -> RResult<sl_wire::WireObject> {
    let mut o = wire.clone();
    o.expected_type = Some(expected_type.to_string());
    sl_wire::verify_wire_value(v, &o).map_err(|e| Refusal::from(e).context(what))
}

/// Parse a 64-hex hash (`None` if malformed).
pub fn hash_hex(s: &str) -> Option<Hash32> {
    sl_core::hex32(s)
}

/// `object_id` hex of a signed envelope / unsigned object.
pub fn object_id_hex(v: &Value) -> String {
    sl_core::to_hex(&sl_core::object_id(v))
}
