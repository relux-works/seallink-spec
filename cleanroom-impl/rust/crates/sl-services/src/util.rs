//! Shared helpers: refusal mapping, `NamePin` equality and receipt-key signature binding.

use sl_core::{codes, Value};
use sl_crypto::{Policy, PolicyKind, SetOpts};
use sl_journal::{RResult, Refusal};

/// `Err(code)` with a detail.
pub fn fail<T>(code: &'static str, detail: impl Into<String>) -> RResult<T> {
    Err(Refusal::new(code, detail))
}

/// Re-code a refusal (keeping the original code in the detail).
pub fn recode<'a>(code: &'static str, what: &'a str) -> impl Fn(Refusal) -> Refusal + 'a {
    move |r: Refusal| Refusal::new(code, format!("{what}: {} ({})", r.code, r.detail))
}

/// Exact `NamePin` equality: same `name`, same `registration` outpoint and the same canonical
/// `owner_policy` (SPEC-07 §1 item 1, §2.2 (a)/(c)/(d)). Malformed pins never compare equal.
pub fn name_pin_eq(a: &Value, b: &Value) -> bool {
    sl_exec::delegation::name_pin_eq(a, b)
}

/// `true` iff `v` is a structurally valid `NamePin` (`common.schema.json#/$defs/NamePin` with an
/// `OwnerScriptPolicy`).
pub fn is_name_pin(v: &Value) -> bool {
    sl_chain::validate_name_pin(v).is_ok()
}

/// The 1-of-1 BIP-340 policy of a manifest `service.receipt_key`.
pub fn receipt_key_policy(receipt_key: &str) -> Value {
    sl_chain::single_key_policy(receipt_key)
}

/// `doc.signatures.policy` must equal `expected` exactly and every signature must verify under
/// it as a BIP-340 `SignatureSet` (`WIRE_SIGNATURE`).
pub fn verify_bound_signatures(doc: &Value, expected: &Value, what: &str) -> RResult<()> {
    let presented = doc.get("signatures").and_then(|s| s.get("policy"));
    if presented.map(Value::to_jcs) != Some(expected.to_jcs()) {
        return fail(codes::WIRE_SIGNATURE, format!("{what}: signatures.policy != authoritative service.receipt_key policy"));
    }
    let p: Policy = sl_crypto::policy_from_value(expected).map_err(|c| Refusal::new(c.as_str(), format!("{what}: authoritative policy")))?;
    sl_crypto::verify_envelope(doc, Some(&p), &SetOpts { kind: PolicyKind::Threshold, ..Default::default() }).map_err(|c| Refusal::new(c.as_str(), format!("{what}: signatures")))?;
    Ok(())
}

/// `id(object)` as lowercase hex.
pub fn id_hex(doc: &Value) -> String {
    sl_core::to_hex(&sl_core::object_id(doc))
}

/// A present, non-`null` member.
pub fn present(v: Option<&Value>) -> Option<&Value> {
    v.filter(|x| !x.is_null())
}
