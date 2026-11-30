//! Name-value checks applied to every decoded Tier-2 name value (PROFILE-artifact §3, SPEC-03
//! §1): 520-byte Restricted JCS, the closed `schemas/name-value.schema.json`, and the `SL-IDEN-003`
//! role / owner key disjointness for owner-authored values.
//!
//! The functions return the SPEC-03 codes (`WIRE_DUPLICATE` for duplicate keys and case-fold
//! aliases of `link` / `m` / `nostr`, `NAME_VALUE_INVALID` otherwise); a Tier-2 page maps every
//! one of them to `TICKET_PROOF_INVALID`.

use crate::error::{Tier2Error, Tier2Result};
use sl_core::{codes, LfContext, Value, WireParseOptions};
use sl_ledger::ScriptPolicy;
use std::collections::BTreeMap;

/// SealLink name-value byte budget (`SL-IDEN-001`).
pub const MAX_NAME_VALUE_BYTES: usize = 520;
/// Schema reference of a name value.
pub const NAME_VALUE_SCHEMA: &str = "schemas/name-value.schema.json";

fn invalid(detail: impl Into<String>) -> Tier2Error {
    Tier2Error::new(codes::NAME_VALUE_INVALID, detail)
}

/// Is `key` one of the case-fold aliases enumerated in the name-value schema?
fn is_casefold_alias(key: &str) -> bool {
    sl_core::schemas()
        .get(&format!("{NAME_VALUE_SCHEMA}#/propertyNames/not/enum"))
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(key)))
}

/// Parse a raw name value: Restricted JCS (SPEC-01 §7 Steps 1–5 with a 520-byte ceiling and no
/// LF exception) and the closed name-value schema.
pub fn parse_name_value(bytes: &[u8]) -> Tier2Result<Value> {
    if bytes.len() > MAX_NAME_VALUE_BYTES {
        return Err(invalid(format!("name value is {} bytes > {MAX_NAME_VALUE_BYTES}", bytes.len())));
    }
    let opts = WireParseOptions { max_bytes: MAX_NAME_VALUE_BYTES, lf: LfContext::None };
    let v = sl_core::parse_wire_with(bytes, &opts).map_err(|e| {
        let code = if e.code == codes::WIRE_DUPLICATE { codes::WIRE_DUPLICATE } else { codes::NAME_VALUE_INVALID };
        Tier2Error::new(code, format!("name value is not Restricted JCS ({e})"))
    })?;
    if let Some(o) = v.as_object() {
        if let Some(k) = o.keys().find(|k| is_casefold_alias(k)) {
            return Err(Tier2Error::new(codes::WIRE_DUPLICATE, format!("case-fold alias member {k:?}")));
        }
    }
    sl_core::schemas()
        .validate(NAME_VALUE_SCHEMA, &v)
        .map_err(|e| invalid(format!("name value violates name-value.schema.json: {e}")))?;
    Ok(v)
}

/// `SHA256(JCS({"m":1,"pks":[k]}))` hex: the canonical policy hash of a single x-only key.
pub fn single_key_policy_hash(xonly_hex: &str) -> String {
    let p = sl_core::obj! { "m" => 1u64, "pks" => Value::Array(vec![Value::String(xonly_hex.to_string())]) };
    sl_core::to_hex(&sl_core::jcs_sha256(&p))
}

/// `SL-IDEN-003` disjointness over everything observable from the name value and the name's
/// on-chain `owner_policy`: pairwise distinct key x-coordinates across `owner_policy`,
/// `link.{grant,cred,notary,release}` direct keys and `nostr` (`"<64hex>"` or `names._`); no two
/// roles with the same canonical policy hash; no `{"p": H}` pin equal to the single-key policy
/// hash of any known key.
pub fn check_role_owner_disjointness(value: &Value, owner_policy: &ScriptPolicy) -> Tier2Result<()> {
    // key x-only hex -> source label
    let mut keys: Vec<(String, String)> = owner_policy
        .all_keys()
        .iter()
        .map(|k| (sl_core::to_hex(&k.x_only()), "owner_policy".to_string()))
        .collect();
    let mut role_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut pins: Vec<(String, String)> = Vec::new();
    if let Some(link) = value.get("link").and_then(Value::as_object) {
        for role in ["grant", "cred", "notary", "release"] {
            let Some(r) = link.get(role) else { continue };
            let hash = if let Some(k) = r.as_str() {
                keys.push((k.to_string(), format!("link.{role}")));
                single_key_policy_hash(k)
            } else if let Some(p) = r.get("p").and_then(Value::as_str) {
                pins.push((p.to_string(), format!("link.{role}")));
                p.to_string()
            } else {
                return Err(invalid(format!("link.{role} is neither a key nor a policy pin")));
            };
            if let Some(other) = role_hashes.insert(hash, role.to_string()) {
                return Err(invalid(format!("link.{role} and link.{other} share one canonical policy hash")));
            }
        }
    }
    match value.get("nostr") {
        Some(Value::String(k)) => keys.push((k.clone(), "nostr".into())),
        Some(n) => {
            if let Some(k) = n.get("names").and_then(|m| m.str_of("_")) {
                keys.push((k.to_string(), "nostr.names._".into()));
            }
        }
        None => {}
    }
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, src) in &keys {
        if let Some(prev) = seen.insert(k.as_str(), src.as_str()) {
            return Err(invalid(format!("key {k} reused by {prev} and {src}")));
        }
    }
    for (p, src) in &pins {
        if let Some((k, ksrc)) = keys.iter().find(|(k, _)| single_key_policy_hash(k) == *p) {
            return Err(invalid(format!("{src} pin equals the single-key policy hash of {ksrc} key {k}")));
        }
    }
    Ok(())
}
