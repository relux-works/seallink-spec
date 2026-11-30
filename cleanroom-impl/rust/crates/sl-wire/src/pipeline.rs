//! The SPEC-01 §7 deterministic wire validation pipeline (`SL-WIRE-018`).
//!
//! | Step | Check | Code |
//! | --- | --- | --- |
//! | 1–5 | size ceiling, UTF-8/JSON/depth, duplicates, value/number/string scan, JCS round trip | `sl-core` |
//! | 6 | type located at root `type` / `payload.type`, registered, equals `expected_type` | `WIRE_TYPE` |
//! | 7 | per-type `max_bytes` | `WIRE_SIZE` |
//! | 7b | object-type / sub-kind optional-module gate | `ACTION_UNSUPPORTED` |
//! | 8 | closed Draft 2020-12 schema + cross-field invariants | `WIRE_MEMBER` |
//! | 9a | `webauthn-fido2` construct gate | `ACTION_UNSUPPORTED` |
//! | 9a+ | invocation `arguments` vs the action's `args_schema` | `WIRE_MEMBER` |
//! | 9b.1 | relational integers (+ SL-ORIG-016 quorum / slot integers) | `WIRE_INTEGER` |
//! | 9b.2 | `LocatorUri` registry policy | `WIRE_STRING` |
//! | 9b.3 | typed key fields | `WIRE_KEY` |
//! | 9b.4 | embedded policies, approval slots, root envelope signatures | `WIRE_SIGNATURE` |
//! | 9b.5 | Constraint Algebra operands, allowed predicates, quota tuples | `WIRE_CONSTRAINT` |
//! | 9b.6 | `ScriptPolicy` / `BranchKeySpec` semantics, Tier-2 policy kinds | `CHAIN_SCRIPT_UNSUPPORTED` |
//! | 9c | origin / roster structure (SPEC-04 §2.1, §3.2) | `ORIGIN_UNVERIFIED`, `CHAIN_SCRIPT_UNSUPPORTED` |

use crate::index::RefIndex;
use crate::options::WireOptions;
use crate::passes;
use sl_core::{codes, ObjectType, Value, WireError, WireParseOptions, MAX_WIRE_BYTES};

/// A document that passed the whole pipeline.
#[derive(Clone, Debug)]
pub struct WireObject {
    /// The parsed document.
    pub value: Value,
    /// Its canonical RFC 8785 bytes (equal to the input bytes on the byte path).
    pub bytes: Vec<u8>,
    /// Registered object type (`root.type` or `payload.type`).
    pub type_name: String,
    /// `registry/object-types.json` entry.
    pub object_type: ObjectType,
    /// Which `$defs` each instance location matched in Step 8.
    pub refs: RefIndex,
}

impl WireObject {
    /// `payload` for signed envelopes, else the whole document.
    pub fn payload(&self) -> &Value {
        sl_core::payload_of(&self.value)
    }
    /// `SHA256(payload_bytes)` (`SL-WIRE-011` object id).
    pub fn object_id(&self) -> [u8; 32] {
        sl_core::object_id(&self.value)
    }
    /// `SHA256(signed_bytes)` (`SL-WIRE-011` content address).
    pub fn content_addr(&self) -> [u8; 32] {
        sl_core::sha256(&self.bytes)
    }
    /// Typed signing digest (`None` for unsigned objects).
    pub fn signing_digest(&self) -> Option<[u8; 32]> {
        sl_core::signing_digest(&self.value)
    }
}

/// Step 6: locate the object `type` (root `type` for unsigned pinned objects, else
/// `payload.type` for signed envelopes). A present non-object `payload` refuses `WIRE_MEMBER`.
// SPEC-GAP WIRE-G1: non-object `payload` → WIRE_MEMBER (not WIRE_TYPE).
pub fn locate_type(doc: &Value) -> Result<&str, WireError> {
    if let Some(t) = doc.get("type") {
        return t.as_str().ok_or_else(|| WireError::new(codes::WIRE_TYPE, "root type is not a string"));
    }
    match doc.get("payload") {
        Some(Value::Object(p)) => match p.get("type") {
            Some(Value::String(t)) => Ok(t.as_str()),
            Some(_) => Err(WireError::new(codes::WIRE_TYPE, "payload.type is not a string")),
            None => Err(WireError::new(codes::WIRE_TYPE, "payload.type missing")),
        },
        Some(_) => Err(WireError::new(codes::WIRE_MEMBER, "payload is not an object")),
        None => Err(WireError::new(codes::WIRE_TYPE, "no type (root type or payload.type)")),
    }
}

fn root_def(schema_ref: &str) -> Option<&str> {
    schema_ref.split_once("#/$defs/").map(|(_, d)| d)
}

/// Step 1 ceiling: `min(max_bytes_override or 1 MiB, max_wire_bytes or ∞)`.
fn step1_ceiling(opts: &WireOptions) -> usize {
    opts.max_bytes_override.unwrap_or(MAX_WIRE_BYTES).min(opts.max_wire_bytes.unwrap_or(usize::MAX))
}

/// SPEC-01 §7 Steps 1–9b over raw wire bytes (`verify_wire_bytes`).
pub fn verify_wire_bytes(bytes: &[u8], opts: &WireOptions) -> Result<WireObject, WireError> {
    let po = WireParseOptions { max_bytes: step1_ceiling(opts), lf: opts.lf };
    let value = sl_core::parse_wire_with(bytes, &po)?;
    verify_parsed(value, bytes.to_vec(), opts)
}

/// SPEC-01 §7 over an in-memory value (`_verify_object_wire`): the Steps 1–5 equivalent of
/// [`sl_core::check_value`] on `JCS(v)`, then Steps 6–9b.
// SPEC-GAP CORE-G6, WIRE-G3
pub fn verify_wire_value(v: &Value, opts: &WireOptions) -> Result<WireObject, WireError> {
    if !v.is_object() {
        return Err(WireError::new(codes::WIRE_JSON, "root is not a JSON object"));
    }
    let bytes = v.to_jcs();
    let ceiling = step1_ceiling(opts);
    if bytes.len() > ceiling {
        return Err(WireError::new(codes::WIRE_SIZE, format!("JCS length {} > ceiling {ceiling}", bytes.len())));
    }
    sl_core::check_value(v, opts.lf)?;
    verify_parsed(v.clone(), bytes, opts)
}

/// Steps 6–9c over a document that already passed Steps 1–5 (`bytes` = its canonical bytes).
pub fn verify_parsed(value: Value, bytes: Vec<u8>, opts: &WireOptions) -> Result<WireObject, WireError> {
    // Step 6.
    let type_name = locate_type(&value)?.to_string();
    let reg = sl_core::registry();
    let ot = reg.object_type(&type_name).ok_or_else(|| WireError::new(codes::WIRE_TYPE, format!("unregistered type {type_name:?}")))?.clone();
    // SPEC-GAP WIRE-G2
    if let Some(exp) = &opts.expected_type {
        if exp != &type_name {
            return Err(WireError::new(codes::WIRE_TYPE, format!("type {type_name:?} != expected {exp:?}")));
        }
    }
    // Step 7.
    if bytes.len() as u64 > ot.max_bytes {
        return Err(WireError::new(codes::WIRE_SIZE, format!("{} bytes > max_bytes {} of {type_name}", bytes.len(), ot.max_bytes)));
    }
    // Step 7b.
    passes::module_gate(&type_name, &value, opts)?;
    // Step 8.
    let refs = sl_core::schemas()
        .validate_traced(&ot.schema, &value)
        .map_err(|ve| WireError::new(codes::WIRE_MEMBER, format!("{}: {ve}", ot.schema)))?;
    passes::cross_field(&type_name, &value)?;
    let idx = RefIndex::new(&value, &type_name, root_def(&ot.schema), &refs);
    // Step 9a.
    passes::fido2_gate(&value, &idx, opts)?;
    passes::invocation_arguments(&type_name, &value)?;
    // Step 9b.
    passes::integers(&type_name, &value)?;
    passes::locators(&value, &idx)?;
    passes::keys(&value, &idx)?;
    passes::signatures(&value, &idx, opts)?;
    passes::constraints(&value, &idx)?;
    passes::scripts(&type_name, &value, &idx)?;
    // 9c.
    passes::domain_structure(&type_name, &value)?;
    Ok(WireObject { value, bytes, type_name, object_type: ot, refs: idx })
}

/// Shorthand: [`verify_wire_value`] with default options, `expected_type`, and `modules`.
pub fn verify_object(v: &Value, expected_type: Option<&str>, modules: &[&str]) -> Result<WireObject, WireError> {
    let mut o = WireOptions::with_modules(modules.iter().copied());
    o.expected_type = expected_type.map(String::from);
    verify_wire_value(v, &o)
}
