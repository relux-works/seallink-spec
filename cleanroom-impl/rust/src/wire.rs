//! Wire serialization, domain separation, and the ordered raw verification pipeline.
mod jcs;
mod suite;
mod trees;
pub use jcs::{jcs, parse};
pub use suite::suite;
pub use trees::set_proof;

use crate::Decision;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
pub fn h_tag(tag: &str, msg: &[u8]) -> [u8; 32] {
    let t = sha(tag.as_bytes());
    Sha256::new()
        .chain_update(t)
        .chain_update(t)
        .chain_update(msg)
        .finalize()
        .into()
}
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}
pub fn decode(s: &str) -> Result<Vec<u8>, &'static str> {
    let nibble = |b| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err("invalid lowercase hex"),
    };
    if s.len() % 2 != 0 {
        return Err("odd hex length");
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| Ok(nibble(p[0])? << 4 | nibble(p[1])?))
        .collect()
}

fn validate_type(
    v: &Value,
    modules: &[&str],
    origins: &[&str],
    expected: Option<&str>,
    size: usize,
) -> Result<(), String> {
    if !v.is_object() {
        return Err("WIRE_JSON".into());
    }
    let payload = v.get("payload").unwrap_or(v);
    if !payload.is_object() {
        return Err("WIRE_MEMBER".into());
    }
    let ty = payload["type"].as_str().ok_or("WIRE_TYPE")?;
    if expected.is_some_and(|t| t != ty) {
        return Err("WIRE_TYPE".into());
    }
    static REG: OnceLock<Value> = OnceLock::new();
    let reg = REG.get_or_init(|| {
        serde_json::from_str(include_str!("../../../registry/object-types.json"))
            .expect("object type registry")
    });
    let record = reg["types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["type"] == ty)
        .ok_or("WIRE_TYPE")?;
    if size as u64 > record["max_bytes"].as_u64().unwrap() {
        return Err("WIRE_SIZE".into());
    }
    let module = match (
        ty,
        payload["statement_kind"].as_str(),
        payload["command"].as_str(),
        payload["target_type"].as_str(),
    ) {
        ("seallink-statement/1", Some("migration-accept" | "migration-fence"), _, _)
        | ("seallink-assent/1", _, _, Some("seallink-migration/1")) => "service-migration",
        ("seallink-owner-command/1", _, Some("approve-pii-disclosure"), _) => "federated-screening",
        _ => record["module"].as_str().unwrap_or("core"),
    };
    if module != "core" && !modules.contains(&module) {
        return Err("ACTION_UNSUPPORTED".into());
    }
    crate::constraints::wire_semantics_with_origins(v, modules, origins)
}

pub fn validate(v: &Value, modules: &[&str]) -> Result<(), String> {
    validate_with_origins(v, modules, &[])
}

pub fn validate_with_origins(v: &Value, modules: &[&str], origins: &[&str]) -> Result<(), String> {
    let raw = jcs(v);
    parse(&raw)?;
    validate_type(v, modules, origins, None, raw.len())
}

pub fn run(runner: &str, i: &Value, modules: &[&str]) -> Option<Decision> {
    if !matches!(runner, "wire_raw" | "raw_wire") {
        return None;
    }
    let operation = || -> Result<(), String> {
        let expected = i["expected_type"].as_str();
        let limit = ["max_wire_bytes", "max_bytes", "max_bytes_override"]
            .iter()
            .filter_map(|k| i[*k].as_u64())
            .min()
            .unwrap_or(1_048_576);
        if let Some(v) = i.get("object") {
            let len = jcs(v).len();
            if len as u64 > limit.min(1_048_576) {
                return Err("WIRE_SIZE".into());
            }
            return validate_type(v, modules, &[], expected, len);
        }
        let raw = if let Some(s) = i["raw_bytes_utf8"].as_str() {
            s.as_bytes().to_vec()
        } else {
            decode(
                i.get("raw_hex")
                    .or_else(|| i.get("raw_bytes_hex"))
                    .and_then(Value::as_str)
                    .ok_or("missing raw bytes")?,
            )?
        };
        if raw.len() as u64 > limit {
            return Err("WIRE_SIZE".into());
        }
        validate_type(&parse(&raw)?, modules, &[], expected, raw.len())
    };
    Some(match operation() {
        Ok(()) => Decision::admit(),
        Err(e)
            if e.starts_with("WIRE_")
                || e.starts_with("ACTION_")
                || e.starts_with("CHAIN_")
                || e.starts_with("ORIGIN_")
                || e.starts_with("GUARDIAN_") =>
        {
            Decision::refuse(e)
        }
        Err(e) => Decision::unsupported(e),
    })
}
