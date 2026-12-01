//! Restricted JCS, typed hashes and cryptographic self-consistency (SPEC-01).
mod cbor;
mod crypto;
mod json;
mod vectors;
use crate::Outcome;
pub use crypto::{key_valid, verify_envelope, verify_envelope_hosts};
pub use json::{jcs, parse, parse_clause, parse_name_value};
use serde_json::Value;
use sha2::{Digest, Sha256};
pub use vectors::direct;

pub fn sha(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
pub fn tagged(tag: &str, data: &[u8]) -> [u8; 32] {
    let h = sha(tag.as_bytes());
    Sha256::new()
        .chain_update(h)
        .chain_update(h)
        .chain_update(data)
        .finalize()
        .into()
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(DIGITS[(b >> 4) as usize]));
        s.push(char::from(DIGITS[(b & 15) as usize]));
    }
    s
}
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| Some(digit(p[0])? * 16 + digit(p[1])?))
        .collect()
}

pub fn wire_envelope(env: &Value, opts: &Value) -> Result<(), &'static str> {
    let allowed = opts
        .get("allowed_fido2_origins")
        .or_else(|| opts.get("allowed_origins"))
        .or_else(|| opts["executor_cfg"].get("allowed_origins"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    crypto::envelope(
        env,
        &crypto::Context {
            rp: None,
            local: false,
            hosts: &[],
            allowed: &allowed,
            presence: None,
        },
    )
}

fn decoded(
    obj: &Value,
    len: usize,
    expected: Option<&str>,
    opts: &Value,
) -> Result<(), &'static str> {
    if !obj.is_object() {
        return Err("WIRE_JSON");
    }
    let p = obj.get("payload").unwrap_or(obj);
    if !p.is_object() {
        return Err("WIRE_MEMBER");
    }
    let t = p["type"].as_str().ok_or("WIRE_TYPE")?;
    if expected.is_some_and(|want| want != t) {
        return Err("WIRE_TYPE");
    }
    let entry = crate::schema::entry(t).ok_or("WIRE_TYPE")?;
    if len > entry["max_bytes"].as_u64().unwrap() as usize {
        return Err("WIRE_SIZE");
    }
    let module = match (
        t,
        p["statement_kind"].as_str(),
        p["target_type"].as_str(),
        p["command"].as_str(),
    ) {
        ("seallink-statement/1", Some("migration-accept" | "migration-fence"), _, _)
        | ("seallink-assent/1", _, Some("seallink-migration/1"), _) => "service-migration",
        ("seallink-owner-command/1", _, _, Some("approve-pii-disclosure")) => "federated-screening",
        _ => entry["module"].as_str().unwrap(),
    };
    if module != "core"
        && !opts["enabled_modules"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == module))
    {
        return Err("ACTION_UNSUPPORTED");
    }
    crate::schema::validate(t, obj)?;
    crate::schema::semantics(t, obj, opts)
}
pub fn validate(obj: &Value, expected: Option<&str>, opts: &Value) -> Result<(), &'static str> {
    // Check the tree depth before recursive serialization, even for callers
    // supplying in-memory values built outside the bounded wire parser.
    let mut work = vec![(obj, 1)];
    while let Some((v, d)) = work.pop() {
        if (v.is_object() || v.is_array()) && d > 16 {
            return Err("WIRE_SIZE");
        }
        match v {
            Value::Array(a) => work.extend(a.iter().map(|x| (x, d + 1))),
            Value::Object(m) => work.extend(m.values().map(|x| (x, d + 1))),
            _ => {}
        }
    }
    let bytes = jcs(obj);
    parse(&bytes, cap(opts))?;
    decoded(obj, bytes.len(), expected, opts)
}
fn cap(opts: &Value) -> usize {
    ["max_bytes_override", "max_wire_bytes", "max_bytes"]
        .iter()
        .filter_map(|k| opts.get(k)?.as_u64())
        .min()
        .unwrap_or(1_048_576)
        .min(1_048_576) as usize
}
pub fn run(name: &str, i: &Value) -> Option<Outcome> {
    if !matches!(name, "wire_raw" | "raw_wire") {
        return None;
    }
    let expected = i["expected_type"].as_str();
    let result = if let Some(obj) = i.get("object") {
        validate(obj, expected, i)
    } else {
        let bytes = i
            .get("raw_bytes_utf8")
            .and_then(Value::as_str)
            .map(|s| s.as_bytes().to_vec())
            .or_else(|| {
                i.get("raw_hex")
                    .or_else(|| i.get("raw_bytes_hex"))?
                    .as_str()
                    .and_then(unhex)
            });
        bytes
            .ok_or("WIRE_JSON")
            .and_then(|b| parse(&b, cap(i)).and_then(|v| decoded(&v, b.len(), expected, i)))
    };
    Some(match result {
        Ok(()) => Outcome::Admit,
        Err(code) => Outcome::Refuse(code.into()),
    })
}
