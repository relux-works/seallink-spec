//! The raw wire entrypoint checks encoding, schema membership and cryptographic
//! envelopes; applications separately bind the signers to authenticated state.
mod catalog;
mod crypto;
mod jcs;
mod semantic;
mod vectors;
pub use catalog::schema_valid;
pub use crypto::{signatures, tagged};
pub use jcs::{canonical, parse};
use serde_json::Value;
use std::path::Path;
pub use vectors::suite;

pub fn verify(root: &Path, bytes: &[u8], cfg: &Value) -> Result<(), String> {
    let doc = parse(bytes)?;
    let p = doc.get("payload").unwrap_or(&doc);
    let typ = p["type"].as_str().ok_or("WIRE_TYPE")?;
    let c = catalog::get(root)?;
    let t = c.types["types"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["type"] == typ)
        .ok_or("WIRE_TYPE")?;
    if cfg.get("expected_type").is_some_and(|t| t != typ) {
        return Err("WIRE_TYPE".into());
    }
    let max = t["max_bytes"].as_u64().ok_or("invalid type registry")?;
    if bytes.len() as u64 > max.min(cfg["max_bytes_override"].as_u64().unwrap_or(u64::MAX)) {
        return Err("WIRE_SIZE".into());
    }
    let m = semantic::module(p, t["module"].as_str().ok_or("invalid module registry")?);
    if !semantic::module_enabled(cfg, &m) {
        return Err("ACTION_UNSUPPORTED".into());
    }
    let reference = c.absolute(t["schema"].as_str().ok_or("invalid schema registry")?)?;
    if !c.valid(&reference, &doc)? || !semantic::members(typ, p, &c) {
        return Err("WIRE_MEMBER".into());
    }
    let mut typed = vec![];
    c.visit(&reference, &doc, &mut typed)?;
    semantic::check(&c, typ, &doc, p, cfg, &typed)
}

pub fn raw(input: &Value, cfg: &Value, root: &Path) -> Result<(), String> {
    let mut effective = cfg.clone();
    if !effective.is_object() {
        effective = serde_json::json!({})
    }
    for k in ["expected_type", "max_bytes_override", "enabled_modules"] {
        if let Some(v) = input.get(k) {
            effective[k] = v.clone()
        }
    }
    let data = if let Some(b) = input["raw_bytes_hex"].as_str() {
        hex::decode(b).map_err(|_| "invalid runner input hex")?
    } else if let Some(s) = input["raw_bytes_utf8"].as_str() {
        s.as_bytes().to_vec()
    } else if let Some(o) = input.get("object") {
        canonical(o)
    } else {
        return Err("invalid raw_wire runner input".into());
    };
    verify(root, &data, &effective)?;
    if input.get("object").is_some()
        && input["max_wire_bytes"]
            .as_u64()
            .is_some_and(|n| data.len() as u64 > n)
    {
        return Err("WIRE_SIZE".into());
    }
    Ok(())
}
