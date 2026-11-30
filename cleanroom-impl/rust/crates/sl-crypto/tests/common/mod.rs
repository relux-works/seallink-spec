//! Test helpers: repo-root discovery, vector loading, sl-core JCS/digests, and JSON -> SignatureSet.
#![allow(dead_code)]

use serde_json::Value;
use sl_crypto::{Policy, SigEntry, SignatureSet};
use std::path::PathBuf;

/// Walk up from the current directory until `vectors/RUNNERS.md` exists (override: `SEALLINK_SPEC_ROOT`).
pub fn repo_root() -> PathBuf {
    if let Ok(p) = std::env::var("SEALLINK_SPEC_ROOT") {
        return PathBuf::from(p);
    }
    let mut d = std::env::current_dir().unwrap();
    loop {
        if d.join("vectors/RUNNERS.md").is_file() {
            return d;
        }
        assert!(d.pop(), "repo root (vectors/RUNNERS.md) not found");
    }
}

pub fn load_vectors(name: &str) -> Value {
    let p = repo_root().join("vectors").join(name);
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

/// Convert a serde_json value into an `sl_core::Value` (via strict RFC 8259 text).
pub fn to_core(v: &Value) -> sl_core::Value {
    sl_core::parse_json(serde_json::to_string(v).unwrap().as_bytes()).unwrap()
}

/// Restricted RFC 8785 JCS text (via sl-core).
pub fn jcs(v: &Value) -> String {
    sl_core::to_jcs_string(&to_core(v))
}

/// `(object_id, signing_digest)` of a signed envelope's payload.
pub fn payload_hashes(envelope: &Value) -> ([u8; 32], [u8; 32]) {
    let doc = to_core(envelope);
    (sl_core::object_id(&doc), sl_core::signing_digest(&doc).unwrap())
}

pub fn h32(s: &str) -> [u8; 32] {
    sl_crypto::hexs::decode_array::<32>(s).unwrap()
}

pub fn hx(b: &[u8]) -> String {
    sl_crypto::hexs::encode(b)
}

/// Convert a JSON policy object into a [`Policy`].
pub fn policy_from_json(p: &Value) -> Policy {
    Policy {
        alg: p.get("alg").and_then(Value::as_str).map(str::to_owned),
        m: p["m"].as_u64().unwrap(),
        pks: p["pks"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_owned()).collect(),
        rp_id: p.get("rp_id").and_then(Value::as_str).map(str::to_owned),
    }
}

/// Convert a JSON `{"policy":..,"sigs":[..]}` into a [`SignatureSet`].
pub fn sigset_from_json(s: &Value) -> SignatureSet {
    SignatureSet {
        policy: policy_from_json(&s["policy"]),
        sigs: s["sigs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| SigEntry {
                pk: e["pk"].as_str().unwrap().to_owned(),
                sig: e["sig"].as_str().unwrap().to_owned(),
                authenticator_data_hex: e.get("authenticator_data_hex").and_then(Value::as_str).map(str::to_owned),
                client_data_hex: e.get("client_data_hex").and_then(Value::as_str).map(str::to_owned),
            })
            .collect(),
    }
}
