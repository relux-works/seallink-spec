//! # sl-core — SealLink v1.0.0-draft.16 wire core
//!
//! * [`value`]: exact JSON model ([`Value`], [`Number`], [`Map`] in canonical UTF-16 key order).
//! * [`json`]: SPEC-01 §7 Steps 1–5 ([`parse_wire`]) and strict RFC 8259 loading ([`parse_json`]).
//! * [`jcs`]: RFC 8785 canonical serializer ([`to_jcs`]).
//! * [`hash`]: object id, typed signing digest, content address, tagged hash, clause commitment.
//! * [`registry`]: all `registry/*.json` ([`registry()`]).
//! * [`schema`]: offline Draft 2020-12 validator over `schemas/*.schema.json` + chainview ([`schemas()`]).
//! * [`paths`]: repo-root discovery and vector loading.
//! * [`codes`]: the 90 registered refusal codes as `&'static str` constants.

pub mod codes;
pub mod hash;
pub mod hex;
pub mod jcs;
pub mod json;
pub mod paths;
pub mod registry;
pub mod schema;
pub mod value;

pub use hash::{
    base64url_nopad, base64url_nopad_decode, clause_commit, clause_commit_bytes, content_addr, guardian_approval_digest,
    is_signed_envelope, jcs_sha256, object_hashes, object_id, payload_bytes, payload_of, sha256, sha256_parts, sha512,
    signing_digest, tagged_hash, tagged_hash_parts, typed_digest, Hash32, ObjectHashes,
};
pub use hex::{from_hex, from_hex_lower, hex32, is_lower_hex, is_uint53, parse_uint64_str, to_hex};
pub use jcs::{to_jcs, to_jcs_string};
pub use json::{
    check_value, doc_type, parse_json, parse_json_str, parse_wire, parse_wire_with, wire_bytes_of, LfContext, WireError,
    WireParseOptions, MAX_DEPTH, MAX_WIRE_BYTES,
};
pub use paths::{find_repo_root, load_json_file, load_repo_json, load_vector, repo_path, repo_root, LoadError};
pub use registry::{registry, ObjectType, RefusalCodeInfo, Registry};
pub use schema::{schemas, RefMatch, SchemaDoc, SchemaLoc, SchemaSet, ValidationError};
pub use value::{cmp_utf16, json_eq, Map, Number, Value};

/// Build an object [`Value`]: `obj! { "type" => "seallink-grant/1", "m" => 2u64 }`
/// (values go through `Value::from`).
#[macro_export]
macro_rules! obj {
    ($($k:expr => $v:expr),* $(,)?) => {
        $crate::Value::object(::std::vec![$((::std::string::String::from($k), $crate::Value::from($v))),*])
    };
}

/// Build an array [`Value`]: `arr![1u64, "x", true]`.
#[macro_export]
macro_rules! arr {
    ($($v:expr),* $(,)?) => {
        $crate::Value::Array(::std::vec![$($crate::Value::from($v)),*])
    };
}

#[cfg(test)]
mod macro_tests {
    #[test]
    fn builders() {
        let v = obj! { "b" => arr![1u64, "x"], "a" => true };
        assert_eq!(v.to_jcs_string(), r#"{"a":true,"b":[1,"x"]}"#);
    }
}
