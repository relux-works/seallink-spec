//! Pinned statement authentication runs before origin and compromise checks (SPEC-03 §3.1).
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::path::Path;

#[test]
fn authenticate_the_pinned_signature_before_origin_or_role_compromise() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors/security-conformance-01-wire-identity-origin.json");
    let suite: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for (id, authentic_refusal) in [
        (
            "d13-c2-stmt-ward-autonomous-hidden-origin-refuse",
            "ORIGIN_UNVERIFIED",
        ),
        (
            "d21-fix28-stmt-expected-policy-onchain-0x0b-exact-refuse",
            "CRED_ISSUER_CLOSED",
        ),
    ] {
        let case = suite["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap();
        let mut inputs = case["inputs"].clone();
        // The source signature remains valid. Pin its policy explicitly in the
        // hidden-origin case, as the exact-cutoff case already does.
        inputs["expected_policy"] = inputs["statement"]["signatures"]["policy"].clone();
        assert_eq!(
            dispatch("statement", &inputs),
            Err(authentic_refusal.to_string()),
            "{id}"
        );
        inputs["statement"]["signatures"]["sigs"][0]["sig"] = json!("00".repeat(64));
        assert_eq!(
            dispatch("statement", &inputs),
            Err("WIRE_SIGNATURE".into()),
            "{id}"
        );
    }
}
