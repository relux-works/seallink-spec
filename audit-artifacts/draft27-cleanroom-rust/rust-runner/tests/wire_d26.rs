use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use seallink_cleanroom::{primitives, wire};
use serde_json::json;

#[test]
fn reject_every_nonzero_torsion_component_of_a_valid_key() {
    let base = ED25519_BASEPOINT_POINT;
    assert!(primitives::valid_key(
        "ed25519",
        &hex::encode(base.compress().as_bytes())
    ));
    for torsion in EIGHT_TORSION.iter().skip(1) {
        let encoded = hex::encode((base + torsion).compress().as_bytes());
        for alg in ["ed25519", "ssh-ed25519", "fido2-eddsa"] {
            assert!(!primitives::valid_key(alg, &encoded));
        }
    }
}

#[test]
fn untyped_clause_still_requires_closed_schema_and_correct_lf_path() {
    for (raw, expected) in [
        (r#"{"text":"a\nb"}"#, Ok("ADMIT")),
        (r#"{"title":"a\nb"}"#, Err("WIRE_STRING".to_owned())),
        (r#"{"extra":1,"text":"a"}"#, Err("WIRE_MEMBER".to_owned())),
        (r#"{"text":"a","title":1}"#, Err("WIRE_MEMBER".to_owned())),
        (
            r#"{"role":"a\nb","type":"seallink-card/1"}"#,
            Err("WIRE_STRING".to_owned()),
        ),
        (
            r#"{"type":"seallink-card/1"}"#,
            Err("WIRE_MEMBER".to_owned()),
        ),
    ] {
        assert_eq!(
            wire::run(&json!({"allow_untyped":true,"raw_bytes_utf8":raw})),
            expected
        );
    }
}
