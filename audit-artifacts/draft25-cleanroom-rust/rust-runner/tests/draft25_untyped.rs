use seallink_cleanroom::wire;
use serde_json::json;

#[test]
fn untyped_clause_lf_is_legal_but_dispatch_still_requires_a_type() {
    let cfg = json!({"allow_untyped": true});
    let noncanonical = br#"{"text":"a\nb","machine_terms":{}}"#;
    let canonical = br#"{"machine_terms":{},"text":"a\nb","title":"T"}"#;
    assert_eq!(
        wire::verify(noncanonical, &cfg),
        Err("WIRE_NOT_CANONICAL".into())
    );
    assert_eq!(wire::verify(canonical, &cfg), Err("WIRE_TYPE".into()));
    assert_eq!(
        wire::verify(canonical, &json!({})),
        Err("WIRE_STRING".into())
    );
}
