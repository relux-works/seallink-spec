use seallink_cleanroom::wire;
use serde_json::json;

#[test]
fn standalone_clause_accepts_text_lf_and_requires_valid_machine_terms() {
    let cfg = json!({"allow_untyped": true});
    let noncanonical = br#"{"text":"a\nb","machine_terms":{}}"#;
    let canonical = br#"{"machine_terms":{},"text":"a\nb","title":"T"}"#;
    assert_eq!(
        wire::verify(noncanonical, &cfg),
        Err("WIRE_NOT_CANONICAL".into())
    );
    assert_eq!(wire::verify(canonical, &cfg), Err("WIRE_MEMBER".into()));
    assert_eq!(
        wire::verify(br#"{"text":"a\nb","title":"T"}"#, &cfg),
        Ok("ADMIT")
    );
    assert_eq!(
        wire::verify(canonical, &json!({})),
        Err("WIRE_STRING".into())
    );
}
