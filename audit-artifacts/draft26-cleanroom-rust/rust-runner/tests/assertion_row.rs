use seallink_cleanroom::{canonical::emit_row, observed, Row};
use serde_json::json;
// A failed postcondition must survive conversion to a row, and malformed/nonprotocol
// diagnostics must never be published as if they were a registered refusal.
#[test]
fn observed_step_is_not_a_passing_case() {
    let actual=observed(Err(r#"OBSERVED_STEP: {"verdict":"REFUSE","refusal":"WIRE_MEMBER","assertion_error":"journal delta"}"#.into()));
    let row = Row::check(
        "a",
        actual,
        json!({"verdict":"REFUSE","refusal":"WIRE_MEMBER"}),
    );
    let out = emit_row("security-conformance-01-wire-identity-origin", &row).unwrap();
    assert!(!out.ok);
    assert_eq!(out.refusal_code, "WIRE_MEMBER");
    let invalid = observed(Err(
        r#"OBSERVED_STEP: {"verdict":"REFUSE","refusal":"bogus","assertion_error":"delta"}"#.into(),
    ));
    assert!(emit_row(
        "security-conformance-01-wire-identity-origin",
        &Row::check("b", invalid, json!({}))
    )
    .is_err());
}
