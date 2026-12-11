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

#[test]
fn incorrect_tier2_postcondition_keeps_observed_admit_and_marks_row_failed() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("data/security-cases.json")).unwrap();
    let case = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == "d20-dec9-tier2-legacy-firstupdate-no-witness-commit-admit")
        .unwrap();
    let suite = "security-conformance-02-logs-contracts-spv";
    let check = |case: &serde_json::Value| {
        let row = seallink_cleanroom::run_suite(suite, &json!({"cases": [case]}))
            .unwrap()
            .pop()
            .unwrap();
        emit_row(suite, &row).unwrap()
    };
    assert!(check(case).ok);
    let mut changed = case.clone();
    changed["inputs"]["expect_entries_seen"] = json!(999);
    let observed = check(&changed);
    assert_eq!(observed.verdict, "ADMIT");
    assert_eq!(observed.refusal_code, "");
    assert!(!observed.ok);

    // A real structural failure takes precedence over the planted postcondition.
    changed["inputs"]["expected_owner_policy"] = json!({});
    let refused = check(&changed);
    assert_eq!(refused.verdict, "REFUSE");
    assert_eq!(refused.refusal_code, "TICKET_PROOF_INVALID");
    assert!(!refused.ok);
}
