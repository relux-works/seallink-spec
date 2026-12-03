use seallink_cleanroom::run_suite;
use serde_json::{json, Value};

#[test]
fn offline_mail_trace_detects_independent_corruptions() {
    let suite = "trace-01-mail-offline-revoke";
    let original: Value = serde_json::from_str(include_str!(
        "../../../vectors/trace-01-mail-offline-revoke.json"
    ))
    .unwrap();
    let status = |fixture: &Value| run_suite(suite, fixture).unwrap().remove(0).status;
    assert_eq!(status(&original), "pass");
    for (path, replacement) in [
        (
            "/steps/0/settlement_journal_write/c_after",
            json!("00".repeat(32)),
        ),
        (
            "/steps/0/receipt/object/signatures/sigs/0/sig",
            json!("00".repeat(64)),
        ),
        ("/steps/3/expected_refusal", json!("SEAL_SPENT")),
    ] {
        let mut fixture = original.clone();
        *fixture.pointer_mut(path).unwrap() = replacement;
        assert_eq!(status(&fixture), "fail", "undetected change to {path}");
    }
    let mut fixture = original;
    fixture["steps"][2]["chain_patch"]["node_reachable"] = json!(false);
    assert_eq!(status(&fixture), "fail", "ignored loss of reading node");
}

#[test]
fn delegated_trace_detects_state_and_replay_corruptions() {
    let suite = "trace-03-delegation-pool-single-use";
    let original: Value = serde_json::from_str(include_str!(
        "../../../vectors/trace-03-delegation-pool-single-use.json"
    ))
    .unwrap();
    let status = |fixture: &Value| run_suite(suite, fixture).unwrap().remove(0).status;
    assert_eq!(status(&original), "pass");
    for (path, replacement) in [
        ("/child_1_trace/step_b_crash_in_effect_window/reservation_retained",json!(false)),
        ("/child_1_trace/step_c_confirmed_execute/expected_settled_balances/1/used",json!(2)),
        ("/child_1_trace/step_e_authenticated_replay_same_invocation_id/cached_receipt_content_addr",json!("00".repeat(32))),
        ("/atomic_quota_rollback/expected_journal_writes",json!(1)),
        ("/child_2_issuer_revocation/subsequent_request_refusal",json!("SEAL_SPENT")),
    ] {
        let mut fixture=original.clone();
        *fixture.pointer_mut(path).unwrap()=replacement;
        assert_eq!(status(&fixture),"fail","undetected change to {path}");
    }
}
