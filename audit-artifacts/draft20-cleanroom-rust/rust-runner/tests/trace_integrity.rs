use seallink_cleanroom::{run_suite, Row};
use serde_json::{json, Value};

fn require_rows(suite: &str, v: &Value, n: usize) -> Vec<Row> {
    let rows = run_suite(suite, v).unwrap();
    assert_eq!(rows.len(), n);
    for (i, r) in rows.iter().enumerate() {
        assert_eq!(r.id, format!("{}#step-{}", &suite[..8], i + 1));
    }
    rows
}

// A corrupted assertion changes the score of its operation without changing the verifier decision;
// a change to the chain alters the actual decision at the point it is consumed.
#[test]
fn mail_observes_state_and_checks_receipts_and_settlements() {
    let suite = "trace-01-mail-offline-revoke";
    let original: Value =
        serde_json::from_str(include_str!("data/trace-01-mail-offline-revoke.json")).unwrap();
    let baseline = require_rows(suite, &original, 4);
    assert!(baseline.iter().all(|r| r.status == "pass"), "{baseline:?}");
    for (idx, path, replacement) in [
        (
            0,
            "/steps/0/settlement_journal_write/c_after",
            json!("00".repeat(32)),
        ),
        (
            0,
            "/steps/0/receipt/object/signatures/sigs/0/sig",
            json!("00".repeat(64)),
        ),
        (3, "/steps/3/expected_refusal", json!("SEAL_SPENT")),
    ] {
        let mut v = original.clone();
        *v.pointer_mut(path).unwrap() = replacement;
        let altered = require_rows(suite, &v, 4);
        assert_eq!(altered[idx].status, "fail", "{path}");
        assert_eq!(
            altered[idx].actual["verdict"],
            baseline[idx].actual["verdict"]
        );
        assert_eq!(
            altered[idx].actual["refusal"],
            baseline[idx].actual["refusal"]
        );
    }
    let mut v = original;
    v["steps"][2]["chain_patch"]["node_reachable"] = json!(false);
    let r = require_rows(suite, &v, 4);
    assert_ne!(r[2].actual["refusal"], baseline[2].actual["refusal"]);
    assert_eq!(r[2].status, "fail");
}

// Missing host bytes in the original fixture cannot produce a reservation or cached success.
// The unrelated issuer revocation must still run against its own journal.
#[test]
fn delegated_trace_preserves_actual_journal_after_missing_payload() {
    let suite = "trace-03-delegation-pool-single-use";
    let v: Value = serde_json::from_str(include_str!(
        "data/trace-03-delegation-pool-single-use.json"
    ))
    .unwrap();
    let rows = require_rows(suite, &v, 12);
    assert_eq!(rows[0].status, "pass");
    assert_eq!(rows[5].actual["refusal"], "INVOKE_CONSTRAINT_FAILED");
    assert_eq!(rows[5].status, "fail");
    assert_eq!(rows[7].status, "fail");
    assert_eq!(rows[10].actual["refusal"], "SEAL_SPENT");
    assert_eq!(rows[11].actual["refusal"], "GRANT_CLOSED");
    assert_eq!(rows[11].status, "pass");
    let mut altered = v;
    altered["child_2_issuer_revocation"]["subsequent_request_refusal"] = json!("SEAL_SPENT");
    let last = require_rows(suite, &altered, 12).pop().unwrap();
    assert_eq!(last.status, "fail");
    assert_eq!(last.actual["refusal"], "GRANT_CLOSED");
}

// An interrupted delegation after earlier successes must never score a shortened trace as passing.
#[test]
fn broken_replay_input_cannot_shorten_a_trace_silently() {
    let mut v: Value = serde_json::from_str(include_str!(
        "data/trace-03-delegation-pool-single-use.json"
    ))
    .unwrap();
    v["station_a_journal_id"] = serde_json::json!("invalid");
    let result = seallink_cleanroom::run_suite("trace-03-delegation-pool-single-use", &v);
    assert!(
        matches!(result, Err(_))
            || result.is_ok_and(|r| r.len() == 12 && r.iter().any(|x| x.status != "pass"))
    );
}
