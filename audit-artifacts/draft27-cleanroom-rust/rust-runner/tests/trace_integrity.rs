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

// The legitimate host input enables settlement; changing those bytes affects admission,
// while another station still detects the issuer revocation independently.
#[test]
fn delegated_trace_binds_raw_tool_input() {
    let suite = "trace-03-delegation-pool-single-use";
    let mut v: Value = serde_json::from_str(include_str!(
        "data/trace-03-delegation-pool-single-use.json"
    ))
    .unwrap();
    let rows = require_rows(suite, &v, 9);
    assert!(rows.iter().all(|r| r.status == "pass"));
    v["child_1_trace"]["raw_input_hex"] = json!("00");
    let rows = require_rows(suite, &v, 9);
    assert_eq!(rows[2].status, "fail");
    assert_eq!(rows[2].actual["refusal"], "INVOKE_CONSTRAINT_FAILED");
    assert_eq!(rows[7].actual["refusal"], "SEAL_SPENT");
    assert_eq!(rows[8].actual["refusal"], "GRANT_CLOSED");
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
            || result.is_ok_and(|r| r.len() == 9 && r.iter().any(|x| x.status != "pass"))
    );
}

#[test]
fn recovery_trace_observes_current_binding_before_comparing_its_three_postconditions() {
    let suite = "trace-02-guardian-succession-assent";
    let original: Value = serde_json::from_str(include_str!(
        "data/trace-02-guardian-succession-assent.json"
    ))
    .unwrap();
    let baseline = require_rows(suite, &original, 8);
    assert!(baseline.iter().all(|r| r.status == "pass"));
    for (index, branch) in [
        (4, "branch_a_timely_0x10_cancel_restores_b1"),
        (6, "branch_b_post_delay_recovery_promotes_b3"),
    ] {
        for (key, changed) in [
            ("expected_active_binding_id", json!("00".repeat(32))),
            (
                "expected_active_recovery_seal",
                json!({"txid":"00".repeat(32),"vout":0}),
            ),
            ("expected_verdict", json!("ADMIT_AUTONOMOUS")),
        ] {
            let mut trace = original.clone();
            trace["name_recovery_positive_traces"][branch][key] = changed;
            let rows = require_rows(suite, &trace, 8);
            for (j, row) in rows.iter().enumerate() {
                assert_eq!(
                    row.status,
                    if j == index { "fail" } else { "pass" },
                    "{branch}/{key}"
                );
                assert_eq!(row.actual["verdict"], baseline[j].actual["verdict"]);
                assert_eq!(row.actual["refusal"], baseline[j].actual["refusal"]);
            }
        }
    }
}

#[test]
fn guardian_trace_uses_the_origin_issuer_pin_and_checks_the_fixture_copy() {
    let suite = "trace-02-guardian-succession-assent";
    let mut trace: Value = serde_json::from_str(include_str!(
        "data/trace-02-guardian-succession-assent.json"
    ))
    .unwrap();
    let baseline = require_rows(suite, &trace, 8);
    trace["trusted_origin_issuer_pins"][0]["registration"]["vout"] = json!(1);
    let rows = require_rows(suite, &trace, 8);
    assert_eq!(rows[0].status, "fail");
    assert!(rows[1..].iter().all(|r| r.status == "pass"));
    for (row, original) in rows.iter().zip(&baseline) {
        assert_eq!(row.actual["verdict"], original.actual["verdict"]);
        assert_eq!(row.actual["refusal"], original.actual["refusal"]);
    }
}
