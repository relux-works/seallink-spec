use seallink_cleanroom::{dispatch, run_suite, MAIN_GENESIS};
use serde_json::{json, Value};

#[test]
fn planted_expected_verdict_does_not_drive_dispatch() {
    let mut suite = json!({"cases":[{"id":"probe","module":"core","runner":"opreturn_decode","inputs":{"script_hex":"6a05534c4e4b0600"},"expected_refusal":"CHAIN_FRAME_INVALID"}]});
    let original = run_suite("refusal-coverage-matrix", &suite).unwrap();
    assert_eq!(original[0].status, "pass");
    suite["cases"][0]["expected_refusal"] = json!("JOURNAL_LOST");
    let changed = run_suite("refusal-coverage-matrix", &suite).unwrap();
    assert_eq!(changed[0].actual, original[0].actual);
    assert_eq!(changed[0].status, "fail");
}

#[test]
fn planted_noncharacter_changes_the_computed_wire_result() {
    assert_eq!(
        seallink_cleanroom::wire::parse_jcs(br#"{"s":"a"}"#).unwrap(),
        json!({"s":"a"})
    );
    assert_eq!(
        seallink_cleanroom::wire::parse_jcs("{\"s\":\"\u{10ffff}\"}".as_bytes()).unwrap_err(),
        "WIRE_STRING"
    );
}

#[test]
fn planted_direct_golden_corruption_reaches_the_scoreboard() {
    let mut suite: Value = serde_json::from_str(include_str!(
        "../../../vectors/ledger-scripts-and-opreturn.json"
    ))
    .unwrap();
    let rows = run_suite("ledger-scripts-and-opreturn", &suite).unwrap();
    assert!(rows.iter().all(|r| r.status == "pass"));
    suite["bip68_csv_golden"][0]["witness_script_hex"] = json!("00");
    let changed = run_suite("ledger-scripts-and-opreturn", &suite).unwrap();
    assert!(changed.iter().any(|r| r.status == "fail"));
}

#[test]
fn future_active_block_and_duplicate_height_are_rejected() {
    let vector = json!({"blocks":{"0101010101010101010101010101010101010101010101010101010101010101":1},"tip_height":1});
    seallink_cleanroom::ledger::physical(&vector).unwrap();
    for height in [1, 2] {
        let mut changed = vector.clone();
        changed["blocks"][MAIN_GENESIS] = json!(height);
        assert!(seallink_cleanroom::ledger::physical(&changed).is_err());
    }
}
#[test]
fn missing_runner_never_counts_as_a_protocol_refusal() {
    assert!(dispatch("unregistered-control", &json!({}))
        .unwrap_err()
        .starts_with("UNIMPLEMENTED"));
}
