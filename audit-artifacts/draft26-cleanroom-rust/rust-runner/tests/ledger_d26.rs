use seallink_cleanroom::{dispatch, ledger::delegation::budget};
use serde_json::{json, Value};
use std::fs::File;
use std::io::BufReader;

fn cap(max: u64) -> Value {
    json!({
        "action":"mail/read","target":"mailbox:id/alice:inbox",
        "quotas":[{"kind":"seallink/count","resource":"calls","unit":"calls","window":"term","max":max.to_string()}]
    })
}

#[test]
fn aggregated_class_is_indivisible_even_with_two_matching_parents() {
    let parents = [cap(10), cap(10)];
    let group = json!({"ranges":[{"count":1}],"template":{"capabilities":[cap(6)]}});
    let mut delegate = json!({"groups":[group,group],"pools":cap(12)["quotas"]});
    assert_eq!(
        budget(&delegate, &parents).unwrap_err(),
        "GRANT_CHILD_WIDER"
    );
    // A second parent with enough room for the *whole* class can accept it.
    assert!(budget(&delegate, &[cap(10), cap(12)]).is_ok());
    delegate["pools"][0]["max"] = json!("13");
    assert_eq!(
        budget(&delegate, &[cap(10), cap(12)]).unwrap_err(),
        "GRANT_CHILD_WIDER"
    );
}

#[test]
fn introduced_axis_is_unbounded_only_when_a_template_consumes_it() {
    let group = json!({"ranges":[{"count":2}],"template":{"capabilities":[cap(1)]}});
    let mut delegate = json!({"groups":[group],"pools":cap(2)["quotas"]});
    let mut parent = cap(1);
    parent.as_object_mut().unwrap().remove("quotas");
    assert!(budget(&delegate, &[parent.clone()]).is_ok());
    delegate["pools"][0]["window"] = json!("seconds:5");
    assert_eq!(
        budget(&delegate, &[parent]).unwrap_err(),
        "GRANT_CHILD_WIDER"
    );
}

#[test]
fn spent_continuation_leaves_original_recovery_open_through_maturity() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../vectors/security-conformance-01-wire-identity-origin.json"
    );
    let suite: Value = serde_json::from_reader(BufReader::new(File::open(path).unwrap())).unwrap();
    let case = suite["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == "d17-b03-concurrent-0x0c-while-pending-burns-recovery")
        .unwrap();
    let mut input = case["inputs"].clone();
    let first_target = input["origin_bundle"]["recovery_bindings"][0]["name"].clone();
    input["expect_active_name"] = first_target;
    input["expect_recovery_outcome"] = json!("promoted");
    assert_eq!(dispatch("origin_status", &input).unwrap(), "ADMIT_WARD");
    // The continuation spend at 749650 does not reopen the old binding even one
    // block before the first recovery's 749600 + 144 maturity.
    input["at_height"] = json!(749743);
    assert_eq!(
        dispatch("origin_status", &input).unwrap_err(),
        "RECOVERY_FORBIDDEN"
    );
}

#[test]
fn every_materialized_confirmed_record_needs_an_active_block() {
    use seallink_cleanroom::ledger::confirmed_records;
    let first = "12".repeat(32);
    let second = "34".repeat(32);
    let id = "56".repeat(32);
    let mut chain = json!({
        "tip_height": 2, "tip_hash": second, "tip_median_time_past":15, "now":20,
        "blocks": {first.clone(): 1, second.clone(): 2}, "block_times":{"1":12},
        "txs": {id.clone():{"confirmed_height":1,"block_hash":first,"block_time":12}}
    });
    let tx = &mut chain["txs"][&id];
    tx["block_hash"] = json!("ff".repeat(32));
    assert_eq!(
        confirmed_records(&chain).unwrap_err(),
        "CHAIN_OBSERVATION_VOID"
    );
    chain["txs"][&id]["block_hash"] = json!(first);
    assert!(confirmed_records(&chain).is_ok());
    chain["names"] = json!({"id/actor":{"updates":[{"txid":id,"confirmed_height":1,"block_hash":first,"block_time":13}]}});
    assert_eq!(
        confirmed_records(&chain).unwrap_err(),
        "CHAIN_OBSERVATION_VOID"
    );
}
