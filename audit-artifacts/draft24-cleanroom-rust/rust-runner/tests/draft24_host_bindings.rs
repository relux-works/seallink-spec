//! Host observations for the corrected draft.24 stop-coin and TEA fixtures.
use seallink_cleanroom::{dispatch, observed};
use serde_json::{json, Value};
use std::{fs::File, io::BufReader, path::Path, sync::LazyLock};

static SUITE: LazyLock<Value> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-conformance.json");
    serde_json::from_reader(BufReader::new(File::open(path).unwrap())).unwrap()
});

fn fixture(id: &str) -> &'static Value {
    SUITE["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()
}

fn assert_abi(case: &Value, inputs: &Value) {
    let mut candidate = case.clone();
    candidate["inputs"] = inputs.clone();
    seallink_cleanroom::wire::schema(
        "schemas/runner-contract.schema.json#/$defs/SecurityCase",
        &candidate,
    )
    .unwrap();
}

fn inputs(case: &Value) -> Value {
    assert_abi(case, &case["inputs"]);
    let mut i = case["inputs"].clone();
    if case["module"] != "core" {
        i["enabled_modules"] = json!(["core", case["module"]]);
    }
    i
}

#[test]
fn stop_coin_opens_and_closes_with_bound_tool_input() {
    let case = fixture("d10-b2-bearer-depth2-stop-coin-spent-refuse");
    let mut i = inputs(case);
    assert_eq!(dispatch("session_lifecycle", &i), Ok("ADMIT"));
    i["steps"][1]
        .as_object_mut()
        .unwrap()
        .remove("raw_input_hex");
    let refusal = observed(dispatch("session_lifecycle", &i));
    assert_eq!(refusal["refusal"], "INVOKE_CONSTRAINT_FAILED");
    assert!(refusal["assertion_error"]
        .as_str()
        .unwrap()
        .contains("unspent-stop-admit"));
}

#[test]
fn executor_anchor_and_inclusion_proof_admit_only_with_host_inputs() {
    let case = fixture("d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit");
    let source = inputs(case);
    assert_eq!(dispatch("invocation", &source), Ok("ADMIT"));
    for missing in ["raw_input_hex", "executed_resource_path"] {
        let mut i = source.clone();
        i.as_object_mut().unwrap().remove(missing);
        assert_abi(case, &i);
        assert_eq!(
            dispatch("invocation", &i),
            Err("INVOKE_CONSTRAINT_FAILED".into())
        );
    }
}
