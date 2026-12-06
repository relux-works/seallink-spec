//! Exercise the two draft.23 fixtures whose successful agent/tool step requires
//! host input bytes the published vector omits. Supply host observations only
//! in private copies so the canonical run always evaluates the published input.
use seallink_cleanroom::{
    dispatch, observed,
    primitives::{object_id, sha},
};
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
    let refusal = observed(dispatch("session_lifecycle", &i));
    assert_eq!(refusal["refusal"], "INVOKE_CONSTRAINT_FAILED");
    assert!(refusal["assertion_error"]
        .as_str()
        .unwrap()
        .contains("unspent-stop-admit"));

    // Bearer-use arguments are unsigned. SHA256(empty) accurately describes
    // an empty input supplied to the host.
    let unspent = &mut i["steps"][1];
    unspent["raw_input_hex"] = json!("");
    unspent["arguments"]["input_sha256"] = json!(hex::encode(sha(b"")));
    assert_abi(case, &i);
    assert_eq!(dispatch("session_lifecycle", &i), Ok("ADMIT"));
    i["steps"][1]["raw_input_hex"] = json!("01");
    assert_eq!(
        observed(dispatch("session_lifecycle", &i))["refusal"],
        "INVOKE_CONSTRAINT_FAILED"
    );
}

#[test]
fn executor_anchor_does_not_substitute_for_tool_input_or_path() {
    let case = fixture("d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit");
    let mut source = inputs(case);
    // The Rust checkpoint walk requires its trusted boundary on both the head
    // and the presented historical checkpoint. Use an anchor both can reach.
    assert_eq!(
        dispatch("invocation", &source),
        Err("CHAIN_FRAME_INVALID".into())
    );
    let log = &source["bundle"]["notary_log_ctx"];
    let mut state = log["checkpoint"]["payload"].clone();
    state.as_object_mut().unwrap().remove("prev_log_outpoint");
    let txid = log["checkpoint_txid"].clone();
    let anchor = &mut source["executor_cfg"]["trusted_epoch_anchor"];
    anchor["seq"] = state["seq"].clone();
    anchor["checkpoint_txid"] = txid;
    anchor["checkpoint_state_id"] = json!(object_id(&state));
    let bytes = br#"{"cmd":"pytest","args":["-q"]}"#;
    let args = &source["invocation"]["payload"]["arguments"];
    assert_eq!(hex::encode(sha(bytes)), args["input_sha256"]);
    for (supply_bytes, supply_path) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let mut i = source.clone();
        if supply_bytes {
            i["raw_input_hex"] = json!(hex::encode(bytes));
        }
        if supply_path {
            i["executed_resource_path"] = json!("/workspace/tests");
        }
        assert_abi(case, &i);
        let result = dispatch("invocation", &i);
        if supply_bytes && supply_path {
            assert_eq!(result, Ok("ADMIT"));
        } else {
            assert_eq!(result, Err("INVOKE_CONSTRAINT_FAILED".into()));
        }
    }
}
