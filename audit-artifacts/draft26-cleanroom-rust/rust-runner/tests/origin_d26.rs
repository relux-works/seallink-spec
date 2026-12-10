//! Independent controls at the incoming guardian's two authenticated time boundaries.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::path::Path;

#[test]
fn a_confirmed_batch_assent_still_requires_a_fresh_anchor_time() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors/security-conformance-02-logs-contracts-spv.json");
    let suite: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let case = suite["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "d26-fix10-fork5-valid-0x02-batch-assent-anchor-admit")
        .unwrap();
    let mut input = case["inputs"].clone();
    assert_eq!(dispatch("assent", &input), Ok("ADMIT"));
    let bundle = &input["origin_bundle"];
    let batch = bundle["guardian_assent_anchors"]
        .as_object()
        .unwrap()
        .values()
        .find(|v| v["batch_proof"].is_object())
        .unwrap();
    let txid = batch["txid"].as_str().unwrap().to_owned();
    let digest = &batch["batch_proof"]["leaf_digest"];
    let assent = bundle["guardian_assents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| seallink_cleanroom::primitives::object_id(a) == *digest)
        .unwrap();
    let until = assent["payload"]["expires_at"].as_u64().unwrap();
    // Keep all available time projections coherent while moving the anchor to
    // the last valid second. The caller's own assent expires at the same time.
    let chain = &mut input["chain"];
    let height = chain["txs"][&txid]["confirmed_height"].as_u64().unwrap();
    chain["now"] = json!(until - 1);
    chain["tip_median_time_past"] = json!(until);
    chain["tip_header_time"] = json!(until);
    chain["tip_first_sight"] = json!(until - 1);
    chain["credible_utc_interval"] = json!([until - 1, until]);
    for (block_time, expected) in [
        (until - 1, Ok("ADMIT")),
        (until, Err("GUARDIAN_INACTIVE".into())),
    ] {
        for tx in input["chain"]["txs"].as_object_mut().unwrap().values_mut() {
            if tx["confirmed_height"].as_u64().is_some_and(|h| h >= height) {
                tx["block_time"] = json!(block_time);
            }
        }
        assert_eq!(dispatch("assent", &input), expected);
    }
}
