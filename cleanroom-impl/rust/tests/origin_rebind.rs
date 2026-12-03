//! Cross-check the published positive fixture with its two ChainView projections
//! reconciled. All modifications are in memory. The release fixture stays intact.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::path::Path;

fn release_inputs(cases: &Value, id: &str) -> Value {
    cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["inputs"]
        .clone()
}

fn consistent_offer(i: &mut Value) {
    let binding = &i["origin_bundle"]["voluntary_rebind_bindings"][0];
    let consent = &binding["consent_outpoint"];
    let offer_id = consent["txid"].as_str().unwrap().to_owned();
    let b2 = binding["name"].as_str().unwrap();
    let ops = i["chain"]["names"][b2]["updates"].as_array().unwrap();
    let offer = ops.iter().find(|u| u["txid"] == offer_id).unwrap().clone();
    let prev = ops
        .iter()
        .find(|u| u["txid"] == offer["prev_input"]["txid"])
        .unwrap()
        .clone();
    let t = &mut i["chain"]["txs"][&offer_id];
    let signature = t["inputs"][0]["witness"][0].clone();
    t["inputs"].as_array_mut().unwrap().push(json!({
        "prev_txid":prev["txid"], "prev_vout":prev["vout"],
        "prevout_script_pubkey_hex":prev["output_script_hex"], "script_sig_hex":"",
        "witness":[signature,prev["owner_policy"]["pk"]]
    }));
    t["outputs"][offer["vout"].to_string()] =
        json!({"script_pubkey_hex":offer["output_script_hex"]});
}

#[test]
fn promotion_and_temporal_boundaries() {
    let v = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/security-conformance.json"),
    )
    .unwrap();
    let cases: Value = serde_json::from_slice(&v).unwrap();
    let mut i = release_inputs(
        &cases,
        "d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit",
    );
    assert_eq!(
        dispatch("origin_status", &i),
        Err("ORIGIN_STATUS_INCOMPLETE".into())
    );
    consistent_offer(&mut i);
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));
    let after = i.clone();
    i["at_height"] = json!(749743);
    assert_eq!(
        dispatch("origin_status", &i),
        Err("RECOVERY_FORBIDDEN".into())
    );
    i = after;
    i["origin_bundle"]["voluntary_rebind_bindings"] = json!([]);
    assert_eq!(
        dispatch("origin_status", &i),
        Err("ORIGIN_STATUS_INCOMPLETE".into())
    );
}

#[test]
fn post_maturity_cold_rotation_keeps_binding() {
    let v = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/security-conformance.json"),
    )
    .unwrap();
    let cases: Value = serde_json::from_slice(&v).unwrap();
    let mut i = release_inputs(&cases, "d19-dec2c-post-maturity-b2-key-rotation-admit");
    consistent_offer(&mut i);
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));
    i["name"] = i["expect_active_name"].clone();
    let expected = i["chain"]["names"][i["name"].as_str().unwrap()]["updates"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["owner_policy"]
        .clone();
    let resolved = seallink_cleanroom::origin::resolve_party(&i).unwrap();
    assert_eq!(resolved.origin_capacity, Some("autonomous"));
    assert_eq!(resolved.owner_policy, expected);
}
