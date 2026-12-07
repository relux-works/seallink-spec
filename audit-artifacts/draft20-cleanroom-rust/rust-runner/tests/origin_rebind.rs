//! Positive and negative controls for pinned draft 20 origin transitions.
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

// Draft 20 already contains the name input in the indexed offer transaction.
// Check the published fixture as-is; appending the draft 19 repair would
// double-spend that outpoint.
#[test]
fn promotion_and_temporal_boundaries() {
    let v = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-conformance.json"),
    )
    .unwrap();
    let cases: Value = serde_json::from_slice(&v).unwrap();
    let mut i = release_inputs(
        &cases,
        "d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit",
    );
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
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-conformance.json"),
    )
    .unwrap();
    let cases: Value = serde_json::from_slice(&v).unwrap();
    let mut i = release_inputs(&cases, "d19-dec2c-post-maturity-b2-key-rotation-admit");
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

// The final B_k preimage is necessary after recovery, while initial B_1 is not.
#[test]
fn minimal_backup_requires_only_active_binding() {
    let v = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-conformance.json"),
    )
    .unwrap();
    let cases: Value = serde_json::from_slice(&v).unwrap();
    let mut i = release_inputs(
        &cases,
        "d20-dec8-minimal-backup-active-b2-without-b1-json-admit",
    );
    assert!(i["origin_bundle"].get("name_binding").is_none());
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_WARD"));
    i["origin_bundle"]["recovery_bindings"] = json!([]);
    assert_eq!(
        dispatch("origin_status", &i),
        Err("ORIGIN_STATUS_INCOMPLETE".into())
    );
}

// A selector at the stack-element limit still recognizes signed zero; a
// 521-byte element is not a valid consensus witness element regardless of value.
#[test]
fn cast_to_bool_push_limit() {
    let mut v = vec![0; 520];
    v[519] = 0x80;
    assert_eq!(seallink_cleanroom::ledger::selector(&v), Some(false));
    v[0] = 0x80;
    assert_eq!(seallink_cleanroom::ledger::selector(&v), Some(true));
    v.push(0);
    assert_eq!(seallink_cleanroom::ledger::selector(&v), None);
}

// Controlled, explicitly synthetic positive evidence for the policy checks
// below. ChainViewOpReturn permits the observation (script_pubkey_hex,
// value_sat) without a vout. These repaired inputs never enter suite counts.
fn attest_zero_value_frames(i: &mut Value) {
    for tx in i["chain"]["txs"].as_object_mut().unwrap().values_mut() {
        if let Some(raw) = tx["opreturn_hex"].as_str() {
            if !tx["outputs"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .any(|o| o["script_pubkey_hex"] == raw)
            {
                tx["opreturns"] = json!([{"script_pubkey_hex":raw,"value_sat":0}]);
            }
        }
    }
}

// A valid bare shortcut cannot establish an origin anchor. Once the control
// explicitly supplies zero-value evidence, an authorized end survives a later
// compromise break; the halted slot remains halted under its new slot number.
#[test]
fn spent_spine_and_renumbered_slot_independent_of_content_and_position() {
    let v = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-conformance.json"),
    )
    .unwrap();
    let cases: Value = serde_json::from_slice(&v).unwrap();
    let mut end = release_inputs(
        &cases,
        "d20-dec7-spent-status-seal-end-survives-0x0b-cred-refuse",
    );
    assert_eq!(
        dispatch("origin_status", &end),
        Err("CHAIN_FRAME_INVALID".into())
    );
    attest_zero_value_frames(&mut end);
    assert_eq!(dispatch("origin_status", &end), Err("SUBJECT_ENDED".into()));
    let mut halted = release_inputs(
        &cases,
        "d20-fix06-durable-halted-guardian-survives-0x0f-slot-renumbering-refuse",
    );
    attest_zero_value_frames(&mut halted);
    assert_eq!(dispatch("assent", &halted), Err("GUARDIAN_INACTIVE".into()));
    halted["journal"]
        .as_object_mut()
        .unwrap()
        .remove("closures");
    assert_eq!(dispatch("assent", &halted), Ok("ADMIT"));
}

// Two projections of one zero-value vout agree; the same bytes presented
// under a different vout index do not authenticate the observed output.
#[test]
fn frame_projection_requires_matching_index_and_value() {
    use seallink_cleanroom::ledger::{decode_frame, frame_from_tx};
    let raw = format!("6a05534c4e4b012201{}00", "00".repeat(32));
    let frame = decode_frame(&hex::decode(&raw).unwrap()).unwrap();
    let mut tx = json!({"opreturn_hex":raw});
    assert_eq!(frame_from_tx(&tx), Err("CHAIN_FRAME_INVALID".into()));
    tx["opreturns"] = json!([{"script_pubkey_hex":raw,"value_sat":0,"vout":2}]);
    assert_eq!(frame_from_tx(&tx), Ok(frame.clone()));
    tx["outputs"] = json!({"2":{"script_pubkey_hex":raw,"value_sat":0}});
    assert_eq!(frame_from_tx(&tx), Ok(frame));
    tx["opreturns"][0]["vout"] = json!(3);
    assert_eq!(frame_from_tx(&tx), Err("CHAIN_FRAME_INVALID".into()));
}
