use seallink_cleanroom::{dispatch, ledger::name_prefix_raw};
use serde_json::{json, Value};
use std::sync::LazyLock;

static SECURITY: LazyLock<Value> = LazyLock::new(|| {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-cases.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
});

fn input(id: &str) -> Value {
    let case = SECURITY["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == id)
        .unwrap();
    let mut input = case["inputs"].clone();
    input["enabled_modules"] = json!(["core", "artifact-notarization"]);
    input
}

#[test]
fn name_prefix_requires_a_separator_and_accepts_each_nop_run() {
    let args = [0x53, 1, b'n', 0];
    for count in 0..=3 {
        let mut script = args.to_vec();
        script.extend(std::iter::repeat_n(0x61, count));
        script.extend_from_slice(&[0, 20]);
        script.extend_from_slice(&[1; 20]);
        let parsed = name_prefix_raw(&script);
        if count == 0 {
            assert!(parsed.is_err());
        } else {
            let name = parsed.unwrap();
            assert_eq!(name["name"], "n");
            assert_eq!(
                name["trailing_script_pubkey"],
                hex::encode(&script[4 + count..])
            );
        }
    }
}

#[test]
fn duly_signed_rotation_resets_tip_without_latching_custody_break() {
    let mut args = input("d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit");
    assert_eq!(dispatch("tier2_name_history", &args), Ok("ADMIT"));
    args["page"]["next_cursor"]["tip_value_validated"] = true.into();
    assert_eq!(
        dispatch("tier2_name_history", &args),
        Err("TICKET_PROOF_INVALID".into())
    );
    args["page"]["next_cursor"]["tip_value_validated"] = false.into();
    args["page"]["next_cursor"]["custody_broken"] = true.into();
    assert_eq!(
        dispatch("tier2_name_history", &args),
        Err("TICKET_PROOF_INVALID".into())
    );
}

#[test]
fn later_clean_writer_does_not_clear_custody_break() {
    let mut args = input("d23-fix07a-t2-page2-propagates-custody-broken-refuse");
    args["require_writer"] = true.into();
    assert_eq!(
        dispatch("tier2_name_history", &args),
        Err("NAME_WRITER_UNVERIFIED".into())
    );
    args["require_custody_chain"] = false.into();
    assert_eq!(dispatch("tier2_name_history", &args), Ok("ADMIT"));
}

#[test]
fn durable_log_freeze_uses_root_checkpoint_height_inclusively() {
    let mut args = input("d23-fix07b-durable-log-seal-min-root-height-below-admit");
    assert_eq!(args["checkpoint"]["payload"]["seq"], 1);
    let txid = args["checkpoint_txid"].as_str().unwrap();
    let root = args["chain"]["txs"][txid]["confirmed_height"]
        .as_u64()
        .unwrap();
    let key = args["journal"]["closures"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    for (floor, expected) in [
        (root - 1, Err("CRED_ISSUER_CLOSED".into())),
        (root, Err("CRED_ISSUER_CLOSED".into())),
        (root + 1, Ok("ADMIT")),
    ] {
        args["journal"]["closures"][&key]["subject"]["min_log_root_height"] = floor.into();
        assert_eq!(dispatch("log_checkpoint", &args), expected);
    }
}

#[test]
fn backdate_below_registration_is_inert_only_after_broken_custody() {
    let fixture = input("d23-fix07b-post-theft-0x0b-cred-after-hseg-active-refuse");
    let issuer = &fixture["credential"]["payload"]["issuer"];
    let name = issuer["name"].as_str().unwrap();
    let mut args = json!({
        "chain": fixture["chain"],
        "name": name,
        "expected_registration": issuer["registration"],
        "at_height": fixture["chain"]["names"][name]["updates"][1]["confirmed_height"],
    });
    let history = args["chain"]["names"][name]["updates"]
        .as_array_mut()
        .unwrap();
    let frame = &mut history
        .iter_mut()
        .find(|u| u["opreturn_hex"].is_string())
        .unwrap()["opreturn_hex"];
    let mut bytes = hex::decode(frame.as_str().unwrap()).unwrap();
    // 0x0b data starts at byte 8. The eight-byte LE h_c follows 1 + 32 bytes.
    bytes[41..49].fill(0);
    *frame = hex::encode(bytes).into();
    assert_eq!(dispatch("name_resolve", &args), Ok("ADMIT"));
    let previous = &mut args["chain"]["names"][name]["updates"][2]["prev_input"];
    previous["sighash_bytes"] = json!([1]);
    // Malformed later frames cannot invalidate an earlier historical query.
    assert_eq!(dispatch("name_resolve", &args), Ok("ADMIT"));
    args["at_height"] = args["chain"]["names"][name]["updates"][4]["confirmed_height"].clone();
    assert_eq!(
        dispatch("name_resolve", &args),
        Err("CHAIN_FRAME_INVALID".into())
    );
}
