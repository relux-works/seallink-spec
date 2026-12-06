use seallink_cleanroom::ledger::{frame_from_tx, name_prefix, name_prefix_raw};
use serde_json::json;

// Observe all four push length encodings, including opaque names and values.
// None of these nonstandard writes qualifies as an authored SealLink output.
#[test]
fn raw_pushes_preserve_binary_arguments_and_tail() {
    for name in [
        vec![1, 255],
        vec![76, 1, 255],
        vec![77, 1, 0, 255],
        vec![78, 1, 0, 0, 0, 255],
    ] {
        let mut b = vec![0x53];
        b.extend(name);
        b.extend([1, 0xfe, 0x61, 0x75, 0x6d, 0x76]);
        let raw = name_prefix_raw(&b).unwrap();
        assert_eq!(raw["name_hex"], "ff");
        assert_eq!(raw["value_hex"], "fe");
        assert_eq!(raw["trailing_script_pubkey"], "76");
        assert!(raw.get("value").is_none());
        assert_eq!(name_prefix(&b).unwrap_err(), "CHAIN_SCRIPT_UNSUPPORTED");
    }
}

// Consensus programs with no complete name grammar are not name outputs.
#[test]
fn rejects_truncated_prefixes_and_observes_empty_tail() {
    for s in ["51024e73", "512102", "534e01000000", "530101000151"] {
        assert!(name_prefix_raw(&hex::decode(s).unwrap()).is_err());
    }
    let empty_tail = hex::decode("530101006d75").unwrap();
    assert_eq!(
        name_prefix_raw(&empty_tail).unwrap()["trailing_script_pubkey"],
        ""
    );
}

// A frame projection cannot conjure a missing positional output. The same
// frame and value at a real indexed vout is sufficient for extraction.
#[test]
fn anchor_requires_indexed_zero_value() {
    let frame = format!("6a05534c4e4b012201{}00", "00".repeat(32));
    let out = json!({"value_sat":0,"script_pubkey_hex":frame});
    let tx = json!({"outputs":{"3":out.clone()},"opreturns":[{"vout":3,"value_sat":0,"script_pubkey_hex":frame}]});
    assert_eq!(frame_from_tx(&tx).unwrap()["action"], "0x01");
    let mut missing = tx.clone();
    missing["outputs"] = json!({});
    assert_eq!(frame_from_tx(&missing).unwrap_err(), "CHAIN_FRAME_INVALID");
    let mut nonzero = tx.clone();
    nonzero["outputs"]["3"]["value_sat"] = json!(1);
    assert_eq!(frame_from_tx(&nonzero).unwrap_err(), "CHAIN_FRAME_INVALID");
}

// A terminal header-only page uses the caller's validated carry; its presenter
// cannot rehabilitate an invalid writer tip. The sibling control starts from a
// verifier-supplied validated carry with the same outpoint and header chain.
#[test]
fn empty_terminal_page_honors_validation_carry() {
    use serde_json::Value;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/security-conformance.json");
    let vectors: Value = serde_json::from_reader(std::fs::File::open(path).unwrap()).unwrap();
    let v = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == "d21-fix09-t2-empty-tail-unvalidated-tip-refuse")
        .unwrap();
    let mut i = v["inputs"].clone();
    i["enabled_modules"] = json!(["core", "artifact-notarization"]);
    assert_eq!(
        seallink_cleanroom::dispatch("tier2_name_history", &i),
        Err("TICKET_PROOF_INVALID".into())
    );
    i["expected_cursor"]["tip_value_validated"] = json!(true);
    assert_eq!(
        seallink_cleanroom::dispatch("tier2_name_history", &i),
        Ok("ADMIT")
    );
}

// An exactly 4 MiB page reaches member validation; one extra byte is rejected
// at the wire-size gate before its deliberately missing required members.
#[test]
fn tier2_page_wire_ceiling_inclusive() {
    let mut args = json!({"enabled_modules":["core","artifact-notarization"],"page":{"type":"seallink-tier2-name-history/1","x":""}});
    let overhead = seallink_cleanroom::primitives::jcs(&args["page"]).len();
    args["page"]["x"] = json!("a".repeat(4 * 1024 * 1024 - overhead));
    assert_eq!(
        seallink_cleanroom::dispatch("tier2_name_history", &args),
        Err("WIRE_MEMBER".into())
    );
    args["page"]["x"] = json!("a".repeat(4 * 1024 * 1024 - overhead + 1));
    assert_eq!(
        seallink_cleanroom::dispatch("tier2_name_history", &args),
        Err("WIRE_SIZE".into())
    );
}

#[test]
fn empty_name_tail_is_observable_and_push_minimality_is_independent_of_cleanup() {
    for (script, minimal) in [("530101006d75", true), ("534c0101006175", false)] {
        let raw = name_prefix_raw(&hex::decode(script).unwrap()).unwrap();
        assert_eq!(raw["trailing_script_pubkey"], "");
        assert_eq!(raw["minimal_pushes"], minimal);
        assert_eq!(raw["standard"], false);
    }
}
