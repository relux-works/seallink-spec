//! Exercise the same head and historical proof under independent changes to its evidence.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};

fn inputs(id: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors/security-conformance.json");
    let marker = format!(r#""id":"{id}""#);
    let file = std::fs::File::open(path).unwrap();
    let line = BufReader::new(file)
        .lines()
        .map(Result::unwrap)
        .find(|line| line.contains(&marker))
        .unwrap();
    let case: Value = serde_json::from_str(line.trim().trim_end_matches(',')).unwrap();
    case["inputs"].clone()
}

#[test]
fn head_and_item_proofs_bind_distinct_checkpoints() {
    let i = inputs("d24-fix02-credential-tea-historical-cp1-admit");
    assert_eq!(dispatch("credential", &i), Ok("ADMIT"));
    for field in [
        "head_inclusion_proof",
        "head_consistency_proof",
        "checkpoints_proof",
    ] {
        let mut altered = i.clone();
        altered["log_ctx"][field]["hashes"][0] = json!("42".repeat(32));
        assert_eq!(
            dispatch("credential", &altered),
            Err("CHAIN_FRAME_INVALID".into()),
            "{field}"
        );
    }
    let mut direct = i.clone();
    direct["checkpoint"] = i["log_ctx"]["checkpoint"].clone();
    direct["checkpoint_txid"] = i["log_ctx"]["checkpoint_txid"].clone();
    assert_eq!(
        dispatch("log_checkpoint", &direct),
        Err("CHAIN_FRAME_INVALID".into())
    );
}

#[test]
fn persisted_handover_preserves_the_height_of_the_root_checkpoint() {
    let mut i = inputs("d19-mc5-fraud-target-sid-journal-head-admit");
    assert_eq!(dispatch("log_fraud", &i), Err("CHAIN_FRAME_INVALID".into()));
    let entries = i["journal"]["initial_entries"].as_array_mut().unwrap();
    let root_height = entries[0]["body"]["confirmed_height"].clone();
    assert_eq!(entries[0]["body"]["log_root_height"], root_height);
    assert_ne!(entries[1]["body"]["log_root_height"], root_height);
    entries[1]["body"]["log_root_height"] = root_height;
    assert_eq!(dispatch("log_fraud", &i), Ok("ADMIT"));
}

#[test]
fn release_policy_rejects_dotted_floor_and_within_entry_duplicate_prefixes() {
    let mut clean = inputs("d24-fix02-gatekeeper-tea-admit");
    clean["enabled_modules"] = json!(["core", "artifact-notarization"]);
    assert_eq!(dispatch("artifact_ticket", &clean), Ok("ADMIT"));
    for segment in [".", ".."] {
        let mut dotted = clean.clone();
        dotted["policy"]["release_floor"][format!("other/{segment}/util")] = json!(1);
        assert_eq!(
            dispatch("artifact_ticket", &dotted),
            Err("ARTIFACT_POLICY_DENIED".into())
        );
    }
    let mut duplicate = clean;
    let prefixes = duplicate["policy"]["trusted_release_issuers"][0]["allowed_product_prefixes"]
        .as_array_mut()
        .unwrap();
    prefixes.push(prefixes[0].clone());
    assert_eq!(
        dispatch("artifact_ticket", &duplicate),
        Err("ARTIFACT_POLICY_DENIED".into())
    );
}

#[test]
fn fraud_predecessor_matches_the_authenticated_same_sequence_head() {
    let mut input = inputs("d19-mc5-fraud-authcp-exf-eq-seq-admit");
    assert_eq!(dispatch("log_fraud", &input), Err("LOG_COMPROMISED".into()));

    // Both arms still authenticate a sequence-2 predecessor. The published
    // seed combines the physical CP1 and its state ID with max_seq = 2.
    let fraud = &input["fraud"];
    let cp = &fraud["cp_prev"];
    let p = &cp["payload"];
    let log_id = p["log_id"].as_str().unwrap().to_owned();
    let txid = &fraud["cp_prev_txid"];
    let tx = &input["chain"]["txs"][txid.as_str().unwrap()];
    let mut state = p.clone();
    state.as_object_mut().unwrap().remove("prev_log_outpoint");
    let mut head = input["journal"]["log_heads"][&log_id].clone();
    assert_eq!(head["max_seq"], p["seq"]);
    assert_eq!(head["checkpoint_txid"], p["prev_log_outpoint"]["txid"]);
    head["checkpoint_txid"] = txid.clone();
    head["next_log_outpoint"]["txid"] = txid.clone();
    head["confirmed_height"] = tx["confirmed_height"].clone();
    head["block_hash"] = tx["block_hash"].clone();
    head["checkpoint_id"] = json!(seallink_cleanroom::primitives::object_id(cp));
    head["checkpoint_object_id"] = json!(seallink_cleanroom::primitives::object_id(p));
    head["checkpoint_state_id"] = json!(seallink_cleanroom::primitives::object_id(&state));
    input["journal"]["log_heads"][&log_id] = head;
    assert_eq!(dispatch("log_fraud", &input), Ok("ADMIT"));
}
