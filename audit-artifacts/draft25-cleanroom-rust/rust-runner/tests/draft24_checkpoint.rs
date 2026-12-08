//! Exercise the same head and historical proof under independent changes to its evidence.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};

fn inputs(id: &str) -> Value {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-cases.json");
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
    assert_eq!(dispatch("log_fraud", &i), Ok("ADMIT"));
    let entries = i["journal"]["initial_entries"].as_array_mut().unwrap();
    assert_eq!(
        entries[0]["body"]["log_root_height"],
        entries[0]["body"]["confirmed_height"]
    );
    assert_eq!(
        entries[1]["body"]["log_root_height"],
        entries[0]["body"]["log_root_height"]
    );
    entries[1]["body"]["log_root_height"] = entries[1]["body"]["confirmed_height"].clone();
    assert_eq!(dispatch("log_fraud", &i), Err("CHAIN_FRAME_INVALID".into()));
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
    assert_eq!(dispatch("log_fraud", &input), Ok("ADMIT"));
    let lid = input["fraud"]["cp_prev"]["payload"]["log_id"]
        .as_str()
        .unwrap()
        .to_owned();
    input["journal"]["log_heads"][&lid]["checkpoint_state_id"] = json!("42".repeat(32));
    assert_eq!(dispatch("log_fraud", &input), Err("LOG_COMPROMISED".into()));
}

#[test]
fn upgraded_anchor_and_orphaned_history_bind_independently() {
    // This release vector only carries the persisted seq-2 proofs. Upgrade local
    // policy to the active seq-3 checkpoint and supply separate evidence for it.
    let mut i = inputs("d21-fix02-log-reorg-jump-with-reorg-consistency-proof-admit");
    let p = &i["checkpoint"]["payload"];
    let lid = p["log_id"].as_str().unwrap().to_owned();
    let old = &i["journal"]["log_heads"][&lid];
    let cp2 = &i["reorg_prev_checkpoint"]["payload"];
    let hashes = &i["reorg_prev_consistency_proof"]["hashes"];
    let mut pair = hex::decode(cp2["checkpoints_root"].as_str().unwrap()).unwrap();
    pair.extend(hex::decode(hashes[0].as_str().unwrap()).unwrap());
    let root3 = hex::encode(seallink_cleanroom::primitives::tagged(
        "seallink-log-ckpt-node/1",
        &pair,
    ));
    let leaf3 = hashes[1].clone();
    i["trusted_epoch_anchor"] = json!({
        "log_id":lid, "root_log_id":lid, "seq":3, "terminal":false,
        "issuer_name":p["issuer"]["name"], "issuer_registration":p["issuer"]["registration"],
        "genesis_seal_outpoint":p["genesis_seal_outpoint"], "checkpoint_state_id":p["prev_checkpoint_id"],
        "checkpoint_txid":p["prev_log_outpoint"]["txid"], "denials_root":cp2["denials_root"],
        "checkpoints_root":root3, "log_root_height":old["log_root_height"], "next_log_vout":1,
        "next_log_policy":cp2["next_log_policy"]
    });
    i["head_inclusion_proof"] = json!({"leaf_index":2,"tree_size":3,"hashes":[root3]});
    i["head_consistency_proof"] = json!({"first":2,"second":3,"hashes":[leaf3]});
    assert_eq!(dispatch("log_checkpoint", &i), Ok("ADMIT"));

    let mut bad_proof = i.clone();
    bad_proof["head_consistency_proof"] = bad_proof["reorg_prev_consistency_proof"].clone();
    assert_eq!(
        dispatch("log_checkpoint", &bad_proof),
        Err("CHAIN_FRAME_INVALID".into())
    );

    i["journal"]["log_heads"][lid]["checkpoint_state_id"] = json!("42".repeat(32));
    assert_eq!(
        dispatch("log_checkpoint", &i),
        Err("LOG_COMPROMISED".into())
    );
}
