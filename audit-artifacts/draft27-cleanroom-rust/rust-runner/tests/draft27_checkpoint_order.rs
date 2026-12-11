//! RUNNERS §3.3 specifies checkpoint refusals when several checks would fail.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::path::Path;

#[test]
fn checkpoint_ingress_observation_journal_and_anchor_order() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors/security-conformance-02-logs-contracts-spv.json");
    let suite: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let inputs = |id: &str| {
        suite["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap()["inputs"]
            .clone()
    };
    let refusal = |i: &Value, code: &str| {
        assert_eq!(dispatch("log_checkpoint", i), Err(code.to_owned()));
    };
    let mut invalid = inputs("d20-dec9-log-seq-4096-nonterminal-refuse");
    invalid["chain"]["in_ibd"] = json!(true);
    invalid["journal"] = json!({"journal_id":"55".repeat(32), "store_readable":false});
    refusal(&invalid, "CHAIN_FRAME_INVALID");
    invalid["pinned_network"] = json!("regtest");
    refusal(&invalid, "CHAIN_MISMATCH");
    invalid["checkpoint"]["payload"]["spurious_field"] = json!(1);
    refusal(&invalid, "WIRE_MEMBER");

    let mut valid = inputs("d19-dec1a-log-seq-4096-admit");
    assert_eq!(dispatch("log_checkpoint", &valid), Ok("ADMIT"));
    valid["journal"]["store_readable"] = json!(false);
    refusal(&valid, "JOURNAL_LOST");
    valid["chain"]["in_ibd"] = json!(true);
    refusal(&valid, "CHAIN_UNHEALTHY");

    let mut closed = inputs("d19-dec1a-log-seq-4096-admit");
    let id = closed["checkpoint"]["payload"]["log_id"].as_str().unwrap();
    closed["journal"]["closures"] = json!({format!("log:{id}"):{"cause":"LOG_COMPROMISED"}});
    closed["trusted_epoch_anchor"] = json!({"seq":1});
    refusal(&closed, "LOG_COMPROMISED");
    closed["journal"]["closures"] = json!({});
    refusal(&closed, "CHAIN_FRAME_INVALID");
}
