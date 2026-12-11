use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::{fs, path::Path};

fn inputs(shard: &str, id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors")
        .join(shard);
    let suite: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    suite["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["inputs"]
        .clone()
}

#[test]
fn multi_step_checkpoint_accepts_observed_postconditions() {
    let mut i = inputs(
        "security-conformance-03-grants-sessions-modules.json",
        "d17-dec1-0x14-3step-parent-swap-rbf-admit",
    );
    i["steps"][0]["expect_peaks_len"] = json!(1);
    i["steps"][0]["expect_cumulative_entries_count"] = json!(1);
    assert_eq!(dispatch("multi_step_journal", &i), Ok("ADMIT"));
    i["steps"][0]["expect_cumulative_entries_count"] = json!(2);
    assert!(dispatch("multi_step_journal", &i).is_err());
}

#[test]
fn wire_runner_applies_settlement_before_returning() {
    let mut i = json!({
        "journal_id": "07".repeat(32), "kind":"settlement",
        "body": { "grant_id":"01".repeat(32), "invocation_id":"02".repeat(32),
            "outcome":"uncertain", "receipt_sha256":"03".repeat(32), "recorded_at":100,
            "settlements":[] }
    });
    assert_eq!(
        dispatch("journal_entry_wire", &i),
        Err("JOURNAL_LOST".to_owned())
    );
    i["body"]["receipt_sha256"] = json!("invalid");
    assert_eq!(
        dispatch("journal_entry_wire", &i),
        Err("WIRE_MEMBER".to_owned())
    );
}
