use seallink_cleanroom::wire::schema;
use serde_json::{json, Value};

fn valid(definition: &str, value: &Value) -> bool {
    schema(
        &format!("schemas/runner-contract.schema.json#/$defs/{definition}"),
        value,
    )
    .is_ok()
}

#[test]
fn seed_shorthand_body_and_full_entry_are_closed() {
    let h = "a3".repeat(32);
    let body = json!({"block_hash":h,"block_height":1,"header_time":0});
    let mut seed = json!({"journal_id":h,"initial_entries":[{"kind":"boundary","body":body}]});
    assert!(valid("JournalSeed", &seed));
    seed["initial_entries"][0]["body"]["spare"] = json!(false);
    assert!(!valid("JournalSeed", &seed));
    seed["initial_entries"][0] = json!({"type":"seallink-journal-entry/1","kind":"boundary",
        "journal_id":h,"pos":1,"prev_commitment":h,"body":body});
    assert!(valid("JournalSeed", &seed));
    seed["initial_entries"][0]["pos"] = json!(0);
    assert!(!valid("JournalSeed", &seed));
}

#[test]
fn log_context_keeps_operator_trust_local() {
    let proof = json!({"first":1,"second":2,"hashes":["cd".repeat(32)]});
    let mut ctx = json!({"head_consistency_proof":proof});
    assert!(!valid(
        "LogCtx",
        &json!({"reorg_prev_consistency_proof":proof})
    ));
    assert!(valid("LogCtx", &ctx));
    ctx["trusted_epoch_anchor"] = json!({});
    assert!(!valid("LogCtx", &ctx));
    assert!(!valid("ExecutorCfg", &json!({"trusted_epoch_anchor":{}})));
}
