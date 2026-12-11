use seallink_cleanroom::wire::schema;
use serde_json::{json, Value};

fn accepts(definition: &str, value: &Value) -> bool {
    schema(
        &format!("schemas/runner-contract.schema.json#/$defs/{definition}"),
        value,
    )
    .is_ok()
}

#[test]
fn journal_cas_requires_body_and_one_append_method() {
    let mut case = json!({
        "id": "journal-schema-check", "rules": ["SL-GRNT-008"], "note": "CAS contract",
        "module": "core", "runner": "journal_cas_fence",
        "expected_verdict": "ADMIT", "expected_refusal": null,
        "inputs": {"journal_id": "ab".repeat(32), "append_body": {}}
    });
    assert!(!accepts("SecurityCase", &case));
    case["inputs"]["use_closure_helper"] = json!(false);
    assert!(!accepts("SecurityCase", &case));
    case["inputs"]["use_closure_helper"] = json!(true);
    assert!(accepts("SecurityCase", &case));
    case["inputs"]["append_kind"] = json!("boundary");
    assert!(accepts("SecurityCase", &case));
    case["inputs"]
        .as_object_mut()
        .unwrap()
        .remove("use_closure_helper");
    assert!(accepts("SecurityCase", &case));
    case["inputs"]
        .as_object_mut()
        .unwrap()
        .remove("append_body");
    assert!(!accepts("SecurityCase", &case));
}

#[test]
fn multistep_root_log_id_and_override_argument_types_are_closed() {
    let mut step =
        json!({"label":"head", "kind":"log_checkpoint", "expect_root_log_id":"ab".repeat(32)});
    assert!(accepts("MultiStepJournalStep", &step));
    step["expect_root_log_id"] = json!("ab".repeat(31));
    assert!(!accepts("MultiStepJournalStep", &step));
    let mut profile = json!({"arg_types": {"handle": "string", "limit": "uint53"}});
    assert!(accepts("ActionProfileOverride", &profile));
    profile["arg_types"]["limit"] = json!("integer");
    assert!(!accepts("ActionProfileOverride", &profile));
}
