//! One paired corruption per published suite. Directly assert the affected
//! computation even when unrelated portions of a trace already fail.
use seallink_cleanroom::{primitives::object_id, run_suite, Row};
use serde_json::{json, Value};
use std::{fs, path::Path};

fn fixture(suite: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(format!("{suite}.json"));
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn selected(suite: &str, input: &Value, id: &str) -> Row {
    let mut matching = run_suite(suite, input)
        .unwrap()
        .into_iter()
        .filter(|row| row.id == id);
    let row = matching
        .next()
        .unwrap_or_else(|| panic!("missing {suite}/{id}"));
    assert!(matching.next().is_none(), "duplicate {suite}/{id}");
    row
}
fn input_pair(suite: &str, original: &Value, changed: &Value, id: &str, old: Value, new: Value) {
    let before = selected(suite, original, id);
    let after = selected(suite, changed, id);
    assert_eq!(before.status, "pass", "{suite}/{id} must start green");
    assert_eq!(
        after.status, "fail",
        "{suite}/{id} must detect the changed input"
    );
    assert_eq!(
        before.expected, after.expected,
        "{suite}/{id} oracle changed"
    );
    assert_eq!(before.actual, old, "{suite}/{id} baseline computation");
    assert_eq!(after.actual, new, "{suite}/{id} mutant computation");
}
fn singleton(suite: &str, id: &str) -> Value {
    let mut doc = fixture(suite);
    let cases = doc["cases"].as_array_mut().unwrap();
    cases.retain(|c| c.get("id").or_else(|| c.get("code")) == Some(&json!(id)));
    assert_eq!(cases.len(), 1);
    doc
}

#[test]
fn wire_detects_changed_clause_data_with_unmodified_commitment() {
    let suite = "wire-jcs-and-hashes";
    let original = fixture(suite);
    let mut changed = original.clone();
    changed["clause_commitment"]["clause_obj"]["text"] = json!("Changed clause");
    let before = selected(suite, &original, "clause_commitment");
    let after = selected(suite, &changed, "clause_commitment");
    assert_eq!(before.status, "pass");
    assert_eq!(after.status, "fail");
    assert_eq!(before.expected, after.expected);
    assert_ne!(before.actual[0], after.actual[0], "JCS byte value");
    assert_ne!(
        before.actual[1], after.actual[1],
        "salted clause commitment"
    );
    assert_eq!(
        before.actual[1],
        original["clause_commitment"]["commitment_hex"]
    );
}
#[test]
fn ledger_detects_the_exact_changed_delay_encoding() {
    let suite = "ledger-scripts-and-opreturn";
    let original = fixture(suite);
    let mut changed = original.clone();
    let case = changed["bip68_csv_golden"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| c["id"] == "bip68-csv-16")
        .unwrap();
    case["script_int_hex"] = json!("00");
    let before = selected(suite, &original, "bip68-csv-16");
    let after = selected(suite, &changed, "bip68-csv-16");
    assert_eq!(before.status, "pass");
    assert_eq!(after.status, "fail");
    assert_eq!(after.actual, before.actual);
    assert_eq!(after.actual[0], "60");
    assert_eq!(after.expected[0], "00");
}
#[test]
fn constraints_detect_changed_equality_operand() {
    let suite = "constraints-and-schemas";
    let original = fixture(suite);
    let mut changed = original.clone();
    let case = changed["predicate_matches"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| c["id"] == "eq-str-ok")
        .unwrap();
    case["arg"] = json!("Changed");
    input_pair(
        suite,
        &original,
        &changed,
        "eq-str-ok",
        json!(true),
        json!(false),
    );
}
#[test]
fn matrix_detects_a_changed_expected_error_for_a_specific_published_case() {
    let suite = "refusal-coverage-matrix";
    let id = "CHAIN_FRAME_INVALID";
    let original = singleton(suite, id);
    let mut changed = original.clone();
    changed["cases"][0]["expected_refusal"] = json!("WIRE_TYPE");
    let before = selected(suite, &original, id);
    let after = selected(suite, &changed, id);
    assert_eq!(before.status, "pass");
    assert_eq!(after.status, "fail");
    assert_eq!(
        before.actual,
        json!({"verdict":"REFUSE","refusal":"CHAIN_FRAME_INVALID"})
    );
    assert_eq!(before.actual, after.actual);
    assert_eq!(after.expected["refusal"], "WIRE_TYPE");
}
#[test]
fn security_detects_a_truncated_0x13_frame() {
    let suite = "security-conformance";
    let id = "d17-dec2-0x13-80b-frame-valid-decode-admit";
    let original = singleton(suite, id);
    let mut changed = original.clone();
    let field = &mut changed["cases"][0]["inputs"]["script_pubkey_hex"];
    let hex = field.as_str().unwrap();
    assert_eq!(hex.len(), 2 * 82);
    *field = json!(&hex[..hex.len() - 2]);
    input_pair(
        suite,
        &original,
        &changed,
        id,
        json!({"verdict":"ADMIT","refusal":null}),
        json!({"verdict":"REFUSE","refusal":"CHAIN_FRAME_INVALID"}),
    );
}

fn diagnostics(row: &Row) -> Vec<&str> {
    row.actual["mismatches"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| d.as_str().unwrap())
        .collect()
}
fn trace_hash_pair(suite: &str, wrapper: &str) {
    let original = fixture(suite);
    let fixture_object = original.pointer(wrapper).unwrap();
    let original_digest = fixture_object["content_addr"].as_str().unwrap();
    assert_eq!(object_id(&fixture_object["object"]), original_digest);
    let digest_path = format!("{wrapper}/content_addr");
    let mut changed = original.clone();
    let planted = "0".repeat(64);
    assert_ne!(original_digest, planted);
    *changed.pointer_mut(&digest_path).unwrap() = json!(planted);
    let before = selected(suite, &original, suite);
    let after = selected(suite, &changed, suite);
    let before_messages = diagnostics(&before);
    let after_messages = diagnostics(&after);
    let prefix = format!("{digest_path}: ");
    assert!(
        !before_messages.iter().any(|e| e.starts_with(&prefix)),
        "existing digest discrepancy at {digest_path}"
    );
    let diagnostic = format!("{digest_path}: got \"{original_digest}\", expected \"{planted}\"");
    assert_eq!(
        after_messages
            .iter()
            .filter(|e| e.starts_with(&prefix))
            .copied()
            .collect::<Vec<_>>(),
        vec![diagnostic.as_str()]
    );
    assert_eq!(after.status, "fail");
    // An identical red status in both halves supplies no evidence. Require the
    // new, exact diagnostic while preserving unrelated known discrepancies.
    // Trace 02 also compares this wrapper to its on-chain 0x09 frame.
    let mut new_diagnostics = vec![diagnostic];
    if suite == "trace-02-guardian-succession-assent" {
        let frame = format!(
            r#"0x09/observed frame: got ["0x09","{original_digest}"], expected ["0x09","{planted}"]"#
        );
        assert!(!before_messages.contains(&frame.as_str()));
        assert!(after_messages.contains(&frame.as_str()));
        new_diagnostics.push(frame);
    }
    assert_eq!(
        after_messages
            .iter()
            .filter(|e| !new_diagnostics.iter().any(|d| d == **e))
            .copied()
            .collect::<Vec<_>>(),
        before_messages
    );
}
#[test]
fn mail_trace_identifies_changed_grant_digest() {
    trace_hash_pair("trace-01-mail-offline-revoke", "/grant")
}
#[test]
fn guardian_trace_identifies_changed_origin_digest() {
    trace_hash_pair("trace-02-guardian-succession-assent", "/origin")
}
#[test]
fn delegation_trace_identifies_changed_parent_digest() {
    trace_hash_pair("trace-03-delegation-pool-single-use", "/parent_grant")
}
#[test]
fn agent_trace_identifies_changed_ward_grant_digest() {
    trace_hash_pair("trace-04-agent-guardian-intake", "/ward_grant_valid")
}
