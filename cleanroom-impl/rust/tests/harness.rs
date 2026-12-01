use seallink_cleanroom::{execute, suite, Case, Outcome};
use serde_json::{json, Value};
use std::{env, fs::File, path::Path};

fn fixture(name: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(format!("{name}.json"));
    serde_json::from_reader(File::open(p).unwrap()).unwrap()
}

#[test]
fn planted_predicate_input_and_oracle_corruptions_are_detected() {
    let n = "constraints-and-schemas";
    let mut d = fixture(n);
    let row = &mut d["predicate_matches"][0];
    row["id"] = json!("renamed-by-harness");
    row["arg"] = json!("harness control, alternative nonmatching folder");
    let c = suite(n, &d)
        .unwrap()
        .into_iter()
        .find(|c| c.id == "renamed-by-harness")
        .unwrap();
    assert!(!c.passed);
    assert_eq!(c.actual, Outcome::Value(json!(false)));
    d["predicate_matches"][0]["expected"] = json!(false);
    assert!(suite(n, &d)
        .unwrap()
        .iter()
        .any(|c| c.id == "renamed-by-harness" && c.passed));
    d["predicate_matches"][0]["arg"] = json!("Invoices");
    assert!(
        !suite(n, &d)
            .unwrap()
            .iter()
            .find(|c| c.id == "renamed-by-harness")
            .unwrap()
            .passed
    );
}

#[test]
fn planted_ledger_golden_corruption_changes_the_report() {
    let n = "ledger-scripts-and-opreturn";
    let mut d = fixture(n);
    let cases = suite(n, &d).unwrap();
    assert!(cases.iter().all(|c| c.passed));
    d["script_policies"][0]["script_pubkey_hex"] = json!("00");
    assert!(suite(n, &d).unwrap().iter().any(|c| !c.passed));
}
#[test]
fn route_observes_both_wire_bytes_and_expected_type() {
    let valid = json!({"type":"seallink-card/1","network":"main","seq":1,"name":"id/harness","kind":"person","display":"Harness","transports":[],"relays":[],"role":"tester","contact":"test@example.org","replaces":0});
    let mut i = json!({"object":valid,"expected_type":"seallink-card/1"});
    assert_eq!(execute("raw_wire", &i), Outcome::Admit);
    i["expected_type"] = json!("seallink-manifest/1");
    assert_eq!(execute("raw_wire", &i), Outcome::Refuse("WIRE_TYPE".into()));
    i["expected_type"] = json!("seallink-card/1");
    i["object"]["unsupported_field"] = json!(false);
    assert_eq!(
        execute("raw_wire", &i),
        Outcome::Refuse("WIRE_MEMBER".into())
    );
}

#[test]
fn missing_rows_or_unimplemented_operations_cannot_pass() {
    let mut d = fixture("refusal-coverage-matrix");
    d["cases"].as_array_mut().unwrap().pop();
    assert!(suite("refusal-coverage-matrix", &d).is_err());
    let o = execute("nonexistent-harness-runner", &json!({}));
    assert!(!Case::check("test", o.clone(), o).passed);
}
