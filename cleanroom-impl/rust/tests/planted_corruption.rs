//! Copies of the published inputs are mutated in memory. The pinned vectors stay untouched.
use seallink_conformance::{case, constraints, ledger, wire};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command, sync::LazyLock};
const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/");
fn doc(file: &str) -> Value {
    serde_json::from_slice(&fs::read(Path::new(VECTORS).join(file)).unwrap()).unwrap()
}
static SECURITY: LazyLock<Value> = LazyLock::new(|| doc("security-conformance.json"));
fn input(id: &str) -> Value {
    SECURITY["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["inputs"]
        .clone()
}
#[test]
fn golden_corruption_makes_normal_cli_exit_unsuccessfully() {
    let mut fixture = doc("constraints-and-schemas.json");
    let row = &mut fixture["predicate_matches"][0];
    let id = row["id"].as_str().unwrap().to_owned();
    row["expected"] = json!(!row["expected"].as_bool().unwrap());
    let dir = std::env::temp_dir().join(format!(
        "seallink-control-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("constraints-and-schemas.json"),
        serde_json::to_vec(&fixture).unwrap(),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_seallink-conformance"))
        .args(["--json", "--suite", "constraints", "--vectors"])
        .arg(&dir)
        .output()
        .unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(out.status.code(), Some(1));
    let rows: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.iter().filter(|r| r["passed"] == false).count(), 1);
    assert!(rows
        .iter()
        .any(|r| r["id"].as_str().is_some_and(|v| v.contains(&id)) && r["passed"] == false));
}
#[test]
fn strict_raw_input_drives_refusal_independently_of_case_identity() {
    let check = case(
        "wire_raw",
        &json!({"raw_hex":"7b2261223a312c2261223a327d"}),
        "core",
        "unrelated-label",
        json!(["ADMIT", null]),
    );
    assert!(!check.passed);
    assert_eq!(check.actual, json!(["REFUSE", "WIRE_DUPLICATE"]));
}
#[test]
fn introducing_a_second_hash_at_one_height_voids_observation() {
    let mut i = input("d7-b01-control-owner-mailbox-admit");
    assert!(ledger::active_chain(&i["chain"]).is_ok());
    let tip = i["chain"]["tip_height"].clone();
    i["chain"]["blocks"]["00".repeat(32)] = tip;
    assert!(ledger::active_chain(&i["chain"]).is_err());
}
#[test]
fn no_input_witness_and_same_height_funding_are_rejected() {
    let i = input("d7-b01-control-owner-mailbox-admit");
    let ch = &i["chain"];
    let txid = i["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        .as_str()
        .unwrap();
    let tx = &ch["txs"][txid];
    assert!(ledger::witness(ch, tx).is_ok());
    let mut empty = tx.clone();
    empty["inputs"] = json!([]);
    assert!(ledger::witness(ch, &empty).is_err());
    let seal = &i["bundle"]["grants"][0]["payload"]["revocation"]["seal"];
    let create = &ch["txs"][seal["txid"].as_str().unwrap()];
    let fund = create["inputs"][0]["prev_txid"].as_str().unwrap();
    let funding_height = ch["txs"][fund]["confirmed_height"].as_u64().unwrap();
    assert!(ledger::funding(ch, create, funding_height + 1, &[]).is_ok());
    assert!(ledger::funding(ch, create, funding_height, &[]).is_err());
    let mut witness = create.clone();
    witness["inputs"][0]["witness"][0] = json!("02");
    assert!(ledger::witness(ch, &witness).is_err());
}
#[test]
fn anchor_output_value_and_script_are_evidence() {
    let i = input("d7-b01-control-owner-mailbox-admit");
    let path = &i["invocation"]["payload"]["proof_path"][0];
    let mut tx = i["chain"]["txs"][path["issuance_txid"].as_str().unwrap()].clone();
    let (n, _) = ledger::anchor_frame(&tx).unwrap();
    tx["outputs"][n.to_string()]["value_sat"] = json!(1);
    assert!(ledger::anchor_frame(&tx).is_err());
    tx["outputs"] = json!({});
    assert!(ledger::anchor_frame(&tx).is_err());
}
#[test]
fn byte_vectors_detect_corrupted_crypto_oracles() {
    let mut d = doc("wire-jcs-and-hashes.json");
    let row = &mut d["ed25519_speccheck"][0];
    row["expected_valid"] = json!(!row["expected_valid"].as_bool().unwrap());
    assert!(wire::suite(&d).iter().any(|c| !c.passed));
    assert!(constraints::suite(&doc("constraints-and-schemas.json"))
        .iter()
        .all(|c| c.passed));
}
