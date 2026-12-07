//! Independent control plants for SPEC-04 slot evidence and SPEC-05 assent cutoffs.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::LazyLock;
static SUITE: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-conformance.json"),
        )
        .unwrap(),
    )
    .unwrap()
});
fn inputs(id: &str) -> Value {
    SUITE["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["inputs"]
        .clone()
}

#[test]
fn active_guardian_requires_csv_branch_not_just_confirmations() {
    // The fixture uses false and negative zero in the two selectors. Changing one to true
    // invalidates activation despite the same adequate confirmation height and CSV delay.
    let mut i = inputs("d20-dec4-cast-to-bool-00-80-guardian-0x0e-csv-admit");
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_WARD"));
    let mut count = 0;
    for t in i["chain"]["txs"].as_object_mut().unwrap().values_mut() {
        for a in t
            .get_mut("inputs")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if let Some(w) = a["witness"].as_array_mut() {
                if w.len() == 4 && w[1] == "00" && w[2] == "80" {
                    w[2] = "01".into();
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 1);
    assert_eq!(
        dispatch("origin_status", &i),
        Err("POSTCONDITION: origin state".into())
    );
    i["expect_slot_states"]["1"] = "contested_burned".into();
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_WARD"));
}

#[test]
fn offchain_assents_do_not_authorize_a_grant_anchored_contract() {
    // Supply the original case's missing transaction-output facts. A real, zero-valued,
    // confirmed grant issuance anchor makes every autonomous assent require its own anchor.
    let mut i = inputs("d20-dec3-contract-unanchored-autonomous-assent-refuse");
    let id = i["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        .as_str()
        .unwrap()
        .to_owned();
    let tx = &mut i["chain"]["txs"][id];
    assert_eq!(tx["outputs"], json!({}));
    tx["outputs"] = json!({"0":{"value_sat":0,"script_pubkey_hex":tx["opreturn_hex"]}});
    assert_eq!(
        dispatch("invocation", &i),
        Err("CONTRACT_ASSENT_INVALID".into())
    );
}

#[test]
fn migration_labels_have_independent_high_water_marks() {
    // The two signed imports deliberately differ in label. A stale position on the same label
    // must refuse; the lower but fresh position on another label must survive journal replay.
    for (id, expected) in [
        (
            "d20-dec9-migration-same-label-stale-pos-refuse",
            Err("SERVICE_MIGRATION_INVALID".to_owned()),
        ),
        ("d20-dec9-migration-distinct-label-pos-1-admit", Ok("ADMIT")),
    ] {
        let mut i = inputs(id);
        i["enabled_modules"] = json!(["core", "service-migration"]);
        assert_eq!(dispatch("migration", &i), expected);
    }
}
