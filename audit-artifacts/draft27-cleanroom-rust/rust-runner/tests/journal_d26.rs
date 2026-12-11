use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::{fs::File, io::BufReader, path::Path};

#[test]
fn issuance_output_evidence_precedes_spent_seal_and_write_race() {
    let suite_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors/security-conformance-03-grants-sessions-modules.json");
    let suite: Value =
        serde_json::from_reader(BufReader::new(File::open(suite_path).unwrap())).unwrap();
    let cases = suite["cases"].as_array().unwrap();
    let controls = [
        ("d26m-s7-grant-eref-preauth-bad-prov-of-0w", "SEAL_SPENT"),
        ("d26m-s7-grant-eref-preauth-miss-hman-0w", "SEAL_SPENT"),
        ("d26m-s7-grant-eref-preauth-bad-lbl-0w", "SEAL_SPENT"),
        ("d26m-s7-grant-eref-preauth-bad-ecfg-pin-0w", "SEAL_SPENT"),
        ("d26m-s7-grant-eref-preauth-miss-prov-name-0w", "SEAL_SPENT"),
        ("d26m-s7-grant-eref-preauth-miss-pman-0w", "SEAL_SPENT"),
        (
            "d26m-s10-inv-spent-seal-write-race-fence-refuse",
            "JOURNAL_FENCED",
        ),
    ];
    for (id, expected) in controls {
        let case = cases.iter().find(|c| c["id"] == id).unwrap();
        let mut input = case["inputs"].clone();
        input["enabled_modules"] = if case["module"] == "core" {
            json!(["core"])
        } else {
            json!(["core", case["module"]])
        };
        assert_eq!(dispatch("invocation", &input), Err(expected.into()), "{id}");
        let issuance_txid = input["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
            .as_str()
            .unwrap()
            .to_owned();
        let tx = &mut input["chain"]["txs"][issuance_txid];
        let issuance = tx["outputs"].as_object_mut().unwrap().remove("0").unwrap();
        assert_eq!(issuance["value_sat"], 0);
        // The draft.26 shorthand could not prove that the output existed.
        tx["opreturn_hex"] = issuance["script_pubkey_hex"].clone();
        assert_eq!(
            dispatch("invocation", &input),
            Err("CHAIN_FRAME_INVALID".into()),
            "{id}"
        );
    }
}
