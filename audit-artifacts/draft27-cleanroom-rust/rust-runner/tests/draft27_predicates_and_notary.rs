use seallink_cleanroom::{constraints::narrows, dispatch, primitives::signing_digest};
use serde_json::{json, Value};
use std::{fs::File, io::BufReader, path::Path};

fn inputs(suite: &str, id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors")
        .join(suite);
    let doc: Value = serde_json::from_reader(BufReader::new(File::open(path).unwrap())).unwrap();
    doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap()["inputs"]
        .clone()
}

#[test]
fn prefix_and_suffix_require_declared_string_for_exact_or_set_children() {
    for parent in [json!({"prefix":"10"}), json!({"suffix":"01"})] {
        for child in [json!({"eq":"1001"}), json!({"in":["1001","10101"]})] {
            assert!(narrows(&child, &parent, Some("string")));
            assert!(!narrows(&child, &parent, Some("uint53")));
            assert!(!narrows(&child, &parent, None));
        }
    }
    assert!(narrows(
        &json!({"prefix":"100"}),
        &json!({"prefix":"10"}),
        None
    ));
}

#[test]
fn custom_action_narrowing_fails_closed_when_arg_types_are_missing() {
    let mut i = inputs(
        "security-conformance-03-grants-sessions-modules.json",
        "d27-sbug001-string-eq-prefix-narrowing-admit",
    );
    assert_eq!(dispatch("invocation", &i), Ok("ADMIT"));
    i["executor_cfg"]["action_profiles"]["org.example/paged-read"]
        .as_object_mut()
        .unwrap()
        .remove("arg_types");
    assert_eq!(dispatch("invocation", &i), Err("GRANT_CHILD_WIDER".into()));
}

// Append an owner-authored update to the existing signed act's notary history.
// The break commits to the prior name outpoint; the role can remain unchanged
// across a compromise notice or rotate to a different valid BIP-340 key.
fn notary_update(i: &mut Value, cutoff: u64, rotate: bool) {
    let pin = &i["notary"]["payload"]["notary"];
    let name = pin["name"].as_str().unwrap().to_owned();
    let chain = &i["chain"];
    let prev = chain["names"][&name]["updates"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    let mut update = prev.clone();
    update["prev_input"]["txid"] = prev["txid"].clone();
    update["txid"] = json!("ba".repeat(32));
    update["block_hash"] = chain["tip_hash"].clone();
    update["block_time"] = chain["tip_median_time_past"].clone();
    update["confirmed_height"] = chain["tip_height"].clone();
    let doc = json!({
        "type":"seallink-credential-break/1", "genesis":chain["genesis"],
        "issuer":{"name":name,"registration":pin["registration"]}, "role":"notary",
        "compromised_policy":pin["role_policy"],
        "name_input":{"txid":prev["txid"],"vout":prev["vout"]}, "h_c":cutoff,
    });
    update["opreturn_hex"] = json!(format!(
        "6a05534c4e4b0b2a01{}{}00",
        hex::encode(signing_digest(&doc)),
        hex::encode(cutoff.to_le_bytes())
    ));
    if rotate {
        let old = hex::encode(pin["role_policy"]["pks"][0].as_str().unwrap());
        let new = hex::encode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        let script = update["output_script_hex"].as_str().unwrap();
        assert!(script.contains(&old));
        update["output_script_hex"] = json!(script.replace(&old, &new));
    }
    i["chain"]["names"][name]["updates"]
        .as_array_mut()
        .unwrap()
        .push(update);
}

#[test]
fn revocable_notary_resolves_at_tip_and_compares_break_at_issuance() {
    let original = inputs(
        "security-conformance-02-logs-contracts-spv.json",
        "d18-pos-revocable-notary-act-admit",
    );
    let anchor = original["anchor_txid"].as_str().unwrap();
    let height = original["chain"]["txs"][anchor]["confirmed_height"]
        .as_u64()
        .unwrap();
    assert_eq!(dispatch("notary_act", &original), Ok("ADMIT"));
    for (cutoff, rotate, expected) in [
        (height + 1, false, Ok("ADMIT")),
        (height, false, Err("CRED_ISSUER_CLOSED".into())),
        (height + 1, true, Err("WIRE_SIGNATURE".into())),
    ] {
        let mut i = original.clone();
        notary_update(&mut i, cutoff, rotate);
        assert_eq!(dispatch("notary_act", &i), expected);
    }
}

#[test]
fn auth_upgrade_resolves_firstupdate_depth_before_enrollment_proof() {
    let mut i = inputs(
        "security-conformance-01-wire-identity-origin.json",
        "d14-b11-auth-upgrade-firstupdate-depth-insufficient-refuse",
    );
    i.as_object_mut().unwrap().remove("auth_proof");
    assert_eq!(
        dispatch("auth_upgrade", &i),
        Err("CHAIN_DEPTH_INSUFFICIENT".into())
    );
    i["operator_min_depth"] = json!(1);
    assert_eq!(
        dispatch("auth_upgrade", &i),
        Err("AUTH_KEY_UNPINNED".into())
    );
}

#[test]
fn registered_action_inherits_fields_under_partial_arg_types_override() {
    let mut i = inputs(
        "security-conformance-03-grants-sessions-modules.json",
        "bnd-inv-now-eq-iat-and-settle-eq-0-admit",
    );
    i["executor_cfg"]["action_profiles"]["mail/read"] =
        json!({"arg_types":{"folder":"string","max_bytes":"string"}});
    assert_eq!(dispatch("invocation", &i), Ok("ADMIT"));
}
