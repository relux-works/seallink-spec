use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::sync::LazyLock;

static FIXTURES: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("data/security-conformance.json")).unwrap());

fn input(id: &str) -> Value {
    FIXTURES["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == id)
        .unwrap()["inputs"]
        .clone()
}

#[test]
fn overlapping_party_keys_and_unhealthy_chains_precede_assent_coverage() {
    let mut args = input("d24-fix11-f06-single-key-named-keyonly-self-contract-refuse");
    args["assents"] = json!([]);
    assert_eq!(
        dispatch("contract_assents", &args),
        Err("CONTRACT_TERMS_MISMATCH".into())
    );
    args["chain"]["node_reachable"] = false.into();
    assert_eq!(
        dispatch("contract_assents", &args),
        Err("CHAIN_UNHEALTHY".into())
    );
}

#[test]
fn signer_mismatch_maps_to_the_entrypoint_specific_refusal() {
    let args = input("d24-fix12-m7-preauth-zero-write-assent-refuse");
    assert_eq!(dispatch("assent", &args), Err("WIRE_SIGNATURE".into()));
    let mut batch = args;
    batch["assents"] = json!([batch["assent"]]);
    assert_eq!(
        dispatch("contract_assents", &batch),
        Err("CONTRACT_ASSENT_INVALID".into())
    );
}

#[test]
fn issuer_name_pin_recovers_the_compromised_direct_key_from_chain() {
    let args = input("d24-fix12-m7-preauth-zero-write-issuer-role-refuse");
    assert!(args["issuer_pin"].get("role_policy").is_none());
    assert_eq!(
        dispatch("issuer_role", &args),
        Err("CRED_ISSUER_CLOSED".into())
    );
}
