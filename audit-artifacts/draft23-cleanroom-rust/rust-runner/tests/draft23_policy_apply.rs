use seallink_cleanroom::dispatch;
use serde_json::{json, Value};

#[test]
fn policy_apply_checks_the_statement_kind_before_the_variant_specific_host() {
    let fixtures: Value =
        serde_json::from_str(include_str!("data/security-conformance.json")).unwrap();
    let sample = |id: &str| {
        let case = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == id)
            .unwrap();
        let mut input = case["inputs"].clone();
        input["enabled_modules"] = json!(["core"]);
        input
    };
    let mut valid = sample("d23-fix14-m21-policy-apply-expected-config-bytes-admit");
    assert_eq!(dispatch("owner_command", &valid), Ok("ADMIT"));
    valid["expected_config_bytes"] = json!("different bytes");
    assert_eq!(
        dispatch("owner_command", &valid),
        Err("MANIFEST_MISMATCH".into())
    );

    let wrong_kind = sample("d23-fix14-m21-policy-apply-wrong-statement-kind-refuse");
    assert!(wrong_kind["paired_statement"]["payload"]["subject"]
        .get("host_id")
        .is_none());
    assert_eq!(
        dispatch("owner_command", &wrong_kind),
        Err("MANIFEST_MISMATCH".into())
    );
}
