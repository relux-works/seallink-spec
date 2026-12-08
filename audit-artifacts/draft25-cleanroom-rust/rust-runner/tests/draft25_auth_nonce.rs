use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

#[test]
fn auth_replay_seeds_key_the_nonce_by_its_scope() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors/security-conformance-01-wire-identity-origin.json");
    let doc: Value = serde_json::from_reader(BufReader::new(File::open(source).unwrap())).unwrap();
    for (id, envelope) in [
        ("d25m-d-ac-nonce-in-journal-nonces-refuse", "challenge"),
        ("d25m-d-au-nonce-in-journal-refuse", "upgrade"),
    ] {
        let case = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap();
        let mut inputs = case["inputs"].clone();
        let nonce = inputs[envelope]["payload"]["nonce"].clone();
        let runner = case["runner"].as_str().unwrap();
        // Another grant's nonce cannot consume a nonce in the auth scope.
        inputs["journal"]["nonces"] = json!({ "ab".repeat(32): nonce });
        assert_eq!(dispatch(runner, &inputs), Ok("ADMIT"));
        inputs["journal"]["nonces"] = json!({ "auth": nonce });
        assert_eq!(
            dispatch(runner, &inputs),
            Err("AUTH_CHALLENGE_INVALID".into())
        );
    }
}
