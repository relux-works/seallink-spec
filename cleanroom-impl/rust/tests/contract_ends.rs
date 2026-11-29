//! Integration controls for the real contract endpoints, using untouched published inputs.
use cleanroom::{harness, verifier};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};
fn base() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn fixtures(root: &Path) -> Value {
    serde_json::from_slice(&fs::read(root.join("vectors/security-conformance.json")).unwrap())
        .unwrap()
}
fn run(root: &Path, fixtures: &Value, id: &str) -> Result<String, String> {
    let case = fixtures["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    let i = &case["inputs"];
    let runner = case["runner"].as_str().unwrap();
    verifier::run(
        runner,
        i,
        &harness::config(case["module"].as_str().unwrap(), i),
        root,
    )
    .unwrap_or_else(|| Err("UNIMPLEMENTED".into()))
}
// A real moderator can link the second verdict to its signed predecessor. A
// different predecessor must not authorize that same link; the fixture's
// expected_refusal is never consulted.
#[test]
fn verifies_actual_moderator_links() {
    let r = base();
    let cs = fixtures(&r);
    assert_eq!(
        run(&r, &cs, "d7-obj-verdict-ordinal2-chained-admit"),
        Ok("ADMIT".into())
    );
    assert_eq!(
        run(&r, &cs, "d7-obj-verdict-ordinal2-broken-chain-refuse"),
        Err("CONTRACT_TERMS_MISMATCH".into())
    );
}
// An ordinary party cannot use the arbiter branch. A named but absent
// 0x03 anchor cannot authenticate a moderator verdict on chain.
#[test]
fn separates_arbiter_and_onchain_spend_authority() {
    let r = base();
    let cs = fixtures(&r);
    assert_eq!(
        run(
            &r,
            &cs,
            "d16-h13-termination-ordinary-party-arbiter-branch-refuse"
        ),
        Err("WIRE_SIGNATURE".into())
    );
    assert_eq!(
        run(&r, &cs, "d7-vt-bad-0x03-anchor-refuse"),
        Err("CHAIN_FRAME_INVALID".into())
    );
}
