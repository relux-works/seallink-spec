//! Paired controls for draft.24 origin-state and custody boundaries.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

fn inputs(id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-cases.json");
    let marker = format!("\"id\":\"{id}\"");
    let line = BufReader::new(File::open(path).unwrap())
        .lines()
        .map(Result::unwrap)
        .find(|line| line.contains(&marker))
        .unwrap();
    serde_json::from_str::<Value>(line.trim().trim_end_matches(',')).unwrap()["inputs"].clone()
}

#[test]
fn superseded_history_must_be_complete_before_maturity() {
    let mut i = inputs("d11-0x13-first-error-height-at-exact-deadline-isolated-admit");
    let deadline = i["chain"]["names"]["id/alice-v1"]["first_error_height"]
        .as_u64()
        .unwrap();
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));
    i["chain"]["names"]["id/alice-v1"]["first_error_height"] = (deadline - 1).into();
    assert_eq!(
        dispatch("origin_status", &i),
        Err("ORIGIN_STATUS_INCOMPLETE".into())
    );
}

#[test]
fn pre_offer_transfer_must_prove_custody_continuity() {
    let i = inputs("d19-mc3-b2inv-idx0-authorship-guard-rejected");
    // A fully observed legacy firstupdate makes the offer inert by itself.
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));
    // For a candidate that passes the on-chain offer filter, a missing
    // predecessor on the offer prevents verifying the B2 name history.
    let mut missing = inputs("d11-0x13-first-error-height-at-exact-deadline-isolated-admit");
    missing["chain"]["names"]["id/alice-v2"]["updates"][1]
        .as_object_mut()
        .unwrap()
        .remove("prev_input");
    assert_eq!(
        dispatch("origin_status", &missing),
        Err("ORIGIN_STATUS_INCOMPLETE".into())
    );
}

#[test]
fn confirmed_post_effective_height_resignation_supersedes_prior_mempool_halt() {
    let mut i = inputs("d23-fix07f-f09-at-eff-h-evicted-halt-burns-retain-active-admit");
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_WARD"));
    let donor = inputs("d19-mc3-slot-active-to-vacant-exact-min-depth-admit");
    let point = &i["journal"]["closures"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()["subject"]["outpoint"];
    let prev = point["txid"].as_str().unwrap().to_owned();
    let vout = point["vout"].as_u64().unwrap();
    let (id, tx) = donor["chain"]["txs"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(_, tx)| {
            tx["inputs"].as_array().is_some_and(|ins| {
                ins.iter()
                    .any(|spend| spend["prev_txid"] == prev && spend["prev_vout"] == vout)
            })
        })
        .unwrap();
    i["chain"]["txs"][&prev]["outputs"][vout.to_string()]["spent_by_txid"] = id.clone().into();
    i["chain"]["blocks"][tx["block_hash"].as_str().unwrap()] = tx["confirmed_height"].clone();
    i["chain"]["txs"][id] = tx.clone();
    i["expect_slot_states"]["1"] = "vacant".into();
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_WARD"));
    i["journal"]["closures"] = json!({});
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_WARD"));
}

#[test]
fn disjoint_arbiter_needs_each_ward_certificate() {
    let mut i = inputs("d13-m10-termination-by-contract-arbiter-admit");
    assert_eq!(dispatch("termination", &i), Ok("ADMIT"));
    i.as_object_mut().unwrap().remove("origin_bundle");
    assert_eq!(dispatch("termination", &i), Err("ORIGIN_UNVERIFIED".into()));
}
