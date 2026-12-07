//! Paired controls for draft.24 origin-state and custody boundaries.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

fn inputs(id: &str) -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../vectors/security-conformance.json");
    let marker = format!("\"id\":\"{id}\"");
    let line = BufReader::new(File::open(path).unwrap())
        .lines()
        .map(Result::unwrap)
        .find(|line| line.contains(&marker))
        .unwrap();
    serde_json::from_str::<Value>(line.trim().trim_end_matches(',')).unwrap()["inputs"].clone()
}

#[test]
fn superseded_history_must_be_complete_through_maturity() {
    let mut i = inputs("d11-0x13-first-error-height-at-exact-deadline-isolated-admit");
    let old = &i["chain"]["names"]["id/alice-v1"]["updates"];
    let bad = old.as_array().unwrap().last().unwrap();
    let txid = bad["txid"].as_str().unwrap().to_owned();
    let deadline = bad["confirmed_height"].as_u64().unwrap();
    assert_eq!(
        dispatch("origin_status", &i),
        Err("ORIGIN_STATUS_INCOMPLETE".into())
    );
    let height = deadline + 1;
    let block = "bb".repeat(32);
    let last = i["chain"]["names"]["id/alice-v1"]["updates"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    last["block_hash"] = block.clone().into();
    last["confirmed_height"] = height.into();
    let mtp = last["block_time"].clone();
    i["chain"]["block_times"][height.to_string()] = mtp;
    i["chain"]["blocks"][&block] = height.into();
    i["chain"]["names"]["id/alice-v1"]["first_error_height"] = height.into();
    i["chain"]["txs"][&txid]["confirmed_height"] = height.into();
    i["chain"]["txs"][&txid]["block_hash"] = block.into();
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));
}

#[test]
fn pre_offer_transfer_must_prove_custody_continuity() {
    let mut i = inputs("d19-mc3-b2inv-idx0-authorship-guard-rejected");
    assert_eq!(
        dispatch("origin_status", &i),
        Err("ORIGIN_STATUS_INCOMPLETE".into())
    );
    let line = &i["chain"]["names"]["id/alice-v2"]["updates"];
    let prev_id = line[0]["txid"].clone();
    let spender_id = line[1]["txid"].as_str().unwrap().to_owned();
    let witness = &i["chain"]["txs"][&spender_id]["inputs"][0]["witness"];
    let sig = witness[0].as_str().unwrap().to_owned();
    let owner = json!({"kind":"key","pk":witness[1]});
    for (flag, expected) in [
        (1, Err("ORIGIN_BINDING_INVALID".into())),
        (2, Ok("ADMIT_AUTONOMOUS")),
    ] {
        let us = &mut i["chain"]["names"]["id/alice-v2"]["updates"];
        us[0]["owner_policy"] = owner.clone();
        us[1]["prev_input"] =
            json!({"witness_policy":owner,"sighash_bytes":[flag],"txid":prev_id,"vout":0});
        i["chain"]["txs"][&spender_id]["inputs"][0]["witness"][0] =
            format!("{}{:02x}", &sig[..sig.len() - 2], flag).into();
        assert_eq!(dispatch("origin_status", &i), expected);
    }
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
