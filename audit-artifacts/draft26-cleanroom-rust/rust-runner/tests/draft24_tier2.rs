use bitcoin::{consensus::deserialize, Transaction};
use seallink_cleanroom::{logs::verify_tier2_name_history_page as verify, origin::resolve};
use serde_json::{json, Value};
use std::sync::LazyLock;

static SECURITY: LazyLock<Value> = LazyLock::new(|| {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-cases.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
});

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
fn continuation_binds_block_order_and_segment_bounds() {
    let args = input("d12-b4-tier2-cursor-pagination-admit");
    let next = verify(&args).unwrap()["next_cursor"].clone();
    assert_eq!(
        next["h_seg"],
        args["expected_cursor"]["registration_height"]
    );
    assert_eq!(
        next["last_tx_index"],
        args["page"]["updates"][0]["tx_index"]
    );
    let mut equal_index = args.clone();
    equal_index["expected_cursor"]["last_tx_index"] = next["last_tx_index"].clone();
    assert_eq!(verify(&equal_index), Err("TICKET_PROOF_INVALID".into()));
    let mut invalid_floor = args.clone();
    invalid_floor["expected_cursor"]["h_seg"] =
        json!(args["expected_cursor"]["height"].as_u64().unwrap() + 1);
    assert_eq!(verify(&invalid_floor), Err("TICKET_PROOF_INVALID".into()));
}

#[test]
fn only_newly_connected_headers_contribute_work() {
    let mut args = input("d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit");
    assert_eq!(args["page"]["headers"].as_array().unwrap().len(), 1);
    args["minimum_chainwork"] = 0.into();
    verify(&args).unwrap();
    args["minimum_chainwork"] = 1.into();
    assert_eq!(verify(&args), Err("TICKET_PROOF_INVALID".into()));
}

#[test]
fn tier2_historical_query_stops_at_authenticated_transfer() {
    let mut args = input("d23-fix07a-t2-single-page-custody-break-require-chain-refuse");
    let update = &args["page"]["updates"][1];
    let tx: Transaction =
        deserialize(&hex::decode(update["tx_hex"].as_str().unwrap()).unwrap()).unwrap();
    let old_key = tx
        .input
        .iter()
        .find_map(|i| i.witness.last().filter(|b| b.len() == 33))
        .unwrap();
    args["expected_owner_policy"] = json!({"kind":"key","pk":hex::encode(old_key)});
    args["at_height"] = 1.into();
    args["max_history_steps"] = 2.into();
    // This suffix remains schema-valid but cannot decode as a block proof.
    args["page"]["updates"][2]["block_header_hex"] = json!("00".repeat(80));
    let result = verify(&args).unwrap();
    assert_eq!(result["stopped_at_h_seg"], 2);
    assert_eq!(result["final_owner_policy"], args["expected_owner_policy"]);
    assert_eq!(result["next_cursor"], Value::Null);
    args["max_history_steps"] = 1.into();
    assert_eq!(verify(&args).unwrap()["stopped_at_h_seg"], 2);
    args["max_history_steps"] = 0.into();
    assert_eq!(verify(&args), Err("NAME_HISTORY_UNAVAILABLE".into()));
}

#[test]
fn tier1_historical_query_accepts_only_provably_later_truncation() {
    let mut args = input("d24-fix10-f14-at-height-before-hseg-survives-spam-admit");
    let name = args["name"].as_str().unwrap().to_owned();
    let boundary = resolve(&args).unwrap().stopped_at_h_seg.unwrap();
    let lineage = &mut args["chain"]["names"][&name];
    lineage["history_truncated"] = true.into();
    lineage["first_error_height"] = (boundary + 1).into();
    assert_eq!(resolve(&args).unwrap().stopped_at_h_seg, Some(boundary));
    args["chain"]["names"][&name]["first_error_height"] = boundary.into();
    assert_eq!(resolve(&args).unwrap().stopped_at_h_seg, Some(boundary));
    args["chain"]["names"][&name]["first_error_height"] = (boundary - 1).into();
    assert!(matches!(resolve(&args), Err(ref e) if e == "NAME_HISTORY_UNAVAILABLE"));
}

#[test]
fn same_block_continuation_binds_the_preceding_pages_block_hash() {
    let mut args = input("d12-b4-tier2-cursor-pagination-admit");
    args["page"]["has_more"] = false.into();
    let page = args["page"].as_object_mut().unwrap();
    page.remove("next_cursor");
    page.remove("next_header_checkpoint");
    verify(&args).unwrap();
    let mut unseeded = args.clone();
    unseeded
        .as_object_mut()
        .unwrap()
        .remove("trusted_checkpoint");
    assert_eq!(verify(&unseeded), Err("TICKET_PROOF_INVALID".into()));
    args["expected_cursor"]["last_block_hash"] = json!("00".repeat(32));
    assert_eq!(verify(&args), Err("TICKET_PROOF_INVALID".into()));
}

#[test]
fn paginated_historical_query_carries_the_verified_old_owner() {
    use seallink_cleanroom::logs::Tier2HistoricalQuery;

    let seed = input("d21-fix08-t2-non-owner-non-utf8-update-inert-admit");
    let page = &seed["page"];
    let transfer = &page["updates"][1];
    let tx: Transaction =
        deserialize(&hex::decode(transfer["tx_hex"].as_str().unwrap()).unwrap()).unwrap();
    let key = tx
        .input
        .iter()
        .find_map(|i| i.witness.last().filter(|b| b.len() == 33))
        .unwrap();
    let old_owner = json!({"kind":"key","pk":hex::encode(key)});
    let name_vout = tx
        .output
        .iter()
        .position(|out| {
            seallink_cleanroom::ledger::name_prefix_raw(out.script_pubkey.as_bytes()).is_ok()
        })
        .unwrap();

    // Page one reaches a duly signed rotation at h=2. Its continuation must
    // carry the new owner even though this query will report the owner at h=1.
    let successor =
        seallink_cleanroom::ledger::name_prefix_raw(tx.output[name_vout].script_pubkey.as_bytes())
            .unwrap();
    let mut first = seed.clone();
    first["expected_owner_policy"] = old_owner.clone();
    first["max_history_steps"] = 1.into();
    first["page"]["headers"].as_array_mut().unwrap().truncate(3);
    first["page"]["updates"].as_array_mut().unwrap().truncate(2);
    first["page"]["has_more"] = true.into();
    first["page"]["next_cursor"] = json!({
        "name":page["name"], "registration":page["registration"],
        "txid":tx.compute_txid().to_string(), "vout":name_vout, "height":2,
        "registration_height":1, "h_seg":1, "last_block_hash":transfer["block_hash"], "last_tx_index":transfer["tx_index"],
        "at_height_snapshot":{"at_height":1,"height":1,"owner_policy":old_owner,"writer_verified":true,"tip_value_validated":true,"custody_broken":false},
        "owner_policy":{"kind":"unknown_unspent_spk","spk_hex":successor["trailing_script_pubkey"]}, "entries_seen":1,
        "writer_verified":false, "tip_value_validated":false, "custody_broken":false
    });
    let mut query = Tier2HistoricalQuery::new(1);
    let previous = query.verify_page(&first).unwrap();
    let cursor = &previous["next_cursor"];
    assert_eq!(cursor["height"], 2);
    assert_eq!(cursor["entries_seen"], 1);
    assert_ne!(cursor["owner_policy"], old_owner);

    let mut second = seed.clone();
    second["expected_owner_policy"] = old_owner.clone();
    second["page"]["headers"] = json!(&page["headers"].as_array().unwrap()[2..]);
    second["page"]["updates"] = json!([page["updates"][2]]);
    second["page"]["cursor_txid"] = cursor["txid"].clone();
    second["page"]["cursor_vout"] = cursor["vout"].clone();
    second["page"]["cursor_height"] = cursor["height"].clone();

    // At the consensus limit, subsequent unbroken renewals still authenticate
    // the historical snapshot and do not consume another historical entry.
    let mut saturated = second.clone();
    saturated["expected_cursor"] = cursor.clone();
    saturated["expected_cursor"]["entries_seen"] = 16384.into();
    saturated["trusted_checkpoint"] = previous["next_header_checkpoint"].clone();
    saturated["at_height"] = 1.into();
    assert_eq!(verify(&saturated).unwrap()["entries_seen"], 16384);
    saturated.as_object_mut().unwrap().remove("at_height");
    // A live query requires a supported owner descriptor.
    saturated["expected_cursor"]["owner_policy"] = seed["expected_owner_policy"].clone();
    assert_eq!(verify(&saturated), Err("NAME_HISTORY_UNAVAILABLE".into()));

    let mut wrong = second.clone();
    wrong["page"]["cursor_txid"] = json!("00".repeat(32));
    assert_eq!(
        query.verify_page(&wrong),
        Err("TICKET_PROOF_INVALID".into())
    );
    let terminal = query.verify_page(&second).unwrap();
    assert_eq!(terminal["next_cursor"], Value::Null);
    assert_eq!(terminal["final_owner_policy"], old_owner);
    assert_eq!(terminal["writer_verified"], true);
    assert_eq!(
        query.verify_page(&second),
        Err("TICKET_PROOF_INVALID".into())
    );
}
