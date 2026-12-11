//! Boundary controls for the draft.27 origin and recovery decisions.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::path::Path;

fn input(suite: &str, id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors")
        .join(format!("security-conformance-{suite}.json"));
    let marker = format!("\"id\":\"{id}\"");
    let line = BufReader::new(std::fs::File::open(path).unwrap())
        .lines()
        .map(Result::unwrap)
        .find(|line| line.contains(&marker))
        .unwrap();
    serde_json::from_str::<Value>(line.trim().trim_end_matches(',')).unwrap()["inputs"].take()
}

#[test]
fn initial_binding_distinguishes_wire_invalid_foreign_and_missing() {
    let i = input(
        "01-wire-identity-origin",
        "emancipation-handover-completed-admits-autonomous",
    );
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));
    let mut invalid = i.clone();
    invalid["origin_bundle"]["name_binding"]["unexpected"] = json!(true);
    assert_eq!(
        dispatch("origin_status", &invalid),
        Err("ORIGIN_BINDING_INVALID".into())
    );
    let mut foreign = i.clone();
    foreign["origin_bundle"]["name_binding"]["genesis"] = json!("00".repeat(32));
    assert_eq!(
        dispatch("origin_status", &foreign),
        Err("CHAIN_MISMATCH".into())
    );
    let mut missing = i;
    missing["origin_bundle"]
        .as_object_mut()
        .unwrap()
        .remove("name_binding");
    assert_eq!(
        dispatch("origin_status", &missing),
        Err("ORIGIN_BINDING_INVALID".into())
    );
}

#[test]
fn guardian_halt_is_scoped_for_anchored_assent_and_unconditional_at_tip() {
    let mut i = input(
        "02-logs-contracts-spv",
        "d27-sbug013-hist-guardian-slot-closure-gt-hanchor-admit",
    );
    let anchor = i["anchor_height"].as_u64().unwrap();
    let tip = i["chain"]["tip_height"].as_u64().unwrap();
    for (height, outcome) in [
        (anchor - 1, Err("GUARDIAN_INACTIVE".into())),
        (anchor, Err("GUARDIAN_INACTIVE".into())),
        (anchor + 1, Ok("ADMIT")),
    ] {
        i["journal"]["initial_entries"][0]["body"]["observed_height"] = json!(height);
        assert_eq!(dispatch("assent", &i), outcome);
    }
    // Following a reorg, a live caller may see a tip below a durable halt's observed height.
    for field in ["anchor_height", "anchor_time", "assent_anchor_txid"] {
        i.as_object_mut().unwrap().remove(field);
    }
    i["journal"]["initial_entries"][0]["body"]["observed_height"] = json!(tip + 1);
    assert_eq!(dispatch("assent", &i), Err("GUARDIAN_INACTIVE".into()));
}

#[test]
fn single_use_spend_at_or_before_the_boundary_refuses_without_closing() {
    let mut i = input(
        "03-grants-sessions-modules",
        "d19-mc2-su-recovery-boundary-eq",
    );
    let txid = i["use_txid"].as_str().unwrap();
    let spend = i["chain"]["txs"][txid]["confirmed_height"]
        .as_u64()
        .unwrap();
    i["expect_zero_closures"] = json!(true);
    for cutoff in [spend + 1, spend] {
        i["journal"]["initial_entries"][0]["body"]["boundary_height"] = cutoff.into();
        assert_eq!(dispatch("invocation", &i), Err("SEAL_SPENT".into()));
    }
    i.as_object_mut().unwrap().remove("expect_zero_closures");
    i["journal"]["initial_entries"][0]["body"]["boundary_height"] = (spend - 1).into();
    assert_eq!(dispatch("invocation", &i), Ok("ADMIT"));
}

fn replace_frame(chain: &mut Value, name: &str, index: usize, frame: String) {
    let update = &mut chain["names"][name]["updates"][index];
    let old = update["opreturn_hex"].as_str().unwrap().to_owned();
    let txid = update["txid"].as_str().unwrap().to_owned();
    update["opreturn_hex"] = json!(frame);
    let output = chain["txs"][txid]["outputs"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .find(|out| out["script_pubkey_hex"] == old)
        .unwrap();
    output["script_pubkey_hex"] = json!(frame);
}

#[test]
fn capped_rebind_never_reads_truncated_target_of_consented_proposal() {
    let mut i = input(
        "01-wire-identity-origin",
        "d27-sbug010-17th-0x13-truncated-b2-reg-inert-admit",
    );
    let chain = &mut i["chain"];
    let name = "id/alice-v1";
    let proposals: Vec<_> = chain["names"][name]["updates"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, u)| {
            u["opreturn_hex"]
                .as_str()
                .is_some_and(|f| f.starts_with("6a05534c4e4b13"))
        })
        .map(|(n, u)| (n, u.clone()))
        .collect();
    assert_eq!(proposals.len(), 17);
    let (last_index, last) = &proposals[16];
    let previous = &proposals[15].1;
    let last_id = last["txid"].as_str().unwrap();
    // Make Step 2 pass the independent consent check in SPEC-04 §5.3(1)(iv).
    // Supply a second distinct consent coin from the final confirmed T_offer.
    let mut consent = chain["txs"][previous["txid"].as_str().unwrap()]["inputs"][1].clone();
    let offer = &mut chain["txs"][consent["prev_txid"].as_str().unwrap()];
    let mut coin = offer["outputs"][consent["prev_vout"].to_string()].clone();
    coin["spent_by_txid"] = json!(last_id);
    assert!(offer["outputs"].get("2").is_none());
    offer["outputs"]["2"] = coin;
    consent["prev_vout"] = json!(2);
    chain["txs"][last_id]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(consent);
    let mut frame = hex::decode(last["opreturn_hex"].as_str().unwrap()).unwrap();
    let prior_frame = hex::decode(previous["opreturn_hex"].as_str().unwrap()).unwrap();
    frame[41..77].copy_from_slice(&prior_frame[41..77]); // target registration, txid and vout
    replace_frame(chain, name, *last_index, hex::encode(frame));
    chain["names"]["id/alice-v2"]["history_truncated"] = json!(true);
    chain["names"]["id/alice-v2"]["first_error_height"] = last["confirmed_height"].clone();
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));

    // Turning just the first proposal into an inert OP_RETURN leaves 15 cancellations.
    replace_frame(&mut i["chain"], name, proposals[0].0, "6a0142".to_owned());
    assert_eq!(
        dispatch("origin_status", &i),
        Err("ORIGIN_STATUS_INCOMPLETE".into())
    );
}

#[test]
fn recovery_intercepts_a_simultaneous_cancel_only_if_it_opens() {
    let mut i = input(
        "01-wire-identity-origin",
        "d11-0x13-0x0c-intercept-phase3-wins-no-burn",
    );
    let recovery_seal =
        i["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"].clone();
    let chain = &mut i["chain"];
    let register = "id/alice-v1";
    let proposal = chain["names"][register]["updates"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let (recovery_id, recovery_tx) = chain["txs"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(_, tx)| {
            tx["inputs"].as_array().is_some_and(|items| {
                items.iter().any(|item| {
                    item["prev_txid"] == recovery_seal["txid"]
                        && item["prev_vout"] == recovery_seal["vout"]
                })
            })
        })
        .unwrap();
    let recovery_id = recovery_id.to_owned();
    let mut cancel = proposal.clone();
    for k in ["confirmed_height", "block_hash", "block_time"] {
        cancel[k] = recovery_tx[k].clone();
    }
    cancel["txid"] = json!("55".repeat(32));
    cancel["vout"] = json!(0);
    cancel["prev_input"]["txid"] = proposal["txid"].clone();
    cancel["prev_input"]["vout"] = proposal["vout"].clone();
    let bind_id = &proposal["opreturn_hex"].as_str().unwrap()[18..82];
    cancel["opreturn_hex"] = json!(format!("6a05534c4e4b102201{bind_id}00"));
    chain["names"][register]["updates"]
        .as_array_mut()
        .unwrap()
        .push(cancel);
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));

    // Burning the recovery seal leaves the pending voluntary binding eligible for cancellation.
    i["chain"]["txs"][recovery_id]["outputs"]
        .as_object_mut()
        .unwrap()
        .remove("0");
    i["expect_rebind_outcome"] = json!("cancelled_restored");
    i["expect_recovery_burned"] = json!(true);
    i["expect_active_name"] = json!(register);
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));
}

#[test]
fn recovery_target_name_must_be_valid_for_the_registry() {
    let mut i = input(
        "01-wire-identity-origin",
        "d11-0x13-0x0c-intercept-phase3-wins-no-burn",
    );
    let original = i["expect_active_name"].as_str().unwrap().to_owned();
    let invalid = original.to_ascii_uppercase();
    let old_bytes = hex::encode(original.as_bytes());
    let new_bytes = hex::encode(invalid.as_bytes());
    let chain = &mut i["chain"];
    let mut line = chain["names"]
        .as_object_mut()
        .unwrap()
        .remove(&original)
        .unwrap();
    for update in line["updates"].as_array_mut().unwrap() {
        let old = update["output_script_hex"].as_str().unwrap();
        let new = old.replace(&old_bytes, &new_bytes);
        assert_ne!(old, new);
        let txid = update["txid"].as_str().unwrap();
        let vout = update["vout"].to_string();
        if let Some(tx) = chain["txs"].get_mut(txid) {
            tx["outputs"][vout]["script_pubkey_hex"] = json!(new);
        }
        update["output_script_hex"] = json!(new);
    }
    chain["names"][invalid] = line;
    i["expect_active_name"] = json!("id/alice-v1");
    i["expect_recovery_outcome"] = json!("aborted_rec_invalid");
    assert_eq!(dispatch("origin_status", &i), Ok("ADMIT_AUTONOMOUS"));
}

#[test]
fn ended_subject_precedes_inflight_recovery_at_live_and_historical_heights() {
    let suite = "01-wire-identity-origin";
    let pending = input(suite, "branch-recovery-delay-not-elapsed");
    let mut i = input(suite, "d7-bnd-status-spend-depth-eq-2-subject-ended");
    assert_eq!(
        i["origin_bundle"]["origin"],
        pending["origin_bundle"]["origin"]
    );
    let origin = &pending["origin_bundle"]["origin"]["payload"];
    let recovery = &origin["name_recovery"]["recovery_seal"];
    let status = &origin["status_seal"];
    // Combine the two independently confirmed spends of this origin's distinct seals.
    for field in ["txs", "blocks", "names"] {
        for (key, value) in pending["chain"][field].as_object().unwrap() {
            i["chain"][field]
                .as_object_mut()
                .unwrap()
                .entry(key)
                .or_insert_with(|| value.clone());
        }
    }
    let recovery_id = recovery["txid"].as_str().unwrap();
    let vout = recovery["vout"].to_string();
    i["chain"]["txs"][recovery_id]["outputs"][&vout] =
        pending["chain"]["txs"][recovery_id]["outputs"][&vout].clone();
    i["origin_bundle"]["recovery_bindings"] = pending["origin_bundle"]["recovery_bindings"].clone();
    assert_eq!(dispatch("origin_status", &i), Err("SUBJECT_ENDED".into()));
    i["at_height"] = i["chain"]["tip_height"].clone();
    assert_eq!(dispatch("origin_status", &i), Err("SUBJECT_ENDED".into()));
    i.as_object_mut().unwrap().remove("at_height");
    let status_id = status["txid"].as_str().unwrap();
    let spender = i["chain"]["txs"][status_id]["outputs"][status["vout"].to_string()]
        .as_object_mut()
        .unwrap()
        .remove("spent_by_txid")
        .unwrap();
    i["chain"]["txs"]
        .as_object_mut()
        .unwrap()
        .remove(spender.as_str().unwrap());
    assert_eq!(
        dispatch("origin_status", &i),
        Err("RECOVERY_FORBIDDEN".into())
    );
    i["journal"] = input(suite, "d8-mk-origin-persisted-closure")["journal"].take();
    i["origin_bundle"]
        .as_object_mut()
        .unwrap()
        .remove("name_binding_txid");
    assert_eq!(dispatch("origin_status", &i), Err("SUBJECT_ENDED".into()));
}
