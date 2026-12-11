use super::*;
use std::{fs::File, io::BufReader, path::Path, sync::LazyLock};

fn fixture(id: &str) -> Value {
    static SUITE: LazyLock<Value> = LazyLock::new(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../vectors/security-conformance-03-grants-sessions-modules.json");
        serde_json::from_reader(BufReader::new(File::open(path).unwrap())).unwrap()
    });
    SUITE["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["inputs"]
        .clone()
}

#[test]
fn bearer_verifies_path_length_and_grant_ids() {
    let mut i = fixture("d17-mut-bearer-session-nbh-eq-recent-admit");
    i["enabled_modules"] = json!(["bearer-sessions"]);
    assert_eq!(crate::dispatch("bearer_session", &i), Ok("ADMIT"));
    let token = i["journal"]["sessions"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    let path = i["journal"]["sessions"][&token]["proof_path"].clone();
    let mut wrong_id = path.clone();
    wrong_id[0]["grant_id"] = json!("ff".repeat(32));
    for bad_path in [wrong_id, json!([path[0], path[0]])] {
        i["journal"]["sessions"][&token]["proof_path"] = bad_path;
        assert_eq!(
            crate::dispatch("bearer_session", &i),
            Err("SESSION_INVALID".into())
        );
    }
}

#[test]
fn checkpoint_root_expectation_detects_a_wrong_id() {
    let mut i = fixture("d27-sbug021-root-seq1-honest-reanchor-updates-lrh");
    assert_eq!(crate::dispatch("multi_step_journal", &i), Ok("ADMIT"));
    i["steps"][2]["expect_root_log_id"] = json!("ff".repeat(32));
    assert!(crate::dispatch("multi_step_journal", &i).is_err());
}

#[test]
fn log_freezes_with_distinct_minimum_root_heights_survive_restart() {
    let mut journal =
        Journal::from_seed(&json!({"journal_id":"11".repeat(32)}), &Value::Null).unwrap();
    let txid = "22".repeat(32);
    let mut closure = json!({"observed_height":99, "observed_at":100, "cause":"CRED_ISSUER_CLOSED",
        "subject":{"subject_kind":"log_seal","name":"id/alice","registration":{"txid":txid,"vout":0},"cutoff_height":50}});
    let prefix = format!("log_seal:CRED_ISSUER_CLOSED:id/alice:{txid}:0:*");
    for floor in [None, Some(0), Some(25)] {
        if let Some(h) = floor {
            closure["subject"]["min_log_root_height"] = json!(h);
        }
        let expected = floor
            .map(|h| format!("{prefix}:mrh={h}"))
            .unwrap_or_else(|| prefix.clone());
        assert_eq!(closure_key(&closure), expected);
        journal.record_closure(&closure).unwrap();
        journal.record_closure(&closure).unwrap();
        assert!(journal.closures.contains_key(&expected));
    }
    assert_eq!(journal.pos, 3);
    let replayed = operations::reopen(&journal, &Value::Null).unwrap();
    assert_eq!(replayed.closures, journal.closures);
}

#[test]
fn witnessed_restart_reconciles_reservations_journal_and_receipt() {
    let i = fixture("d9-b2-crossed-order-settlements-golden-order-admit");
    let mut journal = Journal::from_seed(&json!({"journal_id":i["journal_id"]}), &i).unwrap();
    assert_eq!(admission::invocation(&i, &mut journal), Ok("ADMIT"));
    assert_eq!(
        operations::settle(&mut journal, &i["receipt_env"], &i),
        Ok("ADMIT")
    );
    operations::reopen(&journal, &i).unwrap();
    let entry = journal.entries.last().unwrap();
    let lines = entry["body"]["settlements"].as_array().unwrap();
    let mut different_amount = lines.clone();
    different_amount[0]["released"] = json!("511");
    let mut different_bucket = lines.clone();
    different_bucket[0]["bucket_id"] = json!("blk:0");
    let mut duplicate = lines.clone();
    duplicate[0] = duplicate[1].clone();
    let mut reordered = lines.clone();
    reordered.swap(0, 1);
    let missing = lines[1..].to_vec();
    for invalid in [
        different_amount,
        different_bucket,
        duplicate,
        reordered,
        missing,
    ] {
        let mut entries = journal.entries.clone();
        let tail = entries.last_mut().unwrap();
        tail["body"]["settlements"] = json!(invalid);
        // Model a self-consistent witness so a digest mismatch cannot explain the refusal.
        let mut preimage = hex::decode(tail["prev_commitment"].as_str().unwrap()).unwrap();
        preimage.extend(jcs(tail));
        let head = hex::encode(tagged("seallink-journal-step/1", &preimage));
        let snapshot = json!({"journal_id":journal.id,"network":journal.network,"genesis":journal.genesis,
            "witness_pos":journal.pos,"witness_commitment":head,"entries":entries,"receipt_store":journal.receipt_store});
        assert_eq!(run("replay_journal_tamper", &snapshot), Err(LOST.into()));
    }
}

#[test]
fn close_checks_backing_even_with_an_exempt_expiry_and_empty_quotas() {
    let mut i = fixture("d24-fix12-m10-session-close-after-expiry-plus3600-admit");
    i["enabled_modules"] = json!(["bearer-sessions"]);
    assert_eq!(crate::dispatch("session_lifecycle", &i), Ok("ADMIT"));
    let close = &mut i["steps"][1];
    let anchor = close["session_open"]["payload"]["proof_path"][0]["issuance_txid"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(close["chain"]["txs"]
        .as_object_mut()
        .unwrap()
        .remove(&anchor)
        .is_some());
    close["want_verdict"] = json!("REFUSE");
    close["want_refusal"] = json!("CHAIN_FRAME_INVALID");
    close["expect_zero_writes"] = json!(true);
    assert_eq!(crate::dispatch("session_lifecycle", &i), Ok("ADMIT"));
}

#[test]
fn projected_role_head_and_device_head_have_independent_write_skips() {
    let txid = "77".repeat(32);
    let seed_head = json!({"issuer_name":"id/alice","reg_key":format!("{txid}:0"),"seq":2,
        "scope_key":"11".repeat(32),"statement_kind":"profile-section","statement_id":"22".repeat(32)});
    let mut journal = Journal::from_seed(
        &json!({"journal_id":"33".repeat(32),"statement_heads":[seed_head]}),
        &Value::Null,
    )
    .unwrap();
    let mut body = seed_head;
    body.as_object_mut().unwrap().remove("reg_key");
    body["issuer_registration"] = json!({"txid":txid,"vout":0});
    body["signer_class"] = json!("role");
    assert_eq!(journal.check_statement_head(&body), Ok(true));
    body["signer_class"] = json!("device");
    assert_eq!(journal.check_statement_head(&body), Ok(false));
    journal.append("statement-head", &body).unwrap();
    assert_eq!(journal.check_statement_head(&body), Ok(true));
    body["seq"] = json!(1);
    assert_eq!(
        journal.check_statement_head(&body),
        Err("MANIFEST_ROLLBACK".into())
    );
}

#[test]
fn advancing_the_recovery_boundary_preserves_pending_and_cached_replay() {
    let mut i = fixture("d7-r1a-two-phase-late-receipt-restart-idempotent-admit");
    let iat = i["invocation"]["payload"]["iat"].as_u64().unwrap();
    let height = i["chain"]["tip_height"].as_u64().unwrap();
    i["chain"]["tip_header_time"] = json!(iat + 1);
    i["chain"]["tip_median_time_past"] = json!(iat + 1);
    i["chain"]["block_times"][height.to_string()] = json!(iat + 1);
    let recovery = json!({"kind":"recovery","body":{
        "prev_write_token":1,"new_write_token":2,"fenced_at":iat-8000,
        "boundary_height":height-12,"boundary_header_time":iat-1}});
    let seed = json!({"journal_id":i["journal_id"],"write_token":2,"initial_entries":[recovery]});
    let mut fresh = Journal::from_seed(&seed, &i).unwrap();
    let mut reserved = fresh.clone();
    assert_eq!(admission::invocation(&i, &mut reserved), Ok("ADMIT"));
    let boundary =
        json!({"block_height":height,"block_hash":i["chain"]["tip_hash"],"header_time":iat+1});
    for state in [&mut fresh, &mut reserved] {
        state.append("boundary", &boundary).unwrap();
    }
    fn retry_without_writes(j: &mut Journal, input: &Value, expected: Outcome) {
        let saved = (j.pos, j.head.clone());
        assert_eq!(admission::invocation(input, j), expected);
        assert_eq!((j.pos, j.head.clone()), saved);
    }
    retry_without_writes(&mut fresh, &i, Err("INVOKE_REPLAY".into()));
    retry_without_writes(&mut reserved, &i, Ok("UNCERTAIN"));
    assert_eq!(
        operations::settle(&mut reserved, &i["receipt_env"], &i),
        Ok("ADMIT")
    );
    let mut restarted = operations::reopen(&reserved, &i).unwrap();
    retry_without_writes(&mut restarted, &i, Ok("ADMIT"));
    let id = object_id(&i["invocation"]["payload"]);
    assert_eq!(restarted.cached_receipt(&id), Some(&i["receipt_env"]));
}
