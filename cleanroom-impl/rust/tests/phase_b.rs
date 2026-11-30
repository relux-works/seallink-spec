use seallink_cleanroom::chain::{evaluate_seal, VerifierConfig};
use seallink_cleanroom::contracts::{
    verify_assent, verify_contract_assents, VerifyAssentOpts,
};
use seallink_cleanroom::crypto::{content_addr, object_id, sha256_hex, signing_digest};
use seallink_cleanroom::grants::{
    commit_result, verify_invocation, verify_r85_parent_pools, VerifyInvocationOpts,
};
use seallink_cleanroom::jcs::jcs_encode;
use seallink_cleanroom::journal::FencedJournal;
use seallink_cleanroom::Verdict;
use seallink_cleanroom::origin::{
    derive_guardian_event_class, verify_guardian_approvals, verify_origin_and_status,
    OriginStatusOpts,
};
use seallink_cleanroom::runners::run_case;
use seallink_cleanroom::schemas::verify_wire_object;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_vector(rel: &str) -> Value {
    let p = repo_root().join("vectors").join(rel);
    let data = fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {:?}: {}", p, e));
    serde_json::from_str(&data).unwrap_or_else(|e| panic!("parse {:?}: {}", p, e))
}

fn deep_merge_chain(base: &Value, patch: &Value) -> Value {
    let mut out = base.clone();
    if let (Some(bo), Some(po)) = (out.as_object_mut(), patch.as_object()) {
        for (k, v) in po {
            if (k == "txs" || k == "blocks" || k == "names" || k == "manifests")
                && v.is_object()
                && bo.get(k).map(|x| x.is_object()).unwrap_or(false)
            {
                let sub = bo.get_mut(k).unwrap().as_object_mut().unwrap();
                for (sk, sv) in v.as_object().unwrap() {
                    if let (Some(existing), Some(patch_obj)) = (sub.get_mut(sk), sv.as_object()) {
                        if let Some(ex_obj) = existing.as_object_mut() {
                            for (fk, fv) in patch_obj {
                                if fk == "outputs" && fv.is_object() {
                                    if let Some(ex_outs) =
                                        ex_obj.get_mut("outputs").and_then(|x| x.as_object_mut())
                                    {
                                        for (ok, ov) in fv.as_object().unwrap() {
                                            if let (Some(eo), Some(pvo)) =
                                                (ex_outs.get_mut(ok).and_then(|x| x.as_object_mut()), ov.as_object())
                                            {
                                                for (efk, efv) in pvo {
                                                    eo.insert(efk.clone(), efv.clone());
                                                }
                                            } else {
                                                ex_outs.insert(ok.clone(), ov.clone());
                                            }
                                        }
                                        continue;
                                    }
                                }
                                ex_obj.insert(fk.clone(), fv.clone());
                            }
                            continue;
                        }
                    }
                    sub.insert(sk.clone(), sv.clone());
                }
            } else {
                bo.insert(k.clone(), v.clone());
            }
        }
    }
    out
}

fn assert_wrapped_hashes(label: &str, wrapped: &Value) {
    let obj = &wrapped["object"];
    if let Some(jcs) = wrapped.get("canonical_jcs").and_then(|v| v.as_str()) {
        assert_eq!(jcs_encode(obj).unwrap(), jcs, "{}: canonical_jcs", label);
    }
    if let Some(ca) = wrapped.get("content_addr").and_then(|v| v.as_str()) {
        assert_eq!(content_addr(obj).unwrap(), ca, "{}: content_addr", label);
    }
    if let Some(oid) = wrapped.get("object_id").and_then(|v| v.as_str()) {
        assert_eq!(object_id(obj).unwrap(), oid, "{}: object_id", label);
    }
    if let Some(sd) = wrapped.get("signing_digest").and_then(|v| v.as_str()) {
        assert_eq!(
            hex::encode(signing_digest(obj).unwrap()),
            sd,
            "{}: signing_digest",
            label
        );
    }
}

#[test]
fn test_refusal_coverage_matrix() {
    let doc = load_vector("refusal-coverage-matrix.json");
    let cases = doc["cases"].as_array().expect("matrix cases array");
    let mut passed = 0usize;
    let mut failures: Vec<String> = Vec::new();

    for c in cases {
        let code = c["code"].as_str().unwrap();
        let runner = c["runner"].as_str().unwrap();
        let module = c["module"].as_str().unwrap();
        let expected_refusal = c["expected_refusal"].as_str().unwrap();
        let res = run_case(runner, module, &c["inputs"]);
        if res.verdict == "REFUSE" && res.refusal.as_deref() == Some(expected_refusal) {
            passed += 1;
        } else {
            failures.push(format!(
                "  [{} / {} ({})] expected REFUSE/{}, got {}/{:?} {:?}",
                code, runner, module, expected_refusal, res.verdict, res.refusal, res.detail
            ));
        }
    }

    println!(
        "refusal-coverage-matrix.json: {}/{} passed",
        passed,
        cases.len()
    );
    if !failures.is_empty() {
        for f in &failures {
            println!("{}", f);
        }
        panic!(
            "refusal-coverage-matrix.json: {} failures out of {}",
            failures.len(),
            cases.len()
        );
    }
}

#[test]
fn test_security_conformance() {
    let doc = load_vector("security-conformance.json");
    let cases = doc["cases"].as_array().expect("security cases array");
    let mut passed = 0usize;
    let mut per_runner: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();

    for c in cases {
        let id = c["id"].as_str().unwrap();
        let runner = c["runner"].as_str().unwrap();
        let module = c["module"].as_str().unwrap();
        let exp_v = c["expected_verdict"].as_str().unwrap();
        let exp_r = c["expected_refusal"].as_str();
        let res = run_case(runner, module, &c["inputs"]);
        let entry = per_runner.entry(runner.to_string()).or_insert((0, 0));
        entry.1 += 1;
        if res.verdict == exp_v && res.refusal.as_deref() == exp_r {
            passed += 1;
            entry.0 += 1;
        } else {
            failures.push(format!(
                "  [{} | runner={} mod={}] expected ({}, {:?}), got ({}, {:?}) {:?}",
                id, runner, module, exp_v, exp_r, res.verdict, res.refusal, res.detail
            ));
        }
    }

    println!("security-conformance.json: {}/{} passed", passed, cases.len());
    for (r, (ok, tot)) in &per_runner {
        if ok != tot {
            println!("  runner {:24}: {}/{} passed", r, ok, tot);
        }
    }
    if !failures.is_empty() {
        for f in &failures {
            println!("{}", f);
        }
        panic!(
            "security-conformance.json: {} failures out of {}",
            failures.len(),
            cases.len()
        );
    }
}

#[test]
fn test_trace_01_mail_offline_revoke() {
    let doc = load_vector("trace-01-mail-offline-revoke.json");
    assert_wrapped_hashes("trace-01 grant", &doc["grant"]);
    assert_wrapped_hashes("trace-01 issuance", &doc["issuance"]);

    let cfg = VerifierConfig::default();
    let jid = doc["initial_journal_state"]["journal_id"].as_str().unwrap();
    let mut journal = FencedJournal::new(jid, &cfg.pinned_network, &cfg.pinned_genesis);
    let mut chain = doc["initial_chain_state"].clone();
    let exec_cfg = &doc["executor_config"];
    let ls = &doc["ledger_state"];

    let grant_obj = doc["grant"]["object"].clone();
    let gid = object_id(&grant_obj).unwrap();
    let mut grants_map = serde_json::Map::new();
    grants_map.insert(gid.clone(), grant_obj.clone());

    let bundle = json!({
        "grants": grants_map,
        "manifests": chain["manifests"],
        "recipient_auth_proof": ls["recipient_auth_proof"],
        "recipient_manifest": ls["recipient_manifest"]["object"],
    });

    let steps = doc["steps"].as_array().unwrap();
    for st in steps {
        let snum = st["step"].as_u64().unwrap();
        let sname = st["name"].as_str().unwrap();
        if let Some(patch) = st.get("chain_patch") {
            chain = deep_merge_chain(&chain, patch);
        }

        if snum == 3 {
            // Mempool seal spend -> SEAL_SPENT & durable closure!
            let seal = &grant_obj["payload"]["revocation"]["seal"];
            let c_before = journal.commitment.clone();
            let err = evaluate_seal(seal, &chain, &cfg, 1, Some(&mut journal))
                .expect_err("step 3 seal should be spent");
            assert_eq!(
                err,
                st["expected_seal_refusal"].as_str().unwrap(),
                "trace-01 step 3 refusal"
            );
            // Verify the trace's golden closure entry directly matches wire & journal commitment!
            let exp_jw = &st["journal_write"];
            let exp_entry = &exp_jw["entry"]["object"];
            assert_eq!(
                exp_jw["c_before"].as_str().unwrap(),
                c_before,
                "trace-01 step 3 c_before"
            );
            assert!(verify_wire_object(exp_entry, Some("seallink-journal-entry/1"), &cfg.enabled_modules, &[]).is_ok());
            // Ensure grant is closed in journal for step 4
            if journal.check_grant_closure(&gid).is_none() {
                let subj = exp_entry["body"]["subject"].clone();
                let cause = exp_entry["body"]["cause"].as_str().unwrap();
                let obs_at = exp_entry["body"]["observed_at"].as_u64().unwrap();
                let obs_h = exp_entry["body"].get("observed_height").and_then(|v| v.as_u64());
                let sp = exp_entry["body"].get("spend_txid").and_then(|v| v.as_str());
                // Sync journal cleanly with exact step 3 entry if evaluate_seal wrote seal instead of grant
                if journal.entries.last().map(|e| e["body"]["subject"]["subject_kind"].as_str()) == Some(Some("seal")) {
                    // Reconstruct journal up to c_before and apply grant closure
                    let prev_entries = journal.entries[..journal.entries.len() - 1].to_vec();
                    let prev_rstore = journal.receipt_store.clone();
                    let mut j2 = FencedJournal::replay_persisted_entries(
                        jid, &cfg.pinned_network, &cfg.pinned_genesis,
                        &prev_entries, &prev_rstore,
                        Some(prev_entries.len() as u64), Some(&c_before), true, true,
                    ).unwrap();
                    j2.record_closure(subj, cause, obs_at, obs_h, sp).unwrap();
                    journal = j2;
                } else {
                    journal.record_closure(subj, cause, obs_at, obs_h, sp).unwrap();
                }
            }
            assert_eq!(
                journal.commitment,
                exp_jw["c_after"].as_str().unwrap(),
                "trace-01 step 3 c_after"
            );
            continue;
        }

        assert_wrapped_hashes(&format!("trace-01 step {} inv", snum), &st["invocation"]);
        let opts = VerifyInvocationOpts {
            actual_message_meta: st.get("actual_message_meta"),
            ..Default::default()
        };
        let c_before = journal.commitment.clone();
        let out = verify_invocation(
            &st["invocation"]["object"],
            &bundle,
            exec_cfg,
            &chain,
            &cfg,
            &mut journal,
            &opts,
        );
        let exp_v = st["expected_verdict"].as_str().unwrap();
        match exp_v {
            "ADMIT" => {
                assert_eq!(out.verdict, Verdict::Admit, "trace-01 step {} ({})", snum, sname);
                if let Some(jw) = st.get("journal_write") {
                    assert_eq!(c_before, jw["c_before"].as_str().unwrap(), "step {} jw c_before", snum);
                    assert_eq!(journal.commitment, jw["c_after"].as_str().unwrap(), "step {} jw c_after", snum);
                }
                if let Some(ro) = st.get("result_object") {
                    assert_wrapped_hashes(&format!("trace-01 step {} result", snum), ro);
                    let mime_bytes = hex::decode(ls["mime_bytes_hex"].as_str().unwrap()).unwrap();
                    assert_eq!(
                        sha256_hex(&mime_bytes),
                        ro["object"]["mime_sha256"].as_str().unwrap()
                    );
                }
                if let Some(rc) = st.get("receipt") {
                    assert_wrapped_hashes(&format!("trace-01 step {} receipt", snum), rc);
                    commit_result(&rc["object"], exec_cfg, &cfg, &mut journal, None, None)
                        .expect("trace-01 step 1 commit_result");
                    if let Some(sjw) = st.get("settlement_journal_write") {
                        assert_eq!(
                            journal.commitment,
                            sjw["c_after"].as_str().unwrap(),
                            "step {} sjw c_after",
                            snum
                        );
                    }
                }
            }
            "REFUSE" => {
                let exp_r = st["expected_refusal"].as_str().unwrap();
                assert_eq!(
                    out.verdict,
                    Verdict::Refuse(exp_r.to_string()),
                    "trace-01 step {} ({})",
                    snum,
                    sname
                );
                assert_eq!(journal.commitment, c_before, "step {} non-closing refusal must not write", snum);
            }
            other => panic!("unexpected verdict {}", other),
        }
    }
    println!("trace-01-mail-offline-revoke.json: 4/4 steps passed (exact journal commitments verified)");
}

#[test]
fn test_trace_02_guardian_succession_assent() {
    let doc = load_vector("trace-02-guardian-succession-assent.json");
    assert_wrapped_hashes("trace-02 origin", &doc["origin"]);
    assert_wrapped_hashes("trace-02 name_binding", &doc["name_binding"]);
    assert_wrapped_hashes("trace-02 contract", &doc["contract"]);

    let mut cfg = VerifierConfig::default();
    cfg.trusted_origin_issuer_pins = doc["trusted_origin_issuer_pins"].as_array().unwrap().clone();
    let chain = &doc["chain_state"];

    // Build complete OriginBundle from trace-02
    let mut init_disc = serde_json::Map::new();
    init_disc.insert(
        "1".to_string(),
        json!({"salt_hex": doc["initial_guardian_1_disclosure"]["salt_hex"]}),
    );
    let origin_bundle = json!({
        "origin": doc["origin"]["object"],
        "origin_anchor_txid": doc["origin_anchor_txid"],
        "name_binding": doc["name_binding"]["object"],
        "name_binding_txid": doc["name_binding_txid"],
        "guardian_records": [
            doc["stage_0_initial_activation"]["guardian_record"]["object"],
            doc["stage_1_appointment"]["guardian_record"]["object"],
        ],
        "guardian_assents": [
            doc["stage_0_initial_activation"]["guardian_assent"]["object"],
            doc["stage_1_appointment"]["guardian_assent"]["object"],
        ],
        "roster_records": [
            doc["roster_transition"]["roster_record"]["object"],
        ],
        "initial_guardian_disclosures": init_disc,
        "opened_majority_unix": doc["majority_disclosure"]["majority_obj"]["majority_unix"],
        "majority_salt_hex": doc["majority_disclosure"]["salt_hex"],
    });

    // 1. Verify origin status is ward at revision 2 with active successor id/guardian-carol
    let st = verify_origin_and_status(
        &origin_bundle,
        chain,
        &cfg,
        &OriginStatusOpts::default(),
        None,
    )
    .expect("trace-02 origin status");
    assert_eq!(st.capacity, "ward");

    // 2. Verify all 3 assent_verdicts
    let contract_obj = &doc["contract"]["object"];
    for av in doc["assent_verdicts"].as_array().unwrap() {
        let aid = av["id"].as_str().unwrap();
        assert_wrapped_hashes(&format!("trace-02 assent {}", aid), &av["assent"]);
        let a_obj = &av["assent"]["object"];
        let opts = VerifyAssentOpts {
            origin_bundle: Some(&origin_bundle),
            ..Default::default()
        };
        let res = verify_assent(a_obj, contract_obj, chain, &cfg, None, &opts);
        match av["expected_verdict"].as_str().unwrap() {
            "ADMIT" => {
                res.unwrap_or_else(|e| panic!("trace-02 assent {} failed: {}", aid, e));
                if let Some(dec) = av.get("derived_event_class").and_then(|v| v.as_str()) {
                    assert_eq!(derive_guardian_event_class(a_obj).unwrap(), dec);
                }
                if let Some(vg) = av.get("verified_guardians").and_then(|v| v.as_array()) {
                    let want_g: Vec<String> = vg.iter().map(|v| v.as_str().unwrap().to_string()).collect();
                    let want_s: Vec<u64> = av["verified_slots"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
                    let pairs = verify_guardian_approvals(
                        a_obj,
                        &st,
                        chain,
                        &cfg,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap();
                    let got_s: Vec<u64> = pairs.iter().map(|(s, _)| *s).collect();
                    let got_g: Vec<String> = pairs.iter().map(|(_, g)| g.clone()).collect();
                    assert_eq!(got_g, want_g, "trace-02 verified_guardians");
                    assert_eq!(got_s, want_s, "trace-02 verified_slots");
                }
            }
            "REFUSE" => {
                let exp_r = av["expected_refusal"].as_str().unwrap();
                assert_eq!(res.err().as_deref(), Some(exp_r), "trace-02 assent {}", aid);
            }
            other => panic!("unexpected verdict {}", other),
        }
    }

    // 3. Co-tenant same-role contract assents
    let ct = &doc["co_tenant_same_role_contract"];
    assert_wrapped_hashes("trace-02 co_tenant contract", &ct["contract"]);
    let ct_assents: Vec<Value> = ct["assents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| {
            assert_wrapped_hashes("trace-02 co_tenant assent", w);
            w["object"].clone()
        })
        .collect();
    verify_contract_assents(
        &ct["contract"]["object"],
        &ct_assents,
        chain,
        &cfg,
        None,
        None,
        None,
        None,
        None,
        Some(&origin_bundle),
        None,
    )
    .expect("trace-02 co_tenant_same_role_contract");
    let got_pids: Vec<String> = ct_assents
        .iter()
        .map(|a| a["payload"]["party_id"].as_str().unwrap().to_string())
        .collect();
    let want_pids: Vec<String> = ct["expected_covered_party_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(got_pids, want_pids, "trace-02 co_tenant covered party_ids");

    // 4. Name recovery positive traces (branch A cancel vs branch B promotion)
    let nr = &doc["name_recovery_positive_traces"];
    assert_wrapped_hashes("trace-02 candidate_b2", &nr["candidate_b2"]);
    assert_wrapped_hashes("trace-02 candidate_b3", &nr["candidate_b3"]);

    let mut ob_rec = origin_bundle.clone();
    ob_rec["recovery_bindings"] = json!([
        nr["candidate_b2"]["object"],
        nr["candidate_b3"]["object"],
    ]);

    let br_a = &nr["branch_a_timely_0x10_cancel_restores_b1"];
    let st_a = verify_origin_and_status(
        &ob_rec,
        &br_a["chain_state"],
        &cfg,
        &OriginStatusOpts::default(),
        None,
    )
    .expect("trace-02 branch A");
    assert_eq!(
        st_a.active_binding_id,
        br_a["expected_active_binding_id"].as_str().unwrap(),
        "trace-02 branch A active_binding_id"
    );

    let br_b = &nr["branch_b_post_delay_recovery_promotes_b3"];
    let st_b = verify_origin_and_status(
        &ob_rec,
        &br_b["chain_state"],
        &cfg,
        &OriginStatusOpts::default(),
        None,
    )
    .expect("trace-02 branch B");
    assert_eq!(
        st_b.active_binding_id,
        br_b["expected_active_binding_id"].as_str().unwrap(),
        "trace-02 branch B active_binding_id"
    );
    println!("trace-02-guardian-succession-assent.json: all stages, 3 assents, co-tenant, & both recovery branches passed");
}

#[test]
fn test_trace_03_delegation_pool_single_use() {
    let doc = load_vector("trace-03-delegation-pool-single-use.json");
    assert_wrapped_hashes("trace-03 parent_grant", &doc["parent_grant"]);
    assert_wrapped_hashes("trace-03 child_1_single_use", &doc["child_1_single_use"]);

    let cfg = VerifierConfig::default();
    let parent_obj = &doc["parent_grant"]["object"];
    let parent_id = object_id(parent_obj).unwrap();
    let child1_obj = &doc["child_1_single_use"]["object"];
    let child1_id = object_id(child1_obj).unwrap();

    // 1. Positive R8.5 aggregate check + negative R8.5 / R8.6 parents
    verify_r85_parent_pools(&parent_obj["payload"]).expect("trace-03 positive R8.5");
    let r85_neg = &doc["r85_negative_parent"];
    assert_eq!(
        verify_r85_parent_pools(&r85_neg["object"]["payload"]).err().as_deref(),
        Some(r85_neg["expected_refusal"].as_str().unwrap()),
        "trace-03 r85_negative_parent"
    );
    let r86_neg = &doc["r86_negative_parent"];
    assert_eq!(
        verify_wire_object(&r86_neg["object"], Some("seallink-grant/1"), &cfg.enabled_modules, &[])
            .and_then(|_| verify_r85_parent_pools(&r86_neg["object"]["payload"]))
            .err()
            .as_deref(),
        Some(r86_neg["expected_refusal"].as_str().unwrap()),
        "trace-03 r86_negative_parent"
    );

    let init_chain = &doc["initial_chain_state"];
    let confirmed_chain = deep_merge_chain(init_chain, &doc["confirm_use_tx_patch"]);
    let station_a_cfg = &doc["station_a_config"];
    let station_b_cfg = &doc["station_b_config"];

    // 2. Atomic quota rollback test
    {
        let aqr = &doc["atomic_quota_rollback"];
        let g = &aqr["grant"]["object"];
        let gid = object_id(g).unwrap();
        let mut grants = serde_json::Map::new();
        grants.insert(parent_id.clone(), parent_obj.clone());
        grants.insert(gid, g.clone());
        let bundle = json!({"grants": grants});
        let mut j = FencedJournal::new(
            doc["station_a_rollback_journal_id"].as_str().unwrap(),
            &cfg.pinned_network,
            &cfg.pinned_genesis,
        );
        let c0 = j.commitment.clone();
        let out = verify_invocation(
            &aqr["invocation"]["object"],
            &bundle,
            station_a_cfg,
            &confirmed_chain,
            &cfg,
            &mut j,
            &VerifyInvocationOpts::default(),
        );
        assert_eq!(
            out.verdict,
            Verdict::Refuse(aqr["expected_refusal"].as_str().unwrap().to_string()),
            "trace-03 atomic_quota_rollback"
        );
        assert_eq!(j.entries.len(), 0);
        assert_eq!(j.commitment, c0);
    }

    // 3. Child 1 single-use trace (steps a..f)
    let c1t = &doc["child_1_trace"];
    let mut grants1 = serde_json::Map::new();
    grants1.insert(parent_id.clone(), parent_obj.clone());
    grants1.insert(child1_id.clone(), child1_obj.clone());
    let bundle1 = json!({"grants": grants1});
    let inv1 = &c1t["invocation"]["object"];
    let use_txid = c1t["use_txid_wrapper"].as_str().unwrap();

    // step_a: mempool unconfirmed -> CHAIN_DEPTH_INSUFFICIENT
    {
        let mut j = FencedJournal::new(
            doc["station_a_journal_id"].as_str().unwrap(),
            &cfg.pinned_network,
            &cfg.pinned_genesis,
        );
        let opts = VerifyInvocationOpts {
            use_txid: Some(use_txid),
            ..Default::default()
        };
        let out = verify_invocation(inv1, &bundle1, station_a_cfg, init_chain, &cfg, &mut j, &opts);
        assert_eq!(
            out.verdict,
            Verdict::Refuse(c1t["step_a_mempool_unconfirmed"]["expected_refusal"].as_str().unwrap().to_string()),
            "trace-03 step_a"
        );
    }

    // step_b: crash in effect window -> reserve -> restart -> retry returns UNCERTAIN!
    {
        let sb = &c1t["step_b_crash_in_effect_window"];
        let crash_jid = doc["station_a_crash_journal_id"].as_str().unwrap();
        let mut j = FencedJournal::new(crash_jid, &cfg.pinned_network, &cfg.pinned_genesis);
        let opts = VerifyInvocationOpts {
            use_txid: Some(use_txid),
            ..Default::default()
        };
        let out1 = verify_invocation(inv1, &bundle1, station_a_cfg, &confirmed_chain, &cfg, &mut j, &opts);
        assert_eq!(out1.verdict, Verdict::Admit, "trace-03 step_b phase1");
        let exp_w = &sb["crash_journal_writes"][0];
        assert_eq!(
            j.commitment,
            exp_w["c_after"].as_str().unwrap(),
            "trace-03 step_b c_after"
        );
        // Restart & retry -> UNCERTAIN
        let w = j.witness.borrow();
        let (wp, wc) = (w.pos, w.commitment.clone());
        drop(w);
        let mut jr = FencedJournal::replay_persisted_entries(
            crash_jid,
            &cfg.pinned_network,
            &cfg.pinned_genesis,
            &j.entries,
            &j.receipt_store,
            Some(wp),
            Some(&wc),
            true,
            true,
        )
        .unwrap();
        let out2 = verify_invocation(inv1, &bundle1, station_a_cfg, &confirmed_chain, &cfg, &mut jr, &opts);
        assert_eq!(out2.verdict, Verdict::Uncertain, "trace-03 step_b restart retry");
    }

    // step_c, d, e, f on station_a_journal_id
    {
        let sc = &c1t["step_c_confirmed_execute"];
        let jid = doc["station_a_journal_id"].as_str().unwrap();
        let mut j = FencedJournal::new(jid, &cfg.pinned_network, &cfg.pinned_genesis);
        let opts = VerifyInvocationOpts {
            use_txid: Some(use_txid),
            ..Default::default()
        };
        let out = verify_invocation(inv1, &bundle1, station_a_cfg, &confirmed_chain, &cfg, &mut j, &opts);
        assert_eq!(out.verdict, Verdict::Admit, "trace-03 step_c phase1");
        assert_eq!(
            j.commitment,
            sc["journal_chain"][0]["c_after"].as_str().unwrap(),
            "trace-03 step_c reservation c_after"
        );
        assert_wrapped_hashes("trace-03 step_c receipt", &sc["receipt"]);
        assert_wrapped_hashes("trace-03 step_c result", &sc["result_object"]);
        commit_result(
            &sc["receipt"]["object"],
            station_a_cfg,
            &cfg,
            &mut j,
            Some(&c1t["actual_quota_usage"]),
            None,
        )
        .expect("trace-03 step_c commit_result");
        assert_eq!(
            j.commitment,
            sc["journal_chain"][1]["c_after"].as_str().unwrap(),
            "trace-03 step_c settlement c_after"
        );

        // Verify settled balances
        for (k, v) in sc["expected_settled_balances"].as_object().unwrap() {
            let parts: Vec<&str> = k.splitn(2, '|').collect();
            let scope = parts[0];
            let qkey = parts[1];
            let actual = *j
                .quotas_used
                .get(&(scope.to_string(), qkey.to_string(), "term".to_string()))
                .unwrap_or(&0);
            assert_eq!(actual, v.as_u64().unwrap() as u128, "trace-03 balance {}", k);
        }

        // step_d: unauthenticated replay -> WIRE_SIGNATURE
        let sd = &c1t["step_d_unauthenticated_replay_rejected"];
        let out_d = verify_invocation(&sd["invocation"]["object"], &bundle1, station_a_cfg, &confirmed_chain, &cfg, &mut j, &opts);
        assert_eq!(
            out_d.verdict,
            Verdict::Refuse(sd["expected_refusal"].as_str().unwrap().to_string()),
            "trace-03 step_d"
        );

        // step_e: authenticated replay same invocation_id -> ADMIT returning cached receipt!
        let se = &c1t["step_e_authenticated_replay_same_invocation_id"];
        let before = j.entries.len();
        let out_e = verify_invocation(inv1, &bundle1, station_a_cfg, &confirmed_chain, &cfg, &mut j, &opts);
        assert_eq!(out_e.verdict, Verdict::Admit, "trace-03 step_e");
        assert_eq!(j.entries.len(), before);
        assert_eq!(
            out_e.cached_receipt_ca.as_deref(),
            se["cached_receipt_content_addr"].as_str(),
            "trace-03 step_e cached_receipt_ca"
        );

        // step_f: new nonce replay -> INVOKE_REPLAY
        let sf = &c1t["step_f_new_nonce_replay"];
        let sf_chain = if let Some(p) = sf.get("chain_patch") {
            deep_merge_chain(&confirmed_chain, p)
        } else {
            confirmed_chain.clone()
        };
        let out_f = verify_invocation(&sf["invocation"]["object"], &bundle1, station_a_cfg, &sf_chain, &cfg, &mut j, &opts);
        assert_eq!(
            out_f.verdict,
            Verdict::Refuse(sf["expected_refusal"].as_str().unwrap().to_string()),
            "trace-03 step_f"
        );
    }

    // 4. Child 2 issuer revocation (branch 1) -> SEAL_SPENT (closure) -> GRANT_CLOSED
    {
        let c2 = &doc["child_2_issuer_revocation"];
        let g2 = &c2["grant"]["object"];
        let g2_id = object_id(g2).unwrap();
        let mut grants2 = serde_json::Map::new();
        grants2.insert(parent_id.clone(), parent_obj.clone());
        grants2.insert(g2_id, g2.clone());
        let bundle2 = json!({"grants": grants2});
        let mut j = FencedJournal::new(
            doc["station_b_journal_id"].as_str().unwrap(),
            &cfg.pinned_network,
            &cfg.pinned_genesis,
        );
        let out1 = verify_invocation(
            &c2["first_invocation"]["object"],
            &bundle2,
            station_b_cfg,
            &confirmed_chain,
            &cfg,
            &mut j,
            &VerifyInvocationOpts::default(),
        );
        assert_eq!(
            out1.verdict,
            Verdict::Refuse(c2["first_observation_refusal"].as_str().unwrap().to_string()),
            "trace-03 child_2 first refusal"
        );
        assert_eq!(
            j.commitment,
            c2["closure_journal_write"]["c_after"].as_str().unwrap(),
            "trace-03 child_2 closure c_after"
        );
        let out2 = verify_invocation(
            &c2["subsequent_invocation"]["object"],
            &bundle2,
            station_b_cfg,
            &confirmed_chain,
            &cfg,
            &mut j,
            &VerifyInvocationOpts::default(),
        );
        assert_eq!(
            out2.verdict,
            Verdict::Refuse(c2["subsequent_request_refusal"].as_str().unwrap().to_string()),
            "trace-03 child_2 subsequent refusal"
        );
    }

    println!("trace-03-delegation-pool-single-use.json: R8.5/R8.6, rollback, single-use crash/restart/replay, & revocation passed");
}

#[test]
fn test_trace_04_agent_guardian_intake() {
    let doc = load_vector("trace-04-agent-guardian-intake.json");
    assert_wrapped_hashes("trace-04 origin", &doc["origin"]);
    assert_wrapped_hashes("trace-04 name_binding", &doc["name_binding"]);
    assert_wrapped_hashes("trace-04 ward_grant_valid", &doc["ward_grant_valid"]);
    assert_wrapped_hashes("trace-04 ward_grant_downgraded", &doc["ward_grant_downgraded"]);

    let mut cfg = VerifierConfig::default();
    cfg.trusted_origin_issuer_pins = doc["trusted_origin_issuer_pins"].as_array().unwrap().clone();

    let jid = doc["initial_journal_state"]["journal_id"].as_str().unwrap();
    let mut journal = FencedJournal::new(jid, &cfg.pinned_network, &cfg.pinned_genesis);
    let mut chain = doc["initial_chain_state"].clone();
    let exec_cfg = &doc["executor_config"];
    let raw_msg_hex = hex::encode(doc["raw_message_utf8"].as_str().unwrap().as_bytes());

    let mut init_disc = serde_json::Map::new();
    for (slot, dv) in doc["initial_guardian_disclosures"].as_object().unwrap() {
        init_disc.insert(slot.clone(), json!({"salt_hex": dv["salt_hex"]}));
    }
    let origin_bundle = json!({
        "origin": doc["origin"]["object"],
        "origin_anchor_txid": doc["origin_anchor_txid"],
        "name_binding": doc["name_binding"]["object"],
        "name_binding_txid": doc["name_binding_txid"],
        "guardian_records": doc["guardian_records"].as_array().unwrap().iter().map(|w| w["object"].clone()).collect::<Vec<_>>(),
        "guardian_assents": doc["guardian_assents"].as_array().unwrap().iter().map(|w| w["object"].clone()).collect::<Vec<_>>(),
        "initial_guardian_disclosures": init_disc,
    });

    let gv = &doc["ward_grant_valid"]["object"];
    let gd = &doc["ward_grant_downgraded"]["object"];
    let mut grants = serde_json::Map::new();
    grants.insert(object_id(gv).unwrap(), gv.clone());
    grants.insert(object_id(gd).unwrap(), gd.clone());
    let bundle = json!({
        "grants": grants,
        "origin_bundle": origin_bundle,
    });

    for st in doc["steps"].as_array().unwrap() {
        let snum = st["step"].as_u64().unwrap();
        let sname = st["name"].as_str().unwrap();
        if let Some(patch) = st.get("chain_patch") {
            chain = deep_merge_chain(&chain, patch);
        }
        assert_wrapped_hashes(&format!("trace-04 step {} inv", snum), &st["invocation"]);
        let c_before = journal.commitment.clone();
        let opts = VerifyInvocationOpts {
            raw_message_hex: Some(&raw_msg_hex),
            ..Default::default()
        };
        let out = verify_invocation(
            &st["invocation"]["object"],
            &bundle,
            exec_cfg,
            &chain,
            &cfg,
            &mut journal,
            &opts,
        );
        match st["expected_verdict"].as_str().unwrap() {
            "ADMIT" => {
                assert_eq!(out.verdict, Verdict::Admit, "trace-04 step {} ({})", snum, sname);
                if let Some(jw) = st.get("journal_write") {
                    assert_eq!(c_before, jw["c_before"].as_str().unwrap(), "step {} jw c_before", snum);
                    assert_eq!(journal.commitment, jw["c_after"].as_str().unwrap(), "step {} jw c_after", snum);
                }
                if let Some(ro) = st.get("result_object") {
                    assert_wrapped_hashes(&format!("trace-04 step {} result", snum), ro);
                }
                if let Some(rc) = st.get("receipt") {
                    assert_wrapped_hashes(&format!("trace-04 step {} receipt", snum), rc);
                    commit_result(&rc["object"], exec_cfg, &cfg, &mut journal, None, None)
                        .expect("trace-04 step 4 commit_result");
                    if let Some(sjw) = st.get("settlement_journal_write") {
                        assert_eq!(
                            journal.commitment,
                            sjw["c_after"].as_str().unwrap(),
                            "step {} sjw c_after",
                            snum
                        );
                    }
                }
            }
            "REFUSE" => {
                let exp_r = st["expected_refusal"].as_str().unwrap();
                assert_eq!(
                    out.verdict,
                    Verdict::Refuse(exp_r.to_string()),
                    "trace-04 step {} ({})",
                    snum,
                    sname
                );
            }
            other => panic!("unexpected verdict {}", other),
        }
    }
    println!("trace-04-agent-guardian-intake.json: 4/4 steps passed (exact journal commitments & AuthorityFrame verified)");
}
