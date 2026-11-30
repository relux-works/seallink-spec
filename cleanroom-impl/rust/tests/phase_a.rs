use seallink_cleanroom::constraints::{predicate_match, predicate_narrows};
use seallink_cleanroom::crypto::{
    artifact_target_id, build_sshsig_preimage, clause_commit, compute_log_id, content_addr,
    decode_hex32, is_valid_x25519_pk, journal_c0, journal_next_commit, log_entry_digest,
    object_id, signing_digest, verify_ed25519_strict, verify_ssh_ed25519,
};
use seallink_cleanroom::jcs::{jcs_encode, parse_jcs_bytes};
use seallink_cleanroom::ledger::{
    compile_script_policy, compute_namecoin_next_bits, decode_opreturn, encode_csv_cscriptnum,
    encode_opreturn, namecoin_retarget_ancestor_height, parse_name_output,
    verify_namecoin_header_pow, OpReturnDecoded,
};
use seallink_cleanroom::merkle::{
    fsverity_sha256_digest, merkle_batch_build, merkle_batch_verify, parse_merkle_steps,
    rfc9162_empty_root, rfc9162_leaf, rfc9162_mth, rfc9162_peaks, rfc9162_verify_inclusion,
    salted_set_merkle_build, salted_set_merkle_verify, smt256_defaults, smt256_verify, Smt256,
};
use seallink_cleanroom::schemas::{
    default_core_modules, repo_root, validate_guardian_policy, verify_wire_bytes,
    verify_wire_object, REGISTRIES,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

fn load_vector(name: &str) -> Value {
    let path = repo_root().join("vectors").join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("failed to parse {}: {}", path.display(), e))
}

#[test]
fn test_wire_jcs_and_hashes() {
    let doc = load_vector("wire-jcs-and-hashes.json");
    let core_mods = default_core_modules();
    let mut fido_mods = default_core_modules();
    fido_mods.insert("webauthn-fido2".to_string());

    // 1. jcs_positive
    let mut count = 0usize;
    for case in doc["jcs_positive"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let input = case["input_utf8"].as_str().unwrap();
        let parsed = parse_jcs_bytes(input.as_bytes(), None, false)
            .unwrap_or_else(|e| panic!("jcs_positive {} failed with {}", id, e));
        let re = jcs_encode(&parsed).unwrap();
        assert_eq!(re, input, "jcs_positive {} roundtrip mismatch", id);
        count += 1;
    }
    assert_eq!(count, 5);

    // 2. jcs_negative
    count = 0;
    for case in doc["jcs_negative"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let raw = hex::decode(case["input_hex"].as_str().unwrap()).unwrap();
        let expected = case["expected_refusal"].as_str().unwrap();
        let err = parse_jcs_bytes(&raw, None, false)
            .expect_err(&format!("jcs_negative {} unexpectedly passed", id));
        assert_eq!(err, expected, "jcs_negative {} refusal mismatch", id);
        count += 1;
    }
    assert!(count >= 20);

    // 3. clause_commitment
    let cc = &doc["clause_commitment"];
    let c_jcs = jcs_encode(&cc["clause_obj"]).unwrap();
    assert_eq!(
        hex::encode(c_jcs.as_bytes()),
        cc["clause_jcs_hex"].as_str().unwrap()
    );
    let commit = clause_commit(cc["salt_hex"].as_str().unwrap(), &cc["clause_obj"]).unwrap();
    assert_eq!(commit, cc["commitment_hex"].as_str().unwrap());

    // 4. journal_commit_vectors
    let jcv = &doc["journal_commit_vectors"];
    let jid = jcv["journal_id"].as_str().unwrap();
    let mut c = journal_c0(jid).unwrap();
    assert_eq!(c, jcv["c0"].as_str().unwrap(), "journal c0 mismatch");
    for step in jcv["steps"].as_array().unwrap() {
        let id = step["id"].as_str().unwrap();
        c = journal_next_commit(&c, &step["entry"]).unwrap();
        assert_eq!(
            c,
            step["c_after"].as_str().unwrap(),
            "journal step {} mismatch",
            id
        );
    }

    // 5. three_hashes_and_signatureset
    let th = &doc["three_hashes_and_signatureset"];
    for key in ["envelope_2of3_subset_ab", "envelope_2of3_subset_ac"] {
        let item = &th[key];
        let obj = &item["object"];
        let canon = item["canonical_jcs"].as_str().unwrap();
        assert_eq!(jcs_encode(obj).unwrap(), canon, "{} jcs mismatch", key);
        assert_eq!(
            object_id(obj).unwrap(),
            item["object_id"].as_str().unwrap(),
            "{} id mismatch",
            key
        );
        assert_eq!(
            hex::encode(signing_digest(obj).unwrap()),
            item["signing_digest"].as_str().unwrap(),
            "{} digest mismatch",
            key
        );
        assert_eq!(
            content_addr(obj).unwrap(),
            item["content_addr"].as_str().unwrap(),
            "{} content_addr mismatch",
            key
        );
        verify_wire_bytes(canon.as_bytes(), Some("seallink-grant/1"), &core_mods, &[])
            .unwrap_or_else(|e| panic!("{} wire verify failed: {}", key, e));
    }
    for case in th["negative_signaturesets"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected_refusal"].as_str().unwrap();
        let err = verify_wire_object(&case["object"], None, &core_mods, &[])
            .expect_err(&format!("negative_signaturesets {} unexpectedly passed", id));
        assert_eq!(err, expected, "negative_signaturesets {} refusal mismatch", id);
    }

    // 6. device_signature_algorithms
    let dsa = &doc["device_signature_algorithms"];
    for (key, is_fido) in [
        ("owner_command_ed25519", false),
        ("owner_command_p256_low_s", false),
        ("owner_command_ssh_ed25519", false),
        ("owner_command_fido2_es256", true),
        ("owner_command_fido2_eddsa", true),
    ] {
        let item = &dsa[key];
        let obj = &item["object"];
        let canon = item["canonical_jcs"].as_str().unwrap();
        assert_eq!(jcs_encode(obj).unwrap(), canon, "{} jcs mismatch", key);
        assert_eq!(
            object_id(obj).unwrap(),
            item["object_id"].as_str().unwrap(),
            "{} id mismatch",
            key
        );
        assert_eq!(
            hex::encode(signing_digest(obj).unwrap()),
            item["signing_digest"].as_str().unwrap(),
            "{} digest mismatch",
            key
        );
        assert_eq!(
            content_addr(obj).unwrap(),
            item["content_addr"].as_str().unwrap(),
            "{} content_addr mismatch",
            key
        );
        if is_fido {
            let err = verify_wire_bytes(
                canon.as_bytes(),
                Some("seallink-owner-command/1"),
                &core_mods,
                &[],
            )
            .expect_err(&format!(
                "{} should refuse ACTION_UNSUPPORTED when fido2 disabled",
                key
            ));
            assert_eq!(err, "ACTION_UNSUPPORTED", "{} module gate mismatch", key);
            verify_wire_bytes(
                canon.as_bytes(),
                Some("seallink-owner-command/1"),
                &fido_mods,
                &[],
            )
            .unwrap_or_else(|e| panic!("{} failed with fido2 enabled: {}", key, e));
        } else {
            verify_wire_bytes(
                canon.as_bytes(),
                Some("seallink-owner-command/1"),
                &core_mods,
                &[],
            )
            .unwrap_or_else(|e| panic!("{} failed under core: {}", key, e));
        }
    }

    // 7. ed25519_speccheck
    for case in doc["ed25519_speccheck"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let msg = hex::decode(case["msg_hex"].as_str().unwrap()).unwrap();
        let pk = case["pubkey_hex"].as_str().unwrap();
        let sig = case["sig_hex"].as_str().unwrap();
        let exp = case["expected_valid"].as_bool().unwrap();
        assert_eq!(
            verify_ed25519_strict(pk, &msg, sig),
            exp,
            "ed25519_speccheck {} mismatch",
            id
        );
    }

    // 8. artifact_and_log_primitives
    let alp = &doc["artifact_and_log_primitives"];

    // 8a. artifact_target_ids
    for case in alp["artifact_target_ids"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let ai = &case["artifact_identity"];
        let tid = artifact_target_id(
            ai["scheme"].as_str().unwrap(),
            ai["digest"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            tid,
            case["target_id"].as_str().unwrap(),
            "artifact_target_id {}",
            id
        );
    }

    // 8b. fsverity_sha256_linux
    for case in alp["fsverity_sha256_linux"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let data: Vec<u8> = if let Some(h) = case.get("data_hex").and_then(|v| v.as_str()) {
            hex::decode(h).unwrap()
        } else if let Some(pat) = case.get("data_pattern") {
            let b = pat["byte"].as_u64().unwrap() as u8;
            let len = pat["length"].as_u64().unwrap() as usize;
            vec![b; len]
        } else if case.get("pattern").and_then(|v| v.as_str()) == Some("4096*0x41 || 100*0x42") {
            let mut v = vec![0x41u8; 4096];
            v.extend(std::iter::repeat(0x42u8).take(100));
            v
        } else {
            panic!("unknown fsverity test pattern in {}", id);
        };
        assert_eq!(data.len(), case["data_len"].as_u64().unwrap() as usize);
        let got = hex::encode(fsverity_sha256_digest(&data));
        assert_eq!(got, case["digest"].as_str().unwrap(), "fsverity {}", id);
    }

    // 8c. loc_type_frames
    for case in alp["loc_type_frames"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let action_hex = case["action"].as_str().unwrap();
        let action_byte = u8::from_str_radix(action_hex.trim_start_matches("0x"), 16).unwrap();
        let commitment = decode_hex32(case["commitment"].as_str().unwrap()).unwrap();
        let loc_type = case["loc_type_byte"].as_u64().unwrap() as u8;
        let loc_bytes = hex::decode(case["locator_hex"].as_str().unwrap()).unwrap();
        let ptr_opt = if loc_bytes.is_empty() {
            None
        } else {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&loc_bytes);
            Some(arr)
        };
        let encoded =
            encode_opreturn(action_byte, &commitment, loc_type, ptr_opt.as_ref(), None).unwrap();
        let expected_spk = hex::decode(case["script_pubkey_hex"].as_str().unwrap()).unwrap();
        assert_eq!(encoded, expected_spk, "loc_type_frame encode {}", id);
        let decoded = decode_opreturn(&expected_spk).unwrap();
        match decoded {
            OpReturnDecoded::Frame(f) => {
                assert_eq!(f.action, action_byte, "loc_type_frame action {}", id);
                assert_eq!(f.version, 1);
                assert_eq!(f.commitment, commitment);
                assert_eq!(f.loc_type, loc_type);
                assert_eq!(f.pointer, ptr_opt);
            }
            other => panic!("unexpected decode {:?} for {}", other, id),
        }
    }

    // 8d. log_entry_digests
    let led = &alp["log_entry_digests"];
    let ca = led["input_content_addr"].as_str().unwrap();
    assert_eq!(
        hex::encode(log_entry_digest(0x01, ca).unwrap()),
        led["entry_0x01"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(log_entry_digest(0x02, ca).unwrap()),
        led["entry_0x02"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(log_entry_digest(0x03, ca).unwrap()),
        led["entry_0x03"].as_str().unwrap()
    );

    // 8e. log_id_golden & log_id_with_predecessor
    for key in ["log_id_golden", "log_id_with_predecessor"] {
        let item = &alp[key];
        let got = compute_log_id(
            item["network"].as_str().unwrap(),
            item["genesis"].as_str().unwrap(),
            item["role"].as_str().unwrap(),
            item["name"].as_str().unwrap(),
            &item["registration"],
            &item["genesis_seal_outpoint"],
            item.get("predecessor_log_id").and_then(|v| v.as_str()),
            item.get("predecessor_terminal_denials_root")
                .and_then(|v| v.as_str()),
        )
        .unwrap();
        assert_eq!(got, item["log_id"].as_str().unwrap(), "{}", key);
    }

    // 8f. rfc9162_checkpoints_tree
    let rfc = &alp["rfc9162_checkpoints_tree"];
    assert_eq!(
        hex::encode(rfc9162_empty_root()),
        rfc["empty_root"].as_str().unwrap()
    );
    let addrs: Vec<[u8; 32]> = rfc["checkpoint_content_addrs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| decode_hex32(v.as_str().unwrap()).unwrap())
        .collect();
    let leaves: Vec<[u8; 32]> = addrs
        .iter()
        .enumerate()
        .map(|(i, ca32)| rfc9162_leaf((i + 1) as u64, ca32))
        .collect();
    assert_eq!(
        hex::encode(rfc9162_mth(&leaves[0..3])),
        rfc["mth_3"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(rfc9162_mth(&leaves[0..4])),
        rfc["mth_4"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(rfc9162_mth(&leaves[0..5])),
        rfc["mth_5"].as_str().unwrap()
    );
    let p3: Vec<String> = rfc9162_peaks(&leaves[0..3])
        .iter()
        .map(hex::encode)
        .collect();
    let exp_p3: Vec<String> = rfc["peaks_3"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(p3, exp_p3);
    let inc = &rfc["inclusion_idx2_in_5"];
    let inc_hashes: Vec<[u8; 32]> = inc["hashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| decode_hex32(v.as_str().unwrap()).unwrap())
        .collect();
    let mth5 = decode_hex32(rfc["mth_5"].as_str().unwrap()).unwrap();
    assert!(rfc9162_verify_inclusion(
        &leaves[2],
        inc["leaf_index"].as_u64().unwrap(),
        inc["tree_size"].as_u64().unwrap(),
        &inc_hashes,
        &mth5,
    ));

    // 8g. salted_set_merkle_construction
    for case in alp["salted_set_merkle_construction"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let depth = case["depth"].as_u64().unwrap() as u8;
        let seed_hex = case["mask_seed_hex"].as_str().unwrap();
        let entries = case["entries"].as_array().unwrap();
        let (root_hex, slot_proofs) = salted_set_merkle_build(entries, seed_hex, depth).unwrap();
        assert_eq!(
            root_hex,
            case["root"].as_str().unwrap(),
            "salted_set root {}",
            id
        );
        if let Some(exp_slot) = case.get("slot_index").and_then(|v| v.as_u64()) {
            assert_eq!(slot_proofs[0].0, exp_slot, "salted_set slot_index {}", id);
        }
        let exp_proofs = case["proofs"].as_array().unwrap();
        assert_eq!(
            slot_proofs.len(),
            exp_proofs.len(),
            "salted_set proofs len {}",
            id
        );
        for (idx, exp_p) in exp_proofs.iter().enumerate() {
            assert_eq!(
                slot_proofs[idx].1.leaf_digest,
                exp_p["leaf_digest"].as_str().unwrap(),
                "salted_set leaf_digest {} #{}",
                id,
                idx
            );
            let exp_steps = parse_merkle_steps(&exp_p["steps"]).unwrap();
            assert_eq!(
                slot_proofs[idx].1.steps, exp_steps,
                "salted_set steps {} #{}",
                id, idx
            );
            assert!(
                salted_set_merkle_verify(&entries[idx], &root_hex, exp_p, depth as usize),
                "salted_set verify {} #{}",
                id,
                idx
            );
        }
    }

    // 8h. smt256_fixed_depth
    let smt_vec = &alp["smt256_fixed_depth"];
    let defs = smt256_defaults();
    assert_eq!(hex::encode(defs[0]), smt_vec["D0"].as_str().unwrap());
    assert_eq!(hex::encode(defs[1]), smt_vec["D1"].as_str().unwrap());
    assert_eq!(
        hex::encode(defs[256]),
        smt_vec["D256_empty_root"].as_str().unwrap()
    );
    let mut kv = BTreeMap::new();
    for (k, v) in smt_vec["kv"].as_object().unwrap() {
        kv.insert(k.clone(), v.as_str().unwrap().to_string());
    }
    let tree = Smt256::new(&kv).unwrap();
    assert_eq!(hex::encode(tree.root()), smt_vec["root"].as_str().unwrap());
    assert!(smt256_verify(
        &smt_vec["inclusion_proof"],
        smt_vec["root"].as_str().unwrap(),
        smt_vec["inclusion_proof"]["key_str"].as_str().unwrap(),
    ));
    assert!(smt256_verify(
        &smt_vec["absence_proof"],
        smt_vec["root"].as_str().unwrap(),
        smt_vec["absence_proof"]["key_str"].as_str().unwrap(),
    ));

    // 8i. smt256_multi_leaf
    let smt_multi = &alp["smt256_multi_leaf"];
    let mut kv2 = BTreeMap::new();
    for (k, v) in smt_multi["kv"].as_object().unwrap() {
        kv2.insert(k.clone(), v.as_str().unwrap().to_string());
    }
    let tree2 = Smt256::new(&kv2).unwrap();
    assert_eq!(hex::encode(tree2.root()), smt_multi["root"].as_str().unwrap());
    for pr in smt_multi["proofs"].as_array().unwrap() {
        assert!(smt256_verify(
            pr,
            smt_multi["root"].as_str().unwrap(),
            pr["key_str"].as_str().unwrap(),
        ));
    }

    // 8j. sshsig_real_keygen
    let ssh = &alp["sshsig_real_keygen"];
    let d32 = decode_hex32(ssh["digest_hex"].as_str().unwrap()).unwrap();
    let pre = build_sshsig_preimage(&d32);
    assert_eq!(hex::encode(pre), ssh["preimage_hex"].as_str().unwrap());
    assert!(verify_ssh_ed25519(
        ssh["pubkey_hex"].as_str().unwrap(),
        &d32,
        ssh["sig_hex"].as_str().unwrap(),
    ));

    // 8k. x25519_low_order_rejects
    for pk in alp["x25519_low_order_rejects"].as_array().unwrap() {
        let s = pk.as_str().unwrap();
        assert!(
            !is_valid_x25519_pk(s),
            "x25519 low-order/non-canonical key {} should fail",
            s
        );
    }

    // 8l. ed25519_mixed_order_R_reject
    let mo = &alp["ed25519_mixed_order_R_reject"];
    let mo_msg = hex::decode(mo["msg_hex"].as_str().unwrap()).unwrap();
    assert!(!verify_ed25519_strict(
        mo["pk_hex"].as_str().unwrap(),
        &mo_msg,
        mo["sig_hex"].as_str().unwrap(),
    ));

    // 8m. auxpow_parent_is_auxpow_reject
    let ap = &alp["auxpow_parent_is_auxpow_reject"];
    let res = verify_namecoin_header_pow(
        ap["header_hex"].as_str().unwrap(),
        ap["height"].as_u64().unwrap(),
        ap["network"].as_str().unwrap(),
        Some(&ap["auxpow"]),
    );
    assert!(res.is_err(), "auxpow_parent_is_auxpow_reject must fail");
}

#[test]
fn test_ledger_scripts_and_opreturn() {
    let doc = load_vector("ledger-scripts-and-opreturn.json");

    // 1. bip68_csv_golden
    for case in doc["bip68_csv_golden"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let delay = case["delay_blocks"].as_u64().unwrap() as u32;
        let enc = encode_csv_cscriptnum(delay).unwrap();
        assert_eq!(
            hex::encode(&enc),
            case["script_int_hex"].as_str().unwrap(),
            "csv int {}",
            id
        );
        let comp = compile_script_policy(&case["policy"]).unwrap();
        assert_eq!(
            hex::encode(&comp.script_pubkey),
            case["script_pubkey_hex"].as_str().unwrap(),
            "csv spk {}",
            id
        );
        assert_eq!(
            hex::encode(&comp.witness_script),
            case["witness_script_hex"].as_str().unwrap(),
            "csv ws {}",
            id
        );
    }

    // 2. cpfp_anchor
    let cpfp = &doc["cpfp_anchor"];
    assert_eq!(cpfp["p2a_script_pubkey_hex"].as_str().unwrap(), "51024e73");
    assert_eq!(cpfp["p2a_bytes"].as_u64().unwrap(), 4);

    // 3. merkle_batch_0x02
    let mb = &doc["merkle_batch_0x02"];
    let unsorted: Vec<String> = mb["unsorted_input_digests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let (root_hex, sorted_hex, proofs) = merkle_batch_build(&unsorted).unwrap();
    assert_eq!(root_hex, mb["merkle_root"].as_str().unwrap());
    let exp_sorted: Vec<String> = mb["sorted_digests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(sorted_hex, exp_sorted);
    let exp_proofs = mb["proofs"].as_array().unwrap();
    assert_eq!(proofs.len(), exp_proofs.len());
    for (i, ep) in exp_proofs.iter().enumerate() {
        assert_eq!(proofs[i].leaf_digest, ep["leaf_digest"].as_str().unwrap());
        let exp_steps = parse_merkle_steps(&ep["steps"]).unwrap();
        assert_eq!(proofs[i].steps, exp_steps, "merkle_batch step #{}", i);
        assert!(merkle_batch_verify(
            &proofs[i].leaf_digest,
            &root_hex,
            &exp_steps,
            16
        ));
    }
    let bad = &mb["negative_tampered_proof"];
    let bad_steps = parse_merkle_steps(&bad["steps"]).unwrap();
    assert!(!merkle_batch_verify(
        bad["leaf_digest"].as_str().unwrap(),
        &root_hex,
        &bad_steps,
        16
    ));
    let root32 = decode_hex32(&root_hex).unwrap();
    let op_hex = hex::encode(encode_opreturn(0x02, &root32, 0x00, None, None).unwrap());
    assert_eq!(op_hex, mb["opreturn_hex"].as_str().unwrap());

    // 4. namecoin_consensus_retargets
    for case in doc["namecoin_consensus_retargets"]["mainnet_archival"]
        .as_array()
        .unwrap()
    {
        let h = case["height"].as_u64().unwrap();
        assert_eq!(
            namecoin_retarget_ancestor_height(h),
            case["ancestor_height"].as_u64().unwrap(),
            "ancestor height for {}",
            h
        );
        let prev_bits = u32::from_str_radix(case["prev_bits_hex"].as_str().unwrap(), 16).unwrap();
        let prev_time = case["prev_block_time"].as_u64().unwrap();
        let start_time = case["epoch_start_time"].as_u64().unwrap();
        let next_bits =
            compute_namecoin_next_bits(h, prev_bits, prev_time, start_time, false).unwrap();
        assert_eq!(
            format!("{:08x}", next_bits),
            case["expected_next_bits_hex"].as_str().unwrap(),
            "retarget bits at height {}",
            h
        );
    }

    // 5. namecoin_prefix_scripts
    for case in doc["namecoin_prefix_scripts"]["positive"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let raw = hex::decode(case["script_hex"].as_str().unwrap()).unwrap();
        let got = parse_name_output(&raw)
            .unwrap_or_else(|e| panic!("name script {} failed: {}", id, e));
        assert_eq!(got.to_json(), case["parsed"], "name script {}", id);
    }
    for case in doc["namecoin_prefix_scripts"]["negative"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let raw = hex::decode(case["script_hex"].as_str().unwrap()).unwrap();
        let err = parse_name_output(&raw).expect_err(&format!("neg name script {} passed", id));
        assert_eq!(err, case["expected_refusal"].as_str().unwrap(), "{}", id);
    }

    // 6. opreturn_criticality
    for case in doc["opreturn_criticality"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let raw = hex::decode(case["script_hex"].as_str().unwrap()).unwrap();
        let got =
            decode_opreturn(&raw).unwrap_or_else(|e| panic!("opret crit {} failed: {}", id, e));
        assert_eq!(got.to_json(), case["decoded"], "opret crit {}", id);
    }

    // 7. opreturn_frames
    for case in doc["opreturn_frames"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let raw = hex::decode(case["script_hex"].as_str().unwrap()).unwrap();
        assert_eq!(raw.len(), case["script_bytes"].as_u64().unwrap() as usize);
        let got =
            decode_opreturn(&raw).unwrap_or_else(|e| panic!("opret frame {} failed: {}", id, e));
        assert_eq!(got.to_json(), case["decoded"], "opret frame {}", id);
    }

    // 8. opreturn_ignored
    for case in doc["opreturn_ignored"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let raw = hex::decode(case["script_hex"].as_str().unwrap()).unwrap();
        let got = decode_opreturn(&raw).unwrap();
        assert_eq!(got, OpReturnDecoded::IgnoredSibling, "opreturn_ignored {}", id);
    }

    // 9. opreturn_negative
    for case in doc["opreturn_negative"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let raw = hex::decode(case["script_hex"].as_str().unwrap()).unwrap();
        let err = decode_opreturn(&raw).expect_err(&format!("opreturn_negative {} passed", id));
        assert_eq!(err, case["expected_refusal"].as_str().unwrap(), "{}", id);
    }

    // 10. script_policies
    for case in doc["script_policies"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let comp = compile_script_policy(&case["policy"])
            .unwrap_or_else(|e| panic!("script_policy {} failed: {}", id, e));
        assert_eq!(
            comp.script_pubkey.len(),
            case["script_pubkey_bytes"].as_u64().unwrap() as usize
        );
        assert_eq!(
            hex::encode(&comp.script_pubkey),
            case["script_pubkey_hex"].as_str().unwrap(),
            "spk {}",
            id
        );
        assert_eq!(
            hex::encode(&comp.witness_script),
            case["witness_script_hex"].as_str().unwrap(),
            "ws {}",
            id
        );
    }
}

#[test]
fn test_constraints_and_schemas() {
    let doc = load_vector("constraints-and-schemas.json");
    let core_mods: HashSet<String> = default_core_modules();

    // 1. predicate_matches
    for case in doc["predicate_matches"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let got = predicate_match(&case["pred"], case.get("arg"));
        assert_eq!(
            got,
            case["expected"].as_bool().unwrap(),
            "predicate_match {}",
            id
        );
    }

    // 2. predicate_narrowing
    for case in doc["predicate_narrowing"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let got = predicate_narrows(&case["child"], &case["parent"]);
        assert_eq!(
            got,
            case["expected"].as_bool().unwrap(),
            "predicate_narrowing {}",
            id
        );
    }

    // 3. negative_schema_fixtures
    for case in doc["negative_schema_fixtures"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let exp = case["expected_refusal"].as_str().unwrap();
        let err = verify_wire_object(&case["object"], None, &core_mods, &[])
            .expect_err(&format!("negative_schema_fixture {} passed", id));
        assert_eq!(err, exp, "negative_schema_fixture {}", id);
    }

    // 4. negative_semantic_fixtures
    for case in doc["negative_semantic_fixtures"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let exp = case["expected_refusal"].as_str().unwrap();
        let res = verify_wire_object(&case["object"], None, &core_mods, &[]).and_then(|()| {
            let p = &case["object"]["payload"];
            if p.get("terms_text").is_some() {
                if let Some(caps) = p.get("capabilities").and_then(|v| v.as_array()) {
                    for cap in caps {
                        if let Some(act) = cap.get("action").and_then(|v| v.as_str()) {
                            if let Some(spec) = REGISTRIES.actions.get(act) {
                                if spec.mechanical {
                                    return Err("GRANT_TEXT_FORBIDDEN".to_string());
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        });
        let err = res.expect_err(&format!("negative_semantic_fixture {} passed", id));
        assert_eq!(err, exp, "negative_semantic_fixture {}", id);
    }

    // 5. negative_guardian_consistency_fixtures
    for case in doc["negative_guardian_consistency_fixtures"]
        .as_array()
        .unwrap()
    {
        let id = case["id"].as_str().unwrap();
        let exp = case["expected_refusal"].as_str().unwrap();
        let err = validate_guardian_policy(&case["guardian_policy"], case.get("prev_roster"), &[])
            .expect_err(&format!("negative_guardian_consistency_fixture {} passed", id));
        assert_eq!(err, exp, "negative_guardian_consistency_fixture {}", id);
    }
}
