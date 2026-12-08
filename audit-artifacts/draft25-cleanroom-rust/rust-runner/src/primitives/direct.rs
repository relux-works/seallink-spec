use super::*;
use crate::Row;
fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn id(v: &Value) -> &str {
    v["id"].as_str().unwrap_or("missing-vector-id")
}
fn enables(case: &Value, module: &str) -> bool {
    match case["inputs"]
        .get("enabled_modules")
        .or_else(|| case.get("enabled_modules"))
    {
        Some(list) => array(list).iter().any(|m| m == module),
        None => module == "core" || case["module"] == module,
    }
}

fn envelope(v: &Value, case: &Value) -> &'static str {
    let set = &v["signatures"];
    let p = &set["policy"];
    let typ = v["payload"]["type"].as_str().unwrap_or("");
    let device = [
        "seallink-owner-command/1",
        "seallink-statement/1",
        "seallink-auth-challenge/1",
        "seallink-auth-upgrade/1",
        "seallink-invocation/1",
        "seallink-session-open/1",
    ]
    .contains(&typ);
    if let Some(alg) = p.get("alg") {
        if !device || alg == "bip340" {
            return "WIRE_MEMBER";
        }
    }
    let alg = p["alg"].as_str().unwrap_or("bip340");
    if alg.starts_with("fido2-") && !enables(case, "webauthn-fido2") {
        return "ACTION_UNSUPPORTED";
    }
    if !array(&p["pks"])
        .iter()
        .all(|k| k.as_str().is_some_and(|s| valid_key(alg, s)))
    {
        return "WIRE_KEY";
    }
    if check_set(
        set,
        &signing_digest(&v["payload"]),
        &json!({"expected_rp_id":p["rp_id"]}),
    ) {
        "VALID"
    } else {
        "WIRE_SIGNATURE"
    }
}
fn envelope_row(name: &str, v: &Value) -> Row {
    let obj = &v["object"];
    let actual = json!({"canonical_jcs":String::from_utf8(jcs(obj)).unwrap(),"content_addr":object_id(obj),
      "object_id":object_id(&obj["payload"]),"signing_digest":hex::encode(signing_digest(&obj["payload"])),"valid":envelope(obj,v)});
    let expected = json!({"canonical_jcs":v["canonical_jcs"],"content_addr":v["content_addr"],"object_id":v["object_id"],"signing_digest":v["signing_digest"],"valid":"VALID"});
    Row::check(name, actual, expected)
}
fn fsverity(data: &[u8]) -> [u8; 32] {
    fn hashes(d: &[u8]) -> Vec<[u8; 32]> {
        d.chunks(4096)
            .map(|c| {
                let mut buf = [0; 4096];
                buf[..c.len()].copy_from_slice(c);
                sha(&buf)
            })
            .collect()
    }
    let mut layer = hashes(data);
    while layer.len() > 1 {
        layer = hashes(&layer.concat())
    }
    let mut descriptor = [0; 256];
    descriptor[..3].copy_from_slice(&[1, 1, 12]);
    descriptor[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    if let Some(root) = layer.first() {
        descriptor[16..48].copy_from_slice(root)
    }
    sha(&descriptor)
}
fn materialize(v: &Value) -> Option<Vec<u8>> {
    if let Some(h) = v.get("data_hex") {
        return bytes(h);
    }
    let mut data = vec![];
    for segment in v
        .get("data_pattern")
        .into_iter()
        .chain(array(&v["data_segments"]))
    {
        let n = usize::try_from(segment["length"].as_u64()?).ok()?;
        let byte = u8::try_from(segment["byte"].as_u64()?).ok()?;
        let end = data.len().checked_add(n)?;
        if end > 16 * 1024 * 1024 {
            return None;
        }
        data.resize(end, byte)
    }
    Some(data)
}
fn ssh_armor_valid(v: &Value) -> bool {
    let (Some(arm), Some(msg), Some(pk), Some(sig)) = (
        v["armored_sig"].as_str(),
        bytes(&v["digest_hex"]),
        bytes(&v["pubkey_hex"]),
        bytes(&v["sig_hex"]),
    ) else {
        return false;
    };
    let Some(body) = arm
        .trim_end_matches('\n')
        .strip_prefix("-----BEGIN SSH SIGNATURE-----\n")
        .and_then(|v| v.strip_suffix("\n-----END SSH SIGNATURE-----"))
    else {
        return false;
    };
    let Ok(binary) = base64::engine::general_purpose::STANDARD.decode(body.replace('\n', ""))
    else {
        return false;
    };
    let keyblob = [ssh_string(b"ssh-ed25519"), ssh_string(&pk)].concat();
    let sigblob = [ssh_string(b"ssh-ed25519"), ssh_string(&sig)].concat();
    let encoded = [
        b"SSHSIG".as_slice(),
        &1u32.to_be_bytes(),
        &ssh_string(&keyblob),
        &ssh_string(b"seallink-v1"),
        &ssh_string(&[]),
        &ssh_string(b"sha512"),
        &ssh_string(&sigblob),
    ]
    .concat();
    binary == encoded
        && ed_verify(&pk, &ssh_preimage(&msg), &sig)
        && bytes(&v["preimage_hex"]).as_ref() == Some(&ssh_preimage(&msg))
}
fn artifact(v: &Value, rows: &mut Vec<Row>) {
    for case in array(&v["artifact_target_ids"]) {
        let a = &case["artifact_identity"];
        let h = tagged(
            "seallink-artifact-id/1",
            &jcs(&json!({"digest":a["digest"],"scheme":a["scheme"]})),
        );
        rows.push(Row::check(
            id(case),
            json!(hex::encode(h)),
            case["target_id"].clone(),
        ))
    }
    for case in array(&v["fsverity_sha256_linux"]) {
        let value = materialize(case).map(|data| json!([data.len(), hex::encode(fsverity(&data))]));
        rows.push(Row::check(
            id(case),
            json!(value),
            json!([case["data_len"], case["digest"]]),
        ))
    }
    for name in [
        "log_id_golden",
        "log_id_with_predecessor",
        "pii_disclosure_golden",
    ] {
        let mut obj = v[name].clone();
        let (output, tag) = if name == "pii_disclosure_golden" {
            ("expected_fields_sha256", "seallink-pii-disclosure/1")
        } else {
            ("log_id", "seallink-log-id/1")
        };
        let expected = obj
            .as_object_mut()
            .and_then(|m| m.remove(output))
            .unwrap_or(Value::Null);
        rows.push(Row::check(
            name,
            json!(hex::encode(tagged(tag, &jcs(&obj)))),
            expected,
        ))
    }
    let l = &v["log_entry_digests"];
    if let Some(entries) = l.as_object() {
        for (name, expected) in entries
            .iter()
            .filter(|(name, _)| name.starts_with("entry_"))
        {
            let actual = name
                .strip_prefix("entry_0x")
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .zip(bytes(&l["input_content_addr"]).filter(|b| b.len() == 32))
                .map(|(kind, digest)| {
                    hex::encode(tagged(
                        "seallink-log-entry/1",
                        &[&[kind][..], &digest].concat(),
                    ))
                });
            rows.push(Row::check(name, json!(actual), expected.clone()));
        }
    }
    for case in array(&v["loc_type_frames"]) {
        let calc = (|| {
            let act = u8::from_str_radix(case["action"].as_str()?.strip_prefix("0x")?, 16).ok()?;
            let mut body = vec![1];
            let digest = bytes(&case["commitment"])?;
            if digest.len() != 32 {
                return None;
            }
            body.extend(digest);
            let loc = u8::try_from(case["loc_type_byte"].as_u64()?).ok()?;
            let data = bytes(&case["locator_hex"])?;
            if loc > 5 || ![1, 2].contains(&act) || data.len() != if loc == 0 { 0 } else { 32 } {
                return None;
            }
            body.push(loc);
            body.extend(data);
            Some(hex::encode(
                [&[0x6a, 5][..], b"SLNK", &[act, body.len() as u8], &body].concat(),
            ))
        })();
        rows.push(Row::check(
            id(case),
            json!(calc),
            case["script_pubkey_hex"].clone(),
        ))
    }
    for case in array(&v["auxpow_expected_index_goldens"]) {
        let calc = (|| {
            let n = u32::try_from(case["nonce"].as_u64()?).ok()?;
            let id = u32::try_from(case["chain_id"].as_u64()?).ok()?;
            let size = u32::try_from(case["merkle_size"].as_u64()?).ok()?;
            if !size.is_power_of_two() {
                return None;
            }
            let step = |x: u32| x.wrapping_mul(1103515245).wrapping_add(12345);
            Some(step(step(n).wrapping_add(id)) % size)
        })();
        rows.push(Row::check(
            id(case),
            json!(calc),
            case["expected_index"].clone(),
        ))
    }
    let aux = &v["auxpow_parent_is_auxpow_reject"];
    rows.push(Row::check(
        "auxpow_parent_is_auxpow_reject",
        json!(crate::logs::verify_aux_fixture(aux)
            .err()
            .unwrap_or("VALID")),
        json!("TICKET_PROOF_INVALID"),
    ));
    let ed = &v["ed25519_mixed_order_R_reject"];
    rows.push(Row::check(
        "ed25519_mixed_order_R_reject",
        json!(tested_ed(ed, "pk_hex")),
        json!(false),
    ));
    for (idx, k) in array(&v["x25519_low_order_rejects"]).iter().enumerate() {
        rows.push(Row::check(
            format!("x25519_low_order_rejects/{idx}"),
            json!(k.as_str().is_some_and(|s| valid_key("x25519", s))),
            json!(false),
        ))
    }
    rows.push(Row::check(
        "sshsig_real_keygen",
        json!(ssh_armor_valid(&v["sshsig_real_keygen"])),
        json!(true),
    ));
    trees::checkpoint_rows(&v["rfc9162_checkpoints_tree"], rows);
    trees::masked_rows(&v["salted_set_merkle_construction"], rows);
    for name in ["smt256_fixed_depth", "smt256_multi_leaf"] {
        trees::smt_rows(name, &v[name], rows)
    }
}
fn tested_ed(v: &Value, key: &str) -> bool {
    let (Some(pk), Some(msg), Some(sig)) =
        (bytes(&v[key]), bytes(&v["msg_hex"]), bytes(&v["sig_hex"]))
    else {
        return false;
    };
    ed_verify(&pk, &msg, &sig)
}
pub fn direct(v: &Value) -> Vec<Row> {
    let mut rows = vec![];
    for (group, input, expected) in [
        ("jcs_positive", "input_utf8", "expected"),
        ("jcs_negative", "input_hex", "expected_refusal"),
    ] {
        for case in array(&v[group]) {
            let bytes = if input == "input_hex" {
                bytes(&case[input])
            } else {
                case[input].as_str().map(|s| s.as_bytes().to_vec())
            };
            let actual = bytes.map(|b| {
                crate::wire::parse_jcs(&b)
                    .map(|_| "VALID".to_string())
                    .unwrap_or_else(|e| e)
            });
            rows.push(Row::check(id(case), json!(actual), case[expected].clone()))
        }
    }
    for case in array(&v["fido2_wire_checks"]) {
        let set = json!({"policy":{"alg":case["alg"],"m":1,"pks":[case["pubkey_hex"]],"rp_id":case["rp_id"]},
            "sigs":[{"pk":case["pubkey_hex"],"sig":case["sig_hex"],"authenticator_data_hex":case["authenticator_data_hex"],"client_data_hex":case["client_data_hex"]}]});
        let valid = enables(case, "webauthn-fido2") && bytes(&case["digest_hex"]).is_some_and(|digest| {
            check_set(
                &set,
                &digest,
                &json!({"expected_rp_id":case["rp_id"], "expected_hosts":case["expected_hosts"],"allowed_origins":case["allowed_origins"], "allow_localhost_fido2":case["allow_localhost_fido2"]}),
            )
        });
        rows.push(Row::check(
            id(case),
            json!(valid),
            case["expected_valid"].clone(),
        ));
    }
    for case in array(&v["jcs_html_escaping_goldens"]) {
        let o = &case["object"];
        rows.push(Row::check(
            id(case),
            json!([
                String::from_utf8(jcs(o)).unwrap(),
                object_id(o),
                object_id(o)
            ]),
            json!([
                case["canonical_jcs"],
                case["object_id"],
                case["content_addr"]
            ]),
        ));
    }
    let claim = &v["claim_obj_golden"];
    let canon = jcs(&claim["claim_obj"]);
    rows.push(Row::check(
        "claim_obj_golden",
        json!({"canonical_jcs":String::from_utf8(canon).unwrap(),"object_id":object_id(&claim["claim_obj"])}),
        json!({"canonical_jcs":claim["canonical_jcs"],"object_id":claim["object_id"]}),
    ));
    for case in array(&v["rfc9162_consistency_proofs"]) {
        let valid = case["first"]
            .as_u64()
            .zip(case["second"].as_u64())
            .is_some_and(|(first, second)| {
                crate::logs::checkpoint::consistency(
                    case,
                    first,
                    second,
                    &case["first_root"],
                    &case["second_root"],
                )
                .is_ok()
            });
        rows.push(Row::check(
            id(case),
            json!(valid),
            case["expected_valid"].clone(),
        ));
    }
    let three = &v["three_hashes_and_signatureset"];
    for key in ["envelope_2of3_subset_ab", "envelope_2of3_subset_ac"] {
        rows.push(envelope_row(key, &three[key]))
    }
    for case in array(&three["negative_signaturesets"]) {
        rows.push(Row::check(
            id(case),
            json!(envelope(&case["object"], case)),
            case["expected_refusal"].clone(),
        ))
    }
    if let Some(entries) = v["device_signature_algorithms"].as_object() {
        for (name, case) in entries {
            if name != "rule" {
                rows.push(envelope_row(name, case))
            }
        }
    }
    for case in array(&v["ed25519_speccheck"]) {
        rows.push(Row::check(
            id(case),
            json!(tested_ed(case, "pubkey_hex")),
            case["expected_valid"].clone(),
        ))
    }
    let clause = &v["clause_commitment"];
    let canon = jcs(&clause["clause_obj"]);
    let hash = bytes(&clause["salt_hex"])
        .map(|s| hex::encode(tagged("seallink-clause/1", &[s, canon.clone()].concat())));
    rows.push(Row::check(
        "clause_commitment",
        json!([hex::encode(canon), hash]),
        json!([clause["clause_jcs_hex"], clause["commitment_hex"]]),
    ));
    let journal = &v["journal_commit_vectors"];
    let mut c = tagged(
        "seallink-journal-init/1",
        &jcs(
            &json!({"genesis":journal["genesis"],"journal_id":journal["journal_id"],"network":journal["network"]}),
        ),
    );
    rows.push(Row::check(
        "journal_commit_vectors/c0",
        json!(hex::encode(c)),
        journal["c0"].clone(),
    ));
    for (i, step) in array(&journal["steps"]).iter().enumerate() {
        let e = &step["entry"];
        let valid = e["journal_id"] == journal["journal_id"]
            && e["pos"].as_u64() == Some(i as u64 + 1)
            && e["prev_commitment"] == hex::encode(c);
        c = tagged("seallink-journal-step/1", &[c.as_slice(), &jcs(e)].concat());
        rows.push(Row::check(
            id(step),
            json!([valid, hex::encode(c)]),
            json!([true, step["c_after"]]),
        ));
    }
    artifact(&v["artifact_and_log_primitives"], &mut rows);
    rows
}
