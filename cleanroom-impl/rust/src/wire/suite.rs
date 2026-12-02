use super::trees::{checkpoint_tree, hash, masked_set, Smt};
use super::{decode, h_tag, hex, jcs, parse, sha, validate};
use crate::{auth, Check};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

type R<T> = Result<T, &'static str>;
struct Checks(Vec<Check>);
impl Checks {
    fn add(&mut self, id: &str, actual: R<Value>, expected: &Value) {
        self.0.push(match actual {
            Ok(actual) => Check::new(id, actual, expected.clone()),
            Err(e) => Check::error(id, e),
        });
    }
}
fn field<'a>(v: &'a Value, key: &str) -> R<&'a str> {
    v[key].as_str().ok_or("missing string field")
}
fn bytes(v: &Value, key: &str) -> R<Vec<u8>> {
    decode(field(v, key)?)
}
fn rows(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn select(v: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|k| v.get(k).map(|val| ((*k).to_owned(), val.clone())))
            .collect(),
    )
}
fn without(v: &Value, keys: &[&str]) -> Value {
    Value::Object(
        v.as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| !keys.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}

fn signature_vector(v: &Value) -> R<Value> {
    let env = &v["object"];
    let p = &env["payload"];
    // The primitive contract verifies self-consistency; persistent authority is a domain operation.
    auth::signature_set(env)?;
    let canonical = jcs(env);
    let payload = jcs(p);
    Ok(
        json!({"canonical_jcs":String::from_utf8(canonical.clone()).map_err(|_|"invalid JCS")?,"object_id":hex(&sha(&payload)),"signing_digest":hex(&h_tag(field(p,"type")?,&payload)),"content_addr":hex(&sha(&canonical))}),
    )
}

fn fsverity(v: &Value) -> R<Value> {
    let data = if v.get("data_hex").is_some() {
        bytes(v, "data_hex")?
    } else {
        let segments = if let Some(pattern) = v.get("data_pattern") {
            std::slice::from_ref(pattern)
        } else {
            v["data_segments"]
                .as_array()
                .ok_or("missing data")?
                .as_slice()
        };
        let mut buf = Vec::new();
        for s in segments {
            let n = s["length"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("invalid segment length")?;
            let b = s["byte"]
                .as_u64()
                .and_then(|b| u8::try_from(b).ok())
                .ok_or("invalid pattern octet")?;
            let len = buf
                .len()
                .checked_add(n)
                .filter(|n| *n <= 64 * 1024 * 1024)
                .ok_or("fixture allocation limit")?;
            buf.resize(len, b);
        }
        buf
    };
    let size = data.len();
    let mut level = data;
    let root = loop {
        if level.is_empty() {
            break [0; 32];
        }
        let mut hashes = Vec::new();
        for block in level.chunks(4096) {
            let mut padded = [0; 4096];
            padded[..block.len()].copy_from_slice(block);
            hashes.extend_from_slice(&sha(&padded));
        }
        if hashes.len() == 32 {
            break hashes.try_into().unwrap();
        }
        level = hashes;
    };
    let mut descriptor = [0u8; 256];
    descriptor[..3].copy_from_slice(&[1, 1, 12]);
    descriptor[8..16].copy_from_slice(&(size as u64).to_le_bytes());
    descriptor[16..48].copy_from_slice(&root);
    Ok(json!({"data_len":size,"digest":hex(&sha(&descriptor))}))
}

fn ssh_golden(v: &Value) -> R<Value> {
    let pk = bytes(v, "pubkey_hex")?;
    let sig = bytes(v, "sig_hex")?;
    let msg = bytes(v, "digest_hex")?;
    let pre = auth::ssh_preimage(&msg);
    let armor = field(v, "armored_sig")?
        .trim_end_matches('\n')
        .strip_prefix("-----BEGIN SSH SIGNATURE-----\n")
        .and_then(|s| s.strip_suffix("\n-----END SSH SIGNATURE-----"))
        .ok_or("invalid SSH armor")?;
    let packet = STANDARD
        .decode(armor.replace('\n', ""))
        .map_err(|_| "invalid base64")?;
    fn string(s: &[u8]) -> Vec<u8> {
        [&(s.len() as u32).to_be_bytes()[..], s].concat()
    }
    let algorithm = string(b"ssh-ed25519");
    let key = [algorithm.as_slice(), &string(&pk)].concat();
    let signature = [algorithm.as_slice(), &string(&sig)].concat();
    let wanted = [
        b"SSHSIG".as_slice(),
        &1u32.to_be_bytes(),
        &string(&key),
        &string(b"seallink-v1"),
        &string(b""),
        &string(b"sha512"),
        &string(&signature),
    ]
    .concat();
    if packet != wanted || !auth::ed25519(&pk, &pre, &sig) {
        return Err("SSH signature mismatch");
    }
    Ok(hex(&pre).into())
}

fn check_artifacts(a: &Value, out: &mut Checks) {
    for v in rows(&a["fsverity_sha256_linux"]) {
        out.add(
            v["id"].as_str().unwrap_or("fsverity"),
            fsverity(v),
            &select(v, &["data_len", "digest"]),
        );
    }
    for v in rows(&a["artifact_target_ids"]) {
        let identity = select(&v["artifact_identity"], &["digest", "scheme"]);
        out.add(
            v["id"].as_str().unwrap_or("artifact_target_id"),
            Ok(hex(&h_tag("seallink-artifact-id/1", &jcs(&identity))).into()),
            &v["target_id"],
        );
    }
    for key in ["log_id_golden", "log_id_with_predecessor"] {
        let v = &a[key];
        out.add(
            key,
            Ok(hex(&h_tag("seallink-log-id/1", &jcs(&without(v, &["log_id"])))).into()),
            &v["log_id"],
        );
    }
    let v = &a["log_entry_digests"];
    for kind in 1..=3u8 {
        let key = format!("entry_0x{kind:02x}");
        out.add(
            &key,
            hash(&v["input_content_addr"])
                .map(|id| hex(&h_tag("seallink-log-entry/1", &[&[kind][..], &id].concat())).into()),
            &v[key.as_str()],
        );
    }
    let v = &a["rfc9162_checkpoints_tree"];
    out.add(
        "rfc9162_checkpoints_tree",
        checkpoint_tree(v),
        &without(v, &["checkpoint_state_ids"]),
    );
    for key in ["smt256_fixed_depth", "smt256_multi_leaf"] {
        let v = &a[key];
        let kv = &v["kv"];
        let smt = Smt::new(kv);
        out.add(
            &format!("{key}/root"),
            smt.as_ref().map(|s| s.root().into()).map_err(|s| *s),
            &v["root"],
        );
        if let Ok(s) = smt {
            for (name, h) in [("D0", 0), ("D1", 1), ("D256_empty_root", 256)] {
                if v.get(name).is_some() {
                    out.add(&format!("{key}/{name}"), Ok(s.default(h).into()), &v[name]);
                }
            }
            for (i, p) in ["absence_proof", "inclusion_proof"]
                .iter()
                .filter_map(|n| v.get(*n))
                .chain(rows(&v["proofs"]))
                .enumerate()
            {
                out.add(
                    &format!("{key}/proof/{i}"),
                    field(p, "key_str").map(|k| s.prove(kv, k)),
                    p,
                );
            }
        }
    }
    for v in rows(&a["salted_set_merkle_construction"]) {
        out.add(
            v["id"].as_str().unwrap_or("masked_set"),
            masked_set(v),
            &select(v, &["root", "proofs"]),
        );
    }
    for v in rows(&a["loc_type_frames"]) {
        let encode = || {
            let action = field(v, "action")?.strip_prefix("0x").ok_or("bad action")?;
            let act = u8::from_str_radix(action, 16).map_err(|_| "bad action")?;
            let loc = v["loc_type_byte"]
                .as_u64()
                .and_then(|b| u8::try_from(b).ok())
                .ok_or("invalid locator tag")?;
            let data = [
                &[1u8][..],
                &hash(&v["commitment"])?,
                &[loc],
                &bytes(v, "locator_hex")?,
            ]
            .concat();
            if data.len() > 75 {
                return Err("oversize payload");
            }
            let script = [&[0x6a, 5][..], b"SLNK", &[act, data.len() as u8], &data].concat();
            Ok(hex(&script).into())
        };
        out.add(
            v["id"].as_str().unwrap_or("loc_type_frame"),
            encode(),
            &v["script_pubkey_hex"],
        );
    }
    let v = &a["sshsig_real_keygen"];
    out.add("sshsig_real_keygen", ssh_golden(v), &v["preimage_hex"]);
    let v = &a["ed25519_mixed_order_R_reject"];
    out.add(
        "ed25519_mixed_order_R_reject",
        (|| {
            Ok(json!(auth::ed25519(
                &bytes(v, "pk_hex")?,
                &bytes(v, "msg_hex")?,
                &bytes(v, "sig_hex")?
            )))
        })(),
        &false.into(),
    );
    for (i, key) in rows(&a["x25519_low_order_rejects"]).iter().enumerate() {
        out.add(
            &format!("x25519_low_order_rejects/{i}"),
            decode(key.as_str().unwrap_or("")).map(|k| auth::x25519_valid(&k).into()),
            &false.into(),
        );
    }
    let parent = &a["auxpow_parent_is_auxpow_reject"]["auxpow"];
    let parent_valid = || {
        let b = bytes(parent, "parent_header_hex")?;
        if b.len() != 80 {
            return Err("parent header must be 80 bytes");
        }
        Ok(json!(
            u32::from_le_bytes(b[..4].try_into().unwrap()) & 0x100 == 0
        ))
    };
    out.add(
        "auxpow_parent_is_auxpow_reject",
        parent_valid(),
        &false.into(),
    );
}

fn journal(v: &Value, out: &mut Checks) {
    let init = select(v, &["genesis", "journal_id", "network"]);
    let mut c = h_tag("seallink-journal-init/1", &jcs(&init));
    out.add("journal_commit_vectors/c0", Ok(hex(&c).into()), &v["c0"]);
    for (i, s) in rows(&v["steps"]).iter().enumerate() {
        let entry = &s["entry"];
        let consistent = validate(entry, &[]).is_ok()
            && entry["prev_commitment"] == hex(&c)
            && entry["journal_id"] == init["journal_id"]
            && entry["pos"].as_u64() == Some(i as u64 + 1)
            && entry["type"] == "seallink-journal-entry/1";
        c = h_tag(
            "seallink-journal-step/1",
            &[c.as_slice(), &jcs(entry)].concat(),
        );
        let actual = if consistent {
            Ok(hex(&c).into())
        } else {
            Err("invalid journal entry sequence")
        };
        out.add(
            s["id"].as_str().unwrap_or("journal_step"),
            actual,
            &s["c_after"],
        );
    }
}

pub fn suite(doc: &Value) -> Vec<Check> {
    let mut out = Checks(vec![]);
    // The pinned fixture has no published case-count manifest. Catch accidental deletions
    // while allowing additional input-driven cases to execute through the same algorithms.
    for (path, minimum) in [
        ("/jcs_positive", 5),
        ("/jcs_negative", 27),
        ("/ed25519_speccheck", 4),
        ("/three_hashes_and_signatureset/negative_signaturesets", 9),
        ("/journal_commit_vectors/steps", 2),
        ("/artifact_and_log_primitives/fsverity_sha256_linux", 4),
        (
            "/artifact_and_log_primitives/salted_set_merkle_construction",
            4,
        ),
        ("/artifact_and_log_primitives/loc_type_frames", 6),
        ("/artifact_and_log_primitives/x25519_low_order_rejects", 9),
    ] {
        if doc
            .pointer(path)
            .and_then(Value::as_array)
            .is_none_or(|a| a.len() < minimum)
        {
            out.0
                .push(Check::error(path, "missing pinned fixture rows"));
        }
    }
    for path in [
        "/three_hashes_and_signatureset/envelope_2of3_subset_ab",
        "/three_hashes_and_signatureset/envelope_2of3_subset_ac",
        "/device_signature_algorithms/owner_command_ed25519",
        "/device_signature_algorithms/owner_command_ssh_ed25519",
        "/device_signature_algorithms/owner_command_p256_low_s",
        "/device_signature_algorithms/owner_command_fido2_es256",
        "/device_signature_algorithms/owner_command_fido2_eddsa",
    ] {
        if doc.pointer(path).is_none_or(|v| !v.is_object()) {
            out.0
                .push(Check::error(path, "missing pinned signature vector"));
        }
    }
    for sec in ["jcs_positive", "jcs_negative"] {
        for v in rows(&doc[sec]) {
            let raw = if let Some(s) = v
                .get("input_utf8")
                .or_else(|| v.get("raw_utf8"))
                .and_then(Value::as_str)
            {
                Ok(s.as_bytes().to_vec())
            } else {
                v.get("input_hex")
                    .or_else(|| v.get("raw_hex"))
                    .and_then(Value::as_str)
                    .ok_or("missing raw input")
                    .and_then(decode)
            };
            let actual = raw.map(|r| Value::from(parse(&r).err().unwrap_or("VALID")));
            out.add(
                v["id"].as_str().unwrap_or(sec),
                actual,
                v.get("expected").unwrap_or(&v["expected_refusal"]),
            );
        }
    }
    for section in [
        "three_hashes_and_signatureset",
        "device_signature_algorithms",
    ] {
        for (k, v) in doc[section].as_object().into_iter().flatten() {
            if !v.is_object() {
                continue;
            }
            out.add(
                k,
                signature_vector(v),
                &select(
                    v,
                    &[
                        "canonical_jcs",
                        "object_id",
                        "content_addr",
                        "signing_digest",
                    ],
                ),
            );
        }
    }
    for v in rows(&doc["three_hashes_and_signatureset"]["negative_signaturesets"]) {
        out.add(
            v["id"].as_str().unwrap_or("signature_set"),
            Ok(validate(&v["object"], &["webauthn-fido2"])
                .err()
                .unwrap_or("VALID".to_owned())
                .into()),
            &v["expected_refusal"],
        );
    }
    let v = &doc["clause_commitment"];
    let clause = jcs(&v["clause_obj"]);
    let commit=hash(&v["salt_hex"]).map(|salt|json!({"clause_jcs_hex":hex(&clause),"commitment_hex":hex(&h_tag("seallink-clause/1",&[salt.as_slice(),&clause].concat()))}));
    out.add(
        "clause_commitment",
        commit,
        &select(v, &["clause_jcs_hex", "commitment_hex"]),
    );
    for v in rows(&doc["ed25519_speccheck"]) {
        out.add(
            v["id"].as_str().unwrap_or("ed25519"),
            (|| {
                Ok(auth::ed25519(
                    &bytes(v, "pubkey_hex")?,
                    &bytes(v, "msg_hex")?,
                    &bytes(v, "sig_hex")?,
                )
                .into())
            })(),
            &v["expected_valid"],
        );
    }
    check_artifacts(&doc["artifact_and_log_primitives"], &mut out);
    journal(&doc["journal_commit_vectors"], &mut out);
    out.0
}
