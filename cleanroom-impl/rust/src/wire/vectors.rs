use super::*;
use crate::Case;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;

fn outcome(r: Result<(), &'static str>) -> Outcome {
    r.map_or_else(|e| Outcome::Refuse(e.into()), |()| Outcome::Valid)
}
fn bin(v: &Value, key: &str) -> Option<Vec<u8>> {
    unhex(v[key].as_str()?)
}
fn id(v: &Value) -> &str {
    v["id"].as_str().unwrap_or("<missing id>")
}
fn check_bundle(k: &str, v: &Value) -> Case {
    let env = &v["object"];
    let p = &env["payload"];
    let payload = jcs(p);
    let signed = jcs(env);
    let opts = json!({"enabled_modules":["core",v.get("module").and_then(Value::as_str).unwrap_or("core")]});
    let result = wire_envelope(env, &opts).and_then(|_| {
        let t = p["type"].as_str().ok_or("WIRE_TYPE")?;
        Ok(json!({
            "canonical_jcs":std::str::from_utf8(&signed).unwrap(),
            "object_id":hex(&sha(&payload)),
            "content_addr":hex(&sha(&signed)),
            "signing_digest":hex(&tagged(t,&payload))
        }))
    });
    let want = json!({"canonical_jcs":v["canonical_jcs"],"object_id":v["object_id"],"content_addr":v["content_addr"],"signing_digest":v["signing_digest"]});
    Case::check(
        k,
        result.map_or_else(|e| Outcome::Refuse(e.into()), Outcome::Value),
        Outcome::Value(want),
    )
}

fn real_ssh(v: &Value) -> Option<bool> {
    let digest = bin(v, "digest_hex")?;
    let pre = crypto::ssh_preimage(&digest);
    let pk = bin(v, "pubkey_hex")?;
    let sig = bin(v, "sig_hex")?;
    let armored = v["armored_sig"]
        .as_str()?
        .trim_end_matches('\n')
        .strip_prefix("-----BEGIN SSH SIGNATURE-----\n")?
        .strip_suffix("\n-----END SSH SIGNATURE-----")?;
    let raw = STANDARD.decode(armored.replace('\n', "")).ok()?;
    let mut key = Vec::new();
    crypto::ssh_string(&mut key, b"ssh-ed25519");
    crypto::ssh_string(&mut key, &pk);
    let mut signature = Vec::new();
    crypto::ssh_string(&mut signature, b"ssh-ed25519");
    crypto::ssh_string(&mut signature, &sig);
    let mut wrapper = b"SSHSIG".to_vec();
    wrapper.extend_from_slice(&1u32.to_be_bytes());
    for part in [&key, b"seallink-v1".as_slice(), b"", b"sha512", &signature] {
        crypto::ssh_string(&mut wrapper, part)
    }
    Some(raw == wrapper && pre == bin(v, "preimage_hex")? && crypto::ed25519(&pk, &sig, &pre))
}
pub fn direct(doc: &Value) -> Vec<Case> {
    let mut cases = Vec::new();
    for group in ["jcs_positive", "jcs_negative"] {
        for v in doc[group].as_array().into_iter().flatten() {
            let bytes = bin(v, "input_hex")
                .or_else(|| v["input_utf8"].as_str().map(|s| s.as_bytes().to_vec()));
            let result = bytes
                .ok_or("WIRE_JSON")
                .and_then(|b| parse(&b, 1_048_576).map(drop));
            let expected = if group == "jcs_positive" {
                match v["expected"].as_str() {
                    Some("VALID") => Outcome::Valid,
                    _ => Outcome::Unsupported("invalid fixture expectation".into()),
                }
            } else {
                Outcome::Refuse(v["expected_refusal"].as_str().unwrap_or("").into())
            };
            cases.push(Case::check(id(v), outcome(result), expected));
        }
    }
    let bundle = &doc["three_hashes_and_signatureset"];
    for name in ["envelope_2of3_subset_ab", "envelope_2of3_subset_ac"] {
        cases.push(check_bundle(name, &bundle[name]))
    }
    for v in bundle["negative_signaturesets"]
        .as_array()
        .into_iter()
        .flatten()
    {
        cases.push(Case::check(
            id(v),
            outcome(wire_envelope(&v["object"], &Value::Null)),
            Outcome::Refuse(v["expected_refusal"].as_str().unwrap_or("").into()),
        ));
    }
    if let Some(m) = doc["device_signature_algorithms"].as_object() {
        for (k, v) in m {
            if k != "rule" {
                cases.push(check_bundle(k, v))
            }
        }
    }
    let c = &doc["clause_commitment"];
    let b = jcs(&c["clause_obj"]);
    let actual = bin(c, "salt_hex")
        .filter(|s| s.len() == 32)
        .map(|mut salt| {
            salt.extend_from_slice(&b);
            json!([hex(&b), hex(&tagged("seallink-clause/1", &salt))])
        });
    cases.push(Case::check(
        "clause_commitment",
        Outcome::Value(actual.unwrap_or(Value::Null)),
        Outcome::Value(json!([c["clause_jcs_hex"], c["commitment_hex"]])),
    ));
    for v in doc["ed25519_speccheck"].as_array().into_iter().flatten() {
        let valid = bin(v, "pubkey_hex")
            .zip(bin(v, "sig_hex"))
            .zip(bin(v, "msg_hex"))
            .is_some_and(|((k, s), m)| crypto::ed25519(&k, &s, &m));
        cases.push(Case::check(
            id(v),
            Outcome::Value(valid.into()),
            Outcome::Value(v["expected_valid"].clone()),
        ));
    }
    let art = &doc["artifact_and_log_primitives"];
    let mixed = &art["ed25519_mixed_order_R_reject"];
    let mixed_valid = bin(mixed, "pk_hex")
        .zip(bin(mixed, "sig_hex"))
        .zip(bin(mixed, "msg_hex"))
        .map(|((k, s), m)| crypto::ed25519(&k, &s, &m));
    cases.push(Case::check(
        "ed25519_mixed_order_R_reject",
        Outcome::Value(json!(mixed_valid)),
        Outcome::Value(false.into()),
    ));
    cases.push(Case::check(
        "sshsig_real_keygen",
        Outcome::Value(json!(real_ssh(&art["sshsig_real_keygen"]))),
        Outcome::Value(true.into()),
    ));
    for (n, v) in art["x25519_low_order_rejects"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        cases.push(Case::check(
            &format!("x25519_low_order_rejects/{n}"),
            Outcome::Value(json!(v.as_str().map(|k| key_valid("x25519", k)))),
            Outcome::Value(false.into()),
        ));
    }
    cases
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_controls_recompute_from_inputs() {
        let v: Value =
            serde_json::from_str(include_str!("../../../../vectors/wire-jcs-and-hashes.json"))
                .unwrap();
        let mut good = v["device_signature_algorithms"]["owner_command_fido2_es256"].clone();
        assert!(check_bundle("env", &good).passed);
        good["object"]["payload"]["nonce"] = Value::String("aa".repeat(32));
        assert!(!check_bundle("env", &good).passed);
        let mut raw = v["jcs_negative"][0].clone();
        raw["input_hex"] = Value::String(hex(b"{}"));
        let changed = json!({"jcs_negative":[raw]});
        assert!(!direct(&changed)[0].passed);
    }
    #[test]
    fn client_data_parser_rejects_ambiguous_objects() {
        for bad in [
            r#"{"x":{"a":1,"\u0061":2}}"#,
            r#"{"x":1e9999}"#,
            r#"{"x":"\ufffe"}"#,
            r#"{"x":"\udc00"}"#,
        ] {
            assert!(super::super::json::ijson(bad.as_bytes()).is_none());
        }
        for n in [15, 16] {
            let s = format!(r#"{{"x":{}0{}}}"#, "[".repeat(n), "]".repeat(n));
            assert_eq!(super::super::json::ijson(s.as_bytes()).is_some(), n == 15);
        }
    }
}
