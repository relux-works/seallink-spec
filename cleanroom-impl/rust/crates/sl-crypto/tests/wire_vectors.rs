//! `vectors/wire-jcs-and-hashes.json`: every signature / key section.

mod common;

use common::*;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use serde_json::Value;
use sl_crypto::hash::{sha256, sha512};
use sl_crypto::keys::validate_x25519;
use sl_crypto::schemes::{parse_sshsig_armored, sshsig_preimage, verify_ed25519_strict, verify_ssh_ed25519};
use sl_crypto::sigset::verify_signature_set_bound;
use sl_crypto::{verify_signature_set, Alg, Code, Policy, PolicyKind, Presence, SetOpts};

fn report(section: &str, pass: usize, total: usize) {
    println!("[sl-crypto] {section}: {pass}/{total} pass");
    assert_eq!(pass, total, "{section}: {pass}/{total}");
}

#[test]
fn ed25519_speccheck() {
    let v = load_vectors("wire-jcs-and-hashes.json");
    let items = v["ed25519_speccheck"].as_array().unwrap();
    let mut pass = 0;
    for it in items {
        let pk = h32(it["pubkey_hex"].as_str().unwrap());
        let msg = sl_crypto::hexs::decode(it["msg_hex"].as_str().unwrap()).unwrap();
        let sig = sl_crypto::hexs::decode_array::<64>(it["sig_hex"].as_str().unwrap()).unwrap();
        let got = verify_ed25519_strict(&pk, &msg, &sig).is_ok();
        if got == it["expected_valid"].as_bool().unwrap() {
            pass += 1;
        } else {
            println!("FAIL {}", it["id"]);
        }
    }
    report("ed25519_speccheck", pass, items.len());
}

#[test]
fn ed25519_mixed_order_r_reject() {
    let v = load_vectors("wire-jcs-and-hashes.json");
    let it = &v["artifact_and_log_primitives"]["ed25519_mixed_order_R_reject"];
    let pk = h32(it["pk_hex"].as_str().unwrap());
    let msg = sl_crypto::hexs::decode(it["msg_hex"].as_str().unwrap()).unwrap();
    let sig = sl_crypto::hexs::decode_array::<64>(it["sig_hex"].as_str().unwrap()).unwrap();
    let mut pass = 0;
    if verify_ed25519_strict(&pk, &msg, &sig) == Err(Code::WireSignature) {
        pass += 1;
    }
    // Sanity: R is a mixed-order point that a *cofactored* verifier would accept, so the
    // rejection above is exactly the strict cofactorless rule.
    let r = CompressedEdwardsY(sig[..32].try_into().unwrap()).decompress().unwrap();
    let a = CompressedEdwardsY(pk).decompress().unwrap();
    let s = Scalar::from_canonical_bytes(sig[32..].try_into().unwrap()).unwrap();
    let mut h = sig[..32].to_vec();
    h.extend_from_slice(&pk);
    h.extend_from_slice(&msg);
    let k = Scalar::from_bytes_mod_order_wide(&sha512(&h));
    let diff = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a), &s) - r;
    assert!(!r.is_small_order() && !r.is_torsion_free());
    assert!(!diff.is_identity() && diff.mul_by_cofactor().is_identity());
    // The same signature also fails under ssh-ed25519 / fido2-eddsa paths (shared strict core).
    report("ed25519_mixed_order_R_reject", pass, 1);
}

#[test]
fn sshsig_real_keygen() {
    let v = load_vectors("wire-jcs-and-hashes.json");
    let it = &v["artifact_and_log_primitives"]["sshsig_real_keygen"];
    let digest = h32(it["digest_hex"].as_str().unwrap());
    let pk = h32(it["pubkey_hex"].as_str().unwrap());
    let sig = sl_crypto::hexs::decode_array::<64>(it["sig_hex"].as_str().unwrap()).unwrap();
    let mut checks = 0;
    let mut pass = 0;
    // 1. exact 103-byte preimage
    checks += 1;
    let pre = sshsig_preimage(&digest);
    if hx(&pre) == it["preimage_hex"].as_str().unwrap() && pre.len() == 103 {
        pass += 1;
    }
    // 2. raw wire signature verifies under ssh-ed25519
    checks += 1;
    if verify_ssh_ed25519(&pk, &digest, &sig).is_ok() {
        pass += 1;
    }
    // 3. the stock ssh-keygen armored signature decodes to the same key/signature/profile
    checks += 1;
    let parsed = parse_sshsig_armored(it["armored_sig"].as_str().unwrap()).unwrap();
    if parsed.public_key == pk && parsed.signature == sig && parsed.is_seallink_profile() {
        pass += 1;
    }
    // 4. a different digest, or raw (non-SSHSIG) ed25519 over the digest, must not verify
    checks += 1;
    let mut other = digest;
    other[0] ^= 1;
    if verify_ssh_ed25519(&pk, &other, &sig).is_err() && verify_ed25519_strict(&pk, &digest, &sig).is_err() {
        pass += 1;
    }
    report("sshsig_real_keygen", pass, checks);
}

#[test]
fn x25519_low_order_rejects() {
    let v = load_vectors("wire-jcs-and-hashes.json");
    let items = v["artifact_and_log_primitives"]["x25519_low_order_rejects"].as_array().unwrap();
    let mut pass = 0;
    for it in items {
        if validate_x25519(&h32(it.as_str().unwrap())) == Err(Code::WireKey) {
            pass += 1;
        } else {
            println!("FAIL accepted {it}");
        }
    }
    report("x25519_low_order_rejects", pass, items.len());
    // Positive control: RFC 7748 §6.1 Alice public key.
    assert!(validate_x25519(&h32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")).is_ok());
}

fn alg_of(env: &Value) -> Alg {
    Alg::from_policy_alg(env["signatures"]["policy"].get("alg").and_then(Value::as_str)).unwrap()
}

fn opts_for(env: &Value, fido2_enabled: bool) -> SetOpts {
    SetOpts {
        kind: PolicyKind::for_envelope_type(env["payload"]["type"].as_str().unwrap()),
        fido2_enabled,
        ..Default::default()
    }
}

/// Check the three hashes of a positive envelope item and return the parsed object.
fn check_hashes(item: &Value) -> bool {
    let obj = &item["object"];
    let (id, digest) = payload_hashes(obj);
    let canon = jcs(obj);
    hx(&id) == item["object_id"].as_str().unwrap()
        && hx(&digest) == item["signing_digest"].as_str().unwrap()
        && canon == item["canonical_jcs"].as_str().unwrap()
        && hx(&sha256(canon.as_bytes())) == item["content_addr"].as_str().unwrap()
}

#[test]
fn device_signature_algorithms() {
    let v = load_vectors("wire-jcs-and-hashes.json");
    let sec = v["device_signature_algorithms"].as_object().unwrap();
    let mut pass = 0;
    let mut total = 0;
    for (name, item) in sec {
        if name == "rule" {
            continue;
        }
        let obj = &item["object"];
        let alg = alg_of(obj);
        let set = sigset_from_json(&obj["signatures"]);
        let (_, digest) = payload_hashes(obj);
        // (a) hashes, (b) verifies with the module enabled as needed, (c) binds to its own 1-of-1 key policy.
        total += 1;
        let ok_hashes = check_hashes(item);
        let ok_verify = verify_signature_set(&set, &digest, &opts_for(obj, alg.is_fido2())).is_ok();
        let pk = &set.policy.pks[0];
        let expected = Policy::single_key(alg.policy_alg(), pk, set.policy.rp_id.as_deref());
        let ok_bound = verify_signature_set_bound(&set, &expected, &digest, &opts_for(obj, alg.is_fido2())).is_ok();
        if ok_hashes && ok_verify && ok_bound {
            pass += 1;
        } else {
            println!("FAIL {name}: hashes={ok_hashes} verify={ok_verify} bound={ok_bound}");
        }
        // (d) module gate + presence semantics.
        total += 1;
        let gate_ok = if alg.is_fido2() {
            let disabled = verify_signature_set(&set, &digest, &opts_for(obj, false)) == Err(Code::ActionUnsupported);
            let flags = sl_crypto::hexs::decode(set.sigs[0].authenticator_data_hex.as_deref().unwrap()).unwrap()[32];
            let mut uv = opts_for(obj, true);
            uv.required_presence = Presence::Uv;
            let uv_res = verify_signature_set(&set, &digest, &uv);
            let uv_ok = if flags & 0x04 != 0 { uv_res.is_ok() } else { uv_res == Err(Code::WireSignature) };
            disabled && uv_ok
        } else {
            let mut up = opts_for(obj, false);
            up.required_presence = Presence::Up;
            verify_signature_set(&set, &digest, &up) == Err(Code::WireSignature)
        };
        if gate_ok {
            pass += 1;
        } else {
            println!("FAIL {name}: module gate / presence");
        }
        // (e) tampered digest fails.
        total += 1;
        let mut d2 = digest;
        d2[31] ^= 0x80;
        if verify_signature_set(&set, &d2, &opts_for(obj, alg.is_fido2())) == Err(Code::WireSignature) {
            pass += 1;
        } else {
            println!("FAIL {name}: tampered digest admitted");
        }
    }
    report("device_signature_algorithms", pass, total);
}

#[test]
fn three_hashes_and_signatureset_positive() {
    let v = load_vectors("wire-jcs-and-hashes.json");
    let sec = &v["three_hashes_and_signatureset"];
    let mut pass = 0;
    let mut total = 0;
    let mut ids = Vec::new();
    let mut addrs = Vec::new();
    for name in ["envelope_2of3_subset_ab", "envelope_2of3_subset_ac"] {
        total += 1;
        let item = &sec[name];
        let obj = &item["object"];
        let set = sigset_from_json(&obj["signatures"]);
        let (_, digest) = payload_hashes(obj);
        // Authoritative policy: the issuer's role policy pinned in the payload (link.grant stand-in).
        let expected = policy_from_json(&obj["payload"]["issuer"]["role_policy"]);
        let opts = opts_for(obj, false);
        let ok = check_hashes(item)
            && opts.kind == PolicyKind::Threshold
            && verify_signature_set(&set, &digest, &opts).is_ok()
            && verify_signature_set_bound(&set, &expected, &digest, &opts).is_ok();
        if ok {
            pass += 1;
        } else {
            println!("FAIL {name}");
        }
        ids.push((item["object_id"].clone(), item["signing_digest"].clone()));
        addrs.push(item["content_addr"].clone());
    }
    total += 1;
    if ids[0] == ids[1] && addrs[0] != addrs[1] {
        pass += 1; // invariance_note
    }
    report("three_hashes_and_signatureset (positive envelopes + invariance)", pass, total);
}

#[test]
fn negative_signaturesets() {
    let v = load_vectors("wire-jcs-and-hashes.json");
    let items = v["three_hashes_and_signatureset"]["negative_signaturesets"].as_array().unwrap();
    let mut pass = 0;
    for it in items {
        let obj = &it["object"];
        let set = sigset_from_json(&obj["signatures"]);
        let (_, digest) = payload_hashes(obj);
        let got = verify_signature_set(&set, &digest, &opts_for(obj, false));
        let want = it["expected_refusal"].as_str().unwrap();
        if got.as_ref().err().map(Code::as_str) == Some(want) {
            pass += 1;
        } else {
            println!("FAIL {}: got {:?}, want {}", it["id"], got, want);
        }
    }
    report("negative_signaturesets", pass, items.len());
}

#[test]
fn envelope_adapter_over_all_envelope_items() {
    // verify_envelope(sl_core::Value) must reproduce every positive and negative envelope outcome.
    let v = load_vectors("wire-jcs-and-hashes.json");
    let mut cases: Vec<(Value, Option<String>)> = Vec::new();
    for (k, item) in v["device_signature_algorithms"].as_object().unwrap() {
        if k != "rule" {
            cases.push((item["object"].clone(), None));
        }
    }
    for k in ["envelope_2of3_subset_ab", "envelope_2of3_subset_ac"] {
        cases.push((v["three_hashes_and_signatureset"][k]["object"].clone(), None));
    }
    for it in v["three_hashes_and_signatureset"]["negative_signaturesets"].as_array().unwrap() {
        cases.push((it["object"].clone(), Some(it["expected_refusal"].as_str().unwrap().to_owned())));
    }
    let mut pass = 0;
    for (obj, want) in &cases {
        let fido2_enabled = obj["signatures"]["policy"].get("alg").and_then(Value::as_str).is_some_and(|a| a.starts_with("fido2-"));
        let got = sl_crypto::verify_envelope(&to_core(obj), None, &SetOpts { fido2_enabled, ..Default::default() });
        let ok = match want {
            None => got.is_ok(),
            Some(w) => got.as_ref().err().map(|c| c.as_str()) == Some(w.as_str()),
        };
        if ok {
            pass += 1;
        } else {
            println!("FAIL envelope {:?}: got {:?}", want, got);
        }
    }
    report("verify_envelope (sl-core Value path) over device/positive/negative envelopes", pass, cases.len());
}
