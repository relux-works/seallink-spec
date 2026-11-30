//! `vectors/wire-jcs-and-hashes.json`: the JCS and hash sections owned by sl-core.

use sl_core::*;

fn vec_doc() -> Value {
    load_vector("wire-jcs-and-hashes").expect("load vector")
}

fn hx(v: &Value) -> Vec<u8> {
    from_hex(v.as_str().expect("hex string")).expect("valid hex")
}

/// Checks the hash triple + canonical bytes of a `{canonical_jcs, object, object_id, signing_digest?, content_addr}` record.
fn check_hash_record(name: &str, rec: &Value) -> usize {
    let obj = &rec["object"];
    let mut n = 0;
    let jcs = to_jcs(obj);
    assert_eq!(std::str::from_utf8(&jcs).unwrap(), rec.str_of("canonical_jcs").unwrap(), "{name}: canonical_jcs");
    n += 1;
    // The canonical bytes must also pass Steps 1-5 unchanged.
    let parsed = parse_wire(rec.str_of("canonical_jcs").unwrap().as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(&parsed, obj, "{name}: parse(canonical) == object");
    n += 1;
    let h = object_hashes(obj);
    assert_eq!(to_hex(&h.object_id), rec.str_of("object_id").unwrap(), "{name}: object_id");
    assert_eq!(to_hex(&object_id(obj)), rec.str_of("object_id").unwrap());
    n += 1;
    assert_eq!(to_hex(&h.content_addr), rec.str_of("content_addr").unwrap(), "{name}: content_addr");
    assert_eq!(to_hex(&content_addr(obj)), rec.str_of("content_addr").unwrap());
    n += 1;
    if let Some(sd) = rec.str_of("signing_digest") {
        assert_eq!(to_hex(&h.signing_digest.unwrap()), sd, "{name}: signing_digest");
        assert_eq!(to_hex(&signing_digest(obj).unwrap()), sd);
        n += 1;
    }
    n
}

#[test]
fn jcs_positive() {
    let d = vec_doc();
    let cases = d.arr_of("jcs_positive");
    assert_eq!(cases.len(), 5);
    for c in cases {
        let id = c.str_of("id").unwrap();
        assert_eq!(c.str_of("expected"), Some("VALID"));
        let input = c.str_of("input_utf8").unwrap().as_bytes();
        let v = parse_wire(input).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(to_jcs(&v), input, "{id}: round trip");
    }
    eprintln!("jcs_positive: {}/{} pass", cases.len(), cases.len());
}

#[test]
fn jcs_negative() {
    let d = vec_doc();
    let cases = d.arr_of("jcs_negative");
    assert_eq!(cases.len(), 27);
    let mut fails = Vec::new();
    for c in cases {
        let id = c.str_of("id").unwrap();
        let want = c.str_of("expected_refusal").unwrap();
        let got = match parse_wire(&hx(&c["input_hex"])) {
            Ok(_) => "VALID".to_string(),
            Err(e) => e.code.to_string(),
        };
        if got != want {
            fails.push(format!("{id}: want {want} got {got}"));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
    eprintln!("jcs_negative: {}/{} pass", cases.len(), cases.len());
}

#[test]
fn three_hashes_and_signatureset_hashes() {
    let d = vec_doc();
    let t = &d["three_hashes_and_signatureset"];
    let ab = &t["envelope_2of3_subset_ab"];
    let ac = &t["envelope_2of3_subset_ac"];
    let n = check_hash_record("subset_ab", ab) + check_hash_record("subset_ac", ac);
    // Invariance: same id and digest, different content address.
    assert_eq!(ab["object_id"], ac["object_id"]);
    assert_eq!(ab["signing_digest"], ac["signing_digest"]);
    assert_ne!(ab["content_addr"], ac["content_addr"]);
    // (negative_signaturesets are Step 8/9b refusals: sl-wire / sl-crypto scope.)
    eprintln!("three_hashes_and_signatureset (hash/id parts): 2/2 envelopes ({n} checks) + invariance pass");
}

#[test]
fn clause_commitment() {
    let d = vec_doc();
    let c = &d["clause_commitment"];
    let obj = &c["clause_obj"];
    assert_eq!(to_jcs(obj), hx(&c["clause_jcs_hex"]));
    let salt: [u8; 32] = hx(&c["salt_hex"]).try_into().unwrap();
    assert_eq!(to_hex(&clause_commit(&salt, obj)), c.str_of("commitment_hex").unwrap());
    assert_eq!(to_hex(&clause_commit_bytes(&salt, &hx(&c["clause_jcs_hex"]))), c.str_of("commitment_hex").unwrap());
    // ClauseObject bytes pass Steps 1-5 in the ClauseObject LF context too.
    let o = WireParseOptions { lf: LfContext::ClauseObject, ..Default::default() };
    assert_eq!(&parse_wire_with(&hx(&c["clause_jcs_hex"]), &o).unwrap(), obj);
    eprintln!("clause_commitment: 1/1 pass");
}

#[test]
fn device_signature_algorithms_hashes() {
    let d = vec_doc();
    let ds = d["device_signature_algorithms"].as_object().unwrap();
    let mut recs = 0;
    for (k, rec) in ds.iter() {
        if rec.is_object() {
            check_hash_record(k, rec);
            recs += 1;
        }
    }
    assert_eq!(recs, 5);
    eprintln!("device_signature_algorithms (hash/id parts): {recs}/{recs} pass");
}

#[test]
fn sshsig_preimage_digest_framing() {
    // Pure hash framing of the SSHSIG preimage (SPEC-01 §4.1): b"SSHSIG" || string("seallink-v1") ||
    // string("") || string("sha512") || string(SHA512(digest)). Signature verification is sl-crypto's.
    let d = vec_doc();
    let s = &d["artifact_and_log_primitives"]["sshsig_real_keygen"];
    let digest = hx(&s["digest_hex"]);
    let string = |x: &[u8]| -> Vec<u8> {
        let mut v = (x.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(x);
        v
    };
    let mut pre = b"SSHSIG".to_vec();
    pre.extend(string(b"seallink-v1"));
    pre.extend(string(b""));
    pre.extend(string(b"sha512"));
    pre.extend(string(&sha512(&digest)));
    assert_eq!(pre.len(), 103);
    assert_eq!(pre, hx(&s["preimage_hex"]));
    eprintln!("sshsig preimage framing: 1/1 pass");
}

#[test]
fn trace_document_hashes() {
    // Every `{canonical_jcs, object, object_id, content_addr[, signing_digest]}` record in the traces.
    let mut total = 0;
    for name in [
        "trace-01-mail-offline-revoke",
        "trace-02-guardian-succession-assent",
        "trace-03-delegation-pool-single-use",
        "trace-04-agent-guardian-intake",
    ] {
        let d = load_vector(name).unwrap();
        let mut stack: Vec<(String, &Value)> = vec![(name.to_string(), &d)];
        while let Some((p, v)) = stack.pop() {
            match v {
                Value::Object(m) => {
                    if m.contains_key("canonical_jcs") && m.contains_key("object") && m.contains_key("object_id") {
                        check_hash_record(&p, v);
                        total += 1;
                    }
                    for (k, e) in m.iter() {
                        stack.push((format!("{p}/{k}"), e));
                    }
                }
                Value::Array(a) => {
                    for (i, e) in a.iter().enumerate() {
                        stack.push((format!("{p}/{i}"), e));
                    }
                }
                _ => {}
            }
        }
    }
    assert!(total > 10, "found {total}");
    eprintln!("trace hash records: {total}/{total} pass");
}
