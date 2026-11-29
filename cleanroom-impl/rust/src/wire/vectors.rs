//! Direct assertions: expected results are consulted only after evaluation.
use super::{
    canonical,
    crypto::{bytes, ed, key, ssh},
    parse, tagged, verify,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
type Outcome = Result<(), String>;

fn equal<T: PartialEq + std::fmt::Debug>(found: T, expected: T) -> Outcome {
    if found == expected {
        Ok(())
    } else {
        Err(format!("observed {found:?}, expected {expected:?}"))
    }
}
fn refusal(r: Outcome, v: &Value) -> Outcome {
    equal(r.err(), v.as_str().map(str::to_owned))
}
// OpenSSH armored signatures carry their own key, namespace, hash algorithm
// and raw signature. Verify their framing before using the parallel hex fields.
fn ssh_container(v: &Value) -> Outcome {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let armor = v["armored_sig"].as_str().ok_or("missing SSH armor")?;
    let mut lines = armor.lines();
    if lines.next() != Some("-----BEGIN SSH SIGNATURE-----")
        || lines.next_back() != Some("-----END SSH SIGNATURE-----")
    {
        return Err("SSH armor delimiters".into());
    }
    let packed = STANDARD
        .decode(lines.collect::<String>())
        .map_err(|_| "SSH armor base64")?;
    fn string<'a>(b: &mut &'a [u8]) -> Result<&'a [u8], String> {
        let (prefix, rest) = b.split_at_checked(4).ok_or("SSH short field")?;
        let n = u32::from_be_bytes(prefix.try_into().map_err(|_| "SSH length")?) as usize;
        let (x, next) = rest.split_at_checked(n).ok_or("SSH short value")?;
        *b = next;
        Ok(x)
    }
    let mut b = packed
        .strip_prefix(b"SSHSIG\0\0\0\x01")
        .ok_or("SSH version/magic")?;
    let mut pubkey = string(&mut b)?;
    if string(&mut pubkey)? != b"ssh-ed25519"
        || string(&mut pubkey)? != bytes(&v["pubkey_hex"])
        || !pubkey.is_empty()
        || string(&mut b)? != b"seallink-v1"
        || !string(&mut b)?.is_empty()
        || string(&mut b)? != b"sha512"
    {
        return Err("SSH identity/domain/hash mismatch".into());
    }
    let mut sig = string(&mut b)?;
    if !b.is_empty()
        || string(&mut sig)? != b"ssh-ed25519"
        || string(&mut sig)? != bytes(&v["sig_hex"])
        || !sig.is_empty()
    {
        return Err("SSH signature framing mismatch".into());
    }
    Ok(())
}
fn envelope(root: &Path, c: &Value, cfg: &Value) -> Outcome {
    let o = &c["object"];
    let b = canonical(o);
    let p = &o["payload"];
    let j = canonical(p);
    verify(root, &b, cfg)?;
    equal(
        b,
        c["canonical_jcs"]
            .as_str()
            .ok_or("missing canonical_jcs")?
            .as_bytes()
            .to_vec(),
    )?;
    equal(
        hex::encode(Sha256::digest(&j)),
        c["object_id"].as_str().unwrap_or("").into(),
    )?;
    equal(
        hex::encode(tagged(p["type"].as_str().ok_or("missing type")?, &j)),
        c["signing_digest"].as_str().unwrap_or("").into(),
    )?;
    equal(
        hex::encode(Sha256::digest(canonical(o))),
        c["content_addr"].as_str().unwrap_or("").into(),
    )
}
pub fn suite(root: &Path, doc: &Value) -> Vec<(String, Outcome)> {
    let mut rows = vec![];
    for v in doc["jcs_positive"].as_array().into_iter().flatten() {
        let id = v["id"].as_str().unwrap_or("");
        let r = parse(v["input_utf8"].as_str().unwrap_or("").as_bytes()).map(|_| ());
        rows.push((id.to_owned(), r))
    }
    for v in doc["jcs_negative"].as_array().into_iter().flatten() {
        let r = parse(&bytes(&v["input_hex"])).map(|_| ());
        rows.push((
            v["id"].as_str().unwrap_or("").to_owned(),
            refusal(r, &v["expected_refusal"]),
        ))
    }
    for group in [
        "three_hashes_and_signatureset",
        "device_signature_algorithms",
    ] {
        for (id, c) in doc[group].as_object().into_iter().flatten() {
            if c.get("object").is_some() {
                let cfg = if c["object"]["signatures"]["policy"]["alg"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("fido2-"))
                {
                    json!({"enabled_modules":["core","webauthn-fido2"]})
                } else {
                    json!({})
                };
                rows.push((id.clone(), envelope(root, c, &cfg)));
            }
        }
    }
    for v in doc["three_hashes_and_signatureset"]["negative_signaturesets"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let r = verify(root, &canonical(&v["object"]), &json!({}));
        rows.push((
            v["id"].as_str().unwrap_or("").into(),
            refusal(r, &v["expected_refusal"]),
        ))
    }
    for v in doc["ed25519_speccheck"].as_array().into_iter().flatten() {
        let b = ed(
            &bytes(&v["pubkey_hex"]),
            &bytes(&v["sig_hex"]),
            &bytes(&v["msg_hex"]),
        );
        rows.push((
            v["id"].as_str().unwrap_or("").into(),
            equal(b, v["expected_valid"] == true),
        ));
    }
    let d = &doc["clause_commitment"];
    let mut pre = bytes(&d["salt_hex"]);
    let b = canonical(&d["clause_obj"]);
    pre.extend_from_slice(&b);
    rows.push((
        "clause_commitment".into(),
        equal(bytes(&d["clause_jcs_hex"]), b).and_then(|_| {
            equal(
                tagged("seallink-clause/1", &pre),
                bytes(&d["commitment_hex"]),
            )
        }),
    ));
    let d = &doc["journal_commit_vectors"];
    let mut head = tagged("seallink-journal/1", &bytes(&d["journal_id"]));
    rows.push((
        "journal_commit/c0".into(),
        equal(head.clone(), bytes(&d["c0"])),
    ));
    for s in d["steps"].as_array().into_iter().flatten() {
        head.extend_from_slice(&canonical(&s["entry"]));
        head = tagged("seallink-journal/1", &head);
        rows.push((
            s["id"].as_str().unwrap_or("").into(),
            equal(head.clone(), bytes(&s["c_after"])),
        ))
    }
    let a = &doc["artifact_and_log_primitives"];
    let v = &a["ed25519_mixed_order_R_reject"];
    rows.push((
        "ed25519_mixed_order_R_reject".into(),
        equal(
            ed(
                &bytes(&v["pk_hex"]),
                &bytes(&v["sig_hex"]),
                &bytes(&v["msg_hex"]),
            ),
            false,
        ),
    ));
    let v = &a["sshsig_real_keygen"];
    let pre = ssh(&bytes(&v["digest_hex"]));
    rows.push((
        "sshsig_real_keygen".into(),
        ssh_container(v)
            .and_then(|_| equal(pre.clone(), bytes(&v["preimage_hex"])))
            .and_then(|_| {
                equal(
                    ed(&bytes(&v["pubkey_hex"]), &bytes(&v["sig_hex"]), &pre),
                    true,
                )
            }),
    ));
    for (i, x) in a["x25519_low_order_rejects"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        rows.push((
            format!("x25519_low_order_rejects/{i}"),
            equal(key("x25519", &bytes(x)), false),
        ))
    }
    rows
}
