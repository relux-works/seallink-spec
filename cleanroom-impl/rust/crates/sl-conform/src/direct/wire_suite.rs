//! `vectors/wire-jcs-and-hashes.json` — Phase A: Restricted JCS, three hashes, signature algorithms, Merkle/log primitives.
//!
//! One [`Check`](crate::direct::Check) per vector item (`section` = top-level key; for the
//! keyed sections `artifact_and_log_primitives`, `clause_commitment`,
//! `device_signature_algorithms`, `journal_commit_vectors` and `three_hashes_and_signatureset`
//! every member is an item, list members contribute one check per element). Each item is
//! decided by the crate that owns it: `sl-core` (JCS, hashes), `sl-wire` (Steps 6–9b),
//! `sl-crypto` (signatures, keys), `sl-merkle` (Merkle / log / journal / fs-verity /
//! artifact ids) and `sl-ledger` (SLNK framing, AuxPoW).

use crate::direct::DirectResult;
use sl_core::{from_hex, to_hex, to_jcs, Value};
use sl_wire::WireOptions;
use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// Shared helpers (also used by the ledger / constraints suites)
// ---------------------------------------------------------------------------

/// `true` iff the normative text (`spec/`, `profiles/`, `CONFORMANCE.md`) cites rule `id`.
pub(crate) fn rule_cited(id: &str) -> bool {
    static TEXT: OnceLock<String> = OnceLock::new();
    let t = TEXT.get_or_init(|| {
        let root = sl_core::repo_root();
        let mut s = String::new();
        for dir in ["spec", "profiles"] {
            if let Ok(rd) = std::fs::read_dir(root.join(dir)) {
                let mut paths: Vec<_> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "md")).collect();
                paths.sort();
                for p in paths {
                    s.push_str(&std::fs::read_to_string(p).unwrap_or_default());
                }
            }
        }
        s.push_str(&std::fs::read_to_string(root.join("CONFORMANCE.md")).unwrap_or_default());
        s
    });
    // Exact token match (not a prefix of a longer id such as SL-WIRE-0011).
    let b = t.as_bytes();
    let mut from = 0;
    while let Some(i) = t[from..].find(id) {
        let end = from + i + id.len();
        if !b.get(end).is_some_and(u8::is_ascii_digit) {
            return true;
        }
        from = end;
    }
    false
}

/// Record a `rule` member: the cited rule id exists in the normative text.
// SPEC-GAP CONF-W2: metadata items are checked for consistency with the normative inputs.
pub(crate) fn check_rule(res: &mut DirectResult, section: &str, id: &str, v: &Value) {
    match v.as_str() {
        Some(r) => res.check(section, id, rule_cited(r), format!("rule {r} not cited by spec/, profiles/ or CONFORMANCE.md")),
        None => res.fail(section, id, "rule is not a string"),
    }
}

/// Hex field → bytes (`None` on missing / non-hex).
pub(crate) fn hx(v: &Value) -> Option<Vec<u8>> {
    v.as_str().and_then(from_hex)
}

pub(crate) fn h32(v: &Value) -> Option<[u8; 32]> {
    hx(v).and_then(|b| b.try_into().ok())
}

/// Outcome of a wire-pipeline run as a code (`"ADMIT"` on success).
pub(crate) fn code_of<T>(r: &Result<T, sl_core::WireError>) -> String {
    match r {
        Ok(_) => "ADMIT".into(),
        Err(e) => e.code.to_string(),
    }
}

/// Wire options with exactly `modules` enabled.
pub(crate) fn opts(modules: &[&str]) -> WireOptions {
    WireOptions::with_modules(modules.iter().copied())
}

/// `{canonical_jcs, object, object_id, signing_digest?, content_addr, schema?}` record checks.
fn hash_record(rec: &Value) -> Result<(), String> {
    let obj = rec.get("object").ok_or("object missing")?;
    let canon = rec.str_of("canonical_jcs").ok_or("canonical_jcs missing")?;
    if to_jcs(obj) != canon.as_bytes() {
        return Err("canonical_jcs != JCS(object)".into());
    }
    let parsed = sl_core::parse_wire(canon.as_bytes()).map_err(|e| format!("canonical_jcs fails Steps 1-5: {e}"))?;
    if &parsed != obj {
        return Err("parse(canonical_jcs) != object".into());
    }
    let h = sl_core::object_hashes(obj);
    if Some(to_hex(&h.object_id).as_str()) != rec.str_of("object_id") {
        return Err(format!("object_id: got {}", to_hex(&h.object_id)));
    }
    if Some(to_hex(&h.content_addr).as_str()) != rec.str_of("content_addr") {
        return Err(format!("content_addr: got {}", to_hex(&h.content_addr)));
    }
    if let Some(sd) = rec.str_of("signing_digest") {
        if h.signing_digest.map(|d| to_hex(&d)).as_deref() != Some(sd) {
            return Err("signing_digest mismatch".into());
        }
    }
    if let Some(schema) = rec.str_of("schema") {
        sl_core::schemas().validate(schema, obj).map_err(|e| format!("schema {schema}: {e}"))?;
    }
    Ok(())
}

fn alg_of(obj: &Value) -> Option<&str> {
    obj.get("signatures").and_then(|s| s.get("policy")).and_then(|p| p.str_of("alg"))
}

// ---------------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------------

/// Execute the suite over the loaded vector document.
pub fn run(doc: &Value) -> DirectResult {
    let mut res = DirectResult::default();
    jcs_positive(doc, &mut res);
    jcs_negative(doc, &mut res);
    three_hashes(doc, &mut res);
    clause_commitment(doc, &mut res);
    device_signature_algorithms(doc, &mut res);
    ed25519_speccheck(doc, &mut res);
    journal_commit_vectors(doc, &mut res);
    artifact_and_log_primitives(doc, &mut res);
    res
}

// SPEC-GAP CONF-W3: untyped positives are "VALID" under Steps 1-5 (Step 6 would refuse WIRE_TYPE).
fn jcs_positive(doc: &Value, res: &mut DirectResult) {
    const S: &str = "jcs_positive";
    for (i, c) in doc.arr_of(S).iter().enumerate() {
        let id = c.str_of("id").map(String::from).unwrap_or_else(|| i.to_string());
        let r = (|| -> Result<(), String> {
            if c.str_of("expected") != Some("VALID") {
                return Err(format!("unexpected expectation {:?}", c.get("expected")));
            }
            let input = c.str_of("input_utf8").ok_or("input_utf8 missing")?.as_bytes();
            let v = sl_core::parse_wire(input).map_err(|e| e.to_string())?;
            if to_jcs(&v) != input {
                return Err("round trip differs".into());
            }
            if let Some(r) = c.str_of("rule") {
                if !rule_cited(r) {
                    return Err(format!("rule {r} not cited"));
                }
            }
            Ok(())
        })();
        res.result(S, id, r);
    }
}

fn jcs_negative(doc: &Value, res: &mut DirectResult) {
    const S: &str = "jcs_negative";
    for (i, c) in doc.arr_of(S).iter().enumerate() {
        let id = c.str_of("id").map(String::from).unwrap_or_else(|| i.to_string());
        let Some(bytes) = c.get("input_hex").and_then(hx) else {
            res.fail(S, id, "input_hex missing or not hex");
            continue;
        };
        let want = c.str_of("expected_refusal").unwrap_or("?");
        // Full SPEC-01 §7 pipeline: every negative must refuse at its Step 1-5 code.
        let got = code_of(&sl_wire::verify_wire_bytes(&bytes, &WireOptions::default()));
        let core = code_of(&sl_core::parse_wire(&bytes));
        let rule_ok = c.str_of("rule").is_none_or(rule_cited);
        res.check(S, id, got == want && core == want && rule_ok, format!("want {want}, pipeline {got}, steps1-5 {core}, rule cited {rule_ok}"));
    }
}

fn three_hashes(doc: &Value, res: &mut DirectResult) {
    const S: &str = "three_hashes_and_signatureset";
    let t = &doc[S];
    let Some(m) = t.as_object() else {
        res.fail(S, "section", "not an object");
        return;
    };
    for (k, v) in m.iter() {
        match k.as_str() {
            "rule" => check_rule(res, S, "rule", v),
            "invariance_note" => {
                let ab = &t["envelope_2of3_subset_ab"];
                let ac = &t["envelope_2of3_subset_ac"];
                let ia = (sl_core::object_id(&ab["object"]), sl_core::signing_digest(&ab["object"]));
                let ic = (sl_core::object_id(&ac["object"]), sl_core::signing_digest(&ac["object"]));
                let ok = ia == ic && ia.1.is_some() && sl_core::content_addr(&ab["object"]) != sl_core::content_addr(&ac["object"]) && v.is_string();
                res.check(S, "invariance_note", ok, "2-of-3 subsets must share object_id + signing_digest and differ in content_addr");
            }
            "negative_signaturesets" => {
                for (i, it) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
                    let id = format!("negative_signaturesets/{}", it.str_of("id").map(String::from).unwrap_or_else(|| i.to_string()));
                    let want = it.str_of("expected_refusal").unwrap_or("?");
                    let obj = &it["object"];
                    // The whole pipeline (Steps 1-9b, core-only) and the signature-set primitive agree.
                    let got = code_of(&sl_wire::verify_wire_value(obj, &opts(&["core"])));
                    let prim = match (sl_crypto::sigset_from_value(&obj["signatures"]), sl_core::signing_digest(obj)) {
                        (Ok(set), Some(d)) => {
                            let so = sl_crypto::SetOpts { kind: sl_crypto::PolicyKind::for_envelope_type(obj["payload"].str_of("type").unwrap_or("")), ..Default::default() };
                            match sl_crypto::verify_signature_set(&set, &d, &so) {
                                Ok(_) => "ADMIT".to_string(),
                                Err(c) => c.as_str().to_string(),
                            }
                        }
                        (Err(c), _) => c.as_str().to_string(),
                        (_, None) => "no digest".to_string(),
                    };
                    res.check(S, id, got == want && prim == want, format!("want {want}, pipeline {got}, sigset {prim}"));
                }
            }
            name if v.is_object() && v.get("object").is_some() => {
                let r = (|| -> Result<(), String> {
                    hash_record(v)?;
                    let obj = &v["object"];
                    sl_wire::verify_wire_value(obj, &opts(&["core"])).map_err(|e| format!("pipeline: {e}"))?;
                    // Policy binding (SL-WIRE-013 rule 4) to the issuer's pinned role policy.
                    let expected = sl_crypto::policy_from_value(&obj["payload"]["issuer"]["role_policy"]).map_err(|c| format!("role_policy: {c}"))?;
                    sl_crypto::verify_envelope(obj, Some(&expected), &Default::default()).map_err(|c| format!("bound verification: {c}"))?;
                    Ok(())
                })();
                res.result(S, name.to_string(), r);
            }
            other => res.fail(S, other.to_string(), "unrecognised item"),
        }
    }
}

fn clause_commitment(doc: &Value, res: &mut DirectResult) {
    const S: &str = "clause_commitment";
    let c = &doc[S];
    let Some(m) = c.as_object() else {
        res.fail(S, "section", "not an object");
        return;
    };
    for (k, v) in m.iter() {
        let r: Result<(), String> = match k.as_str() {
            "rule" => {
                check_rule(res, S, "rule", v);
                continue;
            }
            "clause_obj" => {
                // A standalone ClauseObject passes Steps 1-5 in its LF context and its schema.
                let o = sl_core::WireParseOptions { lf: sl_core::LfContext::ClauseObject, ..Default::default() };
                match sl_core::parse_wire_with(&to_jcs(v), &o) {
                    Ok(p) if &p == v => sl_core::schemas().validate("schemas/contract.schema.json#/$defs/ClauseObject", v).map_err(|e| e.to_string()),
                    Ok(_) => Err("round trip differs".into()),
                    Err(e) => Err(e.to_string()),
                }
            }
            "clause_jcs_hex" => {
                if hx(v).as_deref() == Some(to_jcs(&c["clause_obj"]).as_slice()) {
                    Ok(())
                } else {
                    Err("clause_jcs_hex != JCS(clause_obj)".into())
                }
            }
            "salt_hex" => {
                if h32(v).is_some() && v.as_str().is_some_and(|s| sl_core::is_lower_hex(s, 64)) {
                    Ok(())
                } else {
                    Err("salt must be 32 bytes lowercase hex".into())
                }
            }
            "commitment_hex" => (|| {
                let salt = h32(&c["salt_hex"]).ok_or("salt")?;
                let want = v.as_str().ok_or("commitment_hex")?;
                let a = to_hex(&sl_core::clause_commit(&salt, &c["clause_obj"]));
                let b = to_hex(&sl_core::clause_commit_bytes(&salt, &hx(&c["clause_jcs_hex"]).ok_or("clause_jcs_hex")?));
                if a == want && b == want {
                    Ok(())
                } else {
                    Err(format!("commit = {a} / {b}"))
                }
            })(),
            other => Err(format!("unrecognised item {other}")),
        };
        res.result(S, k.clone(), r);
    }
}

fn device_signature_algorithms(doc: &Value, res: &mut DirectResult) {
    const S: &str = "device_signature_algorithms";
    let Some(m) = doc[S].as_object() else {
        res.fail(S, "section", "not an object");
        return;
    };
    for (k, rec) in m.iter() {
        if k == "rule" {
            check_rule(res, S, "rule", rec);
            continue;
        }
        let r = (|| -> Result<(), String> {
            hash_record(rec)?;
            let obj = &rec["object"];
            let fido2 = alg_of(obj).is_some_and(|a| a.starts_with("fido2-"));
            let mods: &[&str] = if fido2 { &["core", "webauthn-fido2"] } else { &["core"] };
            sl_wire::verify_wire_value(obj, &opts(mods)).map_err(|e| format!("pipeline: {e}"))?;
            if fido2 {
                // Step 9a: the same object under core-only refuses ACTION_UNSUPPORTED.
                let c = code_of(&sl_wire::verify_wire_value(obj, &opts(&["core"])));
                if c != "ACTION_UNSUPPORTED" {
                    return Err(format!("core-only must refuse ACTION_UNSUPPORTED, got {c}"));
                }
            }
            // Bound to its own 1-of-1 device key (SL-WIRE-013 rule 4) and a tampered digest fails.
            let set = sl_crypto::sigset_from_value(&obj["signatures"]).map_err(|c| c.to_string())?;
            let expected = sl_crypto::Policy::single_key(set.policy.alg.as_deref(), &set.policy.pks[0], set.policy.rp_id.as_deref());
            let so = sl_crypto::SetOpts { fido2_enabled: fido2, ..Default::default() };
            sl_crypto::verify_envelope(obj, Some(&expected), &so).map_err(|c| format!("bound: {c}"))?;
            let mut d = sl_core::signing_digest(obj).ok_or("digest")?;
            d[0] ^= 1;
            let so = sl_crypto::SetOpts { kind: sl_crypto::PolicyKind::Device, fido2_enabled: fido2, ..Default::default() };
            if sl_crypto::verify_signature_set(&set, &d, &so).is_ok() {
                return Err("tampered digest verified".into());
            }
            Ok(())
        })();
        res.result(S, k.clone(), r);
    }
}

fn ed25519_speccheck(doc: &Value, res: &mut DirectResult) {
    const S: &str = "ed25519_speccheck";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let id = it.str_of("id").map(String::from).unwrap_or_else(|| i.to_string());
        let (Some(pk), Some(msg), Some(sig)) = (h32(&it["pubkey_hex"]), hx(&it["msg_hex"]), hx(&it["sig_hex"]).and_then(|b| <[u8; 64]>::try_from(b).ok())) else {
            res.fail(S, id, "malformed item");
            continue;
        };
        let got = sl_crypto::schemes::verify_ed25519_strict(&pk, &msg, &sig).is_ok();
        let want = it.bool_of("expected_valid");
        res.check(S, id, Some(got) == want, format!("want valid={want:?}, got {got}"));
    }
}

fn journal_commit_vectors(doc: &Value, res: &mut DirectResult) {
    use sl_merkle::journal::{journal_c0, journal_next, JournalChain};
    const S: &str = "journal_commit_vectors";
    let j = &doc[S];
    let Some(jid) = h32(&j["journal_id"]) else {
        res.fail(S, "journal_id", "not hex64");
        return;
    };
    let Some(m) = j.as_object() else { return };
    for (k, v) in m.iter() {
        match k.as_str() {
            "journal_id" => res.check(S, "journal_id", v.as_str().is_some_and(|s| sl_core::is_lower_hex(s, 64)), "journal_id must be Hex64"),
            "c0" => res.check(S, "c0", h32(v) == Some(journal_c0(&jid)), format!("c0 = {}", to_hex(&journal_c0(&jid)))),
            "steps" => {
                let mut chain = JournalChain::new(jid);
                let mut prev = journal_c0(&jid);
                for (i, st) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
                    let id = format!("steps/{}", st.str_of("id").map(String::from).unwrap_or_else(|| i.to_string()));
                    let entry = &st["entry"];
                    let c = journal_next(&prev, entry);
                    let c2 = chain.append(entry);
                    let ok = Some(c) == h32(&st["c_after"]) && c2 == c && Some(chain.pos) == entry.u64_of("pos");
                    res.check(S, id, ok, format!("c_after = {}", to_hex(&c)));
                    prev = c;
                }
            }
            other => res.fail(S, other.to_string(), "unrecognised item"),
        }
    }
}

// ---------------------------------------------------------------------------
// artifact_and_log_primitives
// ---------------------------------------------------------------------------

fn artifact_and_log_primitives(doc: &Value, res: &mut DirectResult) {
    const S: &str = "artifact_and_log_primitives";
    let a = &doc[S];
    let Some(m) = a.as_object() else {
        res.fail(S, "section", "not an object");
        return;
    };
    for (k, v) in m.iter() {
        match k.as_str() {
            "rules" => {
                for (i, r) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
                    check_rule(res, S, &format!("rules/{i}"), r);
                }
            }
            "artifact_target_ids" => artifact_target_ids(v, res),
            "fsverity_sha256_linux" => fsverity(v, res),
            "loc_type_frames" => loc_type_frames(v, res),
            "salted_set_merkle_construction" => salted_sets(v, res),
            "x25519_low_order_rejects" => {
                for (i, x) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
                    let ok = h32(x).is_some_and(|b| sl_crypto::keys::validate_x25519(&b) == Err(sl_crypto::Code::WireKey));
                    res.check(S, format!("x25519_low_order_rejects/{i}"), ok, "low-order X25519 u must refuse WIRE_KEY");
                }
            }
            "auxpow_parent_is_auxpow_reject" => res.result(S, k.clone(), auxpow_reject(v)),
            "ed25519_mixed_order_R_reject" => {
                let r = match (h32(&v["pk_hex"]), hx(&v["msg_hex"]), hx(&v["sig_hex"]).and_then(|b| <[u8; 64]>::try_from(b).ok())) {
                    (Some(pk), Some(msg), Some(sig)) => match sl_crypto::schemes::verify_ed25519_strict(&pk, &msg, &sig) {
                        Err(sl_crypto::Code::WireSignature) => Ok(()),
                        other => Err(format!("strict cofactorless verify must refuse WIRE_SIGNATURE, got {other:?}")),
                    },
                    _ => Err("malformed item".to_string()),
                };
                res.result(S, k.clone(), r);
            }
            "log_entry_digests" => log_entry_digests(v, res),
            "log_id_golden" | "log_id_with_predecessor" => res.result(S, k.clone(), log_id(v)),
            "rfc9162_checkpoints_tree" => rfc9162(v, res),
            "smt256_fixed_depth" => smt_fixed(v, res),
            "smt256_multi_leaf" => smt_multi(v, res),
            "sshsig_real_keygen" => sshsig(v, res),
            other => res.fail(S, other.to_string(), "unrecognised item"),
        }
    }
}

const P: &str = "artifact_and_log_primitives";

fn artifact_target_ids(v: &Value, res: &mut DirectResult) {
    for (i, it) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
        let id = format!("artifact_target_ids/{}", it.str_of("id").map(String::from).unwrap_or_else(|| i.to_string()));
        let r = (|| -> Result<(), String> {
            let ai = &it["artifact_identity"];
            let got = sl_merkle::artifact::artifact_target_id_of(ai).map_err(|e| e.to_string())?;
            if Some(got) != h32(&it["target_id"]) {
                return Err(format!("target_id = {}", to_hex(&got)));
            }
            sl_core::schemas().validate("schemas/log.schema.json#/$defs/ArtifactIdentity", ai).map_err(|e| e.to_string())?;
            if ai.str_of("scheme") == Some("fsverity-sha256") && !sl_merkle::fsverity::is_canonical_fsverity_params(&ai["params"]) {
                return Err("non-canonical fsverity params".into());
            }
            Ok(())
        })();
        res.result(P, id, r);
    }
}

fn parse_pattern(p: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    for part in p.split("||") {
        let (n, b) = part.trim().split_once('*')?;
        let n: usize = n.trim().parse().ok()?;
        let b = u8::from_str_radix(b.trim().trim_start_matches("0x"), 16).ok()?;
        out.extend(std::iter::repeat_n(b, n));
    }
    Some(out)
}

fn fsverity(v: &Value, res: &mut DirectResult) {
    for (i, it) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
        let id = format!("fsverity_sha256_linux/{}", it.str_of("id").map(String::from).unwrap_or_else(|| i.to_string()));
        let data = if let Some(x) = it.get("data_hex") {
            hx(x)
        } else if let Some(dp) = it.get("data_pattern") {
            match (dp.u64_of("byte"), dp.u64_of("length")) {
                (Some(b), Some(n)) if b <= 255 => Some(vec![b as u8; n as usize]),
                _ => None,
            }
        } else {
            it.str_of("pattern").and_then(parse_pattern)
        };
        let Some(data) = data else {
            res.fail(P, id, "unreadable data description");
            continue;
        };
        let got = sl_merkle::fsverity::fsverity_digest(&data);
        let ok = Some(data.len() as u64) == it.u64_of("data_len") && Some(got) == h32(&it["digest"]);
        res.check(P, id, ok, format!("len {} digest {}", data.len(), to_hex(&got)));
    }
}

fn loc_type_frames(v: &Value, res: &mut DirectResult) {
    use sl_ledger::{decode_opreturn, encode_standard_frame, OpReturnDecode, SlnkFrame};
    for (i, it) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
        let id = format!("loc_type_frames/{}", it.str_of("id").map(String::from).unwrap_or_else(|| i.to_string()));
        let r = (|| -> Result<(), String> {
            let action = it.str_of("action").and_then(|s| u8::from_str_radix(s.trim_start_matches("0x"), 16).ok()).ok_or("action")?;
            let commitment = h32(&it["commitment"]).ok_or("commitment")?;
            let loc = it.u64_of("loc_type_byte").filter(|b| *b <= 255).ok_or("loc_type_byte")? as u8;
            let locator = hx(&it["locator_hex"]).ok_or("locator_hex")?;
            let pointer: Option<[u8; 32]> = if locator.is_empty() { None } else { Some(locator.try_into().map_err(|_| "locator length")?) };
            let script = encode_standard_frame(action, &commitment, loc, pointer.as_ref()).map_err(|e| e.to_string())?;
            if Some(to_hex(&script).as_str()) != it.str_of("script_pubkey_hex") {
                return Err(format!("encode = {}", to_hex(&script)));
            }
            match decode_opreturn(&script).map_err(|e| e.to_string())? {
                OpReturnDecode::Slnk(SlnkFrame::Standard { action: a, commitment: c, loc_type: l, pointer: p }) if (a, c, l, p) == (action, commitment, loc, pointer) => Ok(()),
                other => Err(format!("decode = {other:?}")),
            }
        })();
        res.result(P, id, r);
    }
}

fn salted_sets(v: &Value, res: &mut DirectResult) {
    use sl_merkle::sparse_set::{set_leaf_digest, slot_from_steps, verify_set_entry, verify_set_entry_proof, SetKind, SparseSet};
    use sl_merkle::MerkleProof;
    for (i, it) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
        let id = format!("salted_set_merkle_construction/{}", it.str_of("id").map(String::from).unwrap_or_else(|| i.to_string()));
        let r = (|| -> Result<(), String> {
            let depth = it.u64_of("depth").ok_or("depth")? as u32;
            let root = h32(&it["root"]).ok_or("root")?;
            let mut set = SparseSet::new(depth, h32(&it["mask_seed_hex"]).ok_or("mask_seed_hex")?).map_err(|e| e.to_string())?;
            let mut leaves = vec![];
            for e in it.arr_of("entries") {
                // Each entry is itself a wire-valid set leaf object (Steps 1-9b).
                sl_wire::verify_wire_value(e, &opts(&["core"])).map_err(|er| format!("entry wire: {er}"))?;
                let ld = set_leaf_digest(e).map_err(|er| er.to_string())?;
                let slot = set.insert(ld).map_err(|er| er.to_string())?;
                if let Some(si) = it.u64_of("slot_index") {
                    if si != slot {
                        return Err(format!("slot {slot} != slot_index {si}"));
                    }
                }
                leaves.push((ld, slot, e));
            }
            if set.root() != root {
                return Err(format!("root = {}", to_hex(&set.root())));
            }
            let proofs = it.arr_of("proofs");
            if proofs.len() != leaves.len() {
                return Err("proof count".into());
            }
            for (pv, (ld, slot, entry)) in proofs.iter().zip(&leaves) {
                let p = MerkleProof::from_json(pv).map_err(|e| e.to_string())?;
                let kind = SetKind::from_entry_type(entry.str_of("type").unwrap_or("")).ok_or("entry type")?;
                let ok = p.leaf_digest == *ld
                    && p.root == root
                    && kind.depth() == depth
                    && verify_set_entry_proof(&p, depth, ld, &root).is_ok()
                    && verify_set_entry(kind, entry, &p, &root).is_ok()
                    && slot_from_steps(&p.steps) == *slot
                    && set.proof(*slot).map(|q| q.to_json() == *pv).unwrap_or(false);
                if !ok {
                    return Err(format!("proof for slot {slot}"));
                }
            }
            Ok(())
        })();
        res.result(P, id, r);
    }
}

fn auxpow_reject(v: &Value) -> Result<(), String> {
    use sl_ledger::{check_header_standalone, AuxPow, AuxPowError, BlockHeader, HeaderError, NamecoinParams};
    let params = NamecoinParams::for_network(v.str_of("network").ok_or("network")?).ok_or("unknown network")?;
    let header = BlockHeader::from_hex(v.str_of("header_hex").ok_or("header_hex")?).map_err(|e| e.to_string())?;
    let height = v.u64_of("height").ok_or("height")?;
    let aux = AuxPow::from_json(&v["auxpow"]).map_err(|e| e.to_string())?;
    if !header.is_auxpow() || !aux.parent_header.is_auxpow() {
        return Err("fixture must carry VERSION_AUXPOW on both headers".into());
    }
    if aux.check(&header.hash(), header.chain_id(), &params) != Err(AuxPowError::ParentIsAuxpow) {
        return Err("CAuxPow::check must refuse ParentIsAuxpow".into());
    }
    match check_header_standalone(&params, height, &header, Some(&aux), None, None) {
        Err(e @ HeaderError::Auxpow(_)) if e.to_ledger_error().code == "TICKET_PROOF_INVALID" => Ok(()),
        other => Err(format!("header check = {other:?}")),
    }
}

fn log_entry_digests(v: &Value, res: &mut DirectResult) {
    use sl_merkle::log::{log_entry_digest, LogEntryKind};
    let Some(ca) = h32(&v["input_content_addr"]) else {
        res.fail(P, "log_entry_digests", "input_content_addr");
        return;
    };
    let Some(m) = v.as_object() else { return };
    for (k, x) in m.iter() {
        let id = format!("log_entry_digests/{k}");
        if k == "input_content_addr" {
            res.check(P, id, x.as_str().is_some_and(|s| sl_core::is_lower_hex(s, 64)), "content address must be Hex64");
            continue;
        }
        let kind = k.strip_prefix("entry_0x").and_then(|b| u8::from_str_radix(b, 16).ok()).and_then(LogEntryKind::from_byte);
        match kind {
            Some(kind) => {
                let got = log_entry_digest(kind, &ca);
                res.check(P, id, Some(got) == h32(x), format!("digest = {}", to_hex(&got)));
            }
            None => res.fail(P, id, "unknown entry kind"),
        }
    }
}

fn log_id(g: &Value) -> Result<(), String> {
    use sl_merkle::log::{LogIdParams, LogPredecessor, Outpoint};
    let op = |v: &Value| -> Result<Outpoint, String> { Ok(Outpoint { txid: h32(&v["txid"]).ok_or("txid")?, vout: v.u64_of("vout").ok_or("vout")? }) };
    let pred = match g.get("predecessor_log_id") {
        Some(p) => Some(LogPredecessor { log_id: h32(p).ok_or("predecessor_log_id")?, terminal_denials_root: h32(&g["predecessor_terminal_denials_root"]).ok_or("terminal root")? }),
        None => None,
    };
    let params = LogIdParams {
        genesis: h32(&g["genesis"]).ok_or("genesis")?,
        genesis_seal_outpoint: op(&g["genesis_seal_outpoint"])?,
        issuer_name: g.str_of("name").ok_or("name")?.into(),
        issuer_registration: op(&g["registration"])?,
        network: g.str_of("network").ok_or("network")?.into(),
        role: g.str_of("role").ok_or("role")?.into(),
        predecessor: pred,
    };
    let got = params.log_id();
    if Some(got) == h32(&g["log_id"]) {
        Ok(())
    } else {
        Err(format!("log_id = {}", to_hex(&got)))
    }
}

fn rfc9162(r: &Value, res: &mut DirectResult) {
    use sl_merkle::rfc9162::{append_rfc9162_leaf, checkpoint_leaves, empty_root, inclusion_path, mth, peaks, verify_inclusion, verify_peaks, CheckpointsInclusionProof};
    let ids: Option<Vec<[u8; 32]>> = r.arr_of("checkpoint_content_addrs").iter().map(h32).collect();
    let Some(ids) = ids.filter(|v| v.len() >= 5) else {
        res.fail(P, "rfc9162_checkpoints_tree", "checkpoint_content_addrs");
        return;
    };
    let c = checkpoint_leaves(&ids);
    let Some(m) = r.as_object() else { return };
    for (k, v) in m.iter() {
        let id = format!("rfc9162_checkpoints_tree/{k}");
        let ok = match k.as_str() {
            "checkpoint_content_addrs" => c.len() == ids.len(),
            "empty_root" => Some(empty_root()) == h32(v) && Some(mth(&[])) == h32(v),
            "mth_3" | "mth_4" | "mth_5" => {
                let n: usize = k[4..].parse().unwrap_or(0);
                Some(mth(&c[..n])) == h32(v)
            }
            "peaks_3" => {
                let p3: Option<Vec<[u8; 32]>> = v.as_array().map(|a| a.iter().map(h32).collect()).unwrap_or(None);
                let (Some(p3), Some(m3), Some(m4), Some(m5)) = (p3, h32(&r["mth_3"]), h32(&r["mth_4"]), h32(&r["mth_5"])) else {
                    res.fail(P, id, "malformed");
                    continue;
                };
                peaks(&c[..3]) == p3
                    && verify_peaks(&p3, 3, &m3).is_ok()
                    && append_rfc9162_leaf(&p3, 3, &c[3]).ok() == Some(m4)
                    && append_rfc9162_leaf(&peaks(&c[..4]), 4, &c[4]).ok() == Some(m5)
            }
            "inclusion_idx2_in_5" => match (CheckpointsInclusionProof::from_json(v), h32(&r["mth_5"])) {
                (Ok(ip), Some(m5)) => {
                    let li = ip.leaf_index as usize;
                    li + 1 < c.len()
                        && ip.verify(&c[li], &m5).is_ok()
                        && inclusion_path(&c[..ip.tree_size as usize], li).ok().as_ref() == Some(&ip.hashes)
                        && ip.verify(&c[li + 1], &m5).is_err()
                        && verify_inclusion(ip.leaf_index, ip.tree_size + 4, &c[li], &ip.hashes, &m5).is_err()
                }
                _ => false,
            },
            _ => {
                res.fail(P, id, "unrecognised item");
                continue;
            }
        };
        res.check(P, id, ok, "RFC 9162 checkpoints tree mismatch");
    }
}

fn smt_from_kv(kv: &Value) -> Option<sl_merkle::smt::Smt> {
    let mut s = sl_merkle::smt::Smt::new();
    for (k, v) in kv.as_object()?.iter() {
        s.insert_str(k, h32(v)?);
    }
    Some(s)
}

fn smt_fixed(s: &Value, res: &mut DirectResult) {
    use sl_merkle::smt::{smt_default, smt_empty_root, Smt, SmtProof};
    let tree = smt_from_kv(&s["kv"]);
    let root = h32(&s["root"]);
    let Some(m) = s.as_object() else { return };
    for (k, v) in m.iter() {
        let id = format!("smt256_fixed_depth/{k}");
        let ok = match k.as_str() {
            "D0" => Some(smt_default(0)) == h32(v),
            "D1" => Some(smt_default(1)) == h32(v),
            "D256_empty_root" => Some(smt_empty_root()) == h32(v) && Smt::new().root() == smt_empty_root(),
            "kv" => tree.is_some(),
            "root" => tree.as_ref().map(|t| t.root()) == root && root.is_some(),
            "inclusion_proof" | "absence_proof" => match (SmtProof::from_json(v), &tree, root) {
                (Ok(p), Some(t), Some(r)) => p.verify_against(&r).is_ok() && t.prove_str(&p.key_str).to_json() == *v,
                _ => false,
            },
            _ => {
                res.fail(P, id, "unrecognised item");
                continue;
            }
        };
        res.check(P, id, ok, "SMT-256 mismatch");
    }
}

fn smt_multi(s: &Value, res: &mut DirectResult) {
    use sl_merkle::smt::SmtProof;
    let tree = smt_from_kv(&s["kv"]);
    let root = h32(&s["root"]);
    let Some(m) = s.as_object() else { return };
    for (k, v) in m.iter() {
        match k.as_str() {
            "kv" => res.check(P, "smt256_multi_leaf/kv", tree.as_ref().is_some_and(|t| t.len() == v.as_object().map_or(0, |m| m.len())), "kv"),
            "root" => res.check(P, "smt256_multi_leaf/root", root.is_some() && tree.as_ref().map(|t| t.root()) == root, "root"),
            "proofs" => {
                for (i, pv) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
                    let ok = match (SmtProof::from_json(pv), &tree, root) {
                        (Ok(p), Some(t), Some(r)) => p.verify_against(&r).is_ok() && t.prove_str(&p.key_str).to_json() == *pv,
                        _ => false,
                    };
                    res.check(P, format!("smt256_multi_leaf/proofs/{i}"), ok, "SMT proof");
                }
            }
            other => res.fail(P, format!("smt256_multi_leaf/{other}"), "unrecognised item"),
        }
    }
}

fn sshsig(s: &Value, res: &mut DirectResult) {
    use sl_crypto::schemes::{parse_sshsig_armored, sshsig_preimage, verify_ed25519_strict, verify_ssh_ed25519};
    let digest = h32(&s["digest_hex"]);
    let pk = h32(&s["pubkey_hex"]);
    let sig = hx(&s["sig_hex"]).and_then(|b| <[u8; 64]>::try_from(b).ok());
    let Some(m) = s.as_object() else { return };
    for (k, v) in m.iter() {
        let id = format!("sshsig_real_keygen/{k}");
        let ok = match (k.as_str(), digest, pk, sig) {
            ("digest_hex", Some(_), _, _) => true,
            ("pubkey_hex", Some(_), Some(pk), _) => sl_crypto::validate_key_bytes(sl_crypto::KeyKind::Ed25519, &pk).is_ok(),
            ("preimage_hex", Some(d), _, _) => {
                let pre = sshsig_preimage(&d);
                pre.len() == 103 && hx(v).as_deref() == Some(&pre[..])
            }
            ("sig_hex", Some(d), Some(pk), Some(sig)) => {
                let mut other = d;
                other[0] ^= 1;
                verify_ssh_ed25519(&pk, &d, &sig).is_ok() && verify_ssh_ed25519(&pk, &other, &sig).is_err() && verify_ed25519_strict(&pk, &d, &sig).is_err()
            }
            ("armored_sig", Some(_), Some(pk), Some(sig)) => {
                v.as_str().and_then(|a| parse_sshsig_armored(a).ok()).is_some_and(|p| p.public_key == pk && p.signature == sig && p.is_seallink_profile())
            }
            _ => false,
        };
        res.check(P, id, ok, "SSHSIG check failed");
    }
}
