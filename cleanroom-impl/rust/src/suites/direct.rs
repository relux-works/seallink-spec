//! The three "direct" Phase A suites: wire-jcs-and-hashes, ledger-scripts-and-opreturn,
//! constraints-and-schemas.
//!
//! `vectors/RUNNERS.md` gives no field-level contract for these files (see SPEC-GAPS G-001);
//! every assertion below states the reading of the vector key it relies on.

use super::{eq_str, load_vectors, want_ok, want_refusal, Report};
use crate::crypto;
use crate::ensure;
use crate::hash::*;
use crate::json::{jcs, jcs_string, Map, Value};
use crate::merkle;
use crate::origin_static;
use crate::registry::Registry;
use crate::script::{self, Frame};
use crate::spv;
use crate::wire::{self, Modules, WireCfg};

fn cfg<'a>(reg: &'a Registry, modules: &'a Modules) -> WireCfg<'a> {
    WireCfg {
        reg,
        modules,
        allowed_fido2_origins: &[],
        max_bytes_override: None,
        expected_type: None,
    }
}

fn h(v: &Value, k: &str) -> Result<Vec<u8>, String> {
    v.str_at(k)
        .and_then(unhex)
        .ok_or_else(|| format!("missing/invalid hex field {}", k))
}

fn h32(v: &Value, k: &str) -> Result<H32, String> {
    v.str_at(k)
        .and_then(unhex32)
        .ok_or_else(|| format!("missing/invalid hex32 field {}", k))
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.str_at(k).ok_or_else(|| format!("missing string field {}", k))
}

/// Shared check for `{canonical_jcs, content_addr, object, object_id, signing_digest}` items.
fn three_hashes(reg: &Registry, modules: &Modules, item: &Value) -> Result<(), String> {
    let obj = item.get("object").ok_or("object")?;
    eq_str("canonical_jcs", &jcs_string(obj), s(item, "canonical_jcs")?)?;
    eq_str("content_addr", &hex(&content_addr(obj)), s(item, "content_addr")?)?;
    eq_str("object_id", &hex(&object_id(obj)), s(item, "object_id")?)?;
    let payload = obj.get("payload").ok_or("payload")?;
    eq_str("signing_digest", &hex(&signing_digest(payload)), s(item, "signing_digest")?)?;
    // the canonical bytes must also pass the full wire pipeline (schema + signatures)
    want_ok(wire::verify_wire_bytes(&cfg(reg, modules), &jcs(obj)))?;
    if let Some(schema) = item.str_at("schema") {
        ensure!(reg.schemas.is_valid(schema, obj), "object does not validate against {}", schema);
    }
    Ok(())
}

pub fn wire_suite(reg: &Registry) -> Report {
    let mut rep = Report::new("wire-jcs-and-hashes.json");
    let d = match load_vectors(reg, "wire-jcs-and-hashes.json") {
        Ok(d) => d,
        Err(e) => {
            rep.case("load", Err(e));
            return rep;
        }
    };
    let core = Modules::core();
    let fido = Modules::from_list(&["core", "webauthn-fido2"]);

    // jcs_positive: "VALID" == passes Steps 1-5 (restricted JCS layer).
    for c in d.arr_at("jcs_positive").map(|a| a.as_slice()).unwrap_or(&[]) {
        let id = c.str_at("id").unwrap_or("?");
        let r = (|| {
            let input = s(c, "input_utf8")?;
            want_ok(wire::parse_canonical(input.as_bytes(), wire::GLOBAL_MAX_BYTES, false))
        })();
        rep.case(id, r);
    }
    // jcs_negative: first refusal of the full pipeline over raw bytes.
    for c in d.arr_at("jcs_negative").map(|a| a.as_slice()).unwrap_or(&[]) {
        let id = c.str_at("id").unwrap_or("?");
        let r = (|| {
            let bytes = h(c, "input_hex")?;
            want_refusal(wire::verify_wire_bytes(&cfg(reg, &core), &bytes), s(c, "expected_refusal")?)
        })();
        rep.case(id, r);
    }
    // clause_commitment
    rep.case(
        "clause_commitment",
        (|| {
            let c = d.get("clause_commitment").ok_or("clause_commitment")?;
            let body = jcs(c.get("clause_obj").ok_or("clause_obj")?);
            eq_str("clause_jcs_hex", &hex(&body), s(c, "clause_jcs_hex")?)?;
            let salt = h(c, "salt_hex")?;
            eq_str("commitment", &hex(&clause_commit(&salt, &body)), s(c, "commitment_hex")?)
        })(),
    );
    // three_hashes_and_signatureset
    if let Some(t) = d.get("three_hashes_and_signatureset") {
        for k in ["envelope_2of3_subset_ab", "envelope_2of3_subset_ac"] {
            rep.case(k, t.get(k).ok_or_else(|| k.to_string()).and_then(|i| three_hashes(reg, &core, i)));
        }
        rep.case(
            "three_hashes_invariance",
            (|| {
                let a = t.get("envelope_2of3_subset_ab").ok_or("ab")?.get("object").ok_or("o")?;
                let b = t.get("envelope_2of3_subset_ac").ok_or("ac")?.get("object").ok_or("o")?;
                ensure!(object_id(a) == object_id(b), "object_id differs across subsets");
                ensure!(
                    signing_digest(a.get("payload").unwrap()) == signing_digest(b.get("payload").unwrap()),
                    "signing_digest differs"
                );
                ensure!(content_addr(a) != content_addr(b), "content_addr must differ");
                Ok(())
            })(),
        );
        for c in t.arr_at("negative_signaturesets").map(|a| a.as_slice()).unwrap_or(&[]) {
            let id = c.str_at("id").unwrap_or("?");
            let r = (|| {
                let obj = c.get("object").ok_or("object")?;
                want_refusal(wire::verify_object_wire(&cfg(reg, &core), obj), s(c, "expected_refusal")?)
            })();
            rep.case(id, r);
        }
    }
    // device_signature_algorithms
    if let Some(Value::Obj(dv)) = d.get("device_signature_algorithms") {
        for (k, item) in dv {
            if !item.is_obj() {
                continue;
            }
            let m = if k.contains("fido2") { &fido } else { &core };
            rep.case(k, three_hashes(reg, m, item));
            if k.contains("fido2") {
                // negative control: the same object under core-only modules is gated at Step 9a
                rep.case(
                    &format!("{}#core-only-gate", k),
                    want_refusal(
                        wire::verify_object_wire(&cfg(reg, &core), item.get("object").unwrap()),
                        "ACTION_UNSUPPORTED",
                    ),
                );
            }
        }
    }
    // ed25519_speccheck
    for c in d.arr_at("ed25519_speccheck").map(|a| a.as_slice()).unwrap_or(&[]) {
        let id = c.str_at("id").unwrap_or("?");
        let r = (|| {
            let got = crypto::ed25519_verify(&h(c, "pubkey_hex")?, &h(c, "msg_hex")?, &h(c, "sig_hex")?);
            ensure!(Some(got) == c.bool_at("expected_valid"), "verify = {}", got);
            Ok(())
        })();
        rep.case(id, r);
    }
    // journal_commit_vectors: c(0) = H_tag(journal/1, journal_id); c(n) = H_tag(journal/1, c(n-1) || JCS(entry_n))
    if let Some(j) = d.get("journal_commit_vectors") {
        let r0 = (|| {
            let jid = h(j, "journal_id")?;
            eq_str("c0", &hex(&tagged("seallink-journal/1", &jid)), s(j, "c0")?)
        })();
        rep.case("journal_c0", r0);
        let mut prev = j.str_at("c0").and_then(unhex32).unwrap_or([0u8; 32]);
        let jid_hex = j.str_at("journal_id").unwrap_or("").to_string();
        for st in j.arr_at("steps").map(|a| a.as_slice()).unwrap_or(&[]) {
            let id = st.str_at("id").unwrap_or("?");
            let r = (|| {
                // SPEC-GAP G-006: the vector commits over the reduced projection {body, kind, pos}
                // exactly as listed, NOT over the schema-valid seallink-journal-entry/1 object
                // (which additionally carries type, journal_id and prev_commitment).
                let reduced = st.get("entry").ok_or("entry")?;
                let mut e: Map = reduced.as_obj().ok_or("entry")?.clone();
                e.insert("type".into(), Value::s("seallink-journal-entry/1"));
                e.insert("journal_id".into(), Value::s(&jid_hex));
                e.insert("prev_commitment".into(), Value::s(&hex(&prev)));
                // the completed wire entry must still be a valid seallink-journal-entry/1
                want_ok(wire::verify_object_wire(&cfg(reg, &core), &Value::Obj(e)))?;
                let c = tagged_parts("seallink-journal/1", &[&prev, &jcs(reduced)]);
                eq_str("c_after", &hex(&c), s(st, "c_after")?)?;
                Ok(c)
            })();
            match r {
                Ok(c) => {
                    prev = c;
                    rep.case(id, Ok(()));
                }
                Err(e) => rep.case(id, Err(e)),
            }
        }
    }
    if let Some(a) = d.get("artifact_and_log_primitives") {
        artifact_and_log(reg, a, &mut rep);
    }
    rep
}

fn artifact_and_log(reg: &Registry, a: &Value, rep: &mut Report) {
    // artifact_target_ids
    for c in a.arr_at("artifact_target_ids").map(|x| x.as_slice()).unwrap_or(&[]) {
        let id = c.str_at("id").unwrap_or("?");
        let r = (|| {
            let ai = c.get("artifact_identity").ok_or("artifact_identity")?;
            eq_str("target_id", &hex(&artifact_target_id(ai)), s(c, "target_id")?)
        })();
        rep.case(id, r);
    }
    // auxpow reject (+ self-made positive control)
    rep.case(
        "auxpow_parent_is_auxpow_reject",
        (|| {
            let c = a.get("auxpow_parent_is_auxpow_reject").ok_or("missing")?;
            let net = s(c, "network")?;
            let params = spv::ChainParams::for_network(net).ok_or("network")?;
            let hdr = spv::Header::parse(&h(c, "header_hex")?).ok_or("header")?;
            let ax = c.get("auxpow").ok_or("auxpow")?;
            let build = |parent: spv::Header| -> Result<spv::AuxPow, String> {
                Ok(spv::AuxPow {
                    parent_header: parent,
                    parent_coinbase: h(ax, "parent_coinbase_hex")?,
                    coinbase_branch: ax
                        .arr_at("coinbase_branch")
                        .ok_or("cb")?
                        .iter()
                        .filter_map(|x| x.as_str().and_then(spv::unhex_rev32))
                        .collect(),
                    chain_branch: ax
                        .arr_at("chain_branch")
                        .ok_or("chain")?
                        .iter()
                        .filter_map(|x| x.as_str().and_then(spv::unhex_rev32))
                        .collect(),
                    merkle_nonce: ax.u64_at("chain_merkle_nonce").ok_or("nonce")? as u32,
                    merkle_size: ax.u64_at("chain_merkle_size").ok_or("size")?,
                })
            };
            let parent = spv::Header::parse(&h(ax, "parent_header_hex")?).ok_or("parent")?;
            ensure!(parent.is_auxpow(), "vector parent header is not flagged AuxPoW");
            let height = c.u64_at("height").ok_or("height")?;
            let aux = build(parent.clone())?;
            ensure!(!spv::check_header_pow(&hdr, height, Some(&aux), &params), "recursive AuxPoW parent accepted");
            // Positive control: clear the parent's AuxPoW version bit and re-grind its nonce
            // (regtest powLimit). If every other check holds the proof must now verify, proving
            // the rejection above is caused by `!parentBlock.IsAuxpow()` and nothing else.
            let mut raw = parent.raw;
            raw[1] &= !0x01;
            let mut accepted = false;
            for nonce in 0u32..4096 {
                raw[76..80].copy_from_slice(&nonce.to_le_bytes());
                let p2 = spv::Header::parse(&raw).unwrap();
                if spv::check_pow(&p2.hash(), hdr.bits, params.regtest) {
                    accepted = spv::check_header_pow(&hdr, height, Some(&build(p2)?), &params);
                    break;
                }
            }
            ensure!(accepted, "positive control (non-AuxPoW parent) was not accepted");
            Ok(())
        })(),
    );
    // ed25519 mixed-order R
    rep.case(
        "ed25519_mixed_order_R_reject",
        (|| {
            let c = a.get("ed25519_mixed_order_R_reject").ok_or("missing")?;
            ensure!(
                !crypto::ed25519_verify(&h(c, "pk_hex")?, &h(c, "msg_hex")?, &h(c, "sig_hex")?),
                "mixed-order R accepted"
            );
            Ok(())
        })(),
    );
    // fsverity
    for c in a.arr_at("fsverity_sha256_linux").map(|x| x.as_slice()).unwrap_or(&[]) {
        let id = c.str_at("id").unwrap_or("?");
        let r = (|| {
            let data: Vec<u8> = if let Some(hx) = c.str_at("data_hex") {
                unhex(hx).ok_or("data_hex")?
            } else if let Some(p) = c.get("data_pattern") {
                vec![p.u64_at("byte").ok_or("byte")? as u8; p.u64_at("length").ok_or("length")? as usize]
            } else if let Some(p) = c.str_at("pattern") {
                // "4096*0x41 || 100*0x42"
                let mut out = Vec::new();
                for part in p.split("||") {
                    let part = part.trim();
                    let (n, b) = part.split_once('*').ok_or("pattern")?;
                    let n: usize = n.trim().parse().map_err(|_| "pattern n")?;
                    let b = u8::from_str_radix(b.trim().trim_start_matches("0x"), 16).map_err(|_| "pattern b")?;
                    out.extend(std::iter::repeat(b).take(n));
                }
                out
            } else {
                return Err("no data".into());
            };
            ensure!(Some(data.len() as u64) == c.u64_at("data_len"), "data_len mismatch");
            eq_str("digest", &hex(&merkle::fsverity_sha256(&data)), s(c, "digest")?)
        })();
        rep.case(id, r);
    }
    // loc_type_frames
    for c in a.arr_at("loc_type_frames").map(|x| x.as_slice()).unwrap_or(&[]) {
        let id = c.str_at("id").unwrap_or("?");
        let r = (|| {
            let spk = h(c, "script_pubkey_hex")?;
            let action = u8::from_str_radix(s(c, "action")?.trim_start_matches("0x"), 16).map_err(|_| "action")?;
            let loc = c.u64_at("loc_type_byte").ok_or("loc_type_byte")? as u8;
            let commitment = h32(c, "commitment")?;
            let ptr = match c.str_at("locator_hex") {
                Some("") | None => None,
                Some(x) => Some(unhex32(x).ok_or("locator_hex")?),
            };
            match script::decode_opreturn(reg, &spk) {
                Ok(Frame::Known {
                    action: a2,
                    commitment: c2,
                    loc_type,
                    pointer,
                    ..
                }) => {
                    ensure!(a2 == action && c2 == commitment && loc_type == loc && pointer == ptr, "decoded fields differ");
                }
                other => return Err(format!("decode: {:?}", other)),
            }
            eq_str(
                "encode",
                &hex(&script::encode_opreturn(action, &commitment, loc, ptr.as_ref())),
                s(c, "script_pubkey_hex")?,
            )
        })();
        rep.case(id, r);
    }
    // log_entry_digests
    rep.case(
        "log_entry_digests",
        (|| {
            let c = a.get("log_entry_digests").ok_or("missing")?;
            let ca = h32(c, "input_content_addr")?;
            for (k, kind) in [("entry_0x01", 1u8), ("entry_0x02", 2u8), ("entry_0x03", 3u8)] {
                eq_str(k, &hex(&log_entry_digest(kind, &ca)), s(c, k)?)?;
            }
            Ok(())
        })(),
    );
    // log ids
    for k in ["log_id_golden", "log_id_with_predecessor"] {
        rep.case(
            k,
            (|| {
                let c = a.get(k).ok_or("missing")?;
                let got = compute_log_id(
                    s(c, "network")?,
                    s(c, "genesis")?,
                    s(c, "role")?,
                    s(c, "name")?,
                    c.get("registration").ok_or("registration")?,
                    c.get("genesis_seal_outpoint").ok_or("genesis_seal_outpoint")?,
                    c.str_at("predecessor_log_id"),
                    c.str_at("predecessor_terminal_denials_root"),
                );
                eq_str("log_id", &hex(&got), s(c, "log_id")?)
            })(),
        );
    }
    // rfc9162 checkpoints tree
    rep.case(
        "rfc9162_checkpoints_tree",
        (|| {
            let c = a.get("rfc9162_checkpoints_tree").ok_or("missing")?;
            let ids: Vec<H32> = c
                .arr_at("checkpoint_content_addrs")
                .ok_or("ids")?
                .iter()
                .filter_map(|x| x.as_str().and_then(unhex32))
                .collect();
            let leaves: Vec<H32> = ids.iter().enumerate().map(|(i, id)| merkle::ckpt_leaf(i as u64, id)).collect();
            eq_str("empty_root", &hex(&merkle::ckpt_empty()), s(c, "empty_root")?)?;
            eq_str("mth_3", &hex(&merkle::mth(&leaves[..3])), s(c, "mth_3")?)?;
            eq_str("mth_4", &hex(&merkle::mth(&leaves[..4])), s(c, "mth_4")?)?;
            eq_str("mth_5", &hex(&merkle::mth(&leaves[..5])), s(c, "mth_5")?)?;
            let pk: Vec<String> = merkle::peaks(&leaves[..3]).iter().map(|p| hex(p)).collect();
            let want: Vec<String> = c
                .arr_at("peaks_3")
                .ok_or("peaks_3")?
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
            ensure!(pk == want, "peaks_3 {:?} != {:?}", pk, want);
            // appending C_3 to the 3-leaf peaks must reproduce mth_4
            let p4 = merkle::append_peaks(&merkle::peaks(&leaves[..3]), 3, &leaves[3]).ok_or("append")?;
            eq_str("append->mth_4", &hex(&merkle::root_from_peaks(&p4)), s(c, "mth_4")?)?;
            let inc = c.get("inclusion_idx2_in_5").ok_or("inclusion")?;
            let path: Vec<H32> = inc
                .arr_at("hashes")
                .ok_or("hashes")?
                .iter()
                .filter_map(|x| x.as_str().and_then(unhex32))
                .collect();
            let li = inc.u64_at("leaf_index").ok_or("leaf_index")?;
            let ts = inc.u64_at("tree_size").ok_or("tree_size")?;
            let root = merkle::rfc9162_inclusion(&leaves[li as usize], li, ts, &path).ok_or("inclusion verify")?;
            eq_str("inclusion root", &hex(&root), s(c, "mth_5")?)?;
            ensure!(merkle::rfc9162_path(&leaves[..5], li as usize) == path, "generated path differs");
            Ok(())
        })(),
    );
    // sparse masked salted set trees
    for c in a.arr_at("salted_set_merkle_construction").map(|x| x.as_slice()).unwrap_or(&[]) {
        let id = c.str_at("id").unwrap_or("?");
        let r = (|| {
            let depth = c.u64_at("depth").ok_or("depth")? as u32;
            let seed = h32(c, "mask_seed_hex")?;
            let entries = c.arr_at("entries").ok_or("entries")?;
            let core = Modules::core();
            let mut lds = Vec::new();
            for e in entries {
                want_ok(wire::verify_object_wire(&cfg(reg, &core), e))?;
                lds.push(typed_digest(e));
            }
            let slots = merkle::set_place(&seed, &lds, depth);
            let occ: Vec<(u64, H32)> = slots.iter().cloned().zip(lds.iter().cloned()).collect();
            eq_str("root", &hex(&merkle::set_root(&seed, depth, &occ)), s(c, "root")?)?;
            if entries.is_empty() {
                eq_str("M(D,0)", &hex(&merkle::set_mask(&seed, depth as u8, 0)), s(c, "root")?)?;
            }
            if let Some(si) = c.u64_at("slot_index") {
                ensure!(slots.first() == Some(&si), "slot_index {:?} != {}", slots.first(), si);
            }
            let proofs = c.arr_at("proofs").ok_or("proofs")?;
            ensure!(proofs.len() == entries.len(), "proof count");
            for (i, p) in proofs.iter().enumerate() {
                eq_str("leaf_digest", &hex(&lds[i]), s(p, "leaf_digest")?)?;
                let steps = merkle::parse_steps(p).ok_or("steps")?;
                ensure!(steps.len() as u32 == depth, "steps length {}", steps.len());
                let root = merkle::verify_wire_proof(p).ok_or("proof does not fold to root")?;
                eq_str("proof root", &hex(&root), s(c, "root")?)?;
                ensure!(merkle::set_proof(&seed, depth, &occ, slots[i]) == steps, "generated audit path differs");
            }
            Ok(())
        })();
        rep.case(id, r);
    }
    // SMT-256
    rep.case(
        "smt256_fixed_depth",
        (|| {
            let c = a.get("smt256_fixed_depth").ok_or("missing")?;
            let d = &merkle::smt_defaults().0;
            eq_str("D0", &hex(&d[0]), s(c, "D0")?)?;
            eq_str("D1", &hex(&d[1]), s(c, "D1")?)?;
            eq_str("D256", &hex(&d[256]), s(c, "D256_empty_root")?)?;
            smt_block(c, &["absence_proof", "inclusion_proof"])
        })(),
    );
    rep.case(
        "smt256_multi_leaf",
        (|| {
            let c = a.get("smt256_multi_leaf").ok_or("missing")?;
            let pairs = smt_pairs(c)?;
            for p in c.arr_at("proofs").ok_or("proofs")? {
                smt_proof(p, &pairs, s(c, "root")?)?;
            }
            eq_str("root", &hex(&merkle::smt_root(&pairs)), s(c, "root")?)
        })(),
    );
    // SSHSIG real ssh-keygen signature
    rep.case(
        "sshsig_real_keygen",
        (|| {
            let c = a.get("sshsig_real_keygen").ok_or("missing")?;
            let digest = h(c, "digest_hex")?;
            let pre = crypto::sshsig_preimage(&digest);
            ensure!(pre.len() == 103, "preimage length {}", pre.len());
            eq_str("preimage", &hex(&pre), s(c, "preimage_hex")?)?;
            let pk = h(c, "pubkey_hex")?;
            let sig = h(c, "sig_hex")?;
            ensure!(crypto::ssh_ed25519_verify(&pk, &digest, &sig), "sshsig verify failed");
            ensure!(!crypto::ed25519_verify(&pk, &digest, &sig), "raw-digest ed25519 must not verify");
            // cross-check the armored OpenSSH blob carries the same key / namespace / signature
            let arm = s(c, "armored_sig")?;
            let b64: String = arm.lines().filter(|l| !l.starts_with("-----")).collect();
            let blob = b64_std_decode(&b64).ok_or("armor base64")?;
            let mut i = 0usize;
            let take = |i: &mut usize, n: usize| -> Result<&[u8], String> {
                let s = blob.get(*i..*i + n).ok_or("armor truncated")?;
                *i += n;
                Ok(s)
            };
            ensure!(take(&mut i, 6)? == b"SSHSIG", "armor magic");
            ensure!(take(&mut i, 4)? == [0, 0, 0, 1], "armor version");
            let rd = |i: &mut usize| -> Result<Vec<u8>, String> {
                let l = blob.get(*i..*i + 4).ok_or("armor len")?;
                let n = u32::from_be_bytes([l[0], l[1], l[2], l[3]]) as usize;
                *i += 4;
                let s = blob.get(*i..*i + n).ok_or("armor field")?.to_vec();
                *i += n;
                Ok(s)
            };
            let pkblob = rd(&mut i)?;
            ensure!(pkblob.ends_with(&pk) && pkblob.starts_with(b"\x00\x00\x00\x0bssh-ed25519"), "armor pubkey");
            ensure!(rd(&mut i)? == b"seallink-v1", "armor namespace");
            ensure!(rd(&mut i)?.is_empty(), "armor reserved");
            ensure!(rd(&mut i)? == b"sha512", "armor hash alg");
            let sigblob = rd(&mut i)?;
            ensure!(sigblob.ends_with(&sig), "armor signature");
            ensure!(i == blob.len(), "armor trailing bytes");
            Ok(())
        })(),
    );
    // x25519 rejects (+ RFC 7748 §6.1 public key as positive control)
    rep.case(
        "x25519_low_order_rejects",
        (|| {
            for x in a.arr_at("x25519_low_order_rejects").ok_or("missing")? {
                let hx = x.as_str().ok_or("str")?;
                ensure!(!crypto::x25519_pk_valid(&unhex(hx).ok_or("hex")?), "accepted {}", hx);
            }
            let good = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a").unwrap();
            ensure!(crypto::x25519_pk_valid(&good), "positive control rejected");
            Ok(())
        })(),
    );
}

fn smt_pairs(c: &Value) -> Result<Vec<(H32, H32)>, String> {
    let mut out = Vec::new();
    for (k, v) in c.get("kv").and_then(|x| x.as_obj()).ok_or("kv")? {
        out.push((merkle::smt_key(k), v.as_str().and_then(unhex32).ok_or("kv value")?));
    }
    Ok(out)
}

fn smt_proof(p: &Value, pairs: &[(H32, H32)], root: &str) -> Result<(), String> {
    let k = merkle::smt_key(s(p, "key_str")?);
    let bitmap = h32(p, "bitmap_hex")?;
    let sibs: Vec<H32> = p
        .arr_at("siblings")
        .ok_or("siblings")?
        .iter()
        .filter_map(|x| x.as_str().and_then(unhex32))
        .collect();
    let value = match s(p, "state")? {
        "included" => Some(h32(p, "value")?),
        "absent" => None,
        o => return Err(format!("state {}", o)),
    };
    let got = merkle::smt_root_from_proof(&k, value.as_ref(), &bitmap, &sibs).ok_or("proof rejected")?;
    eq_str("proof root", &hex(&got), root)?;
    eq_str("proof.root", s(p, "root")?, root)?;
    let (bm, sb) = merkle::smt_prove(pairs, &k);
    ensure!(bm == bitmap && sb == sibs, "generated proof differs");
    // negative control: flipping the claimed state must not reproduce the root
    let flipped = match value {
        Some(_) => merkle::smt_root_from_proof(&k, None, &bitmap, &sibs),
        None => merkle::smt_root_from_proof(&k, Some(&[0x11; 32]), &bitmap, &sibs),
    };
    ensure!(flipped.map(|r| hex(&r)) != Some(root.to_string()), "flipped state still verifies");
    Ok(())
}

fn smt_block(c: &Value, proofs: &[&str]) -> Result<(), String> {
    let pairs = smt_pairs(c)?;
    let root = s(c, "root")?;
    eq_str("root", &hex(&merkle::smt_root(&pairs)), root)?;
    for k in proofs {
        smt_proof(c.get(k).ok_or_else(|| k.to_string())?, &pairs, root)?;
    }
    Ok(())
}

/// `target_id = H_tag("seallink-artifact-id/1", JCS({"digest","scheme"}))` (params excluded).
pub fn artifact_target_id(ai: &Value) -> H32 {
    let mut m = Map::new();
    m.insert("digest".into(), ai.get("digest").cloned().unwrap_or(Value::Null));
    m.insert("scheme".into(), ai.get("scheme").cloned().unwrap_or(Value::Null));
    tagged("seallink-artifact-id/1", &jcs(&Value::Obj(m)))
}

pub fn log_entry_digest(kind: u8, content_addr: &H32) -> H32 {
    tagged_parts("seallink-log-entry/1", &[&[kind], content_addr])
}

#[allow(clippy::too_many_arguments)]
pub fn compute_log_id(
    network: &str,
    genesis: &str,
    role: &str,
    issuer_name: &str,
    issuer_registration: &Value,
    genesis_seal_outpoint: &Value,
    predecessor_log_id: Option<&str>,
    predecessor_terminal_denials_root: Option<&str>,
) -> H32 {
    let mut m = Map::new();
    m.insert("genesis".into(), Value::s(genesis));
    let mut op = Map::new();
    op.insert("txid".into(), genesis_seal_outpoint.get("txid").cloned().unwrap_or(Value::Null));
    op.insert("vout".into(), genesis_seal_outpoint.get("vout").cloned().unwrap_or(Value::Null));
    m.insert("genesis_seal_outpoint".into(), Value::Obj(op));
    m.insert("issuer_name".into(), Value::s(issuer_name));
    m.insert("issuer_registration".into(), issuer_registration.clone());
    m.insert("network".into(), Value::s(network));
    m.insert("role".into(), Value::s(role));
    if let (Some(p), Some(r)) = (predecessor_log_id, predecessor_terminal_denials_root) {
        m.insert("predecessor_log_id".into(), Value::s(p));
        m.insert("predecessor_terminal_denials_root".into(), Value::s(r));
    }
    tagged("seallink-log-id/1", &jcs(&Value::Obj(m)))
}

// ---------------------------------------------------------------------------------------------
// ledger-scripts-and-opreturn.json
// ---------------------------------------------------------------------------------------------

fn policy_case(c: &Value) -> Result<(), String> {
    let comp = script::compile_policy(c.get("policy").ok_or("policy")?).map_err(|e| format!("compile: {}", e))?;
    eq_str("witness_script", &hex(&comp.witness_script), s(c, "witness_script_hex")?)?;
    eq_str("script_pubkey", &hex(&comp.script_pubkey), s(c, "script_pubkey_hex")?)?;
    if let Some(n) = c.u64_at("script_pubkey_bytes") {
        ensure!(comp.script_pubkey.len() as u64 == n, "script_pubkey_bytes");
    }
    Ok(())
}

fn frame_matches(f: &Frame, dec: &Value) -> Result<(), String> {
    let want_action = u8::from_str_radix(s(dec, "action")?.trim_start_matches("0x"), 16).map_err(|_| "action")?;
    let loc_of = |d: &Value| -> Option<u8> { d.str_at("loc_type").and_then(|x| u8::from_str_radix(x.trim_start_matches("0x"), 16).ok()) };
    match f {
        Frame::Known {
            action,
            commitment,
            loc_type,
            pointer,
            h_c,
        } => {
            ensure!(*action == want_action, "action");
            ensure!(dec.u64_at("version") == Some(1), "version");
            eq_str("commitment", &hex(commitment), s(dec, "commitment")?)?;
            ensure!(Some(*loc_type) == loc_of(dec), "loc_type");
            ensure!(pointer.map(|p| hex(&p)) == dec.str_at("pointer").map(|x| x.to_string()), "pointer");
            ensure!(*h_c == dec.u64_at("h_c"), "h_c");
            ensure!(dec.get("critical_scope").is_none() && dec.get("advisory").is_none(), "unexpected criticality");
        }
        Frame::CriticalForwardOnly { action } => {
            ensure!(*action == want_action, "action");
            ensure!(dec.str_at("critical_scope") == Some("forward_only"), "critical_scope");
        }
        Frame::Advisory {
            action,
            commitment,
            loc_type,
            ..
        } => {
            ensure!(*action == want_action, "action");
            ensure!(dec.bool_at("advisory") == Some(true), "advisory");
            eq_str("commitment", &hex(commitment), s(dec, "commitment")?)?;
            ensure!(Some(*loc_type) == loc_of(dec), "loc_type");
        }
        Frame::NotSlnk => return Err("not an SLNK frame".into()),
    }
    Ok(())
}

pub fn ledger_suite(reg: &Registry) -> Report {
    let mut rep = Report::new("ledger-scripts-and-opreturn.json");
    let d = match load_vectors(reg, "ledger-scripts-and-opreturn.json") {
        Ok(d) => d,
        Err(e) => {
            rep.case("load", Err(e));
            return rep;
        }
    };
    let arr = |k: &str| -> Vec<Value> { d.arr_at(k).cloned().unwrap_or_default() };

    for c in arr("bip68_csv_golden") {
        let id = c.str_at("id").unwrap_or("?").to_string();
        let r = (|| {
            let delay = c.u64_at("delay_blocks").ok_or("delay_blocks")?;
            eq_str("script_int", &hex(&script::script_num_push(delay)), s(&c, "script_int_hex")?)?;
            policy_case(&c)
        })();
        rep.case(&id, r);
    }
    rep.case(
        "cpfp_anchor",
        (|| {
            let c = d.get("cpfp_anchor").ok_or("missing")?;
            let p2a = h(c, "p2a_script_pubkey_hex")?;
            ensure!(p2a == [0x51, 0x02, 0x4e, 0x73], "P2A script");
            ensure!(c.u64_at("p2a_bytes") == Some(p2a.len() as u64), "p2a_bytes");
            ensure!(script::is_witness_program(&p2a), "P2A must classify as a witness program");
            ensure!(script::parse_name_output(&p2a).is_err(), "P2A parsed as OP_NAME_NEW");
            ensure!(script::decode_opreturn(reg, &p2a) == Ok(Frame::NotSlnk), "P2A decoded as SLNK");
            let bare = h(c, "forbidden_bare_op_true_hex")?;
            ensure!(!script::is_witness_program(&bare), "bare OP_TRUE is not a witness program");
            ensure!(c.u64_at("p2a_dust_floor_base_units") == Some(240), "dust floor");
            ensure!(c.u64_at("truc_version") == Some(3), "TRUC version");
            ensure!(c.u64_at("nc28_minrelaytxfee_base_units_per_kvb") == Some(100_000), "minrelaytxfee");
            Ok(())
        })(),
    );
    rep.case(
        "merkle_batch_0x02",
        (|| {
            let c = d.get("merkle_batch_0x02").ok_or("missing")?;
            let dig = |k: &str| -> Result<Vec<H32>, String> {
                Ok(c.arr_at(k)
                    .ok_or_else(|| k.to_string())?
                    .iter()
                    .filter_map(|x| x.as_str().and_then(unhex32))
                    .collect())
            };
            let unsorted = dig("unsorted_input_digests")?;
            let mut sorted = unsorted.clone();
            sorted.sort();
            sorted.dedup();
            ensure!(sorted == dig("sorted_digests")?, "sorted digests");
            let root = merkle::batch_root(&unsorted).ok_or("root")?;
            eq_str("merkle_root", &hex(&root), s(c, "merkle_root")?)?;
            for p in c.arr_at("proofs").ok_or("proofs")? {
                let r = merkle::verify_wire_proof(p).ok_or("proof invalid")?;
                ensure!(r == root, "proof root");
                let leaf = h32(p, "leaf_digest")?;
                ensure!(merkle::batch_proof(&unsorted, &leaf) == merkle::parse_steps(p), "generated proof differs");
            }
            ensure!(
                merkle::verify_wire_proof(c.get("negative_tampered_proof").ok_or("neg")?).is_none(),
                "tampered proof verified"
            );
            match script::decode_opreturn(reg, &h(c, "opreturn_hex")?) {
                Ok(Frame::Known { action: 2, commitment, .. }) => ensure!(commitment == root, "0x02 commitment != root"),
                o => return Err(format!("opreturn decode {:?}", o)),
            }
            Ok(())
        })(),
    );
    for (i, c) in d
        .path("namecoin_consensus_retargets.mainnet_archival")
        .and_then(|x| x.as_arr())
        .cloned()
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        let r = (|| {
            let height = c.u64_at("height").ok_or("height")?;
            ensure!(height % 2016 == 0, "not a retarget boundary");
            ensure!(
                Some(spv::retarget_first_height(height, 19200)) == c.u64_at("ancestor_height"),
                "ancestor_height {} != H - 2017",
                spv::retarget_first_height(height, 19200)
            );
            let prev_bits = u32::from_str_radix(s(c, "prev_bits_hex")?, 16).map_err(|_| "bits")?;
            let got = spv::retarget(
                prev_bits,
                c.u64_at("epoch_start_time").ok_or("epoch_start_time")?,
                c.u64_at("prev_block_time").ok_or("prev_block_time")?,
                false,
            )
            .ok_or("retarget")?;
            eq_str("next_bits", &format!("{:08x}", got), s(c, "expected_next_bits_hex")?)
        })();
        rep.case(&format!("retarget[{}]", i), r);
    }
    for c in d.path("namecoin_prefix_scripts.positive").and_then(|x| x.as_arr()).cloned().unwrap_or_default() {
        let id = c.str_at("id").unwrap_or("?").to_string();
        let r = (|| {
            let n = script::parse_name_output(&h(&c, "script_hex")?).map_err(|e| e.to_string())?;
            let p = c.get("parsed").ok_or("parsed")?;
            eq_str("op", n.op, s(p, "op")?)?;
            eq_str("trailing", &hex(&n.trailing), s(p, "trailing_script_pubkey")?)?;
            let utf = |b: &Option<Vec<u8>>| b.as_ref().map(|x| String::from_utf8_lossy(x).to_string());
            ensure!(utf(&n.name) == p.str_at("name").map(|x| x.to_string()), "name");
            ensure!(utf(&n.value) == p.str_at("value").map(|x| x.to_string()), "value");
            ensure!(n.rand.as_ref().map(|x| hex(x)) == p.str_at("rand").map(|x| x.to_string()), "rand");
            ensure!(n.hash20.as_ref().map(|x| hex(x)) == p.str_at("hash20").map(|x| x.to_string()), "hash20");
            Ok(())
        })();
        rep.case(&id, r);
    }
    for c in d.path("namecoin_prefix_scripts.negative").and_then(|x| x.as_arr()).cloned().unwrap_or_default() {
        let id = c.str_at("id").unwrap_or("?").to_string();
        let r = (|| want_refusal(script::parse_name_output(&h(&c, "script_hex")?), s(&c, "expected_refusal")?))();
        rep.case(&id, r);
    }
    for k in ["opreturn_criticality", "opreturn_frames"] {
        for c in arr(k) {
            let id = c.str_at("id").unwrap_or("?").to_string();
            let r = (|| {
                let spk = h(&c, "script_hex")?;
                if let Some(n) = c.u64_at("script_bytes") {
                    ensure!(spk.len() as u64 == n, "script_bytes");
                }
                let f = script::decode_opreturn(reg, &spk).map_err(|e| e.to_string())?;
                frame_matches(&f, c.get("decoded").ok_or("decoded")?)
            })();
            rep.case(&id, r);
        }
    }
    for c in arr("opreturn_ignored") {
        let id = c.str_at("id").unwrap_or("?").to_string();
        let r = (|| {
            ensure!(script::decode_opreturn(reg, &h(&c, "script_hex")?) == Ok(Frame::NotSlnk), "SLSC not ignored");
            Ok(())
        })();
        rep.case(&id, r);
    }
    for c in arr("opreturn_negative") {
        let id = c.str_at("id").unwrap_or("?").to_string();
        let r = (|| want_refusal(script::decode_opreturn(reg, &h(&c, "script_hex")?), s(&c, "expected_refusal")?))();
        rep.case(&id, r);
    }
    for c in arr("script_policies") {
        let id = c.str_at("id").unwrap_or("?").to_string();
        rep.case(&id, policy_case(&c));
    }
    rep
}

// ---------------------------------------------------------------------------------------------
// constraints-and-schemas.json
// ---------------------------------------------------------------------------------------------

pub fn constraints_suite(reg: &Registry) -> Report {
    let mut rep = Report::new("constraints-and-schemas.json");
    let d = match load_vectors(reg, "constraints-and-schemas.json") {
        Ok(d) => d,
        Err(e) => {
            rep.case("load", Err(e));
            return rep;
        }
    };
    let core = Modules::core();
    let arr = |k: &str| -> Vec<Value> { d.arr_at(k).cloned().unwrap_or_default() };
    for c in arr("predicate_matches") {
        let id = c.str_at("id").unwrap_or("?").to_string();
        let r = (|| {
            let got = crate::constraints::matches(c.get("pred").ok_or("pred")?, c.get("arg"));
            ensure!(Some(got) == c.bool_at("expected"), "match = {}", got);
            Ok(())
        })();
        rep.case(&id, r);
    }
    for c in arr("predicate_narrowing") {
        let id = c.str_at("id").unwrap_or("?").to_string();
        let r = (|| {
            let got = crate::constraints::narrows(c.get("child").ok_or("child")?, c.get("parent").ok_or("parent")?);
            ensure!(Some(got) == c.bool_at("expected"), "narrows = {}", got);
            Ok(())
        })();
        rep.case(&id, r);
    }
    // Schema + semantic fixtures: full object-form wire pipeline, followed (for grants) by the
    // SPEC-06 §1.5 text-vs-effect invariant.
    for k in ["negative_schema_fixtures", "negative_semantic_fixtures"] {
        for c in arr(k) {
            let id = c.str_at("id").unwrap_or("?").to_string();
            let r = (|| {
                let obj = c.get("object").ok_or("object")?;
                let want = s(&c, "expected_refusal")?;
                let res = wire::verify_object_wire(&cfg(reg, &core), obj).and_then(|p| {
                    if p.type_name == "seallink-grant/1"
                        && origin_static::grant_text_forbidden(reg, payload_of(&p.value))
                    {
                        Err("GRANT_TEXT_FORBIDDEN")
                    } else {
                        Ok(())
                    }
                });
                want_refusal(res, want)?;
                if k == "negative_schema_fixtures" {
                    // Step 8 attribution: the declared schema itself must reject the object.
                    ensure!(!reg.schemas.is_valid(s(&c, "schema")?, obj), "schema unexpectedly valid");
                }
                Ok(())
            })();
            rep.case(&id, r);
        }
    }
    // Guardian consistency fixtures (SL-ORIG-016 / SL-ORIG-015). The roster-form fixture carries
    // no previous revision; the first origin-form fixture's keys are used as "previous roster".
    let gfix = arr("negative_guardian_consistency_fixtures");
    let baseline = gfix
        .iter()
        .filter_map(|c| c.get("guardian_policy"))
        .find(|p| p.get("roster_seal").is_some())
        .cloned();
    for c in &gfix {
        let id = c.str_at("id").unwrap_or("?").to_string();
        let r = (|| {
            let gp = c.get("guardian_policy").ok_or("guardian_policy")?;
            let is_roster = gp.arr_at("slots").map(|sl| sl.iter().any(|x| x.has("action"))).unwrap_or(false);
            let prev = if is_roster { baseline.as_ref() } else { None };
            want_refusal(origin_static::guardian_policy_consistency(gp, prev), s(c, "expected_refusal")?)
        })();
        rep.case(&id, r);
    }
    rep
}
