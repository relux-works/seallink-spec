//! `vectors/ledger-scripts-and-opreturn.json` — Phase A: Namecoin scripts, ScriptPolicy, CSV, P2A, SLNK OP_RETURN, retargets/AuxPoW.
//!
//! One [`Check`](crate::direct::Check) per vector item (list sections: one per element; keyed
//! sections: one per member, list members one per element). Items are decided by `sl-ledger`
//! (name scripts, `ScriptPolicy`, CSV, P2A / TRUC, `SLNK` frames, retargets), `sl-merkle`
//! (`0x02` batch tree) and `sl-core` (schemas).

use crate::direct::wire_suite::{check_rule, h32, hx};
use crate::direct::DirectResult;
use sl_core::{to_hex, Value};
use sl_ledger::*;

fn item_id(it: &Value, i: usize) -> String {
    it.str_of("id").map(String::from).unwrap_or_else(|| i.to_string())
}

fn byte_of(v: &Value) -> Option<u8> {
    v.as_str().and_then(|s| s.strip_prefix("0x")).and_then(|s| u8::from_str_radix(s, 16).ok())
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map(|a| a.as_slice()).unwrap_or(&[])
}

/// Execute the suite over the loaded vector document.
pub fn run(doc: &Value) -> DirectResult {
    let mut res = DirectResult::default();
    namecoin_prefix_scripts(doc, &mut res);
    script_policies(doc, &mut res);
    bip68_csv_golden(doc, &mut res);
    cpfp_anchor(doc, &mut res);
    opreturn_frames(doc, &mut res);
    opreturn_criticality(doc, &mut res);
    opreturn_ignored(doc, &mut res);
    opreturn_negative(doc, &mut res);
    merkle_batch(doc, &mut res);
    retargets(doc, &mut res);
    res
}

fn namecoin_prefix_scripts(doc: &Value, res: &mut DirectResult) {
    const S: &str = "namecoin_prefix_scripts";
    let Some(m) = doc[S].as_object() else {
        res.fail(S, "section", "not an object");
        return;
    };
    for (k, v) in m.iter() {
        for (i, it) in list(v).iter().enumerate() {
            let id = format!("{k}/{}", item_id(it, i));
            let Some(script) = hx(&it["script_hex"]) else {
                res.fail(S, id, "script_hex");
                continue;
            };
            let r: Result<(), String> = match k.as_str() {
                "positive" => (|| {
                    let ns = parse_name_output(&script).map_err(|e| e.to_string())?;
                    if ns.to_json().as_ref() != it.get("parsed") {
                        return Err(format!("parsed = {:?}", ns.to_json()));
                    }
                    if classify_output(&script).map_err(|e| e.to_string())? != OutputClass::Name(ns.clone()) {
                        return Err("classify_output disagrees".into());
                    }
                    if ns.to_script().map_err(|e| e.to_string())? != script {
                        return Err("rebuild differs".into());
                    }
                    if script[ns.prefix_len..] != ns.trailing_script_pubkey[..] {
                        return Err("trailing scriptPubKey offset".into());
                    }
                    Ok(())
                })(),
                "negative" => {
                    let want = it.str_of("expected_refusal").unwrap_or("?");
                    match (parse_name_output(&script), classify_output(&script)) {
                        (Err(a), Err(b)) if a.code == want && b.code == want => Ok(()),
                        (a, b) => Err(format!("want {want}, parse {:?}, classify {:?}", a.err(), b.err())),
                    }
                }
                other => Err(format!("unrecognised subsection {other}")),
            };
            res.result(S, id, r);
        }
    }
}

fn script_policies(doc: &Value, res: &mut DirectResult) {
    const S: &str = "script_policies";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let r = (|| -> Result<(), String> {
            let pv = &it["policy"];
            sl_core::schemas().validate("schemas/common.schema.json#/$defs/ScriptPolicy", pv).map_err(|e| format!("schema: {e}"))?;
            let p = ScriptPolicy::from_json(pv).map_err(|e| e.to_string())?;
            let c = p.compile().map_err(|e| e.to_string())?;
            if Some(to_hex(&c.script_pubkey).as_str()) != it.str_of("script_pubkey_hex") || Some(c.script_pubkey.len() as u64) != it.u64_of("script_pubkey_bytes") {
                return Err(format!("scriptPubKey = {}", to_hex(&c.script_pubkey)));
            }
            if to_hex(&c.witness_script.clone().unwrap_or_default()) != it.str_of("witness_script_hex").unwrap_or("") {
                return Err("witnessScript differs".into());
            }
            if &p.to_json() != pv || p.canonical_jcs() != pv.to_jcs() {
                return Err("canonical JSON round trip".into());
            }
            p.check_matches_script_pubkey(&c.script_pubkey).map_err(|e| e.to_string())
        })();
        res.result(S, item_id(it, i), r);
    }
}

fn bip68_csv_golden(doc: &Value, res: &mut DirectResult) {
    const S: &str = "bip68_csv_golden";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let r = (|| -> Result<(), String> {
            let d = it.u64_of("delay_blocks").filter(|d| *d <= u32::MAX as u64).ok_or("delay_blocks")? as u32;
            if it["policy"].u64_of("delay_blocks") != Some(d as u64) {
                return Err("policy.delay_blocks != delay_blocks".into());
            }
            let push = encode_csv_delay(d).map_err(|e| e.to_string())?;
            if Some(to_hex(&push).as_str()) != it.str_of("script_int_hex") {
                return Err(format!("<D> push = {}", to_hex(&push)));
            }
            if sl_ledger::script::decode_csv_delay(&push).map_err(|e| e.to_string())? != (d, push.len()) {
                return Err("decode_csv_delay".into());
            }
            let p = ScriptPolicy::from_json(&it["policy"]).map_err(|e| e.to_string())?;
            let c = p.compile().map_err(|e| e.to_string())?;
            let ws = c.witness_script.ok_or("no witnessScript")?;
            if Some(to_hex(&ws).as_str()) != it.str_of("witness_script_hex") || Some(to_hex(&c.script_pubkey).as_str()) != it.str_of("script_pubkey_hex") {
                return Err("compiled scripts differ".into());
            }
            let mut needle = push.clone();
            needle.extend_from_slice(&[0xb2, 0x75]); // <D> OP_CHECKSEQUENCEVERIFY OP_DROP
            if !ws.windows(needle.len()).any(|w| w == needle) {
                return Err("<D> not before OP_CSV OP_DROP".into());
            }
            let ok = bip68_csv_satisfied(2, d, d) && !bip68_csv_satisfied(2, d - 1, d) && !bip68_csv_satisfied(2, d | (1 << 22), d) && !bip68_csv_satisfied(2, d | (1 << 31), d);
            if ok {
                Ok(())
            } else {
                Err("BIP-68 sequence boundary".into())
            }
        })();
        res.result(S, item_id(it, i), r);
    }
}

fn cpfp_anchor(doc: &Value, res: &mut DirectResult) {
    const S: &str = "cpfp_anchor";
    let a = &doc[S];
    let Some(m) = a.as_object() else {
        res.fail(S, "section", "not an object");
        return;
    };
    let burn = [0u8; 22];
    for (k, v) in m.iter() {
        let ok = match k.as_str() {
            "rule" => {
                check_rule(res, S, "rule", v);
                continue;
            }
            "p2a_script_pubkey_hex" => hx(v).is_some_and(|s| s == P2A_SCRIPT_PUBKEY && is_p2a(&s) && is_standard_witness_program(&s) && classify_output(&s).ok() == Some(OutputClass::P2a)),
            "p2a_bytes" => v.as_u64() == Some(anchor::P2A_BYTES as u64) && hx(&a["p2a_script_pubkey_hex"]).is_some_and(|s| s.len() as u64 == v.as_u64().unwrap_or(0)),
            "p2a_dust_floor_base_units" => match v.as_u64() {
                Some(d) if d == P2A_DUST_FLOOR => {
                    check_tx_revoke_shape(3, &[(&burn, 1000), (&P2A_SCRIPT_PUBKEY, d)], false).is_ok() && check_tx_revoke_shape(3, &[(&burn, 1000), (&P2A_SCRIPT_PUBKEY, d - 1)], false).is_err()
                }
                _ => false,
            },
            "truc_version" => {
                v.as_u64() == Some(TRUC_VERSION as u64) && check_tx_revoke_shape(2, &[(&burn, 1000), (&P2A_SCRIPT_PUBKEY, P2A_DUST_FLOOR)], false).is_err()
            }
            "nc28_minrelaytxfee_base_units_per_kvb" => v.as_u64() == Some(anchor::NC28_MIN_RELAY_FEE_PER_KVB),
            "forbidden_bare_op_true_hex" => {
                hx(v).is_some_and(|s| s == anchor::FORBIDDEN_BARE_OP_TRUE && check_tx_revoke_shape(3, &[(&burn, 1000), (&s, P2A_DUST_FLOOR)], false).is_err())
            }
            // Pointer to out-of-band regtest evidence (not a normative input of this harness):
            // only its form is checked. SPEC-GAP CONF-W1.
            "regtest_evidence_dir" => v.as_str().is_some_and(|s| !s.is_empty() && !s.starts_with('/') && !s.contains("..")),
            other => {
                res.fail(S, other.to_string(), "unrecognised item");
                continue;
            }
        };
        res.check(S, k.clone(), ok, "P2A / TRUC anchor rule");
    }
}

fn decode_slnk(script: &[u8]) -> Result<SlnkFrame, String> {
    match decode_opreturn(script).map_err(|e| e.to_string())? {
        OpReturnDecode::Slnk(f) => Ok(f),
        other => Err(format!("not an SLNK frame: {other:?}")),
    }
}

fn opreturn_frames(doc: &Value, res: &mut DirectResult) {
    const S: &str = "opreturn_frames";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let r = (|| -> Result<(), String> {
            let script = hx(&it["script_hex"]).ok_or("script_hex")?;
            if Some(script.len() as u64) != it.u64_of("script_bytes") {
                return Err("script_bytes".into());
            }
            let f = decode_slnk(&script)?;
            if Some(f.action()) != byte_of(&it["action"]) || action_class(f.action()) != ActionClass::Known {
                return Err(format!("action {:#04x}", f.action()));
            }
            if f.to_decoded_json() != it["decoded"] {
                return Err(format!("decoded = {}", f.to_decoded_json()));
            }
            if f.encode().map_err(|e| e.to_string())? != script {
                return Err("re-encode differs".into());
            }
            if let Some(hc) = it["decoded"].u64_of("h_c") {
                f.check_confirmed_height(hc).map_err(|e| e.to_string())?;
                if hc > 0 && f.check_confirmed_height(hc - 1).map_err(|e| e.code) != Err(codes::CHAIN_FRAME_INVALID) {
                    return Err("h_c context check".into());
                }
            }
            let outs = [OutputRef { vout: 0, script_pubkey: &script, value_sat: Some(0) }];
            if require_single_slnk_frame(&outs).map_err(|e| e.to_string())?.frame != f {
                return Err("single-frame scan".into());
            }
            Ok(())
        })();
        res.result(S, item_id(it, i), r);
    }
}

fn opreturn_criticality(doc: &Value, res: &mut DirectResult) {
    const S: &str = "opreturn_criticality";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let r = (|| -> Result<(), String> {
            let script = hx(&it["script_hex"]).ok_or("script_hex")?;
            let f = decode_slnk(&script)?;
            if f.to_decoded_json() != it["decoded"] || f.encode().map_err(|e| e.to_string())? != script {
                return Err(format!("decoded = {}", f.to_decoded_json()));
            }
            let outs = [OutputRef { vout: 1, script_pubkey: &script, value_sat: Some(0) }];
            if it["decoded"].get("critical_scope").is_some() {
                if action_class(f.action()) != ActionClass::CriticalForwardOnly {
                    return Err("not critical_forward_only".into());
                }
                for at in [None, Some(500), Some(501)] {
                    if evaluate_name_history_slnk(&outs, 500, at, true).map_err(|e| e.code) != Err(codes::ORIGIN_STATUS_INCOMPLETE) {
                        return Err(format!("forward-only frame must refuse at {at:?}"));
                    }
                }
                if !evaluate_name_history_slnk(&outs, 500, Some(499), true).map_err(|e| e.to_string())?.is_none() {
                    return Err("frame must be inert before its height".into());
                }
            } else {
                if it["decoded"].bool_of("advisory") != Some(true) || action_class(f.action()) != ActionClass::AdvisoryIgnorable {
                    return Err("not advisory_ignorable".into());
                }
                for at in [None, Some(499), Some(500)] {
                    if !evaluate_name_history_slnk(&outs, 500, at, true).map_err(|e| e.to_string())?.is_none() {
                        return Err("advisory frame must be ignored".into());
                    }
                }
            }
            Ok(())
        })();
        res.result(S, item_id(it, i), r);
    }
}

fn opreturn_ignored(doc: &Value, res: &mut DirectResult) {
    const S: &str = "opreturn_ignored";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let r = (|| -> Result<(), String> {
            let script = hx(&it["script_hex"]).ok_or("script_hex")?;
            match decode_opreturn(&script).map_err(|e| e.to_string())? {
                OpReturnDecode::Ignored(_) => {}
                other => return Err(format!("decode = {other:?}")),
            }
            let slnk = encode_standard_frame(0x01, &[0x11; 32], 0x00, None).map_err(|e| e.to_string())?;
            let outs = [OutputRef { vout: 0, script_pubkey: &script, value_sat: Some(0) }, OutputRef { vout: 1, script_pubkey: &slnk, value_sat: Some(0) }];
            if scan_slnk_outputs(&outs).map_err(|e| e.to_string())?.map(|f| f.vout) != Some(1) {
                return Err("sibling prefix counted as SLNK frame".into());
            }
            if scan_slnk_outputs(&outs[..1]).map_err(|e| e.to_string())?.is_some() {
                return Err("sibling prefix alone yields a frame".into());
            }
            Ok(())
        })();
        res.result(S, item_id(it, i), r);
    }
}

fn opreturn_negative(doc: &Value, res: &mut DirectResult) {
    const S: &str = "opreturn_negative";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let r = (|| -> Result<(), String> {
            let script = hx(&it["script_hex"]).ok_or("script_hex")?;
            let want = it.str_of("expected_refusal").ok_or("expected_refusal")?;
            let got = decode_opreturn(&script).map(|_| ()).map_err(|e| e.code);
            let outs = [OutputRef { vout: 0, script_pubkey: &script, value_sat: Some(0) }];
            let scan = scan_slnk_outputs(&outs).map(|_| ()).map_err(|e| e.code);
            if got == Err(want) && scan == Err(want) {
                Ok(())
            } else {
                Err(format!("want {want}, decode {got:?}, scan {scan:?}"))
            }
        })();
        res.result(S, item_id(it, i), r);
    }
}

fn merkle_batch(doc: &Value, res: &mut DirectResult) {
    use sl_merkle::batch::{sort_dedup, verify_batch_inclusion, verify_batch_proof, BatchTree};
    use sl_merkle::MerkleProof;
    const S: &str = "merkle_batch_0x02";
    let mb = &doc[S];
    let Some(m) = mb.as_object() else {
        res.fail(S, "section", "not an object");
        return;
    };
    let digests = |k: &str| -> Option<Vec<[u8; 32]>> { mb.arr_of(k).iter().map(h32).collect() };
    let (Some(unsorted), Some(sorted), Some(root)) = (digests("unsorted_input_digests"), digests("sorted_digests"), h32(&mb["merkle_root"])) else {
        res.fail(S, "section", "malformed digests / root");
        return;
    };
    let tree = BatchTree::build(&unsorted);
    for (k, v) in m.iter() {
        match k.as_str() {
            "rule" => check_rule(res, S, "rule", v),
            "unsorted_input_digests" => res.check(S, k.clone(), !unsorted.is_empty() && sort_dedup(&unsorted) == sorted, "sort_dedup(unsorted) == sorted"),
            "sorted_digests" => res.check(S, k.clone(), sorted.windows(2).all(|w| w[0] < w[1]), "strictly ascending"),
            "merkle_root" => {
                let ok = tree.as_ref().is_ok_and(|t| t.root() == root && t.digests() == sorted.as_slice());
                res.check(S, k.clone(), ok, "batch tree root")
            }
            "opreturn_hex" => {
                let r = (|| -> Result<(), String> {
                    let f = decode_slnk_frame(&hx(v).ok_or("hex")?).map_err(|e| e.to_string())?;
                    if f.action() != 0x02 || f.commitment() != Some(root) || f.loc_type() != Some(0x00) {
                        return Err("0x02 BATCH_ANCHOR frame must commit the batch root".into());
                    }
                    Ok(())
                })();
                res.result(S, k.clone(), r);
            }
            "proofs" => {
                for (i, pv) in list(v).iter().enumerate() {
                    let ok = match (MerkleProof::from_json(pv), &tree) {
                        (Ok(p), Ok(t)) => {
                            i < sorted.len()
                                && verify_batch_proof(&p, &root).is_ok()
                                && verify_batch_inclusion(&p, &sorted[i], &root).is_ok()
                                && t.proof_for(&p.leaf_digest).map(|q| q.to_json()) == Some(pv.clone())
                        }
                        _ => false,
                    };
                    res.check(S, format!("proofs/{i}"), ok, "batch proof");
                }
            }
            "negative_tampered_proof" => {
                let ok = MerkleProof::from_json(v).is_ok_and(|p| p.root == root && verify_batch_proof(&p, &root).is_err());
                res.check(S, k.clone(), ok, "tampered proof must not verify")
            }
            other => res.fail(S, other.to_string(), "unrecognised item"),
        }
    }
}

fn retargets(doc: &Value, res: &mut DirectResult) {
    const S: &str = "namecoin_consensus_retargets";
    let Some(m) = doc[S].as_object() else {
        res.fail(S, "section", "not an object");
        return;
    };
    let main = NamecoinParams::main();
    for (k, v) in m.iter() {
        match k.as_str() {
            "rule" => check_rule(res, S, "rule", v),
            "mainnet_archival" => {
                for (i, it) in list(v).iter().enumerate() {
                    let r = (|| -> Result<(), String> {
                        let h = it.u64_of("height").ok_or("height")?;
                        if !sl_ledger::header::is_retarget_height(h) || retarget_first_height(&main, h) != it.u64_of("ancestor_height").ok_or("ancestor_height")? {
                            return Err(format!("H - 2017 ancestor for {h}"));
                        }
                        let bits = |k: &str| it.str_of(k).and_then(|s| u32::from_str_radix(s, 16).ok()).ok_or_else(|| k.to_string());
                        let (prev, want) = (bits("prev_bits_hex")?, bits("expected_next_bits_hex")?);
                        let got = calculate_next_bits(&main, prev, it.u64_of("prev_block_time").ok_or("prev_block_time")?, it.u64_of("epoch_start_time").ok_or("epoch_start_time")?)
                            .map_err(|e| format!("{e:?}"))?;
                        if got != want {
                            return Err(format!("next bits {got:08x}"));
                        }
                        // Regtest never retargets.
                        if calculate_next_bits(&NamecoinParams::regtest(), prev, 0, 0).ok() != Some(prev) {
                            return Err("regtest retargeted".into());
                        }
                        Ok(())
                    })();
                    res.result(S, format!("mainnet_archival/{}", it.u64_of("height").map(|h| h.to_string()).unwrap_or_else(|| i.to_string())), r);
                }
            }
            other => res.fail(S, other.to_string(), "unrecognised item"),
        }
    }
}
