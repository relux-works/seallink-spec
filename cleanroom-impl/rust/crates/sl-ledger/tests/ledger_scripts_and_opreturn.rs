//! Every item of every section of `vectors/ledger-scripts-and-opreturn.json`.

mod common;

use common::*;
use sl_ledger::hashes::{from_hex, tagged_hash, to_hex};
use sl_ledger::*;

const SUITE: &str = "vectors/ledger-scripts-and-opreturn.json";

fn suite() -> Value {
    load_json(SUITE)
}

/// Every top-level key must be covered by a test below (guards against silently skipped sections).
#[test]
fn all_sections_covered() {
    let v = suite();
    let known = [
        "suite",
        "version",
        "description",
        "namecoin_prefix_scripts",
        "script_policies",
        "bip68_csv_golden",
        "cpfp_anchor",
        "opreturn_frames",
        "opreturn_criticality",
        "opreturn_ignored",
        "opreturn_negative",
        "merkle_batch_0x02",
        "namecoin_consensus_retargets",
    ];
    for k in v.as_object().unwrap().keys() {
        assert!(known.contains(&k.as_str()), "uncovered section {k}");
    }
    assert_eq!(s(&v["suite"]), "ledger-scripts-and-opreturn");
    assert_eq!(s(&v["version"]), "1.0.0-draft.16");
}

#[test]
fn namecoin_prefix_scripts_positive() {
    let v = suite();
    let mut t = Tally::new("namecoin_prefix_scripts.positive");
    for item in arr(&v["namecoin_prefix_scripts"]["positive"]) {
        let id = s(&item["id"]);
        let script = hex(&item["script_hex"]);
        let ns = parse_name_output(&script).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(ns.to_json().unwrap(), item["parsed"], "{id}");
        // Classification for adapters agrees, and building from the parsed fields round-trips.
        assert_eq!(
            classify_output(&script).unwrap(),
            OutputClass::Name(ns.clone()),
            "{id}"
        );
        assert_eq!(ns.to_script().unwrap(), script, "{id} rebuild");
        assert_eq!(
            &script[ns.prefix_len..],
            &ns.trailing_script_pubkey[..],
            "{id}"
        );
        assert_eq!(
            trailing_script_pubkey(&script).unwrap(),
            ns.trailing_script_pubkey,
            "{id}"
        );
        t.ok();
    }
    assert_eq!(t.passed, 4);
}

#[test]
fn namecoin_prefix_scripts_negative() {
    let v = suite();
    let mut t = Tally::new("namecoin_prefix_scripts.negative");
    for item in arr(&v["namecoin_prefix_scripts"]["negative"]) {
        let id = s(&item["id"]);
        let err = parse_name_output(&hex(&item["script_hex"])).expect_err(id);
        assert_eq!(err.code, s(&item["expected_refusal"]), "{id}");
        assert_eq!(
            classify_output(&hex(&item["script_hex"])).unwrap_err().code,
            err.code,
            "{id}"
        );
        t.ok();
    }
    assert_eq!(t.passed, 2);
}

#[test]
fn script_policies() {
    let v = suite();
    let mut t = Tally::new("script_policies");
    for item in arr(&v["script_policies"]) {
        let id = s(&item["id"]);
        let p = ScriptPolicy::from_json(&item["policy"]).unwrap_or_else(|e| panic!("{id}: {e}"));
        let c = p.compile().unwrap();
        assert_eq!(
            to_hex(&c.script_pubkey),
            s(&item["script_pubkey_hex"]),
            "{id} spk"
        );
        assert_eq!(
            c.script_pubkey.len() as u64,
            item["script_pubkey_bytes"].as_u64().unwrap(),
            "{id} len"
        );
        assert_eq!(
            to_hex(&c.witness_script.clone().unwrap_or_default()),
            s(&item["witness_script_hex"]),
            "{id} ws"
        );
        // JSON round trip and canonical JCS equal to the canonical serialization of the input.
        assert_eq!(p.to_json(), item["policy"], "{id} json");
        assert_eq!(p.canonical_jcs(), item["policy"].to_jcs(), "{id} jcs");
        p.check_matches_script_pubkey(&c.script_pubkey).unwrap();
        t.ok();
    }
    assert_eq!(t.passed, 11);
}

#[test]
fn bip68_csv_golden() {
    let v = suite();
    let mut t = Tally::new("bip68_csv_golden");
    for item in arr(&v["bip68_csv_golden"]) {
        let id = s(&item["id"]);
        let d = item["delay_blocks"].as_u64().unwrap() as u32;
        assert_eq!(
            item["policy"]["delay_blocks"].as_u64().unwrap() as u32,
            d,
            "{id}"
        );
        let push = encode_csv_delay(d).unwrap();
        assert_eq!(to_hex(&push), s(&item["script_int_hex"]), "{id} push");
        assert_eq!(
            sl_ledger::script::decode_csv_delay(&push).unwrap(),
            (d, push.len()),
            "{id} decode"
        );
        let p = ScriptPolicy::from_json(&item["policy"]).unwrap();
        let c = p.compile().unwrap();
        let ws = c.witness_script.unwrap();
        assert_eq!(to_hex(&ws), s(&item["witness_script_hex"]), "{id} ws");
        assert_eq!(
            to_hex(&c.script_pubkey),
            s(&item["script_pubkey_hex"]),
            "{id} spk"
        );
        // The <D> push sits immediately before OP_CHECKSEQUENCEVERIFY OP_DROP.
        let mut needle = push.clone();
        needle.extend_from_slice(&[0xb2, 0x75]);
        assert!(
            ws.windows(needle.len()).any(|w| w == needle),
            "{id} CSV position"
        );
        // BIP-68 input sequence boundary for this delay.
        assert!(bip68_csv_satisfied(2, d, d), "{id}");
        assert!(!bip68_csv_satisfied(2, d - 1, d), "{id}");
        assert!(!bip68_csv_satisfied(2, d | (1 << 22), d), "{id}");
        assert!(!bip68_csv_satisfied(2, d | (1 << 31), d), "{id}");
        t.ok();
    }
    assert_eq!(t.passed, 7);
}

#[test]
fn cpfp_anchor() {
    let v = suite();
    let a = &v["cpfp_anchor"];
    let mut t = Tally::new("cpfp_anchor");
    assert_eq!(s(&a["rule"]), "SL-LDGR-013");
    assert_eq!(hex(&a["p2a_script_pubkey_hex"]), P2A_SCRIPT_PUBKEY.to_vec());
    assert!(is_p2a(&hex(&a["p2a_script_pubkey_hex"])));
    assert_eq!(a["p2a_bytes"].as_u64().unwrap() as usize, anchor::P2A_BYTES);
    assert_eq!(
        a["p2a_dust_floor_base_units"].as_u64().unwrap(),
        P2A_DUST_FLOOR
    );
    assert_eq!(a["truc_version"].as_u64().unwrap() as u32, TRUC_VERSION);
    assert_eq!(
        a["nc28_minrelaytxfee_base_units_per_kvb"].as_u64().unwrap(),
        anchor::NC28_MIN_RELAY_FEE_PER_KVB
    );
    let op_true = hex(&a["forbidden_bare_op_true_hex"]);
    assert_eq!(op_true, anchor::FORBIDDEN_BARE_OP_TRUE.to_vec());
    // Rules applied: P2A is a standard witness program, never a NAME_NEW; bare OP_TRUE forbidden.
    assert!(is_standard_witness_program(&P2A_SCRIPT_PUBKEY));
    assert_eq!(
        classify_output(&P2A_SCRIPT_PUBKEY).unwrap(),
        OutputClass::P2a
    );
    let burn = [0u8; 22];
    let dust = a["p2a_dust_floor_base_units"].as_u64().unwrap();
    assert!(check_tx_revoke_shape(3, &[(&burn, 1000), (&P2A_SCRIPT_PUBKEY, dust)], false).is_ok());
    assert!(
        check_tx_revoke_shape(3, &[(&burn, 1000), (&P2A_SCRIPT_PUBKEY, dust - 1)], false).is_err()
    );
    assert!(check_tx_revoke_shape(3, &[(&burn, 1000), (&op_true, dust)], false).is_err());
    assert!(check_tx_revoke_shape(2, &[(&burn, 1000), (&P2A_SCRIPT_PUBKEY, dust)], false).is_err());
    t.ok();
}

#[test]
fn opreturn_frames() {
    let v = suite();
    let mut t = Tally::new("opreturn_frames");
    for item in arr(&v["opreturn_frames"]) {
        let id = s(&item["id"]);
        let script = hex(&item["script_hex"]);
        assert_eq!(
            script.len() as u64,
            item["script_bytes"].as_u64().unwrap(),
            "{id}"
        );
        let frame = match decode_opreturn(&script).unwrap_or_else(|e| panic!("{id}: {e}")) {
            OpReturnDecode::Slnk(f) => f,
            other => panic!("{id}: {other:?}"),
        };
        assert_eq!(frame.action(), parse_action(&item["action"]), "{id}");
        assert_eq!(action_class(frame.action()), ActionClass::Known, "{id}");
        assert_eq!(frame.to_decoded_json(), item["decoded"], "{id} decoded");
        assert_eq!(frame.encode().unwrap(), script, "{id} encode");
        // A known frame at a sufficient confirmed height passes context checks.
        let h = item["decoded"]
            .get("h_c")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        frame.check_confirmed_height(h).unwrap();
        if let Some(hc) = item["decoded"].get("h_c").and_then(Value::as_u64) {
            assert_eq!(
                frame.check_confirmed_height(hc - 1).unwrap_err().code,
                codes::CHAIN_FRAME_INVALID,
                "{id}"
            );
        }
        // Single-frame transaction scan.
        let outs = [OutputRef {
            vout: 0,
            script_pubkey: &script,
            value_sat: Some(0),
        }];
        assert_eq!(
            require_single_slnk_frame(&outs).unwrap().frame,
            frame,
            "{id}"
        );
        t.ok();
    }
    assert_eq!(t.passed, 19);
}

#[test]
fn opreturn_criticality() {
    let v = suite();
    let mut t = Tally::new("opreturn_criticality");
    for item in arr(&v["opreturn_criticality"]) {
        let id = s(&item["id"]);
        let script = hex(&item["script_hex"]);
        let frame = match decode_opreturn(&script).unwrap_or_else(|e| panic!("{id}: {e}")) {
            OpReturnDecode::Slnk(f) => f,
            other => panic!("{id}: {other:?}"),
        };
        assert_eq!(frame.to_decoded_json(), item["decoded"], "{id}");
        assert_eq!(frame.encode().unwrap(), script, "{id} encode");
        let outs = [OutputRef {
            vout: 1,
            script_pubkey: &script,
            value_sat: Some(0),
        }];
        let critical = item["decoded"].get("critical_scope").is_some();
        if critical {
            assert_eq!(
                action_class(frame.action()),
                ActionClass::CriticalForwardOnly,
                "{id}"
            );
            // Forward-only: in effect live and at/after the frame height; inert before it.
            for at in [None, Some(500), Some(501)] {
                let e = evaluate_name_history_slnk(&outs, 500, at, true).expect_err(id);
                assert_eq!(e.code, codes::ORIGIN_STATUS_INCOMPLETE, "{id}");
            }
            assert!(
                evaluate_name_history_slnk(&outs, 500, Some(499), true)
                    .unwrap()
                    .is_none(),
                "{id}"
            );
            assert!(
                evaluate_name_history_slnk(&outs, 500, None, false)
                    .unwrap()
                    .is_none(),
                "{id} inert"
            );
        } else {
            assert_eq!(item["decoded"]["advisory"], Value::Bool(true), "{id}");
            assert_eq!(
                action_class(frame.action()),
                ActionClass::AdvisoryIgnorable,
                "{id}"
            );
            for at in [None, Some(499), Some(500)] {
                assert!(
                    evaluate_name_history_slnk(&outs, 500, at, true)
                        .unwrap()
                        .is_none(),
                    "{id}"
                );
            }
        }
        t.ok();
    }
    assert_eq!(t.passed, 7);
}

#[test]
fn opreturn_ignored() {
    let v = suite();
    let mut t = Tally::new("opreturn_ignored");
    for item in arr(&v["opreturn_ignored"]) {
        let id = s(&item["id"]);
        let script = hex(&item["script_hex"]);
        assert_eq!(
            decode_opreturn(&script).unwrap(),
            OpReturnDecode::Ignored(OpReturnMagic::IgnoredSibling(*b"SLSC")),
            "{id}"
        );
        // Not counted as a duplicate next to a real SLNK frame, and alone yields no frame.
        let slnk = encode_standard_frame(0x01, &[0x11; 32], 0x00, None).unwrap();
        let outs = [
            OutputRef {
                vout: 0,
                script_pubkey: &script,
                value_sat: Some(0),
            },
            OutputRef {
                vout: 1,
                script_pubkey: &slnk,
                value_sat: Some(0),
            },
        ];
        assert_eq!(scan_slnk_outputs(&outs).unwrap().unwrap().vout, 1, "{id}");
        assert!(scan_slnk_outputs(&outs[..1]).unwrap().is_none(), "{id}");
        assert!(
            evaluate_name_history_slnk(&outs[..1], 10, None, true)
                .unwrap()
                .is_none(),
            "{id}"
        );
        t.ok();
    }
    assert_eq!(t.passed, 1);
}

#[test]
fn opreturn_negative() {
    let v = suite();
    let mut t = Tally::new("opreturn_negative");
    for item in arr(&v["opreturn_negative"]) {
        let id = s(&item["id"]);
        let script = hex(&item["script_hex"]);
        let e = decode_opreturn(&script).expect_err(id);
        assert_eq!(e.code, s(&item["expected_refusal"]), "{id}");
        let outs = [OutputRef {
            vout: 0,
            script_pubkey: &script,
            value_sat: Some(0),
        }];
        assert_eq!(
            scan_slnk_outputs(&outs).unwrap_err().code,
            e.code,
            "{id} scan"
        );
        // Owner-authored name history: malformed frames refuse forward-only, inert otherwise.
        assert_eq!(
            evaluate_name_history_slnk(&outs, 77, Some(77), true)
                .unwrap_err()
                .code,
            e.code,
            "{id}"
        );
        assert!(
            evaluate_name_history_slnk(&outs, 77, Some(76), true)
                .unwrap()
                .is_none(),
            "{id}"
        );
        assert!(
            evaluate_name_history_slnk(&outs, 77, None, false)
                .unwrap()
                .is_none(),
            "{id}"
        );
        t.ok();
    }
    assert_eq!(t.passed, 6);
}

// ---- merkle_batch_0x02: frame decoding is sl-ledger's; the batch tree construction belongs to
// sl-merkle, so a test-local reference fold is used to bind proofs to the decoded commitment.

fn leaf(d: &[u8]) -> [u8; 32] {
    tagged_hash(b"seallink-merkle-leaf/1", d)
}
fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut m = l.to_vec();
    m.extend_from_slice(r);
    tagged_hash(b"seallink-merkle-node/1", &m)
}
fn fold_proof(p: &Value) -> [u8; 32] {
    let steps = arr(&p["steps"]);
    assert!(steps.len() <= 16);
    let mut cur = leaf(&hex(&p["leaf_digest"]));
    for st in steps {
        let h: [u8; 32] = hex(&st["hash"]).try_into().unwrap();
        cur = match s(&st["side"]) {
            "L" => node(&h, &cur),
            "R" => node(&cur, &h),
            other => panic!("side {other}"),
        };
    }
    cur
}
fn build_root(mut digests: Vec<Vec<u8>>) -> [u8; 32] {
    digests.sort();
    digests.dedup();
    let mut level: Vec<[u8; 32]> = digests.iter().map(|d| leaf(d)).collect();
    while level.len() > 1 {
        let mut next = Vec::new();
        for pair in level.chunks(2) {
            next.push(if pair.len() == 2 {
                node(&pair[0], &pair[1])
            } else {
                pair[0]
            });
        }
        level = next;
    }
    level[0]
}

#[test]
fn merkle_batch_0x02() {
    let v = suite();
    let m = &v["merkle_batch_0x02"];
    let mut t = Tally::new("merkle_batch_0x02");
    assert_eq!(s(&m["rule"]), "SL-LDGR-014");
    let root = hex(&m["merkle_root"]);
    // Frame decoding: 0x02 BATCH_ANCHOR committing the Merkle root.
    let frame = decode_slnk_frame(&hex(&m["opreturn_hex"])).unwrap();
    assert_eq!(frame.action(), 0x02);
    assert_eq!(frame.commitment().unwrap().to_vec(), root);
    assert_eq!(frame.loc_type(), Some(0x00));
    t.ok();
    // Ordering + construction (reference fold).
    let sorted: Vec<Vec<u8>> = arr(&m["sorted_digests"]).iter().map(hex).collect();
    let mut unsorted: Vec<Vec<u8>> = arr(&m["unsorted_input_digests"]).iter().map(hex).collect();
    unsorted.sort();
    assert_eq!(unsorted, sorted);
    t.ok();
    assert_eq!(
        build_root(arr(&m["unsorted_input_digests"]).iter().map(hex).collect()).to_vec(),
        root
    );
    t.ok();
    // Every proof folds to proof.root == op_return.commitment.
    for p in arr(&m["proofs"]) {
        assert_eq!(hex(&p["root"]), root);
        assert_eq!(fold_proof(p).to_vec(), frame.commitment().unwrap().to_vec());
        t.ok();
    }
    // Tampered proof must not verify.
    let neg = &m["negative_tampered_proof"];
    assert_eq!(hex(&neg["root"]), root);
    assert_ne!(fold_proof(neg).to_vec(), root);
    t.ok();
    assert_eq!(t.passed, 9);
}

#[test]
fn namecoin_consensus_retargets() {
    let v = suite();
    let r = &v["namecoin_consensus_retargets"];
    let mut t = Tally::new("namecoin_consensus_retargets");
    assert_eq!(s(&r["rule"]), "SL-ARTF-006");
    let main = NamecoinParams::main();
    for item in arr(&r["mainnet_archival"]) {
        let h = item["height"].as_u64().unwrap();
        assert!(header::is_retarget_height(h));
        assert_eq!(
            retarget_first_height(&main, h),
            item["ancestor_height"].as_u64().unwrap(),
            "H={h}"
        );
        let prev_bits = u32::from_str_radix(s(&item["prev_bits_hex"]), 16).unwrap();
        let expected = u32::from_str_radix(s(&item["expected_next_bits_hex"]), 16).unwrap();
        let got = calculate_next_bits(
            &main,
            prev_bits,
            item["prev_block_time"].as_u64().unwrap(),
            item["epoch_start_time"].as_u64().unwrap(),
        )
        .unwrap();
        assert_eq!(got, expected, "H={h}: got {got:08x}");
        // Regtest never retargets.
        assert_eq!(
            calculate_next_bits(&NamecoinParams::regtest(), prev_bits, 0, 0).unwrap(),
            prev_bits
        );
        t.ok();
    }
    assert_eq!(t.passed, 3);
}

/// The hard-coded action/locator table equals `registry/opreturn-actions.json`.
#[test]
fn registry_tables_match() {
    let r = load_json("registry/opreturn-actions.json");
    assert_eq!(s(&r["magic_hex"]), to_hex(&opreturn::SLNK_MAGIC));
    assert_eq!(
        r["max_relay_script_bytes"].as_u64().unwrap() as usize,
        opreturn::MAX_RELAY_SCRIPT_BYTES
    );
    let sib: Vec<Vec<u8>> = arr(&r["reserved_sibling_prefixes"])
        .iter()
        .map(|x| from_hex(s(&x["magic_hex"])).unwrap())
        .collect();
    assert_eq!(
        sib,
        opreturn::IGNORED_SIBLING_MAGICS
            .iter()
            .map(|m| m.to_vec())
            .collect::<Vec<_>>()
    );
    let locs = arr(&r["locator_types"]);
    assert_eq!(locs.len(), opreturn::LOCATOR_TYPES.len());
    for (l, (code, name, plen)) in locs.iter().zip(opreturn::LOCATOR_TYPES) {
        assert_eq!(parse_action(&l["code"]), code);
        assert_eq!(s(&l["name"]), name);
        assert_eq!(l["pointer_bytes"].as_u64().unwrap() as usize, plen);
    }
    let acts = arr(&r["actions"]);
    assert_eq!(acts.len(), opreturn::ACTIONS.len());
    for (a, info) in acts.iter().zip(opreturn::ACTIONS.iter()) {
        assert_eq!(parse_action(&a["code"]), info.code);
        assert_eq!(s(&a["name"]), info.name);
        let allowed: Vec<u8> = arr(&a["allowed_locators"])
            .iter()
            .map(parse_action)
            .collect();
        assert_eq!(allowed, info.allowed_locators.to_vec(), "{}", info.name);
    }
    assert_eq!(s(&r["critical_forward_only_reserved_range"]), "0x15..0x1f");
    assert_eq!(s(&r["advisory_ignorable_range"]), "0x20..0x2f");
}
