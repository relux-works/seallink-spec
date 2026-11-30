//! Primitive-level cross-checks against the `tier2_name_history` cases of
//! `vectors/security-conformance.json` and the `script_parse` / `opreturn_decode` cases of
//! `vectors/refusal-coverage-matrix.json`. The full page runner belongs to sl-tier2 / sl-conform;
//! here every ADMIT case must have valid headers (PoW / AuxPoW / MTP / nBits / linkage),
//! valid SegWit inclusion (checks 1–5) and valid BIP-143 ECDSA signatures, and the header- or
//! inclusion-level REFUSE cases must fail in exactly the expected primitive.

mod common;

use common::*;
use sl_ledger::hashes::{from_hex, hash_from_display_hex};
use sl_ledger::*;

fn tier2_cases() -> Vec<Value> {
    let v = load_json("vectors/security-conformance.json");
    arr(&v["cases"])
        .iter()
        .filter(|c| s(&c["runner"]) == "tier2_name_history")
        .cloned()
        .collect()
}

fn run_headers(c: &Value) -> Result<Option<HeaderChainState>, HeaderError> {
    let inp = &c["inputs"];
    let page = &inp["page"];
    let Some(params) = NamecoinParams::for_network(s(&page["network"])) else {
        return Ok(None);
    };
    let headers = arr(&page["headers"]);
    if headers.is_empty() {
        return Ok(None);
    }
    let current_time = inp.get("current_time").and_then(Value::as_u64);
    let pinned = inp
        .get("pinned_genesis")
        .and_then(Value::as_str)
        .and_then(hash_from_display_hex);
    let tc = inp.get("trusted_checkpoint");
    let parse = |h: &Value| {
        let hdr = BlockHeader::from_hex(s(&h["header_hex"])).unwrap();
        let aux = h.get("auxpow").map(|a| AuxPow::from_json(a).unwrap());
        (h["height"].as_u64().unwrap(), hdr, aux)
    };
    let (h0, hdr0, aux0) = parse(&headers[0]);
    check_header_standalone(
        &params,
        h0,
        &hdr0,
        aux0.as_ref(),
        current_time,
        pinned.as_ref(),
    )?;
    let (epoch, recent) = match tc {
        Some(tc) => (
            tc["epoch_start_time"].as_u64().unwrap(),
            tc.get("recent_11_times")
                .map(|r| arr(r).iter().map(|x| x.as_u64().unwrap() as u32).collect())
                .unwrap_or_else(|| vec![hdr0.time]),
        ),
        None => (hdr0.time as u64, vec![hdr0.time]),
    };
    let mut st = HeaderChainState::seed(h0, &hdr0, epoch, recent);
    for h in &headers[1..] {
        let (hi, hdr, aux) = parse(h);
        if hi != st.height + 1 {
            return Err(HeaderError::NonContiguousHeight);
        }
        st.advance(&params, &hdr, aux.as_ref(), current_time)?;
    }
    Ok(Some(st))
}

fn verify_update_signatures(inc: &VerifiedInclusion) -> LedgerResult<Vec<u8>> {
    let inp = &inc.tx.inputs[inc.name_input_index];
    let prev_out = &inc.prevout_tx.outputs[inc.spent_vout as usize];
    let trailing = trailing_script_pubkey(&prev_out.script_pubkey)?;
    let code = bip143_script_code(&trailing, &inp.witness)?;
    let w = &inp.witness;
    if policy::is_p2wpkh(&trailing) {
        assert_eq!(w.len(), 2);
        Ok(vec![verify_witness_signature(
            &inc.tx,
            inc.name_input_index,
            &code,
            prev_out.value,
            &w[1],
            &w[0],
        )?])
    } else {
        let pol = ScriptPolicy::from_multisig_witness_script(w.last().unwrap())
            .expect("multisig witnessScript");
        let ScriptPolicy::Multisig { pks, .. } = &pol else {
            unreachable!()
        };
        let keys: Vec<Vec<u8>> = pks.iter().map(|k| k.0.to_vec()).collect();
        assert!(w[0].is_empty(), "NULLDUMMY");
        verify_checkmultisig(
            &inc.tx,
            inc.name_input_index,
            &code,
            prev_out.value,
            &keys,
            &w[1..w.len() - 1],
        )
    }
}

#[test]
fn tier2_admit_cases_have_valid_primitives() {
    let mut t = Tally::new("security-conformance tier2 ADMIT primitive checks");
    let admits: Vec<Value> = tier2_cases()
        .into_iter()
        .filter(|c| s(&c["expected_verdict"]) == "ADMIT")
        .collect();
    for c in &admits {
        let id = s(&c["id"]);
        let st = run_headers(c).unwrap_or_else(|e| panic!("{id}: headers {e:?}"));
        if let (Some(st), Some(min)) = (
            &st,
            c["inputs"].get("minimum_chainwork").and_then(Value::as_u64),
        ) {
            assert!(st.chainwork >= U256::from_u64(min), "{id}: chainwork");
        }
        if let Some(nhc) = c["inputs"].get("expect_next_header_checkpoint") {
            let st = st.as_ref().unwrap();
            assert_eq!(st.block_hash_hex(), s(&nhc["block_hash"]), "{id}");
            assert_eq!(st.height, nhc["height"].as_u64().unwrap(), "{id}");
            assert_eq!(format!("{:08x}", st.bits), s(&nhc["nbits_hex"]), "{id}");
            assert_eq!(
                st.epoch_start_time,
                nhc["epoch_start_time"].as_u64().unwrap(),
                "{id}"
            );
            if let Some(r) = nhc.get("recent_11_times") {
                let want: Vec<u32> = arr(r).iter().map(|x| x.as_u64().unwrap() as u32).collect();
                assert_eq!(st.recent_times, want, "{id}");
            }
        }
        for u in arr(&c["inputs"]["page"]["updates"]) {
            let p = SegWitProofData::from_json(u).unwrap();
            let inc = verify_segwit_inclusion(&p).unwrap_or_else(|e| panic!("{id}: inclusion {e}"));
            let ht =
                verify_update_signatures(&inc).unwrap_or_else(|e| panic!("{id}: signature {e}"));
            assert!(!ht.is_empty());
            // The spent / created name outputs parse under the strict grammars.
            let prev = &inc.prevout_tx.outputs[inc.spent_vout as usize].script_pubkey;
            assert!(
                matches!(classify_output(prev).unwrap(), OutputClass::Name(_)),
                "{id}"
            );
            assert!(
                inc.tx
                    .outputs
                    .iter()
                    .any(|o| matches!(classify_output(&o.script_pubkey), Ok(OutputClass::Name(_)))),
                "{id}"
            );
        }
        t.ok();
    }
    assert_eq!(t.passed, admits.len());
}

#[test]
fn tier2_header_refusals_fail_in_expected_primitive() {
    use HeaderError::*;
    type Pred = fn(&HeaderError) -> bool;
    let table: &[(&str, Pred)] = &[
        ("d11-tier2-retarget-2016-bad-bits-refuse", |e| {
            matches!(e, BadDifficulty { .. })
        }),
        ("d11-mut-tier2-auxpow-invalid-refuse", |e| {
            matches!(e, Auxpow(_))
        }),
        ("d11-mut-tier2-non-auxpow-bad-pow-refuse", |e| {
            matches!(e, InsufficientPow)
        }),
        ("d11-mut-tier2-header-prevhash-mismatch-refuse", |e| {
            matches!(e, PrevHashMismatch)
        }),
        ("d12-b3-non-contiguous-headers-refuse", |e| {
            matches!(e, NonContiguousHeight)
        }),
        ("d12-b3-non-retarget-nbits-drift-refuse", |e| {
            matches!(e, BadDifficulty { .. })
        }),
        (
            "d12-b3-auxpow-parent-bip9-bit8-admit",
            |e| matches!(e, Auxpow(m) if m == "ParentIsAuxpow"),
        ),
        (
            "d12-b3-auxpow-parent-chain-id-1-refuse",
            |e| matches!(e, Auxpow(m) if m == "ParentHasOurChainId"),
        ),
        ("d12-b3-non-auxpow-missing-chain-id-refuse", |e| {
            matches!(e, BadChainId)
        }),
        ("d13-blk8-tier2-header-mtp11-violation-refuse", |e| {
            matches!(e, TimeTooOld)
        }),
        ("d13-blk8-tier2-header-future-2h-plus1-refuse", |e| {
            matches!(e, TimeTooNew)
        }),
        ("d13-blk8-cauxpow-empty-vin-refuse", |e| {
            matches!(e, Auxpow(_))
        }),
        ("d14-b08-tier2-height0-wrong-pinned-genesis-refuse", |e| {
            matches!(e, GenesisMismatch)
        }),
        (
            "d14-b08-tier2-tc-recent-11-times-mtp11-enforced-on-header1",
            |e| matches!(e, TimeTooOld),
        ),
    ];
    let cases = tier2_cases();
    let mut t = Tally::new("security-conformance tier2 header REFUSE primitive checks");
    for (id, pred) in table {
        let c = cases
            .iter()
            .find(|c| s(&c["id"]) == *id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert_eq!(s(&c["expected_refusal"]), "TICKET_PROOF_INVALID", "{id}");
        let e = run_headers(c).expect_err(id);
        assert!(pred(&e), "{id}: {e:?}");
        assert_eq!(e.to_ledger_error().code, codes::TICKET_PROOF_INVALID);
        t.ok();
    }
    // Insufficient chainwork against the operator minimum.
    let c = cases
        .iter()
        .find(|c| s(&c["id"]) == "d16-b09-tier2-mainnet-height0-insufficient-work-refuse")
        .unwrap();
    let st = run_headers(c).unwrap().unwrap();
    assert!(st.chainwork < U256::from_u64(c["inputs"]["minimum_chainwork"].as_u64().unwrap()));
    t.ok();
}

#[test]
fn tier2_inclusion_refusals_fail_in_expected_primitive() {
    let cases = tier2_cases();
    let mut t = Tally::new("security-conformance tier2 inclusion REFUSE primitive checks");
    for (id, needle) in [
        ("d11-tier2-spv-bad-nversion-refuse", "0x7100"),
        ("d11-tier2-spv-depth-mismatch-refuse", ""),
        ("d12-b4-tier2-non-empty-script-sig-refuse", "scriptSig"),
    ] {
        let c = cases.iter().find(|c| s(&c["id"]) == id).unwrap();
        let errs: Vec<LedgerError> = arr(&c["inputs"]["page"]["updates"])
            .iter()
            .filter_map(|u| verify_segwit_inclusion(&SegWitProofData::from_json(u).unwrap()).err())
            .collect();
        assert_eq!(errs.len(), 1, "{id}");
        assert_eq!(errs[0].code, codes::TICKET_PROOF_INVALID, "{id}");
        assert!(errs[0].detail.contains(needle), "{id}: {}", errs[0].detail);
        t.ok();
    }
}

#[test]
fn tier2_signature_sighash_semantics() {
    // High-S and non-SIGHASH_ALL (0x81) signatures are consensus-valid: they verify, and the
    // sighash byte is reported for owner_authored bookkeeping.
    let cases = tier2_cases();
    let mut t = Tally::new("security-conformance tier2 sighash semantics");
    for (id, want) in [
        ("d11-tier2-spv-p2wpkh-low-s-admit", 0x01u8),
        ("d11-tier2-spv-p2wpkh-consensus-high-s-admit", 0x01),
        (
            "d11-tier2-spv-non-sighash-all-owner-authored-false-admit",
            0x81,
        ),
    ] {
        let c = cases.iter().find(|c| s(&c["id"]) == id).unwrap();
        let u = &arr(&c["inputs"]["page"]["updates"])[0];
        let inc = verify_segwit_inclusion(&SegWitProofData::from_json(u).unwrap()).unwrap();
        let ht = verify_update_signatures(&inc).unwrap();
        assert_eq!(ht, vec![want], "{id}");
        assert_eq!(
            witness::is_strict_der_sighash_all(&inc.tx.inputs[inc.name_input_index].witness[0]),
            want == 0x01,
            "{id}"
        );
        t.ok();
    }
    // Tampering with the signed amount breaks the BIP-143 signature.
    let c = cases
        .iter()
        .find(|c| s(&c["id"]) == "d11-tier2-spv-p2wpkh-low-s-admit")
        .unwrap();
    let u = &arr(&c["inputs"]["page"]["updates"])[0];
    let inc = verify_segwit_inclusion(&SegWitProofData::from_json(u).unwrap()).unwrap();
    let inp = &inc.tx.inputs[inc.name_input_index];
    let prev = &inc.prevout_tx.outputs[inc.spent_vout as usize];
    let code = bip143_script_code(
        &trailing_script_pubkey(&prev.script_pubkey).unwrap(),
        &inp.witness,
    )
    .unwrap();
    assert!(verify_witness_signature(
        &inc.tx,
        inc.name_input_index,
        &code,
        prev.value + 1,
        &inp.witness[1],
        &inp.witness[0]
    )
    .is_err());
    t.ok();
}

#[test]
fn matrix_script_parse_and_opreturn_decode() {
    let v = load_json("vectors/refusal-coverage-matrix.json");
    let cases = v
        .get("cases")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| arr(&v).clone());
    let mut t = Tally::new("refusal-coverage-matrix script_parse + opreturn_decode");
    for c in cases {
        let runner = s(&c["runner"]);
        let script = || from_hex(s(&c["inputs"]["script_hex"])).unwrap();
        let got = match runner {
            "script_parse" => parse_name_output(&script()).err(),
            "opreturn_decode" => decode_opreturn(&script()).err(),
            _ => continue,
        };
        assert_eq!(
            got.map(|e| e.code),
            Some(s(&c["expected_refusal"])),
            "{runner}"
        );
        t.ok();
    }
    assert_eq!(t.passed, 2);
}
