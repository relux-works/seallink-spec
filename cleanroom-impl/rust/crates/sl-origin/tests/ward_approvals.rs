//! Calibration of the SL-ORIG-006 approvals pass against the ward-carrier vectors of the
//! `assent` runner (security suite + refusal matrix).
//!
//! The full assent verifier (contract coverage, freshness, party pins, anchoring) belongs to
//! `sl-contracts`; this test emulates only the ward path: wire pipeline on the assent, the
//! origin status of the ward at the contract anchor height (or tip), and
//! `verify_guardian_approvals`. Cases whose expected refusal comes from a contract-level check
//! are skipped.

use sl_chain::{ChainConfig, ChainView};
use sl_core::Value;
use sl_origin::{verify_guardian_approvals, verify_origin_and_status, ApprovalOptions, Capacity, EventClass, OriginConfig, OriginOptions};

/// Codes the ward path itself produces.
const WARD_CODES: &[&str] = &["GUARDIAN_INACTIVE", "GUARDIAN_QUORUM_UNMET", "WARD_AUTONOMOUS_FORBIDDEN", "ORIGIN_UNVERIFIED", "WIRE_SIGNATURE", "CRED_ISSUER_CLOSED"];

fn config(inputs: &Value) -> OriginConfig {
    let mut chain = ChainConfig::default();
    if let Some(d) = inputs.u64_of("operator_min_depth") {
        chain.operator_min_depth = d;
    }
    let mut cfg = OriginConfig::new(chain, inputs.arr_of("trusted_origin_issuer_pins").to_vec());
    cfg.required_depth = inputs.u64_of("operator_min_depth").unwrap_or(1).max(1);
    cfg
}

fn run_assent(inputs: &Value) -> Result<(), String> {
    let cfg = config(inputs);
    let view = ChainView::from_value(inputs.get("chain").unwrap_or(&Value::Null));
    let assent = inputs.get("assent").ok_or("no assent")?;
    let mut o = sl_wire::WireOptions::default();
    o.expected_type = Some("seallink-assent/1".into());
    sl_wire::verify_wire_value(assent, &o).map_err(|e| e.code.to_string())?;
    let bundle = match inputs.get("origin_bundle") {
        Some(b) if !b.is_null() => b,
        _ => return Err("ORIGIN_UNVERIFIED".into()),
    };
    let anchor = inputs.u64_of("anchor_height");
    let opts = OriginOptions { at_height: anchor, ..Default::default() };
    let st = verify_origin_and_status(&view, &cfg, bundle, &opts, None).map_err(|r| r.code.to_string())?;
    // Contract-level emulation: the ward party's `ward_origin_id` must be the verified origin.
    let party_name = sl_core::payload_of(assent).str_of("party_name");
    let contract = sl_core::payload_of(inputs.get("contract").unwrap_or(&Value::Null));
    for party in contract.arr_of("parties") {
        let pname = party.get("name_pin").and_then(|n| n.str_of("name"));
        if let (Some(w), true) = (party.str_of("ward_origin_id"), pname.is_some() && pname == party_name) {
            if w != st.origin_id {
                return Err("ORIGIN_UNVERIFIED".into());
            }
        }
    }
    if st.capacity != Capacity::Ward {
        return Ok(());
    }
    let aopts = ApprovalOptions { derived_class: Some(EventClass::ContractAssent), anchor_height: anchor, eval_time: inputs.u64_of("anchor_time"), ..Default::default() };
    let mut journal = match inputs.get("journal") {
        Some(j) if !j.is_null() => Some(sl_journal::FencedJournal::from_value(j).map_err(|r| r.code.to_string())?),
        _ => None,
    };
    verify_guardian_approvals(&view, &cfg, &st, assent, &aopts, journal.as_mut()).map(|_| ()).map_err(|r| format!("{}: {}", r.code, r.detail))
}

#[test]
fn assent_ward_path_matches_vectors() {
    let mut fails = Vec::new();
    let mut checked = 0;
    for suite in ["security-conformance", "refusal-coverage-matrix"] {
        let doc = sl_core::load_vector(suite).expect("vector");
        for c in doc.arr_of("cases") {
            if c.str_of("runner") != Some("assent") || !c.get("inputs").is_some_and(|i| i.get("assent").is_some_and(|a| a.has("guardian_approvals"))) {
                continue;
            }
            let id = c.str_of("id").or_else(|| c.str_of("code")).unwrap_or("?").to_string();
            let want = c.str_of("expected_refusal").map(String::from);
            if let Some(w) = &want {
                if !WARD_CODES.contains(&w.as_str()) {
                    continue;
                }
            }
            checked += 1;
            let got = run_assent(c.get("inputs").unwrap());
            let ok = match (&want, &got) {
                (None, Ok(())) => true,
                (Some(w), Err(g)) => g.split(':').next() == Some(w.as_str()),
                _ => false,
            };
            if !ok {
                fails.push(format!("{id}: want {want:?} got {got:?}"));
            }
        }
    }
    assert!(checked > 30, "too few ward assent cases checked: {checked}");
    assert!(fails.is_empty(), "{} of {checked} ward assent cases mismatch:\n{}", fails.len(), fails.join("\n"));
}
