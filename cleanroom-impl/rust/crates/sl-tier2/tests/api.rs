//! API-level tests: multi-page chaining, wire-gate policy passes, `0x13` surfacing, name-value
//! disjointness and checkpoint comparison (fixtures taken from `vectors/security-conformance.json`).

use sl_core::{codes, Value};
use sl_tier2::namevalue::single_key_policy_hash;
use sl_tier2::{
    check_role_owner_disjointness, parse_name_value, verify_tier2_name_history, verify_tier2_name_history_page, Tier2Config,
    TrustedHeaderCheckpoint,
};

fn case(id: &str) -> Value {
    let doc = sl_core::load_vector("security-conformance").unwrap();
    doc.arr_of("cases").iter().find(|c| c.str_of("id") == Some(id)).unwrap_or_else(|| panic!("{id}")).clone()
}

fn regtest() -> Tier2Config {
    Tier2Config::new("regtest")
}

fn set(v: &mut Value, key: &str, x: Value) {
    v.as_object_mut().unwrap().insert(key, x);
}

#[test]
fn history_carries_cursor_policy_and_headers_across_a_cold_rotation() {
    let p1 = case("d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit");
    let p2 = case("d13-blk8-tier2-p2wsh-cold-rotation-page2-cursor-admit");
    let pages = vec![p1["inputs"]["page"].clone(), p2["inputs"]["page"].clone()];
    let r = verify_tier2_name_history(&pages, &p1["inputs"]["expected_owner_policy"], &regtest()).unwrap();
    assert_eq!(r.owner_authored, vec![false, true]);
    assert_eq!(r.verified_tip_height, 750011);
    assert!(r.current_verified_value().unwrap().get("link").is_some());
    assert!(r.pages[0].current_verified_value().is_none());
    let want = sl_ledger::ScriptPolicy::from_json(&p2["inputs"]["expected_owner_policy"]).unwrap();
    assert_eq!(r.final_owner_policy, Some(want));
    // Cumulative work counts both headers once.
    let w = sl_ledger::header::block_work(0x207fffff);
    assert_eq!(r.cumulative_chainwork, w.saturating_add(&w));

    // A page 2 that does not resume at the previous next_cursor is refused.
    let mut bad = pages.clone();
    set(&mut bad[1], "cursor_vout", Value::from(1u64));
    let e = verify_tier2_name_history(&bad, &p1["inputs"]["expected_owner_policy"], &regtest()).unwrap_err();
    assert_eq!(e.code, codes::TICKET_PROOF_INVALID);

    // A terminal page in the middle (or a non-terminal last page) is refused.
    let e = verify_tier2_name_history(&pages[..1], &p1["inputs"]["expected_owner_policy"], &regtest()).unwrap_err();
    assert_eq!(e.code, codes::TICKET_PROOF_INVALID);

    // Minimum chain work is checked against the cumulative work.
    let mut cfg = regtest();
    cfg.minimum_chainwork = 2 * (w.low_u64() as u128);
    assert!(verify_tier2_name_history(&pages, &p1["inputs"]["expected_owner_policy"], &cfg).is_ok());
    cfg.minimum_chainwork += 1;
    assert!(verify_tier2_name_history(&pages, &p1["inputs"]["expected_owner_policy"], &cfg).is_err());
}

#[test]
fn page_result_fields_on_cold_rotation() {
    let c = case("d13-blk8-tier2-p2wsh-cold-rotation-page1-admit");
    let r = verify_tier2_name_history_page(&c["inputs"]["page"], &c["inputs"]["expected_owner_policy"], &regtest()).unwrap();
    assert_eq!(r.updates.len(), 2);
    assert!(r.updates[0].transfer && !r.updates[0].owner_authored);
    assert!(!r.updates[1].transfer && r.updates[1].owner_authored);
    assert_eq!(r.updates[1].signing_policy.kind(), "multisig");
    assert_eq!(r.next_cursor.as_ref().unwrap().height, 750011);
    assert_eq!(r.final_owner_policy, None);
    assert_eq!(r.last_name_op_height, Some(750011));
    assert_eq!(r.expires_at_height, Some(750011 + 30));
}

#[test]
fn wire_gate_policy_passes() {
    let c = case("d12-b4-tier2-cursor-pagination-admit");
    let eop = c["inputs"]["expected_owner_policy"].clone();
    // Branch next_cursor.owner_policy: schema-valid OwnerScriptPolicy, refused at Step 9b.6.
    let mut page = c["inputs"]["page"].clone();
    let branch = sl_core::parse_json(
        br#"{"kind":"branch","template":"both_of_2","keys":{"a":"03b84841db00e4939dda6577b150c5cbb6f69f5fbe21380b395a0dbdd4475b25bc","b":"03e138c063c92d33e081d139d9fdfbc92ed2c6302ce9b9ea6583f07caa1cf47ab9"}}"#,
    )
    .unwrap();
    set(page.get_mut("next_cursor").unwrap(), "owner_policy", branch);
    let e = verify_tier2_name_history_page(&page, &eop, &regtest()).unwrap_err();
    assert_eq!(e.code, codes::CHAIN_SCRIPT_UNSUPPORTED, "{e}");
    // Off-curve key (x = 5 has no square root of x^3 + 7) in cursor_owner_policy: WIRE_KEY first.
    let mut page = c["inputs"]["page"].clone();
    let off = sl_core::parse_json(br#"{"kind":"key","pk":"020000000000000000000000000000000000000000000000000000000000000005"}"#).unwrap();
    set(&mut page, "cursor_owner_policy", off);
    let e = verify_tier2_name_history_page(&page, &eop, &regtest()).unwrap_err();
    assert_eq!(e.code, codes::WIRE_KEY, "{e}");
    // Unknown member: Step 8.
    let mut page = c["inputs"]["page"].clone();
    set(&mut page, "extra", Value::from(1u64));
    assert_eq!(verify_tier2_name_history_page(&page, &eop, &regtest()).unwrap_err().code, codes::WIRE_MEMBER);
    // Unregistered network on the page.
    let mut cfg = regtest();
    cfg.pinned_network = "nmc:main".into();
    assert_eq!(verify_tier2_name_history_page(&c["inputs"]["page"], &eop, &cfg).unwrap_err().code, codes::CHAIN_MISMATCH);
}

#[test]
fn voluntary_rebind_surfaces_when_allowed() {
    let c = case("d13-blk8-tier2-0x13-surfaced-refuse-incomplete");
    let mut cfg = regtest();
    let e = verify_tier2_name_history_page(&c["inputs"]["page"], &c["inputs"]["expected_owner_policy"], &cfg).unwrap_err();
    assert_eq!(e.code, codes::ORIGIN_STATUS_INCOMPLETE);
    cfg.allow_unresolved_voluntary_rebind = true;
    let r = verify_tier2_name_history_page(&c["inputs"]["page"], &c["inputs"]["expected_owner_policy"], &cfg).unwrap();
    assert_eq!(r.voluntary_rebinds, vec![750010]);
}

#[test]
fn compromise_break_is_recorded() {
    let c = case("d12-mut-tier2-0x0b-hc-eq-uh-admit");
    let r = verify_tier2_name_history_page(&c["inputs"]["page"], &c["inputs"]["expected_owner_policy"], &regtest()).unwrap();
    assert_eq!(r.compromise_breaks, vec![(750010, 750010)]);
}

#[test]
fn name_value_rules() {
    let owner = sl_ledger::ScriptPolicy::from_json(
        &sl_core::parse_json(br#"{"kind":"key","pk":"03d33acdaef9704de08d968c08354725b56256a8e0df91c39cf783a1c9f05c82d0"}"#).unwrap(),
    )
    .unwrap();
    let ox = "d33acdaef9704de08d968c08354725b56256a8e0df91c39cf783a1c9f05c82d0";
    let k2 = "dc14d72113bc3a0eb0df931f174aa6f32894864dc91f4f871b6e05d5f98aa59b";
    let ok = parse_name_value(format!(r#"{{"link":{{"notary":"{k2}"}}}}"#).as_bytes()).unwrap();
    assert!(check_role_owner_disjointness(&ok, &owner).is_ok());
    for bad in [
        format!(r#"{{"link":{{"notary":"{ox}"}}}}"#),
        format!(r#"{{"link":{{"cred":"{k2}","notary":"{k2}"}}}}"#),
        format!(r#"{{"link":{{"grant":{{"p":"{}"}}}}}}"#, single_key_policy_hash(ox)),
        format!(r#"{{"link":{{"cred":{{"p":"{}"}},"notary":"{k2}"}}}}"#, single_key_policy_hash(k2)),
        format!(r#"{{"nostr":"{ox}"}}"#),
    ] {
        let v = parse_name_value(bad.as_bytes()).unwrap();
        assert_eq!(check_role_owner_disjointness(&v, &owner).unwrap_err().code, codes::NAME_VALUE_INVALID, "{bad}");
    }
    assert_eq!(parse_name_value(br#"{"Link":1}"#).unwrap_err().code, codes::WIRE_DUPLICATE);
    assert_eq!(parse_name_value(br#"{"a":1,"a":2}"#).unwrap_err().code, codes::WIRE_DUPLICATE);
    assert_eq!(parse_name_value(b"").unwrap_err().code, codes::NAME_VALUE_INVALID);
    let big = format!(r#"{{"x":"{}"}}"#, "a".repeat(520));
    assert_eq!(parse_name_value(big.as_bytes()).unwrap_err().code, codes::NAME_VALUE_INVALID);
    assert!(parse_name_value(br#"{"m":{"h":"00","s":1}}"#).is_err());
}

#[test]
fn checkpoint_claims() {
    let cp = TrustedHeaderCheckpoint {
        height: 10,
        block_hash: [7; 32],
        nbits: 0x207fffff,
        epoch_start_time: 5,
        recent_11_times: Some(vec![1, 2, 3]),
    };
    let rt = TrustedHeaderCheckpoint::from_json(&cp.to_json()).unwrap();
    assert_eq!(rt, cp);
    let mut claim = cp.clone();
    claim.recent_11_times = None;
    assert!(cp.matches_claim(&claim));
    claim.recent_11_times = Some(vec![2, 3]);
    assert!(cp.matches_claim(&claim));
    claim.recent_11_times = Some(vec![1, 3]);
    assert!(!cp.matches_claim(&claim));
    claim.recent_11_times = Some(vec![0, 1, 2, 3]);
    assert!(!cp.matches_claim(&claim));
    claim.recent_11_times = None;
    claim.epoch_start_time = 6;
    assert!(!cp.matches_claim(&claim));
    assert!(TrustedHeaderCheckpoint::from_json(&sl_core::parse_json(br#"{"height":1}"#).unwrap()).is_err());
}
