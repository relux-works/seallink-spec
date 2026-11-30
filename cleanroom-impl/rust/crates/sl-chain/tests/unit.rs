//! Focused unit tests of the sl-chain building blocks.

use sl_chain::*;
use sl_core::{parse_json, Value};

fn j(s: &str) -> Value {
    parse_json(s.as_bytes()).unwrap()
}

#[test]
fn name_value_grammar() {
    let k = "ff3dd5d92d9831dff3c35adc0cfb440815c951e995f8452a8e7b07f8697e2137";
    let v = NameValue::parse(format!(r#"{{"link":{{"grant":"{k}"}},"m":{{"h":"{k}","s":1}}}}"#).as_bytes()).unwrap();
    assert_eq!(v.role("grant"), Some(&RolePin::Key(k.into())));
    assert_eq!(v.manifest.as_ref().unwrap().s, 1);
    assert_eq!(NameValue::parse(br#"{"Link":{}}"#).unwrap_err().code, "WIRE_DUPLICATE");
    assert_eq!(NameValue::parse("{\"lin\u{212a}\":1}".as_bytes()).unwrap_err().code, "WIRE_DUPLICATE");
    assert_eq!(NameValue::parse("{\"no\u{17f}tr\":1}".as_bytes()).unwrap_err().code, "WIRE_DUPLICATE");
    assert_eq!(NameValue::parse(br#"{"link":{},"link":{}}"#).unwrap_err().code, "WIRE_DUPLICATE");
    assert_eq!(NameValue::parse(br#"{"b":1, "a":2}"#).unwrap_err().code, "NAME_VALUE_INVALID");
    assert_eq!(NameValue::parse(br#"{"link":{"grant":42}}"#).unwrap_err().code, "NAME_VALUE_INVALID");
    assert!(NameValue::parse(br#"{"custom":"x"}"#).is_ok());
    assert!(NameValue::parse(b"").unwrap().roles.is_empty());
    assert!(is_reserved_alias("M") && !is_reserved_alias("m") && !is_reserved_alias("mm"));
}

#[test]
fn role_pins_and_disjointness() {
    let k = "ff3dd5d92d9831dff3c35adc0cfb440815c951e995f8452a8e7b07f8697e2137";
    let p1 = single_key_policy(k);
    // 64-hex <-> {"p": H(1-of-1)} repacking is the same canonical policy.
    assert_eq!(RolePin::Key(k.into()).policy_hash(), RolePin::PolicyHash(policy_sha256(&p1)).policy_hash());
    assert_eq!(RolePin::PolicyHash(policy_sha256(&p1)).resolve(Some(&p1)).unwrap(), p1);
    assert_eq!(RolePin::PolicyHash("00".repeat(32)).resolve(Some(&p1)).unwrap_err().code, "WIRE_SIGNATURE");
    assert_eq!(RolePin::PolicyHash("00".repeat(32)).resolve(None).unwrap_err().code, "WIRE_SIGNATURE");
    let dup = NameValue::parse(format!(r#"{{"link":{{"cred":"{k}","grant":"{k}"}}}}"#).as_bytes()).unwrap();
    assert_eq!(check_disjointness(&dup, None, &DisclosedKeys::default()).unwrap_err().code, "NAME_VALUE_INVALID");
    let h = policy_sha256(&p1);
    let dormant = NameValue::parse(format!(r#"{{"link":{{"grant":{{"p":"{h}"}},"release":"{k}"}}}}"#).as_bytes()).unwrap();
    assert_eq!(check_disjointness(&dormant, None, &DisclosedKeys::default()).unwrap_err().code, "NAME_VALUE_INVALID");
    let ok = NameValue::parse(format!(r#"{{"link":{{"grant":"{k}"}}}}"#).as_bytes()).unwrap();
    let disclosed = DisclosedKeys { entry_keys: vec![k.into()], ..Default::default() };
    assert_eq!(check_disjointness(&ok, None, &disclosed).unwrap_err().code, "NAME_VALUE_INVALID");
    assert!(check_disjointness(&ok, None, &DisclosedKeys::default()).is_ok());
}

fn chain(extra: &str) -> Value {
    let t = "ad031c77e07c66cd82e962346a38bfc8d2f5c6236c6cb02fee9bde180e19d823";
    j(&format!(
        r#"{{"network":"main","genesis":"{MAINNET_GENESIS}","tip_height":100,"tip_hash":"{t}","tip_header_time":1000,"tip_first_sight":1000,
        "now":1010,"clock_watermark":1000,"best_header_height":100,"in_ibd":false,"txindex":true,"node_reachable":true,
        "observation_bracket":{{"consistent":true,"start":{{"hash":"{t}","height":100}},"end":{{"hash":"{t}","height":100}}}},
        "comparison_peers":[{{"id":"p","healthy":true,"height":100,"hash_at_tip":"{t}"}}],"blocks":{{}},"txs":{{}},"names":{{}}{extra}}}"#
    ))
}

#[test]
fn observation_order_and_bounds() {
    let cfg = ChainConfig::default();
    assert!(check_chain_observation(&ChainView::from_value(&chain("")), &cfg, 1).is_ok());
    assert_eq!(check_chain_observation(&ChainView::from_value(&Value::Null), &cfg, 1).unwrap_err().code, "CHAIN_OBSERVATION_VOID");
    let regtest = ChainConfig { pinned_network: "regtest".into(), ..Default::default() };
    assert_eq!(check_chain_observation(&ChainView::from_value(&chain("")), &regtest, 1).unwrap_err().code, "CHAIN_MISMATCH");
    let unreg = ChainConfig { pinned_network: "nmc:main".into(), ..Default::default() };
    assert_eq!(check_chain_observation(&ChainView::from_value(&chain("")), &unreg, 1).unwrap_err().code, "CHAIN_MISMATCH");
    assert_eq!(check_rebracket(&ChainView::from_value(&chain("")), &cfg, 1).unwrap_err().code, "CHAIN_OBSERVATION_VOID");
    let t = "ad031c77e07c66cd82e962346a38bfc8d2f5c6236c6cb02fee9bde180e19d823";
    let rb = chain(&format!(r#","rebracket_tip":{{"hash":"{t}","height":100,"now":1005}}"#));
    assert_eq!(check_rebracket(&ChainView::from_value(&rb), &cfg, 1).unwrap_err().code, "CHAIN_CLOCK_ERROR");
    let rb = chain(&format!(r#","rebracket_tip":{{"hash":"{t}","height":100,"now":4601}}"#));
    assert_eq!(check_rebracket(&ChainView::from_value(&rb), &cfg, 1).unwrap_err().code, "CHAIN_TIP_STALE");
    assert!(check_rebracket(&ChainView::from_value(&rb), &cfg, 2).is_ok());
    assert_eq!(max_tip_age_secs(7), 3600);
}

#[test]
fn seal_states() {
    let cfg = ChainConfig::default();
    let pk = "02f857dbf060e81ef6ca066744cd9d4bd51346f76e1d14bbf708e09e98857c1caf";
    let pol = j(&format!(r#"{{"kind":"key","pk":"{pk}"}}"#));
    let spk = sl_core::to_hex(&sl_ledger::ScriptPolicy::from_json(&pol).unwrap().script_pubkey());
    let txid = "d3c9e4b8a05a0f26508b8c31d665af50ccaf7848a0f9855792dfcab4486a4a24";
    let seal = j(&format!(r#"{{"txid":"{txid}","vout":0,"script_policy":{pol}}}"#, pol = pol.to_jcs_string()));
    let unspent = chain("").to_jcs_string().replace(r#""txs":{}"#, &format!(r#""txs":{{"{txid}":{{"confirmed_height":98,"outputs":{{"0":{{"script_pubkey_hex":"{spk}"}}}}}}}}"#));
    let v = ChainView::from_value(&j(&unspent));
    assert_eq!(evaluate_seal(&v, &cfg, &seal, 3).unwrap().into_result().unwrap(), (98, 3));
    assert_eq!(evaluate_seal(&v, &cfg, &seal, 4).unwrap().into_result().unwrap_err().code, "SEAL_UNAVAILABLE");
    let spent = unspent.replace(&format!(r#""script_pubkey_hex":"{spk}""#), &format!(r#""script_pubkey_hex":"{spk}","spent_by_txid":"{}""#, "11".repeat(32)));
    let v = ChainView::from_value(&j(&spent));
    assert!(matches!(evaluate_seal(&v, &cfg, &seal, 50).unwrap(), SealState::Revoked(_)));
    let mut jr = FencedJournal::new([9; 32]);
    assert_eq!(evaluate_seal_journaled(&v, &cfg, &seal, 1, &mut jr).unwrap_err().code, "SEAL_SPENT");
    assert_eq!(jr.writes(), 1);
    assert!(jr.state().seal_closure(txid, 0).is_some());
    let v2 = ChainView::from_value(&j(&unspent));
    assert_eq!(evaluate_seal_journaled(&v2, &cfg, &seal, 1, &mut jr).unwrap_err().code, "SEAL_SPENT", "a closed seal never reopens");
    let absent = unspent.replace(&format!(r#""script_pubkey_hex":"{spk}""#), &format!(r#""script_pubkey_hex":"{spk}","absent_from_utxo":true"#));
    assert!(matches!(evaluate_seal(&ChainView::from_value(&j(&absent)), &cfg, &seal, 1).unwrap(), SealState::Revoked(_)));
}

#[test]
fn recency_and_depth() {
    let cfg = ChainConfig { operator_min_depth: 3, ..Default::default() };
    let v = ChainView::from_value(&chain("").to_jcs_string().replace(r#""blocks":{}"#, &format!(r#""blocks":{{"{}":90}}"#, "ab".repeat(32))).parse::<String>().map(|s| j(&s)).unwrap());
    assert_eq!(check_recency(&v, &"ab".repeat(32), 91, 432).unwrap(), 90);
    assert_eq!(check_recency(&v, &"ab".repeat(32), 90, 432).unwrap_err().code, "CHAIN_RECENCY_INVALID");
    assert_eq!(check_recency(&v, &"ab".repeat(32), 523, 432).unwrap_err().code, "CHAIN_RECENCY_INVALID");
    assert_eq!(check_recency(&v, &"cd".repeat(32), 91, 432).unwrap_err().code, "CHAIN_RECENCY_INVALID");
    assert_eq!(check_depth(&cfg, 2, 1).unwrap_err().code, "CHAIN_DEPTH_INSUFFICIENT");
    assert!(check_depth(&cfg, 3, 1).is_ok());
}
