//! Runs every `tier2_name_history` case of `vectors/security-conformance.json` through
//! [`sl_tier2::verify_tier2_name_history_page`] (RUNNERS.md §2 defaults, §2.1 modules, §4.5
//! inputs and post-conditions) and checks the expected `(verdict, refusal)`. With
//! `SL_TIER2_TRACE=1` every outcome and its diagnostic is printed.

use sl_core::Value;
use sl_ledger::ScriptPolicy;
use sl_tier2::{verify_tier2_name_history_page, Tier2Config, Tier2PageResult, TrustedHeaderCheckpoint, MAINNET_GENESIS};

fn modules(c: &Value) -> std::collections::BTreeSet<String> {
    let inputs = &c["inputs"];
    if let Some(Value::Array(a)) = inputs.get("enabled_modules") {
        return a.iter().filter_map(|m| m.as_str().map(String::from)).collect();
    }
    let mut s = std::collections::BTreeSet::new();
    s.insert("core".to_string());
    let m = c.str_of("module").unwrap_or("core");
    if m != "core" {
        s.insert(m.to_string());
    }
    s
}

fn config(c: &Value) -> Tier2Config {
    let i = &c["inputs"];
    Tier2Config {
        pinned_network: i.str_of("pinned_network").unwrap_or("main").to_string(),
        pinned_genesis: i.str_of("pinned_genesis").unwrap_or(MAINNET_GENESIS).to_string(),
        enabled_modules: modules(c),
        trusted_checkpoint: i.get("trusted_checkpoint").cloned(),
        minimum_chainwork: i.get("minimum_chainwork").and_then(Value::as_u128).unwrap_or(0),
        current_time: i.get("current_time").and_then(Value::as_u64),
        allow_unresolved_voluntary_rebind: i.bool_of("allow_unresolved_voluntary_rebind").unwrap_or(false),
    }
}

fn post(i: &Value, r: &Tier2PageResult) -> Result<(), String> {
    if let Some(w) = i.get("expect_owner_authored") {
        let w: Vec<bool> = w.as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect();
        if w != r.owner_authored {
            return Err(format!("owner_authored {:?} != {w:?}", r.owner_authored));
        }
    }
    if let Some(w) = i.get("expect_next_cursor_owner_policy") {
        let w = ScriptPolicy::from_json(w).unwrap();
        if r.next_cursor_owner_policy.as_ref() != Some(&w) {
            return Err(format!("next_cursor_owner_policy {:?}", r.next_cursor_owner_policy));
        }
    }
    if let Some(w) = i.get("expect_next_header_checkpoint") {
        if r.next_header_checkpoint != TrustedHeaderCheckpoint::from_json(w).unwrap() {
            return Err(format!("next_header_checkpoint {:?}", r.next_header_checkpoint));
        }
    }
    if let Some(w) = i.get("expect_final_owner_policy_is_none") {
        if r.final_owner_policy.is_none() != w.as_bool().unwrap() {
            return Err(format!("final_owner_policy {:?}", r.final_owner_policy));
        }
    }
    Ok(())
}

#[test]
fn tier2_name_history_security_cases() {
    let doc = sl_core::load_vector("security-conformance").expect("load vectors");
    let trace = std::env::var("SL_TIER2_TRACE").is_ok();
    let mut n = 0;
    let mut bad = Vec::new();
    for c in doc.arr_of("cases").iter().filter(|c| c.str_of("runner") == Some("tier2_name_history")) {
        n += 1;
        let id = c.str_of("id").unwrap();
        let i = &c["inputs"];
        let got = match verify_tier2_name_history_page(&i["page"], &i["expected_owner_policy"], &config(c)) {
            Ok(r) => match post(i, &r) {
                Ok(()) => ("ADMIT".to_string(), None, format!("tip {}", r.verified_tip_height)),
                Err(e) => ("POSTCONDITION".to_string(), None, e),
            },
            Err(e) => ("REFUSE".to_string(), Some(e.code.to_string()), e.detail),
        };
        let want = (c.str_of("expected_verdict").unwrap().to_string(), c.str_of("expected_refusal").map(String::from));
        if trace {
            println!("{id}: {} {:?} | {}", got.0, got.1, got.2);
        }
        if (got.0.clone(), got.1.clone()) != want {
            bad.push(format!("{id}: want {want:?}, got {} {:?} ({})", got.0, got.1, got.2));
        }
    }
    assert_eq!(n, 78, "tier2_name_history case count");
    assert!(bad.is_empty(), "{} failing:\n{}", bad.len(), bad.join("\n"));
}
