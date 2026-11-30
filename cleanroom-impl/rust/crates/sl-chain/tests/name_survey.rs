//! Survey (ignored by default): live `resolve_name` over every name of every chain in cases that
//! expect an admit verdict, grouped by outcome. `cargo test -p sl-chain --test name_survey -- --ignored --nocapture`.

use sl_chain::*;
use sl_core::Value;
use std::collections::BTreeMap;

#[test]
#[ignore]
fn survey_live_resolution() {
    let doc = sl_core::load_vector("security-conformance").unwrap();
    let mut hist: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for c in doc.arr_of("cases") {
        if c.str_of("expected_verdict").is_none_or(|v| !v.starts_with("ADMIT")) {
            continue;
        }
        let i = c.get("inputs").unwrap();
        let Some(ch) = i.get("chain").filter(|c| c.is_object()) else { continue };
        let cfg = ChainConfig {
            pinned_network: i.str_of("pinned_network").or(ch.str_of("network")).unwrap_or("main").into(),
            pinned_genesis: i.str_of("pinned_genesis").or(ch.str_of("genesis")).unwrap_or(MAINNET_GENESIS).into(),
            ..Default::default()
        };
        let view = ChainView::from_value(ch);
        let names: Vec<String> = ch.get("names").and_then(Value::as_object).map(|m| m.keys().cloned().collect()).unwrap_or_default();
        for n in names {
            let opts = ResolveOptions { defer_rebind_frames: true, ..Default::default() };
            let key = match resolve_name(&view, &cfg, &n, &opts) {
                Ok(_) => "OK".to_string(),
                Err(r) => format!("{}", r.code),
            };
            hist.entry(key).or_default().push(format!("{} :: {} [{}]", c.str_of("id").unwrap(), n, c.str_of("runner").unwrap()));
        }
    }
    for (k, v) in &hist {
        println!("{k}: {}", v.len());
        if k != "OK" {
            for e in v.iter().take(25) {
                println!("    {e}");
            }
        }
    }
}
