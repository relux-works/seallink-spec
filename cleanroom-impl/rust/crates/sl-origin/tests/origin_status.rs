//! Every `origin_status` case of `vectors/security-conformance.json` and
//! `vectors/refusal-coverage-matrix.json` (RUNNERS.md §4.4), driven directly through
//! `verify_origin_and_status` with the RUNNERS.md §2 defaults and the post-condition
//! assertions (`expect_active_name`, `expect_recovery_burned`, `expect_recovery_outcome`,
//! `expect_rebind_outcome`).

use sl_chain::{ChainConfig, ChainView, FencedJournal};
use sl_core::Value;
use sl_origin::{verify_origin_and_status, Capacity, OriginConfig, OriginOptions, OriginStatus};

fn config(inputs: &Value, module: &str) -> OriginConfig {
    let min_depth = inputs.u64_of("operator_min_depth").unwrap_or(1);
    let chain = ChainConfig {
        pinned_network: inputs.str_of("pinned_network").unwrap_or("main").to_string(),
        pinned_genesis: inputs.str_of("pinned_genesis").unwrap_or(sl_chain::MAINNET_GENESIS).to_string(),
        operator_min_depth: min_depth,
        max_history_steps: inputs.u64_of("max_history_steps").unwrap_or(4096),
        ..Default::default()
    };
    let mut cfg = OriginConfig::new(chain, inputs.arr_of("trusted_origin_issuer_pins").to_vec());
    cfg.required_depth = inputs.u64_of("required_depth").unwrap_or(min_depth.max(1));
    cfg.max_automaton_steps = inputs.u64_of("max_automaton_steps").unwrap_or(1024);
    if module != "core" {
        cfg.enabled_modules.insert(module.to_string());
    }
    cfg
}

fn post(inputs: &Value, st: &OriginStatus) -> Result<(), String> {
    if let Some(w) = inputs.str_of("expect_active_name") {
        if st.active_name() != w {
            return Err(format!("active name {} != {w}", st.active_name()));
        }
    }
    if let Some(w) = inputs.bool_of("expect_recovery_burned") {
        if st.recovery_burned != w {
            return Err(format!("recovery_burned {} != {w}", st.recovery_burned));
        }
    }
    if let Some(w) = inputs.str_of("expect_recovery_outcome") {
        if st.recovery_outcome.map(|o| o.as_str()) != Some(w) {
            return Err(format!("recovery_outcome {:?} != {w}", st.recovery_outcome));
        }
    }
    if let Some(w) = inputs.str_of("expect_rebind_outcome") {
        if st.rebind_outcome.map(|o| o.as_str()) != Some(w) {
            return Err(format!("rebind_outcome {:?} != {w}", st.rebind_outcome));
        }
    }
    Ok(())
}

fn run(case: &Value) -> (String, Option<String>) {
    let inputs = case.get("inputs").unwrap();
    let cfg = config(inputs, case.str_of("module").unwrap_or("core"));
    let view = ChainView::from_value(inputs.get("chain").unwrap_or(&Value::Null));
    let mut journal = inputs.get("journal").filter(|j| !j.is_null()).map(|j| FencedJournal::from_value(j).expect("journal"));
    let opts = OriginOptions {
        at_height: inputs.u64_of("at_height"),
        at_time: inputs.u64_of("at_time"),
        historical_existence_only: inputs.bool_of("historical_existence_only").unwrap_or(false),
        assert_binding_id: inputs.str_of("assert_binding_id").map(String::from),
        ..Default::default()
    };
    match verify_origin_and_status(&view, &cfg, inputs.get("origin_bundle").unwrap_or(&Value::Null), &opts, journal.as_mut()) {
        Ok(st) => match post(inputs, &st) {
            Ok(()) => (if st.capacity == Capacity::Ward { "ADMIT_WARD" } else { "ADMIT_AUTONOMOUS" }.to_string(), None),
            Err(e) => ("POSTCONDITION".into(), Some(e)),
        },
        Err(r) => ("REFUSE".into(), Some(r.code.to_string())),
    }
}

#[test]
fn origin_status_vectors() {
    let mut total = 0;
    let mut fails = Vec::new();
    for suite in ["security-conformance", "refusal-coverage-matrix"] {
        let doc = sl_core::load_vector(suite).expect("vector");
        for c in doc.arr_of("cases") {
            if c.str_of("runner") != Some("origin_status") {
                continue;
            }
            total += 1;
            let want_v = c.str_of("expected_verdict").unwrap_or("REFUSE");
            let want_r = c.str_of("expected_refusal").map(String::from);
            let (v, r) = run(c);
            if v != want_v || r != want_r {
                fails.push(format!("{}: want {want_v}/{want_r:?} got {v}/{r:?}", c.str_of("id").or_else(|| c.str_of("code")).unwrap_or("?")));
            }
        }
    }
    assert_eq!(total, 212, "origin_status case count");
    assert!(fails.is_empty(), "{} of {total} origin_status cases fail:\n{}", fails.len(), fails.join("\n"));
}
