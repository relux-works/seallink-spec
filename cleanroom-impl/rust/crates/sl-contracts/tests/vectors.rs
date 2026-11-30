//! Crate-local replay of the `assent`, `contract_assents`, `termination` and `verdict` cases of
//! `vectors/security-conformance.json` and `vectors/refusal-coverage-matrix.json`
//! (RUNNERS.md §4.4), independent of the `sl-conform` harness. The authoritative 100% gate is
//! `slconform`; this test reports per-runner counts and fails on any mismatch except the cases
//! listed in [`AWAITING_SL_ORIGIN`] (fixes requested from `sl-origin`, see SPEC-GAPS-notes.md).

use sl_chain::{ChainConfig, ChainView, FencedJournal};
use sl_contracts::*;
use sl_core::Value;
use sl_origin::OriginConfig;
use sl_wire::WireOptions;
use std::collections::BTreeSet;

const RUNNERS: &[&str] = &["assent", "contract_assents", "termination", "verdict"];

/// CONT-G16: SL-ORIG-006 Pass 1 distinct-registration rule (owned by `sl-origin`).
const AWAITING_SL_ORIGIN: &[&str] = &["branch-ward-duplicate-guardian-registration"];

fn modules(inputs: &Value, module: &str) -> BTreeSet<String> {
    if let Some(Value::Array(a)) = inputs.get("enabled_modules") {
        return a.iter().filter_map(|m| m.as_str().map(String::from)).collect();
    }
    let mut s: BTreeSet<String> = std::iter::once("core".to_string()).collect();
    if module != "core" && !module.is_empty() {
        s.insert(module.to_string());
    }
    s
}

fn configs(inputs: &Value, module: &str) -> (OriginConfig, WireOptions) {
    let mut chain = ChainConfig::default();
    if let Some(n) = inputs.str_of("pinned_network") {
        chain.pinned_network = n.into();
    }
    if let Some(g) = inputs.str_of("pinned_genesis") {
        chain.pinned_genesis = g.into();
    }
    if let Some(d) = inputs.u64_of("operator_min_depth") {
        chain.operator_min_depth = d;
    }
    let mods = modules(inputs, module);
    let o = OriginConfig {
        required_depth: inputs.u64_of("required_depth").unwrap_or(chain.operator_min_depth.max(1)),
        trusted_origin_issuer_pins: inputs.arr_of("trusted_origin_issuer_pins").to_vec(),
        max_automaton_steps: inputs.u64_of("max_automaton_steps").unwrap_or(1024),
        enabled_modules: mods.clone(),
        allowed_fido2_origins: inputs.arr_of("allowed_fido2_origins").iter().filter_map(|v| v.as_str().map(String::from)).collect(),
        chain,
    };
    let w = WireOptions { enabled_modules: mods, allowed_fido2_origins: o.allowed_fido2_origins.clone(), ..WireOptions::default() };
    (o, w)
}

fn run(runner: &str, inputs: &Value, module: &str) -> Result<(), String> {
    let (ocfg, wire) = configs(inputs, module);
    let view = ChainView::from_value(inputs.get("chain").unwrap_or(&Value::Null));
    let ctx = Ctx::new(&view, &ocfg, &wire);
    let mut journal = match inputs.get("journal") {
        None | Some(Value::Null) => None,
        Some(j) => Some(FencedJournal::from_value(j).map_err(|r| r.code.to_string())?),
    };
    let s = |k: &str| inputs.str_of(k);
    let nn = |k: &str| inputs.get(k).filter(|v| !v.is_null());
    let r = match runner {
        "assent" => {
            let bundles = OriginBundles::single(inputs.get("origin_bundle"));
            let opts = AssentOptions {
                anchor_height: inputs.u64_of("anchor_height"),
                anchor_time: inputs.u64_of("anchor_time"),
                binding: AssentBinding { contract_anchor_txid: s("contract_anchor_txid"), assent_anchor_txid: s("assent_anchor_txid"), assent_batch_proof: nn("assent_batch_proof") },
            };
            verify_assent(&ctx, &inputs["contract"], &inputs["assent"], &bundles, &opts, journal.as_mut()).map(|_| ())
        }
        "contract_assents" => {
            let bundles = OriginBundles::from_inputs(inputs.get("origin_bundle"), inputs.get("origin_bundles_by_oid"), inputs.get("origin_bundles"));
            let assents = inputs.arr_of("assents");
            let opts = CoverageOptions {
                anchor_height: inputs.u64_of("anchor_height"),
                anchor_time: inputs.u64_of("anchor_time"),
                contract_anchor_txid: s("contract_anchor_txid"),
                assent_anchors: AssentAnchors::from_value(inputs.get("assent_anchors"), assents),
            };
            verify_contract_assents(&ctx, &inputs["contract"], assents, &bundles, &opts, journal.as_mut()).map(|_| ())
        }
        "termination" => {
            let bundles = OriginBundles::from_inputs(inputs.get("origin_bundle"), inputs.get("origin_bundles_by_oid"), None);
            verify_termination(&ctx, &inputs["contract"], &inputs["termination"], s("spend_txid"), &bundles, journal.as_mut()).map(|_| ())
        }
        "verdict" => verify_verdict(&ctx, &inputs["contract"], &inputs["verdict"], nn("prev_verdict"), s("anchor_txid")).map(|_| ()),
        _ => unreachable!(),
    };
    r.map_err(|e| format!("{}|{}", e.code, e.detail))
}

#[test]
fn contract_runner_vectors() {
    let mut regressions = Vec::new();
    for suite in ["security-conformance", "refusal-coverage-matrix"] {
        let doc = sl_core::load_vector(suite).expect("vector suite");
        for r in RUNNERS {
            let (mut pass, mut total) = (0, 0);
            for c in doc.arr_of("cases").iter().filter(|c| c.str_of("runner") == Some(r)) {
                total += 1;
                let id = c.str_of("id").or_else(|| c.str_of("code")).unwrap_or("?");
                let (want_v, want_r) = match suite {
                    "refusal-coverage-matrix" => ("REFUSE", c.str_of("expected_refusal")),
                    _ => (c.str_of("expected_verdict").unwrap_or("?"), c.str_of("expected_refusal")),
                };
                let got = run(r, &c["inputs"], c.str_of("module").unwrap_or("core"));
                let ok = match (&got, want_v) {
                    (Ok(()), "ADMIT") => true,
                    (Err(e), "REFUSE") => Some(e.split('|').next().unwrap()) == want_r,
                    _ => false,
                };
                if ok {
                    pass += 1;
                } else {
                    let line = format!("{suite} {r} {id}: want {want_v}/{want_r:?} got {got:?}");
                    eprintln!("FAIL {line}");
                    if !AWAITING_SL_ORIGIN.contains(&id) {
                        regressions.push(line);
                    }
                }
            }
            eprintln!("{suite} {r}: {pass}/{total}");
        }
    }
    assert!(regressions.is_empty(), "failures:\n{}", regressions.join("\n"));
}
