//! Crate-level regression over the `log_checkpoint` and `log_fraud` cases of
//! `vectors/security-conformance.json` (the full RUNNERS.md contract, including post-conditions,
//! lives in `sl-conform`'s `logs` runners; this test drives the verifiers directly with the §2
//! defaults and the per-case depth / budget overrides).

use sl_chain::{ChainView, FencedJournal};
use sl_core::Value;
use sl_logs::{verify_log_checkpoint, verify_log_fraud, Budget, CheckpointRequest, LogsConfig};

fn cfg_of(inputs: &Value) -> LogsConfig {
    let mut c = LogsConfig::default();
    if let Some(d) = inputs.u64_of("operator_min_depth") {
        c.chain.operator_min_depth = d;
    }
    c.required_depth = inputs.u64_of("required_depth").unwrap_or(c.chain.operator_min_depth.max(1));
    if let Some(m) = inputs.u64_of("max_total_0x14_steps") {
        c.max_total_0x14_steps = m;
    }
    c
}

fn expected(case: &Value) -> Option<String> {
    match case.str_of("expected_verdict") {
        Some("ADMIT") => None,
        _ => case.str_of("expected_refusal").map(String::from),
    }
}

fn got<T>(r: Result<T, sl_journal::Refusal>) -> Option<String> {
    r.err().map(|e| e.code.to_string())
}

#[test]
fn log_checkpoint_and_fraud_vectors() {
    let doc = sl_core::load_vector("security-conformance").expect("security-conformance.json");
    let (mut n, mut bad) = (0, Vec::new());
    for case in doc.arr_of("cases") {
        let runner = case.str_of("runner").unwrap_or_default();
        if runner != "log_checkpoint" && runner != "log_fraud" {
            continue;
        }
        let inp = case.get("inputs").expect("inputs");
        let cfg = cfg_of(inp);
        let view = ChainView::from_value(inp.get("chain").unwrap_or(&Value::Null));
        let mut journal = inp.get("journal").map(|j| FencedJournal::from_value(j).expect("journal"));
        let mut budget = Budget::new(cfg.max_total_0x14_steps);
        let outcome = if runner == "log_checkpoint" {
            let mut chain: Vec<Value> = inp.arr_of("predecessor_chain").to_vec();
            if chain.is_empty() {
                if let Some(p) = inp.get("predecessor_terminal_checkpoint") {
                    chain.push(p.clone());
                }
            }
            let req = CheckpointRequest {
                genesis_seal: inp.get("genesis_seal"),
                prev_checkpoint: inp.get("prev_checkpoint"),
                prev_checkpoint_txid: inp.str_of("prev_checkpoint_txid"),
                predecessor_chain: &chain,
                ..CheckpointRequest::head(inp.get("checkpoint").expect("checkpoint"), inp.str_of("checkpoint_txid").expect("txid"))
            };
            got(verify_log_checkpoint(&view, &cfg, &req, journal.as_mut(), &mut budget))
        } else {
            if inp.has("post_fraud_ticket") {
                continue; // post-fraud Gatekeeper outcome: covered by sl-conform
            }
            got(verify_log_fraud(&view, &cfg, inp.get("fraud").expect("fraud"), journal.as_mut(), &mut budget))
        };
        n += 1;
        if outcome != expected(case) {
            bad.push(format!("{}: expected {:?}, got {:?}", case.str_of("id").unwrap_or_default(), expected(case), outcome));
        }
    }
    assert!(n > 100, "too few cases ({n})");
    assert!(bad.is_empty(), "{} failures:\n{}", bad.len(), bad.join("\n"));
}
