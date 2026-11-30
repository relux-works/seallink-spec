//! Cross-check against the Phase B corpus: inside every `ADMIT` case of
//! `vectors/security-conformance.json`, every embedded proof object must be self-consistent and
//! every log checkpoint (outside admitted fraud proofs) must satisfy the empty-root invariants. This is not a runner, just a sanity
//! sweep over real fixtures that the downstream crates will feed into sl-merkle.

mod common;

use common::{h, load_vectors};
use sl_core::Value;
use sl_merkle::log::batch_empty_root;
use sl_merkle::proof::fold_steps;
use sl_merkle::rfc9162::empty_root;
use sl_merkle::smt::SmtProof;
use sl_merkle::MerkleProof;

#[derive(Default)]
struct Counts {
    merkle: usize,
    smt: usize,
    empty_batch: usize,
    genesis_ckpt: usize,
    failures: Vec<String>,
}

fn walk(v: &Value, case: &str, ckpt_invariants: bool, c: &mut Counts) {
    match v {
        Value::Object(m) => {
            if m.contains_key("bitmap_hex")
                && m.contains_key("siblings")
                && m.contains_key("key_str")
            {
                c.smt += 1;
                match SmtProof::from_json(v).and_then(|p| p.verify()) {
                    Ok(()) => {}
                    Err(e) => c.failures.push(format!("{case}: smt {e}")),
                }
            }
            if m.contains_key("leaf_digest") && m.contains_key("steps") && m.contains_key("root") {
                c.merkle += 1;
                match MerkleProof::from_json(v) {
                    Ok(p) if fold_steps(&p.leaf_digest, &p.steps) == p.root => {}
                    other => c.failures.push(format!("{case}: merkle proof {other:?}")),
                }
            }
            if ckpt_invariants && v["type"].as_str() == Some("seallink-log-checkpoint/1") {
                if v["batch_count"].as_u64() == Some(0) {
                    c.empty_batch += 1;
                    if h(&v["batch_root"]) != batch_empty_root() {
                        c.failures.push(format!("{case}: empty batch_root"));
                    }
                }
                if v["seq"].as_u64() == Some(1) {
                    c.genesis_ckpt += 1;
                    if h(&v["checkpoints_root"]) != empty_root() {
                        c.failures.push(format!("{case}: seq 1 checkpoints_root"));
                    }
                }
            }
            for (_, x) in m.iter() {
                walk(x, case, ckpt_invariants, c);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| walk(x, case, ckpt_invariants, c)),
        _ => {}
    }
}

#[test]
fn security_conformance_admit_proofs_are_consistent() {
    let doc = load_vectors("security-conformance.json");
    let mut c = Counts::default();
    let mut cases = 0;
    for case in doc["cases"].as_array().unwrap() {
        if case["expected_verdict"].as_str() != Some("ADMIT") {
            continue;
        }
        cases += 1;
        // An admitted `log_fraud` proof embeds a deliberately invalid checkpoint (that is the fraud),
        // so checkpoint invariants are only asserted for the other runners.
        let ckpt_invariants = case["runner"].as_str() != Some("log_fraud");
        walk(
            &case["inputs"],
            case["id"].as_str().unwrap_or("?"),
            ckpt_invariants,
            &mut c,
        );
    }
    println!(
        "[sl-merkle corpus] ADMIT cases {cases}: merkle/set proofs {}, smt proofs {}, empty batches {}, seq-1 checkpoints {}, failures {}",
        c.merkle,
        c.smt,
        c.empty_batch,
        c.genesis_ckpt,
        c.failures.len()
    );
    assert!(c.failures.is_empty(), "{:#?}", c.failures);
}
