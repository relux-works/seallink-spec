//! Cross-check: every signed envelope embedded in the Phase-B runner suites must verify at the
//! crypto layer whenever its case ADMITs (no false refusals from sl-crypto).
//!
//! Context-free crypto only: authoritative-policy binding, presence from enrolled entries, and
//! every non-crypto rule belong to the callers, so REFUSE cases are only reported, not asserted.

mod common;

use common::*;
use serde_json::Value;
use sl_crypto::hash::guardian_approval_digest;
use sl_crypto::{verify_signature_set, PolicyKind, SetOpts};

struct Env<'a> {
    payload: &'a Value,
    sigset: &'a Value,
    approval: Option<(u32, &'a str)>,
}

fn collect<'a>(v: &'a Value, out: &mut Vec<Env<'a>>) {
    match v {
        Value::Object(m) => {
            if let (Some(p), Some(s)) = (m.get("payload"), m.get("signatures")) {
                if p.get("type").and_then(Value::as_str).is_some() && s.get("policy").is_some() && s.get("sigs").is_some() {
                    out.push(Env { payload: p, sigset: s, approval: None });
                }
            }
            if let (Some(p), Some(Value::Array(ga))) = (m.get("payload"), m.get("guardian_approvals")) {
                if p.get("type").and_then(Value::as_str).is_some() {
                    for a in ga {
                        if let (Some(slot), Some(name), Some(s)) =
                            (a.get("slot").and_then(Value::as_u64), a.get("guardian_name").and_then(Value::as_str), a.get("signatures"))
                        {
                            if s.get("policy").is_some() && s.get("sigs").is_some() {
                                out.push(Env { payload: p, sigset: s, approval: Some((slot as u32, name)) });
                            }
                        }
                    }
                }
            }
            for x in m.values() {
                collect(x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
        _ => {}
    }
}

fn shape_ok(s: &Value) -> bool {
    // Only feed structurally typed sets (schema-level garbage is sl-wire's business).
    let p = &s["policy"];
    p["m"].as_u64().is_some()
        && p["pks"].as_array().is_some_and(|a| a.iter().all(Value::is_string))
        && s["sigs"].as_array().is_some_and(|a| a.iter().all(|e| e["pk"].is_string() && e["sig"].is_string()))
}

fn run_suite(file: &str) -> (usize, usize, Vec<String>, usize, usize) {
    let v = load_vectors(file);
    let cases = v["cases"].as_array().unwrap();
    let (mut admit_envs, mut admit_fail) = (0, 0);
    let mut failures = Vec::new();
    let (mut refuse_cases, mut refuse_hit) = (0, 0);
    for c in cases {
        let inputs = &c["inputs"];
        let mut envs = Vec::new();
        collect(inputs, &mut envs);
        let module = c["module"].as_str().unwrap_or("core");
        let fido2_enabled = module == "webauthn-fido2"
            || inputs["enabled_modules"].as_array().is_some_and(|a| a.iter().any(|m| m == "webauthn-fido2"));
        let allowed: Vec<String> =
            inputs["allowed_fido2_origins"].as_array().map_or(vec![], |a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect());
        let verdict = c["expected_verdict"].as_str().unwrap_or("");
        let want = c["expected_refusal"].as_str();
        let mut codes = Vec::new();
        for e in &envs {
            if !shape_ok(e.sigset) {
                continue;
            }
            let set = sigset_from_json(e.sigset);
            let (_, digest) = payload_hashes(&serde_json::json!({ "payload": e.payload }));
            let digest = match e.approval {
                Some((slot, name)) => guardian_approval_digest(&digest, slot, name),
                None => digest,
            };
            let t = e.payload["type"].as_str().unwrap();
            let kind = if e.approval.is_some() { PolicyKind::Threshold } else { PolicyKind::for_envelope_type(t) };
            let payload_rp_id = match t {
                "seallink-auth-challenge/1" | "seallink-auth-upgrade/1" => e.payload["rp_id"].as_str().map(str::to_owned),
                _ => None,
            };
            let opts = SetOpts { kind, fido2_enabled, allowed_origins: allowed.clone(), payload_rp_id, ..Default::default() };
            let r = verify_signature_set(&set, &digest, &opts);
            codes.push(r.as_ref().err().copied());
            if verdict == "ADMIT" {
                admit_envs += 1;
                if let Err(e) = r {
                    admit_fail += 1;
                    failures.push(format!("{} [{}] {:?}", c["id"].as_str().unwrap_or("?"), t, e));
                }
            }
        }
        if matches!(want, Some("WIRE_SIGNATURE" | "WIRE_KEY" | "ACTION_UNSUPPORTED")) {
            refuse_cases += 1;
            if codes.iter().any(|x| x.map(|c| c.as_str()) == want) {
                refuse_hit += 1;
            } else if std::env::var("SLCRYPTO_VERBOSE").is_ok() {
                println!("    not reproduced: {} want {:?} got {:?}", c["id"].as_str().unwrap_or("?"), want, codes);
            }
        }
    }
    (admit_envs, admit_fail, failures, refuse_cases, refuse_hit)
}

#[test]
fn phase_b_signed_envelopes_never_falsely_refused() {
    let mut total_fail = 0;
    for file in ["security-conformance.json", "refusal-coverage-matrix.json", "trace-01-mail-offline-revoke.json"] {
        if !repo_root().join("vectors").join(file).exists() {
            continue;
        }
        let v = load_vectors(file);
        if v.get("cases").is_none() {
            continue;
        }
        let (n, f, fails, rc, rh) = run_suite(file);
        println!("[sl-crypto] {file}: ADMIT-case envelopes verified {}/{}; crypto-attributable WIRE_* refusals reproduced in {rh}/{rc} cases", n - f, n);
        for x in &fails {
            println!("    ADMIT-case envelope refused: {x}");
        }
        total_fail += f;
    }
    assert_eq!(total_fail, 0);
}
