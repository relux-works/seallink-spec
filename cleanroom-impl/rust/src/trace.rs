//! Stateful projection of profile trace inputs, with separate fixture and protocol checks.
mod agent;
pub use agent::agent_action;
mod journal;
mod mail;
mod scenario;
mod steps;
use crate::{ledger, wire, Check, Decision};
pub use journal::{bucket_for, commit_result, continuity, debit_for, reserve, Journal, Witness};
use serde_json::{json, Value};
use std::collections::BTreeMap;
pub use steps::{manifest_body, record as record_manifest};

fn str_at<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v[k].as_str().ok_or_else(|| format!("missing string {k}"))
}
fn digest(v: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(v)))
}
fn patch(state: &mut Value, next: &Value) {
    if let Some(map) = next.as_object() {
        if !state.is_object() {
            *state = json!({})
        }
        for (k, v) in map {
            if v.is_null() {
                state.as_object_mut().unwrap().remove(k);
            } else {
                patch(&mut state[k], v)
            }
        }
    } else {
        *state = next.clone()
    }
}

fn wrappers(o: &Value, path: &str) -> Result<(), String> {
    match o {
        Value::Object(m) if m.contains_key("canonical_jcs") => {
            let value = o
                .get("object")
                .ok_or_else(|| format!("{path}: missing object"))?;
            if wire::jcs(value) != str_at(o, "canonical_jcs")?.as_bytes() {
                return Err(format!("{path}: canonical bytes differ"));
            }
            if o["content_addr"] != digest(value)
                || o["object_id"] != digest(value.get("payload").unwrap_or(value))
            {
                return Err(format!("{path}: content/address or payload ID differs"));
            }
            if let Some(d) = o.get("signing_digest") {
                let p = value.get("payload").unwrap_or(value);
                if *d != wire::hex(&wire::h_tag(str_at(p, "type")?, &wire::jcs(p))) {
                    return Err(format!("{path}: typed digest differs"));
                }
            }
            Ok(())
        }
        Value::Object(m) => {
            for (k, v) in m {
                wrappers(v, &format!("{path}/{k}"))?;
            }
            Ok(())
        }
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                wrappers(v, &format!("{path}/{i}"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// A confirmed UTXO can only have one consumer in the same active-chain observation.
fn unique_confirmed_spends(chain: &Value) -> Result<(), String> {
    let mut spent = BTreeMap::new();
    for (id, tx) in chain["txs"].as_object().ok_or("missing txs")? {
        if tx.get("confirmed_height").is_none() {
            continue;
        }
        for input in tx["inputs"].as_array().into_iter().flatten() {
            let prev = (
                str_at(input, "prev_txid")?,
                input["prev_vout"].as_u64().ok_or("missing vout")?,
            );
            if let Some(other) = spent.insert(prev, id) {
                return Err(format!(
                    "confirmed transactions {other} and {id} both spend {}:{}",
                    prev.0, prev.1
                ));
            }
        }
    }
    Ok(())
}

pub fn suite(name: &str, doc: &Value) -> Vec<Check> {
    let run = (|| -> Result<(), String> {
        wrappers(doc, "")?;
        let chain = doc
            .get("initial_chain_state")
            .unwrap_or(&doc["chain_state"]);
        if name == "trace-03" {
            scenario::budget(doc)?;
        }
        unique_confirmed_spends(chain)?;
        ledger::active_chain(chain)?;
        match name {
            "trace-01" => mail::execute(doc),
            "trace-02" => scenario::succession(doc),
            "trace-03" => scenario::delegation(doc),
            "trace-04" => scenario::guardian(doc),
            _ => Err(format!(
                "{name}: remaining profile transitions require an independent verifier"
            )),
        }
    })();
    vec![match run {
        Ok(()) => Check::new(name, json!(true), json!(true)),
        Err(e) => Check::error(name, e),
    }]
}
pub fn run(runner: &str, i: &Value, modules: &[&str]) -> Option<Decision> {
    if runner == "multi_step_journal" {
        return Some(steps::execute(i, modules));
    }
    journal::accounting_runner(runner, i, modules).or_else(|| journal::journal_runner(runner, i))
}
