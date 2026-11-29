//! §4.5 credential / notary / release / `0x14` log runners (`credential`, `notary_act`,
//! `release`, `log_checkpoint`, `log_fraud`).
//!
//! `expect_*` input keys are post-conditions on the journal: a violated post-condition is a
//! harness failure, never a refusal code.

use super::names_r::journal_of;
use super::{inputs, RunnerFn};
use crate::credentials::{self, CredentialArgs, NotaryArgs, ReleaseArgs};
use crate::journal::Journal;
use crate::json::Value;
use crate::logs::{self, CheckpointArgs};
use crate::registry::Registry;
use crate::verifier::{Code, Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("credential", credential);
    m.insert("notary_act", notary_act);
    m.insert("release", release);
    m.insert("log_checkpoint", log_checkpoint);
    m.insert("log_fraud", log_fraud);
}

fn s<'a>(inp: &'a Value, k: &str) -> Option<&'a str> {
    inp.opt(k).and_then(|v| v.as_str())
}

fn u(inp: &Value, k: &str) -> Option<u64> {
    inp.opt(k).and_then(|v| v.as_u64())
}

/// Seeded journal with the continuity precedence applied before any verification.
fn open_journal(cfg: &VCfg, inp: &Value) -> Result<Option<Journal>, Code> {
    let j = journal_of(cfg, inp)?;
    if let Some(j) = &j {
        j.check_continuity()?;
    }
    Ok(j)
}

fn credential(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let chain_v = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        let mut journal = open_journal(&cfg, inp)?;
        let args = CredentialArgs {
            anchor_txid: s(inp, "anchor_txid"),
            supported_kinds: inp.opt("supported_kinds"),
            origin_bundle: inp.opt("origin_bundle"),
            issuer_origin_bundle: inp.opt("issuer_origin_bundle"),
            withdrawal_doc: inp.opt("withdrawal_doc"),
            log_ctx: inp.opt("log_ctx"),
            expected_log_id: s(inp, "expected_log_id"),
            heartbeat_max_blocks: u(inp, "heartbeat_max_blocks"),
            required_depth: u(inp, "required_depth"),
        };
        credentials::verify_credential(&cfg, chain_v, inp.get("credential").unwrap_or(&Value::Null), &args, journal.as_mut())?;
        Ok(())
    })();
    Outcome::from_result(r)
}

fn notary_act(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let chain_v = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        let mut journal = open_journal(&cfg, inp)?;
        // Security cases carry the act under `notary`, Matrix cases under `notary_act`.
        let act = inp.opt("notary").or(inp.opt("notary_act")).unwrap_or(&Value::Null);
        let args = NotaryArgs {
            anchor_txid: s(inp, "anchor_txid"),
            origin_bundle: inp.opt("origin_bundle"),
            withdrawal_doc: inp.opt("withdrawal_doc"),
            log_ctx: inp.opt("log_ctx"),
            expected_log_id: s(inp, "expected_log_id"),
            heartbeat_max_blocks: u(inp, "heartbeat_max_blocks"),
            required_depth: u(inp, "required_depth"),
            expected_notary_name: s(inp, "expected_notary_name"),
            allowed_notaries: inp.opt("allowed_notaries"),
            expected_child_binding: inp.opt("expected_child_binding"),
            contract_obj: inp.opt("contract_obj"),
        };
        credentials::verify_notary_act(&cfg, chain_v, act, &args, journal.as_mut())?;
        Ok(())
    })();
    Outcome::from_result(r)
}

fn release_args<'a>(inp: &'a Value, log_ctx: Option<&'a Value>) -> ReleaseArgs<'a> {
    ReleaseArgs {
        anchor_txid: s(inp, "anchor_txid"),
        origin_bundle: inp.opt("origin_bundle"),
        log_ctx,
        expected_log_id: s(inp, "expected_log_id"),
        heartbeat_max_blocks: u(inp, "heartbeat_max_blocks"),
        required_depth: u(inp, "required_depth"),
    }
}

fn release(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let chain_v = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        let mut journal = open_journal(&cfg, inp)?;
        let args = release_args(inp, inp.opt("log_ctx"));
        credentials::verify_release(&cfg, chain_v, inp.get("release").unwrap_or(&Value::Null), &args, journal.as_mut())?;
        Ok(())
    })();
    Outcome::from_result(r)
}

fn log_checkpoint(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let mut journal: Option<Journal> = None;
    let cp = inp.get("checkpoint").unwrap_or(&Value::Null);
    // `predecessor_terminal_checkpoint` is the O(1) single-hop form of `predecessor_chain`
    let pred_chain: Option<Value> = match (inp.opt("predecessor_terminal_checkpoint"), inp.opt("predecessor_chain")) {
        (Some(ptc), rest) => {
            let mut v = vec![ptc.clone()];
            if let Some(Value::Arr(a)) = rest {
                v.extend(a.iter().cloned());
            }
            Some(Value::Arr(v))
        }
        (None, Some(pc)) => Some(pc.clone()),
        (None, None) => None,
    };
    let r = (|| -> Result<(), Code> {
        let chain_v = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        journal = open_journal(&cfg, inp)?;
        let args = CheckpointArgs {
            is_head: inp.opt("is_head").and_then(|v| v.as_bool()).unwrap_or(true),
            genesis_seal: inp.opt("genesis_seal"),
            prev_checkpoint: inp.opt("prev_checkpoint"),
            prev_checkpoint_txid: s(inp, "prev_checkpoint_txid"),
            predecessor_chain: pred_chain.as_ref(),
            required_depth: u(inp, "required_depth"),
        };
        logs::verify_log_checkpoint(&cfg, chain_v, cp, s(inp, "checkpoint_txid").unwrap_or(""), &args, journal.as_mut())?;
        Ok(())
    })();
    let out = Outcome::from_result(r);
    let log_id = cp.path_str("payload.log_id").unwrap_or("");
    if let Some(n) = u(inp, "expect_journal_writes") {
        if journal.as_ref().map(|j| j.writes as u64) != Some(n) {
            return Outcome::harness("postcondition expect_journal_writes");
        }
    }
    if let Some(want) = inp.opt("expect_closure_written").and_then(|v| v.as_bool()) {
        let got = journal.as_ref().map(|j| j.closure_writes > 0 && j.log_closure(log_id).is_some()).unwrap_or(false);
        if got != want {
            return Outcome::harness("postcondition expect_closure_written");
        }
    }
    if let Some(txid) = s(inp, "expect_log_head_txid") {
        let got = journal.as_ref().and_then(|j| j.log_heads.get(log_id)).and_then(|h| h.str_at("checkpoint_txid"));
        if got != Some(txid) {
            return Outcome::harness("postcondition expect_log_head_txid");
        }
    }
    if inp.opt("replay_restart_check").and_then(|v| v.as_bool()) == Some(true) {
        // a restarted verifier reconstructs the identical log heads from the durable entries
        let j = match journal.as_ref() {
            Some(j) => j,
            None => return Outcome::harness("postcondition replay_restart_check: no journal"),
        };
        match Journal::replay(&cfg, &j.id, &j.entries, None, Some((j.witness_pos, j.witness_commitment)), true, true) {
            Ok(r) => {
                if r.log_heads != j.log_heads || r.pos != j.pos || r.commitment != j.commitment || r.closures.len() != j.closures.len() {
                    return Outcome::harness("postcondition replay_restart_check: state diverged");
                }
            }
            Err(_) => return Outcome::harness("postcondition replay_restart_check: replay refused"),
        }
    }
    out
}

fn log_fraud(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let mut journal: Option<Journal> = None;
    let mut chain_ok: Option<&Value> = None;
    let r = (|| -> Result<(), Code> {
        let chain_v = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        journal = open_journal(&cfg, inp)?;
        chain_ok = Some(chain_v);
        logs::verify_log_fraud(&cfg, chain_v, inp.get("fraud").unwrap_or(&Value::Null), journal.as_mut())
    })();
    if inp.opt("expect_zero_writes").and_then(|v| v.as_bool()) == Some(true) && journal.as_ref().map(|j| j.writes != 0).unwrap_or(false) {
        return Outcome::harness("postcondition expect_zero_writes");
    }
    if inp.opt("expect_zero_closures").and_then(|v| v.as_bool()) == Some(true)
        && journal.as_ref().map(|j| j.closure_writes != 0).unwrap_or(false)
    {
        return Outcome::harness("postcondition expect_zero_closures");
    }
    if r.is_ok() {
        // a proven fraud must have left the durable log closure behind
        if let (Some(j), Some(lid)) = (journal.as_ref(), inp.path_str("fraud.log_id")) {
            if j.log_closure(lid).is_none() {
                return Outcome::harness("postcondition: proven fraud without LOG_COMPROMISED closure");
            }
        }
        // a proven fraud must block every subsequent ticket relying on that log
        if let (Some(t), Some(chain_v)) = (inp.opt("post_fraud_ticket"), chain_ok) {
            let policy = inp.opt("post_fraud_policy").unwrap_or(&Value::Null);
            return Outcome::from_result(
                crate::artifact::verify_artifact_ticket(&cfg, chain_v, policy, t, journal.as_mut(), None, None).map(|_| ()),
            );
        }
        if let (Some(rel), Some(chain_v)) = (inp.opt("post_fraud_release"), chain_ok) {
            let args = release_args(inp, inp.opt("post_fraud_log_ctx"));
            return Outcome::from_result(credentials::verify_release(&cfg, chain_v, rel, &args, journal.as_mut()));
        }
    }
    Outcome::from_result(r)
}
