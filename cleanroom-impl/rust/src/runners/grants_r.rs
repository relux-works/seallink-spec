//! §4.6 grant / two-phase execution runners.

use super::{inputs, RunnerFn};
use crate::grants::{self, Admission, Commit, CommitReq, InvReq};
use crate::hash::{content_addr, hex, unhex, unhex32};
use crate::journal::Journal;
use crate::json::Value;
use crate::registry::Registry;
use crate::verifier::{Code, Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("invocation", invocation);
    m.insert("two_phase_commit", two_phase_commit);
    m.insert("commit_edge", commit_edge);
    m.insert("single_use_anti_dos", single_use_anti_dos);
    m.insert("sibling_rows_replay", sibling_rows_replay);
    m.insert("restart_recovery", restart_recovery);
    m.insert("multi_step_journal", multi_step_journal);
}

/// Journal seed + the optional external CAS witness / fault-injection inputs.
pub fn journal_from(cfg: &VCfg, inp: &Value) -> Result<Journal, Code> {
    let seed = inp.opt("journal").cloned().unwrap_or_else(|| {
        let mut v = Value::obj();
        v.set("journal_id", Value::s(inp.str_at("journal_id").unwrap_or("")));
        v
    });
    let mut j = Journal::from_seed(cfg, &seed)?;
    if let Some(w) = inp.opt("external_witness") {
        if let Some(id) = w.str_at("journal_id") {
            j.witness_id = id.to_string();
        }
        if let Some(p) = w.u64_at("pos") {
            j.witness_pos = p;
        }
        if let Some(cm) = w.str_at("commitment").and_then(unhex32) {
            j.witness_commitment = cm;
        }
        if let Some(t) = w.u64_at("active_write_token") {
            j.active_token = t;
        }
    }
    if let Some(t) = inp.opt("write_token").and_then(|x| x.as_u64()) {
        j.write_token = t;
    }
    if let Some(r) = inp.opt("write_race").and_then(|x| x.as_str()) {
        j.write_race = Some(r.to_string());
    }
    Ok(j)
}

pub fn inv_req<'a>(inp: &'a Value, invocation: &'a Value, bundle: &'a Value, exec: &'a Value) -> InvReq<'a> {
    InvReq {
        invocation,
        bundle,
        exec,
        actual_message_meta: inp.opt("actual_message_meta"),
        raw_message: inp.opt("raw_message_hex").and_then(|x| x.as_str()).and_then(unhex),
        use_txid: inp.opt("use_txid").and_then(|x| x.as_str()),
    }
}

pub fn outcome_of(r: Result<Admission, Code>) -> Outcome {
    match r {
        Ok(Admission::Uncertain) => Outcome::verdict("UNCERTAIN"),
        Ok(_) => Outcome::admit(),
        Err(c) => Outcome::refuse(c),
    }
}

fn invocation(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    static NULL: Value = Value::Null;
    let c = inp.get("chain").unwrap_or(&NULL);
    let mut j = match journal_from(&cfg, inp) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let req = inv_req(
        inp,
        inp.get("invocation").unwrap_or(&NULL),
        inp.get("bundle").unwrap_or(&NULL),
        inp.get("executor_cfg").unwrap_or(&NULL),
    );
    let r = grants::verify_invocation(&cfg, c, &mut j, &req, None);
    if inp.opt("expect_zero_writes").and_then(|x| x.as_bool()) == Some(true) && j.writes != 0 {
        return Outcome::harness("expect_zero_writes violated");
    }
    if inp.opt("expect_zero_closures").and_then(|x| x.as_bool()) == Some(true) && j.closure_writes != 0 {
        return Outcome::harness("expect_zero_closures violated");
    }
    outcome_of(r)
}

/// Serialize `entries` + receipt store and reconstruct a fresh journal against the external
/// CAS witness head (SPEC-06 §6 item 6).
pub fn restart(cfg: &VCfg, j: &Journal, drop_receipts: bool) -> Result<Journal, Code> {
    let mut store = Value::obj();
    if !drop_receipts {
        for (k, v) in &j.receipt_store {
            store.set(k, v.clone());
        }
    }
    let mut n = Journal::replay(cfg, &j.id, &j.entries, Some(&store), Some((j.witness_pos, j.witness_commitment)), true, true)?;
    n.network = j.network.clone();
    n.genesis = j.genesis.clone();
    Ok(n)
}

fn check_balances(j: &Journal, checks: Option<&Value>) -> Result<(), String> {
    for b in checks.and_then(|x| x.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) {
        let got = j.used(
            b.str_at("scope").unwrap_or(""),
            b.str_at("qkey").or(b.str_at("quota_key")).unwrap_or(""),
            b.str_at("bucket_id").unwrap_or(""),
        );
        let want = match b.get("expected").or(b.get("used")) {
            Some(Value::Int(i)) => *i as u128,
            Some(Value::Str(s)) => s.parse().unwrap_or(u128::MAX),
            _ => u128::MAX,
        };
        if got != want {
            return Err(format!("balance {:?} got {} want {}", b.str_at("scope"), got, want));
        }
    }
    Ok(())
}

fn want_matches(step: &Value, got: &Outcome) -> bool {
    let wv = step.str_at("want_verdict").unwrap_or("ADMIT");
    let wr = step.opt("want_refusal").and_then(|x| x.as_str());
    got.verdict == wv && got.refusal.as_deref() == wr
}

fn commit_outcome(r: &Result<Commit, Code>) -> Outcome {
    match r {
        Ok(_) => Outcome::admit(),
        Err(c) => Outcome::refuse(c),
    }
}

fn two_phase_commit(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    static NULL: Value = Value::Null;
    let c = inp.get("chain").unwrap_or(&NULL);
    let exec = inp.get("executor_cfg").unwrap_or(&NULL);
    let mut j = match journal_from(&cfg, inp) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let req = inv_req(inp, inp.get("invocation").unwrap_or(&NULL), inp.get("bundle").unwrap_or(&NULL), exec);
    // Phase 1
    match grants::verify_invocation(&cfg, c, &mut j, &req, None) {
        Ok(Admission::Reserved { .. }) => {}
        other => return outcome_of(other),
    }
    if inp.opt("retry_before_commit").and_then(|x| x.as_bool()) == Some(true) {
        let w = j.writes;
        let r = grants::verify_invocation(&cfg, c, &mut j, &req, None);
        if j.writes != w {
            return Outcome::harness("pre-commit retry wrote to the journal");
        }
        return outcome_of(r);
    }
    // Phase 2
    let Some(receipt) = inp.opt("receipt_env") else {
        return Outcome::harness("receipt_env missing");
    };
    let creq = CommitReq {
        receipt_env: receipt,
        exec,
        grant_id: None,
        actual_quota_usage: inp.opt("actual_quota_usage"),
    };
    if let Err(e) = grants::commit_result(&cfg, &mut j, &creq) {
        return Outcome::refuse(e);
    }
    // full serialization + witness-verified restart, then the idempotent retry
    let drop = inp.opt("drop_receipt_blob_on_restart").and_then(|x| x.as_bool()) == Some(true);
    let mut j2 = match restart(&cfg, &j, drop) {
        Ok(n) => n,
        Err(e) => return Outcome::refuse(e),
    };
    if j2.commitment != j.commitment || j2.pos != j.pos {
        return Outcome::harness("replayed journal head differs");
    }
    match grants::verify_invocation(&cfg, c, &mut j2, &req, None) {
        Ok(Admission::Cached(r)) => {
            if j2.writes != 0 {
                return Outcome::harness("post-restart retry wrote to the journal");
            }
            if let Some(want) = inp.opt("expect_cached_receipt_ca").and_then(|x| x.as_str()) {
                if hex(&content_addr(&r)) != want {
                    return Outcome::harness("cached receipt content_addr mismatch");
                }
            }
            Outcome::admit()
        }
        Ok(Admission::Reserved { .. }) => Outcome::harness("post-restart retry executed a second time"),
        other => outcome_of(other),
    }
}

fn settlement_order(j: &Journal) -> Vec<String> {
    j.entries
        .iter()
        .rev()
        .find(|e| e.str_at("kind") == Some("settlement"))
        .and_then(|e| e.path("body.settlements"))
        .and_then(|a| a.as_arr())
        .map(|a| {
            a.iter()
                .map(|l| {
                    format!(
                        "{}:{}:{}:{}",
                        l.str_at("account").unwrap_or(""),
                        l.u64_at("row_ordinal").map(|o| o.to_string()).unwrap_or_default(),
                        l.str_at("quota_kind").unwrap_or(""),
                        l.str_at("unit").unwrap_or("")
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn commit_edge(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    static NULL: Value = Value::Null;
    let c = inp.get("chain").unwrap_or(&NULL);
    let exec = inp.get("executor_cfg").unwrap_or(&NULL);
    let mut j = match journal_from(&cfg, inp) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let bundle = inp.get("bundle").unwrap_or(&NULL);
    let req = inp.opt("invocation").map(|inv| inv_req(inp, inv, bundle, exec));
    let flag = |k: &str| inp.opt(k).and_then(|x| x.as_bool()) == Some(true);
    // Phase 1
    if !flag("skip_phase1") {
        let Some(req) = &req else {
            return Outcome::harness("invocation missing");
        };
        match grants::verify_invocation(&cfg, c, &mut j, req, None) {
            Ok(Admission::Reserved { .. }) => {}
            other => return outcome_of(other),
        }
    }
    if flag("self_contained_restart") {
        j = match restart(&cfg, &j, false) {
            Ok(n) => n,
            Err(e) => return Outcome::refuse(e),
        };
    }
    // Phase 2
    let Some(receipt) = inp.opt("receipt_env") else {
        return Outcome::harness("receipt_env missing");
    };
    let override_gid = inp.opt("override_grant_id").and_then(|x| x.as_str());
    let commit = |j: &mut Journal, env: &Value, usage: Option<&Value>| {
        grants::commit_result(
            &cfg,
            j,
            &CommitReq {
                receipt_env: env,
                exec,
                grant_id: override_gid,
                actual_quota_usage: usage,
            },
        )
    };
    if let Err(e) = commit(&mut j, receipt, inp.opt("actual_quota_usage")) {
        return Outcome::refuse(e);
    }
    if let Some(n) = inp.opt("expect_total_entries").and_then(|x| x.as_u64()) {
        if j.entries.len() as u64 != n {
            return Outcome::harness(&format!("total entries {} want {}", j.entries.len(), n));
        }
    }
    if let Some(h) = inp.opt("expect_head_commitment").and_then(|x| x.as_str()) {
        if hex(&j.commitment) != h {
            return Outcome::harness(&format!("head commitment {} want {}", hex(&j.commitment), h));
        }
    }
    if let Some(Value::Arr(want)) = inp.opt("expect_settlement_order") {
        let got = settlement_order(&j);
        if got.len() != want.len() || got.iter().zip(want).any(|(g, w)| Some(g.as_str()) != w.as_str()) {
            return Outcome::harness(&format!("settlement order {:?}", got));
        }
    }
    if let Some(t) = inp.opt("expect_settlement_recorded_at").and_then(|x| x.as_u64()) {
        if j.entries.last().and_then(|e| e.path_u64("body.recorded_at")) != Some(t) {
            return Outcome::harness("settlement.recorded_at mismatch");
        }
    }
    let mut last = Outcome::admit();
    if let Some(second) = inp.opt("second_receipt_env") {
        let w = j.writes;
        let r = commit(&mut j, second, inp.opt("actual_quota_usage"));
        if j.writes != w {
            return Outcome::harness("second commit wrote to the journal");
        }
        last = commit_outcome(&r);
    }
    if let (Some(want), Some(req)) = (inp.opt("admit_replay_after_p2"), &req) {
        let w = j.writes;
        let got = outcome_of(grants::verify_invocation(&cfg, c, &mut j, req, None));
        if !want_matches(want, &got) || j.writes != w {
            return Outcome::harness(&format!("admit replay after phase 2: {:?}", got.refusal));
        }
    }
    for e in inp.opt("extra_commits").and_then(|x| x.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) {
        if e.bool_at("restart_before") == Some(true) {
            j = match restart(&cfg, &j, false) {
                Ok(n) => n,
                Err(c) => return Outcome::refuse(c),
            };
        }
        let w = j.writes;
        let got = commit_outcome(&commit(&mut j, e.get("receipt_env").unwrap_or(&NULL), e.opt("actual_quota_usage")));
        let label = e.str_at("label").unwrap_or("");
        if !want_matches(e, &got) {
            return Outcome::harness(&format!("extra commit {}: {} {:?}", label, got.verdict, got.refusal));
        }
        if e.bool_at("expect_zero_writes") == Some(true) && j.writes != w {
            return Outcome::harness(&format!("extra commit {} wrote to the journal", label));
        }
        if let Some(p) = e.u64_at("expect_pos") {
            if j.pos != p {
                return Outcome::harness(&format!("extra commit {}: pos {} want {}", label, j.pos, p));
            }
        }
        if let Err(m) = check_balances(&j, e.get("check_balances")) {
            return Outcome::harness(&format!("extra commit {}: {}", label, m));
        }
    }
    if let Some(n) = inp.opt("expect_single_use_closure_count").and_then(|x| x.as_u64()) {
        let got = j.closures.iter().filter(|cl| cl.cause == "SINGLE_USE_CONSUMED").count() as u64;
        if got != n {
            return Outcome::harness(&format!("SINGLE_USE_CONSUMED closures {} want {}", got, n));
        }
    }
    if let Some(new_inv) = inp.opt("post_restart_new_invocation") {
        let mut j2 = match restart(&cfg, &j, false) {
            Ok(n) => n,
            Err(e) => return Outcome::refuse(e),
        };
        let nreq = inv_req(inp, new_inv, bundle, exec);
        last = outcome_of(grants::verify_invocation(&cfg, c, &mut j2, &nreq, None));
    }
    last
}

fn single_use_anti_dos(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    static NULL: Value = Value::Null;
    let c = inp.get("chain").unwrap_or(&NULL);
    let exec = inp.get("executor_cfg").unwrap_or(&NULL);
    let bundle = inp.get("bundle").unwrap_or(&NULL);
    let mut j = match journal_from(&cfg, inp) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let mut foreign = inv_req(inp, inp.get("foreign_invocation").unwrap_or(&NULL), bundle, exec);
    foreign.use_txid = inp.opt("foreign_use_txid").and_then(|x| x.as_str());
    match grants::verify_invocation(&cfg, c, &mut j, &foreign, None) {
        Err("SEAL_SPENT") if j.writes == 0 => {}
        other => return Outcome::harness(&format!("foreign 0x11 presentation: {:?} writes {}", other.err(), j.writes)),
    }
    let mut good = inv_req(inp, inp.get("good_invocation").unwrap_or(&NULL), bundle, exec);
    good.use_txid = inp.opt("good_use_txid").and_then(|x| x.as_str());
    outcome_of(grants::verify_invocation(&cfg, c, &mut j, &good, None))
}

fn sibling_rows_replay(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    static NULL: Value = Value::Null;
    let c = inp.get("chain").unwrap_or(&NULL);
    let exec = inp.get("executor_cfg").unwrap_or(&NULL);
    let mut j = match journal_from(&cfg, inp) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    for st in inp.arr_at("steps").map(|a| a.as_slice()).unwrap_or(&[]) {
        let req = inv_req(st, st.get("invocation").unwrap_or(&NULL), st.get("bundle").unwrap_or(&NULL), exec);
        let got = outcome_of(grants::verify_invocation(&cfg, st.opt("chain").unwrap_or(c), &mut j, &req, None));
        if !want_matches(st, &got) {
            return Outcome::harness(&format!("step {}: {} {:?}", st.str_at("label").unwrap_or(""), got.verdict, got.refusal));
        }
    }
    if let Err(m) = check_balances(&j, inp.opt("check_balances")) {
        return Outcome::harness(&format!("live {}", m));
    }
    let j2 = match restart(&cfg, &j, false) {
        Ok(n) => n,
        Err(e) => return Outcome::refuse(e),
    };
    if let Err(m) = check_balances(&j2, inp.opt("check_balances")) {
        return Outcome::harness(&format!("replayed {}", m));
    }
    Outcome::admit()
}

fn restart_recovery(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    static NULL: Value = Value::Null;
    let exec = inp.get("executor_cfg").unwrap_or(&NULL);
    let mut j = match journal_from(&cfg, inp) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let run = |j: &mut Journal, st: &Value| -> Result<(), String> {
        let label = st.str_at("label").unwrap_or("");
        let req = inv_req(st, st.get("invocation").unwrap_or(&NULL), st.get("bundle").unwrap_or(&NULL), exec);
        let w = j.writes;
        let r = grants::verify_invocation(&cfg, st.get("chain").unwrap_or(&NULL), j, &req, None);
        if let (Ok(Admission::Cached(rc)), Some(want)) = (&r, st.opt("expect_cached_receipt_ca").and_then(|x| x.as_str())) {
            if hex(&content_addr(rc)) != want {
                return Err(format!("step {}: cached receipt mismatch", label));
            }
        } else if st.opt("expect_cached_receipt_ca").is_some() {
            return Err(format!("step {}: no cached receipt ({:?})", label, r.as_ref().err()));
        }
        let got = outcome_of(r);
        if !want_matches(st, &got) {
            return Err(format!("step {}: {} {:?}", label, got.verdict, got.refusal));
        }
        if st.opt("expect_zero_writes").and_then(|x| x.as_bool()) == Some(true) && j.writes != w {
            return Err(format!("step {}: wrote to the journal", label));
        }
        if let Some(receipt) = st.opt("receipt_env") {
            let creq = CommitReq {
                receipt_env: receipt,
                exec,
                grant_id: None,
                actual_quota_usage: st.opt("actual_quota_usage"),
            };
            grants::commit_result(&cfg, j, &creq).map_err(|e| format!("step {}: commit_result {}", label, e))?;
        }
        Ok(())
    };
    for st in inp.arr_at("pre_restart_steps").map(|a| a.as_slice()).unwrap_or(&[]) {
        if let Err(m) = run(&mut j, st) {
            return Outcome::harness(&m);
        }
    }
    let mut j2 = match restart(&cfg, &j, false) {
        Ok(n) => n,
        Err(e) => return Outcome::refuse(e),
    };
    if j2.commitment != j.commitment
        || j2.pos != j.pos
        || j2.quotas_used != j.quotas_used
        || j2.quota_watermarks != j.quota_watermarks
        || j2.receipt_store != j.receipt_store
    {
        return Outcome::harness("replayed journal state differs from the live journal");
    }
    for st in inp.arr_at("post_restart_steps").map(|a| a.as_slice()).unwrap_or(&[]) {
        if let Err(m) = run(&mut j2, st) {
            return Outcome::harness(&m);
        }
    }
    Outcome::admit()
}

/// Sequential stateful operations over ONE journal. Every step runs through its ordinary
/// runner against a journal reconstructed from the entries written so far; the entries it
/// appends are tapped and replayed onto the driver's journal.
fn multi_step_journal(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let seed0 = inp.opt("journal").cloned().unwrap_or_else(Value::obj);
    let mut j = match Journal::from_seed(&cfg, &seed0) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let runners = super::registry();
    for st in inp.arr_at("steps").map(|a| a.as_slice()).unwrap_or(&[]) {
        let label = st.str_at("label").unwrap_or("");
        let kind = st.str_at("kind").unwrap_or("");
        let before = (j.entries.len(), j.entries.iter().filter(|e| e.str_at("kind") == Some("closure")).count());
        match kind {
            "replay_restart" => {
                j = match restart(&cfg, &j, false) {
                    Ok(n) => n,
                    Err(e) => return Outcome::harness(&format!("step {}: restart {}", label, e)),
                };
                continue;
            }
            "record_closure" => {
                let r = j.close(
                    &cfg,
                    st.get("subject").cloned().unwrap_or(Value::Null),
                    st.str_at("cause").unwrap_or(""),
                    st.u64_at("observed_at").unwrap_or(0),
                    st.u64_at("observed_height"),
                );
                if let Err(e) = r {
                    return Outcome::harness(&format!("step {}: record_closure {}", label, e));
                }
            }
            _ => {
                let runner_name = if kind == "manifest" { "name_resolve" } else { kind };
                let Some(run) = runners.get(runner_name) else {
                    return Outcome::harness(&format!("step {}: no runner for kind {}", label, kind));
                };
                let mut sinp = st.clone();
                for k in ["trusted_origin_issuer_pins", "operator_min_depth", "enabled_modules"] {
                    if !sinp.has(k) {
                        if let Some(v) = inp.opt(k) {
                            sinp.set(k, v.clone());
                        }
                    }
                }
                if kind == "manifest" {
                    sinp.set("check_manifest", Value::Bool(true));
                    sinp.set("persist_manifest_head", Value::Bool(true));
                }
                let mut seed = seed0.clone();
                let replay: Vec<Value> = j
                    .entries
                    .iter()
                    .map(|e| {
                        let mut o = Value::obj();
                        o.set("kind", e.get("kind").cloned().unwrap_or(Value::Null));
                        o.set("body", e.get("body").cloned().unwrap_or(Value::Null));
                        o
                    })
                    .collect();
                seed.set("initial_entries", Value::Arr(replay));
                let mut store = Value::obj();
                for (k, v) in &j.receipt_store {
                    store.set(k, v.clone());
                }
                seed.set("receipt_store", store);
                sinp.set("journal", seed);
                let mut sub = Value::obj();
                sub.set("module", case.get("module").cloned().unwrap_or(Value::s("core")));
                sub.set("inputs", sinp);
                crate::journal::sink_start();
                let got = run(reg, &sub);
                let written = crate::journal::sink_take();
                for (k, b) in written {
                    if let Err(e) = j.append(&cfg, &k, b) {
                        return Outcome::harness(&format!("step {}: replaying tapped entry failed: {}", label, e));
                    }
                }
                if !want_matches(st, &got) {
                    return Outcome::harness(&format!("step {}: {} {:?}", label, got.verdict, got.refusal));
                }
            }
        }
        let after = (j.entries.len(), j.entries.iter().filter(|e| e.str_at("kind") == Some("closure")).count());
        if let Some(d) = st.u64_at("expect_entries_delta") {
            if (after.0 - before.0) as u64 != d {
                return Outcome::harness(&format!("step {}: entries delta {} want {}", label, after.0 - before.0, d));
            }
        }
        if let Some(d) = st.u64_at("expect_closures_delta") {
            if (after.1 - before.1) as u64 != d {
                return Outcome::harness(&format!("step {}: closures delta {} want {}", label, after.1 - before.1, d));
            }
        }
    }
    if let Some(h) = inp.opt("expect_head_commitment").and_then(|x| x.as_str()) {
        if hex(&j.commitment) != h {
            return Outcome::harness(&format!("head commitment {} want {}", hex(&j.commitment), h));
        }
    }
    Outcome::admit()
}
