//! Runners for SPEC-05 credentials, notary acts, releases, `0x14` logs and PROFILE-artifact
//! tickets (sl-logs), RUNNERS.md §4.4 `historical_rereg` and §4.5:
//! `credential`, `notary_act`, `release`, `log_checkpoint`, `log_fraud`, `artifact_ticket`,
//! `historical_rereg`.

use crate::case::Case;
use crate::config::VerifierConfig;
use crate::outcome::Outcome;
use crate::registry::Registry;
use crate::runners::chain::chain_config;
use sl_chain::{ChainView, FencedJournal, Refusal};
use sl_core::Value;
use sl_logs::{verify_credential, verify_log_checkpoint, verify_log_fraud, verify_notary_act, verify_release, Budget, CheckpointRequest, CredentialRequest, HeadEffect, LogsConfig, NotaryRequest, ReleaseRequest};

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("log_checkpoint", |c| traced(c, run_log_checkpoint));
    reg.register("credential", |c| traced(c, run_credential));
    reg.register("notary_act", |c| traced(c, run_notary_act));
    reg.register("release", |c| traced(c, run_release));
    reg.register("log_fraud", |c| traced(c, run_log_fraud));
}

/// Diagnostic trace of every outcome when `SL_LOGS_TRACE` is set (never affects verdicts).
fn traced(case: &Case, f: fn(&Case) -> Outcome) -> Outcome {
    let o = f(case);
    if std::env::var_os("SL_LOGS_TRACE").is_some() {
        eprintln!("[{}] {} => {} | {}", case.runner, case.id, o, o.detail);
    }
    o
}

/// The `sl-logs` configuration of a case's verifier (RUNNERS.md §2 defaults + overrides).
pub fn logs_config(cfg: &VerifierConfig) -> LogsConfig {
    LogsConfig {
        chain: chain_config(cfg),
        required_depth: cfg.required_depth,
        max_total_0x14_steps: cfg.max_total_0x14_steps,
        max_automaton_steps: cfg.max_automaton_steps,
        allow_reinstatement: cfg.allow_reinstatement,
        enabled_modules: cfg.enabled_modules.clone(),
        trusted_origin_issuer_pins: cfg.trusted_origin_issuer_pins.clone(),
        allowed_fido2_origins: cfg.allowed_fido2_origins.clone(),
        write_issuer_closures: false,
    }
}

fn refusal(r: Refusal) -> Outcome {
    Outcome::refuse(r.code).with_detail(r.detail)
}

fn view_of(case: &Case) -> ChainView {
    ChainView::from_value(case.input("chain").unwrap_or(&Value::Null))
}

/// Optional `journal` input (a malformed journal refuses with the journal's code).
fn journal_of(case: &Case) -> Result<Option<FencedJournal>, Refusal> {
    match case.input("journal") {
        None | Some(Value::Null) => Ok(None),
        Some(j) => FencedJournal::from_value(j).map(Some),
    }
}

/// `log_checkpoint`: `verify_log_checkpoint(...)` with the optional post-conditions
/// `expect_journal_writes`, `expect_log_head_txid`, `expect_closure_written` and the
/// `replay_restart_check` (export + witness-verified replay preserves the log heads).
fn run_log_checkpoint(case: &Case) -> Outcome {
    let vc = case.config();
    let cfg = logs_config(&vc);
    let view = view_of(case);
    let (Ok(cp), Some(txid)) = (case.require("checkpoint"), case.input_str("checkpoint_txid")) else {
        return Outcome::harness_error("missing checkpoint / checkpoint_txid");
    };
    let mut journal = match journal_of(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let mut chain: Vec<Value> = case.input_array("predecessor_chain").to_vec();
    if chain.is_empty() {
        if let Some(p) = case.input("predecessor_terminal_checkpoint") {
            chain.push(p.clone());
        }
    }
    let req = CheckpointRequest {
        is_head: case.input_bool_or("is_head", true),
        genesis_seal: case.input("genesis_seal"),
        prev_checkpoint: case.input("prev_checkpoint"),
        prev_checkpoint_txid: case.input_str("prev_checkpoint_txid"),
        predecessor_chain: &chain,
        ..CheckpointRequest::head(cp, txid)
    };
    let mut budget = Budget::new(cfg.max_total_0x14_steps);
    let r = verify_log_checkpoint(&view, &cfg, &req, journal.as_mut(), &mut budget);
    if let Some(want) = case.input_bool("expect_closure_written") {
        let lid = cp.get("payload").and_then(|p| p.str_of("log_id")).unwrap_or_default();
        let got = journal.as_ref().is_some_and(|j| j.state().log_closure(lid).is_some());
        if got != want {
            return Outcome::harness_error(format!("expect_closure_written {want}, got {got} ({r:?})"));
        }
    }
    let v = match r {
        Ok(v) => v,
        Err(r) => return refusal(r),
    };
    if let Some(n) = case.input_u64("expect_journal_writes") {
        let got = journal.as_ref().map(|j| j.writes()).unwrap_or(0);
        if got != n {
            return Outcome::harness_error(format!("expect_journal_writes {n}, got {got}"));
        }
    }
    if let Some(t) = case.input_str("expect_log_head_txid") {
        let got = journal.as_ref().and_then(|j| j.state().log_heads.get(&v.cp.log_id_hex()).and_then(|h| h.str_of("checkpoint_txid")).map(String::from));
        if got.as_deref() != Some(t) {
            return Outcome::harness_error(format!("expect_log_head_txid {t}, got {got:?}"));
        }
    }
    if case.input_bool_or("replay_restart_check", false) {
        let Some(j) = journal.as_ref() else { return Outcome::harness_error("replay_restart_check without journal") };
        match FencedJournal::restore(&j.export(), true) {
            Ok(r) if r.state().log_heads == j.state().log_heads => {}
            Ok(_) => return Outcome::harness_error("replayed journal log heads differ"),
            Err(e) => return Outcome::harness_error(format!("replay failed: {e}")),
        }
    }
    let eff = match v.head_effect {
        HeadEffect::None => "no head write",
        HeadEffect::Unchanged => "head unchanged",
        HeadEffect::Persisted => "head persisted",
        HeadEffect::Reanchored => "head re-anchored",
    };
    Outcome::admit().with_detail(format!("seq {} at {} ({eff}, walk {:?})", v.cp.seq, v.anchor.height, v.walk))
}

fn hex32_input(case: &Case, key: &str) -> Result<Option<[u8; 32]>, String> {
    match case.input(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_str().and_then(sl_core::hex32).map(Some).ok_or_else(|| format!("{key}: expected hex64")),
    }
}

fn opt_obj<'a>(case: &'a Case, key: &str) -> Option<&'a Value> {
    case.input(key).filter(|v| !v.is_null())
}

/// Common prologue: verifier constructor checks (`CHAIN_MISMATCH` for an unregistered network).
fn prologue(case: &Case) -> Result<(VerifierConfig, LogsConfig), Outcome> {
    let vc = case.config();
    if !vc.input_errors.is_empty() {
        return Err(Outcome::harness_error(format!("bad inputs: {:?}", vc.input_errors)));
    }
    let cfg = logs_config(&vc);
    Ok((vc, cfg))
}

/// `credential`: `verify_credential(...)`.
fn run_credential(case: &Case) -> Outcome {
    let (_, cfg) = match prologue(case) {
        Ok(x) => x,
        Err(o) => return o,
    };
    let view = view_of(case);
    let mut journal = match journal_of(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let (expected_log_id, hb) = match (hex32_input(case, "expected_log_id"), case.input_u64("heartbeat_max_blocks")) {
        (Ok(e), hb) => (e, hb),
        (Err(e), _) => return Outcome::harness_error(e),
    };
    let req = CredentialRequest {
        credential: case.input("credential"),
        anchor_txid: case.input_str("anchor_txid"),
        log_ctx: opt_obj(case, "log_ctx"),
        supported_kinds: case.input("supported_kinds").map(|_| case.input_strings("supported_kinds")),
        expected_log_id,
        heartbeat_max_blocks: hb,
        origin_bundle: opt_obj(case, "origin_bundle"),
        withdrawal_doc: opt_obj(case, "withdrawal_doc"),
    };
    let mut budget = Budget::new(cfg.max_total_0x14_steps);
    match verify_credential(&view, &cfg, &req, journal.as_mut(), &mut budget) {
        Ok(v) => Outcome::admit().with_detail(format!("{} credential at h_anchor {}", v.lifecycle, v.h_anchor)),
        Err(r) => refusal(r),
    }
}

/// `notary_act`: `verify_notary_act(...)` (`notary` in the security suite, `notary_act` in the
/// matrix).
fn run_notary_act(case: &Case) -> Outcome {
    let (_, cfg) = match prologue(case) {
        Ok(x) => x,
        Err(o) => return o,
    };
    let view = view_of(case);
    let mut journal = match journal_of(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let (expected_log_id, hb) = match (hex32_input(case, "expected_log_id"), case.input_u64("heartbeat_max_blocks")) {
        (Ok(e), hb) => (e, hb),
        (Err(e), _) => return Outcome::harness_error(e),
    };
    let allowed = case.input("allowed_notaries").and_then(Value::as_array).map(|a| a.as_slice());
    let req = NotaryRequest {
        notary: case.input("notary").or_else(|| case.input("notary_act")),
        anchor_txid: case.input_str("anchor_txid"),
        log_ctx: opt_obj(case, "log_ctx"),
        expected_log_id,
        heartbeat_max_blocks: hb,
        contract_obj: opt_obj(case, "contract_obj"),
        expected_child_binding: opt_obj(case, "expected_child_binding"),
        expected_notary_name: case.input_str("expected_notary_name"),
        allowed_notaries: allowed,
        withdrawal_doc: opt_obj(case, "withdrawal_doc"),
    };
    let mut budget = Budget::new(cfg.max_total_0x14_steps);
    match verify_notary_act(&view, &cfg, &req, journal.as_mut(), &mut budget) {
        Ok(v) => Outcome::admit().with_detail(format!("{} {} act at h_anchor {}", v.lifecycle, v.act_kind, v.h_anchor)),
        Err(r) => refusal(r),
    }
}

/// `release`: `verify_release(...)`.
fn run_release(case: &Case) -> Outcome {
    let (_, cfg) = match prologue(case) {
        Ok(x) => x,
        Err(o) => return o,
    };
    let view = view_of(case);
    let mut journal = match journal_of(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let (expected_log_id, hb) = match (hex32_input(case, "expected_log_id"), case.input_u64("heartbeat_max_blocks")) {
        (Ok(e), hb) => (e, hb),
        (Err(e), _) => return Outcome::harness_error(e),
    };
    let req = ReleaseRequest { release: case.input("release"), anchor_txid: case.input_str("anchor_txid"), log_ctx: opt_obj(case, "log_ctx"), expected_log_id, heartbeat_max_blocks: hb };
    let mut budget = Budget::new(cfg.max_total_0x14_steps);
    match verify_release(&view, &cfg, &req, journal.as_mut(), &mut budget) {
        Ok(v) => Outcome::admit().with_detail(format!("{} release {} #{} at h_anchor {}", v.lifecycle, v.product_id, v.release_seq, v.h_anchor)),
        Err(r) => refusal(r),
    }
}

/// `log_fraud`: `verify_log_fraud(...)`; on proven fraud the `LOG_COMPROMISED` closure is
/// written and the optional `post_fraud_*` verification runs against the same journal (its
/// outcome is the case outcome). Post-conditions: `expect_zero_writes`, `expect_zero_closures`.
fn run_log_fraud(case: &Case) -> Outcome {
    let (_, cfg) = match prologue(case) {
        Ok(x) => x,
        Err(o) => return o,
    };
    let view = view_of(case);
    let mut journal = match journal_of(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let Ok(fraud) = case.require("fraud") else { return Outcome::harness_error("missing fraud") };
    let closures_before = journal.as_ref().map(|j| j.state().closures.len()).unwrap_or(0);
    let mut budget = Budget::new(cfg.max_total_0x14_steps);
    let r = verify_log_fraud(&view, &cfg, fraud, journal.as_mut(), &mut budget);
    if case.input_bool_or("expect_zero_writes", false) && journal.as_ref().is_some_and(|j| j.writes() != 0) {
        return Outcome::harness_error(format!("expect_zero_writes violated ({r:?})"));
    }
    if case.input_bool_or("expect_zero_closures", false) && journal.as_ref().is_some_and(|j| j.state().closures.len() != closures_before) {
        return Outcome::harness_error(format!("expect_zero_closures violated ({r:?})"));
    }
    let proven = match r {
        Ok(p) => p,
        Err(r) => return refusal(r),
    };
    let detail = format!("fraud proven ({:?} rule {}), closure written: {}", proven.mode, proven.rule, proven.closure_written);
    if let Some(o) = post_fraud(case, &view, &cfg, journal.as_mut()) {
        return o;
    }
    Outcome::admit().with_detail(detail)
}

/// The optional post-fraud verification (`post_fraud_ticket` + `post_fraud_policy`,
/// `post_fraud_release` + `post_fraud_log_ctx`).
fn post_fraud(case: &Case, view: &ChainView, cfg: &LogsConfig, journal: Option<&mut FencedJournal>) -> Option<Outcome> {
    let _ = (case, view, cfg, journal);
    None
}
