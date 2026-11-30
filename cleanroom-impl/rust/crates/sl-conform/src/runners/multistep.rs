//! Runner `multi_step_journal` (RUNNERS.md §4.6): sequential stateful operations of several
//! kinds against ONE `FencedJournal`, each asserting its own `(want_verdict, want_refusal)` and
//! its `expect_entries_delta` / `expect_closures_delta`, plus the case-level
//! `expect_head_commitment`. The top-level verdict is `ADMIT` iff every sub-step and
//! post-condition holds (RUNNERS.md §4 "Return convention"); otherwise the case is a harness
//! failure naming the first divergent step (later divergences are appended as diagnostics).
//!
//! Step kinds and the finished-crate entry point each dispatches to:
//!
//! | `kind` | Entry point |
//! | --- | --- |
//! | `invocation` | `sl_exec::admit_and_reserve` (+ `commit_result` when the step carries `receipt_env`) |
//! | `credential` | `sl_logs::verify_credential` |
//! | `federation` | `sl_services::verify_federation_disclosure` |
//! | `auth_challenge` / `auth_upgrade` | `sl_identity::verify_auth_challenge` / `verify_auth_upgrade` |
//! | `owner_command` / `statement` | `sl_identity::verify_owner_command` / `verify_statement` |
//! | `origin_status` | `sl_origin::verify_origin_and_status` (`forbid_ward = false`) |
//! | `manifest` | `sl_chain::resolve_name` + `sl_chain::resolve_manifest` (head journaled) |
//! | `record_closure` | `FencedJournal::record_closure` |
//! | `replay_restart` | export + witness-verified `FencedJournal::restore` (head and entry-derived state reproduced, CONF-MS-G4) |
//!
//! Verifier configuration of a step: RUNNERS.md §2 defaults overridden by the case-level inputs
//! (`operator_min_depth`, `trusted_origin_issuer_pins`, ...) and then by the step's own members.
// SPEC-GAP CONF-MS-G1: per-step configuration = case inputs overlaid by step members.
// SPEC-GAP CONF-MS-G2: `expect_entries_delta` counts appended journal entries (`pos` delta);
// `expect_closures_delta` counts new durable closure index keys.

use crate::case::Case;
use crate::config::VerifierConfig;
use crate::outcome::{Expected, Outcome};
use crate::registry::Registry;
use crate::runners::chain::chain_config;
use crate::runners::exec::{admission_outcome, exec_options, restart, InvInputs};
use crate::runners::identity::identity_config;
use crate::runners::logs::logs_config;
use crate::runners::origin::origin_config;
use sl_chain::{resolve_manifest, resolve_name, ChainView, FencedJournal, Outpoint, Refusal, ResolveOptions};
use sl_core::{Map, Value};
use sl_exec::{admit_and_reserve, commit_result, Admission, CommitOptions, CommitOutcome, ExecutorConfig};
use sl_identity::{AuthChallengeOptions, AuthUpgradeOptions, OriginInputs, OwnerCommandOptions, OwnerOptions, StatementOptions};
use sl_journal::ClosureSubject;
use sl_origin::{Capacity, OriginOptions, OriginStatus};

/// Register this area's runners. (`sibling_rows_replay` / `restart_recovery` are registered by
/// the `exec` area.)
pub fn register(reg: &mut Registry) {
    reg.register("multi_step_journal", run_multi_step_journal);
}

fn refusal(r: Refusal) -> Outcome {
    Outcome::refuse(r.code).with_detail(r.detail)
}

/// Case-level inputs overlaid by the step's members (step wins); `steps` / `journal` dropped.
pub fn step_inputs(case_inputs: &Value, step: &Value) -> Value {
    let mut m = case_inputs.as_object().cloned().unwrap_or_default();
    m.remove("steps");
    m.remove("journal");
    if let Some(s) = step.as_object() {
        for (k, v) in s.iter() {
            m.insert(k.clone(), v.clone());
        }
    }
    Value::Object(m)
}

fn opt<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k).filter(|x| !x.is_null())
}

fn view_of(inp: &Value) -> ChainView {
    ChainView::from_value(inp.get("chain").unwrap_or(&Value::Null))
}

/// `OwnerOptions` from a step's inputs (`expected_registration`, `expected_owner_policy`,
/// `owner_manifest`, `manifests`, origin material). Manifest heads are not journaled by the
/// SPEC-03 entry points (`record_manifest_head = false`, see PHASE3 notes / IDEN-G14).
fn owner_options(inp: &Value) -> Result<OwnerOptions<'_>, String> {
    let expected_registration = match opt(inp, "expected_registration") {
        None => None,
        Some(v) => Some(Outpoint::from_value(v).ok_or("expected_registration: malformed outpoint")?),
    };
    Ok(OwnerOptions {
        expected_registration,
        expected_owner_policy: opt(inp, "expected_owner_policy").cloned(),
        owner_manifest: opt(inp, "owner_manifest"),
        manifests: opt(inp, "manifests"),
        record_manifest_head: false,
        origin: OriginInputs { origin_bundle: opt(inp, "origin_bundle"), origin_bundles_by_oid: opt(inp, "origin_bundles_by_oid") },
    })
}

/// Outcome of one step (`Ok(None)` = the step has no verdict of its own).
type StepResult = Result<Option<Outcome>, String>;

fn step_invocation(inp: &Value, cfg: &VerifierConfig, j: &mut FencedJournal) -> StepResult {
    let opts = exec_options(cfg);
    let view = view_of(inp);
    let exec = ExecutorConfig::from_value(inp.get("executor_cfg").unwrap_or(&Value::Null));
    let ii = InvInputs::from(inp)?;
    let r = admit_and_reserve(&view, &exec, &opts, j, &ii.request(None));
    let mut o = match &r {
        Ok(a) => admission_outcome(a),
        Err(e) => refusal(e.clone()),
    };
    if let (Ok(Admission::Reserved(_)), Some(re)) = (&r, opt(inp, "receipt_env")) {
        o = match commit_result(&exec, &opts, j, re, &CommitOptions { actual_quota_usage: opt(inp, "actual_quota_usage"), expected_grant_id: None }) {
            Ok(CommitOutcome::Committed { pos, .. }) => Outcome::admit().with_detail(format!("settled at pos {pos}")),
            Ok(CommitOutcome::Idempotent) => Outcome::admit().with_detail("idempotent commit"),
            Err(e) => refusal(e),
        };
    }
    Ok(Some(o))
}

fn step_credential(inp: &Value, cfg: &VerifierConfig, j: &mut FencedJournal) -> StepResult {
    let lc = logs_config(cfg);
    let view = view_of(inp);
    let expected_log_id = match opt(inp, "expected_log_id") {
        None => None,
        Some(v) => Some(v.as_str().and_then(sl_core::hex32).ok_or("expected_log_id: expected hex64")?),
    };
    let req = sl_logs::CredentialRequest {
        credential: inp.get("credential"),
        anchor_txid: inp.str_of("anchor_txid"),
        log_ctx: opt(inp, "log_ctx"),
        supported_kinds: inp.get("supported_kinds").map(|v| v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()),
        expected_log_id,
        heartbeat_max_blocks: inp.u64_of("heartbeat_max_blocks"),
        origin_bundle: opt(inp, "origin_bundle"),
        withdrawal_doc: opt(inp, "withdrawal_doc"),
    };
    let mut budget = sl_logs::Budget::new(lc.max_total_0x14_steps);
    Ok(Some(match sl_logs::verify_credential(&view, &lc, &req, Some(j), &mut budget) {
        Ok(v) => Outcome::admit().with_detail(format!("{} credential at h_anchor {}", v.lifecycle, v.h_anchor)),
        Err(r) => refusal(r),
    }))
}

/// `federation`: SPEC-07 §3 `sl_services::verify_federation_disclosure` (module gate first; a
/// `null` / absent `chain` is passed through as no live view), sharing the case journal.
fn step_federation(inp: &Value, cfg: &VerifierConfig, j: &mut FencedJournal) -> StepResult {
    let opts = exec_options(cfg);
    let (Some(grant), Some(peer_ctx), Some(policy)) = (inp.get("grant"), inp.get("peer_ctx"), inp.get("policy")) else {
        return Err("federation step without grant / peer_ctx / policy".into());
    };
    let view = opt(inp, "chain").map(ChainView::from_value);
    let req = sl_services::FederationRequest { grant, peer_ctx, policy };
    Ok(Some(match sl_services::verify_federation_disclosure(view.as_ref(), &opts, Some(j), &req) {
        Ok(v) => Outcome::admit().with_detail(format!("{} grant {} nonce_pos {:?}", v.phase.as_str(), v.grant_id, v.nonce_pos)),
        Err(r) => refusal(r),
    }))
}

fn step_auth_challenge(inp: &Value, cfg: &VerifierConfig, j: &mut FencedJournal) -> StepResult {
    let ic = identity_config(cfg);
    let view = view_of(inp);
    let ch = inp.get("challenge").ok_or("auth_challenge step without challenge")?;
    let service_id = inp.str_of("service_id").ok_or("auth_challenge step without service_id")?;
    let opts = AuthChallengeOptions {
        expected_audience: inp.str_of("expected_audience"),
        expected_channel_binding: inp.str_of("expected_channel_binding"),
        expected_rp_id: inp.str_of("expected_rp_id"),
        auth_proof: opt(inp, "auth_proof"),
        owner: owner_options(inp)?,
        read_only: false,
    };
    Ok(Some(match sl_identity::verify_auth_challenge(&view, &ic, ch, service_id, j, &opts) {
        Ok(v) => Outcome::admit().with_detail(format!("{} {}", v.auth_alg, v.auth_pubkey)),
        Err(r) => refusal(r),
    }))
}

fn step_auth_upgrade(inp: &Value, cfg: &VerifierConfig, j: &mut FencedJournal) -> StepResult {
    let ic = identity_config(cfg);
    let view = view_of(inp);
    let up = inp.get("upgrade").ok_or("auth_upgrade step without upgrade")?;
    let opts = AuthUpgradeOptions {
        expected_service_id: inp.str_of("expected_service_id").ok_or("auth_upgrade step without expected_service_id")?,
        provisional_auth_alg: &cfg.expected_provisional_auth_alg,
        provisional_auth_pubkey: inp.str_of("expected_provisional_auth_pubkey").ok_or("auth_upgrade step without expected_provisional_auth_pubkey")?,
        provisional_rp_id: inp.str_of("expected_provisional_rp_id"),
        expected_account_id: inp.str_of("expected_account_id"),
        expected_audience: inp.str_of("expected_audience"),
        expected_channel_binding: inp.str_of("expected_channel_binding"),
        expected_rp_id: inp.str_of("expected_rp_id"),
        auth_proof: opt(inp, "auth_proof"),
        owner: owner_options(inp)?,
        read_only: false,
    };
    Ok(Some(match sl_identity::verify_auth_upgrade(&view, &ic, up, Some(j), &opts) {
        Ok(v) => Outcome::admit().with_detail(format!("{:?} {:?}", v.name, v.registration)),
        Err(r) => refusal(r),
    }))
}

fn step_owner_command(inp: &Value, cfg: &VerifierConfig, j: &mut FencedJournal) -> StepResult {
    let ic = identity_config(cfg);
    let view = view_of(inp);
    let cmd = inp.get("command").ok_or("owner_command step without command")?;
    let opts = OwnerCommandOptions { expected_target_executor: inp.str_of("expected_target_executor"), owner: owner_options(inp)?, read_only: false };
    Ok(Some(match sl_identity::verify_owner_command(&view, &ic, cmd, opt(inp, "device_proof"), j, &opts) {
        Ok(v) => Outcome::admit().with_detail(format!("{} L{} by {}", v.command, v.level, v.owner)),
        Err(r) => refusal(r),
    }))
}

fn step_statement(inp: &Value, cfg: &VerifierConfig, j: &mut FencedJournal) -> StepResult {
    let ic = identity_config(cfg);
    let view = view_of(inp);
    let st = inp.get("statement").ok_or("statement step without statement")?;
    let private_body = match (inp.str_of("private_body_hex"), inp.str_of("private_body_salt_hex")) {
        (None, None) => None,
        (Some(b), Some(s)) => Some(sl_identity::PrivateBody {
            body: sl_core::from_hex(b).ok_or("private_body_hex: not hex")?,
            salt: sl_core::hex32(s).ok_or("private_body_salt_hex: not hex64")?,
        }),
        _ => return Err("private_body_hex and private_body_salt_hex must be given together".into()),
    };
    let opts = StatementOptions { owner: owner_options(inp)?, device_proof: opt(inp, "device_proof"), expected_policy: opt(inp, "expected_policy"), private_body };
    Ok(Some(match sl_identity::verify_statement(&view, &ic, st, Some(j), &opts) {
        Ok(v) => Outcome::admit().with_detail(format!("{} by {:?}", v.statement_kind, v.signer)),
        Err(r) => refusal(r),
    }))
}

/// Optional `origin_status` post-conditions (same members as the `origin_status` runner).
fn origin_postconditions(inp: &Value, st: &OriginStatus) -> Result<(), String> {
    if let Some(w) = inp.str_of("expect_active_name") {
        if st.active_name() != w {
            return Err(format!("active name {:?} != expected {w:?}", st.active_name()));
        }
    }
    if let Some(w) = inp.bool_of("expect_recovery_burned") {
        if st.recovery_burned != w {
            return Err(format!("recovery_burned {} != expected {w}", st.recovery_burned));
        }
    }
    if let Some(w) = inp.str_of("expect_recovery_outcome") {
        let got = st.recovery_outcome.map(|o| o.as_str());
        if got != Some(w) {
            return Err(format!("recovery_outcome {got:?} != expected {w:?}"));
        }
    }
    if let Some(w) = inp.str_of("expect_rebind_outcome") {
        let got = st.rebind_outcome.map(|o| o.as_str());
        if got != Some(w) {
            return Err(format!("rebind_outcome {got:?} != expected {w:?}"));
        }
    }
    Ok(())
}

fn step_origin_status(inp: &Value, cfg: &VerifierConfig, j: &mut FencedJournal) -> StepResult {
    let oc = origin_config(cfg);
    let view = view_of(inp);
    let bundle = inp.get("origin_bundle").unwrap_or(&Value::Null);
    let opts = OriginOptions {
        at_height: inp.u64_of("at_height"),
        at_time: inp.u64_of("at_time"),
        historical_existence_only: inp.bool_of("historical_existence_only").unwrap_or(false),
        forbid_ward: false,
        assert_binding_id: inp.str_of("assert_binding_id").map(String::from),
    };
    Ok(Some(match sl_origin::verify_origin_and_status(&view, &oc, bundle, &opts, Some(j)) {
        Ok(st) => {
            origin_postconditions(inp, &st).map_err(|e| format!("origin_status post-condition: {e}"))?;
            let o = match st.capacity {
                Capacity::Ward => Outcome::admit_ward(),
                Capacity::Autonomous => Outcome::admit_autonomous(),
            };
            o.with_detail(format!("{} {} via {}", st.origin_class, st.capacity, st.active_name()))
        }
        Err(r) => refusal(r),
    }))
}

/// `manifest`: live name resolution (`expected_registration` / `expected_owner_policy`) and the
/// SL-IDEN-008 manifest check, journaling the accepted head so later steps (and restarts) see it.
// SPEC-GAP CONF-MS-G3: a `manifest` step journals the accepted manifest head.
fn step_manifest(inp: &Value, cfg: &VerifierConfig, j: &mut FencedJournal) -> StepResult {
    let cc = chain_config(cfg);
    let view = view_of(inp);
    let name = inp.str_of("name").ok_or("manifest step without name")?;
    let expected_registration = match opt(inp, "expected_registration") {
        None => None,
        Some(v) => Some(Outpoint::from_value(v).ok_or("expected_registration: malformed outpoint")?),
    };
    let ro = ResolveOptions {
        expected_registration,
        expected_owner_policy: opt(inp, "expected_owner_policy").cloned(),
        require_writer: cfg.require_writer,
        require_history: cfg.require_history,
        max_history_steps: Some(cfg.max_history_steps),
        ..Default::default()
    };
    let resolved = match resolve_name(&view, &cc, name, &ro) {
        Ok(r) => r,
        Err(r) => return Ok(Some(refusal(r))),
    };
    Ok(Some(match resolve_manifest(&view, &resolved, opt(inp, "manifests"), Some(j), true) {
        Ok(m) => Outcome::admit().with_detail(format!("manifest seq {} of {}", m.seq, resolved.name)),
        Err(r) => refusal(r),
    }))
}

fn step_record_closure(inp: &Value, j: &mut FencedJournal) -> StepResult {
    let subject = inp.get("subject").and_then(ClosureSubject::from_value).ok_or("record_closure: malformed subject")?;
    let cause = inp.str_of("cause").ok_or("record_closure: missing cause")?;
    let at = inp.u64_of("observed_at").ok_or("record_closure: missing observed_at")?;
    match j.record_closure(subject, cause, at, inp.u64_of("observed_height"), inp.str_of("spend_txid")) {
        Ok(_) => Ok(None),
        Err(r) => Ok(Some(refusal(r))),
    }
}

/// Witness-verified restart from the persisted image (entries + receipt store + witness head):
/// the replayed journal must reproduce the head (`pos`, `commitment`) and the entry-derived
/// balances, watermarks, receipts, reservations, closures and nonces of the live journal.
/// Snapshot-seeded records that no entry carries (e.g. service-issued `auth_nonces`) are not
/// part of the persisted image.
// SPEC-GAP CONF-MS-G4
pub fn replay_restart(j: &FencedJournal) -> Result<FencedJournal, Outcome> {
    let j2 = restart(j, false).map_err(|r| refusal(r).with_detail("replay_restart refused"))?;
    if j2.pos() != j.pos() || j2.commitment() != j.commitment() {
        return Err(Outcome::harness_error("replay_restart: replayed head differs"));
    }
    let (a, b) = (j.state(), j2.state());
    let same = a.quotas_used == b.quotas_used
        && a.quota_watermarks == b.quota_watermarks
        && a.receipts == b.receipts
        && a.reservations == b.reservations
        && b.closures.iter().all(|(k, v)| a.closures.get(k) == Some(v))
        && b.nonces.iter().all(|(k, v)| a.nonces.get(k) == Some(v));
    if !same {
        return Err(Outcome::harness_error("replay_restart: replayed entry-derived state differs"));
    }
    Ok(j2)
}

fn run_multi_step_journal(case: &Case) -> Outcome {
    let mut j = match FencedJournal::from_value(case.input("journal").unwrap_or(&Value::Object(Map::new()))) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let steps = case.input_array("steps");
    if steps.is_empty() {
        return Outcome::harness_error("multi_step_journal without steps");
    }
    // Every divergent step is recorded (diagnostics); the case fails on the first one.
    let mut failures: Vec<String> = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let kind = step.str_of("kind").unwrap_or_default();
        let label = step.str_of("label").unwrap_or_default();
        let mut fail = |m: String| failures.push(format!("step {i} {kind} {label:?}: {m}"));
        let inp = step_inputs(&case.inputs, step);
        let cfg = VerifierConfig::from_inputs(&inp, &case.module);
        if !cfg.input_errors.is_empty() {
            fail(format!("bad inputs {:?}", cfg.input_errors));
            continue;
        }
        let (pos0, cl0) = (j.pos(), j.state().closures.len());
        let r = match kind {
            "replay_restart" => match replay_restart(&j) {
                Ok(j2) => {
                    j = j2;
                    Ok(None)
                }
                Err(o) => Err(format!("{o} ({})", o.detail)),
            },
            "record_closure" => step_record_closure(&inp, &mut j),
            "invocation" => step_invocation(&inp, &cfg, &mut j),
            "credential" => step_credential(&inp, &cfg, &mut j),
            "federation" => step_federation(&inp, &cfg, &mut j),
            "auth_challenge" => step_auth_challenge(&inp, &cfg, &mut j),
            "auth_upgrade" => step_auth_upgrade(&inp, &cfg, &mut j),
            "owner_command" => step_owner_command(&inp, &cfg, &mut j),
            "statement" => step_statement(&inp, &cfg, &mut j),
            "origin_status" => step_origin_status(&inp, &cfg, &mut j),
            "manifest" => step_manifest(&inp, &cfg, &mut j),
            other => Err(format!("unknown step kind {other:?}")),
        };
        let got = match r {
            Ok(o) => o,
            Err(e) => {
                fail(e);
                continue;
            }
        };
        match (Expected::from_members(step, "want_verdict", "want_refusal"), &got) {
            (Some(want), Some(o)) if !want.matches(o) => fail(format!("want {want}, got {o} ({})", o.detail)),
            (Some(want), None) => fail(format!("want {want}, but the step yields no verdict")),
            (None, Some(o)) if step.has("want_verdict") => fail(format!("malformed want_verdict / want_refusal (got {o})")),
            _ => {}
        }
        let shown = got.as_ref().map(|o| o.to_string()).unwrap_or_default();
        if let Some(n) = step.u64_of("expect_entries_delta") {
            let d = j.pos().saturating_sub(pos0);
            if d != n {
                fail(format!("entries delta {d} != expected {n} ({shown})"));
            }
        }
        if let Some(n) = step.u64_of("expect_closures_delta") {
            let d = j.state().closures.len().saturating_sub(cl0) as u64;
            if d != n {
                fail(format!("closures delta {d} != expected {n} ({shown})"));
            }
        }
    }
    if let Some(h) = case.input_str("expect_head_commitment") {
        let got = j.commitment().map(|c| sl_core::to_hex(&c)).unwrap_or_default();
        if got != h {
            failures.push(format!("head commitment {got} != expected {h}"));
        }
    }
    if !failures.is_empty() {
        let more = if failures.len() > 1 { format!(" [+{} later: {}]", failures.len() - 1, failures[1..].join("; ")) } else { String::new() };
        return Outcome::harness_error(format!("{}{more}", failures[0]));
    }
    Outcome::admit().with_detail(format!("{} steps, journal pos {}", steps.len(), j.pos()))
}

#[cfg(test)]
mod tests {
    use crate::case::{load_cases, CaseSuite};

    /// Diagnostic dump of every `multi_step_journal` case (`SL_MS_FILTER` = id substring).
    #[test]
    #[ignore]
    fn dump_multi_step_details() {
        let filter = std::env::var("SL_MS_FILTER").unwrap_or_default();
        for c in load_cases(CaseSuite::SecurityConformance).expect("cases") {
            if c.runner != "multi_step_journal" || !c.id.contains(&filter) {
                continue;
            }
            let o = super::run_multi_step_journal(&c);
            let mark = if c.expected.matches(&o) { "ok  " } else { "FAIL" };
            println!("{mark} {} want {} got {} :: {}", c.id, c.expected, o, o.detail);
        }
    }
}
