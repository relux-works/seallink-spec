//! Runners for SPEC-06 invocation admission & two-phase execution (sl-exec), RUNNERS.md §4.6:
//! `invocation`, `two_phase_commit`, `commit_edge`, `single_use_anti_dos`,
//! `sibling_rows_replay`, `restart_recovery`.

use crate::case::Case;
use crate::config::VerifierConfig;
use crate::outcome::{Expected, Outcome, Verdict};
use crate::registry::Registry;
use crate::runners::chain::chain_config;
use sl_chain::ChainView;
use sl_core::Value;
use sl_exec::{admit_and_reserve, commit_result, Admission, CommitOptions, CommitOutcome, ExecOptions, ExecutorConfig, FencedJournal, InvocationRequest, Refusal, WriteFault};
use sl_journal::PersistedJournal;

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("invocation", run_invocation);
    reg.register("two_phase_commit", run_two_phase_commit);
    reg.register("commit_edge", run_commit_edge);
    reg.register("single_use_anti_dos", run_single_use_anti_dos);
    reg.register("sibling_rows_replay", run_sibling_rows_replay);
    reg.register("restart_recovery", run_restart_recovery);
}

// ---------------------------------------------------------------------------
// Shared helpers (also used by `sessions`)
// ---------------------------------------------------------------------------

/// Executor options of a case's verifier (RUNNERS.md §2 defaults + overrides, §2.1 modules).
pub fn exec_options(cfg: &VerifierConfig) -> ExecOptions {
    ExecOptions {
        chain: chain_config(cfg),
        enabled_modules: cfg.enabled_modules.clone(),
        allowed_fido2_origins: cfg.allowed_fido2_origins.clone(),
        allow_window_only: cfg.allow_window_only,
        trusted_origin_issuer_pins: cfg.trusted_origin_issuer_pins.clone(),
        max_automaton_steps: cfg.max_automaton_steps,
        max_total_0x14_steps: cfg.max_total_0x14_steps,
        allow_reinstatement: cfg.allow_reinstatement,
        grant_recency_blocks: cfg.grant_recency_blocks,
    }
}

/// `Refusal` -> `REFUSE code`.
pub fn refusal(r: Refusal) -> Outcome {
    Outcome::refuse(r.code).with_detail(r.detail)
}

/// An admission outcome as a verdict (`Reserved` / `Cached` -> `ADMIT`, `Uncertain` -> `UNCERTAIN`).
pub fn admission_outcome(a: &Admission) -> Outcome {
    match a {
        Admission::Reserved(r) => Outcome::admit().with_detail(format!("reserved at pos {}", r.pos)),
        Admission::Cached(env) => Outcome::admit().with_detail(format!("cached receipt {}", sl_core::to_hex(&sl_core::content_addr(env)))),
        Admission::Uncertain => Outcome::uncertain(),
    }
}

/// Build the case journal: a runner `journal` snapshot (`FencedJournal.from_dict`), optionally
/// overlaid with an `external_witness` head `{journal_id, pos, commitment, active_write_token}`
/// and this executor's `write_token`.
// SPEC-GAP CONF-EX-G1
pub fn journal_from(j: &Value, external_witness: Option<&Value>, write_token: Option<u64>) -> Result<FencedJournal, Refusal> {
    let mut jv = j.clone();
    if let (Some(ew), Value::Object(m)) = (external_witness, &mut jv) {
        if let Some(id) = ew.get("journal_id") {
            m.insert("witness_journal_id", id.clone());
        }
        if let Some(p) = ew.get("pos") {
            m.insert("witness_pos", p.clone());
        }
        if let Some(c) = ew.get("commitment") {
            m.insert("witness_commitment", c.clone());
        }
        let active = ew.u64_of("active_write_token").unwrap_or(1) == write_token.unwrap_or(1);
        m.insert("write_token_active", Value::Bool(active));
    }
    FencedJournal::from_value(&jv)
}

/// A fresh journal for `journal_id` (hex64).
pub fn fresh_journal(case: &Case, key: &str) -> Result<FencedJournal, Outcome> {
    let jid = case.input_str(key).and_then(sl_core::hex32).ok_or_else(|| Outcome::harness_error(format!("{key}: expected hex64")))?;
    Ok(FencedJournal::new(jid))
}

/// Serialize the journal (entries + receipt store + witness head) and replay it into a fresh
/// `FencedJournal` (witness-verified restart, SPEC-06 §6 item 6).
pub fn restart(j: &FencedJournal, drop_receipts: bool) -> Result<FencedJournal, Refusal> {
    let mut img: PersistedJournal = j.export();
    if drop_receipts {
        img.receipt_store.clear();
    }
    FencedJournal::restore(&img, true)
}

/// Raw hex input decoded (`None` if absent; `Err` if malformed).
pub fn hex_input(v: Option<&Value>) -> Result<Option<Vec<u8>>, String> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => sl_core::from_hex(s).map(Some).ok_or_else(|| "malformed hex".to_string()),
        Some(_) => Err("expected hex string".into()),
    }
}

/// One invocation request built from an inputs object (`invocation`, `bundle`, `use_txid`,
/// `actual_message_meta`, `raw_message_hex`).
pub struct InvInputs {
    pub invocation: Option<Value>,
    pub bundle: Option<Value>,
    pub use_txid: Option<String>,
    pub meta: Option<Value>,
    pub raw: Option<Vec<u8>>,
}

impl InvInputs {
    pub fn from(v: &Value) -> Result<InvInputs, String> {
        Ok(InvInputs {
            invocation: v.get("invocation").cloned(),
            bundle: v.get("bundle").cloned(),
            use_txid: v.str_of("use_txid").map(String::from),
            meta: v.get("actual_message_meta").cloned(),
            raw: hex_input(v.get("raw_message_hex"))?,
        })
    }
    pub fn request(&self, fault: Option<WriteFault>) -> InvocationRequest<'_> {
        InvocationRequest {
            invocation: self.invocation.as_ref(),
            bundle: self.bundle.as_ref(),
            use_txid: self.use_txid.as_deref(),
            actual_message_meta: self.meta.as_ref(),
            raw_message: self.raw.as_deref(),
            fault,
        }
    }
}

fn write_fault(case: &Case) -> Result<Option<WriteFault>, String> {
    Ok(match case.input_str("write_race") {
        None => None,
        Some("fence") => Some(WriteFault::Fence),
        Some("drift") => Some(WriteFault::Drift),
        Some("value_err") => Some(WriteFault::HostError),
        Some(o) => return Err(format!("unknown write_race {o:?}")),
    })
}

// ---------------------------------------------------------------------------
// invocation
// ---------------------------------------------------------------------------

/// `invocation`: `verify_invocation(...)` (the full 12-step admission ending in the Phase-1
/// reservation).
fn run_invocation(case: &Case) -> Outcome {
    let cfg = case.config();
    let opts = exec_options(&cfg);
    let view = ChainView::from_value(case.input("chain").unwrap_or(&Value::Null));
    let exec = ExecutorConfig::from_value(case.input("executor_cfg").unwrap_or(&Value::Null));
    let mut journal = match journal_from(case.input("journal").unwrap_or(&Value::Null), case.input("external_witness"), case.input_u64("write_token")) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let ii = match InvInputs::from(&case.inputs) {
        Ok(i) => i,
        Err(e) => return Outcome::harness_error(e),
    };
    let fault = match write_fault(case) {
        Ok(f) => f,
        Err(e) => return Outcome::harness_error(e),
    };
    let closures_before = journal.state().closures.len();
    let out = match admit_and_reserve(&view, &exec, &opts, &mut journal, &ii.request(fault)) {
        Ok(a) => admission_outcome(&a),
        Err(r) => refusal(r),
    };
    if case.input_bool_or("expect_zero_writes", false) && journal.writes() != 0 {
        return Outcome::harness_error(format!("expected zero journal writes, got {} ({out})", journal.writes()));
    }
    if case.input_bool_or("expect_zero_closures", false) && journal.state().closures.len() != closures_before {
        return Outcome::harness_error(format!("expected zero closures written ({out})"));
    }
    out
}

// ---------------------------------------------------------------------------
// two_phase_commit / commit_edge
// ---------------------------------------------------------------------------

struct Fixture {
    opts: ExecOptions,
    view: ChainView,
    exec: ExecutorConfig,
}

impl Fixture {
    fn of(case: &Case) -> Fixture {
        let cfg = case.config();
        Fixture {
            opts: exec_options(&cfg),
            view: ChainView::from_value(case.input("chain").unwrap_or(&Value::Null)),
            exec: ExecutorConfig::from_value(case.input("executor_cfg").unwrap_or(&Value::Null)),
        }
    }
    fn admit(&self, j: &mut FencedJournal, ii: &InvInputs) -> Result<Admission, Refusal> {
        admit_and_reserve(&self.view, &self.exec, &self.opts, j, &ii.request(None))
    }
    fn commit(&self, j: &mut FencedJournal, receipt: &Value, aqu: Option<&Value>, gid: Option<&str>) -> Result<CommitOutcome, Refusal> {
        commit_result(&self.exec, &self.opts, j, receipt, &CommitOptions { actual_quota_usage: aqu, expected_grant_id: gid })
    }
}

/// Outcome of an admission for comparison with a sub-step expectation.
fn adm(r: &Result<Admission, Refusal>) -> Outcome {
    match r {
        Ok(a) => admission_outcome(a),
        Err(e) => refusal(e.clone()),
    }
}

fn cmt(r: &Result<CommitOutcome, Refusal>) -> Outcome {
    match r {
        Ok(CommitOutcome::Committed { pos, .. }) => Outcome::admit().with_detail(format!("settled at pos {pos}")),
        Ok(CommitOutcome::Idempotent) => Outcome::admit().with_detail("idempotent"),
        Err(e) => refusal(e.clone()),
    }
}

fn is_admit(o: &Outcome) -> bool {
    o.verdict == Verdict::Admit
}

/// Check `check_balances` assertions `[{scope, qkey, bucket_id, expected}]`.
pub fn check_balances(j: &FencedJournal, v: Option<&Value>) -> Result<(), String> {
    let Some(a) = v.and_then(Value::as_array) else { return Ok(()) };
    for b in a {
        let (Some(s), Some(q), Some(bk)) = (b.str_of("scope"), b.str_of("qkey"), b.str_of("bucket_id")) else {
            return Err(format!("malformed check_balances entry {b}"));
        };
        let exp = b.get("expected").and_then(Value::as_u128).ok_or_else(|| format!("check_balances entry without expected: {b}"))?;
        let got = j.state().quota_used(s, q, bk);
        if got != exp {
            return Err(format!("balance {s} {q} {bk}: expected {exp}, got {got}"));
        }
    }
    Ok(())
}

/// `two_phase_commit`: Phase 1 `admit_and_reserve()` -> optional pre-commit retry (`UNCERTAIN`,
/// 0 writes) -> Phase 2 `commit_result(receipt_env)` -> witness-verified restart -> post-restart
/// retry idempotency (cached receipt, 0 writes). The first non-`ADMIT` outcome is the verdict.
// SPEC-GAP CONF-EX-G2
fn run_two_phase_commit(case: &Case) -> Outcome {
    let fx = Fixture::of(case);
    let mut j = match fresh_journal(case, "journal_id") {
        Ok(j) => j,
        Err(o) => return o,
    };
    let ii = match InvInputs::from(&case.inputs) {
        Ok(i) => i,
        Err(e) => return Outcome::harness_error(e),
    };
    let o = adm(&fx.admit(&mut j, &ii));
    if !is_admit(&o) {
        return o;
    }
    if case.input_bool_or("retry_before_commit", false) {
        let w = j.writes();
        let o = adm(&fx.admit(&mut j, &ii));
        if j.writes() != w {
            return Outcome::harness_error("pre-commit retry wrote to the journal");
        }
        if !is_admit(&o) {
            return o;
        }
    }
    let Some(receipt) = case.input("receipt_env") else {
        return Outcome::admit().with_detail("no receipt_env");
    };
    let o = cmt(&fx.commit(&mut j, receipt, case.input("actual_quota_usage"), None));
    if !is_admit(&o) {
        return o;
    }
    let mut j2 = match restart(&j, case.input_bool_or("drop_receipt_blob_on_restart", false)) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let w = j2.writes();
    let r = fx.admit(&mut j2, &ii);
    if j2.writes() != w {
        return Outcome::harness_error("post-restart retry wrote to the journal");
    }
    match &r {
        Ok(Admission::Cached(env)) => {
            if let Some(exp) = case.input_str("expect_cached_receipt_ca") {
                let got = sl_core::to_hex(&sl_core::content_addr(env));
                if got != exp {
                    return Outcome::harness_error(format!("cached receipt {got} != expected {exp}"));
                }
            }
            Outcome::admit()
        }
        Ok(a) => Outcome::harness_error(format!("post-restart retry returned {}", admission_outcome(a))),
        Err(e) => refusal(e.clone()),
    }
}

fn want_of(v: &Value) -> Option<Expected> {
    Expected::from_members(v, "want_verdict", "want_refusal")
}

/// `commit_edge`: edge cases of `admit_and_reserve()` + `commit_result()`: Phase 1 (unless
/// `skip_phase1`, optionally followed by a `self_contained_restart`), the primary commit, an
/// optional `second_receipt_env`, the primary post-conditions (`admit_replay_after_p2`,
/// `expect_total_entries`, `expect_head_commitment`, `expect_settlement_order`,
/// `expect_settlement_recorded_at`), then `extra_commits[]` (each with its own expectation),
/// `expect_single_use_closure_count`, and finally `post_restart_new_invocation` whose outcome is
/// the verdict.
// SPEC-GAP CONF-EX-G3
fn run_commit_edge(case: &Case) -> Outcome {
    let fx = Fixture::of(case);
    let mut j = match fresh_journal(case, "journal_id") {
        Ok(j) => j,
        Err(o) => return o,
    };
    let ii = match InvInputs::from(&case.inputs) {
        Ok(i) => i,
        Err(e) => return Outcome::harness_error(e),
    };
    if !case.input_bool_or("skip_phase1", false) {
        let o = adm(&fx.admit(&mut j, &ii));
        if !is_admit(&o) {
            return o;
        }
        if case.input_bool_or("self_contained_restart", false) {
            j = match restart(&j, false) {
                Ok(j) => j,
                Err(r) => return refusal(r),
            };
        }
    }
    let Some(receipt) = case.input("receipt_env") else { return Outcome::harness_error("missing receipt_env") };
    let gid = case.input_str("override_grant_id");
    let o = cmt(&fx.commit(&mut j, receipt, case.input("actual_quota_usage"), gid));
    if !is_admit(&o) {
        return o;
    }
    if let Some(second) = case.input("second_receipt_env") {
        let w = j.writes();
        let r = fx.commit(&mut j, second, case.input("actual_quota_usage"), gid);
        let o = cmt(&r);
        if !is_admit(&o) {
            return o;
        }
        if matches!(r, Ok(CommitOutcome::Idempotent)) && j.writes() != w {
            return Outcome::harness_error("idempotent second commit wrote to the journal");
        }
    }
    if let Some(a) = case.input("admit_replay_after_p2") {
        let w = j.writes();
        let o = adm(&fx.admit(&mut j, &ii));
        if let Some(want) = want_of(a) {
            if !want.matches(&o) {
                return Outcome::harness_error(format!("admit_replay_after_p2: want {want}, got {o} ({})", o.detail));
            }
        }
        if j.writes() != w {
            return Outcome::harness_error("admit replay after phase 2 wrote to the journal");
        }
    }
    if let Some(n) = case.input_u64("expect_total_entries") {
        if j.pos() != n {
            return Outcome::harness_error(format!("total entries {} != {n}", j.pos()));
        }
    }
    if let Some(h) = case.input_str("expect_head_commitment") {
        let got = j.commitment().map(|c| sl_core::to_hex(&c)).unwrap_or_default();
        if got != h {
            return Outcome::harness_error(format!("head commitment {got} != {h}"));
        }
    }
    let last_settlement = j.entries().iter().rev().find(|e| e.str_of("kind") == Some("settlement")).and_then(|e| e.get("body")).cloned();
    if let Some(order) = case.input("expect_settlement_order").and_then(Value::as_array) {
        let got: Vec<String> = last_settlement
            .as_ref()
            .map(|b| {
                b.arr_of("settlements")
                    .iter()
                    .map(|l| format!("{}:{}:{}:{}", l.str_of("account").unwrap_or_default(), l.u64_of("row_ordinal").map(|o| o.to_string()).unwrap_or_default(), l.str_of("quota_kind").unwrap_or_default(), l.str_of("unit").unwrap_or_default()))
                    .collect()
            })
            .unwrap_or_default();
        let want: Vec<String> = order.iter().filter_map(|x| x.as_str().map(String::from)).collect();
        if got != want {
            return Outcome::harness_error(format!("settlement order {got:?} != {want:?}"));
        }
    }
    if let Some(t) = case.input_u64("expect_settlement_recorded_at") {
        let got = last_settlement.as_ref().and_then(|b| b.u64_of("recorded_at"));
        if got != Some(t) {
            return Outcome::harness_error(format!("settlement recorded_at {got:?} != {t}"));
        }
    }
    for (i, x) in case.input_array("extra_commits").iter().enumerate() {
        if x.bool_of("restart_before") == Some(true) {
            j = match restart(&j, false) {
                Ok(j) => j,
                Err(r) => return refusal(r),
            };
        }
        let Some(re) = x.get("receipt_env") else { return Outcome::harness_error(format!("extra_commits[{i}] without receipt_env")) };
        let w = j.writes();
        let o = cmt(&fx.commit(&mut j, re, x.get("actual_quota_usage"), None));
        let label = x.str_of("label").unwrap_or_default();
        if let Some(want) = want_of(x) {
            if !want.matches(&o) {
                return Outcome::harness_error(format!("extra_commits[{i}] {label}: want {want}, got {o} ({})", o.detail));
            }
        } else if !is_admit(&o) {
            return o;
        }
        if x.bool_of("expect_zero_writes") == Some(true) && j.writes() != w {
            return Outcome::harness_error(format!("extra_commits[{i}] {label}: expected zero writes"));
        }
        if let Some(p) = x.u64_of("expect_pos") {
            if j.pos() != p {
                return Outcome::harness_error(format!("extra_commits[{i}] {label}: pos {} != {p}", j.pos()));
            }
        }
        if let Err(e) = check_balances(&j, x.get("check_balances")) {
            return Outcome::harness_error(format!("extra_commits[{i}] {label}: {e}"));
        }
    }
    if let Some(n) = case.input_u64("expect_single_use_closure_count") {
        let got = j.entries().iter().filter(|e| e.str_of("kind") == Some("settlement") && e.get("body").and_then(|b| b.bool_of("single_use_consumed")) == Some(true)).count() as u64;
        if got != n {
            return Outcome::harness_error(format!("single-use consumption recorded {got} times, expected {n}"));
        }
    }
    if let Some(ni) = case.input("post_restart_new_invocation") {
        let mut j2 = match restart(&j, false) {
            Ok(j) => j,
            Err(r) => return refusal(r),
        };
        let nii = match InvInputs::from(&merge_inputs(&case.inputs, ni)) {
            Ok(i) => i,
            Err(e) => return Outcome::harness_error(e),
        };
        let w = j2.writes();
        let o = adm(&fx.admit(&mut j2, &nii));
        if !is_admit(&o) && j2.writes() != w {
            return Outcome::harness_error("refused post-restart invocation wrote to the journal");
        }
        return o;
    }
    Outcome::admit()
}

/// `post_restart_new_invocation` may be a bare invocation envelope or an inputs object.
fn merge_inputs(base: &Value, ni: &Value) -> Value {
    let mut m = base.as_object().cloned().unwrap_or_default();
    if ni.get("payload").is_some() {
        m.insert("invocation", ni.clone());
    } else if let Some(o) = ni.as_object() {
        for (k, v) in o.iter() {
            m.insert(k.clone(), v.clone());
        }
    }
    Value::Object(m)
}

// ---------------------------------------------------------------------------
// single_use_anti_dos
// ---------------------------------------------------------------------------

/// `single_use_anti_dos`: a foreign `0x11` presentation refuses `SEAL_SPENT` with zero journal
/// writes, leaving the real grantee's `good_invocation` + `good_use_txid` able to `ADMIT`.
fn run_single_use_anti_dos(case: &Case) -> Outcome {
    let fx = Fixture::of(case);
    let mut j = match fresh_journal(case, "journal_id") {
        Ok(j) => j,
        Err(o) => return o,
    };
    let mk = |inv: &str, utx: &str| -> Result<InvInputs, String> {
        let mut m = case.inputs.as_object().cloned().unwrap_or_default();
        m.insert("invocation", case.input(inv).cloned().unwrap_or(Value::Null));
        m.insert("use_txid", case.input(utx).cloned().unwrap_or(Value::Null));
        InvInputs::from(&Value::Object(m))
    };
    let (foreign, good) = match (mk("foreign_invocation", "foreign_use_txid"), mk("good_invocation", "good_use_txid")) {
        (Ok(f), Ok(g)) => (f, g),
        (Err(e), _) | (_, Err(e)) => return Outcome::harness_error(e),
    };
    let o = adm(&fx.admit(&mut j, &foreign));
    if o.refusal.as_deref() != Some("SEAL_SPENT") {
        return Outcome::harness_error(format!("foreign 0x11 presentation: expected REFUSE/SEAL_SPENT, got {o} ({})", o.detail));
    }
    if j.writes() != 0 {
        return Outcome::harness_error("foreign 0x11 presentation wrote to the journal");
    }
    adm(&fx.admit(&mut j, &good))
}

// ---------------------------------------------------------------------------
// sibling_rows_replay / restart_recovery
// ---------------------------------------------------------------------------

/// Run one sequential invocation step (`{invocation, bundle, chain?, want_verdict, want_refusal,
/// receipt_env?, actual_quota_usage?, expect_zero_writes?, expect_cached_receipt_ca?, ...}`).
fn run_step(fx: &Fixture, j: &mut FencedJournal, case_inputs: &Value, step: &Value, idx: usize) -> Result<(), Outcome> {
    let label = step.str_of("label").unwrap_or_default().to_string();
    let view = match step.get("chain") {
        Some(c) => ChainView::from_value(c),
        None => fx.view.clone(),
    };
    let merged = merge_inputs(case_inputs, step);
    let ii = InvInputs::from(&merged).map_err(Outcome::harness_error)?;
    let w = j.writes();
    let r = admit_and_reserve(&view, &fx.exec, &fx.opts, j, &ii.request(None));
    let mut o = adm(&r);
    if let (Ok(Admission::Reserved(_)), Some(re)) = (&r, step.get("receipt_env")) {
        let c = commit_result(&fx.exec, &fx.opts, j, re, &CommitOptions { actual_quota_usage: step.get("actual_quota_usage"), expected_grant_id: None });
        o = cmt(&c);
    }
    if let (Ok(Admission::Cached(env)), Some(exp)) = (&r, step.str_of("expect_cached_receipt_ca")) {
        let got = sl_core::to_hex(&sl_core::content_addr(env));
        if got != exp {
            return Err(Outcome::harness_error(format!("step {idx} {label}: cached receipt {got} != {exp}")));
        }
    }
    if let Some(want) = want_of(step) {
        if !want.matches(&o) {
            return Err(Outcome::harness_error(format!("step {idx} {label}: want {want}, got {o} ({})", o.detail)));
        }
    }
    if step.bool_of("expect_zero_writes") == Some(true) && j.writes() != w {
        return Err(Outcome::harness_error(format!("step {idx} {label}: expected zero writes, got {}", j.writes() - w)));
    }
    Ok(())
}

/// `sibling_rows_replay`: sequential sibling-row invocation steps, then replay of the persisted
/// entries into a fresh journal; exact `(scope, qkey, bucket_id)` balances on both journals.
fn run_sibling_rows_replay(case: &Case) -> Outcome {
    let fx = Fixture::of(case);
    let mut j = match journal_from(case.input("journal").unwrap_or(&Value::Null), None, None) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    for (i, s) in case.input_array("steps").iter().enumerate() {
        if let Err(o) = run_step(&fx, &mut j, &case.inputs, s, i) {
            return o;
        }
    }
    if let Err(e) = check_balances(&j, case.input("check_balances")) {
        return Outcome::harness_error(format!("live journal: {e}"));
    }
    let j2 = match restart(&j, false) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    if let Err(e) = check_balances(&j2, case.input("check_balances")) {
        return Outcome::harness_error(format!("replayed journal: {e}"));
    }
    if j2.state().quotas_used != j.state().quotas_used {
        return Outcome::harness_error("replayed quota balances differ from live balances");
    }
    Outcome::admit()
}

/// `restart_recovery`: `pre_restart_steps`, serialize entries + receipt store, replay into a
/// fresh journal asserting identical commitment / pos / quotas / watermarks / receipts, then
/// `post_restart_steps`.
fn run_restart_recovery(case: &Case) -> Outcome {
    let fx = Fixture::of(case);
    let mut j = match fresh_journal(case, "journal_id") {
        Ok(j) => j,
        Err(o) => return o,
    };
    for (i, s) in case.input_array("pre_restart_steps").iter().enumerate() {
        if let Err(o) = run_step(&fx, &mut j, &case.inputs, s, i) {
            return o;
        }
    }
    let mut j2 = match restart(&j, false) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    if j2.commitment() != j.commitment() || j2.pos() != j.pos() {
        return Outcome::harness_error("replayed head differs");
    }
    let (a, b) = (j.state(), j2.state());
    if a.quotas_used != b.quotas_used || a.quota_watermarks != b.quota_watermarks || a.receipts != b.receipts {
        return Outcome::harness_error("replayed quotas / watermarks / receipts differ");
    }
    for (i, s) in case.input_array("post_restart_steps").iter().enumerate() {
        if let Err(o) = run_step(&fx, &mut j2, &case.inputs, s, i) {
            return o;
        }
    }
    Outcome::admit()
}
