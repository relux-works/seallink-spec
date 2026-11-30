//! `vectors/trace-03-delegation-pool-single-use.json` — depth-2 delegation (R8.5 / R8.6),
//! atomic dual-account (`own` + `row`) reservation / settlement and rollback, `0x11` single-use
//! consumption, crash `UNCERTAIN` + witness-verified restart, replay idempotency, new-nonce
//! replay refusal and issuer branch-1 revocation.
//!
//! Sub-traces run from the initial chain state; `chain_patch` / `confirm_use_tx_patch` apply
//! cumulatively inside the sub-trace that carries them (SPEC-GAP CONF-TR-G4). Journals are fresh
//! `FencedJournal`s named by the document: `station_a_journal_id` (child 1 steps a, c–f),
//! `station_a_crash_journal_id` (step b), `station_b_journal_id` (child 2),
//! `station_a_rollback_journal_id` (rollback); every expected entry must name its journal.
//! Presentation bundles are `{grants: [parent_grant, child]}`.
//!
//! Sections and checks:
//! * `fixtures` — every fixture field ([`util::check_fixtures`]);
//! * `r85_r86` — the parent's R8.5 aggregate demand per quota tuple equals `computed_totals`,
//!   `pool_max_calls` / `pool_max_bytes` equal the parent's pools, `passed` equals
//!   `check_pool_budget`, R8.6 disjointness of the parent; the negative parents (wire-valid
//!   envelopes) refuse with their `expected_refusal` through R8.5 then R8.6;
//! * `child1:*` — the `0x11` use transaction and frame (`use_txid_wrapper`,
//!   `use_opreturn_0x11_hex`, commitment = `content_addr(invocation)`), the arguments schema, and
//!   steps a–f (mempool `CHAIN_DEPTH_INSUFFICIENT` with zero writes; crash: exact reservation
//!   entries, restart, `UNCERTAIN` with zero writes, retained reservation and unsettled line
//!   count; confirmed execution: exact reservation + settlement entries via `commit_result`
//!   with `actual_quota_usage`, receipt members, settled balances; unauthenticated replay
//!   `WIRE_SIGNATURE` before the cache; authenticated replay returning the cached receipt with
//!   zero writes; new-nonce replay `INVOKE_REPLAY`);
//! * `child2` — issuer branch-1 spend observation (`SEAL_SPENT`, exact closure entry,
//!   `issuer_branch_1_spend_txid`) and the subsequent `GRANT_CLOSED` with zero writes;
//! * `rollback` — `QUOTA_EXCEEDED` with zero journal writes and unchanged balances on the
//!   station-A rollback journal.

use crate::config::VerifierConfig;
use crate::direct::DirectResult;
use crate::outcome::{Expected, Outcome, Verdict};
use crate::runners::exec::{admission_outcome, exec_options, restart};
use crate::traces::util::{self, ca_hex, check_anchor, check_fixtures, check_head, check_journal_write, check_outcome, check_refusal, check_schema, obj, oid_hex, refusal, ChainState};
use sl_chain::FencedJournal;
use sl_core::{Map, Value};
use sl_exec::delegation::{check_pool_budget, check_row_disjointness};
use sl_exec::{admit_and_reserve, commit_result, Admission, CommitOptions, ExecOptions, ExecutorConfig, Grant, InvocationRequest, Refusal};
use std::collections::BTreeMap;

struct Trace<'a> {
    doc: &'a Value,
    res: DirectResult,
    cfg: VerifierConfig,
    opts: ExecOptions,
    initial: ChainState,
}

fn bundle(parent: &Value, child: &Value) -> Value {
    let mut m = Map::new();
    m.insert("grants", Value::Array(vec![obj(parent).clone(), obj(child).clone()]));
    Value::Object(m)
}

/// Fresh journal named by the document member `key` (hex64).
fn journal_named(doc: &Value, key: &str) -> Result<FencedJournal, String> {
    let jid = doc.str_of(key).and_then(sl_core::hex32).ok_or_else(|| format!("{key}: expected hex64"))?;
    Ok(FencedJournal::new(jid))
}

/// R8.5 aggregate demand `sum_g rows(g) * cap(g, q)` keyed `kind|resource|unit|window`.
// SPEC-GAP CONF-TR-G5: computed here from SPEC-06 R8.5 (sl-exec exposes only the pass/fail check).
fn r85_demand(parent: &Value) -> BTreeMap<String, u128> {
    let mut out = BTreeMap::new();
    let d = sl_core::payload_of(parent).get("delegate").cloned().unwrap_or(Value::Null);
    for g in d.arr_of("groups") {
        let rows: u128 = g.arr_of("ranges").iter().filter_map(|r| r.u64_of("count")).map(u128::from).sum();
        for c in g.get("template").map(|t| t.arr_of("capabilities")).unwrap_or(&[]) {
            for q in c.arr_of("quotas") {
                let k = format!("{}|{}|{}|{}", q.str_of("kind").unwrap_or_default(), q.str_of("resource").unwrap_or_default(), q.str_of("unit").unwrap_or_default(), q.str_of("window").unwrap_or_default());
                let mx = q.str_of("max").and_then(sl_core::parse_uint64_str).map(u128::from).unwrap_or(0);
                *out.entry(k).or_insert(0) += rows * mx;
            }
        }
    }
    out
}

/// `scope|qkey -> used` summed over buckets (the `expected_settled_balances` key format).
// SPEC-GAP CONF-TR-G7
fn balances(j: &FencedJournal) -> BTreeMap<String, u128> {
    let mut out = BTreeMap::new();
    for ((scope, qkey, _bucket), used) in &j.state().quotas_used {
        *out.entry(format!("{scope}|{qkey}")).or_insert(0) += *used;
    }
    out
}

fn adm(r: &Result<Admission, Refusal>) -> Outcome {
    match r {
        Ok(a) => admission_outcome(a),
        Err(e) => refusal(e.clone()),
    }
}

impl<'a> Trace<'a> {
    fn exec(&self, key: &str) -> ExecutorConfig {
        ExecutorConfig::from_value(self.doc.get(key).unwrap_or(&Value::Null))
    }

    fn invoke(&self, chain: &ChainState, exec: &ExecutorConfig, j: &mut FencedJournal, bundle: &Value, inv: &Value) -> Result<Admission, Refusal> {
        let req = InvocationRequest { invocation: Some(obj(inv)), bundle: Some(bundle), ..Default::default() };
        admit_and_reserve(&chain.view, exec, &self.opts, j, &req)
    }

    fn r85_r86(&mut self) {
        let s = "r85_r86";
        let doc = self.doc;
        let parent = obj(doc.get("parent_grant").unwrap_or(&Value::Null));
        let b = doc.get("r85_aggregate_budget").cloned().unwrap_or(Value::Null);
        let demand = r85_demand(parent);
        let want: BTreeMap<String, u128> = b.get("computed_totals").and_then(Value::as_object).map(|m| m.iter().filter_map(|(k, v)| v.as_u128().map(|n| (k.clone(), n))).collect()).unwrap_or_default();
        self.res.eq(s, "r85:computed_totals", demand, want);
        let pools = sl_core::payload_of(parent).get("delegate").map(|d| d.arr_of("pools").to_vec()).unwrap_or_default();
        let pool_sum = |unit: &str| pools.iter().filter(|p| p.str_of("unit") == Some(unit)).filter_map(|p| p.str_of("max").and_then(sl_core::parse_uint64_str)).map(u128::from).sum::<u128>();
        self.res.eq(s, "r85:pool_max_calls", Some(pool_sum("calls")), b.get("pool_max_calls").and_then(Value::as_u128));
        self.res.eq(s, "r85:pool_max_bytes", Some(pool_sum("bytes")), b.get("pool_max_bytes").and_then(Value::as_u128));
        let pg = Grant::new(parent.clone());
        let r = check_pool_budget(&pg);
        self.res.eq(s, "r85:passed", Some(r.is_ok()), b.bool_of("passed"));
        let r = check_row_disjointness(&pg);
        self.res.check(s, "r86:parent_disjoint", r.is_ok(), r.err().map(|e| e.to_string()).unwrap_or_default());
        for key in ["r85_negative_parent", "r86_negative_parent"] {
            let Some(neg) = doc.get(key) else { continue };
            let g = obj(neg);
            let w = sl_wire::verify_wire_value(g, &self.opts.wire_typed("seallink-grant/1"));
            self.res.check(s, format!("{key}:wire"), w.is_ok(), w.err().map(|e| format!("{}: {}", e.code, e.detail)).unwrap_or_default());
            let gg = Grant::new(g.clone());
            let o = match check_pool_budget(&gg).and_then(|_| check_row_disjointness(&gg)) {
                Ok(()) => Outcome::admit(),
                Err(e) => refusal(e),
            };
            check_refusal(&mut self.res, s, &format!("{key}:refusal"), neg.str_of("expected_refusal"), &o);
        }
    }

    fn child1(&mut self) -> Option<FencedJournal> {
        let doc = self.doc;
        let t = doc.get("child_1_trace").cloned().unwrap_or(Value::Null);
        let parent = doc.get("parent_grant").unwrap_or(&Value::Null);
        let child = doc.get("child_1_single_use").unwrap_or(&Value::Null);
        let bundle = bundle(parent, child);
        let exec = self.exec("station_a_config");
        let inv = t.get("invocation").cloned().unwrap_or(Value::Null);
        let mut chain = self.initial.clone();
        // 0x11 use transaction and frame.
        let s = "child1:use";
        let use_txid = t.str_of("use_txid_wrapper").unwrap_or_default().to_string();
        let ca = sl_core::content_addr(obj(&inv));
        util::check_frame(&mut self.res, s, "use_tx_mempool", &chain, &use_txid, t.str_of("use_opreturn_0x11_hex"), (0x11, &ca));
        let in_mempool = chain.view.tx(&use_txid).is_some_and(|tx| !chain.view.is_confirmed(tx));
        self.res.check(s, "use_tx_mempool:unconfirmed", in_mempool, "use transaction already confirmed before step a");
        if let Some(schema) = t.str_of("profile_args_schema") {
            let args = sl_core::payload_of(obj(&inv)).get("arguments").cloned().unwrap_or(Value::Null);
            check_schema(&mut self.res, s, "arguments:profile_args_schema", schema, &args);
        }
        // a: use transaction still in the mempool.
        let s = "child1:a";
        let sa = t.get("step_a_mempool_unconfirmed").cloned().unwrap_or(Value::Null);
        let mut jc = match journal_named(doc, "station_a_journal_id") {
            Ok(j) => j,
            Err(e) => {
                self.res.fail(s, "journal", e);
                return None;
            }
        };
        let o = adm(&self.invoke(&chain, &exec, &mut jc, &bundle, &inv));
        check_outcome(&mut self.res, s, "invocation", &sa, &o);
        self.res.eq(s, "zero_journal_writes", jc.pos(), 0);
        // The use transaction confirms.
        if let Some(p) = doc.get("confirm_use_tx_patch") {
            chain.patch(p);
        }
        check_anchor(&mut self.res, "child1:use", "use_tx_confirmed", &chain, &use_txid, None, (0x11, &ca));
        // b: crash in the effect window, restart, retry -> uncertain.
        let s = "child1:b";
        let sb = t.get("step_b_crash_in_effect_window").cloned().unwrap_or(Value::Null);
        let writes = sb.arr_of("crash_journal_writes").to_vec();
        match journal_named(doc, "station_a_crash_journal_id") {
            Ok(mut jb) => {
                let r = self.invoke(&chain, &exec, &mut jb, &bundle, &inv);
                self.res.check(s, "phase1_reserved", matches!(r, Ok(Admission::Reserved(_))), format!("{}", adm(&r)));
                if let Ok(Admission::Reserved(rsv)) = &r {
                    self.res.eq(s, "reservation:use_txid", rsv.use_txid.clone(), Some(use_txid.clone()));
                }
                for (i, w) in writes.iter().enumerate() {
                    check_journal_write(&mut self.res, s, &format!("crash_journal_writes[{i}]"), &jb, w);
                }
                self.res.eq(s, "crash_journal_writes:count", jb.pos(), writes.len() as u64);
                match restart(&jb, false) {
                    Ok(mut jr) => {
                        self.res.eq(s, "restart:head", jr.commitment(), jb.commitment());
                        let w0 = jr.pos();
                        let r2 = self.invoke(&chain, &exec, &mut jr, &bundle, &inv);
                        let o2 = adm(&r2);
                        let want = sb.str_of("expected_verdict_after_restart").and_then(Verdict::parse).map(|v| Expected { verdict: v, refusal: None });
                        self.res.check(s, "verdict_after_restart", want.as_ref().is_some_and(|w| w.matches(&o2)), format!("want {want:?}, got {o2}"));
                        let outcome = match &r2 {
                            Ok(Admission::Uncertain) => "uncertain",
                            Ok(Admission::Cached(_)) => "cached",
                            Ok(Admission::Reserved(_)) => "reserved",
                            Err(_) => "refused",
                        };
                        self.res.eq(s, "expected_outcome", Some(outcome.to_string()), sb.str_of("expected_outcome").map(String::from));
                        self.res.eq(s, "zero_second_effect", jr.pos() == w0, sb.bool_of("zero_second_effect").unwrap_or(false));
                        let inv_id = oid_hex(obj(&inv));
                        let rec = jr.reservation(&inv_id).cloned();
                        self.res.eq(s, "reservation_retained", rec.is_some(), sb.bool_of("reservation_retained").unwrap_or(false));
                        let unsettled = rec.as_ref().filter(|r| !r.is_terminal()).map(|r| r.body.arr_of("reservations").len() as u64);
                        self.res.eq(s, "expected_unsettled_count", unsettled, sb.u64_of("expected_unsettled_count"));
                    }
                    Err(e) => self.res.fail(s, "restart", e.to_string()),
                }
            }
            Err(e) => self.res.fail(s, "journal", e),
        }
        // c: confirmed execution on a fresh journal.
        let s = "child1:c";
        let sc = t.get("step_c_confirmed_execute").cloned().unwrap_or(Value::Null);
        let chain_entries = sc.arr_of("journal_chain").to_vec();
        let r = self.invoke(&chain, &exec, &mut jc, &bundle, &inv);
        let mut o = adm(&r);
        let rfx = sc.get("receipt").cloned().unwrap_or(Value::Null);
        let receipt = obj(&rfx).clone();
        if let Ok(Admission::Reserved(rsv)) = &r {
            self.res.eq(s, "reservation:recorded_at", Some(rsv.recorded_at), sl_core::payload_of(&receipt).u64_of("recorded_at"));
            let c = commit_result(&exec, &self.opts, &mut jc, &receipt, &CommitOptions { actual_quota_usage: t.get("actual_quota_usage"), expected_grant_id: None });
            if let Err(e) = c {
                o = refusal(e);
            }
        }
        check_outcome(&mut self.res, s, "execute", &sc, &o);
        for (i, w) in chain_entries.iter().enumerate() {
            check_journal_write(&mut self.res, s, &format!("journal_chain[{i}]"), &jc, w);
        }
        self.res.eq(s, "journal_chain:count", jc.pos(), chain_entries.len() as u64);
        let want: BTreeMap<String, u128> = sc.get("expected_settled_balances").and_then(Value::as_object).map(|m| m.iter().filter_map(|(k, v)| v.as_u128().map(|n| (k.clone(), n))).collect()).unwrap_or_default();
        self.res.eq(s, "expected_settled_balances", balances(&jc), want);
        let p = sl_core::payload_of(&receipt);
        let sig = util::verify_receipt_signature(&receipt, &exec.key, &self.opts.wire());
        self.res.check(s, "receipt:signature", sig.is_ok(), sig.err().unwrap_or_default());
        self.res.eq(s, "receipt:invocation_id", p.str_of("invocation_id").map(String::from), Some(oid_hex(obj(&inv))));
        self.res.eq(s, "receipt:grant_id", p.str_of("grant_id").map(String::from), Some(oid_hex(obj(child))));
        self.res.eq(s, "receipt:result_sha256", p.str_of("result_sha256").map(String::from), sc.get("result_object").map(|r| ca_hex(obj(r))));
        self.res.eq(s, "receipt:tip_height", p.u64_of("tip_height"), chain.view.tip_height);
        self.res.eq(s, "receipt:tip_hash", p.str_of("tip_hash").map(String::from), chain.raw.str_of("tip_hash").map(String::from));
        self.res.eq(s, "receipt:recorded_at", p.u64_of("recorded_at"), chain.view.now);
        self.res.eq(s, "receipt:executor_name", p.str_of("executor_name").map(String::from), Some(exec.name.clone()));
        let usage = t.get("actual_quota_usage").and_then(Value::as_object).cloned().unwrap_or_default();
        for (k, v) in usage.iter() {
            let settled: Vec<u128> = p.arr_of("settlements").iter().filter(|l| format!("{}|{}|{}|{}", l.str_of("kind").unwrap_or_default(), l.str_of("resource").unwrap_or_default(), l.str_of("unit").unwrap_or_default(), l.str_of("window").unwrap_or_default()) == *k).filter_map(|l| l.str_of("settled").and_then(sl_core::parse_uint64_str)).map(u128::from).collect();
            self.res.check(s, format!("receipt:settled({k})"), !settled.is_empty() && settled.iter().all(|x| Some(*x) == v.as_u128()), format!("{settled:?} vs {v}"));
        }
        check_head(&mut self.res, s, "journal", &jc);
        // d: unauthenticated replay of the same invocation_id is refused before the cache.
        let s = "child1:d";
        let sd = t.get("step_d_unauthenticated_replay_rejected").cloned().unwrap_or(Value::Null);
        let w0 = jc.pos();
        let dinv = sd.get("invocation").cloned().unwrap_or(Value::Null);
        self.res.eq(s, "same_invocation_id", oid_hex(obj(&dinv)), oid_hex(obj(&inv)));
        let o = adm(&self.invoke(&chain, &exec, &mut jc, &bundle, &dinv));
        check_outcome(&mut self.res, s, "replay", &sd, &o);
        self.res.eq(s, "zero_journal_writes", jc.pos() - w0, 0);
        // e: authenticated replay returns the cached receipt.
        let s = "child1:e";
        let se = t.get("step_e_authenticated_replay_same_invocation_id").cloned().unwrap_or(Value::Null);
        let w0 = jc.pos();
        let r = self.invoke(&chain, &exec, &mut jc, &bundle, &inv);
        check_outcome(&mut self.res, s, "replay", &se, &adm(&r));
        let cached = match &r {
            Ok(Admission::Cached(env)) => Some(ca_hex(env)),
            _ => None,
        };
        self.res.eq(s, "cached_receipt_content_addr", cached.clone(), se.str_of("cached_receipt_content_addr").map(String::from));
        let behavior = if cached.is_some() && jc.pos() == w0 { "RETURN_CACHED_RECEIPT_ZERO_SECOND_EFFECT" } else { "OTHER" };
        self.res.eq(s, "expected_behavior", Some(behavior.to_string()), se.str_of("expected_behavior").map(String::from));
        // f: a new nonce for the consumed single-use grant.
        let s = "child1:f";
        let sf = t.get("step_f_new_nonce_replay").cloned().unwrap_or(Value::Null);
        let mut chain_f = chain.clone();
        if let Some(p) = sf.get("chain_patch") {
            chain_f.patch(p);
        }
        let w0 = jc.pos();
        let o = adm(&self.invoke(&chain_f, &exec, &mut jc, &bundle, sf.get("invocation").unwrap_or(&Value::Null)));
        check_outcome(&mut self.res, s, "replay", &sf, &o);
        self.res.eq(s, "zero_journal_writes", jc.pos() - w0, 0);
        Some(jc)
    }

    fn child2(&mut self) {
        let s = "child2";
        let doc = self.doc;
        let c2 = doc.get("child_2_issuer_revocation").cloned().unwrap_or(Value::Null);
        let parent = doc.get("parent_grant").unwrap_or(&Value::Null);
        let grant = c2.get("grant").cloned().unwrap_or(Value::Null);
        let bundle = bundle(parent, &grant);
        let exec = self.exec("station_b_config");
        let chain = self.initial.clone();
        let mut j = match journal_named(doc, "station_b_journal_id") {
            Ok(j) => j,
            Err(e) => return self.res.fail(s, "journal", e),
        };
        let o = adm(&self.invoke(&chain, &exec, &mut j, &bundle, c2.get("first_invocation").unwrap_or(&Value::Null)));
        check_refusal(&mut self.res, s, "first_observation_refusal", c2.str_of("first_observation_refusal"), &o);
        if let Some(jw) = c2.get("closure_journal_write") {
            check_journal_write(&mut self.res, s, "closure_journal_write", &j, jw);
        }
        let g = Grant::new(obj(&grant).clone());
        let rec = j.state().id_closure(sl_journal::IdKind::Grant, &g.id).cloned();
        self.res.eq(s, "closure:spend_txid", rec.and_then(|r| r.spend_txid), c2.str_of("issuer_branch_1_spend_txid").map(String::from));
        let spent_by = g.seal_outpoint().and_then(|(t, v)| chain.raw.get("txs")?.get(&t)?.get("outputs")?.get(&v.to_string())?.str_of("spent_by_txid").map(String::from));
        self.res.eq(s, "seal:spent_by_txid", spent_by, c2.str_of("issuer_branch_1_spend_txid").map(String::from));
        let w0 = j.pos();
        let o = adm(&self.invoke(&chain, &exec, &mut j, &bundle, c2.get("subsequent_invocation").unwrap_or(&Value::Null)));
        check_refusal(&mut self.res, s, "subsequent_request_refusal", c2.str_of("subsequent_request_refusal"), &o);
        self.res.eq(s, "subsequent:zero_journal_writes", j.pos() - w0, 0);
        check_head(&mut self.res, s, "journal", &j);
    }

    fn rollback(&mut self) {
        let s = "rollback";
        let doc = self.doc;
        let rb = doc.get("atomic_quota_rollback").cloned().unwrap_or(Value::Null);
        let parent = doc.get("parent_grant").unwrap_or(&Value::Null);
        let grant = rb.get("grant").cloned().unwrap_or(Value::Null);
        let bundle = bundle(parent, &grant);
        let exec = self.exec("station_a_config");
        let inv = rb.get("invocation").cloned().unwrap_or(Value::Null);
        if let Some(schema) = rb.str_of("profile_args_schema") {
            let args = sl_core::payload_of(obj(&inv)).get("arguments").cloned().unwrap_or(Value::Null);
            check_schema(&mut self.res, s, "arguments:profile_args_schema", schema, &args);
        }
        let chain = self.initial.clone();
        let mut j = match journal_named(doc, "station_a_rollback_journal_id") {
            Ok(j) => j,
            Err(e) => return self.res.fail(s, "journal", e),
        };
        let (w0, before) = (j.pos(), j.state().quotas_used.clone());
        let o = adm(&self.invoke(&chain, &exec, &mut j, &bundle, &inv));
        check_outcome(&mut self.res, s, "invocation", &rb, &o);
        self.res.eq(s, "expected_journal_writes", Some(j.pos() - w0), rb.u64_of("expected_journal_writes"));
        self.res.eq(s, "expected_balances_unchanged", Some(j.state().quotas_used == before), rb.bool_of("expected_balances_unchanged"));
    }
}

/// Execute the trace over the loaded vector document.
pub fn run(doc: &Value) -> DirectResult {
    let cfg = VerifierConfig::defaults();
    let opts = exec_options(&cfg);
    let initial = ChainState::new(doc.get("initial_chain_state").unwrap_or(&Value::Null));
    let mut t = Trace { doc, res: DirectResult::default(), cfg, opts, initial };
    let _ = &t.cfg;
    util::check_header(&mut t.res, doc, "trace-03-delegation-pool-single-use");
    check_fixtures(&mut t.res, doc);
    t.r85_r86();
    let _ = t.child1();
    t.child2();
    t.rollback();
    util::finish(t.res)
}
