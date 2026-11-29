//! The four sequential trace suites (`vectors/trace-0*.json`).
//!
//! `vectors/RUNNERS.md` §1 only names these files ("Sequential trace"); there is no execution
//! contract for them (SPEC-GAPS G-001 / G-043). Every assertion below states the reading of the
//! trace member it relies on. One "case" is one embedded object record or one scenario step.

use super::{eq_str, load_vectors, Report};
use crate::ensure;
use crate::grants::{self, Admission, Commit, CommitReq, InvReq};
use crate::hash::{content_addr, hex, object_id, sha256, signing_digest, unhex};
use crate::journal::Journal;
use crate::json::{jcs, jcs_string, Map, Value};
use crate::registry::Registry;
use crate::verifier::{Code, VCfg};
use crate::wire::{self, verify_sigset, SigCtx};

static NULL: Value = Value::Null;

fn is_record(v: &Value) -> bool {
    v.has("canonical_jcs") && v.has("object")
}

/// A member that is either a `{canonical_jcs, object, ...}` record or the bare object.
fn obj_of(v: &Value) -> &Value {
    if is_record(v) {
        v.get("object").unwrap_or(&NULL)
    } else {
        v
    }
}

/// Every `{canonical_jcs, content_addr, object, object_id, [signing_digest], [schema]}` record:
/// the three hashes (SPEC-01 §3) and closed-schema validity of `object`.
fn check_record(reg: &Registry, item: &Value) -> Result<(), String> {
    let obj = item.get("object").ok_or("object")?;
    eq_str("canonical_jcs", &jcs_string(obj), item.str_at("canonical_jcs").unwrap_or(""))?;
    if let Some(ca) = item.str_at("content_addr") {
        eq_str("content_addr", &hex(&content_addr(obj)), ca)?;
    }
    if let Some(id) = item.str_at("object_id") {
        eq_str("object_id", &hex(&object_id(obj)), id)?;
    }
    if let Some(sd) = item.str_at("signing_digest") {
        let payload = obj.get("payload").ok_or("signing_digest without payload")?;
        eq_str("signing_digest", &hex(&signing_digest(payload)), sd)?;
    }
    if let Some(schema) = item.str_at("schema") {
        ensure!(reg.schemas.is_valid(schema, obj), "object does not validate against {}", schema);
    }
    Ok(())
}

fn walk_records(reg: &Registry, rep: &mut Report, path: &str, v: &Value) {
    if is_record(v) {
        rep.case(&format!("record:{}", path), check_record(reg, v));
        return;
    }
    match v {
        Value::Obj(m) => {
            for (k, x) in m {
                walk_records(reg, rep, &format!("{}/{}", path, k), x);
            }
        }
        Value::Arr(a) => {
            for (i, x) in a.iter().enumerate() {
                walk_records(reg, rep, &format!("{}/{}", path, i), x);
            }
        }
        _ => {}
    }
}

/// `chain_patch`: recursive object merge (scalars and arrays replace).
fn merge(dst: &mut Value, patch: &Value) {
    match (dst, patch) {
        (Value::Obj(d), Value::Obj(p)) => {
            for (k, v) in p {
                match d.get_mut(k) {
                    Some(slot) if slot.is_obj() && v.is_obj() => merge(slot, v),
                    _ => {
                        d.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (d, p) => *d = p.clone(),
    }
}

fn cfg_for<'a>(reg: &'a Registry, pins: Option<&Value>) -> VCfg<'a> {
    let mut inputs = Map::new();
    if let Some(p) = pins {
        inputs.insert("trusted_origin_issuer_pins".into(), p.clone());
    }
    let mut case = Map::new();
    case.insert("module".into(), Value::s("core"));
    case.insert("inputs".into(), Value::Obj(inputs));
    VCfg::from_case(reg, &Value::Obj(case))
}

fn verdict_of(r: &Result<Admission, Code>) -> (&'static str, Option<&'static str>) {
    match r {
        Ok(Admission::Uncertain) => ("UNCERTAIN", None),
        Ok(_) => ("ADMIT", None),
        Err(c) => ("REFUSE", Some(c)),
    }
}

fn expect(r: &Result<Admission, Code>, want_verdict: Option<&str>, want_refusal: Option<&str>) -> Result<(), String> {
    let (v, c) = verdict_of(r);
    let wv = want_verdict.unwrap_or(if want_refusal.is_some() { "REFUSE" } else { "ADMIT" });
    ensure!(v == wv && c == want_refusal, "got {}/{:?} want {}/{:?}", v, c, wv, want_refusal);
    Ok(())
}

/// `{c_before, c_after, entry}`: the journal entry appended at `idx` and the head commitments
/// around it, byte-exact.
fn check_write(j: &Journal, idx: usize, w: &Value) -> Result<(), String> {
    let e = j.entries.get(idx).ok_or_else(|| format!("journal entry #{} was not written", idx + 1))?;
    let want = obj_of(w.get("entry").unwrap_or(&NULL));
    eq_str("journal entry", &jcs_string(e), &jcs_string(want))?;
    eq_str("c_before", e.str_at("prev_commitment").unwrap_or(""), w.str_at("c_before").unwrap_or(""))?;
    // recompute c_after from the chain rule c(n) = H_tag(journal/1, c(n-1) || JCS(entry))
    let prev = crate::hash::unhex32(w.str_at("c_before").unwrap_or("")).ok_or("c_before hex")?;
    let c = crate::hash::tagged_parts("seallink-journal/1", &[&prev, &jcs(e)]);
    eq_str("c_after", &hex(&c), w.str_at("c_after").unwrap_or(""))?;
    if idx + 1 == j.entries.len() {
        eq_str("journal head", &hex(&j.commitment), w.str_at("c_after").unwrap_or(""))?;
    }
    Ok(())
}

/// Signed `seallink-receipt/1` checked standalone against the pinned `executor.key`
/// (SL-GRNT-008) plus its binding to the request it answers.
fn check_receipt(cfg: &VCfg, exec: &Value, receipt: &Value, inv: &Value, refusal: Option<&str>) -> Result<(), String> {
    let wc = wire::WireCfg {
        expected_type: Some("seallink-receipt/1"),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, receipt).map_err(|e| format!("receipt wire {}", e))?;
    let rp = receipt.get("payload").ok_or("receipt payload")?;
    let ss = receipt.get("signatures").ok_or("receipt signatures")?;
    let sctx = SigCtx {
        allowed_fido2_origins: &[],
        require_uv: false,
    };
    let one_of_one = ss.path_u64("policy.m") == Some(1)
        && ss
            .path("policy.pks")
            .and_then(|p| p.as_arr())
            .map(|a| a.len() == 1 && a[0].as_str() == exec.str_at("key"))
            .unwrap_or(false);
    ensure!(one_of_one, "receipt not signed under executor.key");
    ensure!(verify_sigset(ss, &signing_digest(rp), &sctx), "receipt signature invalid");
    eq_str("receipt.invocation_id", rp.str_at("invocation_id").unwrap_or(""), &hex(&object_id(inv)))?;
    eq_str("receipt.executor_name", rp.str_at("executor_name").unwrap_or(""), exec.str_at("name").unwrap_or(""))?;
    match refusal {
        Some(code) => {
            eq_str("receipt.outcome", rp.str_at("outcome").unwrap_or(""), "refused")?;
            eq_str("receipt.refusal_code", rp.str_at("refusal_code").unwrap_or(""), code)?;
        }
        None => eq_str("receipt.outcome", rp.str_at("outcome").unwrap_or(""), "executed")?,
    }
    Ok(())
}

fn req<'a>(inv: &'a Value, bundle: &'a Value, exec: &'a Value, meta: Option<&'a Value>, use_txid: Option<&'a str>) -> InvReq<'a> {
    InvReq {
        invocation: inv,
        bundle,
        exec,
        actual_message_meta: meta,
        raw_message: None,
        use_txid,
    }
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Obj(m)
}

// ---- trace-01 --------------------------------------------------------------------------------

pub fn trace01(reg: &Registry) -> Report {
    let mut rep = Report::new("trace-01-mail-offline-revoke.json");
    let d = match load_vectors(reg, "trace-01-mail-offline-revoke.json") {
        Ok(d) => d,
        Err(e) => {
            rep.case("load", Err(e));
            return rep;
        }
    };
    walk_records(reg, &mut rep, "", &d);
    let cfg = cfg_for(reg, None);
    let exec = d.get("executor_config").unwrap_or(&NULL);
    let ls = d.get("ledger_state").unwrap_or(&NULL);
    let grant = obj_of(d.get("grant").unwrap_or(&NULL));
    let mut chain = d.get("initial_chain_state").cloned().unwrap_or(Value::Null);
    // presentation bundle = inline grant + manifests + sets.auth proof (SPEC-06 §2.1)
    let bundle = obj(vec![
        ("grants", Value::Arr(vec![grant.clone()])),
        ("manifests", chain.get("manifests").cloned().unwrap_or_else(Value::obj)),
        ("recipient_auth_proof", obj_of(ls.get("recipient_auth_proof").unwrap_or(&NULL)).clone()),
        ("recipient_manifest", obj_of(ls.get("recipient_manifest").unwrap_or(&NULL)).clone()),
    ]);
    let mut j = match Journal::from_seed(&cfg, d.get("initial_journal_state").unwrap_or(&NULL)) {
        Ok(j) => j,
        Err(e) => {
            rep.case("journal", Err(e.to_string()));
            return rep;
        }
    };
    // issuance anchor bytes: `SLNK 0x01 || typed_digest(seallink-issuance/1)`
    rep.case(
        "issuance_opreturn",
        eq_str(
            "issuance_opreturn_hex",
            &hex(&crate::script::encode_opreturn(0x01, &grants::issuance_digest(grant), 0x00, None)),
            ls.str_at("issuance_opreturn_hex").unwrap_or(""),
        ),
    );
    let mime = ls.str_at("mime_bytes_hex").and_then(unhex);
    for st in d.arr_at("steps").map(|a| a.as_slice()).unwrap_or(&[]) {
        let name = st.str_at("name").unwrap_or("step");
        if let Some(p) = st.get("chain_patch") {
            merge(&mut chain, p);
        }
        let r = run_step(&cfg, exec, &chain, &mut j, st, grant, &bundle, None, mime.as_deref());
        rep.case(&format!("step:{}", name), r);
    }
    rep
}

/// One trace step on the running `(chain, journal)`: a seal observation
/// (`expected_seal_refusal`) or one request (`invocation`) with its expected verdict, the
/// byte-exact journal writes, the signed receipt and (on ADMIT) `commit_result`.
#[allow(clippy::too_many_arguments)]
fn run_step(
    cfg: &VCfg,
    exec: &Value,
    chain: &Value,
    j: &mut Journal,
    st: &Value,
    grant: &Value,
    bundle: &Value,
    raw_message: Option<&[u8]>,
    mime: Option<&[u8]>,
) -> Result<(), String> {
    let gid = grants::grant_id(grant);
    let n0 = j.entries.len();
    if let Some(want) = st.str_at("expected_seal_refusal") {
        // a witnessed seal spend, observed outside any request
        let got = grants::grant_seal(cfg, chain, j, grant, &gid, None, None);
        ensure!(got == Err(want), "seal observation {:?} want {}", got, want);
        if let Some(sp) = st.str_at("spend_txid") {
            eq_str("closure.spend_txid", j.entries.last().and_then(|e| e.path_str("body.spend_txid")).unwrap_or(""), sp)?;
        }
        return check_write(j, n0, st.get("journal_write").unwrap_or(&NULL));
    }
    let inv = obj_of(st.get("invocation").unwrap_or(&NULL));
    let mut rq = req(inv, bundle, exec, st.get("actual_message_meta"), None);
    rq.raw_message = raw_message.map(|m| m.to_vec());
    let got = grants::verify_invocation(cfg, chain, j, &rq, None);
    expect(&got, st.str_at("expected_verdict"), st.str_at("expected_refusal"))?;
    let receipt = st.get("receipt").map(obj_of);
    if let Some(rc) = receipt {
        check_receipt(cfg, exec, rc, inv, st.str_at("expected_refusal"))?;
        eq_str("receipt.grant_id", rc.path_str("payload.grant_id").unwrap_or(""), &gid)?;
    }
    match got {
        Ok(_) => {
            check_write(j, n0, st.get("journal_write").ok_or("journal_write missing")?)?;
            let rc = receipt.ok_or("receipt missing")?;
            if let Some(ro) = st.get("result_object").map(obj_of) {
                eq_str("result_sha256", rc.path_str("payload.result_sha256").unwrap_or(""), &hex(&sha256(&jcs(ro))))?;
                if let Some(mime) = mime {
                    eq_str("mime_sha256", ro.str_at("mime_sha256").unwrap_or(""), &hex(&sha256(mime)))?;
                    eq_str("size_bytes", ro.str_at("size_bytes").unwrap_or(""), &mime.len().to_string())?;
                }
                if let Some(raw) = raw_message {
                    eq_str("message_sha256", ro.str_at("message_sha256").unwrap_or(""), &hex(&sha256(raw)))?;
                }
                for k in ["verified_slots", "verified_guardians"] {
                    if let Some(want) = st.get(k) {
                        ensure!(ro.get(k).map(jcs) == Some(jcs(want)), "result_object.{} differs from the step's {}", k, k);
                    }
                }
            }
            let c = grants::commit_result(
                cfg,
                j,
                &CommitReq {
                    receipt_env: rc,
                    exec,
                    grant_id: Some(&gid),
                    actual_quota_usage: None,
                },
            );
            ensure!(c == Ok(Commit::Settled), "commit_result {:?}", c);
            check_write(j, n0 + 1, st.get("settlement_journal_write").ok_or("settlement_journal_write missing")?)
        }
        Err(_) => {
            ensure!(j.entries.len() == n0, "a refused request wrote {} journal entries", j.entries.len() - n0);
            Ok(())
        }
    }
}

// ---- trace-04 --------------------------------------------------------------------------------

/// `origin_bundle` (RUNNERS.md §3.1) assembled from a trace's top-level origin members.
fn origin_bundle_of(d: &Value) -> Value {
    let recs = |k: &str| Value::Arr(d.arr_at(k).map(|a| a.iter().map(|x| obj_of(x).clone()).collect()).unwrap_or_default());
    let mut b = vec![
        ("origin", obj_of(d.get("origin").unwrap_or(&NULL)).clone()),
        ("origin_anchor_txid", d.get("origin_anchor_txid").cloned().unwrap_or(Value::Null)),
        ("name_binding", obj_of(d.get("name_binding").unwrap_or(&NULL)).clone()),
        ("name_binding_txid", d.get("name_binding_txid").cloned().unwrap_or(Value::Null)),
        ("guardian_records", recs("guardian_records")),
        ("guardian_assents", recs("guardian_assents")),
    ];
    if let Some(Value::Obj(disc)) = d.get("initial_guardian_disclosures") {
        let mut m = Map::new();
        for (slot, v) in disc {
            m.insert(slot.clone(), obj(vec![("salt_hex", v.get("salt_hex").cloned().unwrap_or(Value::Null))]));
        }
        b.push(("initial_guardian_disclosures", Value::Obj(m)));
    }
    obj(b)
}

pub fn trace04(reg: &Registry) -> Report {
    let mut rep = Report::new("trace-04-agent-guardian-intake.json");
    let d = match load_vectors(reg, "trace-04-agent-guardian-intake.json") {
        Ok(d) => d,
        Err(e) => {
            rep.case("load", Err(e));
            return rep;
        }
    };
    walk_records(reg, &mut rep, "", &d);
    let cfg = cfg_for(reg, d.get("trusted_origin_issuer_pins"));
    let exec = d.get("executor_config").unwrap_or(&NULL);
    let mut chain = d.get("initial_chain_state").cloned().unwrap_or(Value::Null);
    let raw = d.str_at("raw_message_utf8").map(|s| s.as_bytes().to_vec());
    let ob = origin_bundle_of(&d);
    let mut j = match Journal::from_seed(&cfg, d.get("initial_journal_state").unwrap_or(&NULL)) {
        Ok(j) => j,
        Err(e) => {
            rep.case("journal", Err(e.to_string()));
            return rep;
        }
    };
    for st in d.arr_at("steps").map(|a| a.as_slice()).unwrap_or(&[]) {
        let name = st.str_at("name").unwrap_or("step");
        if let Some(p) = st.get("chain_patch") {
            merge(&mut chain, p);
        }
        let grant = obj_of(st.str_at("grant_ref").and_then(|k| d.get(k)).unwrap_or(&NULL));
        let bundle = obj(vec![("grants", Value::Arr(vec![grant.clone()])), ("origin_bundle", ob.clone())]);
        let r = run_step(&cfg, exec, &chain, &mut j, st, grant, &bundle, raw.as_deref(), None).and_then(|_| {
            // verifier-derived GuardianEventClass of the ward grant (SPEC-04 §3.1)
            match st.str_at("derived_event_class") {
                Some(want) => eq_str(
                    "derived_event_class",
                    crate::guardian::derive_event_class(reg, grant.get("payload").unwrap_or(&NULL)),
                    want,
                ),
                None => Ok(()),
            }
        });
        rep.case(&format!("step:{}", name), r);
    }
    rep
}

// ---- trace-03 --------------------------------------------------------------------------------

pub fn trace03(reg: &Registry) -> Report {
    let mut rep = Report::new("trace-03-delegation-pool-single-use.json");
    let d = match load_vectors(reg, "trace-03-delegation-pool-single-use.json") {
        Ok(d) => d,
        Err(e) => {
            rep.case("load", Err(e));
            return rep;
        }
    };
    walk_records(reg, &mut rep, "", &d);
    let cfg = cfg_for(reg, None);
    let chain0 = d.get("initial_chain_state").cloned().unwrap_or(Value::Null);
    let parent = obj_of(d.get("parent_grant").unwrap_or(&NULL));
    let pp = parent.get("payload").unwrap_or(&NULL);
    let st_a = d.get("station_a_config").unwrap_or(&NULL);
    let st_b = d.get("station_b_config").unwrap_or(&NULL);
    let journal = |key: &str| Journal::new(d.str_at(key).unwrap_or(""));
    let bundle_of = |child: &Value| obj(vec![("grants", Value::Arr(vec![parent.clone(), child.clone()]))]);

    // R8.5 positive: per-quota totals = sum over groups of rows(g) * cap(g, q)
    rep.case(
        "r85_aggregate_budget",
        (|| -> Result<(), String> {
            let b = d.get("r85_aggregate_budget").ok_or("r85_aggregate_budget")?;
            let got = grants::r85_pool(pp);
            ensure!(got.is_ok() == (b.bool_at("passed") == Some(true)), "r85 {:?}", got);
            if let Some(Value::Obj(tot)) = b.get("computed_totals") {
                for (k, want) in tot {
                    let mut total: u128 = 0;
                    for g in pp.path("delegate.groups").and_then(|x| x.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) {
                        let rows: u128 = g.arr_at("ranges").map(|rs| rs.iter().map(|r| r.u64_at("count").unwrap_or(0) as u128).sum()).unwrap_or(0);
                        let mut cap: u128 = 0;
                        for c in g.path("template.capabilities").and_then(|x| x.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) {
                            for q in c.arr_at("quotas").map(|a| a.as_slice()).unwrap_or(&[]) {
                                let qk = format!(
                                    "{}|{}|{}|{}",
                                    q.str_at("kind").unwrap_or(""),
                                    q.str_at("resource").unwrap_or(""),
                                    q.str_at("unit").unwrap_or(""),
                                    q.str_at("window").unwrap_or("")
                                );
                                if &qk == k {
                                    cap += q.str_at("max").and_then(|m| m.parse::<u128>().ok()).unwrap_or(0);
                                }
                            }
                        }
                        total += rows * cap;
                    }
                    ensure!(Some(total as u64) == want.as_u64(), "computed_totals[{}] = {} want {:?}", k, total, want.as_u64());
                }
            }
            Ok(())
        })(),
    );
    for (key, f) in [("r85_negative_parent", grants::r85_pool as fn(&Value) -> Result<(), Code>), ("r86_negative_parent", grants::r86_disjoint)] {
        rep.case(
            key,
            (|| -> Result<(), String> {
                let n = d.get(key).ok_or("missing")?;
                let got = f(n.path("object.payload").unwrap_or(&NULL));
                ensure!(got.err() == n.str_at("expected_refusal"), "{:?} want {:?}", got, n.str_at("expected_refusal"));
                Ok(())
            })(),
        );
    }

    // atomic dual-account rollback: one failing quota aborts the whole reservation
    rep.case(
        "atomic_quota_rollback",
        (|| -> Result<(), String> {
            let a = d.get("atomic_quota_rollback").ok_or("missing")?;
            let child = obj_of(a.get("grant").unwrap_or(&NULL));
            let bundle = bundle_of(child);
            let mut j = journal("station_a_rollback_journal_id");
            let before = j.quotas_used.clone();
            let got = grants::verify_invocation(&cfg, &chain0, &mut j, &req(obj_of(a.get("invocation").unwrap_or(&NULL)), &bundle, st_a, None, None), None);
            expect(&got, a.str_at("expected_verdict"), a.str_at("expected_refusal"))?;
            ensure!(Some(j.writes as u64) == a.u64_at("expected_journal_writes"), "journal writes {}", j.writes);
            ensure!(j.quotas_used == before, "balances changed");
            Ok(())
        })(),
    );

    // single-use child: mempool -> crash -> confirmed execute -> replays
    let t = d.get("child_1_trace").unwrap_or(&NULL);
    let child1 = obj_of(d.get("child_1_single_use").unwrap_or(&NULL));
    let bundle1 = bundle_of(child1);
    let inv1 = obj_of(t.get("invocation").unwrap_or(&NULL));
    let use_txid = t.str_at("use_txid_wrapper");
    rep.case(
        "child_1:use_opreturn_0x11",
        eq_str(
            "use_opreturn_0x11_hex",
            &hex(&crate::script::encode_opreturn(0x11, &content_addr(inv1), 0x00, None)),
            t.str_at("use_opreturn_0x11_hex").unwrap_or(""),
        ),
    );
    rep.case(
        "child_1:step_a_mempool_unconfirmed",
        (|| -> Result<(), String> {
            let s = t.get("step_a_mempool_unconfirmed").ok_or("missing")?;
            let mut j = journal("station_a_crash_journal_id");
            let got = grants::verify_invocation(&cfg, &chain0, &mut j, &req(inv1, &bundle1, st_a, None, use_txid), None);
            expect(&got, s.str_at("expected_verdict"), s.str_at("expected_refusal"))?;
            ensure!(j.writes == 0, "refusal wrote to the journal");
            Ok(())
        })(),
    );
    let mut chain1 = chain0.clone();
    if let Some(p) = d.get("confirm_use_tx_patch") {
        merge(&mut chain1, p);
    }
    rep.case(
        "child_1:step_b_crash_in_effect_window",
        (|| -> Result<(), String> {
            let s = t.get("step_b_crash_in_effect_window").ok_or("missing")?;
            let mut j = journal("station_a_crash_journal_id");
            let rq = req(inv1, &bundle1, st_a, None, use_txid);
            let got = grants::verify_invocation(&cfg, &chain1, &mut j, &rq, None);
            ensure!(matches!(got, Ok(Admission::Reserved { .. })), "phase 1 {:?}", got);
            let writes = s.arr_at("crash_journal_writes").ok_or("crash_journal_writes")?;
            ensure!(j.entries.len() == writes.len(), "crash journal has {} entries want {}", j.entries.len(), writes.len());
            for (i, w) in writes.iter().enumerate() {
                check_write(&j, i, w)?;
            }
            let lines = j.entries[0].path("body.reservations").and_then(|x| x.as_arr()).map(|a| a.len()).unwrap_or(0);
            ensure!(Some(lines as u64) == s.u64_at("expected_unsettled_count"), "unsettled lines {}", lines);
            // crash before commit_result: restart strictly from entries + witness
            let mut j2 = Journal::replay(&cfg, &j.id, &j.entries, None, Some((j.witness_pos, j.witness_commitment)), true, true).map_err(|e| e.to_string())?;
            ensure!(j2.quotas_used == j.quotas_used, "reservation not retained across restart");
            let again = grants::verify_invocation(&cfg, &chain1, &mut j2, &rq, None);
            expect(&again, s.str_at("expected_verdict_after_restart"), None)?;
            ensure!(j2.writes == 0, "second effect after restart");
            Ok(())
        })(),
    );
    let mut ja = journal("station_a_journal_id");
    rep.case(
        "child_1:step_c_confirmed_execute",
        (|| -> Result<(), String> {
            let s = t.get("step_c_confirmed_execute").ok_or("missing")?;
            let rq = req(inv1, &bundle1, st_a, None, use_txid);
            let got = grants::verify_invocation(&cfg, &chain1, &mut ja, &rq, None);
            expect(&got, s.str_at("expected_verdict"), None)?;
            let rc = obj_of(s.get("receipt").unwrap_or(&NULL));
            check_receipt(&cfg, st_a, rc, inv1, None)?;
            if let Some(ro) = s.get("result_object").map(obj_of) {
                eq_str("result_sha256", rc.path_str("payload.result_sha256").unwrap_or(""), &hex(&sha256(&jcs(ro))))?;
            }
            let c = grants::commit_result(
                &cfg,
                &mut ja,
                &CommitReq {
                    receipt_env: rc,
                    exec: st_a,
                    grant_id: None,
                    actual_quota_usage: t.get("actual_quota_usage"),
                },
            );
            ensure!(c == Ok(Commit::Settled), "commit_result {:?}", c);
            let chainw = s.arr_at("journal_chain").ok_or("journal_chain")?;
            ensure!(ja.entries.len() == chainw.len(), "journal has {} entries want {}", ja.entries.len(), chainw.len());
            for (i, w) in chainw.iter().enumerate() {
                check_write(&ja, i, w)?;
            }
            if let Some(Value::Obj(bal)) = s.get("expected_settled_balances") {
                for (k, want) in bal {
                    let (scope, qk) = k.split_once('|').ok_or("balance key")?;
                    let got = ja.used(scope, qk, "term");
                    ensure!(Some(got as u64) == want.as_u64(), "balance {} = {} want {:?}", k, got, want.as_u64());
                }
            }
            Ok(())
        })(),
    );
    rep.case(
        "child_1:step_d_unauthenticated_replay_rejected",
        (|| -> Result<(), String> {
            let s = t.get("step_d_unauthenticated_replay_rejected").ok_or("missing")?;
            let w = ja.writes;
            let got = grants::verify_invocation(&cfg, &chain1, &mut ja, &req(obj_of(s.get("invocation").unwrap_or(&NULL)), &bundle1, st_a, None, use_txid), None);
            expect(&got, s.str_at("expected_verdict"), s.str_at("expected_refusal"))?;
            ensure!(ja.writes == w, "unauthenticated replay wrote to the journal");
            Ok(())
        })(),
    );
    rep.case(
        "child_1:step_e_authenticated_replay_same_invocation_id",
        (|| -> Result<(), String> {
            let s = t.get("step_e_authenticated_replay_same_invocation_id").ok_or("missing")?;
            let w = ja.writes;
            match grants::verify_invocation(&cfg, &chain1, &mut ja, &req(inv1, &bundle1, st_a, None, use_txid), None) {
                Ok(Admission::Cached(rc)) => eq_str("cached receipt", &hex(&content_addr(&rc)), s.str_at("cached_receipt_content_addr").unwrap_or(""))?,
                other => return Err(format!("expected cached receipt, got {:?}", other)),
            }
            ensure!(ja.writes == w, "cached replay wrote to the journal");
            Ok(())
        })(),
    );
    rep.case(
        "child_1:step_f_new_nonce_replay",
        (|| -> Result<(), String> {
            let s = t.get("step_f_new_nonce_replay").ok_or("missing")?;
            let mut c2 = chain1.clone();
            if let Some(p) = s.get("chain_patch") {
                merge(&mut c2, p);
            }
            let got = grants::verify_invocation(&cfg, &c2, &mut ja, &req(obj_of(s.get("invocation").unwrap_or(&NULL)), &bundle1, st_a, None, use_txid), None);
            expect(&got, s.str_at("expected_verdict"), s.str_at("expected_refusal"))
        })(),
    );

    // issuer branch-1 revocation of a sibling single-use child at station B
    let r2 = d.get("child_2_issuer_revocation").unwrap_or(&NULL);
    let child2 = obj_of(r2.get("grant").unwrap_or(&NULL));
    let bundle2 = bundle_of(child2);
    let mut jb = journal("station_b_journal_id");
    rep.case(
        "child_2:first_observation",
        (|| -> Result<(), String> {
            let got = grants::verify_invocation(&cfg, &chain0, &mut jb, &req(obj_of(r2.get("first_invocation").unwrap_or(&NULL)), &bundle2, st_b, None, None), None);
            expect(&got, None, r2.str_at("first_observation_refusal"))?;
            eq_str(
                "closure.spend_txid",
                jb.entries.last().and_then(|e| e.path_str("body.spend_txid")).unwrap_or(""),
                r2.str_at("issuer_branch_1_spend_txid").unwrap_or(""),
            )?;
            check_write(&jb, 0, r2.get("closure_journal_write").unwrap_or(&NULL))
        })(),
    );
    rep.case(
        "child_2:subsequent_request",
        (|| -> Result<(), String> {
            let w = jb.writes;
            let got = grants::verify_invocation(&cfg, &chain0, &mut jb, &req(obj_of(r2.get("subsequent_invocation").unwrap_or(&NULL)), &bundle2, st_b, None, None), None);
            expect(&got, None, r2.str_at("subsequent_request_refusal"))?;
            ensure!(jb.writes == w, "persisted-closure refusal wrote to the journal");
            Ok(())
        })(),
    );
    rep
}

// ---- trace-02 --------------------------------------------------------------------------------

fn opreturn_case(rep: &mut Report, chain: &Value, label: &str, action: u8, commitment: &[u8; 32], want_hex: Option<&str>, txid: Option<&str>) {
    let r = (|| -> Result<(), String> {
        let enc = hex(&crate::script::encode_opreturn(action, commitment, 0x00, None));
        eq_str(&format!("{} opreturn_hex", label), &enc, want_hex.ok_or("opreturn_hex missing")?)?;
        if let Some(t) = txid {
            let tx = chain.get("txs").and_then(|x| x.get(t)).ok_or_else(|| format!("anchor tx {} not in the ChainView", t))?;
            eq_str(&format!("{} anchor tx opreturn", label), tx.str_at("opreturn_hex").unwrap_or(""), &enc)?;
        }
        Ok(())
    })();
    rep.case(&format!("anchor:{}", label), r);
}

fn salted(rep: &mut Report, label: &str, salt_hex: Option<&str>, body: &Value, want: Option<&str>) {
    let r = (|| -> Result<(), String> {
        let salt = salt_hex.and_then(unhex).ok_or("salt_hex")?;
        eq_str(label, &hex(&crate::hash::clause_commit(&salt, &jcs(body))), want.ok_or("commitment_hex missing")?)
    })();
    rep.case(&format!("commitment:{}", label), r);
}

fn outpoint_eq(got: Option<&(String, u64)>, want: Option<&Value>) -> bool {
    match (got, want) {
        (Some((t, v)), Some(w)) => w.str_at("txid") == Some(t.as_str()) && w.u64_at("vout") == Some(*v),
        _ => false,
    }
}

pub fn trace02(reg: &Registry) -> Report {
    use crate::contracts::{self, AssentOpts};
    use crate::origin::{self, OriginOpts};
    use crate::sets::Present;
    let mut rep = Report::new("trace-02-guardian-succession-assent.json");
    let d = match load_vectors(reg, "trace-02-guardian-succession-assent.json") {
        Ok(d) => d,
        Err(e) => {
            rep.case("load", Err(e));
            return rep;
        }
    };
    walk_records(reg, &mut rep, "", &d);
    let cfg = cfg_for(reg, d.get("trusted_origin_issuer_pins"));
    let chain = d.get("chain_state").cloned().unwrap_or(Value::Null);
    let rec = |k: &str| obj_of(d.get(k).unwrap_or(&NULL)).clone();
    let st0 = d.get("stage_0_initial_activation").unwrap_or(&NULL);
    let st1 = d.get("stage_1_appointment").unwrap_or(&NULL);
    let st2 = d.get("stage_2_activation").unwrap_or(&NULL);
    let rt = d.get("roster_transition").unwrap_or(&NULL);
    let g0 = obj_of(st0.get("guardian_record").unwrap_or(&NULL));
    let g1 = obj_of(st1.get("guardian_record").unwrap_or(&NULL));
    let roster = obj_of(rt.get("roster_record").unwrap_or(&NULL));
    let origin_obj = rec("origin");
    let nb = rec("name_binding");

    // on-chain frames, each committing what `registry/opreturn-actions.json` says it commits
    opreturn_case(&mut rep, &chain, "0x09 origin", 0x09, &content_addr(&origin_obj), d.str_at("origin_opreturn_hex"), d.str_at("origin_anchor_txid"));
    opreturn_case(&mut rep, &chain, "0x0c name_binding", 0x0c, &object_id(&nb), d.str_at("name_binding_opreturn_hex"), d.str_at("name_binding_txid"));
    opreturn_case(&mut rep, &chain, "0x12 initial activation", 0x12, &content_addr(g0), st0.str_at("opreturn_hex"), st0.str_at("activation_txid"));
    opreturn_case(&mut rep, &chain, "0x0d appointment", 0x0d, &content_addr(g1), st1.str_at("opreturn_hex"), st1.str_at("anchor_txid"));
    opreturn_case(&mut rep, &chain, "0x0e activation", 0x0e, &object_id(g1), st2.str_at("opreturn_hex"), st2.str_at("activation_txid"));
    opreturn_case(&mut rep, &chain, "0x0f roster", 0x0f, &content_addr(roster), rt.str_at("opreturn_hex"), rt.str_at("anchor_txid"));

    // salted selective disclosures (SL-WIRE-014)
    let ig = d.get("initial_guardian_1_disclosure").unwrap_or(&NULL);
    salted(&mut rep, "initial_guardian_1", ig.str_at("salt_hex"), ig.get("name_pin").unwrap_or(&NULL), ig.str_at("commitment_hex"));
    rep.case(
        "commitment:initial_guardian_1 in origin",
        (|| -> Result<(), String> {
            let slots = origin_obj.path("payload.guardian_policy.slots").and_then(|x| x.as_arr()).ok_or("guardian_policy.slots")?;
            ensure!(
                slots.iter().any(|s| s.str_at("initial_guardian_commitment") == ig.str_at("commitment_hex")),
                "no origin slot commits to the disclosed initial guardian"
            );
            Ok(())
        })(),
    );
    let mj = d.get("majority_disclosure").unwrap_or(&NULL);
    salted(&mut rep, "majority", mj.str_at("salt_hex"), mj.get("majority_obj").unwrap_or(&NULL), mj.str_at("commitment_hex"));
    rep.case(
        "commitment:majority in origin",
        eq_str(
            "claims.majority_commitment",
            origin_obj.path_str("payload.claims.majority_commitment").unwrap_or(""),
            mj.str_at("commitment_hex").unwrap_or(""),
        ),
    );
    let contract = rec("contract");
    let mc = d.get("machine_clause_0_disclosure").unwrap_or(&NULL);
    salted(&mut rep, "machine_clause_0", mc.str_at("salt_hex"), mc.get("clause").unwrap_or(&NULL), mc.str_at("commitment_hex"));
    rep.case(
        "commitment:machine_clause_0 in contract",
        (|| -> Result<(), String> {
            let i = mc.u64_at("index").ok_or("index")? as usize;
            let cc = contract.arr_at("clause_commitments").ok_or("clause_commitments")?;
            eq_str("clause_commitments[index]", cc.get(i).and_then(|x| x.as_str()).unwrap_or(""), mc.str_at("commitment_hex").unwrap_or(""))
        })(),
    );

    // the assembled origin bundle (RUNNERS.md §3.1)
    let mut disc = Map::new();
    if let Some(Value::Obj(slots)) = origin_obj.path("payload.guardian_policy.slots").map(|s| {
        let mut m = Map::new();
        for s in s.as_arr().map(|a| a.as_slice()).unwrap_or(&[]) {
            if s.str_at("initial_guardian_commitment") == ig.str_at("commitment_hex") {
                if let Some(n) = s.u64_at("slot") {
                    m.insert(n.to_string(), Value::Null);
                }
            }
        }
        Value::Obj(m)
    }) {
        for k in slots.keys() {
            disc.insert(k.clone(), obj(vec![("salt_hex", ig.get("salt_hex").cloned().unwrap_or(Value::Null))]));
        }
    }
    let bundle = obj(vec![
        ("origin", origin_obj.clone()),
        ("origin_anchor_txid", d.get("origin_anchor_txid").cloned().unwrap_or(Value::Null)),
        ("name_binding", nb.clone()),
        ("name_binding_txid", d.get("name_binding_txid").cloned().unwrap_or(Value::Null)),
        ("guardian_records", Value::Arr(vec![g0.clone(), g1.clone()])),
        (
            "guardian_assents",
            Value::Arr(vec![
                obj_of(st0.get("guardian_assent").unwrap_or(&NULL)).clone(),
                obj_of(st1.get("guardian_assent").unwrap_or(&NULL)).clone(),
            ]),
        ),
        ("roster_records", Value::Arr(vec![roster.clone()])),
        ("initial_guardian_disclosures", Value::Obj(disc)),
        ("opened_majority_unix", mj.path("majority_obj.majority_unix").cloned().unwrap_or(Value::Null)),
        ("majority_salt_hex", mj.get("salt_hex").cloned().unwrap_or(Value::Null)),
    ]);
    let view_at = |c: &Value, o: &OriginOpts| origin::verify_origin_and_status(&cfg, c, &bundle, None, o);

    // succession state at tip: slot 1 active under the Stage-2 outpoint at roster revision 2
    rep.case(
        "origin:succession_at_tip",
        (|| -> Result<(), String> {
            let v = view_at(&chain, &OriginOpts::default()).map_err(|e| format!("origin_and_status {}", e))?;
            eq_str("capacity", v.capacity, "ward")?;
            eq_str("binding_id", &v.binding_id, &hex(&object_id(&nb)))?;
            ensure!(v.revision == roster.path_u64("payload.revision").unwrap_or(0), "revision {}", v.revision);
            let slot = g1.path_u64("payload.slot").unwrap_or(0);
            let s = v.slots.iter().find(|s| s.slot == slot).ok_or("slot missing")?;
            eq_str("slot state", &s.state, "active")?;
            ensure!(outpoint_eq(s.outpoint.as_ref(), st2.get("derived_active_outpoint")), "slot outpoint {:?}", s.outpoint);
            ensure!(
                s.guardian.as_ref().map(jcs) == g1.path("payload.guardian").map(jcs),
                "active guardian is not the Stage-1 appointee"
            );
            let (t, vo) = s.outpoint.clone().unwrap_or_default();
            let spk = chain.path(&format!("txs.{}.outputs.{}.script_pubkey_hex", t, vo)).and_then(|x| x.as_str()).unwrap_or("");
            eq_str("active_script_pubkey_hex", spk, st2.str_at("active_script_pubkey_hex").unwrap_or(""))
        })(),
    );
    // each intermediate slot state at the height its transaction confirmed
    let height = |t: Option<&str>| t.and_then(|t| chain.path_u64(&format!("txs.{}.confirmed_height", t)));
    let stages: [(&str, Option<u64>, &str, Option<&Value>); 3] = [
        ("stage_0_active", height(st0.str_at("activation_txid")), "active", st0.get("derived_active_outpoint")),
        ("stage_0_vacant_after_halt", height(st0.str_at("halt_txid")), "vacant", st0.get("vacant_after_halt")),
        ("stage_1_pending", height(st1.str_at("anchor_txid")), "pending_delay", st1.get("derived_pending_outpoint")),
    ];
    for (label, h, state, op) in stages {
        rep.case(
            &format!("origin:{}", label),
            (|| -> Result<(), String> {
                let h = h.ok_or("stage tx height")?;
                let v = view_at(
                    &chain,
                    &OriginOpts {
                        at_height: Some(h),
                        ..Default::default()
                    },
                )
                .map_err(|e| format!("origin_and_status at {}: {}", h, e))?;
                let slot = g0.path_u64("payload.slot").unwrap_or(0);
                let s = v.slots.iter().find(|s| s.slot == slot).ok_or("slot missing")?;
                eq_str("slot state", &s.state, state)?;
                ensure!(outpoint_eq(s.outpoint.as_ref(), op), "slot outpoint {:?}", s.outpoint);
                Ok(())
            })(),
        );
    }

    // ward contract assents
    let p = Present {
        manifests: None,
        origin_bundle: Some(&bundle),
        origin_bundles_by_oid: None,
    };
    for av in d.arr_at("assent_verdicts").map(|a| a.as_slice()).unwrap_or(&[]) {
        let id = av.str_at("id").unwrap_or("assent");
        let r = (|| -> Result<(), String> {
            let assent = obj_of(av.get("assent").unwrap_or(&NULL));
            let got = contracts::verify_assent(&cfg, &chain, &mut None, assent, &contract, &AssentOpts::default(), &p);
            let (v, c) = match &got {
                Ok(()) => ("ADMIT", None),
                Err(e) => ("REFUSE", Some(*e)),
            };
            ensure!(
                Some(v) == av.str_at("expected_verdict") && c == av.str_at("expected_refusal"),
                "got {}/{:?} want {:?}/{:?}",
                v,
                c,
                av.str_at("expected_verdict"),
                av.str_at("expected_refusal")
            );
            if got.is_ok() {
                if let Some(want) = av.str_at("derived_event_class") {
                    eq_str("derived_event_class", crate::guardian::derive_event_class(reg, assent.get("payload").unwrap_or(&NULL)), want)?;
                }
                let view = view_at(&chain, &OriginOpts::default()).map_err(|e| e.to_string())?;
                if let Some(rv) = av.u64_at("verified_revision") {
                    ensure!(view.revision == rv, "verified_revision {} want {}", view.revision, rv);
                }
                let appr = assent.arr_at("guardian_approvals").ok_or("guardian_approvals")?;
                let slots: Vec<Value> = appr.iter().filter_map(|a| a.get("slot").cloned()).collect();
                let names: Vec<Value> = appr.iter().filter_map(|a| a.get("guardian_name").cloned()).collect();
                if let Some(w) = av.get("verified_slots") {
                    ensure!(jcs(&Value::Arr(slots)) == jcs(w), "verified_slots");
                }
                if let Some(w) = av.get("verified_guardians") {
                    ensure!(jcs(&Value::Arr(names)) == jcs(w), "verified_guardians");
                }
            }
            Ok(())
        })();
        rep.case(&format!("assent:{}", id), r);
    }

    // co-tenants sharing a legal role are covered 1-to-1 by party_id
    rep.case(
        "co_tenant_same_role_contract",
        (|| -> Result<(), String> {
            let ct = d.get("co_tenant_same_role_contract").ok_or("missing")?;
            let k = obj_of(ct.get("contract").unwrap_or(&NULL));
            let assents: Vec<Value> = ct.arr_at("assents").map(|a| a.iter().map(|x| obj_of(x).clone()).collect()).unwrap_or_default();
            let got = contracts::verify_contract_assents(&cfg, &chain, &mut None, &assents, k, &AssentOpts::default(), None, &Present::default());
            ensure!(got.is_ok() == (ct.str_at("expected_verdict") == Some("ADMIT")), "verify_contract_assents {:?}", got);
            let covered: Vec<Value> = assents.iter().filter_map(|a| a.path("payload.party_id").cloned()).collect();
            let parties: Vec<Value> = k.arr_at("parties").map(|a| a.iter().filter_map(|x| x.get("party_id").cloned()).collect()).unwrap_or_default();
            if let Some(Value::Arr(w)) = ct.get("expected_covered_party_ids") {
                let mut c = covered.clone();
                c.sort_by(|a, b| jcs(a).cmp(&jcs(b)));
                let mut ww = w.clone();
                ww.sort_by(|a, b| jcs(a).cmp(&jcs(b)));
                ensure!(jcs(&Value::Arr(c)) == jcs(&Value::Arr(ww)), "covered party_ids");
                ensure!(parties.len() == w.len(), "every party covered");
            }
            Ok(())
        })(),
    );

    // both positive name-recovery continuations
    let nr = d.get("name_recovery_positive_traces").unwrap_or(&NULL);
    let b2 = obj_of(nr.get("candidate_b2").unwrap_or(&NULL)).clone();
    let b3 = obj_of(nr.get("candidate_b3").unwrap_or(&NULL)).clone();
    let mut rb = bundle.clone();
    rb.set("recovery_bindings", Value::Arr(vec![b2.clone(), b3.clone()]));
    for (key, refusal_key, asserted) in [
        ("branch_a_timely_0x10_cancel_restores_b1", "expected_cancelled_b2_refusal", hex(&object_id(&b2))),
        ("branch_b_post_delay_recovery_promotes_b3", "expected_superseded_b1_refusal", hex(&object_id(&nb))),
    ] {
        let br = nr.get(key).unwrap_or(&NULL);
        let c = br.get("chain_state").unwrap_or(&NULL);
        rep.case(
            &format!("name_recovery:{}", key),
            (|| -> Result<(), String> {
                let v = origin::verify_origin_and_status(&cfg, c, &rb, None, &OriginOpts::default()).map_err(|e| format!("origin_and_status {}", e))?;
                eq_str("active binding_id", &v.binding_id, br.str_at("expected_active_binding_id").unwrap_or(""))?;
                ensure!(outpoint_eq(v.recovery_seal.as_ref(), br.get("expected_active_recovery_seal")), "active recovery_seal {:?}", v.recovery_seal);
                let o = OriginOpts {
                    assert_binding_id: Some(asserted.clone()),
                    ..Default::default()
                };
                let got = origin::verify_origin_and_status(&cfg, c, &rb, None, &o).err();
                ensure!(got == br.str_at(refusal_key), "asserting the displaced binding: {:?} want {:?}", got, br.str_at(refusal_key));
                Ok(())
            })(),
        );
    }
    rep
}
