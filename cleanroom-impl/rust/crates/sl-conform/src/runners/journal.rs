//! Runners for SPEC-06 §6 FencedJournal (sl-journal): `continuity`, `replay_journal_tamper`,
//! `journal_cas_fence`, `journal_entry_wire` (RUNNERS.md §4.6).

use crate::case::Case;
use crate::outcome::Outcome;
use crate::registry::Registry;
use sl_core::Value;
use sl_journal::{FencedJournal, Refusal, ReplayOptions, ReplayWitness, MAX_ENTRY_BYTES};
use std::collections::BTreeMap;

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("continuity", run_continuity);
    reg.register("replay_journal_tamper", run_replay_journal_tamper);
    reg.register("journal_cas_fence", run_journal_cas_fence);
    reg.register("journal_entry_wire", run_journal_entry_wire);
}

fn refusal(r: Refusal) -> Outcome {
    Outcome::refuse(r.code).with_detail(r.detail)
}

fn hex32_input(case: &Case, key: &str) -> Result<Option<[u8; 32]>, String> {
    match case.input(key) {
        None => Ok(None),
        Some(v) => v.as_str().and_then(sl_core::hex32).map(Some).ok_or_else(|| format!("{key}: expected hex64")),
    }
}

/// `continuity`: `FencedJournal.from_dict(journal).check_continuity()`.
fn run_continuity(case: &Case) -> Outcome {
    let j = match case.require("journal") {
        Ok(j) => j,
        Err(e) => return Outcome::harness_error(e),
    };
    match FencedJournal::from_value(j).and_then(|j| j.check_continuity()) {
        Ok(c) => Outcome::admit().with_detail(format!("{c:?}")),
        Err(r) => refusal(r),
    }
}

/// `receipt_store` input: `{content_addr: receipt_env}` map or `[receipt_env, ...]` list.
fn receipt_store(v: Option<&Value>) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    match v {
        Some(Value::Object(o)) => {
            for (k, v) in o.iter() {
                m.insert(k.clone(), v.clone());
            }
        }
        Some(Value::Array(a)) => {
            for env in a {
                m.insert(sl_core::to_hex(&sl_core::content_addr(env)), env.clone());
            }
        }
        _ => {}
    }
    m
}

/// `replay_journal_tamper`: `FencedJournal.replay_persisted_entries(...)` then `check_continuity()`.
fn run_replay_journal_tamper(case: &Case) -> Outcome {
    let cfg = case.config();
    let jid = match hex32_input(case, "journal_id") {
        Ok(Some(j)) => j,
        Ok(None) => return Outcome::harness_error("missing journal_id"),
        Err(e) => return Outcome::harness_error(e),
    };
    let wc = match hex32_input(case, "witness_commitment") {
        Ok(c) => c,
        Err(e) => return Outcome::harness_error(e),
    };
    // SPEC-GAP CONF-CJ-G3
    let witness = match (case.input_u64("witness_pos"), wc) {
        (Some(pos), Some(commitment)) => Some(ReplayWitness { pos, commitment, write_token_active: cfg.write_token_active }),
        _ => None,
    };
    let opts = ReplayOptions { require_witness: cfg.require_witness, witness, receipt_store: receipt_store(case.input("receipt_store")), partition: None };
    match FencedJournal::replay_persisted_entries(jid, case.input_array("entries"), &opts).and_then(|j| j.check_continuity().map(|c| (j, c))) {
        Ok((j, c)) => Outcome::admit().with_detail(format!("{c:?} pos {}", j.pos())),
        Err(r) => refusal(r),
    }
}

/// `journal_cas_fence`: replicas A and B share one external CAS witness; B fences
/// (`write_token` 1 -> 2) and the stale replica A attempts `append()`.
// SPEC-GAP CONF-CJ-G1
fn run_journal_cas_fence(case: &Case) -> Outcome {
    let jid = match hex32_input(case, "journal_id") {
        Ok(Some(j)) => j,
        Ok(None) => return Outcome::harness_error("missing journal_id"),
        Err(e) => return Outcome::harness_error(e),
    };
    let nonce_body = |n: u8| {
        sl_core::obj! {
            "scope" => "invocation",
            "nonce" => sl_core::to_hex(&[n; 32]),
            "invocation_id" => sl_core::to_hex(&sl_core::sha256(&[n])),
            "expires_at" => 1u64
        }
    };
    let mut a = FencedJournal::new(jid);
    if let Err(r) = a.append("nonce", nonce_body(1)) {
        return Outcome::harness_error(format!("replica A initial append failed: {r}"));
    }
    let mut b = a.replica();
    match b.fence(Some(0)) {
        Ok(2) => {}
        Ok(t) => return Outcome::harness_error(format!("fence produced write_token {t}, expected 2")),
        Err(r) => return Outcome::harness_error(format!("replica B fence failed: {r}")),
    }
    let before = (a.pos(), a.writes());
    match a.append("nonce", nonce_body(2)) {
        Ok(_) => Outcome::admit().with_detail("stale replica append was accepted"),
        Err(r) => {
            if (a.pos(), a.writes()) != before {
                return Outcome::harness_error("refused append mutated replica A");
            }
            if let Err(e) = b.append("nonce", nonce_body(3)) {
                return Outcome::harness_error(format!("fencing replica B cannot append: {e}"));
            }
            refusal(r)
        }
    }
}

/// `journal_entry_wire`: `FencedJournal.append(kind, body)` on a fresh journal; the emitted
/// canonical bytes must be `<= 65536` and pass `verify_wire_bytes`.
fn run_journal_entry_wire(case: &Case) -> Outcome {
    let jid = match hex32_input(case, "journal_id") {
        Ok(Some(j)) => j,
        Ok(None) => return Outcome::harness_error("missing journal_id"),
        Err(e) => return Outcome::harness_error(e),
    };
    let (Some(kind), Some(body)) = (case.input_str("kind"), case.input("body")) else {
        return Outcome::harness_error("missing kind/body");
    };
    let mut j = FencedJournal::new(jid);
    match j.append(kind, body.clone()) {
        Err(r) => {
            if j.pos() != 0 || j.writes() != 0 || !j.entries().is_empty() {
                return Outcome::harness_error("refused append mutated the journal");
            }
            refusal(r)
        }
        Ok(a) => {
            if a.bytes.len() > MAX_ENTRY_BYTES {
                return Outcome::harness_error(format!("emitted entry is {} bytes", a.bytes.len()));
            }
            let opts = sl_wire::WireOptions::default();
            if let Err(e) = sl_wire::verify_wire_bytes(&a.bytes, &opts) {
                return Outcome::harness_error(format!("emitted bytes fail verify_wire_bytes: {e}"));
            }
            if case.input_bool_or("expect_gt_16384", false) && a.bytes.len() <= 16384 {
                return Outcome::harness_error(format!("expected > 16384 bytes, got {}", a.bytes.len()));
            }
            // SPEC-GAP CONF-CJ-G2
            match case.input("expect_exact_bytes") {
                None => {}
                Some(Value::Number(n)) if n.as_u64() == Some(a.bytes.len() as u64) => {}
                Some(Value::String(s)) if s.as_bytes() == a.bytes.as_slice() || sl_core::from_hex(s).as_deref() == Some(a.bytes.as_slice()) => {}
                Some(v) => return Outcome::harness_error(format!("expect_exact_bytes {v} != emitted ({} bytes)", a.bytes.len())),
            }
            Outcome::admit().with_detail(format!("{} bytes at pos {}", a.bytes.len(), a.pos))
        }
    }
}
