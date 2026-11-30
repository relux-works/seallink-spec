//! SPEC-06 §2.2 item 3 / §2.3: Phase-2 `commit_result` — signed receipt verification, strict
//! 1-to-1 reconciliation against the durable Phase-1 reservation, receipt-first persistence and
//! ONE atomic terminal `settlement` entry (`SL-GRNT-007`, `SL-GRNT-008`).

use crate::config::{ExecOptions, ExecutorConfig};
use sl_core::{codes, Value};
use sl_crypto::{Policy, SetOpts};
use sl_journal::{refuse, FencedJournal, RResult, Refusal, ReservationStatus};

/// The receipt object type.
pub const RECEIPT_TYPE: &str = "seallink-receipt/1";

/// Caller-side inputs of `commit_result`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CommitOptions<'a> {
    /// Executor-measured usage `{"<kind>|<resource>|<unit>|<window>": uint}` the receipt's
    /// `settled` amounts must equal (meter conservation).
    pub actual_quota_usage: Option<&'a Value>,
    /// Caller-expected `grant_id` (must equal the durable reservation's).
    pub expected_grant_id: Option<&'a str>,
}

/// Outcome of a successful `commit_result`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    /// A terminal (or `uncertain`) `settlement` entry was appended at `pos`.
    Committed { pos: u64, receipt_sha256: String },
    /// Identical receipt already settled: zero journal writes.
    Idempotent,
}

/// Settlement / reservation line key `(account, row_ordinal, kind, resource, unit, window)`.
type LineKey = (String, Option<u64>, String, String, String, String);

fn line_key(l: &Value, kind_field: &str) -> LineKey {
    (
        l.str_of("account").unwrap_or_default().to_string(),
        l.u64_of("row_ordinal"),
        l.str_of(kind_field).unwrap_or_default().to_string(),
        l.str_of("resource").unwrap_or_default().to_string(),
        l.str_of("unit").unwrap_or_default().to_string(),
        l.str_of("window").unwrap_or_default().to_string(),
    )
}

fn qkey_of(k: &LineKey) -> String {
    format!("{}|{}|{}|{}", k.2, k.3, k.4, k.5)
}

fn amt(l: &Value, k: &str) -> u128 {
    l.str_of(k).and_then(sl_core::parse_uint64_str).map(u128::from).unwrap_or(0)
}

fn member<T>(m: impl Into<String>) -> RResult<T> {
    refuse(codes::WIRE_MEMBER, m)
}

/// `commit_result(receipt_env)`:
///
/// 1. receipt wire format (`WIRE_*`), exact signature under the pinned `executor.key`
///    (`WIRE_SIGNATURE`), payload pins `network` / `genesis` (`CHAIN_MISMATCH`) and
///    `executor_name` (`GRANT_EXECUTOR_MISMATCH`);
/// 2. a durable Phase-1 reservation for `invocation_id` (`INVOKE_REPLAY` if absent); identical
///    terminal / `uncertain` receipt -> idempotent (zero writes); conflicting receipt on a settled
///    (or a different `uncertain` receipt on an uncertain) invocation -> `INVOKE_REPLAY`;
/// 3. `grant_id` and `action` equal the reservation's (and the caller's expected `grant_id`)
///    (`WIRE_MEMBER`);
/// 4. three strict passes over `settlements[]` vs `reservation.reservations[]`: Pass 0
///    structural 1-to-1 key pairing incl. `actual_quota_usage` keys (`WIRE_MEMBER`); Pass 1
///    global overrun (`settled > reserved` or `actual > reserved`, `QUOTA_EXCEEDED`); Pass 2
///    exact arithmetic and meter conservation (`reserved == reservation`, `actual == settled`,
///    equal `own` / `row` settlement per quota, `uncertain` releases nothing; `WIRE_MEMBER`);
/// 5. persist the receipt blob keyed by `content_addr(receipt_env)` BEFORE appending ONE
///    `settlement` entry preserving receipt order, `recorded_at = receipt.recorded_at`, with
///    `single_use_consumed` / `use_txid` / `closes_grant_id` on the first settlement of a
///    single-use reservation (`JOURNAL_FENCED` / `JOURNAL_LOST` on append).
pub fn commit_result(exec: &ExecutorConfig, opts: &ExecOptions, journal: &mut FencedJournal, receipt_env: &Value, copts: &CommitOptions<'_>) -> RResult<CommitOutcome> {
    sl_wire::verify_wire_value(receipt_env, &opts.wire_typed(RECEIPT_TYPE)).map_err(|e| Refusal::from(e).context("receipt"))?;
    let pinned = Policy::single_key(None, &exec.key, None);
    sl_crypto::verify_envelope(receipt_env, Some(&pinned), &SetOpts::default()).map_err(|c| Refusal::new(c.as_str(), "receipt not signed by the pinned executor.key"))?;
    let rp = sl_core::payload_of(receipt_env);
    if rp.str_of("network") != Some(opts.chain.pinned_network.as_str()) || rp.str_of("genesis") != Some(opts.chain.pinned_genesis.as_str()) {
        return refuse(codes::CHAIN_MISMATCH, "receipt (network, genesis) != pinned chain");
    }
    if rp.str_of("executor_name") != Some(exec.name.as_str()) {
        return refuse(codes::GRANT_EXECUTOR_MISMATCH, "receipt executor_name != this executor");
    }
    let inv = rp.str_of("invocation_id").unwrap_or_default().to_string();
    let rec = journal.reservation(&inv).cloned().filter(|r| r.body.is_object());
    let Some(rec) = rec else {
        return refuse(codes::INVOKE_REPLAY, "commit_result without a durable Phase-1 reservation");
    };
    let ca = sl_core::to_hex(&sl_core::content_addr(receipt_env));
    let outcome = rp.str_of("outcome").unwrap_or_default().to_string();
    let stored = journal.state().receipts.get(&inv).cloned();
    match &rec.status {
        ReservationStatus::Settled(_) => {
            return if stored.as_deref() == Some(ca.as_str()) { Ok(CommitOutcome::Idempotent) } else { refuse(codes::INVOKE_REPLAY, "conflicting receipt for an already settled invocation") };
        }
        ReservationStatus::Uncertain if outcome == "uncertain" => {
            return if stored.as_deref() == Some(ca.as_str()) { Ok(CommitOutcome::Idempotent) } else { refuse(codes::INVOKE_REPLAY, "different uncertain receipt for an uncertain invocation") };
        }
        _ => {}
    }
    let body = &rec.body;
    let gid = body.str_of("grant_id").unwrap_or_default();
    if rp.str_of("grant_id") != Some(gid) || copts.expected_grant_id.is_some_and(|g| g != gid) {
        return member("receipt / caller grant_id != durable reservation grant_id");
    }
    if rp.str_of("action") != body.str_of("action") {
        return member("receipt action != durable reservation action");
    }
    // Pass 0: structural 1-to-1 pairing.
    let res_lines = body.arr_of("reservations");
    let set_lines = rp.arr_of("settlements");
    if res_lines.len() != set_lines.len() {
        return member(format!("receipt settles {} lines, reservation holds {}", set_lines.len(), res_lines.len()));
    }
    let mut used = vec![false; res_lines.len()];
    let mut pairs: Vec<(&Value, &Value)> = Vec::with_capacity(set_lines.len());
    for s in set_lines {
        let k = line_key(s, "kind");
        let Some(i) = res_lines.iter().enumerate().position(|(i, r)| !used[i] && line_key(r, "quota_kind") == k) else {
            return member(format!("receipt settlement {k:?} has no matching reservation line"));
        };
        used[i] = true;
        pairs.push((s, &res_lines[i]));
    }
    // SPEC-GAP EXEC-G24: unknown `actual_quota_usage` keys are a Pass-0 structural defect.
    let actual = copts.actual_quota_usage.and_then(Value::as_object);
    if let Some(a) = actual {
        for (k, v) in a.iter() {
            if !res_lines.iter().any(|r| &qkey_of(&line_key(r, "quota_kind")) == k) {
                return member(format!("actual_quota_usage key {k:?} not reserved"));
            }
            if v.as_u128().is_none() && v.as_str().and_then(sl_core::parse_uint64_str).is_none() {
                return member(format!("actual_quota_usage[{k}] is not an unsigned integer"));
            }
        }
    }
    let actual_of = |s: &Value| -> Option<u128> {
        let a = actual?;
        let v = a.get(&qkey_of(&line_key(s, "kind")))?;
        v.as_u128().or_else(|| v.as_str().and_then(sl_core::parse_uint64_str).map(u128::from))
    };
    // Pass 1: global overrun.
    for (s, r) in &pairs {
        let reserved = amt(r, "amount");
        if amt(s, "settled") > reserved {
            return refuse(codes::QUOTA_EXCEEDED, format!("settled {} > reserved {reserved}", amt(s, "settled")));
        }
        if let Some(a) = actual_of(s) {
            if a > reserved {
                return refuse(codes::QUOTA_EXCEEDED, format!("actual usage {a} > reserved {reserved}"));
            }
        }
    }
    // Pass 2: exact arithmetic and meter conservation.
    for (s, r) in &pairs {
        let reserved = amt(r, "amount");
        if amt(s, "reserved") != reserved {
            return member(format!("receipt reserved {} != reservation amount {reserved}", amt(s, "reserved")));
        }
        if amt(s, "settled") + amt(s, "released") != reserved {
            return member("settled + released != reserved");
        }
        if let Some(a) = actual_of(s) {
            if a != amt(s, "settled") {
                return member(format!("receipt settled {} != measured usage {a}", amt(s, "settled")));
            }
        }
        if outcome == "uncertain" && amt(s, "released") != 0 {
            return member("uncertain receipt must retain the full reservation (released != 0)");
        }
    }
    for (s, _) in &pairs {
        let k = line_key(s, "kind");
        for (s2, _) in &pairs {
            let k2 = line_key(s2, "kind");
            if k.0 != k2.0 && qkey_of(&k) == qkey_of(&k2) && amt(s, "settled") != amt(s2, "settled") {
                return member("own and row settlements of one quota differ");
            }
        }
    }
    // Receipt-first persistence, then ONE atomic settlement entry.
    journal.store_receipt(receipt_env);
    let lines: Vec<Value> = pairs
        .iter()
        .map(|(s, r)| {
            let mut m = sl_core::Map::new();
            m.insert("account", Value::from(s.str_of("account").unwrap_or_default()));
            if let Some(o) = s.u64_of("row_ordinal") {
                m.insert("row_ordinal", Value::from(o));
            }
            m.insert("grant_id", Value::from(r.str_of("grant_id").unwrap_or_default()));
            m.insert("quota_kind", Value::from(s.str_of("kind").unwrap_or_default()));
            m.insert("resource", Value::from(s.str_of("resource").unwrap_or_default()));
            m.insert("unit", Value::from(s.str_of("unit").unwrap_or_default()));
            m.insert("window", Value::from(s.str_of("window").unwrap_or_default()));
            m.insert("bucket_id", Value::from(r.str_of("bucket_id").unwrap_or_default()));
            m.insert("settled", Value::from(s.str_of("settled").unwrap_or("0")));
            m.insert("released", Value::from(s.str_of("released").unwrap_or("0")));
            Value::Object(m)
        })
        .collect();
    let mut sb = sl_core::Map::new();
    sb.insert("invocation_id", Value::from(inv.as_str()));
    sb.insert("grant_id", Value::from(gid));
    sb.insert("outcome", Value::from(outcome.as_str()));
    sb.insert("receipt_sha256", Value::from(ca.as_str()));
    sb.insert("recorded_at", Value::from(rp.u64_of("recorded_at").unwrap_or(0)));
    sb.insert("settlements", Value::Array(lines));
    if body.bool_of("single_use") == Some(true) && rec.settlements.is_empty() {
        sb.insert("single_use_consumed", Value::Bool(true));
        sb.insert("use_txid", Value::from(body.str_of("use_txid").unwrap_or_default()));
        sb.insert("closes_grant_id", Value::from(gid));
    }
    let ap = journal.append("settlement", Value::Object(sb))?;
    Ok(CommitOutcome::Committed { pos: ap.pos, receipt_sha256: ca })
}
