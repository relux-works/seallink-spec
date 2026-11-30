//! Quota accounting (SPEC-06 §2.2 items 1–2, `registry/constraints.json`): required profile
//! quotas, per-kind maximum debits, `term` / `blocks:N` / `seconds:S` buckets, `own` / `row` /
//! `session` accounts and balance checks.

use crate::action::ActionProfile;
use crate::delegation::{quota_tuple, RowBinding};
use crate::grant::Grant;
use sl_core::{codes, Value};
use sl_journal::{refuse, FencedJournal, RResult, Refusal};

/// One reservation / debit line (`JournalReservationLine`) plus the ceiling it is checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaLine {
    /// `own`, `row` or `session`.
    pub account: &'static str,
    pub row_ordinal: Option<u64>,
    /// Account grant (`own`: leaf grant; `row`: parent grant; `session`: backing grant).
    pub grant_id: String,
    pub kind: String,
    pub resource: String,
    pub unit: String,
    pub window: String,
    pub bucket_id: String,
    pub amount: u64,
    /// Ceiling of this account for this quota.
    pub max: u128,
}

impl QuotaLine {
    /// `qkey = "<kind>|<resource>|<unit>|<window>"`.
    pub fn qkey(&self) -> String {
        format!("{}|{}|{}|{}", self.kind, self.resource, self.unit, self.window)
    }
    /// Account scope (`own:<gid>`, `row:<gid>:<ord>`, `session:<sid>`).
    pub fn scope(&self, session_id: Option<&str>) -> String {
        match self.account {
            "row" => format!("row:{}:{}", self.grant_id, self.row_ordinal.unwrap_or(0)),
            "session" => format!("session:{}", session_id.unwrap_or(&self.grant_id)),
            _ => format!("own:{}", self.grant_id),
        }
    }
    /// `JournalReservationLine` JSON.
    pub fn to_value(&self) -> Value {
        let mut m = sl_core::Map::new();
        m.insert("account", Value::from(self.account));
        if let Some(o) = self.row_ordinal {
            m.insert("row_ordinal", Value::from(o));
        }
        m.insert("grant_id", Value::from(self.grant_id.as_str()));
        m.insert("quota_kind", Value::from(self.kind.as_str()));
        m.insert("resource", Value::from(self.resource.as_str()));
        m.insert("unit", Value::from(self.unit.as_str()));
        m.insert("window", Value::from(self.window.as_str()));
        m.insert("bucket_id", Value::from(self.bucket_id.as_str()));
        m.insert("amount", Value::from(self.amount.to_string()));
        Value::Object(m)
    }
    /// `true` iff the window is `seconds:*`.
    pub fn is_seconds(&self) -> bool {
        self.window.starts_with("seconds:")
    }
}

fn exceeded<T>(m: impl Into<String>) -> RResult<T> {
    refuse(codes::QUOTA_EXCEEDED, m)
}

/// Every `required_quotas` entry of the action must be present on capability `cap` with
/// matching `kind` and `unit` and exact `resource` (`"{target}"` = the invocation target)
/// (`QUOTA_EXCEEDED`).
pub fn check_required_quotas(profile: Option<&ActionProfile>, quotas: &[Value], target: &str) -> RResult<()> {
    let Some(p) = profile else { return Ok(()) };
    for rq in p.required_quotas() {
        let res = match rq.str_of("resource") {
            Some("{target}") | None => target,
            Some(r) => r,
        };
        let found = quotas.iter().any(|q| q.str_of("kind") == rq.str_of("kind") && q.str_of("unit") == rq.str_of("unit") && q.str_of("resource") == Some(res));
        if !found {
            return exceeded(format!("required quota {:?}/{:?} on resource {res:?} missing", rq.str_of("kind"), rq.str_of("unit")));
        }
    }
    Ok(())
}

/// Parse an argument as an exact unsigned integer (`uint64_str` or `uint53` JSON integer).
fn arg_uint(v: &Value) -> Option<u64> {
    match v {
        Value::String(s) => sl_core::parse_uint64_str(s),
        Value::Number(n) if n.is_uint53() => n.as_u64(),
        _ => None,
    }
}

fn first_arg<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|k| args.get(k))
}

/// Profile-defined maximum debit of one quota (`registry/constraints.json` reserve formulas,
/// strictly separate per-kind argument bindings; a required argument absent or not an exact
/// unsigned integer fails closed `QUOTA_EXCEEDED`; unknown kinds fail closed).
// SPEC-GAP EXEC-G11
pub fn debit_amount(kind: &str, unit: &str, action: &str, args: &Value) -> RResult<u64> {
    let parse = |keys: &[&str], default: Option<u64>| -> RResult<u64> {
        match first_arg(args, keys) {
            Some(v) => arg_uint(v).ok_or_else(|| Refusal::new(codes::QUOTA_EXCEEDED, format!("quota argument {keys:?} is not an exact unsigned integer"))),
            None => default.ok_or_else(|| Refusal::new(codes::QUOTA_EXCEEDED, format!("quota kind {kind} requires argument {keys:?}"))),
        }
    };
    match kind {
        "seallink/count" => {
            let zero = action == "agent/session" && unit == "starts" && matches!(args.str_of("op"), Some("checkpoint" | "halt"));
            Ok(if zero { 0 } else { 1 })
        }
        "seallink/bytes" => parse(&["size_bytes", "max_output_bytes", "max_bytes"], Some(1)),
        "seallink/duration" => parse(&["max_duration_sec", "max_wall_sec"], Some(1)),
        "seallink/coins" => parse(&["amount"], None),
        "seallink/cost" => parse(&["max_cost"], None),
        "seallink/tokens" => parse(&["max_tokens"], None),
        other => exceeded(format!("no reserve formula for quota kind {other:?}")),
    }
}

/// Canonical `bucket_id`: `term`; `blocks:N` -> `blk:<anchor_h + floor((tip - anchor_h)/N)*N>`;
/// `seconds:S` -> `sec:<floor(now/S)*S>`.
pub fn bucket_id(window: &str, anchor_h: u64, tip: u64, now: u64) -> RResult<String> {
    if window == "term" {
        return Ok("term".into());
    }
    if let Some(n) = window.strip_prefix("blocks:").and_then(|n| n.parse::<u64>().ok()).filter(|n| *n > 0) {
        let k = tip.saturating_sub(anchor_h) / n;
        return Ok(format!("blk:{}", anchor_h + k * n));
    }
    if let Some(s) = window.strip_prefix("seconds:").and_then(|n| n.parse::<u64>().ok()).filter(|n| *n > 0) {
        return Ok(format!("sec:{}", (now / s) * s));
    }
    exceeded(format!("malformed quota window {window:?}"))
}

/// The template capability quota ceiling of tuple `t` for the row account: the quota of a
/// template capability that the matched child capability narrows.
fn row_cap(row: &RowBinding, child_cap: &Value, t: &(String, String, String, String)) -> Option<u128> {
    row.template.arr_of("capabilities").iter().filter(|tc| sl_wire::capability_narrows(child_cap, tc)).find_map(|tc| {
        tc.arr_of("quotas").iter().find(|q| quota_tuple(q).as_ref() == Some(t)).and_then(|q| q.str_of("max")).and_then(sl_core::parse_uint64_str).map(u128::from)
    })
}

/// Reservation plan of capability `cap` of `leaf`, in signed `cap.quotas[]` order with `own`
/// immediately before `row` per quota (`row` only for a depth-2 child whose row template
/// carries the quota).
#[allow(clippy::too_many_arguments)]
pub fn plan_lines(cap: &Value, leaf: &Grant, root: &Grant, row: Option<&RowBinding>, action: &str, args: &Value, tip: u64, now: u64) -> RResult<Vec<QuotaLine>> {
    let mut out = Vec::new();
    for q in cap.arr_of("quotas") {
        let Some(t) = quota_tuple(q) else { return exceeded("malformed quota") };
        let max = q.str_of("max").and_then(sl_core::parse_uint64_str).map(u128::from).ok_or_else(|| Refusal::new(codes::QUOTA_EXCEEDED, "quota max malformed"))?;
        let amount = debit_amount(&t.0, &t.2, action, args)?;
        out.push(QuotaLine {
            account: "own",
            row_ordinal: None,
            grant_id: leaf.id.clone(),
            kind: t.0.clone(),
            resource: t.1.clone(),
            unit: t.2.clone(),
            window: t.3.clone(),
            bucket_id: bucket_id(&t.3, leaf.not_before_height(), tip, now)?,
            amount,
            max,
        });
        if let Some(r) = row {
            if let Some(rmax) = row_cap(r, cap, &t) {
                out.push(QuotaLine {
                    account: "row",
                    row_ordinal: Some(r.ordinal),
                    grant_id: r.parent_grant_id.clone(),
                    kind: t.0.clone(),
                    resource: t.1.clone(),
                    unit: t.2.clone(),
                    window: t.3.clone(),
                    bucket_id: bucket_id(&t.3, root.not_before_height(), tip, now)?,
                    amount,
                    max: rmax,
                });
            }
        }
    }
    Ok(out)
}

/// Clock-check keys of a capability's quotas (amount / bucket not yet computed).
pub fn plan_clock_keys(cap: &Value) -> Vec<QuotaLine> {
    cap.arr_of("quotas")
        .iter()
        .filter_map(quota_tuple)
        .map(|t| QuotaLine { account: "own", row_ordinal: None, grant_id: String::new(), kind: t.0, resource: t.1, unit: t.2, window: t.3, bucket_id: String::new(), amount: 0, max: 0 })
        .collect()
}

/// Seconds-window durable monotonic clock: `now >= quota_watermarks[qkey]`
/// (`QUOTA_CLOCK_REGRESSION`).
pub fn check_quota_clock(journal: &FencedJournal, lines: &[QuotaLine], now: u64) -> RResult<()> {
    for l in lines.iter().filter(|l| l.is_seconds()) {
        if let Some(w) = journal.state().quota_watermarks.get(&l.qkey()) {
            if now < *w {
                return refuse(codes::QUOTA_CLOCK_REGRESSION, format!("{}: now {now} < watermark {w}", l.qkey()));
            }
        }
    }
    Ok(())
}

/// `used(scope, qkey, bucket) + amount <= max` for every line (`QUOTA_EXCEEDED`).
pub fn check_balances(journal: &FencedJournal, lines: &[QuotaLine], session_id: Option<&str>) -> RResult<()> {
    for l in lines {
        let used = journal.state().quota_used(&l.scope(session_id), &l.qkey(), &l.bucket_id);
        if used + u128::from(l.amount) > l.max {
            return exceeded(format!("{} {} bucket {}: used {used} + {} > max {}", l.scope(session_id), l.qkey(), l.bucket_id, l.amount, l.max));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn j(s: &str) -> Value {
        sl_core::parse_json_str(s).unwrap()
    }

    #[test]
    fn buckets() {
        assert_eq!(bucket_id("term", 100, 250, 0).unwrap(), "term");
        assert_eq!(bucket_id("blocks:144", 1000, 1000, 0).unwrap(), "blk:1000");
        assert_eq!(bucket_id("blocks:144", 1000, 1287, 0).unwrap(), "blk:1144");
        assert_eq!(bucket_id("blocks:144", 1000, 1288, 0).unwrap(), "blk:1288");
        assert_eq!(bucket_id("seconds:3600", 0, 0, 1795220070).unwrap(), "sec:1795219200");
        assert!(bucket_id("weeks:1", 0, 0, 0).is_err());
    }

    #[test]
    fn debits() {
        let args = j(r#"{"op":"checkpoint","max_cost":"80","max_tokens":"500","size_bytes":"12"}"#);
        assert_eq!(debit_amount("seallink/count", "starts", "agent/session", &args).unwrap(), 0);
        assert_eq!(debit_amount("seallink/count", "calls", "agent/tool", &args).unwrap(), 1);
        assert_eq!(debit_amount("seallink/cost", "usd/2", "agent/tool", &args).unwrap(), 80);
        assert_eq!(debit_amount("seallink/tokens", "input-token", "agent/tool", &args).unwrap(), 500);
        assert_eq!(debit_amount("seallink/bytes", "bytes", "mail/send", &args).unwrap(), 12);
        assert_eq!(debit_amount("seallink/duration", "seconds", "agent/brief", &j("{}")).unwrap(), 1);
        assert_eq!(debit_amount("seallink/coins", "atomic", "x/y", &j("{}")).unwrap_err().code, "QUOTA_EXCEEDED");
        assert_eq!(debit_amount("seallink/cost", "usd/2", "x/y", &j(r#"{"max_cost":"1.5"}"#)).unwrap_err().code, "QUOTA_EXCEEDED");
        assert_eq!(debit_amount("com.example/widgets", "w", "x/y", &j("{}")).unwrap_err().code, "QUOTA_EXCEEDED");
    }

    #[test]
    fn required_quotas() {
        let p = crate::action::ActionProfile::resolve("mail/send", None).unwrap();
        let ok = j(r#"[{"kind":"seallink/count","max":"5","resource":"mailbox:id/a:w","unit":"messages","window":"term"}]"#);
        let wrong = j(r#"[{"kind":"seallink/count","max":"5","resource":"mailbox:id/a:x","unit":"messages","window":"term"}]"#);
        assert!(check_required_quotas(Some(&p), ok.as_array().unwrap(), "mailbox:id/a:w").is_ok());
        assert_eq!(check_required_quotas(Some(&p), wrong.as_array().unwrap(), "mailbox:id/a:w").unwrap_err().code, "QUOTA_EXCEEDED");
    }
}
