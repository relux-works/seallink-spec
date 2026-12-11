//! Partition-bound conformance journal. Local storage and the independent witness
//! are modelled separately so a failed CAS cannot publish a staged entry.
use crate::primitives::{jcs, object_id, sha, tagged};
use crate::Outcome;
use serde_json::{json, Value};
mod admission;
pub(crate) use admission::{live_grant_role, ward_approval};
mod contracts;
mod delegated;
mod operations;
mod sessions;
use std::collections::{BTreeMap, BTreeSet};

const MAIN_GENESIS: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
const LOST: &str = "JOURNAL_LOST";
const FENCED: &str = "JOURNAL_FENCED";
type Check<T = ()> = Result<T, String>;

pub(crate) fn step_diagnostic(mut observation: Value, message: String) -> String {
    if observation.get("verdict").is_none() {
        return message;
    }
    observation["assertion_error"] = Value::String(message);
    format!("OBSERVED_STEP: {}", observation)
}
fn arr(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn need(v: &Value) -> Check<&str> {
    v.as_str().ok_or_else(|| LOST.to_owned())
}
fn number(v: &Value) -> Check<u64> {
    v.as_u64().ok_or_else(|| LOST.to_owned())
}
fn flag(v: &Value, k: &str, default: bool) -> bool {
    v[k].as_bool().unwrap_or(default)
}
fn digest(v: &Value) -> Check<String> {
    let s = need(v)?;
    if s.len() != 64
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    {
        return Err(LOST.into());
    }
    Ok(s.to_owned())
}

fn closure_key(body: &Value) -> String {
    let subject = &body["subject"];
    if subject["subject_kind"] == "guardian_slot" {
        return object_id(
            &json!({"subject_kind":"guardian_slot","origin_id":subject["origin_id"],"outpoint":subject["outpoint"]}),
        );
    }
    if subject["subject_kind"] == "log_seal" {
        let registration = &subject["registration"];
        let mut key = format!(
            "log_seal:{}:{}:{}:{}:{}",
            body["cause"]
                .as_str()
                .or(body["reason"].as_str())
                .unwrap_or(""),
            subject["name"].as_str().unwrap_or(""),
            registration["txid"].as_str().unwrap_or(""),
            registration["vout"],
            subject["log_id"].as_str().unwrap_or("*"),
        );
        if let Some(floor) = subject["min_log_root_height"].as_u64() {
            key.push_str(&format!(":mrh={floor}"));
        }
        return key;
    }
    if subject["subject_kind"] != "role" {
        return object_id(subject);
    }
    let mut id = subject.clone();
    if let Some(o) = id.as_object_mut() {
        o.remove("cutoff_height");
        o.remove("retired_before_height");
    }
    object_id(&json!([id, body["cause"]]))
}
pub fn entry_invariants(e: &Value) -> Check {
    let b = &e["body"];
    for key in ["debits", "reservations", "settlements"] {
        for line in arr(&b[key]) {
            if let Some((_, suffix)) = line["bucket_id"].as_str().and_then(|s| s.split_once(':')) {
                if suffix
                    .parse::<u64>()
                    .ok()
                    .is_none_or(|n| n > 9007199254740991 || n.to_string() != suffix)
                {
                    return Err("WIRE_MEMBER".into());
                }
            }
        }
    }
    match e["kind"].as_str() {
        Some("log-head") => {
            let n = b["max_seq"]
                .as_u64()
                .filter(|n| (1..=4096).contains(n))
                .ok_or("WIRE_MEMBER")?;
            let peaks = b["checkpoints_peaks"].as_array().ok_or("WIRE_MEMBER")?;
            // SPEC-05 §6: a cold head with multiple untracked peaks persists [].
            if n == 4096 && b["terminal"] != true
                || n > 1
                    && b["checkpoints_root"]
                        == hex::encode(tagged("seallink-log-ckpt-empty/1", &[]))
            {
                return Err("WIRE_MEMBER".into());
            }
            if peaks.is_empty() && (n - 1).count_ones() > 1 {
                return Ok(());
            }
            if (n - 1).count_ones() as usize != peaks.len() {
                return Err("WIRE_MEMBER".into());
            }
            let mut acc = None::<Vec<u8>>;
            for p in peaks.iter().rev() {
                let mut h =
                    hex::decode(p.as_str().ok_or("WIRE_MEMBER")?).map_err(|_| "WIRE_MEMBER")?;
                if h.len() != 32 {
                    return Err("WIRE_MEMBER".into());
                }
                if let Some(right) = acc {
                    h.extend(right);
                    h = tagged("seallink-log-ckpt-node/1", &h).to_vec();
                }
                acc = Some(h);
            }
            let root = acc.unwrap_or_else(|| tagged("seallink-log-ckpt-empty/1", &[]).to_vec());
            if b["checkpoints_root"] != hex::encode(root) {
                return Err("WIRE_MEMBER".into());
            }
        }
        Some("settlement") if b["outcome"] == "uncertain" => {
            if arr(&b["settlements"]).iter().any(|l| l["released"] != "0") {
                return Err("WIRE_MEMBER".into());
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Clone)]
struct Witness {
    pos: u64,
    head: String,
    token: u64,
    journal_id: String,
    network: String,
    genesis: String,
}

#[derive(Clone)]
pub struct Journal {
    planning: bool,
    pub pos: u64,
    pub head: String,
    network: String,
    genesis: String,
    enabled_modules: Value,
    id: String,
    token: u64,
    witness: Witness,
    seed: Value,
    prev: Option<String>,
    entries: Vec<Value>,
    pub closures: BTreeMap<String, Value>,
    nonces: BTreeMap<(String, String), String>,
    pub sessions: BTreeMap<String, Value>,
    seen_tokens: BTreeSet<String>,
    closed_sessions: BTreeSet<String>,
    pending: BTreeMap<String, Value>,
    burned: BTreeSet<String>,
    consumed: BTreeSet<String>,
    receipts: BTreeMap<String, Value>,
    receipt_store: Value,
    pub balances: BTreeMap<(String, String, String), u64>,
    zero_debit_halt_counts: BTreeMap<String, u64>,
    pub(crate) watermarks: BTreeMap<String, u64>,
    header_view: Value,
    confirmed_records: Check,
    recovery_boundary_cleared: bool,
    pub boundary: Option<(u64, u64, u64)>,
}

impl Journal {
    pub fn from_seed(s: &Value, i: &Value) -> Check<Self> {
        let mut j = Self::load(s, i, false)?;
        j.check(false)?;
        Ok(j)
    }
    fn load(s: &Value, i: &Value, restart: bool) -> Check<Self> {
        let id = digest(&s["journal_id"])?;
        let pinned = (
            i["pinned_network"].as_str().unwrap_or("main"),
            i["pinned_genesis"].as_str().unwrap_or(MAIN_GENESIS),
        );
        let (n, g) = match s.get("chain_scope") {
            Some(Value::Array(a)) if a.len() == 2 => (need(&a[0])?, need(&a[1])?),
            Some(Value::Null)
                if !restart
                    && s["pos"].as_u64().unwrap_or(0) == 0
                    && s["witness_pos"].as_u64().unwrap_or(0) == 0
                    && s.get("witness_commitment").is_none()
                    && s["external_witness"]
                        .get("network")
                        .is_none_or(|v| v == pinned.0)
                    && s["external_witness"]
                        .get("genesis")
                        .is_none_or(|v| v == pinned.1) =>
            {
                pinned
            }
            Some(Value::Null) => return Err("CHAIN_MISMATCH".into()),
            Some(_) => return Err(LOST.into()),
            None => (
                s["network"].as_str().unwrap_or(pinned.0),
                s["genesis"].as_str().unwrap_or(pinned.1),
            ),
        };
        if (n, g) != pinned {
            return Err("CHAIN_MISMATCH".into());
        }
        for (_, head) in s["log_heads"].as_object().into_iter().flatten() {
            entry_invariants(&json!({"kind":"log-head","body":head})).map_err(|_| LOST)?;
        }
        let init = json!({"network":n,"genesis":g,"journal_id":id});
        let head = hex::encode(tagged("seallink-journal-init/1", &jcs(&init)));
        let token = s["write_token"].as_u64().unwrap_or(1);
        let mut j = Self {
            enabled_modules: i["enabled_modules"].clone(),
            planning: false,
            pos: 0,
            head: head.clone(),
            network: n.to_owned(),
            genesis: g.to_owned(),
            id: id.clone(),
            token,
            witness: Witness {
                pos: 0,
                head,
                token,
                journal_id: id,
                network: n.to_owned(),
                genesis: g.to_owned(),
            },
            seed: s.clone(),
            prev: None,
            entries: vec![],
            closures: BTreeMap::new(),
            nonces: BTreeMap::new(),
            sessions: BTreeMap::new(),
            seen_tokens: BTreeSet::new(),
            closed_sessions: BTreeSet::new(),
            pending: BTreeMap::new(),
            burned: BTreeSet::new(),
            consumed: BTreeSet::new(),
            receipts: BTreeMap::new(),
            receipt_store: s["receipt_store"].clone(),
            balances: BTreeMap::new(),
            zero_debit_halt_counts: BTreeMap::new(),
            watermarks: BTreeMap::new(),
            header_view: Self::header_view(&i["chain"]),
            confirmed_records: crate::ledger::confirmed_records(&i["chain"]),
            recovery_boundary_cleared: true,
            boundary: None,
        };
        if restart
            && flag(s, "require_witness", true)
            && (s.get("witness_pos").is_none() || s.get("witness_commitment").is_none())
        {
            return Err(LOST.into());
        }
        if let Some(boundary) = s.get("recovery_epoch_cutoff") {
            j.recovery_boundary_cleared = false;
            j.boundary = Some((
                number(&boundary["fenced_at"])?,
                number(&boundary["boundary_height"])?,
                number(&boundary["boundary_header_time"])?,
            ));
        }
        for entry in arr(&s[if restart {
            "entries"
        } else {
            "initial_entries"
        }]) {
            let full = if !restart
                && entry.as_object().is_some_and(|o| {
                    o.len() == 2 && o.contains_key("kind") && o.contains_key("body")
                }) {
                j.envelope(need(&entry["kind"])?, &entry["body"])?
            } else {
                entry.clone()
            };
            j.apply(&full, !restart).map_err(|e| {
                if e.starts_with("UNIMPLEMENTED:") {
                    e
                } else {
                    LOST.into()
                }
            })?;
        }
        if let Some(pos) = s.get("pos") {
            if number(pos)? != j.pos {
                j.seed["store_readable"] = false.into();
            }
        }
        if let Some(head) = s.get("commitment") {
            j.head = digest(head)?
        }
        if let Some(m) = s["closures"].as_object() {
            for (k, v) in m {
                j.closures.insert(k.clone(), v.clone());
                if v["subject"].is_object() {
                    j.closures.insert(closure_key(v), v.clone());
                }
            }
        }
        if let Some(m) = s["sessions"].as_object() {
            for (k, v) in m {
                let sid = v["session_id"].as_str().unwrap_or(k);
                let mut record = v.clone();
                record["session_id"] = json!(sid);
                let token = v["token_sha256"].as_str().unwrap_or(k);
                record["token_sha256"] = json!(token);
                if v["closed"] == true {
                    j.closed_sessions.insert(sid.to_string());
                }
                j.seen_tokens.insert(token.to_string());
                for old in arr(&v["superseded_token_sha256s"]) {
                    j.seen_tokens.insert(digest(old)?);
                    if old == token {
                        return Err(LOST.into());
                    }
                }
                j.sessions.insert(sid.to_string(), record);
            }
        }
        if let Some(m) = s["nonces"].as_object() {
            for (k, v) in m {
                j.nonces.insert((k.clone(), digest(v)?), String::new());
            }
        }
        for b in arr(&s["quotas_used"]) {
            j.balances.insert(
                (
                    need(&b["scope"])?.into(),
                    object_id(&b["quota_key"]),
                    need(&b["bucket_id"])?.into(),
                ),
                number(&b["used"])?,
            );
        }
        for w in arr(&s["quota_watermarks"]) {
            let val = number(&w["watermark"])?;
            let m = j.watermarks.entry(object_id(&w["qkey"])).or_default();
            *m = (*m).max(val);
        }
        let ew = &s["external_witness"];
        if ew.is_object() {
            j.witness = Witness {
                pos: number(&ew["pos"])?,
                head: digest(&ew["commitment"])?,
                token: number(&ew["active_write_token"])?,
                journal_id: need(&ew["journal_id"])?.into(),
                network: ew["network"].as_str().unwrap_or(n).into(),
                genesis: ew["genesis"].as_str().unwrap_or(g).into(),
            };
        } else {
            j.witness.pos = if let Some(p) = s.get("witness_pos") {
                number(p)?
            } else {
                j.pos
            };
            j.witness.head = if let Some(h) = s.get("witness_commitment") {
                digest(h)?
            } else {
                j.head.clone()
            };
        }
        if let Some(map) = s["session_token_map"].as_object() {
            for (sid, token) in map {
                let hash = hex::encode(sha(need(token)?.as_bytes()));
                if j.closed_sessions.contains(sid)
                    || j.sessions
                        .get(sid)
                        .is_none_or(|v| v["token_sha256"] != hash)
                {
                    return Err(LOST.into());
                }
            }
        }
        Ok(j)
    }
    fn envelope(&self, kind: &str, body: &Value) -> Check<Value> {
        let pos = self.pos.checked_add(1).ok_or(LOST)?;
        Ok(
            json!({"type":"seallink-journal-entry/1","journal_id":self.id,"prev_commitment":self.head,"pos":pos,"kind":kind,"body":body}),
        )
    }
    pub(crate) fn check(&mut self, _append: bool) -> Check {
        self.check_continuity(false)
    }

    fn check_continuity(&mut self, recovery_action: bool) -> Check {
        let w = &mut self.witness;
        if !flag(&self.seed, "witness_readable", true)
            || !flag(&self.seed, "store_readable", true)
            || self
                .seed
                .get("witness_journal_id")
                .is_some_and(|v| v != &self.id)
            || w.journal_id != self.id
            || w.network != self.network
            || w.genesis != self.genesis
        {
            return Err(LOST.into());
        }
        if !flag(&self.seed, "write_token_active", true) || self.token != w.token {
            return Err(FENCED.into());
        }
        if w.pos.checked_add(1) == Some(self.pos) && self.prev.as_deref() == Some(&w.head) {
            let entry = self.entries.last().ok_or(LOST)?;
            let mut data = hex::decode(&w.head).map_err(|_| LOST)?;
            data.extend(jcs(entry));
            if entry["pos"] != self.pos
                || entry["journal_id"] != self.id
                || entry["prev_commitment"] != w.head
                || hex::encode(tagged("seallink-journal-step/1", &data)) != self.head
            {
                return Err(LOST.into());
            }
            w.pos = self.pos;
            w.head = self.head.clone();
        }
        if !recovery_action && !self.recovery_boundary_cleared {
            return Err(FENCED.into());
        }
        if w.pos > self.pos {
            return Err(FENCED.into());
        }
        if w.pos != self.pos || w.head != self.head {
            return Err(LOST.into());
        }
        Ok(())
    }

    fn seal_closed(&self, seal: &Value) -> bool {
        let point = serde_json::json!({"txid":seal["txid"],"vout":seal["vout"]});
        let subject = serde_json::json!({"subject_kind":"seal","outpoint":point});
        let legacy = format!("{}:{}", seal["txid"].as_str().unwrap_or(""), seal["vout"]);
        self.closures.contains_key(&object_id(&subject)) || self.closures.contains_key(&legacy)
    }
    /// Return true for an idempotent statement at the current active head.
    pub(crate) fn check_statement_head(&self, body: &Value) -> Check<bool> {
        let signer_class = body["signer_class"].as_str().unwrap_or("role");
        let mut rollback_floor = None;
        let mut latest = None;
        let mut own_head = None;
        let reg = &body["issuer_registration"];
        let reg_key = format!("{}:{}", need(&reg["txid"])?, number(&reg["vout"])?);
        for head in arr(&self.seed["statement_heads"])
            .iter()
            .chain(
                self.entries
                    .iter()
                    .filter(|e| e["kind"] == "statement-head")
                    .map(|e| &e["body"]),
            )
            .filter(|h| {
                (h["issuer_registration"] == *reg || h["reg_key"] == reg_key)
                    && ["issuer_name", "scope_key", "statement_kind"]
                        .iter()
                        .all(|k| h[k] == body[k])
            })
        {
            latest = Some(head);
            let class = head["signer_class"].as_str().unwrap_or("role");
            if signer_class == class {
                own_head = Some(head);
            }
            if signer_class == "device" || class == "role" {
                rollback_floor = Some(rollback_floor.unwrap_or(0).max(number(&head["seq"])?));
            }
        }
        let seq = number(&body["seq"])?;
        let matches_statement = |head: &Value| {
            head["statement_id"] == body["statement_id"] && head["seq"] == body["seq"]
        };
        if rollback_floor
            .is_some_and(|n| seq < n || seq == n && !latest.is_some_and(matches_statement))
        {
            return Err("MANIFEST_ROLLBACK".into());
        }
        Ok(own_head.is_some_and(matches_statement))
    }

    fn apply(&mut self, e: &Value, seed_projection: bool) -> Check {
        if e["journal_id"] != self.id
            || e["prev_commitment"] != self.head
            || number(&e["pos"])? != self.pos.checked_add(1).ok_or(LOST)?
        {
            return Err(LOST.into());
        }
        let raw = jcs(e);
        if raw.len() > 65536 {
            return Err("WIRE_SIZE".into());
        }
        crate::wire::run(
            &json!({"object":e,"expected_type":"seallink-journal-entry/1","enabled_modules":self.enabled_modules}),
        )?;
        entry_invariants(e)?;
        let b = &e["body"];
        match need(&e["kind"])? {
            "closure" => {
                self.closures.insert(closure_key(b), b.clone());
            }
            "nonce" => {
                self.nonces.insert(
                    (need(&b["scope"])?.into(), need(&b["nonce"])?.into()),
                    need(&b["invocation_id"])?.into(),
                );
            }
            "session-state" => {
                let sid = need(&b["session_id"])?;
                if self.closed_sessions.contains(sid)
                    || b["op"] == "close" && !self.sessions.contains_key(sid)
                    || b["op"] == "open" && b["request_id"] != b["session_id"]
                {
                    return Err("SESSION_INVALID".into());
                }
                self.nonces.insert(
                    (need(&b["grant_id"])?.into(), need(&b["nonce"])?.into()),
                    need(&b["request_id"])?.into(),
                );
                let mut state = b.clone();
                if let Some(prev) = self.sessions.get(sid) {
                    if b["op"] == "open" {
                        return Err("SESSION_INVALID".into());
                    }
                    if b["op"] == "extend"
                        && ["opener_auth_seal", "member_entry_seal"]
                            .iter()
                            .any(|k| b.get(*k).is_some() && b[*k] != prev[*k])
                    {
                        return Err("SESSION_INVALID".into());
                    }
                    for k in ["token_sha256", "opener_auth_seal", "member_entry_seal"] {
                        if state.get(k).is_none() && prev.get(k).is_some() {
                            state[k] = prev[k].clone();
                        }
                    }
                }
                if b["op"] == "close" {
                    self.closed_sessions.insert(sid.into());
                    state["state"] = json!("closed");
                } else {
                    if self.closed_sessions.contains(sid) {
                        return Err("SESSION_INVALID".into());
                    }
                    state["state"] = json!("open");
                    if let Some(h) = b["token_sha256"].as_str() {
                        let keeps_token = b["op"] == "extend"
                            && self
                                .sessions
                                .get(sid)
                                .is_some_and(|v| v["token_sha256"] == h);
                        if !self.seen_tokens.insert(h.into()) && !keeps_token {
                            return Err("SESSION_INVALID".into());
                        }
                    }
                }
                self.sessions.insert(sid.into(), state);
            }
            "reservation" => {
                let id = need(&b["invocation_id"])?;
                self.nonces.insert(
                    (need(&b["grant_id"])?.into(), need(&b["nonce"])?.into()),
                    id.into(),
                );
                self.pending.insert(id.into(), b.clone());
                self.debit(b, "reservations", "amount", false)?;
                self.count_halts(b, "reservations", false)?;
            }
            "session-use" => {
                self.debit(b, "debits", "amount", false)?;
                self.count_halts(b, "debits", false)?;
            }
            "settlement" => {
                let id = need(&b["invocation_id"])?;
                if self.burned.contains(id) {
                    return Err(LOST.into());
                }

                let hash = need(&b["receipt_sha256"])?;
                let receipt = self.receipt_store.get(hash).unwrap_or(&Value::Null);
                let receipt_valid = if receipt.is_null() {
                    seed_projection
                } else {
                    object_id(receipt) == hash
                };
                if !receipt_valid {
                    return Err(LOST.into());
                }
                let pending = self.pending.get(id).ok_or(LOST)?;
                operations::check_settlement_lines(
                    pending,
                    b,
                    (!receipt.is_null()).then_some(receipt),
                )?;
                self.receipts.insert(id.into(), receipt.clone());
                self.debit(b, "settlements", "released", true)?;
                if b["outcome"] != "uncertain" {
                    if let Some(pending) = self.pending.remove(id) {
                        if b["outcome"] == "refused" {
                            self.count_halts(&pending, "reservations", true)?;
                        }
                    }
                }
                if b["single_use_consumed"] == true {
                    self.consumed.insert(need(&b["grant_id"])?.into());
                }
            }
            "recovery" => {
                if self
                    .entries
                    .iter()
                    .rev()
                    .find(|e| e["kind"] == "recovery")
                    .is_some_and(|e| {
                        e["body"]["new_write_token"].as_u64() >= b["new_write_token"].as_u64()
                    })
                    || number(&b["new_write_token"])? <= number(&b["prev_write_token"])?
                    || self.boundary.is_some_and(|(previous, _, _)| {
                        b["fenced_at"].as_u64().is_none_or(|n| n < previous)
                    })
                {
                    return Err("WIRE_INTEGER".into());
                }
                self.recovery_boundary_cleared = number(&b["boundary_header_time"])?
                    > number(&b["fenced_at"])?.saturating_add(7200);
                let (_, old_height, old_time) = self.boundary.unwrap_or((0, 0, 0));
                self.boundary = Some((
                    number(&b["fenced_at"])?,
                    number(&b["boundary_height"])?.max(old_height),
                    number(&b["boundary_header_time"])?.max(old_time),
                ));
                for (id, p) in &self.pending {
                    self.burned.insert(id.clone());
                    if p["single_use"] == true {
                        self.consumed.insert(need(&p["grant_id"])?.into());
                    }
                }
            }
            "boundary" => {
                if let Some((f, h, t)) = self.boundary {
                    let ht = number(&b["header_time"])?;
                    let height = number(&b["block_height"])?;
                    self.recovery_boundary_cleared |= ht > f.saturating_add(7200);
                    self.boundary = Some((f, h.max(height), t.max(ht)));
                }
            }
            // These durable index records are retained verbatim for their owning domain.
            "migration-applied" => {
                if !crate::services::migration_fresh(&self.entries, b) {
                    return Err("SERVICE_MIGRATION_INVALID".into());
                }
            }
            "statement-head" => {
                self.check_statement_head(b)?;
            }
            "manifest-head" | "log-head" => {}
            _ => return Err("WIRE_MEMBER".into()),
        }
        let mut data = hex::decode(&self.head).map_err(|_| LOST)?;
        data.extend(raw);
        self.prev = Some(std::mem::replace(
            &mut self.head,
            hex::encode(tagged("seallink-journal-step/1", &data)),
        ));
        self.pos += 1;
        self.entries.push(e.clone());
        Ok(())
    }
    fn debit(&mut self, body: &Value, lines: &str, field: &str, release: bool) -> Check {
        for l in arr(&body[lines]) {
            let scope = match need(&l["account"])? {
                "own" => format!("own:{}", need(&l["grant_id"])?),
                "row" => format!(
                    "row:{}:{}",
                    need(&l["grant_id"])?,
                    number(&l["row_ordinal"])?
                ),
                "session" => format!("session:{}", need(&body["session_id"])?),
                _ => return Err(LOST.into()),
            };
            let q = object_id(&json!([
                l["quota_kind"],
                l["resource"],
                l["unit"],
                l["window"]
            ]));
            let amount = need(&l[field])?.parse::<u64>().map_err(|_| LOST)?;
            let bal = self
                .balances
                .entry((scope.clone(), q.clone(), need(&l["bucket_id"])?.into()))
                .or_default();
            *bal = if release {
                bal.checked_sub(amount)
            } else {
                bal.checked_add(amount)
            }
            .ok_or(LOST)?;
            if need(&l["window"])?.starts_with("seconds:") {
                let at = number(&body["recorded_at"])?;
                let w = self.watermarks.entry(q).or_default();
                *w = (*w).max(at);
            }
        }
        Ok(())
    }
    pub fn nonce(&self, scope: &str, nonce: &str) -> Option<&str> {
        self.nonces
            .get(&(scope.into(), nonce.into()))
            .map(String::as_str)
    }
    /// Evaluate nested verifiers against a private journal view. Proposed
    /// entries are authenticated and replay-checked but never published by it.
    pub(crate) fn plan(&self) -> Self {
        let mut view = self.clone();
        view.planning = true;
        view
    }

    /// Replay proposed entries through normal CAS only after all proofs pass.
    pub(crate) fn commit_plan(&mut self, view: &Self) -> Check {
        let proposed = view.entries.get(self.entries.len()..).ok_or(LOST)?;
        if proposed.is_empty() {
            return Ok(());
        }
        let mut staged = self.plan();
        for entry in proposed {
            if entry["prev_commitment"] != staged.head {
                return Err(LOST.into());
            }
            staged.append(need(&entry["kind"])?, &entry["body"])?;
        }
        if !self.planning {
            self.confirmed_records.clone()?;
        }
        self.check_write_race()?;
        staged.planning = self.planning;
        *self = staged;
        if !self.planning {
            for entry in proposed {
                record_append(need(&entry["kind"])?);
            }
        }
        Ok(())
    }

    fn observe_chain(&mut self, chain: &Value) {
        self.header_view = Self::header_view(chain);
        self.confirmed_records = crate::ledger::confirmed_records(chain);
    }
    fn header_view(chain: &Value) -> Value {
        json!({"network":chain["network"],"genesis":chain["genesis"],"tip_height":chain["tip_height"],"tip_hash":chain["tip_hash"],
            "blocks":chain["blocks"],"block_times":chain["block_times"]})
    }
    fn check_recovery_header(&self, kind: &str, body: &Value) -> Check {
        let (height, time, fence) = match kind {
            "recovery" => (
                &body["boundary_height"],
                &body["boundary_header_time"],
                number(&body["fenced_at"])?,
            ),
            "boundary" if self.boundary.is_some() => (
                &body["block_height"],
                &body["header_time"],
                self.boundary.unwrap().0,
            ),
            _ => return Ok(()),
        };
        if number(time)? <= fence.saturating_add(7200) {
            return Ok(());
        }
        let c = &self.header_view;
        let h = number(height)?;
        if c["network"].is_null() {
            return Err("CHAIN_FRAME_INVALID".into());
        }
        if c["network"] != self.network || c["genesis"] != self.genesis {
            return Err("CHAIN_MISMATCH".into());
        }
        let hash = if kind == "boundary" {
            body["block_hash"].as_str()
        } else {
            c["blocks"].as_object().and_then(|m| {
                m.iter()
                    .find(|(_, v)| *v == height)
                    .map(|(hash, _)| hash.as_str())
            })
        };
        if c["tip_height"].as_u64().is_none_or(|tip| h > tip)
            || hash.is_none_or(|hash| {
                c["blocks"][hash] != h || c["tip_height"] == h && c["tip_hash"] != hash
            })
            || c["block_times"][h.to_string()] != *time
        {
            return Err("CHAIN_FRAME_INVALID".into());
        }
        Ok(())
    }

    fn halt_key(line: &Value) -> String {
        object_id(&json!([
            line["account"],
            line["grant_id"],
            line["row_ordinal"],
            line["resource"],
            line["window"],
            line["bucket_id"]
        ]))
    }

    fn halt_count(&self, line: &Value) -> u64 {
        self.zero_debit_halt_counts
            .get(&Self::halt_key(line))
            .copied()
            .unwrap_or(0)
    }

    fn count_halts(&mut self, body: &Value, lines: &str, refund: bool) -> Check {
        if body["action"] != "agent/session" || body["op"] != "halt" {
            return Ok(());
        }
        // A single halt can have zero starts and zero duration in the same bucket.
        let keys: BTreeSet<_> = arr(&body[lines])
            .iter()
            .filter(|l| l["amount"] == "0")
            .map(Self::halt_key)
            .collect();
        for key in keys {
            let count = self.zero_debit_halt_counts.entry(key).or_default();
            *count = if refund {
                count.checked_sub(1)
            } else {
                count.checked_add(1)
            }
            .ok_or(LOST)?;
        }
        Ok(())
    }

    fn check_write_race(&self) -> Check {
        match self.seed["write_race"].as_str().filter(|_| !self.planning) {
            Some("fence") => Err(FENCED.into()),
            Some("drift") => Err(LOST.into()),
            Some("oversized_entry" | "value_err") => Err("WIRE_SIZE".into()),
            _ => Ok(()),
        }
    }

    pub fn append(&mut self, kind: &str, body: &Value) -> Check {
        self.check_continuity(matches!(kind, "boundary" | "recovery"))?;
        self.check_write_race()?;
        let entry = self.envelope(kind, body)?;
        // Staging in a copy also keeps failed balance / receipt checks atomic.
        let mut staged = self.clone();
        staged.apply(&entry, false)?;
        self.check_recovery_header(kind, body)?;
        if !self.planning {
            self.confirmed_records.clone()?;
        }
        staged.witness.pos = staged.pos;
        staged.witness.head = staged.head.clone();
        *self = staged;
        if self.planning {
            return Ok(());
        }
        record_append(kind);
        Ok(())
    }
    pub(super) fn domain_seed(&self) -> Value {
        let mut seed = self.seed.clone();
        seed["initial_entries"] = json!(self.entries);
        seed["pos"] = self.pos.into();
        seed["commitment"] = self.head.clone().into();
        seed["witness_pos"] = self.witness.pos.into();
        seed["witness_commitment"] = self.witness.head.clone().into();
        if seed["external_witness"].is_object() {
            seed["external_witness"]["pos"] = self.witness.pos.into();
            seed["external_witness"]["commitment"] = self.witness.head.clone().into();
        }
        seed["receipt_store"] = self.receipt_store.clone();
        seed
    }
    pub(crate) fn record_closure(&mut self, b: &Value) -> Check {
        if let Some(old) = self.closures.get(&closure_key(b)) {
            let cutoff = if b["cause"] == "CRED_ISSUER_CLOSED"
                || b["subject"]["subject_kind"] == "log_seal"
            {
                "cutoff_height"
            } else {
                "retired_before_height"
            };
            let prev = old["subject"][cutoff].as_u64();
            let next = b["subject"][cutoff].as_u64();
            let tighter = match (prev, next) {
                (Some(_), None) => true,
                (Some(a), Some(b)) => {
                    if cutoff == "cutoff_height" {
                        b < a
                    } else {
                        b > a
                    }
                }
                _ => false,
            };
            if !tighter {
                return Ok(());
            }
        }
        self.append("closure", b)
    }
}

pub fn continuity(seed: &Value, inputs: &Value) -> Check {
    Journal::from_seed(seed, inputs).map(drop)
}

fn cas(i: &Value) -> Outcome {
    if i.get("chain_scope") == Some(&Value::Null) {
        return Err(LOST.into());
    }

    let mut a = Journal::load(i, i, false)?;
    if let Some(op) = i.get("replica_b_advance") {
        let mut b = a.clone();
        let token = number(&op["new_write_token"])?;
        if token <= b.token {
            return Err(FENCED.into());
        }
        b.witness.token = token;
        b.token = token;
        b.append(need(&op["append_kind"])?, &op["append_body"])?;
        a.witness = b.witness;
    }
    if flag(i, "use_closure_helper", false) {
        a.record_closure(&i["append_body"])?
    } else {
        let kind = i["append_kind"]
            .as_str()
            .ok_or("UNIMPLEMENTED: no append or replica operation supplied")?;
        a.append(kind, &i["append_body"])?;
    }
    Ok("ADMIT")
}

fn entry_wire(i: &Value) -> Outcome {
    let mut j = Journal::from_seed(i, i)?;
    let kind = need(&i["kind"])?;
    let e = j.envelope(kind, &i["body"])?;
    let bytes = jcs(&e);
    // Entry wire validity is independent of availability of the separate receipt blob.
    crate::wire::run(
        &json!({"object":e,"expected_type":"seallink-journal-entry/1","enabled_modules":i["enabled_modules"]}),
    )?;
    entry_invariants(&e)?;
    j.append(kind, &i["body"])?;
    if i["expect_gt_16384"] == true && bytes.len() <= 16384
        || i["expect_exact_bytes"]
            .as_u64()
            .is_some_and(|n| n != bytes.len() as u64)
    {
        return Err("ASSERTION: journal entry length".into());
    }
    Ok("ADMIT")
}

pub fn run(runner: &str, i: &Value) -> Outcome {
    match runner {
        "bearer_session" | "session_lifecycle" => sessions::run(runner, i),
        "invocation"
        | "commit_edge"
        | "two_phase_commit"
        | "single_use_anti_dos"
        | "sibling_rows_replay"
        | "restart_recovery"
        | "multi_step_journal" => operations::run(runner, i),
        "continuity" => continuity(&i["journal"], i).map(|_| "ADMIT"),
        "journal_cas_fence" => cas(i),
        "journal_entry_wire" => entry_wire(i),
        "replay_journal_tamper" => {
            let mut j = Journal::load(i, i, true)?;
            j.check(false)?;
            Ok("ADMIT")
        }
        _ => Err(format!("UNIMPLEMENTED: {runner}")),
    }
}

pub(crate) fn admit_trace(i: &Value, j: &mut Journal) -> Outcome {
    j.observe_chain(&i["chain"]);
    admission::invocation(i, j).and_then(|v| j.confirmed_records.clone().map(|_| v))
}
pub(crate) fn commit_trace(i: &Value, j: &mut Journal, receipt: &Value) -> Outcome {
    j.observe_chain(&i["chain"]);
    operations::settle(j, receipt, i).and_then(|v| j.confirmed_records.clone().map(|_| v))
}
impl Journal {
    pub(crate) fn entries(&self) -> &[Value] {
        &self.entries
    }
}
pub(crate) fn reopen_trace(j: &Journal, i: &Value) -> Check<Journal> {
    operations::reopen(j, i)
}
impl Journal {
    pub(crate) fn cached_receipt(&self, invocation_id: &str) -> Option<&Value> {
        self.receipts
            .get(invocation_id)
            .filter(|r| !r.is_null() && self.receipt_store.get(object_id(r)) == Some(*r))
    }
}

// Runner assertions observe successful append boundaries, including calls into
// nested verifiers. Reconstructing a journal from its seed does not append.
thread_local! {
    static APPENDS: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

fn record_append(kind: &str) {
    APPENDS.with(|count| {
        let (writes, closures) = count.get();
        count.set((writes + 1, closures + u64::from(kind == "closure")));
    });
    #[cfg(test)]
    preauth_tests::on_commit(kind);
}

pub(crate) fn assert_writes(i: &Value, verify: impl FnOnce() -> Outcome) -> Outcome {
    let writes = i["expect_zero_writes"] == true;
    let closures = i["expect_zero_closures"] == true;
    if !writes && !closures {
        return verify();
    }
    let before = APPENDS.get();
    let outcome = verify();
    let after = APPENDS.get();
    if (writes && after.0 != before.0) || (closures && after.1 != before.1) {
        return Err(step_diagnostic(
            crate::observed(outcome),
            format!(
                "journal appended {} entries, {} closures",
                after.0 - before.0,
                after.1 - before.1
            ),
        ));
    }
    outcome
}

#[cfg(test)]
mod preauth_tests;

#[cfg(test)]
mod draft27_tests;
