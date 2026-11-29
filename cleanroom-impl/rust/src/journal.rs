//! `(network, genesis)`-partitioned hash-chained fenced journal with an external CAS witness
//! (SPEC-06 §6, SL-GRNT-014) and the derived state reconstructed from its entries.
//!
//! The seed format accepted by `Journal::from_seed` mirrors the `journal` runner input
//! (implementation-private in the reference harness; see SPEC-GAPS G-018).

use crate::hash::{hex, tagged, tagged_parts, unhex32, H32};
use crate::json::{jcs, Map, Value};
use crate::names::Resolved;
use crate::verifier::{Code, VCfg};
use crate::wire;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub struct Closure {
    pub key: String,
    pub cause: String,
    pub subject: Option<Value>,
    pub body: Value,
}

#[derive(Clone, Debug)]
pub struct Journal {
    pub id: String,
    pub network: Option<String>,
    pub genesis: Option<String>,
    pub entries: Vec<Value>,
    pub commitment: H32,
    pub pos: u64,
    // external CAS witness
    pub witness_readable: bool,
    pub witness_id: String,
    pub witness_pos: u64,
    pub witness_commitment: H32,
    pub active_token: u64,
    pub write_token: u64,
    /// Fault injection between continuity check and CAS advance: `fence` (another replica took
    /// the write token), `drift` (witness head moved), `value_err` (local store write fault).
    pub write_race: Option<String>,
    // derived state
    pub closures: Vec<Closure>,
    pub nonces: BTreeMap<(String, String), Value>,
    pub auth_nonces: BTreeMap<String, Value>,
    pub manifest_heads: BTreeMap<String, Value>,
    pub log_heads: BTreeMap<String, Value>,
    pub sessions: BTreeMap<String, Value>,
    pub migrations: BTreeSet<String>,
    pub quotas_used: BTreeMap<(String, String, String), u128>,
    pub quota_watermarks: BTreeMap<String, u64>,
    pub reservations: BTreeMap<String, Value>,
    pub settlements: BTreeMap<String, Value>,
    pub receipt_store: BTreeMap<String, Value>,
    pub single_use: BTreeMap<String, String>,
    // write accounting for `expect_zero_writes` / `expect_zero_closures`
    pub writes: usize,
    pub closure_writes: usize,
}

thread_local! {
    /// Test-harness tap: every successfully appended `(kind, body)` while armed. Lets a
    /// multi-step driver replay the writes of an independently constructed journal.
    static SINK: std::cell::RefCell<Option<Vec<(String, Value)>>> = const { std::cell::RefCell::new(None) };
}

pub fn sink_start() {
    SINK.with(|s| *s.borrow_mut() = Some(Vec::new()));
}

pub fn sink_take() -> Vec<(String, Value)> {
    SINK.with(|s| s.borrow_mut().take().unwrap_or_default())
}

fn sink_reset() {
    SINK.with(|s| {
        if let Some(v) = s.borrow_mut().as_mut() {
            v.clear();
        }
    });
}

fn c0(id: &str) -> H32 {
    tagged("seallink-journal/1", &unhex32(id).unwrap_or([0u8; 32]))
}

pub fn outpoint_key(txid: &str, vout: u64) -> String {
    format!("{}:{}", txid, vout)
}

/// Canonical composite key of a `ClosureSubject`.
pub fn subject_key(s: &Value) -> String {
    match s.str_at("subject_kind").unwrap_or("") {
        k @ ("grant" | "contract" | "credential" | "origin") => format!("{}:{}", k, s.str_at("subject_id").unwrap_or("")),
        "seal" => format!(
            "seal:{}:{}",
            s.path_str("outpoint.txid").unwrap_or(""),
            s.path_u64("outpoint.vout").unwrap_or(0)
        ),
        "row" => format!("row:{}:{}", s.str_at("grant_id").unwrap_or(""), s.u64_at("ordinal").unwrap_or(0)),
        "role" => format!(
            "role:{}:{}:{}:{}:{}",
            s.str_at("name").unwrap_or(""),
            s.path_str("registration.txid").unwrap_or(""),
            s.path_u64("registration.vout").unwrap_or(0),
            s.str_at("role").unwrap_or(""),
            s.str_at("policy_sha256").unwrap_or("")
        ),
        "guardian_slot" => format!(
            "guardian_slot:{}:{}:{}:{}",
            s.str_at("origin_id").unwrap_or(""),
            s.u64_at("slot").unwrap_or(0),
            s.path_str("outpoint.txid").unwrap_or(""),
            s.path_u64("outpoint.vout").unwrap_or(0)
        ),
        "log" => format!("log:{}", s.str_at("log_id").unwrap_or("")),
        _ => String::new(),
    }
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Obj(m)
}

pub fn subj_id(kind: &str, id: &str) -> Value {
    obj(vec![("subject_kind", Value::s(kind)), ("subject_id", Value::s(id))])
}

pub fn subj_seal(txid: &str, vout: u64) -> Value {
    obj(vec![
        ("subject_kind", Value::s("seal")),
        ("outpoint", obj(vec![("txid", Value::s(txid)), ("vout", Value::Int(vout))])),
    ])
}

impl Journal {
    pub fn new(id: &str) -> Journal {
        let c = c0(id);
        Journal {
            id: id.to_string(),
            network: None,
            genesis: None,
            entries: vec![],
            commitment: c,
            pos: 0,
            witness_readable: true,
            witness_id: id.to_string(),
            witness_pos: 0,
            witness_commitment: c,
            active_token: 1,
            write_token: 1,
            write_race: None,
            closures: vec![],
            nonces: BTreeMap::new(),
            auth_nonces: BTreeMap::new(),
            manifest_heads: BTreeMap::new(),
            log_heads: BTreeMap::new(),
            sessions: BTreeMap::new(),
            migrations: BTreeSet::new(),
            quotas_used: BTreeMap::new(),
            quota_watermarks: BTreeMap::new(),
            reservations: BTreeMap::new(),
            settlements: BTreeMap::new(),
            receipt_store: BTreeMap::new(),
            single_use: BTreeMap::new(),
            writes: 0,
            closure_writes: 0,
        }
    }

    /// Build from a runner `journal` seed (or `{journal_id}` only).
    pub fn from_seed(cfg: &VCfg, seed: &Value) -> Result<Journal, Code> {
        let id = seed.str_at("journal_id").unwrap_or("");
        let mut j = Journal::new(id);
        j.network = seed.str_at("network").map(|s| s.to_string());
        j.genesis = seed.str_at("genesis").map(|s| s.to_string());
        if let Some(Value::Arr(ie)) = seed.get("initial_entries") {
            for e in ie {
                let kind = e.str_at("kind").unwrap_or("");
                let body = e.get("body").cloned().unwrap_or(Value::Null);
                j.append(cfg, kind, body)?;
            }
            j.writes = 0;
            j.closure_writes = 0;
            sink_reset();
        }
        if let Some(Value::Obj(rs)) = seed.get("receipt_store") {
            for (k, v) in rs {
                j.receipt_store.insert(k.clone(), v.clone());
            }
        }
        if let Some(Value::Obj(cl)) = seed.get("closures") {
            for (k, v) in cl {
                let cause = v.str_at("cause").or(v.str_at("reason")).unwrap_or("").to_string();
                j.closures.push(Closure {
                    key: k.clone(),
                    cause,
                    subject: v.get("subject").cloned(),
                    body: v.clone(),
                });
            }
        }
        if let Some(Value::Obj(an)) = seed.get("auth_nonces") {
            for (k, v) in an {
                j.auth_nonces.insert(k.clone(), v.clone());
            }
        }
        if let Some(Value::Arr(mh)) = seed.get("manifest_heads") {
            for h in mh {
                if let Some(rk) = h.str_at("reg_key") {
                    j.manifest_heads.insert(rk.to_string(), h.clone());
                }
            }
        }
        if let Some(Value::Obj(lh)) = seed.get("log_heads") {
            for (k, v) in lh {
                j.log_heads.insert(k.clone(), v.clone());
            }
        }
        if let Some(Value::Obj(ss)) = seed.get("sessions") {
            for (k, v) in ss {
                j.sessions.insert(k.clone(), v.clone());
            }
        }
        if let Some(Value::Arr(ms)) = seed.get("migrations_applied") {
            for m in ms {
                if let Some(s) = m.as_str() {
                    j.migrations.insert(s.to_string());
                }
            }
        }
        if let Some(Value::Arr(qs)) = seed.get("quotas_used") {
            for q in qs {
                let k = (
                    q.str_at("scope").unwrap_or("").to_string(),
                    q.str_at("quota_key").unwrap_or("").to_string(),
                    q.str_at("bucket_id").unwrap_or("").to_string(),
                );
                let used = match q.get("used") {
                    Some(Value::Int(i)) => *i as u128,
                    Some(Value::Str(s)) => s.parse().unwrap_or(0),
                    _ => 0,
                };
                j.quotas_used.insert(k, used);
            }
        }
        if let Some(Value::Obj(ns)) = seed.get("nonces") {
            for (n, inv) in ns {
                let mut b = Value::obj();
                b.set("scope", Value::s("invocation"));
                b.set("nonce", Value::s(n));
                b.set("invocation_id", inv.clone());
                j.nonces.insert(("invocation".to_string(), n.clone()), b);
            }
        }
        if let Some(Value::Obj(ws)) = seed.get("quota_watermarks") {
            for (k, v) in ws {
                j.quota_watermarks.insert(k.clone(), v.as_u64().unwrap_or(0));
            }
        }
        if seed.bool_at("write_token_active") == Some(false) {
            j.active_token = j.write_token + 1;
        }
        if let Some(w) = seed.str_at("witness_journal_id") {
            j.witness_id = w.to_string();
        }
        if let Some(r) = seed.bool_at("witness_readable") {
            j.witness_readable = r;
        }
        if let Some(p) = seed.u64_at("pos") {
            j.pos = p;
            j.witness_pos = p;
        }
        if let Some(p) = seed.u64_at("witness_pos") {
            j.witness_pos = p;
        }
        Ok(j)
    }

    /// `(network, genesis)` partition binding.
    pub fn check_partition(&self, cfg: &VCfg) -> Result<(), Code> {
        if let Some(n) = &self.network {
            if n != &cfg.pinned_network {
                return Err("CHAIN_MISMATCH");
            }
        }
        if let Some(g) = &self.genesis {
            if g != &cfg.pinned_genesis {
                return Err("CHAIN_MISMATCH");
            }
        }
        Ok(())
    }

    /// Continuity precedence (SPEC-06 §6 item 4).
    pub fn check_continuity(&self) -> Result<(), Code> {
        if !self.witness_readable {
            return Err("JOURNAL_LOST");
        }
        if self.witness_id != self.id {
            return Err("JOURNAL_LOST");
        }
        if self.write_token != self.active_token {
            return Err("JOURNAL_FENCED");
        }
        if self.pos == self.witness_pos {
            if self.commitment != self.witness_commitment {
                return Err("JOURNAL_LOST");
            }
            return Ok(());
        }
        if self.pos == self.witness_pos + 1 {
            let prev_ok = self
                .entries
                .last()
                .and_then(|e| e.str_at("prev_commitment"))
                .map(|p| p == hex(&self.witness_commitment))
                .unwrap_or(false);
            if prev_ok {
                return Ok(());
            }
        }
        Err("JOURNAL_LOST")
    }

    pub fn make_entry(&self, kind: &str, body: Value) -> Value {
        obj(vec![
            ("type", Value::s("seallink-journal-entry/1")),
            ("journal_id", Value::s(&self.id)),
            ("pos", Value::Int(self.pos + 1)),
            ("prev_commitment", Value::s(&hex(&self.commitment))),
            ("kind", Value::s(kind)),
            ("body", body),
        ])
    }

    fn validate_entry(cfg: &VCfg, e: &Value) -> Result<(), Code> {
        let wc = wire::WireCfg {
            expected_type: Some("seallink-journal-entry/1"),
            ..cfg.wire()
        };
        wire::verify_object_wire(&wc, e).map(|_| ())
    }

    /// Check continuity -> validate wire bytes -> durably write -> CAS-advance the witness.
    pub fn append(&mut self, cfg: &VCfg, kind: &str, body: Value) -> Result<(), Code> {
        self.check_continuity()?;
        let e = self.make_entry(kind, body);
        Self::validate_entry(cfg, &e)?;
        match self.write_race.as_deref() {
            Some("drift") => return Err("JOURNAL_LOST"),
            // an unclassified local write fault fails closed with a registered wire code
            Some("value_err") => return Err("WIRE_SIZE"),
            Some(_) => {
                // another replica advanced the shared witness between our read and our CAS
                self.active_token += 1;
                return Err("JOURNAL_FENCED");
            }
            None => {}
        }
        let c = tagged_parts("seallink-journal/1", &[&self.commitment, &jcs(&e)]);
        self.apply(&e);
        self.entries.push(e);
        self.commitment = c;
        self.pos += 1;
        self.witness_commitment = c;
        self.witness_pos = self.pos;
        self.writes += 1;
        if kind == "closure" {
            self.closure_writes += 1;
        }
        SINK.with(|s| {
            if let Some(v) = s.borrow_mut().as_mut() {
                v.push((kind.to_string(), self.entries.last().and_then(|e| e.get("body")).cloned().unwrap_or(Value::Null)));
            }
        });
        Ok(())
    }

    /// Fold one validated entry into the derived state.
    fn apply(&mut self, e: &Value) {
        let body = e.get("body").cloned().unwrap_or(Value::Null);
        match e.str_at("kind").unwrap_or("") {
            "closure" => {
                let subject = body.get("subject").cloned();
                self.closures.push(Closure {
                    key: subject.as_ref().map(subject_key).unwrap_or_default(),
                    cause: body.str_at("cause").unwrap_or("").to_string(),
                    subject,
                    body,
                });
            }
            "nonce" => {
                let k = (
                    body.str_at("scope").unwrap_or("").to_string(),
                    body.str_at("nonce").unwrap_or("").to_string(),
                );
                self.nonces.insert(k, body);
            }
            "manifest-head" => {
                let rk = outpoint_key(
                    body.path_str("registration.txid").unwrap_or(""),
                    body.path_u64("registration.vout").unwrap_or(0),
                );
                let mut h = body.clone();
                if let Some(s) = body.str_at("manifest_sha256") {
                    h.set("sha256", Value::s(s));
                }
                self.manifest_heads.insert(rk, h);
            }
            "log-head" => {
                if let Some(l) = body.str_at("log_id") {
                    self.log_heads.insert(l.to_string(), body.clone());
                }
            }
            "session-state" => {
                if let Some(sid) = body.str_at("session_id") {
                    let mut st = self.sessions.get(sid).cloned().unwrap_or_else(Value::obj);
                    if let (Value::Obj(dst), Value::Obj(src)) = (&mut st, &body) {
                        for (k, v) in src {
                            dst.insert(k.clone(), v.clone());
                        }
                    }
                    st.set("exp", body.get("expires_at").cloned().unwrap_or(Value::Int(0)));
                    st.set("closed", Value::Bool(body.str_at("op") == Some("close")));
                    self.sessions.insert(sid.to_string(), st);
                }
            }
            "session-use" => {
                if let Some(d) = body.arr_at("debits") {
                    let rec = body.u64_at("recorded_at").unwrap_or(0);
                    for line in d {
                        self.debit_line(line, body.str_at("session_id"));
                        // per-quota monotonic clock watermark for `seconds:*` windows
                        if line.str_at("window").map(|w| w.starts_with("seconds:")).unwrap_or(false) {
                            let (_scope, k, _b) = line_key(line, None);
                            let cur = self.quota_watermarks.get(&k).cloned().unwrap_or(0);
                            self.quota_watermarks.insert(k, cur.max(rec));
                        }
                    }
                }
            }
            "migration-applied" => {
                if let Some(m) = body.str_at("migration_id") {
                    self.migrations.insert(m.to_string());
                }
            }
            "reservation" => {
                if let Some(inv) = body.str_at("invocation_id") {
                    if let Some(rs) = body.arr_at("reservations") {
                        for line in rs {
                            self.debit_line(line, None);
                        }
                    }
                    let rec = body.u64_at("recorded_at").unwrap_or(0);
                    if let Some(rs) = body.arr_at("reservations") {
                        for line in rs {
                            if line.str_at("window").map(|w| w.starts_with("seconds:")).unwrap_or(false) {
                                let (_scope, k, _b) = line_key(line, None);
                                let cur = self.quota_watermarks.get(&k).cloned().unwrap_or(0);
                                self.quota_watermarks.insert(k, cur.max(rec));
                            }
                        }
                    }
                    self.reservations.insert(inv.to_string(), body.clone());
                    self.nonces.insert(
                        ("invocation".to_string(), body.str_at("nonce").unwrap_or("").to_string()),
                        body.clone(),
                    );
                }
            }
            "settlement" => {
                if let Some(inv) = body.str_at("invocation_id") {
                    if let Some(ss) = body.arr_at("settlements") {
                        for line in ss {
                            let rel: u128 = line.str_at("released").and_then(|s| s.parse().ok()).unwrap_or(0);
                            let k = line_key(line, None);
                            let cur = self.quotas_used.get(&k).cloned().unwrap_or(0);
                            self.quotas_used.insert(k, cur.saturating_sub(rel));
                        }
                    }
                    if body.bool_at("single_use_consumed") == Some(true) {
                        if let Some(g) = body.str_at("closes_grant_id") {
                            self.single_use.insert(g.to_string(), inv.to_string());
                            // derived grant closure (no separate journal entry)
                            let key = format!("grant:{}", g);
                            if !self.closures.iter().any(|c| c.key == key && c.cause == "SINGLE_USE_CONSUMED") {
                                self.closures.push(Closure {
                                    key,
                                    cause: "SINGLE_USE_CONSUMED".to_string(),
                                    subject: Some(subj_id("grant", g)),
                                    body: body.clone(),
                                });
                            }
                        }
                    }
                    self.settlements.insert(inv.to_string(), body.clone());
                }
            }
            _ => {}
        }
    }

    fn debit_line(&mut self, line: &Value, session: Option<&str>) {
        let amt: u128 = line.str_at("amount").and_then(|s| s.parse().ok()).unwrap_or(0);
        let k = line_key(line, session);
        let cur = self.quotas_used.get(&k).cloned().unwrap_or(0);
        self.quotas_used.insert(k, cur + amt);
    }

    pub fn used(&self, scope: &str, qkey: &str, bucket: &str) -> u128 {
        self.quotas_used
            .get(&(scope.to_string(), qkey.to_string(), bucket.to_string()))
            .cloned()
            .unwrap_or(0)
    }

    // ---- closures -------------------------------------------------------------------------

    fn find(&self, keys: &[String]) -> Option<&Closure> {
        self.closures.iter().find(|c| keys.iter().any(|k| *k == c.key))
    }

    pub fn id_closure(&self, kind: &str, id: &str) -> Option<&Closure> {
        let mut keys = vec![format!("{}:{}", kind, id)];
        if kind == "grant" {
            keys.push(id.to_string());
        }
        self.find(&keys)
    }

    pub fn seal_closure(&self, txid: &str, vout: u64) -> Option<&Closure> {
        self.find(&[format!("seal:{}:{}", txid, vout)]).or_else(|| {
            self.closures
                .iter()
                .find(|c| c.key == format!("{}:{}", txid, vout) && c.cause != "GRANT_ROW_STOPPED")
        })
    }

    pub fn row_closure(&self, grant_id: &str, ordinal: u64) -> Option<&Closure> {
        self.find(&[format!("row:{}:{}", grant_id, ordinal)]).or_else(|| {
            self.closures
                .iter()
                .find(|c| c.key == format!("{}:{}", grant_id, ordinal) && c.cause == "GRANT_ROW_STOPPED")
        })
    }

    pub fn log_closure(&self, log_id: &str) -> Option<&Closure> {
        self.find(&[format!("log:{}", log_id)])
    }

    pub fn slot_closure(&self, origin_id: &str, slot: u64, txid: &str, vout: u64) -> Option<&Closure> {
        self.find(&[format!("guardian_slot:{}:{}:{}:{}", origin_id, slot, txid, vout)])
    }

    /// Role closures for `(name, registration, role)`; any cause, any policy hash.
    pub fn role_closures(&self, name: &str, reg_key: &str, role: &str) -> Vec<&Closure> {
        self.closures
            .iter()
            .filter(|c| {
                c.subject
                    .as_ref()
                    .map(|s| {
                        s.str_at("subject_kind") == Some("role")
                            && s.str_at("name") == Some(name)
                            && s.str_at("role") == Some(role)
                            && outpoint_key(
                                s.path_str("registration.txid").unwrap_or(""),
                                s.path_u64("registration.vout").unwrap_or(0),
                            ) == reg_key
                    })
                    .unwrap_or_else(|| c.key.starts_with("role:") && c.key.contains(name) && c.key.contains(reg_key) && c.key.contains(role))
            })
            .collect()
    }

    /// Epoch-scoped NAME_ROLE_CHANGED lookup: a grant whose `recent_block < retired_before_height`
    /// stays closed; one issued at/after the retirement height is unaffected.
    pub fn role_closed(&self, r: &Resolved, role: &str, policy_hash: &str, recent_block_height: Option<u64>) -> bool {
        self.role_closures(&r.name, &r.reg_key(), role).iter().any(|c| {
            if c.cause != "NAME_ROLE_CHANGED" {
                return false;
            }
            let s = c.subject.as_ref();
            let ph = s.and_then(|s| s.str_at("policy_sha256")).map(|p| p == policy_hash).unwrap_or(true);
            if !ph && s.is_some() {
                return false;
            }
            match (s.and_then(|s| s.u64_at("retired_before_height")), recent_block_height) {
                (Some(rb), Some(rbh)) => rbh < rb,
                _ => true,
            }
        })
    }

    pub fn close(&mut self, cfg: &VCfg, subject: Value, cause: &str, observed_at: u64, observed_height: Option<u64>) -> Result<(), Code> {
        self.close_with(cfg, subject, cause, observed_at, observed_height, None)
    }

    /// `close` carrying the witnessed spending transaction, when one is known.
    pub fn close_with(
        &mut self,
        cfg: &VCfg,
        subject: Value,
        cause: &str,
        observed_at: u64,
        observed_height: Option<u64>,
        spend_txid: Option<&str>,
    ) -> Result<(), Code> {
        let key = subject_key(&subject);
        let same: Vec<&Closure> = self.closures.iter().filter(|c| c.key == key && c.cause == cause).collect();
        if !same.is_empty() {
            // Role closures tighten monotonically: an earlier `cutoff_height` / a later
            // `retired_before_height` is a new durable fact; anything else is idempotent.
            let field = match (subject.str_at("subject_kind"), cause) {
                (Some("role"), "CRED_ISSUER_CLOSED") => Some(("cutoff_height", true)),
                (Some("role"), "NAME_ROLE_CHANGED") => Some(("retired_before_height", false)),
                _ => None,
            };
            let tighter = match field.and_then(|(f, lower)| subject.u64_at(f).map(|n| (f, lower, n))) {
                Some((f, lower, n)) => same.iter().all(|c| match c.subject.as_ref().and_then(|s| s.u64_at(f)) {
                    Some(old) => (lower && n < old) || (!lower && n > old),
                    None => false,
                }),
                None => false,
            };
            if !tighter {
                return Ok(());
            }
        }
        let mut b = vec![("subject", subject), ("cause", Value::s(cause)), ("observed_at", Value::Int(observed_at))];
        if let Some(h) = observed_height {
            b.push(("observed_height", Value::Int(h)));
        }
        if let Some(t) = spend_txid {
            b.push(("spend_txid", Value::s(t)));
        }
        self.append(cfg, "closure", obj(b))
    }

    /// Durable epoch-/cause-scoped role closure (`NAME_ROLE_CHANGED` / `CRED_ISSUER_CLOSED`).
    #[allow(clippy::too_many_arguments)]
    pub fn close_role(
        &mut self,
        cfg: &VCfg,
        r: &Resolved,
        role: &str,
        policy_hash: &str,
        cause: &str,
        cutoff_height: Option<u64>,
        retired_before_height: Option<u64>,
    ) -> Result<(), Code> {
        let mut s = vec![
            ("subject_kind", Value::s("role")),
            ("name", Value::s(&r.name)),
            (
                "registration",
                obj(vec![("txid", Value::s(&r.reg_txid)), ("vout", Value::Int(r.reg_vout))]),
            ),
            ("role", Value::s(role)),
            ("policy_sha256", Value::s(policy_hash)),
        ];
        if let Some(c) = cutoff_height {
            s.push(("cutoff_height", Value::Int(c)));
        }
        if let Some(c) = retired_before_height {
            s.push(("retired_before_height", Value::Int(c)));
        }
        self.close(cfg, obj(s), cause, r.now, Some(r.tip))
    }

    // ---- manifest heads -------------------------------------------------------------------

    /// SL-IDEN-008 monotonicity against the journaled head (does not write).
    pub fn observe_manifest(&mut self, r: &Resolved, man: &Value, sha: &str) -> Result<(), Code> {
        let rk = r.reg_key();
        if let Some(prev) = self.manifest_heads.get(&rk) {
            let ps = prev.u64_at("seq").unwrap_or(0);
            let ph = prev.str_at("sha256").or(prev.str_at("manifest_sha256")).unwrap_or("");
            let seq = man.u64_at("seq").unwrap_or(0);
            if seq < ps || (seq == ps && ph != sha) {
                return Err("MANIFEST_ROLLBACK");
            }
            // per-set monotonicity + removal marks
            if let Some(Value::Obj(psets)) = prev.get("sets") {
                for (k, pin) in psets {
                    if let Some(np) = man.get("sets").and_then(|s| s.get(k)) {
                        let (a, b) = (pin.u64_at("seq").unwrap_or(0), np.u64_at("seq").unwrap_or(0));
                        if b < a || (b == a && pin.str_at("sha256") != np.str_at("sha256")) {
                            return Err("MANIFEST_ROLLBACK");
                        }
                    }
                }
            }
            if let Some(Value::Obj(rm)) = prev.get("removed_sets") {
                for (k, hi) in rm {
                    if let Some(np) = man.get("sets").and_then(|s| s.get(k)) {
                        if np.u64_at("seq").unwrap_or(0) <= hi.as_u64().unwrap_or(0) {
                            return Err("MANIFEST_ROLLBACK");
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Persist the accepted manifest head with per-set watermarks and durable removal marks
    /// (SL-IDEN-008). Zero writes when the journaled head is already this manifest.
    pub fn record_manifest(&mut self, cfg: &VCfg, r: &Resolved, man: &Value, sha: &str) -> Result<(), Code> {
        let rk = r.reg_key();
        let prev = self.manifest_heads.get(&rk).cloned();
        if let Some(p) = &prev {
            if p.u64_at("seq") == man.u64_at("seq") && p.str_at("sha256").or(p.str_at("manifest_sha256")) == Some(sha) {
                return Ok(());
            }
        }
        let mut removed = Map::new();
        if let Some(p) = &prev {
            if let Some(Value::Obj(rm)) = p.get("removed_sets") {
                removed = rm.clone();
            }
            if let Some(Value::Obj(ps)) = p.get("sets") {
                for (k, pin) in ps {
                    if man.get("sets").and_then(|s| s.get(k)).is_none() {
                        let hi = pin.u64_at("seq").unwrap_or(0).max(removed.get(k).and_then(|x| x.as_u64()).unwrap_or(0));
                        removed.insert(k.clone(), Value::Int(hi));
                    }
                }
            }
        }
        let mut b = vec![
            ("name", Value::s(&r.name)),
            (
                "registration",
                obj(vec![("txid", Value::s(&r.reg_txid)), ("vout", Value::Int(r.reg_vout))]),
            ),
            ("seq", man.get("seq").cloned().unwrap_or(Value::Int(0))),
            ("manifest_sha256", Value::s(sha)),
            ("anchoring_txid", Value::s(&r.target().txid)),
        ];
        if let Some(sets @ Value::Obj(_)) = man.get("sets") {
            b.push(("sets", sets.clone()));
        }
        if !removed.is_empty() {
            b.push(("removed_sets", Value::Obj(removed)));
        }
        self.append(cfg, "manifest-head", obj(b))
    }

    // ---- replay ---------------------------------------------------------------------------

    /// Witness-verified restart reconstruction (SPEC-06 §6 item 6).
    #[allow(clippy::too_many_arguments)]
    pub fn replay(
        cfg: &VCfg,
        id: &str,
        entries: &[Value],
        receipt_store: Option<&Value>,
        witness: Option<(u64, H32)>,
        require_witness: bool,
        write_token_active: bool,
    ) -> Result<Journal, Code> {
        let mut j = Journal::new(id);
        if let Some(Value::Obj(rs)) = receipt_store {
            for (k, v) in rs {
                j.receipt_store.insert(k.clone(), v.clone());
            }
        }
        for e in entries {
            if Self::validate_entry(cfg, e).is_err() {
                return Err("JOURNAL_LOST");
            }
            if e.str_at("journal_id") != Some(id)
                || e.u64_at("pos") != Some(j.pos + 1)
                || e.str_at("prev_commitment") != Some(hex(&j.commitment).as_str())
            {
                return Err("JOURNAL_LOST");
            }
            let c = tagged_parts("seallink-journal/1", &[&j.commitment, &jcs(e)]);
            j.apply(e);
            j.entries.push(e.clone());
            j.commitment = c;
            j.pos += 1;
        }
        match witness {
            Some((wp, wc)) => {
                if !write_token_active {
                    return Err("JOURNAL_FENCED");
                }
                j.witness_pos = wp;
                j.witness_commitment = wc;
                j.check_continuity()?;
            }
            None => {
                if require_witness {
                    return Err("JOURNAL_LOST");
                }
                j.witness_pos = j.pos;
                j.witness_commitment = j.commitment;
            }
        }
        Ok(j)
    }
}

/// `(scope, quota_key, bucket_id)` of a reservation / settlement / debit line.
pub fn line_key(line: &Value, session: Option<&str>) -> (String, String, String) {
    let scope = match line.str_at("account").unwrap_or("own") {
        "row" => format!(
            "row:{}:{}",
            line.str_at("grant_id").unwrap_or(""),
            line.u64_at("row_ordinal").unwrap_or(0)
        ),
        "session" => format!("session:{}", session.or(line.str_at("grant_id")).unwrap_or("")),
        _ => format!("own:{}", line.str_at("grant_id").unwrap_or("")),
    };
    let qk = format!(
        "{}|{}|{}|{}",
        line.str_at("quota_kind").unwrap_or(""),
        line.str_at("resource").unwrap_or(""),
        line.str_at("unit").unwrap_or(""),
        line.str_at("window").unwrap_or("")
    );
    (scope, qk, line.str_at("bucket_id").unwrap_or("").to_string())
}
