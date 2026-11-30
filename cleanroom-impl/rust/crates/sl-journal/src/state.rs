//! Derived journal state (SPEC-06 §6 item 6 (a)–(d)): everything a verifier reads back from the
//! journal, deterministically reconstructed from the entries (and, for snapshot journals, seeded
//! from the snapshot object).

use crate::closure::{ClosureRecord, ClosureSubject, IdKind};
use crate::entry::EntryKind;
use sl_core::Value;
use std::collections::{BTreeMap, BTreeSet};

/// `(scope, qkey, bucket_id)`: `scope ∈ {"own:<grant_id>", "row:<grant_id>:<ordinal>",
/// "session:<session_id>"}`, `qkey = "<kind>|<resource>|<unit>|<window>"`.
pub type QuotaKey = (String, String, String);

/// One recorded nonce (`nonce` entry, or the nonce bound by a `reservation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonceRecord {
    /// `invocation`, `auth`, `assent`, `owner-command`, `session-open` (`None` for snapshots).
    pub scope: Option<String>,
    /// The request identity the nonce was consumed by.
    pub invocation_id: String,
    pub expires_at: Option<u64>,
}

/// Lifecycle of a Phase-1 reservation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReservationStatus {
    /// Reserved, no settlement yet (crash window: replays as `uncertain`).
    Pending,
    /// Settled with `outcome = "uncertain"` (reservation retained).
    Uncertain,
    /// Terminal settlement (`executed` or `refused`).
    Settled(String),
}

/// A `reservation` entry and its settlements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationRecord {
    /// The `reservation` body.
    pub body: Value,
    pub status: ReservationStatus,
    /// `settlement` bodies in journal order.
    pub settlements: Vec<Value>,
}

impl ReservationRecord {
    /// `true` iff a terminal (`executed` / `refused`) settlement exists.
    pub fn is_terminal(&self) -> bool {
        matches!(self.status, ReservationStatus::Settled(_))
    }
    /// The latest settlement body.
    pub fn last_settlement(&self) -> Option<&Value> {
        self.settlements.last()
    }
}

/// A manifest head watermark (SL-IDEN-008), keyed by `reg_key = "<txid>:<vout>"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestHead {
    pub name: String,
    pub reg_key: String,
    pub seq: u64,
    /// `manifest_sha256` (content address of the manifest).
    pub sha256: String,
    pub anchoring_txid: Option<String>,
    /// Snapshot hint: whether `anchoring_txid` is still on the active chain (`None` = unknown).
    pub anchoring_txid_active: Option<bool>,
    /// Per-set `(seq, sha256)` watermarks (`sets` member of the entry).
    pub sets: BTreeMap<String, (u64, String)>,
    /// Durable removal marks `set_kind -> highest seen seq`.
    pub removed_sets: BTreeMap<String, u64>,
}

impl ManifestHead {
    fn from_body(body: &Value) -> Option<ManifestHead> {
        let reg = body.get("registration")?;
        let mut sets = BTreeMap::new();
        if let Some(m) = body.get("sets").and_then(Value::as_object) {
            for (k, v) in m.iter() {
                if let (Some(s), Some(h)) = (v.u64_of("seq"), v.str_of("sha256")) {
                    sets.insert(k.clone(), (s, h.to_string()));
                }
            }
        }
        let mut removed_sets = BTreeMap::new();
        if let Some(m) = body.get("removed_sets").and_then(Value::as_object) {
            for (k, v) in m.iter() {
                if let Some(s) = v.as_u64() {
                    removed_sets.insert(k.clone(), s);
                }
            }
        }
        Some(ManifestHead {
            name: body.str_of("name")?.to_string(),
            reg_key: format!("{}:{}", reg.str_of("txid")?, reg.u64_of("vout")?),
            seq: body.u64_of("seq")?,
            sha256: body.str_of("manifest_sha256")?.to_string(),
            anchoring_txid: body.str_of("anchoring_txid").map(String::from),
            anchoring_txid_active: None,
            sets,
            removed_sets,
        })
    }

    /// Snapshot form `{name, reg_key, seq, sha256, anchoring_txid_active?}`.
    pub fn from_snapshot(v: &Value) -> Option<ManifestHead> {
        Some(ManifestHead {
            name: v.str_of("name")?.to_string(),
            reg_key: v.str_of("reg_key")?.to_string(),
            seq: v.u64_of("seq")?,
            sha256: v.str_of("sha256")?.to_string(),
            anchoring_txid: v.str_of("anchoring_txid").map(String::from),
            anchoring_txid_active: v.bool_of("anchoring_txid_active"),
            sets: BTreeMap::new(),
            removed_sets: BTreeMap::new(),
        })
    }
}

/// Every index derived from the journal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalState {
    /// Durable closures by key ([`ClosureRecord::key`]).
    pub closures: BTreeMap<String, ClosureRecord>,
    /// Consumed nonces `nonce -> record`.
    pub nonces: BTreeMap<String, NonceRecord>,
    /// Service-issued auth challenge records `nonce -> {service_id, issued_at, expires_at, used, audience?, channel_binding?}` (snapshot state).
    pub auth_nonces: BTreeMap<String, Value>,
    /// Reservations by `invocation_id`.
    pub reservations: BTreeMap<String, ReservationRecord>,
    /// Cached receipt index `invocation_id -> receipt_sha256` (terminal or uncertain settlements).
    pub receipts: BTreeMap<String, String>,
    /// Single-use consumption `closes_grant_id -> (invocation_id, use_txid)` (recorded at most once).
    pub single_use_consumed: BTreeMap<String, (String, String)>,
    /// Quota balances (reserved minus released).
    pub quotas_used: BTreeMap<QuotaKey, u128>,
    /// `qkey -> max(recorded_at)` for `seconds:*` windows.
    pub quota_watermarks: BTreeMap<String, u64>,
    /// Bearer sessions `key -> merged session record` (journaled sessions are keyed by `session_id`).
    pub sessions: BTreeMap<String, Value>,
    /// Manifest heads by `reg_key`.
    pub manifest_heads: BTreeMap<String, ManifestHead>,
    /// Confirmed `0x14` log heads `log_id -> log-head body`.
    pub log_heads: BTreeMap<String, Value>,
    /// Applied migration ids.
    pub migrations_applied: BTreeSet<String>,
    /// Latest `recovery` body.
    pub recovery: Option<Value>,
    /// Latest `boundary` body.
    pub boundary: Option<Value>,
}

/// Quota scope of a reservation / settlement / debit line.
// SPEC-GAP JOURNAL-G4
pub fn line_scope(line: &Value, session_id: Option<&str>) -> String {
    let gid = line.str_of("grant_id").unwrap_or_default();
    match line.str_of("account") {
        Some("row") => format!("row:{gid}:{}", line.u64_of("row_ordinal").unwrap_or(0)),
        Some("session") => format!("session:{}", session_id.unwrap_or(gid)),
        _ => format!("own:{gid}"),
    }
}

/// `qkey = "<quota_kind>|<resource>|<unit>|<window>"` of a journal line.
pub fn line_qkey(line: &Value) -> String {
    format!(
        "{}|{}|{}|{}",
        line.str_of("quota_kind").unwrap_or_default(),
        line.str_of("resource").unwrap_or_default(),
        line.str_of("unit").unwrap_or_default(),
        line.str_of("window").unwrap_or_default()
    )
}

/// The full quota key of a line.
pub fn line_key(line: &Value, session_id: Option<&str>) -> QuotaKey {
    (line_scope(line, session_id), line_qkey(line), line.str_of("bucket_id").unwrap_or_default().to_string())
}

fn amount(line: &Value, key: &str) -> u128 {
    line.str_of(key).and_then(sl_core::parse_uint64_str).map(u128::from).unwrap_or(0)
}

impl JournalState {
    /// Apply one validated entry (`kind`, `body`).
    pub fn apply(&mut self, kind: EntryKind, body: &Value) {
        match kind {
            EntryKind::Closure => {
                if let Some(rec) = ClosureRecord::from_body(body) {
                    // A repeated key only ever tightens (replay reproduces the same merge).
                    let merged = match self.closures.get(&rec.key) {
                        Some(old) => old.tightened_by(&rec),
                        None => Some(rec),
                    };
                    if let Some(m) = merged {
                        self.closures.insert(m.key.clone(), m);
                    }
                }
            }
            EntryKind::Reservation => {
                let inv = body.str_of("invocation_id").unwrap_or_default().to_string();
                if let Some(n) = body.str_of("nonce") {
                    self.nonces.insert(
                        n.to_string(),
                        NonceRecord { scope: Some("invocation".into()), invocation_id: inv.clone(), expires_at: body.u64_of("expires_at") },
                    );
                }
                let recorded_at = body.u64_of("recorded_at");
                for l in body.arr_of("reservations") {
                    self.debit(l, None, recorded_at);
                }
                self.reservations.insert(inv, ReservationRecord { body: body.clone(), status: ReservationStatus::Pending, settlements: Vec::new() });
            }
            EntryKind::Settlement => {
                let inv = body.str_of("invocation_id").unwrap_or_default().to_string();
                for l in body.arr_of("settlements") {
                    let k = line_key(l, None);
                    let rel = amount(l, "released");
                    if let Some(u) = self.quotas_used.get_mut(&k) {
                        *u = u.saturating_sub(rel);
                    }
                }
                let outcome = body.str_of("outcome").unwrap_or_default().to_string();
                if let Some(r) = body.str_of("receipt_sha256") {
                    self.receipts.insert(inv.clone(), r.to_string());
                }
                if body.bool_of("single_use_consumed") == Some(true) {
                    if let (Some(g), Some(t)) = (body.str_of("closes_grant_id"), body.str_of("use_txid")) {
                        self.single_use_consumed.entry(g.to_string()).or_insert((inv.clone(), t.to_string()));
                        let subject = ClosureSubject::Id { kind: Some(IdKind::Grant), id: g.to_string() };
                        let key = subject.key();
                        self.closures.entry(key.clone()).or_insert(ClosureRecord {
                            key,
                            subject: Some(subject),
                            cause: Some("SINGLE_USE_CONSUMED".into()),
                            observed_at: body.u64_of("recorded_at"),
                            observed_height: None,
                            spend_txid: Some(t.to_string()),
                        });
                    }
                }
                let rec = self.reservations.entry(inv).or_insert_with(|| ReservationRecord {
                    body: Value::Null,
                    status: ReservationStatus::Pending,
                    settlements: Vec::new(),
                });
                rec.status = if outcome == "uncertain" { ReservationStatus::Uncertain } else { ReservationStatus::Settled(outcome) };
                rec.settlements.push(body.clone());
            }
            EntryKind::Nonce => {
                if let Some(n) = body.str_of("nonce") {
                    self.nonces.insert(
                        n.to_string(),
                        NonceRecord {
                            scope: body.str_of("scope").map(String::from),
                            invocation_id: body.str_of("invocation_id").unwrap_or_default().to_string(),
                            expires_at: body.u64_of("expires_at"),
                        },
                    );
                    if body.str_of("scope") == Some("auth") {
                        if let Some(Value::Object(m)) = self.auth_nonces.get_mut(n) {
                            m.insert("used", Value::Bool(true));
                        }
                    }
                }
            }
            EntryKind::ManifestHead => {
                if let Some(h) = ManifestHead::from_body(body) {
                    self.manifest_heads.insert(h.reg_key.clone(), h);
                }
            }
            EntryKind::SessionState => {
                let sid = body.str_of("session_id").unwrap_or_default().to_string();
                let mut rec = self.sessions.get(&sid).cloned().unwrap_or_else(|| Value::Object(Default::default()));
                if let Value::Object(m) = &mut rec {
                    for k in ["session_id", "grant_id", "slot_binding", "token_sha256", "quotas", "proof_path", "root_recent_height", "nonce"] {
                        if let Some(v) = body.get(k) {
                            m.insert(k, v.clone());
                        }
                    }
                    if let Some(e) = body.get("expires_at") {
                        m.insert("exp", e.clone());
                    }
                    m.insert("closed", Value::Bool(body.str_of("op") == Some("close")));
                    m.insert("op", body.get("op").cloned().unwrap_or(Value::Null));
                }
                self.sessions.insert(sid, rec);
            }
            EntryKind::SessionUse => {
                let sid = body.str_of("session_id");
                let recorded_at = body.u64_of("recorded_at");
                for l in body.arr_of("debits") {
                    self.debit(l, sid, recorded_at);
                }
            }
            EntryKind::MigrationApplied => {
                if let Some(m) = body.str_of("migration_id") {
                    self.migrations_applied.insert(m.to_string());
                }
            }
            EntryKind::Recovery => self.recovery = Some(body.clone()),
            EntryKind::Boundary => self.boundary = Some(body.clone()),
            EntryKind::LogHead => {
                if let Some(id) = body.str_of("log_id") {
                    self.log_heads.insert(id.to_string(), body.clone());
                }
            }
        }
    }

    fn debit(&mut self, line: &Value, session_id: Option<&str>, recorded_at: Option<u64>) {
        let k = line_key(line, session_id);
        let a = amount(line, "amount");
        let e = self.quotas_used.entry(k.clone()).or_insert(0);
        *e = e.saturating_add(a);
        if line.str_of("window").is_some_and(|w| w.starts_with("seconds:")) {
            if let Some(t) = recorded_at {
                let w = self.quota_watermarks.entry(k.1).or_insert(t);
                *w = (*w).max(t);
            }
        }
    }

    // ------------------------------------------------------------------
    // Closure lookups
    // ------------------------------------------------------------------

    /// Every closure record.
    pub fn closure_records(&self) -> impl Iterator<Item = &ClosureRecord> {
        self.closures.values()
    }

    /// Closure of an id-addressed subject (`grant` / `contract` / `credential` / `origin`); a
    /// snapshot closure keyed by the bare id (kind unknown) also matches.
    pub fn id_closure(&self, kind: IdKind, id: &str) -> Option<&ClosureRecord> {
        self.closures.values().find(|r| match &r.subject {
            Some(ClosureSubject::Id { kind: k, id: i }) => i == id && k.is_none_or(|k| k == kind),
            _ => false,
        })
    }

    /// Closure of any id-addressed subject with this id (kind ignored).
    pub fn any_id_closure(&self, id: &str) -> Option<&ClosureRecord> {
        self.closures.values().find(|r| matches!(&r.subject, Some(ClosureSubject::Id { id: i, .. }) if i == id))
    }

    /// Seal closure for an outpoint.
    pub fn seal_closure(&self, txid: &str, vout: u64) -> Option<&ClosureRecord> {
        self.closures
            .values()
            .find(|r| matches!(&r.subject, Some(ClosureSubject::Seal { txid: t, vout: v }) if t == txid && *v == vout))
    }

    /// Stopped-row closure.
    pub fn row_closure(&self, grant_id: &str, ordinal: u64) -> Option<&ClosureRecord> {
        self.closures
            .values()
            .find(|r| matches!(&r.subject, Some(ClosureSubject::Row { grant_id: g, ordinal: o }) if g == grant_id && *o == ordinal))
    }

    /// Role closures of `(name, registration, role)` (any cause / policy).
    pub fn role_closures(&self, name: &str, reg_txid: &str, reg_vout: u64, role: &str) -> Vec<&ClosureRecord> {
        self.closures
            .values()
            .filter(|r| {
                matches!(&r.subject, Some(ClosureSubject::Role { name: n, reg_txid: t, reg_vout: v, role: ro, .. })
                    if n == name && t == reg_txid && *v == reg_vout && ro == role)
            })
            .collect()
    }

    /// Guardian slot closures of `(origin_id, slot)` (any outpoint).
    pub fn guardian_slot_closures(&self, origin_id: &str, slot: u64) -> Vec<&ClosureRecord> {
        self.closures
            .values()
            .filter(|r| matches!(&r.subject, Some(ClosureSubject::GuardianSlot { origin_id: o, slot: s, .. }) if o == origin_id && *s == slot))
            .collect()
    }

    /// `LOG_COMPROMISED` (or any) closure of a log id.
    pub fn log_closure(&self, log_id: &str) -> Option<&ClosureRecord> {
        self.closures.values().find(|r| matches!(&r.subject, Some(ClosureSubject::Log { log_id: l, .. }) if l == log_id))
    }

    // ------------------------------------------------------------------
    // Other lookups
    // ------------------------------------------------------------------

    /// Quota balance of `(scope, qkey, bucket_id)` (0 if never debited).
    pub fn quota_used(&self, scope: &str, qkey: &str, bucket_id: &str) -> u128 {
        self.quotas_used.get(&(scope.to_string(), qkey.to_string(), bucket_id.to_string())).copied().unwrap_or(0)
    }

    /// Session record by `session_id` or `token_sha256` (key or member).
    pub fn session(&self, id_or_token_sha256: &str) -> Option<&Value> {
        self.sessions.get(id_or_token_sha256).or_else(|| {
            self.sessions.values().find(|s| s.str_of("session_id") == Some(id_or_token_sha256) || s.str_of("token_sha256") == Some(id_or_token_sha256))
        })
    }

    /// Manifest head by `reg_key = "<txid>:<vout>"`.
    pub fn manifest_head(&self, reg_key: &str) -> Option<&ManifestHead> {
        self.manifest_heads.get(reg_key)
    }
}
