//! Durable closures: the discriminated `ClosureSubject` of `schemas/invocation.schema.json`
//! and the closure index of a [`crate::FencedJournal`].
//!
//! A closure is keyed canonically by [`ClosureSubject::key`]. Snapshot journals
//! (`FencedJournal::from_value`) may also carry closures keyed by free-form strings with a partial
//! record; [`ClosureRecord::from_snapshot`] infers the subject from the record or the key.

use sl_core::{Map, Value};
use std::fmt;

/// `subject_kind` of an id-addressed closure (`grant`, `contract`, `credential`, `origin`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdKind {
    Grant,
    Contract,
    Credential,
    Origin,
}

impl IdKind {
    /// Wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            IdKind::Grant => "grant",
            IdKind::Contract => "contract",
            IdKind::Credential => "credential",
            IdKind::Origin => "origin",
        }
    }
    /// Parse the wire spelling.
    pub fn parse(s: &str) -> Option<IdKind> {
        Some(match s {
            "grant" => IdKind::Grant,
            "contract" => IdKind::Contract,
            "credential" => IdKind::Credential,
            "origin" => IdKind::Origin,
            _ => return None,
        })
    }
}

/// `ClosureSubject` (`schemas/invocation.schema.json#/$defs/ClosureSubject`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClosureSubject {
    /// `{subject_kind ∈ grant|contract|credential|origin, subject_id}`; `kind = None` when a
    /// snapshot key carried only a bare id.
    Id { kind: Option<IdKind>, id: String },
    /// `{subject_kind: "seal", outpoint}`.
    Seal { txid: String, vout: u64 },
    /// `{subject_kind: "row", grant_id, ordinal}`.
    Row { grant_id: String, ordinal: u64 },
    /// Policy- and cause-scoped role closure `{subject_kind: "role", name, registration, role,
    /// policy_sha256, cutoff_height?, retired_before_height?}`.
    Role {
        name: String,
        reg_txid: String,
        reg_vout: u64,
        role: String,
        policy_sha256: String,
        cutoff_height: Option<u64>,
        retired_before_height: Option<u64>,
    },
    /// `{subject_kind: "guardian_slot", origin_id, slot, outpoint}`.
    GuardianSlot { origin_id: String, slot: u64, txid: String, vout: u64 },
    /// `{subject_kind: "log", log_id, role}` (`role` may be absent in snapshots).
    Log { log_id: String, role: Option<String> },
}

fn outpoint_of(v: Option<&Value>) -> Option<(String, u64)> {
    let o = v?;
    Some((o.str_of("txid")?.to_string(), o.u64_of("vout")?))
}

fn outpoint_value(txid: &str, vout: u64) -> Value {
    sl_core::obj! { "txid" => txid, "vout" => vout }
}

impl ClosureSubject {
    /// Parse a `ClosureSubject` object (lenient: unknown members ignored; `None` if the
    /// discriminator or a required member is missing).
    pub fn from_value(v: &Value) -> Option<ClosureSubject> {
        let kind = v.str_of("subject_kind")?;
        Some(match kind {
            "seal" => {
                let (txid, vout) = outpoint_of(v.get("outpoint"))?;
                ClosureSubject::Seal { txid, vout }
            }
            "row" => ClosureSubject::Row { grant_id: v.str_of("grant_id")?.into(), ordinal: v.u64_of("ordinal")? },
            "role" => {
                let (reg_txid, reg_vout) = outpoint_of(v.get("registration"))?;
                ClosureSubject::Role {
                    name: v.str_of("name")?.into(),
                    reg_txid,
                    reg_vout,
                    role: v.str_of("role")?.into(),
                    policy_sha256: v.str_of("policy_sha256")?.into(),
                    cutoff_height: v.u64_of("cutoff_height"),
                    retired_before_height: v.u64_of("retired_before_height"),
                }
            }
            "guardian_slot" => {
                let (txid, vout) = outpoint_of(v.get("outpoint"))?;
                ClosureSubject::GuardianSlot { origin_id: v.str_of("origin_id")?.into(), slot: v.u64_of("slot")?, txid, vout }
            }
            "log" => ClosureSubject::Log { log_id: v.str_of("log_id")?.into(), role: v.str_of("role").map(String::from) },
            other => ClosureSubject::Id { kind: Some(IdKind::parse(other)?), id: v.str_of("subject_id")?.into() },
        })
    }

    /// Schema form (`None` for subjects that cannot be written as a schema-valid entry:
    /// an id with unknown kind or a log without role).
    pub fn to_value(&self) -> Option<Value> {
        Some(match self {
            ClosureSubject::Id { kind, id } => sl_core::obj! { "subject_kind" => kind.as_ref()?.as_str(), "subject_id" => id.as_str() },
            ClosureSubject::Seal { txid, vout } => sl_core::obj! { "subject_kind" => "seal", "outpoint" => outpoint_value(txid, *vout) },
            ClosureSubject::Row { grant_id, ordinal } => {
                sl_core::obj! { "subject_kind" => "row", "grant_id" => grant_id.as_str(), "ordinal" => *ordinal }
            }
            ClosureSubject::Role { name, reg_txid, reg_vout, role, policy_sha256, cutoff_height, retired_before_height } => {
                let mut m = Map::new();
                m.insert("subject_kind", Value::from("role"));
                m.insert("name", Value::from(name.as_str()));
                m.insert("registration", outpoint_value(reg_txid, *reg_vout));
                m.insert("role", Value::from(role.as_str()));
                m.insert("policy_sha256", Value::from(policy_sha256.as_str()));
                if let Some(h) = cutoff_height {
                    m.insert("cutoff_height", Value::from(*h));
                }
                if let Some(h) = retired_before_height {
                    m.insert("retired_before_height", Value::from(*h));
                }
                Value::Object(m)
            }
            ClosureSubject::GuardianSlot { origin_id, slot, txid, vout } => sl_core::obj! {
                "subject_kind" => "guardian_slot", "origin_id" => origin_id.as_str(), "slot" => *slot,
                "outpoint" => outpoint_value(txid, *vout)
            },
            ClosureSubject::Log { log_id, role } => {
                sl_core::obj! { "subject_kind" => "log", "log_id" => log_id.as_str(), "role" => role.as_deref()? }
            }
        })
    }

    /// Canonical index key: `grant:<id>`, `seal:<txid>:<vout>`, `row:<grant_id>:<ordinal>`,
    /// `role:<cause>:<name>:<txid>:<vout>:<role>:<policy_sha256>` (cause-scoped, see
    /// [`ClosureRecord::key`]), `guardian_slot:<origin>:<slot>:<txid>:<vout>`, `log:<log_id>`.
    pub fn key(&self) -> String {
        match self {
            ClosureSubject::Id { kind: Some(k), id } => format!("{}:{id}", k.as_str()),
            ClosureSubject::Id { kind: None, id } => id.clone(),
            ClosureSubject::Seal { txid, vout } => format!("seal:{txid}:{vout}"),
            ClosureSubject::Row { grant_id, ordinal } => format!("row:{grant_id}:{ordinal}"),
            ClosureSubject::Role { name, reg_txid, reg_vout, role, policy_sha256, .. } => {
                format!("role:{name}:{reg_txid}:{reg_vout}:{role}:{policy_sha256}")
            }
            ClosureSubject::GuardianSlot { origin_id, slot, txid, vout } => format!("guardian_slot:{origin_id}:{slot}:{txid}:{vout}"),
            ClosureSubject::Log { log_id, .. } => format!("log:{log_id}"),
        }
    }

    /// Id of an id-addressed subject.
    pub fn id(&self) -> Option<&str> {
        match self {
            ClosureSubject::Id { id, .. } => Some(id),
            _ => None,
        }
    }
}

impl fmt::Display for ClosureSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key())
    }
}

/// One durable closure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosureRecord {
    /// Index key (canonical for journaled closures; verbatim for snapshot closures).
    pub key: String,
    /// Subject (`None` only for an unparseable snapshot record).
    pub subject: Option<ClosureSubject>,
    /// Cause (`SEAL_SPENT`, `NAME_ROLE_CHANGED`, ..., or `SINGLE_USE_CONSUMED`).
    pub cause: Option<String>,
    pub observed_at: Option<u64>,
    pub observed_height: Option<u64>,
    pub spend_txid: Option<String>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl ClosureRecord {
    /// Canonical key of a journaled closure: role closures are cause-scoped
    /// (`NAME_ROLE_CHANGED` and `CRED_ISSUER_CLOSED` never overwrite each other).
    pub fn canonical_key(subject: &ClosureSubject, cause: &str) -> String {
        match subject {
            ClosureSubject::Role { name, reg_txid, reg_vout, role, policy_sha256, .. } => {
                format!("role:{cause}:{name}:{reg_txid}:{reg_vout}:{role}:{policy_sha256}")
            }
            s => s.key(),
        }
    }

    /// Record from a `closure` entry body `{subject, cause, observed_at, observed_height?, spend_txid?}`.
    pub fn from_body(body: &Value) -> Option<ClosureRecord> {
        let subject = ClosureSubject::from_value(body.get("subject")?)?;
        let cause = body.str_of("cause")?.to_string();
        Some(ClosureRecord {
            key: ClosureRecord::canonical_key(&subject, &cause),
            subject: Some(subject),
            cause: Some(cause),
            observed_at: body.u64_of("observed_at"),
            observed_height: body.u64_of("observed_height"),
            spend_txid: body.str_of("spend_txid").map(String::from),
        })
    }

    /// Record from a snapshot `closures` map entry (`key -> partial record`). The subject comes
    /// from `subject`, else `subject_kind`/`subject_id`, else is inferred from the key:
    /// `grant:|contract:|credential:|origin:<id>`, `seal:<txid>:<vout>`, `log:<id>`,
    /// `role:[<cause>:]<name>:<txid>:<vout>:<role>:<policy>`,
    /// `guardian_slot:<origin>:<slot>:<txid>:<vout>`, bare `<id>`, or `<hex64>:<n>` (a row when
    /// the cause is `GRANT_ROW_STOPPED`, else a seal outpoint). `reason` is accepted for `cause`.
    // SPEC-GAP JOURNAL-G1
    pub fn from_snapshot(key: &str, rec: &Value) -> ClosureRecord {
        let cause = rec.str_of("cause").or_else(|| rec.str_of("reason")).map(String::from);
        let subject = rec
            .get("subject")
            .and_then(ClosureSubject::from_value)
            .or_else(|| ClosureSubject::from_value(rec))
            .or_else(|| infer_subject(key, cause.as_deref()));
        ClosureRecord {
            key: key.to_string(),
            subject,
            cause,
            observed_at: rec.u64_of("observed_at"),
            observed_height: rec.u64_of("observed_height"),
            spend_txid: rec.str_of("spend_txid").map(String::from),
        }
    }

    /// The `closure` entry body for this record (`None` if the subject cannot be journaled).
    pub fn to_body(&self) -> Option<Value> {
        let mut m = Map::new();
        m.insert("subject", self.subject.as_ref()?.to_value()?);
        m.insert("cause", Value::from(self.cause.as_deref()?));
        m.insert("observed_at", Value::from(self.observed_at.unwrap_or(0)));
        if let Some(h) = self.observed_height {
            m.insert("observed_height", Value::from(h));
        }
        if let Some(t) = &self.spend_txid {
            m.insert("spend_txid", Value::from(t.as_str()));
        }
        Some(Value::Object(m))
    }

    /// Monotonic tightening of a cause-scoped role closure (SPEC-05 §4.1 item 4, SPEC-03 §1.2
    /// `SL-IDEN-004`): a `CRED_ISSUER_CLOSED` closure narrows to `min(cutoff_height)` (a lower
    /// cutoff closes more anchors); a `NAME_ROLE_CHANGED` closure widens to
    /// `max(retired_before_height)` (a later retirement closes more grants). An absent bound is
    /// unconditional and already the tightest. Returns the merged record if `newer` is strictly
    /// tighter than `self` (same key), else `None` (idempotent). Non-role closures never tighten.
    // SPEC-GAP JOURNAL-G5
    pub fn tightened_by(&self, newer: &ClosureRecord) -> Option<ClosureRecord> {
        let (Some(ClosureSubject::Role { cutoff_height: c0, retired_before_height: r0, .. }), Some(ClosureSubject::Role { cutoff_height: c1, retired_before_height: r1, .. })) =
            (&self.subject, &newer.subject)
        else {
            return None;
        };
        let cutoff = match (c0, c1) {
            (Some(a), Some(b)) if b < a => Some(*b),
            _ => None,
        };
        let retired = match (r0, r1) {
            (Some(a), Some(b)) if b > a => Some(*b),
            _ => None,
        };
        if cutoff.is_none() && retired.is_none() {
            return None;
        }
        let mut merged = newer.clone();
        if let Some(ClosureSubject::Role { cutoff_height, retired_before_height, .. }) = &mut merged.subject {
            *cutoff_height = match (c0, c1) {
                (Some(a), Some(b)) => Some((*a).min(*b)),
                _ => None,
            };
            *retired_before_height = match (r0, r1) {
                (Some(a), Some(b)) => Some((*a).max(*b)),
                _ => None,
            };
        }
        Some(merged)
    }

    /// `true` iff the cause equals `cause`.
    pub fn cause_is(&self, cause: &str) -> bool {
        self.cause.as_deref() == Some(cause)
    }
}

fn infer_subject(key: &str, cause: Option<&str>) -> Option<ClosureSubject> {
    let parts: Vec<&str> = key.split(':').collect();
    let num = |s: &str| s.parse::<u64>().ok();
    match parts.as_slice() {
        [k, id] if IdKind::parse(k).is_some() => Some(ClosureSubject::Id { kind: IdKind::parse(k), id: (*id).into() }),
        ["seal", txid, vout] => Some(ClosureSubject::Seal { txid: (*txid).into(), vout: num(vout)? }),
        ["row", gid, ord] => Some(ClosureSubject::Row { grant_id: (*gid).into(), ordinal: num(ord)? }),
        ["log", id] => Some(ClosureSubject::Log { log_id: (*id).into(), role: None }),
        ["guardian_slot", origin, slot, txid, vout] => {
            Some(ClosureSubject::GuardianSlot { origin_id: (*origin).into(), slot: num(slot)?, txid: (*txid).into(), vout: num(vout)? })
        }
        ["role", rest @ ..] => {
            let rest: Vec<&str> = if rest.len() == 6 { rest[1..].to_vec() } else { rest.to_vec() };
            match rest.as_slice() {
                [name, txid, vout, role, pol] => Some(ClosureSubject::Role {
                    name: (*name).into(),
                    reg_txid: (*txid).into(),
                    reg_vout: num(vout)?,
                    role: (*role).into(),
                    policy_sha256: (*pol).into(),
                    cutoff_height: None,
                    retired_before_height: None,
                }),
                _ => None,
            }
        }
        [id] if is_hex64(id) => Some(ClosureSubject::Id { kind: None, id: (*id).into() }),
        [a, n] if is_hex64(a) && num(n).is_some() => {
            if cause == Some("GRANT_ROW_STOPPED") {
                Some(ClosureSubject::Row { grant_id: (*a).into(), ordinal: num(n)? })
            } else {
                Some(ClosureSubject::Seal { txid: (*a).into(), vout: num(n)? })
            }
        }
        _ => None,
    }
}
