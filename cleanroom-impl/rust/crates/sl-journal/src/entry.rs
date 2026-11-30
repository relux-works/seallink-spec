//! `seallink-journal-entry/1` construction and validation (SPEC-06 §6 item 1).
//!
//! Every entry MUST pass the full SPEC-01 §7 wire pipeline *both* before it is appended and
//! on every replayed entry. [`validate_entry`] runs, in order:
//!
//! the whole pipeline (`sl_wire::verify_wire_value`): Steps 1–5 on the canonical JCS bytes,
//! Step 6 type, Step 7 `max_bytes = 65536` (`WIRE_SIZE`), Step 8 closed schema
//! `invocation.schema.json#/$defs/JournalEntry` + cross-field invariants (`WIRE_MEMBER`), and the
//! Step 9b passes (`WIRE_KEY`, `CHAIN_SCRIPT_UNSUPPORTED` on `log-head` policies, ...).

use crate::refusal::{refuse, RResult, Refusal};
use sl_core::{codes, Hash32, Map, Value};

/// The entry object type.
pub const ENTRY_TYPE: &str = "seallink-journal-entry/1";
/// `registry/object-types.json` `max_bytes` for `seallink-journal-entry/1`.
pub const MAX_ENTRY_BYTES: usize = 65_536;
/// Domain tag of the hash chain.
pub const JOURNAL_TAG: &str = "seallink-journal/1";

/// The eleven `JournalEntry.kind` values of `schemas/invocation.schema.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EntryKind {
    Closure,
    Reservation,
    Settlement,
    Nonce,
    ManifestHead,
    SessionState,
    SessionUse,
    MigrationApplied,
    Recovery,
    Boundary,
    LogHead,
}

impl EntryKind {
    /// All kinds, in schema order.
    pub const ALL: [EntryKind; 11] = [
        EntryKind::Closure,
        EntryKind::Reservation,
        EntryKind::Settlement,
        EntryKind::Nonce,
        EntryKind::ManifestHead,
        EntryKind::SessionState,
        EntryKind::SessionUse,
        EntryKind::MigrationApplied,
        EntryKind::Recovery,
        EntryKind::Boundary,
        EntryKind::LogHead,
    ];

    /// Wire spelling (`"closure"`, `"manifest-head"`, ...).
    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::Closure => "closure",
            EntryKind::Reservation => "reservation",
            EntryKind::Settlement => "settlement",
            EntryKind::Nonce => "nonce",
            EntryKind::ManifestHead => "manifest-head",
            EntryKind::SessionState => "session-state",
            EntryKind::SessionUse => "session-use",
            EntryKind::MigrationApplied => "migration-applied",
            EntryKind::Recovery => "recovery",
            EntryKind::Boundary => "boundary",
            EntryKind::LogHead => "log-head",
        }
    }

    /// Parse the wire spelling.
    pub fn parse(s: &str) -> Option<EntryKind> {
        EntryKind::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// Build the entry object `{type, journal_id, pos, prev_commitment, kind, body}`.
pub fn build_entry(journal_id: &Hash32, pos: u64, prev_commitment: &Hash32, kind: &str, body: Value) -> Value {
    let mut m = Map::new();
    m.insert("type", Value::String(ENTRY_TYPE.into()));
    m.insert("journal_id", Value::String(sl_core::to_hex(journal_id)));
    m.insert("pos", Value::from(pos));
    m.insert("prev_commitment", Value::String(sl_core::to_hex(prev_commitment)));
    m.insert("kind", Value::String(kind.into()));
    m.insert("body", body);
    Value::Object(m)
}

/// Full SPEC-01 §7 wire validation of one entry object (via `sl-wire`, `expected_type =
/// seallink-journal-entry/1`, core modules only); returns its canonical JCS bytes.
///
/// Refusal codes are the SPEC-01 §7 codes (`WIRE_*`, `CHAIN_SCRIPT_UNSUPPORTED`); callers that
/// replay persisted entries map any failure to `JOURNAL_LOST`. The `uncertain`-settlement
/// invariant (no released amount) is an `sl-wire` Step 8 cross-field check (WIRE-G8).
pub fn validate_entry(entry: &Value) -> RResult<Vec<u8>> {
    if !entry.is_object() {
        return refuse(codes::WIRE_JSON, "journal entry must be a JSON object");
    }
    let opts = sl_wire::WireOptions::default().expect_type(ENTRY_TYPE);
    let w = sl_wire::verify_wire_value(entry, &opts).map_err(Refusal::from)?;
    debug_assert!(w.bytes.len() <= MAX_ENTRY_BYTES);
    Ok(w.bytes)
}

/// `true` iff an `outcome = "uncertain"` settlement body releases nothing (SPEC-06 §2.2 item 4:
/// "the full reservation MUST be retained ... MUST NOT refund"). Also enforced at Step 8 by
/// `sl-wire`; exposed for replay diagnostics.
pub fn check_settlement_lines(body: &Value) -> Result<(), String> {
    if body.str_of("outcome") == Some("uncertain") {
        for (i, l) in body.arr_of("settlements").iter().enumerate() {
            match l.str_of("released").and_then(sl_core::parse_uint64_str) {
                Some(0) => {}
                _ => return Err(format!("uncertain settlement line {i} releases a non-zero amount")),
            }
        }
    }
    Ok(())
}
