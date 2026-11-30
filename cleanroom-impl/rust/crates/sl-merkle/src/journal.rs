//! FencedJournal hash-chain commitment (SPEC-06 §6 item 1):
//! `c(0) = H_tag("seallink-journal/1", journal_id)`,
//! `c(n) = H_tag("seallink-journal/1", c(n-1) || canonical_JCS(entry_n))`.
//!
//! The functions hash exactly the entry bytes / object they are given (see SPEC-GAP MERKLE-G1
//! about which members `entry_n` contains).

use crate::hash::{tagged_hash, tagged_hash_parts, tags};
use crate::Hash32;
use sl_core::Value;

/// `c(0) = H_tag("seallink-journal/1", journal_id)`.
pub fn journal_c0(journal_id: &Hash32) -> Hash32 {
    tagged_hash(tags::JOURNAL, journal_id)
}

/// `c(n) = H_tag("seallink-journal/1", c(n-1) || entry_jcs)` from canonical entry bytes.
pub fn journal_next_jcs(prev: &Hash32, entry_jcs: &[u8]) -> Hash32 {
    tagged_hash_parts(tags::JOURNAL, &[prev, entry_jcs])
}

/// `c(n)` from a parsed entry object (canonicalized here).
// SPEC-GAP MERKLE-G1: hashes the entry object exactly as supplied.
pub fn journal_next(prev: &Hash32, entry: &Value) -> Hash32 {
    journal_next_jcs(prev, &entry.to_jcs())
}

/// Running commitment over a journal (`pos` = number of appended entries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalChain {
    /// The journal id.
    pub journal_id: Hash32,
    /// Current position `n` (0 before the first entry).
    pub pos: u64,
    /// Current commitment `c(pos)`.
    pub head: Hash32,
}

impl JournalChain {
    /// New chain at `pos = 0`, `head = c(0)`.
    pub fn new(journal_id: Hash32) -> Self {
        JournalChain {
            journal_id,
            pos: 0,
            head: journal_c0(&journal_id),
        }
    }

    /// Append canonical entry bytes; returns the new commitment.
    pub fn append_jcs(&mut self, entry_jcs: &[u8]) -> Hash32 {
        self.head = journal_next_jcs(&self.head, entry_jcs);
        self.pos += 1;
        self.head
    }

    /// Append a parsed entry; returns the new commitment.
    pub fn append(&mut self, entry: &Value) -> Hash32 {
        self.append_jcs(&entry.to_jcs())
    }
}
