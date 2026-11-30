//! # sl-journal — SealLink v1.0.0-draft.16 SPEC-06 §6 `FencedJournal`
//!
//! A `(network, genesis)`-partitioned, hash-chained, CAS-fenced journal of
//! `seallink-journal-entry/1` records (`SL-GRNT-014`):
//!
//! * hash chain `c(0) = H_tag("seallink-journal/1", journal_id)`,
//!   `c(n) = H_tag("seallink-journal/1", c(n-1) || JCS(entry_n))` (via `sl-merkle`);
//! * external CAS witness [`SharedWitness`] `(journal_id, pos, commitment, write_token)` with
//!   fencing (`JOURNAL_FENCED`) and continuity precedence (`JOURNAL_LOST` / `JOURNAL_FENCED`);
//! * full wire validation of every appended *and* every replayed entry ([`validate_entry`]);
//! * derived state [`JournalState`]: closures (all `ClosureSubject` kinds, cause-scoped role
//!   closures), nonces, auth challenge records, reservations / settlements / receipt index,
//!   single-use consumption, quota balances and `seconds:*` watermarks, bearer sessions,
//!   manifest heads, `0x14` log heads, applied migrations;
//! * witness-verified restart replay ([`FencedJournal::replay_persisted_entries`]).
//!
//! [`Refusal`] is the refusal type shared with `sl-chain` (and re-exported there).
//!
//! ```ignore
//! let mut j = FencedJournal::from_value(case.require("journal")?)?;   // runner snapshot
//! j.check_continuity()?;                                              // JOURNAL_LOST / JOURNAL_FENCED
//! j.record_closure(ClosureSubject::Seal { txid, vout }, "SEAL_SPENT", now, Some(tip), Some(&spend))?;
//! let img = j.export();                                               // restart
//! let j2 = FencedJournal::restore(&img, true)?;
//! assert_eq!(j2.state(), j.state());
//! ```

pub mod closure;
pub mod entry;
pub mod journal;
pub mod refusal;
pub mod state;
pub mod witness;

pub use closure::{ClosureRecord, ClosureSubject, IdKind};
pub use entry::{build_entry, check_settlement_lines, validate_entry, EntryKind, ENTRY_TYPE, JOURNAL_TAG, MAX_ENTRY_BYTES};
pub use journal::{Appended, Continuity, FencedJournal, PersistedJournal, ReplayOptions, ReplayWitness};
pub use refusal::{refuse, RResult, Refusal};
pub use state::{line_key, line_qkey, line_scope, JournalState, ManifestHead, NonceRecord, QuotaKey, ReservationRecord, ReservationStatus};
pub use witness::{SharedWitness, WitnessHead};
