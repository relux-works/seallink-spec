//! External CAS witness (SPEC-06 §6 item 2): an append-only register outside the local store's
//! backup domain holding `(journal_id, pos, commitment, write_token)`.
//!
//! [`SharedWitness`] is a cloneable handle: replicas of one journal share the same register, so a
//! replica that fences (`write_token + 1`) immediately makes every stale replica's `append`
//! refuse `JOURNAL_FENCED`.

use crate::refusal::{refuse, RResult};
use sl_core::{codes, Hash32};
use std::sync::{Arc, Mutex};

/// The witness register contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessHead {
    pub journal_id: Hash32,
    /// Witnessed head position.
    pub pos: u64,
    /// Witnessed head commitment (`None` for an opaque snapshot head: positions are compared only).
    pub commitment: Option<Hash32>,
    /// Currently active write token.
    pub write_token: u64,
}

#[derive(Debug)]
struct Register {
    head: WitnessHead,
    readable: bool,
}

/// Shared handle to one external CAS witness register.
#[derive(Clone, Debug)]
pub struct SharedWitness(Arc<Mutex<Register>>);

impl SharedWitness {
    /// New witness at `pos = 0`, `commitment = c(0)`, `write_token = 1`.
    pub fn new(journal_id: Hash32) -> SharedWitness {
        let c0 = sl_merkle::journal::journal_c0(&journal_id);
        SharedWitness::with_head(WitnessHead { journal_id, pos: 0, commitment: Some(c0), write_token: 1 })
    }

    /// Witness with an explicit head.
    pub fn with_head(head: WitnessHead) -> SharedWitness {
        SharedWitness(Arc::new(Mutex::new(Register { head, readable: true })))
    }

    /// Current head (`None` if the witness is unreadable).
    pub fn read(&self) -> Option<WitnessHead> {
        let r = self.0.lock().expect("witness lock");
        r.readable.then_some(r.head)
    }

    /// Mark the witness (un)readable (fault injection / adapter state).
    pub fn set_readable(&self, readable: bool) {
        self.0.lock().expect("witness lock").readable = readable;
    }

    /// Atomic compare-and-swap `advance(journal_id, token, pos, from_commit, to_commit)`: succeeds
    /// iff the register is readable, names `journal_id` (`JOURNAL_LOST` otherwise), holds
    /// `token` and sits at `(pos, from_commit)` (`JOURNAL_FENCED` otherwise); then moves to
    /// `(pos + 1, to_commit)`.
    pub fn advance(&self, journal_id: &Hash32, token: u64, pos: u64, from_commit: &Hash32, to_commit: &Hash32) -> RResult<()> {
        let mut r = self.0.lock().expect("witness lock");
        if !r.readable {
            return refuse(codes::JOURNAL_LOST, "external witness unreadable");
        }
        if &r.head.journal_id != journal_id {
            return refuse(codes::JOURNAL_LOST, "witness journal_id mismatch");
        }
        if r.head.write_token != token {
            return refuse(codes::JOURNAL_FENCED, format!("write token {token} superseded by {}", r.head.write_token));
        }
        if r.head.pos != pos || r.head.commitment.is_some_and(|c| &c != from_commit) {
            return refuse(codes::JOURNAL_FENCED, format!("witness head advanced concurrently (witness pos {}, local pos {pos})", r.head.pos));
        }
        r.head.pos = pos + 1;
        r.head.commitment = Some(*to_commit);
        Ok(())
    }

    /// Fence: strictly increment `write_token`; returns the new token.
    pub fn fence(&self) -> u64 {
        let mut r = self.0.lock().expect("witness lock");
        r.head.write_token += 1;
        r.head.write_token
    }
}
