//! Owner-authenticated compromise breaks `0x0b KEY_COMPROMISE_BREAK` (SPEC-05 §4.1 item 4,
//! `SL-CONT-009`; SPEC-02 §5.2).
//!
//! A verifier reconstructs `seallink-credential-break/1` from name history:
//! `{type, genesis, issuer: {name, registration}, role, compromised_policy, name_input, h_c}`
//! where `name_input` is the spent previous name output of the owner-authored `0x0b` update and
//! `h_c` is read from the frame. A frame matches `(name, registration, role, policy)` iff its
//! `typed_digest` equals `H_tag("seallink-credential-break/1", JCS(reconstruction))`. Anchors at
//! `h_anchor < h_c` survive; `h_anchor >= min(h_c)` refuses `CRED_ISSUER_CLOSED`.

use crate::names::raw_history;
use crate::view::{ChainView, Lineage, Outpoint};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, ClosureSubject, FencedJournal, RResult};
use sl_ledger::SlnkFrame;

/// `seallink-credential-break/1`.
pub const CREDENTIAL_BREAK_TYPE: &str = "seallink-credential-break/1";

/// One owner-authored, well-formed `0x0b` frame in a registration's confirmed history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakFrame {
    /// Height of the `0x0b` update.
    pub frame_height: u64,
    /// Compromise height from the frame (`<= frame_height`).
    pub h_c: u64,
    /// Committed `typed_digest(seallink-credential-break/1)`.
    pub digest: Hash32,
    /// The spent previous name output (`name_input`).
    pub name_input: Outpoint,
}

/// The reconstructed `seallink-credential-break/1` object.
pub fn credential_break(genesis: &str, name: &str, registration: &Outpoint, role: &str, compromised_policy: &Value, name_input: &Outpoint, h_c: u64) -> Value {
    sl_core::obj! {
        "type" => CREDENTIAL_BREAK_TYPE,
        "genesis" => genesis,
        "issuer" => sl_core::obj! { "name" => name, "registration" => registration.to_value() },
        "role" => role,
        "compromised_policy" => compromised_policy.clone(),
        "name_input" => name_input.to_value(),
        "h_c" => h_c
    }
}

/// `typed_digest = H_tag("seallink-credential-break/1", JCS(break))`.
pub fn credential_break_digest(genesis: &str, name: &str, registration: &Outpoint, role: &str, compromised_policy: &Value, name_input: &Outpoint, h_c: u64) -> Hash32 {
    let b = credential_break(genesis, name, registration, role, compromised_policy, name_input, h_c);
    sl_core::typed_digest(CREDENTIAL_BREAK_TYPE, &b)
}

/// Every owner-authored, well-formed `0x0b` frame across the **entire** confirmed history of
/// `lineage` (retroactive: frames confirmed after an anchor still bound it).
pub fn break_frames(view: &ChainView, lineage: &Lineage) -> Vec<BreakFrame> {
    raw_history(view, lineage)
        .into_iter()
        .filter_map(|s| match (s.frame, s.height, s.spent_prev) {
            (Some(SlnkFrame::CompromiseBreak { typed_digest, h_c }), Some(h), Some(prev)) => Some(BreakFrame { frame_height: h, h_c, digest: typed_digest, name_input: prev }),
            _ => None,
        })
        .collect()
}

/// `min(h_c)` over the breaks of `lineage` matching `(role, compromised_policy)`, if any.
pub fn compromise_cutoff(view: &ChainView, genesis: &str, name: &str, lineage: &Lineage, role: &str, policy: &Value) -> Option<u64> {
    let reg = lineage.registration.as_ref()?;
    break_frames(view, lineage)
        .into_iter()
        .filter(|b| credential_break_digest(genesis, name, reg, role, policy, &b.name_input, b.h_c) == b.digest)
        .map(|b| b.h_c)
        .min()
}

/// `0x0b` check at `eval_height` (`h_anchor` for anchored records, tip for live ones):
/// a matching on-chain break with `eval_height >= min(h_c)`, or a persisted
/// `CRED_ISSUER_CLOSED` role closure with `eval_height >= cutoff_height`, refuses
/// `CRED_ISSUER_CLOSED`. With `journal` and `write_closure`, a newly observed break is durably
/// journaled (`closure(role, CRED_ISSUER_CLOSED, cutoff_height = h_c)`) before refusing.
#[allow(clippy::too_many_arguments)]
pub fn check_compromise(view: &ChainView, genesis: &str, name: &str, lineage: &Lineage, role: &str, policy: &Value, eval_height: u64, journal: Option<&mut FencedJournal>, write_closure: bool) -> RResult<()> {
    let Some(reg) = lineage.registration.clone() else { return Ok(()) };
    let pol_hash = crate::value::policy_sha256(policy);
    if let Some(j) = journal.as_deref() {
        for c in j.state().role_closures(name, &reg.txid, reg.vout, role) {
            if !c.cause_is(codes::CRED_ISSUER_CLOSED) {
                continue;
            }
            if let Some(ClosureSubject::Role { policy_sha256, cutoff_height, .. }) = &c.subject {
                if policy_sha256 == &pol_hash && cutoff_height.is_none_or(|h| eval_height >= h) {
                    return refuse(codes::CRED_ISSUER_CLOSED, format!("{name}: {role} policy closed in journal (cutoff {cutoff_height:?})"));
                }
            }
        }
    }
    if let Some(h_c) = compromise_cutoff(view, genesis, name, lineage, role, policy) {
        if let (Some(j), true) = (journal, write_closure) {
            let subject = ClosureSubject::Role {
                name: name.to_string(),
                reg_txid: reg.txid.clone(),
                reg_vout: reg.vout,
                role: role.to_string(),
                policy_sha256: pol_hash.clone(),
                cutoff_height: Some(h_c),
                retired_before_height: None,
            };
            j.record_closure(subject, codes::CRED_ISSUER_CLOSED, view.now.unwrap_or(0), view.tip_height, None)?;
        }
        if eval_height >= h_c {
            return refuse(codes::CRED_ISSUER_CLOSED, format!("{name}: {role} policy compromised at h_c {h_c} (evaluated at {eval_height})"));
        }
    }
    Ok(())
}
