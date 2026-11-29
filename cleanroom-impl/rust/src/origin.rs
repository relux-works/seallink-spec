//! Origin certificates, status spine, name binding, roster and guardian slots (SPEC-04).
//!
//! INTERFACE CONTRACT shared with every other verifier module: `OriginView`, `SlotView`,
//! `OriginOpts` and `verify_origin_and_status`. Fields may be ADDED; existing ones keep their
//! meaning.

use crate::journal::Journal;
use crate::json::Value;
use crate::verifier::{Code, VCfg};

#[derive(Clone, Debug, PartialEq)]
pub struct SlotView {
    pub slot: u64,
    /// `initial_vacant | vacant | pending_delay | active | vetoed | contested_burned | closed`
    pub state: String,
    /// Active (or pending) guardian `NamePin` when known.
    pub guardian: Option<Value>,
    /// `id(seallink-guardian/1)` of the record occupying the slot.
    pub guardian_id: Option<String>,
    /// Current slot UTXO.
    pub outpoint: Option<(String, u64)>,
    pub term: Option<Value>,
    pub activated_height: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OriginView {
    pub origin_id: String,
    /// `person | agent | organization`
    pub origin_class: String,
    /// `"ward"` or `"autonomous"` at the evaluation point.
    pub capacity: &'static str,
    /// Ward admission state 1..4 (SPEC-04 §5.1); 4 for origins without `guardian_policy`.
    pub state: u8,
    /// Anchor height of the `0x09` origin transaction.
    pub h_origin: u64,
    /// Active `seallink-name-binding/1` at the evaluation point.
    pub binding: Value,
    pub binding_id: String,
    pub name: String,
    pub registration: (String, u64),
    /// Effective owner policy of the active binding (emancipated policy once in State 4).
    pub owner_policy: Value,
    /// Latest effective roster revision (1 when no roster transition happened).
    pub revision: u64,
    pub revision_size: u64,
    pub quorums: Option<Value>,
    pub slots: Vec<SlotView>,
    /// Opened `majority_unix` when the origin carries `claims.majority_commitment`.
    pub majority_unix: Option<u64>,
    pub recovery_burned: bool,
}

#[derive(Clone, Debug, Default)]
pub struct OriginOpts {
    /// Historical evaluation height (`None` = live tip).
    pub at_height: Option<u64>,
    pub at_time: Option<u64>,
    /// Only prove historical origin existence + trusted issuance (`h_origin <= at_height`).
    pub historical_existence_only: bool,
}

/// Verify an `origin_bundle` (RUNNERS.md §3.1) entirely against confirmed chain state and
/// return the subject's status. Refusals per SPEC-04 (`ORIGIN_UNVERIFIED`,
/// `ORIGIN_BINDING_INVALID`, `ORIGIN_STATUS_INCOMPLETE`, `SUBJECT_ENDED`, `RECOVERY_FORBIDDEN`,
/// `GUARDIAN_TRANSFER_PENDING`, `GUARDIAN_TIME_BOUNDARY`, ...).
pub fn verify_origin_and_status(
    _cfg: &VCfg,
    _chain: &Value,
    _bundle: &Value,
    _journal: Option<&mut Journal>,
    _opts: &OriginOpts,
) -> Result<OriginView, Code> {
    // Implemented by the origin work stream; fail closed until then.
    Err("ORIGIN_STATUS_INCOMPLETE")
}
