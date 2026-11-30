//! Public result and configuration types of `sl-origin` (SPEC-04).

use sl_chain::{ChainConfig, Outpoint};
use sl_core::Value;
use sl_ledger::ScriptPolicy;
use std::collections::BTreeSet;
use std::fmt;

/// Verifier-local configuration of every SPEC-04 check (never taken from the snapshot or the
/// presented bundle).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginConfig {
    /// Chain-layer configuration (pinned network / genesis, `operator_min_depth`,
    /// `max_history_steps`, ...).
    pub chain: ChainConfig,
    /// `trusted_origin_issuer_pins: list[NamePin]` (raw JSON; validated on use).
    pub trusted_origin_issuer_pins: Vec<Value>,
    /// `required_depth` for anchors and seal spends (`max(required_depth, operator_min_depth)` is
    /// enforced).
    pub required_depth: u64,
    /// `max_automaton_steps` (SL-ORIG-017 `MAX_AUTOMATON_STEPS`, default 1024).
    pub max_automaton_steps: u64,
    /// Enabled conformance modules (wire pipeline gate).
    pub enabled_modules: BTreeSet<String>,
    /// Native FIDO2 origin allowlist (wire pipeline).
    pub allowed_fido2_origins: Vec<String>,
}

impl Default for OriginConfig {
    fn default() -> Self {
        OriginConfig {
            chain: ChainConfig::default(),
            trusted_origin_issuer_pins: Vec::new(),
            required_depth: 1,
            max_automaton_steps: 1024,
            enabled_modules: std::iter::once("core".to_string()).collect(),
            allowed_fido2_origins: Vec::new(),
        }
    }
}

impl OriginConfig {
    /// Defaults with the given chain config and trusted origin issuer pins.
    pub fn new(chain: ChainConfig, trusted_origin_issuer_pins: Vec<Value>) -> OriginConfig {
        OriginConfig { chain, trusted_origin_issuer_pins, ..Default::default() }
    }
    /// `max(required_depth, operator_min_depth)`.
    pub fn effective_depth(&self) -> u64 {
        self.chain.effective_depth(self.required_depth.max(1))
    }
}

/// Options of [`crate::verify_origin_and_status`] (RUNNERS.md §4.4 `origin_status` inputs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OriginOptions {
    /// Historical evaluation height (`None` = live at tip).
    pub at_height: Option<u64>,
    /// Historical evaluation time (BIP-113 seconds) for the majority boundary (`at_time`).
    pub at_time: Option<u64>,
    /// Verify only that the origin existed (certificate, anchor, seals confirmed at
    /// `<= eval_h`, optional binding consistency) — SPEC-05 eternal credential subjects.
    pub historical_existence_only: bool,
    /// Refuse `WARD_AUTONOMOUS_FORBIDDEN` when the subject is a ward (RUNNERS.md §3.2).
    pub forbid_ward: bool,
    /// Presenter-asserted binding id (`assert_binding_id`): must be the effective binding
    /// (`ORIGIN_BINDING_INVALID` if superseded, `RECOVERY_FORBIDDEN` if a pending, cancelled
    /// or burned-recovery candidate).
    pub assert_binding_id: Option<String>,
}

/// Legal capacity of a verified origin-certified subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Capacity {
    /// `ward` (State 1 / 2: guardian quorum required for every ward action).
    Ward,
    /// `autonomous` (no `guardian_policy`, or State 4 after authenticated emancipation).
    Autonomous,
}

impl Capacity {
    /// `"ward"` / `"autonomous"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Capacity::Ward => "ward",
            Capacity::Autonomous => "autonomous",
        }
    }
}

impl fmt::Display for Capacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `seallink-name-binding/1` `binding_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BindingMode {
    Initial,
    Recovery,
    Voluntary,
}

impl BindingMode {
    /// Parse the wire discriminator.
    pub fn parse(s: &str) -> Option<BindingMode> {
        match s {
            "initial" => Some(BindingMode::Initial),
            "recovery" => Some(BindingMode::Recovery),
            "voluntary" => Some(BindingMode::Voluntary),
            _ => None,
        }
    }
    /// Wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            BindingMode::Initial => "initial",
            BindingMode::Recovery => "recovery",
            BindingMode::Voluntary => "voluntary",
        }
    }
}

/// The effective (active, admitted) name binding of an origin.
#[derive(Clone, Debug, PartialEq)]
pub struct EffectiveBinding {
    /// The `seallink-name-binding/1` object.
    pub binding: Value,
    /// `id(binding)` (64 hex).
    pub binding_id: String,
    pub seq: u64,
    pub mode: BindingMode,
    pub name: String,
    pub registration: Outpoint,
    /// `binding.owner_policy` (the policy committed by the binding).
    pub binding_owner_policy: ScriptPolicy,
    /// Current effective owner policy (`effective_binding.owner_policy`): the binding policy,
    /// the emancipated subject policy in State 4, or the current writer-verified policy after
    /// autonomous key rotation.
    pub owner_policy: ScriptPolicy,
    /// Confirmed height at which this binding became admitted (anchor height, or the
    /// promotion / activation height).
    pub since_height: u64,
}

/// The latest effective guardian roster revision.
#[derive(Clone, Debug, PartialEq)]
pub struct RosterState {
    pub revision: u64,
    pub revision_size: u64,
    pub disposer_pk: Value,
    pub arbiter_pk: Value,
    pub challenger_pk: Value,
    /// `QuorumMap`.
    pub quorums: Value,
    /// `appointment_delay_blocks` (revision 1) / `effective_delay_blocks` (revision >= 2).
    pub delay_blocks: u64,
    /// Height from which this revision is effective (`h_origin` for revision 1,
    /// `h_roster + effective_delay_blocks` otherwise).
    pub effective_height: u64,
    /// The `seallink-guardian-roster/1` envelope (`None` for revision 1).
    pub record: Option<Value>,
}

/// Phase of one guardianship slot (SPEC-04 §3.4 slot state table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlotPhase {
    InitialVacant,
    Vacant,
    PendingDelay,
    Active,
    ContestedBurned,
    /// Durably closed (capacity transfer / subject end / journal closure).
    Closed,
    /// Walk inconclusive (unconfirmed transition, missing record): no authority.
    Unknown,
}

impl SlotPhase {
    /// Snake-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            SlotPhase::InitialVacant => "initial_vacant",
            SlotPhase::Vacant => "vacant",
            SlotPhase::PendingDelay => "pending_delay",
            SlotPhase::Active => "active",
            SlotPhase::ContestedBurned => "contested_burned",
            SlotPhase::Closed => "closed",
            SlotPhase::Unknown => "unknown",
        }
    }
}

/// The guardian occupying an active (or pending) slot.
#[derive(Clone, Debug, PartialEq)]
pub struct GuardianInfo {
    /// `guardian` `NamePin` (raw JSON).
    pub name_pin: Value,
    pub name: String,
    pub registration: Outpoint,
    pub owner_policy: ScriptPolicy,
    /// `term` (`GuardianTerm`).
    pub term: Value,
    /// The `seallink-guardian/1` envelope.
    pub record: Value,
    /// Confirmed height at which the slot became active (`h_init` / `h_act`).
    pub activated_height: u64,
}

/// One slot of the latest effective roster revision, traced to the evaluation height.
#[derive(Clone, Debug, PartialEq)]
pub struct SlotState {
    pub slot: u64,
    pub phase: SlotPhase,
    /// Current slot seal outpoint (if any).
    pub outpoint: Option<Outpoint>,
    /// Occupant of an `active` (or `pending_delay`) slot.
    pub guardian: Option<GuardianInfo>,
    /// Diagnostic for non-active phases.
    pub detail: String,
}

impl SlotState {
    /// `true` iff the slot is `active` with a known guardian.
    pub fn is_active(&self) -> bool {
        self.phase == SlotPhase::Active && self.guardian.is_some()
    }
}

/// Recovery-line outcome (`expect_recovery_outcome`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoveryOutcome {
    /// A `0x0c` recovery matured and its binding is active.
    Promoted,
    /// A pending `0x0c` recovery was cancelled by `0x10` and the prior binding restored.
    CancelledRestored,
}

impl RecoveryOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            RecoveryOutcome::Promoted => "promoted",
            RecoveryOutcome::CancelledRestored => "cancelled_restored",
        }
    }
}

/// Outcome of the latest `0x13` voluntary rebind attempt (`expect_rebind_outcome`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RebindOutcome {
    /// `B_2` activated (Step 3) and supersedes `B_1`.
    Promoted,
    /// Cancelled by `0x10` and `B_1` restored.
    CancelledRestored,
    /// `B_2` invariance conclusively violated at maturity: aborted back to `B_1`.
    AbortedB2Invalid,
    /// Intercepted by a `dual_party_delayed` `0x0c` recovery.
    InterceptedBy0x0c,
    /// Invalid presented preimage or failed precondition: deterministically rejected.
    Rejected,
}

impl RebindOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            RebindOutcome::Promoted => "promoted",
            RebindOutcome::CancelledRestored => "cancelled_restored",
            RebindOutcome::AbortedB2Invalid => "aborted_b2_invalid",
            RebindOutcome::InterceptedBy0x0c => "intercepted_by_0x0c",
            RebindOutcome::Rejected => "rejected",
        }
    }
}

/// Result of [`crate::verify_origin_and_status`]: a verified origin-certified subject in
/// State 1/2 (`Ward`) or State 4 (`Autonomous`). States 3 and end refuse
/// (`GUARDIAN_TRANSFER_PENDING`, `SUBJECT_ENDED`).
#[derive(Clone, Debug, PartialEq)]
pub struct OriginStatus {
    /// `id(origin/1)` (64 hex).
    pub origin_id: String,
    /// The verified `seallink-origin/1` envelope.
    pub origin: Value,
    /// `person` / `agent` / `organization`.
    pub origin_class: String,
    /// `origin.issuer` (`RoleIssuerPin`).
    pub issuer: Value,
    /// Confirmed `0x09` anchor height `h_origin`.
    pub origin_height: u64,
    /// Evaluation height (`at_height` or tip).
    pub eval_height: u64,
    /// `true` for live (tip) evaluation.
    pub live: bool,
    pub capacity: Capacity,
    /// Effective binding (`None` only with `historical_existence_only` and no binding).
    pub binding: Option<EffectiveBinding>,
    /// Latest effective roster revision (wards with `guardian_policy`).
    pub roster: Option<RosterState>,
    /// Slots of the latest effective revision, traced to the evaluation height.
    pub slots: Vec<SlotState>,
    /// Opened `majority_unix` (person wards with `majority_commitment`).
    pub majority_unix: Option<u64>,
    /// `recovery_seal` provably burned (no future recovery possible).
    pub recovery_burned: bool,
    pub recovery_outcome: Option<RecoveryOutcome>,
    pub rebind_outcome: Option<RebindOutcome>,
}

impl OriginStatus {
    /// `true` iff the subject is a ward.
    pub fn is_ward(&self) -> bool {
        self.capacity == Capacity::Ward
    }
    /// Effective binding name (`""` if none).
    pub fn active_name(&self) -> &str {
        self.binding.as_ref().map(|b| b.name.as_str()).unwrap_or("")
    }
    /// Slot state by number.
    pub fn slot(&self, slot: u64) -> Option<&SlotState> {
        self.slots.iter().find(|s| s.slot == slot)
    }
}
