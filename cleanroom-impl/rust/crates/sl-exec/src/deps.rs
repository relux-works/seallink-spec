//! Integration points with the crates to the left of `sl-exec` in the DAG that own the
//! sub-verifications SPEC-06 §4 delegates to them:
//!
//! | Step | Owner | Function here |
//! | --- | --- | --- |
//! | 7b origin / guardianship (`SL-ORIG-003`, `SL-ORIG-006`) | `sl-origin` | [`issuer_origin_status`] |
//! | 8 contract / framework (`SPEC-05 §2`) | `sl-contracts` | [`verify_contract_binding`] |
//! | 9 `required_act` notary act (`SPEC-05 §5`) | `sl-logs` | [`verify_child_notary_act`] |
//! | 9 `member_class` membership (`MemberEntryProof`) | `sl-identity` | [`verify_member_class`] |
//! | 11a named recipient `sets.auth` (`AuthEntryProof`) | `sl-identity` | [`verify_recipient_auth_entry`] |

use crate::bundle::Bundle;
use crate::chain::GrantChain;
use crate::config::{ExecOptions, ExecutorConfig};
use crate::delegation::RowBinding;
use crate::grant::Grant;
use crate::issuer::RootIssuer;
use sl_chain::{ChainView, ResolvedName};
use sl_core::{codes, Value};
use sl_journal::{refuse, FencedJournal, RResult};

/// Code returned while an owning crate's API is not yet integrated (never a registered code,
/// so the harness reports it as a failure rather than a silent pass).
pub const PENDING: &str = "EXEC_DEPENDENCY_PENDING";

/// Result of Step 7b for the root issuer.
#[derive(Clone, Debug, PartialEq)]
pub enum IssuerStatus {
    /// Not origin-certified, or origin-certified and autonomous (State 4).
    Autonomous,
    /// A ward acting via a verified guardian quorum.
    Ward {
        origin_id: String,
        ward_name: String,
        /// Latest effective roster revision.
        revision: u64,
    },
}

impl IssuerStatus {
    /// `true` for a ward.
    pub fn is_ward(&self) -> bool {
        matches!(self, IssuerStatus::Ward { .. })
    }
}

/// Step 7b: history- and binding-based origin detection and ward handling for the root grant.
#[allow(clippy::too_many_arguments)]
pub fn issuer_origin_status(_view: &ChainView, _opts: &ExecOptions, _exec: &ExecutorConfig, chain: &GrantChain, issuer: &RootIssuer, bundle: &Bundle, _action_event_class: Option<&str>, _journal: &mut FencedJournal) -> RResult<IssuerStatus> {
    let root = chain.root();
    if !issuer.origin_certified() {
        if root.is_ward_form() {
            return refuse(codes::WIRE_SIGNATURE, "guardian-quorum envelope on a non-origin-certified (autonomous) issuer");
        }
        return Ok(IssuerStatus::Autonomous);
    }
    let ob = bundle.origin_bundle_for(issuer.origin_id());
    if ob.is_none() {
        if issuer.resolved.origin_ids.is_empty() {
            return refuse(codes::ORIGIN_STATUS_INCOMPLETE, "unresolved 0x13 VOLUNTARY_REBIND without origin_bundle");
        }
        return refuse(codes::ORIGIN_UNVERIFIED, "origin-certified issuer without origin_bundle");
    }
    refuse(PENDING, "sl-origin integration pending (origin_bundle verification)")
}

/// Step 8 for a contract-bound grant (`contract_id` present).
#[allow(clippy::too_many_arguments)]
pub fn verify_contract_binding(_view: &ChainView, _opts: &ExecOptions, _exec: &ExecutorConfig, _chain: &GrantChain, _bundle: &Bundle, _now: u64, _journal: &mut FencedJournal) -> RResult<()> {
    refuse(PENDING, "sl-contracts integration pending")
}

/// Step 9 `notary_mode = "required_act"`: a verified `child-within-parent` notary act.
pub fn verify_child_notary_act(_view: &ChainView, _opts: &ExecOptions, _root: &Grant, _child: &Grant, _row: &RowBinding, bundle: &Bundle, _journal: &mut FencedJournal) -> RResult<()> {
    if !bundle.get("notary_act").is_some_and(Value::is_object) {
        return refuse(codes::NOTARY_REQUIRED, "required_act delegation without a notary_act object");
    }
    refuse(PENDING, "sl-logs integration pending (verify_notary_act)")
}

/// Step 9 `recipient_rule.mode = "member_class"`: live membership of the child recipient.
pub fn verify_member_class(_view: &ChainView, _opts: &ExecOptions, _child: &Grant, _row: &RowBinding, _bundle: &Bundle, _journal: &mut FencedJournal) -> RResult<()> {
    refuse(PENDING, "sl-identity integration pending (verify_member_entry_proof)")
}

/// Step 11a: verify `recipient_manifest` + `recipient_auth_proof` against the recipient's
/// confirmed `manifest.sets.auth`; returns the enrolled `seallink-auth-entry/1`.
pub fn verify_recipient_auth_entry(_view: &ChainView, _opts: &ExecOptions, _recipient: &ResolvedName, _bundle: &Bundle, _journal: &mut FencedJournal) -> RResult<Value> {
    refuse(PENDING, "sl-identity integration pending (verify_set_entry auth)")
}
