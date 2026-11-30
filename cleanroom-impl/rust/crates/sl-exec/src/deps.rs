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

use crate::backing::BackingRequest;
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

/// Step 7b: history- and binding-based origin detection and ward handling for the root grant
/// (`sl_origin::origin_gate` + `sl_origin::verify_guardian_approvals`):
///
/// * not origin-certified: an ordinary envelope is autonomous; a guardian-quorum envelope has no
///   authoritative signer (`WIRE_SIGNATURE`);
/// * origin-certified via an unresolved `0x13` only, without a bundle: `ORIGIN_STATUS_INCOMPLETE`;
/// * otherwise the gate verifies the bundle and status (`ORIGIN_UNVERIFIED`,
///   `ORIGIN_BINDING_INVALID`, `ORIGIN_STATUS_INCOMPLETE`, `SUBJECT_ENDED`,
///   `GUARDIAN_TRANSFER_PENDING`, `GUARDIAN_TIME_BOUNDARY`); a ward then runs the SL-ORIG-006
///   approvals with the grant-derived event class and live `link.grant` continuity since the
///   root `recent_block` (`WARD_AUTONOMOUS_FORBIDDEN`, `ORIGIN_UNVERIFIED`,
///   `GUARDIAN_QUORUM_UNMET`, `GUARDIAN_INACTIVE`, `WIRE_SIGNATURE`, `CRED_ISSUER_CLOSED`).
#[allow(clippy::too_many_arguments)]
pub fn issuer_origin_status(view: &ChainView, opts: &ExecOptions, _exec: &ExecutorConfig, chain: &GrantChain, issuer: &RootIssuer, bundle: &Bundle, _action_event_class: Option<&str>, journal: &mut FencedJournal) -> RResult<IssuerStatus> {
    let root = chain.root();
    let ward_form_on_autonomous = || refuse(codes::WIRE_SIGNATURE, "guardian-quorum envelope on an autonomous issuer (no authoritative signer)");
    if !issuer.origin_certified() {
        if root.is_ward_form() {
            return ward_form_on_autonomous();
        }
        return Ok(IssuerStatus::Autonomous);
    }
    let ob = bundle.origin_bundle_for(issuer.origin_id()).filter(|b| !b.is_null());
    if ob.is_none() && issuer.resolved.origin_ids.is_empty() {
        return refuse(codes::ORIGIN_STATUS_INCOMPLETE, "unresolved 0x13 VOLUNTARY_REBIND without origin_bundle");
    }
    let ocfg = opts.origin_config();
    let st = match sl_origin::origin_gate(view, &ocfg, Some(&issuer.resolved), ob, &sl_origin::GateOptions::live(false), Some(journal))? {
        sl_origin::GateOutcome::NotOriginBound => {
            if root.is_ward_form() {
                return ward_form_on_autonomous();
            }
            return Ok(IssuerStatus::Autonomous);
        }
        sl_origin::GateOutcome::Origin(st) => *st,
    };
    if !st.is_ward() {
        if root.is_ward_form() {
            return ward_form_on_autonomous();
        }
        return Ok(IssuerStatus::Autonomous);
    }
    let aopts = sl_origin::ApprovalOptions { recent_block_height: issuer.recent_block_height, write_closures: true, ..Default::default() };
    sl_origin::verify_guardian_approvals(view, &ocfg, &st, &root.env, &aopts, Some(journal))?;
    Ok(IssuerStatus::Ward { origin_id: st.origin_id.clone(), ward_name: st.active_name().to_string(), revision: st.roster.as_ref().map(|r| r.revision).unwrap_or(0) })
}

/// The `sl-contracts` verification context of an executor.
fn contract_ctx<'a>(view: &'a ChainView, ocfg: &'a sl_origin::OriginConfig, wire: &'a sl_wire::WireOptions) -> sl_contracts::Ctx<'a> {
    sl_contracts::Ctx::new(view, ocfg, wire)
}

/// The runtime configuration check requested for this authorization, if any.
fn runtime_check<'a>(exec: &'a ExecutorConfig, req: &BackingRequest<'a>) -> Option<sl_contracts::RuntimeConfigCheck<'a>> {
    req.runtime_config.then(|| sl_contracts::RuntimeConfigCheck {
        runtime_config_sha256: exec.runtime_config_sha256.as_deref(),
        arguments_config_sha256: req.arguments.and_then(|a| a.str_of("config_sha256")),
    })
}

/// Step 8 (`sl_contracts::check_contract_binding`): contract requirement, presentation,
/// persisted closures, ids, chain pins, assents, seal presence / spend, machine clauses,
/// distinct parties, participant binding, window / calendar nesting and runtime configuration.
#[allow(clippy::too_many_arguments)]
pub fn verify_contract_binding(view: &ChainView, opts: &ExecOptions, exec: &ExecutorConfig, chain: &GrantChain, bundle: &Bundle, req: &BackingRequest<'_>, journal: &mut FencedJournal) -> RResult<()> {
    let ocfg = opts.origin_config();
    let wire = opts.wire();
    let ctx = contract_ctx(view, &ocfg, &wire);
    let bundles = sl_contracts::OriginBundles::from_inputs(bundle.get("origin_bundle"), bundle.get("origin_bundles_by_oid"), bundle.get("origin_bundles"));
    let grants: Vec<&Value> = chain.grants.iter().map(|g| &g.env).collect();
    let input = sl_contracts::ContractBindingInput {
        grants: &grants,
        requires_contract: Some(req.require_contract),
        presentation: sl_contracts::ContractPresentation {
            contract: bundle.contract(),
            framework_contract: bundle.framework_contract(),
            assents: bundle.get("contract_assents").map(|a| a.arr_of_self()).unwrap_or(&[]),
            disclosed_clauses: bundle.get("disclosed_clauses"),
            contract_anchor_txid: bundle.get("contract_anchor_txid").and_then(Value::as_str),
            assent_anchors: bundle.get("assent_anchors"),
        },
        now: req.now,
        runtime_config: runtime_check(exec, req),
        write_closures: true,
    };
    sl_contracts::check_contract_binding(&ctx, &bundles, &input, Some(journal)).map(|_| ())
}

trait ArrSelf {
    fn arr_of_self(&self) -> &[Value];
}
impl ArrSelf for Value {
    fn arr_of_self(&self) -> &[Value] {
        self.as_array().map(Vec::as_slice).unwrap_or(&[])
    }
}

/// Live contract re-verification of a bearer use (SPEC-06 §5 item 2): `contract_env` required
/// (`SESSION_INVALID`), contract wire / id / chain pin, live contract seal, contract height and
/// calendar window (`GRANT_WINDOW_CLOSED`), disclosed machine clauses and narrowing
/// (`CONTRACT_TERMS_MISMATCH`), runtime configuration (`CONTRACT_CONFIG_MISMATCH`), and the
/// framework contract when `framework_id` is present.
pub fn verify_contract_live(view: &ChainView, opts: &ExecOptions, exec: &ExecutorConfig, chain: &GrantChain, bundle: &Bundle, req: &BackingRequest<'_>, journal: &mut FencedJournal) -> RResult<()> {
    let Some(cid) = chain.grants.iter().find_map(|g| g.contract_id()) else { return Ok(()) };
    let ocfg = opts.origin_config();
    let wire = opts.wire();
    let ctx = contract_ctx(view, &ocfg, &wire);
    let tip = view.tip_height.unwrap_or(0);
    let Some(cv) = bundle.contract().filter(|v| v.is_object()) else {
        return refuse(codes::SESSION_INVALID, "contract-bound backing grant requires contract_env");
    };
    let window_ok = |c: &sl_contracts::Contract, what: &str| -> RResult<()> {
        let w = &c.window;
        if tip < w.not_before_height || w.not_after_height.is_some_and(|na| tip >= na) {
            return refuse(codes::GRANT_WINDOW_CLOSED, format!("tip {tip} outside the {what} height window"));
        }
        if w.not_after_unix.is_some_and(|u| req.now >= u) {
            return refuse(codes::GRANT_WINDOW_CLOSED, format!("{what} calendar window closed"));
        }
        Ok(())
    };
    let c = sl_contracts::Contract::verify(cv, &wire)?;
    if c.id_hex() != cid {
        return refuse(codes::CONTRACT_ID_MISMATCH, "id(contract_env) != grant.contract_id");
    }
    c.check_chain(&opts.chain)?;
    sl_contracts::check_contract_seal(&ctx, &c, Some(journal), true, req.now)?;
    window_ok(&c, "contract")?;
    let mcs = sl_contracts::verify_machine_clauses(&c, bundle.get("disclosed_clauses"))?;
    for g in chain.grants.iter().filter(|g| g.contract_id().is_some()) {
        sl_contracts::check_machine_terms(&c, &mcs, g.payload())?;
    }
    if let Some(rc) = runtime_check(exec, req) {
        sl_contracts::check_runtime_config(&c, &rc)?;
    }
    if let Some(fid) = c.framework_id() {
        let Some(fv) = bundle.framework_contract().filter(|v| v.is_object()) else {
            return refuse(codes::CONTRACT_NOT_PRESENTED, "contract names framework_id but framework_contract_env is absent");
        };
        let f = sl_contracts::Contract::verify(fv, &wire)?;
        if f.id_hex() != fid {
            return refuse(codes::CONTRACT_ID_MISMATCH, "id(framework_contract_env) != contract.framework_id");
        }
        sl_contracts::check_contract_seal(&ctx, &f, Some(journal), true, req.now)?;
        window_ok(&f, "framework")?;
    }
    Ok(())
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
