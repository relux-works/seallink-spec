//! `verify_notary_act` (SPEC-05 §5, `SL-CONT-011`; RUNNERS.md §4.5 `notary_act`).

use crate::credential::{verify_tracked, TrackedOptions};
use crate::item::DenialCheck;
use crate::env::{check_object_chain, hex32_of, Budget, LogsConfig};
use crate::item::VerifiedItem;
use crate::record::{anchor_record, check_record_closure, check_revocable_seal, ACTION_NOTARY_ANCHOR, ACTION_NOTARY_WITHDRAW};
use crate::signer::{verify_signer, SignerCheck};
use sl_chain::{ChainView, FencedJournal};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult, Refusal};
use sl_merkle::smt::{denial_key, DenialKind};

/// Object type.
pub const NOTARY_TYPE: &str = "seallink-notary/1";

/// Inputs of [`verify_notary_act`].
#[derive(Clone, Debug, Default)]
pub struct NotaryRequest<'a> {
    pub notary: Option<&'a Value>,
    /// Signed-form `0x04` anchor (`eternal` / `revocable`).
    pub anchor_txid: Option<&'a str>,
    /// `log_tracked` placement.
    pub log_ctx: Option<&'a Value>,
    pub expected_log_id: Option<Hash32>,
    pub heartbeat_max_blocks: Option<u64>,
    /// Optional `seallink-contract/1` for a `contract-ruling` cross-check.
    pub contract_obj: Option<&'a Value>,
    /// Parent-grant child binding `{parent_grant_id, child_grant_id, ordinal}`.
    pub expected_child_binding: Option<&'a Value>,
    /// Required notary name (`parent.delegate.notary_name`).
    pub expected_notary_name: Option<&'a str>,
    /// Allowed notary `NamePin`s (`parent.delegate.notaries[]`).
    pub allowed_notaries: Option<&'a [Value]>,
    /// Optional `seallink-credential-withdrawal/1` for a `0x05` spend.
    pub withdrawal_doc: Option<&'a Value>,
    /// Additional `log_tracked` denial keys (the Gatekeeper `target:<target_id>|*` veto).
    pub extra_denials: Vec<DenialCheck<'a>>,
    /// Override of `allow_reinstatement`.
    pub allow_reinstatement: Option<bool>,
}

/// A verified notary act.
#[derive(Clone, Debug)]
pub struct VerifiedNotaryAct {
    /// `act_id = object_id(notary.payload)`.
    pub act_id: Hash32,
    pub act_kind: String,
    pub lifecycle: String,
    pub h_anchor: u64,
    pub log: Option<VerifiedItem>,
}

/// `act:<act_id>|*`.
pub fn act_denial_key(act_id: &Hash32) -> String {
    denial_key(DenialKind::Act, act_id)
}

/// `target:<target_sha256>|*`.
pub fn target_denial_key(target_id: &Hash32) -> String {
    denial_key(DenialKind::Target, target_id)
}

/// Canonical artifact target (`SL-CONT-013`, `SL-ARTF-002`): `target_sha256 ==
/// H_tag("seallink-artifact-id/1", JCS({"digest", "scheme"}))` (`WIRE_MEMBER`).
pub fn check_artifact_target(identity: Option<&Value>, target_sha256: Option<&str>) -> RResult<Hash32> {
    let id = identity.ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "artifact_identity missing"))?;
    let t = sl_merkle::artifact::artifact_target_id_of(id).map_err(|e| Refusal::new(codes::WIRE_MEMBER, format!("artifact_identity: {e}")))?;
    if target_sha256.and_then(sl_core::hex32) != Some(t) {
        return refuse(codes::WIRE_MEMBER, "target_sha256 != artifact_target_id(artifact_identity)");
    }
    Ok(t)
}

/// Act-kind invariants beyond the closed schema: `artifact-notarization` canonical target
/// (`WIRE_MEMBER`); `contract-ruling` with an optional `contract_obj`: `id(contract_obj) ==
/// details.contract_id` (`CONTRACT_ID_MISMATCH`) and every disclosed clause index
/// `< len(clause_commitments)` (`WIRE_INTEGER`).
// SPEC-GAP LOGS-G4
pub fn check_act_kind(p: &Value, contract_obj: Option<&Value>) -> RResult<()> {
    let details = p.get("details");
    match p.str_of("act_kind") {
        Some("artifact-notarization") => {
            check_artifact_target(details.and_then(|d| d.get("artifact_identity")), p.str_of("target_sha256"))?;
        }
        Some("contract-ruling") => {
            if let (Some(c), Some(d)) = (contract_obj, details) {
                let cid = sl_core::to_hex(&sl_core::object_id(c));
                if d.str_of("contract_id") != Some(cid.as_str()) {
                    return refuse(codes::CONTRACT_ID_MISMATCH, "id(contract_obj) != details.contract_id");
                }
                let n = c.arr_of("clause_commitments").len() as u64;
                if d.arr_of("disclosed_clause_indices").iter().filter_map(Value::as_u64).any(|i| i >= n) {
                    return refuse(codes::WIRE_INTEGER, "disclosed_clause_indices index >= len(contract_obj.clause_commitments)");
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// `true` iff a `NamePin` equals the notary pin's `(name, registration, owner_policy)`.
fn pin_eq(a: &Value, b: &Value) -> bool {
    let k = |v: &Value| (v.get("name").map(Value::to_jcs), v.get("registration").map(Value::to_jcs), v.get("owner_policy").map(Value::to_jcs));
    k(a) == k(b) && a.get("name").is_some()
}

/// `verify_notary_act(...)` in the SPEC-05 §5 item 3 order:
///
/// 1. wire pipeline (`WIRE_*`), `(network, genesis)` (`CHAIN_MISMATCH`), act-kind invariants;
/// 2. `eternal` / `revocable`: confirmed `0x04` anchor (`CRED_ANCHOR_MISSING`,
///    `CHAIN_DEPTH_INSUFFICIENT`); `log_tracked`: log closure, `log_ctx`, `0x14` inclusion,
///    head, heartbeat, `expected_log_id`, `act:<act_id>|*` (`LOG_ENTRY_REVOKED`);
/// 3. `link.notary` with writer-verified `owner_policy` at `h_anchor` (tip for `revocable`) and
///    `0x0b` at `h_anchor`;
/// 4. persisted closure, revocable `notary_seal` (`0x05` → `CRED_REVOKED_FOR_CAUSE`);
/// 5. parent-grant requirements: `expected_child_binding` (`child-within-parent` with exact
///    `(parent_grant_id, child_grant_id, ordinal)`), `allowed_notaries` `NamePin` membership,
///    `expected_notary_name` (`NOTARY_REQUIRED`).
pub fn verify_notary_act(view: &ChainView, cfg: &LogsConfig, req: &NotaryRequest<'_>, mut journal: Option<&mut FencedJournal>, budget: &mut Budget) -> RResult<VerifiedNotaryAct> {
    let env = req.notary.ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "notary act missing"))?;
    sl_wire::verify_wire_value(env, &cfg.wire_options().expect_type(NOTARY_TYPE)).map_err(Refusal::from)?;
    let p = env.get("payload").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "notary act without payload"))?;
    check_object_chain(view, cfg, env)?;
    check_act_kind(p, req.contract_obj)?;
    let act_id = sl_core::object_id(env);
    let ca = sl_core::content_addr(env);
    let lifecycle = p.str_of("lifecycle").unwrap_or_default().to_string();
    let notary = p.get("notary").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "notary pin missing"))?;
    let (h_anchor, log) = match lifecycle.as_str() {
        "log_tracked" => {
            let log_id = hex32_of(p, "log_id").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "log_id missing"))?;
            let topts = TrackedOptions { expected_log_id: req.expected_log_id, heartbeat_max_blocks: req.heartbeat_max_blocks, extra_denials: req.extra_denials.clone(), allow_reinstatement: req.allow_reinstatement };
            let v = verify_tracked(view, cfg, "notary", notary, &ca, &log_id, act_denial_key(&act_id), req.log_ctx, &topts, journal.as_deref_mut(), budget)?;
            (v.h_cp, Some(v))
        }
        _ => (anchor_record(view, cfg, req.anchor_txid, ACTION_NOTARY_ANCHOR, &ca)?.height, None),
    };
    let revocable = lifecycle == "revocable";
    let check = SignerCheck { pin: notary, env, role: "notary", at: if revocable { None } else { Some(h_anchor) }, compromise_height: h_anchor };
    verify_signer(view, cfg, &check, journal.as_deref_mut())?;
    check_record_closure(journal.as_deref(), &act_id)?;
    if revocable {
        let seal = p.get("notary_seal").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "revocable notary act without notary_seal"))?;
        check_revocable_seal(view, cfg, seal, ACTION_NOTARY_WITHDRAW, &act_id, req.withdrawal_doc, journal)?;
    }
    if let Some(b) = req.expected_child_binding {
        let d = p.get("details");
        let same = |k: &str| d.and_then(|d| d.get(k)).map(Value::to_jcs) == b.get(k).map(Value::to_jcs);
        if p.str_of("act_kind") != Some("child-within-parent") || !same("parent_grant_id") || !same("child_grant_id") || !same("ordinal") {
            return refuse(codes::NOTARY_REQUIRED, "notary act does not bind the expected (parent_grant_id, child_grant_id, ordinal)");
        }
    }
    if let Some(allowed) = req.allowed_notaries {
        if !allowed.iter().any(|a| pin_eq(a, notary)) {
            return refuse(codes::NOTARY_REQUIRED, "notary NamePin not in allowed_notaries");
        }
    }
    if let Some(n) = req.expected_notary_name {
        if notary.str_of("name") != Some(n) {
            return refuse(codes::NOTARY_REQUIRED, format!("notary {:?} != expected {n:?}", notary.str_of("name")));
        }
    }
    Ok(VerifiedNotaryAct { act_id, act_kind: p.str_of("act_kind").unwrap_or_default().to_string(), lifecycle, h_anchor, log })
}
