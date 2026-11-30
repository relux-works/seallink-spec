//! SPEC-06 §4 Step 8 — contract and framework checks of a contract-bound invocation
//! (SPEC-05 §2.1–§2.4, `SL-CONT-002..006`). Called by `sl-exec` after Step 7.

use crate::anchor::{contract_anchor, AssentClock};
use crate::clauses::{check_machine_terms, verify_machine_clauses, MachineClause};
use crate::contract::{Contract, Party, Window};
use crate::coverage::{verify_contract_assents_for, AssentAnchors, CoverageOptions};
use crate::ctx::{Ctx, OriginBundles};
use crate::assent::VerifiedAssent;
use crate::util::jcs_eq;
use sl_chain::{evaluate_parsed_seal, FencedJournal, Outpoint, Seal, SealState};
use sl_core::{codes, Value};
use sl_journal::{refuse, ClosureSubject, IdKind, RResult, Refusal};

/// The presentation bundle members Step 8 consumes.
#[derive(Clone, Copy, Debug, Default)]
pub struct ContractPresentation<'a> {
    /// `bundle.contract`.
    pub contract: Option<&'a Value>,
    /// `bundle.framework_contract` (required iff `contract.framework_id`).
    pub framework_contract: Option<&'a Value>,
    /// `bundle.contract_assents[]` (one per party of the bound contract).
    pub assents: &'a [Value],
    /// `bundle.disclosed_clauses` (`{"<index>": {"salt_hex", "clause"}}`).
    pub disclosed_clauses: Option<&'a Value>,
    /// `bundle.contract_anchor_txid` (confirmed `0x07`): assents are then evaluated at `h_anchor`
    /// with freshness at its confirmed `block_time`; absent: live at the decision clock.
    pub contract_anchor_txid: Option<&'a str>,
    /// Optional per-party on-chain assent anchors (anchored contracts with ward parties).
    pub assent_anchors: Option<&'a Value>,
}

/// Runtime configuration check (SPEC-05 §2.4, `PROFILE-agent-v1` §6): requested by the executor
/// when it is about to launch a configured agent (e.g. `agent/session` `op = "start"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeConfigCheck<'a> {
    /// Hash of the runtime profile / skills / tools the executor is about to launch (`None` =
    /// it cannot reproduce one).
    pub runtime_config_sha256: Option<&'a str>,
    /// `invocation.arguments.config_sha256`, when the action carries it.
    pub arguments_config_sha256: Option<&'a str>,
}

/// Inputs of [`check_contract_binding`].
#[derive(Clone, Copy, Debug)]
pub struct ContractBindingInput<'a> {
    /// The verified delegation chain, root first (each a `seallink-grant/1` envelope). Every
    /// grant carrying `contract_id` is checked; the leaf's capabilities decide
    /// `GRANT_CONTRACT_REQUIRED`.
    pub grants: &'a [&'a Value],
    /// Override of "the invoked action requires a contract" (`None`: any leaf capability whose
    /// `registry/actions.json` entry has `requires_contract = true`).
    pub requires_contract: Option<bool>,
    pub presentation: ContractPresentation<'a>,
    /// Decision clock `now` (calendar cutoffs `not_after_unix`).
    pub now: u64,
    /// Runtime `config_sha256` check, when the executor launches a configured agent.
    pub runtime_config: Option<RuntimeConfigCheck<'a>>,
    /// Write durable `contract` closures on an observed contract / framework seal spend.
    pub write_closures: bool,
}

/// Result of a passed Step 8.
#[derive(Clone, Debug)]
pub struct ContractBinding {
    pub contract: Contract,
    pub framework: Option<Contract>,
    pub assents: Vec<VerifiedAssent>,
    pub machine_clauses: Vec<MachineClause>,
}

/// `true` iff any capability's action is registered with `requires_contract = true`.
pub fn action_requires_contract(grant_payload: &Value) -> bool {
    grant_payload.arr_of("capabilities").iter().filter_map(|c| c.str_of("action")).any(|a| sl_core::registry().action(a).and_then(|e| e.bool_of("requires_contract")) == Some(true))
}

/// SPEC-06 §4 Step 8, in strict order:
///
/// 1. the action requires a contract and no grant binds `contract_id` -> `GRANT_CONTRACT_REQUIRED`
///    (no `contract_id` anywhere: `Ok(None)`);
/// 2. presentation of the contract and of its named framework -> `CONTRACT_NOT_PRESENTED`;
///    wire pipeline of both (`WIRE_*`); persisted `contract` / `framework` closures keyed by
///    `grant.contract_id` (before the contract) and `contract.framework_id` (before the
///    framework) -> `SEAL_SPENT` (as in Step 6d);
/// 3. `id(contract) == grant.contract_id`, `id(framework) == contract.framework_id` ->
///    `CONTRACT_ID_MISMATCH`; `(network, genesis)` pins -> `CHAIN_MISMATCH`;
/// 5. party assents (`verify_contract_assents`, evaluated at a presented `0x07` anchor
///    (`CHAIN_FRAME_INVALID` if malformed or without confirmed `block_time`) or live) ->
///    `CONTRACT_ASSENT_INVALID` (and the ward / origin codes);
/// 6. seal presence and `ContractSealScriptPolicy` match of contract, then framework ->
///    `CONTRACT_SEAL_MISSING` (inconclusive read `SEAL_UNAVAILABLE`);
/// 7. seal spend of contract, then framework -> durable `contract` closure + `SEAL_SPENT`;
///    unconfirmed / shallow -> `SEAL_UNAVAILABLE`;
/// 8. framework nesting depth 1, disclosed machine clauses, machine-term narrowing, distinct
///    party identities, grant participant binding, window nesting (grant in contract in
///    framework) -> `CONTRACT_TERMS_MISMATCH` (`CONTRACT_CONFIG_MISMATCH` for a machine-clause
///    `config_sha256`); calendar cutoffs `now >= not_after_unix` -> `GRANT_WINDOW_CLOSED`;
/// 9. runtime `config_sha256` (when requested) -> `CONTRACT_CONFIG_MISMATCH`.
pub fn check_contract_binding(ctx: &Ctx<'_>, bundles: &OriginBundles<'_>, input: &ContractBindingInput<'_>, journal: Option<&mut FencedJournal>) -> RResult<Option<ContractBinding>> {
    let mut journal = journal;
    // 1.
    let bound: Vec<&Value> = input.grants.iter().map(|g| sl_core::payload_of(g)).filter(|p| p.has("contract_id")).collect();
    let leaf = input.grants.last().map(|g| sl_core::payload_of(g));
    let requires = input.requires_contract.unwrap_or_else(|| leaf.is_some_and(action_requires_contract));
    if bound.is_empty() {
        if requires {
            return refuse(codes::GRANT_CONTRACT_REQUIRED, "action requires a contract but no grant binds contract_id");
        }
        return Ok(None);
    }
    let cid = bound[0].str_of("contract_id").unwrap_or_default();
    if let Some(g) = bound.iter().find(|g| g.str_of("contract_id") != Some(cid)) {
        return refuse(codes::CONTRACT_ID_MISMATCH, format!("grants bind different contract_ids ({cid} vs {:?})", g.str_of("contract_id")));
    }
    let p = &input.presentation;
    // 4 (hoisted, SPEC-06 §4 Step 6d): persisted closures keyed by ids known before presentation.
    // SPEC-GAP CONT-G15
    let closed = |what: &str, id: &str| -> RResult<()> {
        if let Some(j) = journal.as_deref() {
            if j.state().id_closure(IdKind::Contract, id).is_some() || j.state().any_id_closure(id).is_some() {
                return refuse(codes::SEAL_SPENT, format!("{what} {id} closed in journal"));
            }
        }
        Ok(())
    };
    closed("contract", cid)?;
    // 2.
    let cv = p.contract.filter(|v| !v.is_null()).ok_or_else(|| Refusal::new(codes::CONTRACT_NOT_PRESENTED, "contract-bound grant without bundle.contract"))?;
    let c = Contract::verify(cv, ctx.wire)?;
    if let Some(fid) = c.framework_id() {
        closed("framework", fid)?;
    }
    let fw = match c.framework_id() {
        None => None,
        Some(_) => {
            let fv = p.framework_contract.filter(|v| !v.is_null()).ok_or_else(|| Refusal::new(codes::CONTRACT_NOT_PRESENTED, "contract names framework_id but bundle.framework_contract is absent"))?;
            Some(Contract::verify(fv, ctx.wire).map_err(|r| r.context("framework_contract"))?)
        }
    };
    // 3.
    if c.id_hex() != cid {
        return refuse(codes::CONTRACT_ID_MISMATCH, "id(contract) != grant.contract_id");
    }
    if let (Some(f), Some(fid)) = (&fw, c.framework_id()) {
        if f.id_hex() != fid {
            return refuse(codes::CONTRACT_ID_MISMATCH, "id(framework_contract) != contract.framework_id");
        }
    }
    // SPEC-GAP CONT-G14
    c.check_chain(ctx.chain())?;
    if let Some(f) = &fw {
        f.check_chain(ctx.chain()).map_err(|r| r.context("framework_contract"))?;
    }
    // 5.
    let mut copts = CoverageOptions { assent_anchors: AssentAnchors::from_value(p.assent_anchors, p.assents), ..Default::default() };
    if let Some(txid) = p.contract_anchor_txid {
        let a = contract_anchor(ctx.view, txid, &c.id)?;
        let clock = AssentClock::of_anchor(ctx.view, &a)?;
        copts.anchor_height = clock.anchor_height;
        copts.anchor_time = Some(clock.time);
        copts.contract_anchor_txid = Some(txid);
    } else {
        // SPEC-GAP CONT-G1
        copts.anchor_time = Some(input.now);
    }
    let assents = verify_contract_assents_for(ctx, &c, p.assents, bundles, &copts, journal.as_deref_mut())?;
    // 6.
    let mut seals = Vec::new();
    for (what, k) in std::iter::once(("contract", &c)).chain(fw.iter().map(|f| ("framework", f))) {
        seals.push((what, k, contract_seal_presence(ctx, k).map_err(|r| r.context(what))?));
    }
    // 7.
    for (what, k, seal) in &seals {
        contract_seal_spend(ctx, k, seal, journal.as_deref_mut(), input.write_closures, input.now).map_err(|r| r.context(*what))?;
    }
    // 8.
    if let Some(f) = &fw {
        if f.framework_id().is_some() {
            return refuse(codes::CONTRACT_TERMS_MISMATCH, "framework contract names another framework (nesting depth > 1)");
        }
    }
    let machine_clauses = verify_machine_clauses(&c, p.disclosed_clauses)?;
    for g in &bound {
        check_machine_terms(&c, &machine_clauses, g)?;
    }
    c.check_distinct_parties()?;
    if let Some(root) = input.grants.first().map(|g| sl_core::payload_of(g)).filter(|r| r.has("contract_id") && r.has("issuer")) {
        check_participants(&c, root)?;
    }
    if let Some(f) = &fw {
        if !c.window.nests_in(&f.window) {
            return refuse(codes::CONTRACT_TERMS_MISMATCH, "contract window does not nest inside the framework window");
        }
    }
    for g in &bound {
        if !Window::from_value(g).nests_in(&c.window) {
            return refuse(codes::CONTRACT_TERMS_MISMATCH, "grant window does not nest inside the contract window");
        }
    }
    for (what, k) in std::iter::once(("contract", &c)).chain(fw.iter().map(|f| ("framework", f))) {
        if let Some(u) = k.window.not_after_unix {
            if input.now >= u {
                return refuse(codes::GRANT_WINDOW_CLOSED, format!("{what} window closed: now {} >= not_after_unix {u}", input.now));
            }
        }
    }
    // 9.
    if let Some(rc) = &input.runtime_config {
        check_runtime_config(&c, rc)?;
    }
    Ok(Some(ContractBinding { contract: c, framework: fw, assents, machine_clauses }))
}

/// Step 6: the contract names a seal whose creating transaction is confirmed with an existing
/// output matching the compiled `ContractSealScriptPolicy` (`CONTRACT_SEAL_MISSING` on conclusive
/// absence / mismatch; unknown or unconfirmed creation transaction `SEAL_UNAVAILABLE`).
pub fn contract_seal_presence(ctx: &Ctx<'_>, c: &Contract) -> RResult<Seal> {
    let missing = |d: &str| Refusal::new(codes::CONTRACT_SEAL_MISSING, d.to_string());
    let sv = c.seal().ok_or_else(|| missing("contract names no seal"))?;
    let seal = Seal::from_value(sv).map_err(|r| Refusal::new(codes::CONTRACT_SEAL_MISSING, r.detail))?;
    if c.termination_type().is_none() {
        return Err(missing("seal.script_policy is not a ContractSealScriptPolicy template"));
    }
    // SPEC-GAP CONT-G12
    let tx = ctx.view.tx(&seal.outpoint.txid).ok_or_else(|| Refusal::new(codes::SEAL_UNAVAILABLE, "contract seal creation transaction unknown"))?;
    if !ctx.view.is_confirmed(tx) {
        return refuse(codes::SEAL_UNAVAILABLE, "contract seal creation transaction not confirmed on the active chain");
    }
    let out = tx.outputs.get(&seal.outpoint.vout).ok_or_else(|| missing("contract seal output does not exist"))?;
    let spk = out.script_pubkey.bytes().ok_or_else(|| Refusal::new(codes::SEAL_UNAVAILABLE, "contract seal output script unreadable"))?;
    if seal.policy.check_matches_script_pubkey(spk).is_err() {
        return Err(missing("contract seal output does not match the compiled seal.script_policy"));
    }
    Ok(seal)
}

/// Step 7 for one contract (or framework) seal: unspent at `>= operator_min_depth`; an observed
/// spend (mempool or block, or absent from the UTXO set) durably records
/// `closure(contract, id(contract), SEAL_SPENT)` when `write_closures`, then refuses `SEAL_SPENT`;
/// unconfirmed / shallow -> `SEAL_UNAVAILABLE`.
pub fn contract_seal_spend(ctx: &Ctx<'_>, c: &Contract, seal: &Seal, journal: Option<&mut FencedJournal>, write_closures: bool, now: u64) -> RResult<()> {
    match evaluate_parsed_seal(ctx.view, ctx.chain(), seal, 1) {
        SealState::Unspent { .. } => Ok(()),
        SealState::Revoked(sp) => {
            if let (Some(j), true) = (journal, write_closures) {
                j.record_closure(ClosureSubject::Id { kind: Some(IdKind::Contract), id: c.id_hex() }, codes::SEAL_SPENT, ctx.view.now.unwrap_or(now), ctx.view.tip_height, sp.spend_txid.as_deref())?;
            }
            refuse(codes::SEAL_SPENT, format!("contract seal spent by {:?}", sp.spend_txid))
        }
        SealState::Unavailable(r) => Err(r),
    }
}

/// Live contract seal check (presence then spend) for one contract, e.g. bearer sessions
/// (SPEC-06 §5): [`contract_seal_presence`] + [`contract_seal_spend`].
pub fn check_contract_seal(ctx: &Ctx<'_>, c: &Contract, journal: Option<&mut FencedJournal>, write_closures: bool, now: u64) -> RResult<()> {
    let seal = contract_seal_presence(ctx, c)?;
    contract_seal_spend(ctx, c, &seal, journal, write_closures, now)
}

/// Grant participant binding (SPEC-05 §2.1 item 1): the root grant's issuer and recipient
/// correspond to two distinct listed parties (`CONTRACT_TERMS_MISMATCH`).
pub fn check_participants(c: &Contract, root: &Value) -> RResult<()> {
    let issuer = issuer_party(c, root).ok_or_else(|| Refusal::new(codes::CONTRACT_TERMS_MISMATCH, "grant issuer is not a contract party"))?;
    let recipient = root.get("recipient").and_then(|r| recipient_party(c, r)).ok_or_else(|| Refusal::new(codes::CONTRACT_TERMS_MISMATCH, "grant recipient is not a contract party"))?;
    if issuer.index == recipient.index {
        return refuse(codes::CONTRACT_TERMS_MISMATCH, format!("grant issuer and recipient are the same party {}", issuer.party_id));
    }
    Ok(())
}

/// The party a root grant's issuer corresponds to: a `name_pin` party by exact
/// `(name, registration, owner_policy)`; a key-only party by `signing_policy == issuer.role_policy`.
// SPEC-GAP CONT-G13
pub fn issuer_party<'c>(c: &'c Contract, grant_payload: &Value) -> Option<&'c Party> {
    let iss = grant_payload.get("issuer")?;
    let (name, reg, op) = (iss.str_of("name")?, iss.get("registration")?, iss.get("owner_policy")?);
    let ward_oid = grant_payload.get("guardian_context").and_then(|g| g.str_of("origin_id"));
    c.parties.iter().find(|p| match (&p.name_pin, ward_oid) {
        (Some(pin), Some(oid)) => p.ward_origin_id() == Some(oid) && pin.matches(name, reg, op),
        (Some(pin), None) => !p.is_ward() && pin.matches(name, reg, op),
        (None, None) => match (p.signing_policy(), iss.get("role_policy")) {
            (Some(sp), Some(rp)) => jcs_eq(sp, rp),
            _ => false,
        },
        (None, Some(_)) => false,
    })
}

/// The party a grant recipient corresponds to: `mode = "name"` by exact `NamePin`; `key` /
/// `group` by exact BIP-340 `signing_policy` (`{"m":1,"pks":[key]}` / the group policy).
pub fn recipient_party<'c>(c: &'c Contract, recipient: &Value) -> Option<&'c Party> {
    match recipient.str_of("mode")? {
        "name" => {
            let (name, reg, op) = (recipient.str_of("name")?, recipient.get("registration")?, recipient.get("owner_policy")?);
            c.parties.iter().find(|p| p.name_pin.as_ref().is_some_and(|pin| pin.matches(name, reg, op)))
        }
        "key" => {
            if recipient.has("alg") {
                return None;
            }
            let want = sl_chain::single_key_policy(recipient.str_of("key")?);
            c.party_by_signing_policy(&want)
        }
        "group" => {
            let pol = recipient.get("policy")?;
            if pol.has("alg") {
                return None;
            }
            c.party_by_signing_policy(pol)
        }
        _ => None,
    }
}

/// SPEC-05 §2.4 / `PROFILE-agent-v1` §6: the contract carries `config_sha256` and it equals the
/// runtime hash and `arguments.config_sha256` (`CONTRACT_CONFIG_MISMATCH`).
pub fn check_runtime_config(c: &Contract, rc: &RuntimeConfigCheck<'_>) -> RResult<()> {
    let Some(cfg) = c.config_sha256() else {
        return refuse(codes::CONTRACT_CONFIG_MISMATCH, "contract carries no config_sha256");
    };
    if rc.runtime_config_sha256 != Some(cfg) {
        return refuse(codes::CONTRACT_CONFIG_MISMATCH, format!("runtime config {:?} != contract.config_sha256", rc.runtime_config_sha256));
    }
    if let Some(a) = rc.arguments_config_sha256 {
        if a != cfg {
            return refuse(codes::CONTRACT_CONFIG_MISMATCH, "arguments.config_sha256 != contract.config_sha256");
        }
    }
    Ok(())
}

/// The seal outpoint of a contract (for closure bookkeeping by callers).
pub fn contract_seal_outpoint(c: &Contract) -> Option<Outpoint> {
    c.seal().and_then(Outpoint::from_value)
}
