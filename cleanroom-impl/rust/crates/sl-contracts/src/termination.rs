//! Contract termination (SPEC-05 §2.3, `SL-CONT-005`, `SL-ARCH-006`): the script-derived
//! termination type and the signed `seallink-termination/1` evidence (`0x08`) with strict
//! `termination_branch` signer separation.

use crate::anchor::ACTION_TERMINATION;
use crate::contract::{check_chain_pin, Contract, TerminationType};
use crate::ctx::{Ctx, OriginBundles};
use crate::util::{jcs_eq, wire_check};
use crate::ward::{check_ward_binding, verify_ward_approvals, verify_ward_origin, WardEval};
use sl_chain::{confirmed_anchor, FencedJournal};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult};
use sl_origin::OriginStatus;

/// `seallink-termination/1`.
pub const TERMINATION_TYPE: &str = "seallink-termination/1";

/// Who authorized a verified termination statement.
#[derive(Clone, Debug, PartialEq)]
pub enum TerminationSigner {
    /// `termination_branch == "arbiter"` under `arbiter_signing_policy` / `moderator_key`.
    Arbiter,
    /// An autonomous party's `signing_policy` (`party_id`).
    Party(String),
    /// A ward party's guardian quorum (`party_id`, verified ward status).
    WardGuardians(String, Box<OriginStatus>),
}

/// A verified termination statement.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedTermination {
    /// `termination_branch` as signed.
    pub branch: String,
    /// The contract's script-derived termination type (`None` without a seal).
    pub script_type: Option<TerminationType>,
    pub signer: TerminationSigner,
    /// `typed_digest(seallink-termination/1)` (the `0x08` commitment).
    pub typed_digest: Hash32,
    /// The verified `0x08` evidence transaction, if presented.
    pub spend_txid: Option<String>,
}

/// `verify_termination(...)` (RUNNERS.md §4.4 `termination`).
///
/// Order:
/// 1. termination and contract wire pipeline (`WIRE_*`);
/// 2. termination and contract `(network, genesis)` pins (`CHAIN_MISMATCH`);
/// 3. `contract_id == id(contract)` (`CONTRACT_ID_MISMATCH`);
/// 4. signer separation by `termination_branch` (`WIRE_SIGNATURE` on any mismatch):
///    * `arbiter`: ordinary `signatures` whose policy equals `arbiter_signing_policy` or
///      `{"m":1,"pks":[moderation.moderator_key]}`; parties, guardian quorums and the on-chain
///      `seal.script_policy.keys.arbiter` are never accepted;
///    * otherwise: `signatures.policy` equal to an autonomous party's `signing_policy`, or
///      `guardian_context` + `guardian_approvals[]` of a listed ward party (`ward_origin_id ==
///      guardian_context.origin_id`), verified live through SL-ORIG-006 (`contract_assent`);
///      approvals for an origin that is no longer a ward refuse `GUARDIAN_QUORUM_UNMET`;
/// 5. `spend_txid` (when presented): confirmed, one well-formed `SLNK` `0x08` frame committing
///    `typed_digest(termination)` (`CHAIN_FRAME_INVALID`).
///
/// The seal spend alone terminates the contract; this verifies only the signed evidence.
pub fn verify_termination(ctx: &Ctx<'_>, contract: &Value, termination: &Value, spend_txid: Option<&str>, bundles: &OriginBundles<'_>, journal: Option<&mut FencedJournal>) -> RResult<VerifiedTermination> {
    let obj = wire_check(termination, ctx.wire, TERMINATION_TYPE, "termination")?;
    let c = Contract::verify(contract, ctx.wire)?;
    let p = obj.payload();
    check_chain_pin(p.str_of("network"), p.str_of("genesis"), ctx.chain(), "termination")?;
    c.check_chain(ctx.chain())?;
    if p.str_of("contract_id") != Some(c.id_hex().as_str()) {
        return refuse(codes::CONTRACT_ID_MISMATCH, "termination contract_id != id(contract)");
    }
    let branch = p.str_of("termination_branch").unwrap_or_default().to_string();
    // SPEC-GAP CONT-G8
    let signer = termination_signer(ctx, &c, termination, &branch, bundles, journal)?;
    let typed_digest = obj.signing_digest().unwrap_or([0; 32]);
    if let Some(txid) = spend_txid {
        // SPEC-GAP CONT-G9
        let a = confirmed_anchor(ctx.view, txid, codes::CHAIN_FRAME_INVALID)?;
        a.expect(&[ACTION_TERMINATION], &typed_digest)?;
    }
    Ok(VerifiedTermination { branch, script_type: c.termination_type(), signer, typed_digest, spend_txid: spend_txid.map(String::from) })
}

/// Step 4: strict `termination_branch` signer separation.
fn termination_signer(ctx: &Ctx<'_>, c: &Contract, t: &Value, branch: &str, bundles: &OriginBundles<'_>, journal: Option<&mut FencedJournal>) -> RResult<TerminationSigner> {
    let sig_policy = t.get("signatures").and_then(|s| s.get("policy"));
    if branch == TerminationType::Arbiter.as_str() {
        let Some(sp) = sig_policy else {
            return refuse(codes::WIRE_SIGNATURE, "termination_branch \"arbiter\" cannot be exercised through guardian_approvals[]");
        };
        let allowed = c.arbiter_policies();
        if allowed.is_empty() {
            return refuse(codes::WIRE_SIGNATURE, "termination_branch \"arbiter\" but the contract declares neither arbiter_signing_policy nor moderation");
        }
        if !allowed.iter().any(|a| jcs_eq(a, sp)) {
            return refuse(codes::WIRE_SIGNATURE, "arbiter termination not signed under arbiter_signing_policy / moderator_key");
        }
        return Ok(TerminationSigner::Arbiter);
    }
    if let Some(sp) = sig_policy {
        return match c.party_by_signing_policy(sp) {
            Some(party) => Ok(TerminationSigner::Party(party.party_id.clone())),
            None => refuse(codes::WIRE_SIGNATURE, "termination signatures.policy matches no autonomous party signing_policy"),
        };
    }
    // Ward guardian quorum on behalf of a listed ward party.
    let p = sl_core::payload_of(t);
    let oid = p.get("guardian_context").and_then(|g| g.str_of("origin_id")).unwrap_or_default();
    let Some(party) = c.ward_party(oid) else {
        return refuse(codes::WIRE_SIGNATURE, format!("guardian_context.origin_id {oid} is not a ward party of the contract"));
    };
    let mut journal = journal;
    let eval = WardEval::default();
    let status = verify_ward_origin(ctx, party, bundles, eval, journal.as_deref_mut())?;
    if !status.is_ward() {
        // SPEC-GAP CONT-G4
        return refuse(codes::GUARDIAN_QUORUM_UNMET, format!("guardian_approvals[] for non-ward origin {}", status.origin_id));
    }
    check_ward_binding(party, &status)?;
    verify_ward_approvals(ctx, &status, t, eval, journal)?;
    Ok(TerminationSigner::WardGuardians(party.party_id.clone(), Box::new(status)))
}
