//! Moderator violation verdicts `seallink-verdict/1` (SPEC-05 §3, `SL-CONT-007`).

use crate::anchor::ACTION_VERDICT;
use crate::contract::{check_chain_pin, Contract};
use crate::ctx::Ctx;
use crate::util::{jcs_eq, wire_check};
use sl_chain::confirmed_anchor;
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult, Refusal};

/// `seallink-verdict/1`.
pub const VERDICT_TYPE: &str = "seallink-verdict/1";

/// A verified verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedVerdict {
    /// `id(verdict)`.
    pub verdict_id: Hash32,
    pub ordinal: u64,
    /// `typed_digest(seallink-verdict/1)` (the `0x03` commitment).
    pub typed_digest: Hash32,
}

/// `verify_verdict(...)` (RUNNERS.md §4.4 `verdict`).
///
/// Order (for the verdict, then for a presented `prev_verdict` with the same contract checks):
/// 1. verdict and contract wire pipeline (`WIRE_*`);
/// 2. verdict and contract `(network, genesis)` pins (`CHAIN_MISMATCH`);
/// 3. `contract_id == id(contract)` (`CONTRACT_ID_MISMATCH`);
/// 4. the contract declares `moderation` and `rules_sha256 == moderation.rules_sha256`
///    (`CONTRACT_TERMS_MISMATCH`);
/// 5. `signatures.policy == {"m":1,"pks":[moderation.moderator_key]}` (`WIRE_SIGNATURE`);
/// 6. chain link to a presented `prev_verdict`: `prev_verdict_id == id(prev)`,
///    `ordinal == prev.ordinal + 1`; a presented `prev_verdict` for `ordinal == 1` is a broken
///    chain (`CONTRACT_TERMS_MISMATCH`);
/// 7. `anchor_txid` (when presented): confirmed, one well-formed `SLNK` `0x03` frame
///    committing `typed_digest(verdict)` (`CHAIN_FRAME_INVALID`).
pub fn verify_verdict(ctx: &Ctx<'_>, contract: &Value, verdict: &Value, prev_verdict: Option<&Value>, anchor_txid: Option<&str>) -> RResult<VerifiedVerdict> {
    let c = Contract::verify(contract, ctx.wire)?;
    let v = verify_one(ctx, &c, verdict, "verdict")?;
    // SPEC-GAP CONT-G10
    if let Some(pv) = prev_verdict {
        let prev = verify_one(ctx, &c, pv, "prev_verdict")?;
        let p = sl_core::payload_of(verdict);
        if v.ordinal < 2 {
            return refuse(codes::CONTRACT_TERMS_MISMATCH, "prev_verdict presented for an ordinal-1 verdict");
        }
        if p.str_of("prev_verdict_id") != Some(sl_core::to_hex(&prev.verdict_id).as_str()) {
            return refuse(codes::CONTRACT_TERMS_MISMATCH, "verdict prev_verdict_id != id(prev_verdict)");
        }
        if v.ordinal != prev.ordinal + 1 {
            return refuse(codes::CONTRACT_TERMS_MISMATCH, format!("verdict ordinal {} != prev ordinal {} + 1", v.ordinal, prev.ordinal));
        }
    }
    if let Some(txid) = anchor_txid {
        let a = confirmed_anchor(ctx.view, txid, codes::CHAIN_FRAME_INVALID)?;
        a.expect(&[ACTION_VERDICT], &v.typed_digest)?;
    }
    Ok(v)
}

fn verify_one(ctx: &Ctx<'_>, c: &Contract, verdict: &Value, what: &str) -> RResult<VerifiedVerdict> {
    let obj = wire_check(verdict, ctx.wire, VERDICT_TYPE, what)?;
    let p = obj.payload();
    check_chain_pin(p.str_of("network"), p.str_of("genesis"), ctx.chain(), what)?;
    c.check_chain(ctx.chain())?;
    if p.str_of("contract_id") != Some(c.id_hex().as_str()) {
        return refuse(codes::CONTRACT_ID_MISMATCH, format!("{what} contract_id != id(contract)"));
    }
    let m = c.moderation().ok_or_else(|| Refusal::new(codes::CONTRACT_TERMS_MISMATCH, "contract declares no moderation"))?;
    if p.str_of("rules_sha256") != m.str_of("rules_sha256") {
        return refuse(codes::CONTRACT_TERMS_MISMATCH, format!("{what} rules_sha256 != contract.moderation.rules_sha256"));
    }
    let key = m.str_of("moderator_key").unwrap_or_default();
    let expected = sl_chain::single_key_policy(key);
    if !verdict.get("signatures").and_then(|s| s.get("policy")).is_some_and(|sp| jcs_eq(sp, &expected)) {
        return refuse(codes::WIRE_SIGNATURE, format!("{what} not signed under contract.moderation.moderator_key"));
    }
    Ok(VerifiedVerdict { verdict_id: obj.object_id(), ordinal: p.u64_of("ordinal").unwrap_or(0), typed_digest: obj.signing_digest().unwrap_or([0; 32]) })
}
