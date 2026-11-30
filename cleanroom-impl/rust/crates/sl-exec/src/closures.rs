//! SPEC-06 §4 Step 6: durable closure check over everything named by the authority path.

use crate::chain::GrantChain;
use sl_core::{codes, Value};
use sl_journal::{refuse, FencedJournal, IdKind, RResult};

/// Every subject Step 6 inspects besides the grants and rows of the chain itself.
#[derive(Clone, Debug, Default)]
pub struct ClosureScope {
    /// Bound contract id and framework id (if known).
    pub contract_ids: Vec<String>,
    /// Seals of presented contract / framework documents `(txid, vout)`.
    pub contract_seals: Vec<(String, u64)>,
    /// Origin ids (ward `guardian_context.origin_id`, pinned ward origin).
    pub origin_ids: Vec<String>,
    /// Guardian slots `(origin_id, slot)` cited by ward approvals.
    pub guardian_slots: Vec<(String, u64)>,
    /// Height of the root grant's `recent_block` (epoch scope of `NAME_ROLE_CHANGED`).
    pub recent_block_height: Option<u64>,
    /// Evaluation height for `CRED_ISSUER_CLOSED` cutoffs (tip for live admission).
    pub eval_height: u64,
}

impl ClosureScope {
    /// Scope derived from the presented bundle objects of a chain.
    pub fn for_chain(chain: &GrantChain, contract: Option<&Value>, framework: Option<&Value>, recent_block_height: Option<u64>, eval_height: u64) -> ClosureScope {
        let mut s = ClosureScope { recent_block_height, eval_height, ..Default::default() };
        for g in &chain.grants {
            if let Some(c) = g.contract_id() {
                if !s.contract_ids.iter().any(|x| x == c) {
                    s.contract_ids.push(c.to_string());
                }
            }
            if let Some(gc) = g.guardian_context() {
                if let Some(o) = gc.str_of("origin_id") {
                    s.origin_ids.push(o.to_string());
                    for a in g.env.arr_of("guardian_approvals") {
                        if let Some(slot) = a.u64_of("slot") {
                            s.guardian_slots.push((o.to_string(), slot));
                        }
                    }
                }
            }
        }
        for doc in [contract, framework].into_iter().flatten() {
            let p = sl_core::payload_of(doc);
            if let Some(f) = p.str_of("framework_id") {
                if !s.contract_ids.iter().any(|x| x == f) {
                    s.contract_ids.push(f.to_string());
                }
            }
            if let Some(seal) = p.get("seal") {
                if let (Some(t), Some(v)) = (seal.str_of("txid"), seal.u64_of("vout")) {
                    s.contract_seals.push((t.to_string(), v));
                }
            }
        }
        s
    }
}

/// Step 6 in strict order:
/// * 6a closed grant or ancestor grant -> `INVOKE_REPLAY` if closed by `SINGLE_USE_CONSUMED`,
///   else `GRANT_CLOSED`;
/// * 6b stopped row -> `GRANT_ROW_STOPPED`;
/// * 6c closed root issuer `grant` role (`CRED_ISSUER_CLOSED` before `NAME_ROLE_CHANGED`), both
///   policy-scoped to `issuer.role_policy` (`CRED_ISSUER_CLOSED` additionally by
///   `cutoff_height <= eval_height`, `NAME_ROLE_CHANGED` by `recent_block < retired_before_height`);
/// * 6d closed contract / framework (`SEAL_SPENT`), origin (`SUBJECT_ENDED`), guardian slot
///   (`GUARDIAN_INACTIVE`), grant or contract seal (`SEAL_SPENT`).
pub fn check_durable_closures(journal: &FencedJournal, chain: &GrantChain, scope: &ClosureScope) -> RResult<()> {
    let st = journal.state();
    // 6a
    for g in &chain.grants {
        if let Some(c) = st.id_closure(IdKind::Grant, &g.id) {
            if c.cause_is("SINGLE_USE_CONSUMED") {
                return refuse(codes::INVOKE_REPLAY, format!("grant {} consumed by a single-use invocation", g.id));
            }
            return refuse(codes::GRANT_CLOSED, format!("grant {} closed ({:?})", g.id, c.cause));
        }
    }
    // 6b
    if let Some(child) = chain.child() {
        if let Some((pid, ord)) = child.parent() {
            if st.row_closure(pid, ord).is_some() {
                return refuse(codes::GRANT_ROW_STOPPED, format!("row {pid}:{ord} stopped"));
            }
        }
    }
    // 6c
    let root = chain.root();
    if let (Some(iss), Some(rp)) = (root.issuer(), root.issuer().and_then(|i| i.get("role_policy"))) {
        let (Some(name), Some(reg)) = (iss.str_of("name"), iss.get("registration")) else { return Ok(()) };
        let (Some(rt), Some(rv)) = (reg.str_of("txid"), reg.u64_of("vout")) else { return Ok(()) };
        let pol = sl_chain::policy_sha256(rp);
        let closures = st.role_closures(name, rt, rv, "grant");
        for c in &closures {
            if let Some(sl_journal::ClosureSubject::Role { policy_sha256, cutoff_height, .. }) = &c.subject {
                if c.cause_is(codes::CRED_ISSUER_CLOSED) && policy_sha256 == &pol && cutoff_height.is_none_or(|h| scope.eval_height >= h) {
                    return refuse(codes::CRED_ISSUER_CLOSED, format!("{name}: grant role policy closed (0x0b)"));
                }
            }
        }
        for c in &closures {
            if let Some(sl_journal::ClosureSubject::Role { policy_sha256, retired_before_height, .. }) = &c.subject {
                if c.cause_is(codes::NAME_ROLE_CHANGED) && policy_sha256 == &pol {
                    let closed = match (retired_before_height, scope.recent_block_height) {
                        (Some(rb), Some(r)) => r < *rb,
                        (None, _) => true,
                        (Some(_), None) => false,
                    };
                    if closed {
                        return refuse(codes::NAME_ROLE_CHANGED, format!("{name}: grant role policy retired"));
                    }
                }
            }
        }
    }
    // 6d
    for cid in &scope.contract_ids {
        if st.id_closure(IdKind::Contract, cid).is_some() {
            return refuse(codes::SEAL_SPENT, format!("contract/framework {cid} closed"));
        }
    }
    for oid in &scope.origin_ids {
        if st.id_closure(IdKind::Origin, oid).is_some() {
            return refuse(codes::SUBJECT_ENDED, format!("origin {oid} closed"));
        }
    }
    for (oid, slot) in &scope.guardian_slots {
        if !st.guardian_slot_closures(oid, *slot).is_empty() {
            return refuse(codes::GUARDIAN_INACTIVE, format!("guardian slot {oid}:{slot} closed"));
        }
    }
    for g in &chain.grants {
        if let Some((t, v)) = g.seal_outpoint() {
            if st.seal_closure(&t, v).is_some() {
                return refuse(codes::SEAL_SPENT, format!("grant seal {t}:{v} closed"));
            }
        }
    }
    for (t, v) in &scope.contract_seals {
        if st.seal_closure(t, *v).is_some() {
            return refuse(codes::SEAL_SPENT, format!("contract seal {t}:{v} closed"));
        }
    }
    Ok(())
}
