//! Salted clause disclosure and machine-clause completeness / narrowing (SPEC-05 §2.1 items 2–3,
//! `SL-CONT-002`, `SL-WIRE-014`, `SL-WIRE-017`).

use crate::contract::{Contract, Window};
use sl_core::{codes, Value};
use sl_journal::{refuse, RResult, Refusal};

/// `schemas/contract.schema.json#/$defs/ClauseObject`.
pub const CLAUSE_SCHEMA: &str = "schemas/contract.schema.json#/$defs/ClauseObject";

/// One verified disclosed machine clause.
#[derive(Clone, Debug, PartialEq)]
pub struct MachineClause {
    pub index: u64,
    /// The disclosed `ClauseObject`.
    pub clause: Value,
}

impl MachineClause {
    /// `clause.machine_terms`.
    pub fn terms(&self) -> &Value {
        self.clause.get("machine_terms").unwrap_or(&Value::Null)
    }
}

/// `clause_commitments[i] == H_tag("seallink-clause/1", salt_i || JCS(clause_i))`.
pub fn clause_matches(c: &Contract, index: u64, salt: &[u8; 32], clause: &Value) -> bool {
    let want = c.clause_commitments().get(index as usize).and_then(Value::as_str).and_then(sl_core::hex32);
    want == Some(sl_core::clause_commit(salt, clause))
}

/// Verify the disclosure of every index in `machine_clause_indices[]`: `disclosed` is the
/// presentation map `{"<index>": {"salt_hex": "<64 hex>", "clause": ClauseObject}}`. Missing
/// disclosure, a malformed salt, a clause that is not a valid `ClauseObject` carrying
/// `machine_terms`, or a commitment mismatch refuse `CONTRACT_TERMS_MISMATCH`.
pub fn verify_machine_clauses(c: &Contract, disclosed: Option<&Value>) -> RResult<Vec<MachineClause>> {
    let mut out = Vec::new();
    for idx in c.machine_clause_indices() {
        let bad = |d: &str| Refusal::new(codes::CONTRACT_TERMS_MISMATCH, format!("machine clause {idx}: {d}"));
        let entry = disclosed.and_then(|d| d.get(&idx.to_string())).ok_or_else(|| bad("not disclosed"))?;
        let salt = entry.str_of("salt_hex").and_then(sl_core::hex32).ok_or_else(|| bad("salt_hex is not 64 hex"))?;
        let clause = entry.get("clause").ok_or_else(|| bad("clause missing"))?;
        if let Err(e) = sl_core::schemas().validate(CLAUSE_SCHEMA, clause) {
            return Err(bad(&format!("not a valid ClauseObject: {e}")));
        }
        if !clause.has("machine_terms") {
            return Err(bad("machine_terms missing"));
        }
        if !clause_matches(c, idx, &salt, clause) {
            return Err(bad("commit(salt, clause) != clause_commitments[i]"));
        }
        out.push(MachineClause { index: idx, clause: clause.clone() });
    }
    Ok(out)
}

/// Mechanical machine-term checks of a contract-bound grant (SPEC-05 §2.1 item 3):
/// (a) every grant capability narrows at least one disclosed `machine_terms.capabilities[]`
/// entry (`CONTRACT_TERMS_MISMATCH`); (b) every declared `machine_terms.config_sha256` equals
/// `contract.config_sha256` (`CONTRACT_CONFIG_MISMATCH`); (c) the grant's block window nests
/// inside every declared `machine_terms.not_before_height` / `not_after_height`
/// (`CONTRACT_TERMS_MISMATCH`). No machine clauses: nothing to check.
pub fn check_machine_terms(c: &Contract, clauses: &[MachineClause], grant_payload: &Value) -> RResult<()> {
    if clauses.is_empty() {
        return Ok(());
    }
    let parents: Vec<Value> = clauses.iter().flat_map(|m| m.terms().arr_of("capabilities").to_vec()).collect();
    for (i, cap) in grant_payload.arr_of("capabilities").iter().enumerate() {
        if !parents.iter().any(|p| sl_wire::capability_narrows(cap, p)) {
            return refuse(codes::CONTRACT_TERMS_MISMATCH, format!("grant capabilities[{i}] narrows no disclosed machine_terms capability"));
        }
    }
    for m in clauses {
        if let Some(cfg) = m.terms().str_of("config_sha256") {
            // SPEC-GAP CONT-G11
            if c.config_sha256() != Some(cfg) {
                return refuse(codes::CONTRACT_CONFIG_MISMATCH, format!("machine clause {}: machine_terms.config_sha256 != contract.config_sha256", m.index));
            }
        }
    }
    let gw = Window::from_value(grant_payload);
    for m in clauses {
        let t = m.terms();
        if let Some(nb) = t.u64_of("not_before_height") {
            if gw.not_before_height < nb {
                return refuse(codes::CONTRACT_TERMS_MISMATCH, format!("grant not_before_height {} < machine clause {} not_before_height {nb}", gw.not_before_height, m.index));
            }
        }
        if let Some(na) = t.u64_of("not_after_height") {
            if gw.not_after_height.is_none_or(|g| g > na) {
                return refuse(codes::CONTRACT_TERMS_MISMATCH, format!("grant not_after_height {:?} > machine clause {} not_after_height {na}", gw.not_after_height, m.index));
            }
        }
    }
    Ok(())
}
