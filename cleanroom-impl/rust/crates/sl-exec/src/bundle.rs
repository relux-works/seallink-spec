//! The untrusted off-chain presentation bundle (SPEC-06 §2.1): every object is verified against
//! local ledger state before use, never trusted by presentation alone.
//!
//! Recognized members: `grants[]` (or a map `grant_id -> envelope`), `contract`,
//! `framework_contract`, `contract_assents[]`, `disclosed_clauses`, `contract_anchor_txid`,
//! `manifests` (`content_addr -> manifest`), `recipient_auth_proof`, `recipient_manifest`,
//! `member_proofs`, `origin_bundle`, `origin_bundles_by_oid`, `notary_act`,
//! `notary_anchor_txid`, `notary_log_ctx`.

use crate::grant::Grant;
use sl_core::Value;

/// A presentation bundle.
#[derive(Clone, Debug, Default)]
pub struct Bundle {
    pub raw: Value,
}

impl Bundle {
    /// Wrap a bundle object (a non-object yields an empty bundle).
    pub fn new(v: &Value) -> Bundle {
        Bundle { raw: v.clone() }
    }
    /// A member.
    pub fn get(&self, k: &str) -> Option<&Value> {
        self.raw.get(k)
    }
    /// Every presented grant envelope.
    pub fn grants(&self) -> Vec<&Value> {
        match self.raw.get("grants") {
            Some(Value::Array(a)) => a.iter().collect(),
            Some(Value::Object(m)) => m.values().collect(),
            _ => Vec::new(),
        }
    }
    /// The presented grant whose `id(seallink-grant/1)` equals `grant_id`.
    pub fn grant_by_id(&self, grant_id: &str) -> Option<Grant> {
        self.grants().into_iter().filter(|g| g.is_object()).map(|g| Grant::new(g.clone())).find(|g| g.id == grant_id)
    }
    /// `manifests` (inline manifest channel 0).
    pub fn manifests(&self) -> Option<&Value> {
        self.raw.get("manifests")
    }
    /// `contract`.
    pub fn contract(&self) -> Option<&Value> {
        self.raw.get("contract")
    }
    /// `framework_contract`.
    pub fn framework_contract(&self) -> Option<&Value> {
        self.raw.get("framework_contract")
    }
    /// The origin bundle for `origin_id`: `origin_bundles_by_oid[origin_id]`, else `origin_bundle`.
    pub fn origin_bundle_for(&self, origin_id: Option<&str>) -> Option<&Value> {
        if let (Some(oid), Some(m)) = (origin_id, self.raw.get("origin_bundles_by_oid").and_then(Value::as_object)) {
            if let Some(b) = m.get(oid) {
                return Some(b);
            }
        }
        self.raw.get("origin_bundle")
    }
}
