//! Typed read-only view over a `seallink-grant/1` envelope (already wire-validated).

use sl_core::Value;

/// A grant envelope plus its identifiers.
#[derive(Clone, Debug, PartialEq)]
pub struct Grant {
    /// The full envelope (`{payload, signatures}` or `{payload, guardian_approvals}`).
    pub env: Value,
    /// `id(seallink-grant/1)` = `SHA256(JCS(payload))` (hex).
    pub id: String,
    /// `content_addr(seallink-grant/1)` = `SHA256(JCS(envelope))` (hex).
    pub content_addr: String,
}

impl Grant {
    /// Wrap an envelope.
    pub fn new(env: Value) -> Grant {
        let id = sl_core::to_hex(&sl_core::object_id(&env));
        let content_addr = sl_core::to_hex(&sl_core::content_addr(&env));
        Grant { env, id, content_addr }
    }
    /// `payload`.
    pub fn payload(&self) -> &Value {
        sl_core::payload_of(&self.env)
    }
    fn p(&self, k: &str) -> Option<&Value> {
        self.payload().get(k)
    }
    /// `payload.issuer` (root grants).
    pub fn issuer(&self) -> Option<&Value> {
        self.p("issuer")
    }
    /// Root grant (carries `issuer`).
    pub fn is_root(&self) -> bool {
        self.issuer().is_some()
    }
    /// `(parent.grant_id, parent.ordinal)` (depth-2 child grants).
    pub fn parent(&self) -> Option<(&str, u64)> {
        let p = self.p("parent")?;
        Some((p.str_of("grant_id")?, p.u64_of("ordinal")?))
    }
    /// Ward guardian-quorum envelope (`payload.guardian_context` + `guardian_approvals`).
    pub fn is_ward_form(&self) -> bool {
        self.p("guardian_context").is_some() || self.env.get("guardian_approvals").is_some()
    }
    /// `payload.guardian_context`.
    pub fn guardian_context(&self) -> Option<&Value> {
        self.p("guardian_context")
    }
    /// `payload.recipient`.
    pub fn recipient(&self) -> Option<&Value> {
        self.p("recipient")
    }
    /// `payload.recipient.mode`.
    pub fn recipient_mode(&self) -> Option<&str> {
        self.recipient().and_then(|r| r.str_of("mode"))
    }
    /// `payload.executor`.
    pub fn executor(&self) -> Option<&Value> {
        self.p("executor")
    }
    /// `payload.executor_ref`.
    pub fn executor_ref(&self) -> Option<&Value> {
        self.p("executor_ref")
    }
    /// `payload.capabilities[]`.
    pub fn capabilities(&self) -> &[Value] {
        self.payload().arr_of("capabilities")
    }
    /// `payload.not_before_height`.
    pub fn not_before_height(&self) -> u64 {
        self.payload().u64_of("not_before_height").unwrap_or(0)
    }
    /// `payload.not_after_height`.
    pub fn not_after_height(&self) -> u64 {
        self.payload().u64_of("not_after_height").unwrap_or(0)
    }
    /// `payload.not_after_unix`.
    pub fn not_after_unix(&self) -> Option<u64> {
        self.payload().u64_of("not_after_unix")
    }
    /// `payload.recent_block`.
    pub fn recent_block(&self) -> Option<&str> {
        self.payload().str_of("recent_block")
    }
    /// `payload.min_depth` (default 1).
    pub fn min_depth(&self) -> u64 {
        self.payload().u64_of("min_depth").unwrap_or(1)
    }
    /// `payload.revocation`.
    pub fn revocation(&self) -> Option<&Value> {
        self.p("revocation")
    }
    /// `revocation.mode` (`seal` / `window_only`).
    pub fn revocation_mode(&self) -> Option<&str> {
        self.revocation().and_then(|r| r.str_of("mode"))
    }
    /// `revocation.kind` (`revocable` / `single_use`).
    pub fn revocation_kind(&self) -> Option<&str> {
        self.revocation().and_then(|r| r.str_of("kind"))
    }
    /// `true` iff `revocation.kind == "single_use"`.
    pub fn is_single_use(&self) -> bool {
        self.revocation_kind() == Some("single_use")
    }
    /// `true` iff `revocation.mode == "window_only"`.
    pub fn is_window_only(&self) -> bool {
        self.revocation_mode() == Some("window_only")
    }
    /// `revocation.seal`.
    pub fn seal(&self) -> Option<&Value> {
        self.revocation().and_then(|r| r.get("seal"))
    }
    /// `(seal.txid, seal.vout)`.
    pub fn seal_outpoint(&self) -> Option<(String, u64)> {
        let s = self.seal()?;
        Some((s.str_of("txid")?.to_string(), s.u64_of("vout")?))
    }
    /// `payload.delegate`.
    pub fn delegate(&self) -> Option<&Value> {
        self.p("delegate")
    }
    /// `payload.contract_id`.
    pub fn contract_id(&self) -> Option<&str> {
        self.payload().str_of("contract_id")
    }
    /// `payload.network`.
    pub fn network(&self) -> Option<&str> {
        self.payload().str_of("network")
    }
    /// `payload.genesis`.
    pub fn genesis(&self) -> Option<&str> {
        self.payload().str_of("genesis")
    }
    /// `payload.terms_text` present.
    pub fn has_terms_text(&self) -> bool {
        self.p("terms_text").is_some()
    }
    /// `signatures.policy` (ordinary envelopes).
    pub fn signature_policy(&self) -> Option<&Value> {
        self.env.get("signatures").and_then(|s| s.get("policy"))
    }
    /// `true` iff any capability carries `quotas`.
    pub fn has_quotas(&self) -> bool {
        self.capabilities().iter().any(|c| c.get("quotas").is_some())
    }
    /// The `seallink-issuance/1` preimage (`IssuancePrep`, SPEC-06 §1.4).
    pub fn issuance_prep(&self) -> Value {
        let mut m = sl_core::Map::new();
        m.insert("type", Value::from("seallink-issuance/1"));
        m.insert("genesis", Value::from(self.genesis().unwrap_or_default()));
        m.insert("grant_id", Value::from(self.id.as_str()));
        m.insert("grant_content_addr", Value::from(self.content_addr.as_str()));
        if let Some(c) = self.contract_id() {
            m.insert("contract_id", Value::from(c));
        }
        Value::Object(m)
    }
    /// `typed_digest(seallink-issuance/1)`.
    pub fn issuance_digest(&self) -> [u8; 32] {
        sl_core::typed_digest("seallink-issuance/1", &self.issuance_prep())
    }
}

/// `true` iff two JSON values are canonically equal (JCS bytes).
pub fn jcs_eq(a: &Value, b: &Value) -> bool {
    a.to_jcs() == b.to_jcs()
}

/// `true` iff two optional values are canonically equal (both absent counts as equal).
pub fn opt_jcs_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => jcs_eq(a, b),
        _ => false,
    }
}
