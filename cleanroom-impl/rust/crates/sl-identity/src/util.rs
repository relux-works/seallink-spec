//! Small shared checks: wire pipeline, consistent observation, chain pins, journal continuity,
//! key-spec policies and authoritative signature binding.

use crate::config::IdentityConfig;
use sl_chain::{check_chain_observation, ChainView, FencedJournal, Observation, RResult, Refusal};
use sl_core::{codes, Value};
use sl_crypto::{Alg, Policy, PolicyKind, Presence, SetOpts, VerifiedSet};
use sl_wire::WireObject;

/// SPEC-01 §7 over an in-memory object, expecting `type_name`.
pub fn wire_check(doc: &Value, cfg: &IdentityConfig, type_name: &str) -> RResult<WireObject> {
    sl_wire::verify_wire_value(doc, &cfg.wire_expect(type_name)).map_err(Refusal::from)
}

// SPEC-GAP IDEN-G4
/// The consistent observation every chain-dependent decision runs inside (SPEC-02 §4,
/// `SL-LDGR-008`): bracket, binding, node health, peers, clock, freshness.
pub fn observe(view: &ChainView, cfg: &IdentityConfig) -> RResult<Observation> {
    check_chain_observation(view, &cfg.chain, cfg.risk_class)
}

/// `payload.network` / `payload.genesis` equal the verifier pins (`CHAIN_MISMATCH`).
pub fn check_chain_pin(payload: &Value, cfg: &IdentityConfig) -> RResult<()> {
    if payload.str_of("network") != Some(cfg.chain.pinned_network.as_str()) {
        return Err(Refusal::new(codes::CHAIN_MISMATCH, format!("payload.network {:?} != pinned {:?}", payload.str_of("network"), cfg.chain.pinned_network)));
    }
    if payload.str_of("genesis") != Some(cfg.chain.pinned_genesis.as_str()) {
        return Err(Refusal::new(codes::CHAIN_MISMATCH, "payload.genesis != pinned genesis"));
    }
    Ok(())
}

/// SPEC-06 §6 item 4 continuity of an optional journal.
pub fn check_journal(journal: Option<&FencedJournal>) -> RResult<()> {
    if let Some(j) = journal {
        j.check_continuity()?;
    }
    Ok(())
}

/// The 1-of-1 policy authorized by a single key spec `{alg?, key, rp_id?}` (`DeviceKeySpec`,
/// `DeviceEntryKeySpec`).
pub fn key_spec_policy(spec: &Value) -> Policy {
    Policy::single_key(spec.str_of("alg"), spec.str_of("key").unwrap_or_default(), spec.str_of("rp_id"))
}

/// Effective algorithm of a key spec (`alg` omitted = `bip340`).
pub fn key_spec_alg(spec: &Value) -> Option<Alg> {
    Alg::from_policy_alg(spec.str_of("alg")).ok()
}

/// Required presence of an enrolled key spec (`presence` omitted = `none`).
pub fn key_spec_presence(spec: &Value) -> Presence {
    spec.str_of("presence").and_then(Presence::from_name).unwrap_or_default()
}

/// The 1-of-1 policy authorized by `(auth_alg, auth_pubkey, rp_id?)` of an auth payload.
pub fn auth_policy(payload: &Value) -> Option<Policy> {
    let alg = Alg::from_name(payload.str_of("auth_alg")?)?;
    Some(Policy::single_key(alg.policy_alg(), payload.str_of("auth_pubkey")?, payload.str_of("rp_id")))
}

/// Verify `doc.signatures` (a `DeviceSignatureSet`) with exact policy equality against the
/// authoritative `expected` policy and the enrolled `required` presence applied to every
/// signature (SPEC-01 §4.2 rules 1–4; FIDO2 `UP`/`UV` -> `WIRE_SIGNATURE`).
pub fn verify_bound(doc: &Value, expected: &Policy, required: Presence, cfg: &IdentityConfig) -> RResult<VerifiedSet> {
    let opts = SetOpts {
        kind: PolicyKind::Device,
        fido2_enabled: cfg.fido2_enabled(),
        required_presence: required,
        allowed_origins: cfg.allowed_fido2_origins.clone(),
        ..Default::default()
    };
    sl_crypto::verify_envelope(doc, Some(expected), &opts).map_err(|c| Refusal::new(c.as_str(), "signature verification against the authoritative policy"))
}

/// Bind an envelope signed by an enrolled set entry key (e.g. an invocation or session-open
/// by a `recipient.mode = "name"` grantee, SPEC-06 §1.2 / §4 step 11a): `signatures.policy`
/// must equal the entry's `(alg, key, rp_id?)` 1-of-1 policy, the enrolled `presence` must
/// satisfy `min_presence` (`grant.recipient.min_presence`), and every signature must verify with
/// the stronger of the two presences (FIDO2 `UP` / `UV`); any failure refuses `WIRE_SIGNATURE`.
pub fn verify_entry_signer(doc: &Value, entry: &Value, min_presence: Option<Presence>, cfg: &IdentityConfig) -> RResult<VerifiedSet> {
    let expected = key_spec_policy(entry);
    if presented_policy(doc)? != expected {
        return Err(Refusal::new(codes::WIRE_SIGNATURE, "signatures.policy != enrolled entry key (alg, key, rp_id)"));
    }
    let enrolled = key_spec_presence(entry);
    let required = match min_presence {
        Some(m) if !enrolled.satisfies(m) => return Err(Refusal::new(codes::WIRE_SIGNATURE, format!("enrolled presence {} < required {}", enrolled.name(), m.name()))),
        Some(m) => enrolled.max(m),
        None => enrolled,
    };
    verify_bound(doc, &expected, required, cfg)
}

/// The presented `signatures.policy` of an envelope, parsed.
pub fn presented_policy(doc: &Value) -> RResult<Policy> {
    let p = doc.get("signatures").and_then(|s| s.get("policy")).ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "signatures.policy missing"))?;
    sl_crypto::policy_from_value(p).map_err(|c| Refusal::new(c.as_str(), "signatures.policy"))
}

/// Strict ASCII hostname of a `service_id` (bare host, `host:port`, or `https://host[:port]`
/// with no path, query, fragment or userinfo); `None` if it does not parse (SPEC-03 §5.1).
// SPEC-GAP IDEN-G9
pub fn service_host(service_id: &str) -> Option<String> {
    let rest = service_id.strip_prefix("https://").unwrap_or(service_id);
    if rest.is_empty() || rest.bytes().any(|c| matches!(c, b'/' | b'?' | b'#' | b'\\' | b'@' | b' ')) || !rest.is_ascii() {
        return None;
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if let Some(p) = port {
        let ok = !p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit()) && !p.starts_with('0') && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n));
        if !ok {
            return None;
        }
    }
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// FIDO2 `rp_id` binding to a service (SPEC-03 §5.1): `rp_id` equals `expected_rp_id` when
/// configured; otherwise `rp_id` must equal the parsed host of `service_id` or be a registrable
/// suffix of it (`host == rp_id` or `host` ends with `"." + rp_id`), never a bare TLD.
pub fn rp_id_matches_service(rp_id: &str, service_id: &str, expected_rp_id: Option<&str>) -> bool {
    if let Some(e) = expected_rp_id {
        return rp_id == e;
    }
    let Some(host) = service_host(service_id) else { return false };
    if !rp_id.contains('.') && rp_id != "localhost" {
        return false;
    }
    host == rp_id || host.ends_with(&format!(".{rp_id}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_hosts() {
        assert_eq!(service_host("sso.example.org").as_deref(), Some("sso.example.org"));
        assert_eq!(service_host("https://sso.example.org:65535").as_deref(), Some("sso.example.org"));
        assert_eq!(service_host("https://sso.example.org:65536"), None);
        assert_eq!(service_host("https://a@b.org"), None);
        assert_eq!(service_host("https://b.org/x"), None);
        assert!(rp_id_matches_service("example.org", "sso.example.org", None));
        assert!(!rp_id_matches_service("org", "sso.example.org", None));
        assert!(!rp_id_matches_service("sso.example.org", "example.org", None));
        assert!(rp_id_matches_service("x.org", "sso.example.org", Some("x.org")));
    }
}
