//! Foreign-service authentication (SPEC-03 §5, `SL-IDEN-010`): `seallink-auth-challenge/1`
//! (provisional key-only and named mode) and `seallink-auth-upgrade/1`.
//!
//! Both entry points run with `forbid_ward = true` (RUNNERS.md §3.2) and durably consume the
//! service-issued nonce (`nonce` journal entry, `scope = "auth"`) only after every check passed.

use crate::config::IdentityConfig;
use crate::origin::{origin_gate, OriginGate};
use crate::sets::{parse_entry_proof, resolve_owner, resolve_owner_manifest, verify_set_entry_anchored, OwnerOptions, SetEntryOptions, SetKind, VerifiedSetEntry};
use crate::util::{auth_policy, check_chain_pin, check_journal, key_spec_policy, key_spec_presence, observe, rp_id_matches_service, verify_bound, wire_check};
use sl_chain::{ChainView, FencedJournal, Observation, Outpoint, RResult, Refusal, ResolvedName};
use sl_core::{codes, Value};
use sl_crypto::{Alg, Presence};

/// `seallink-auth-challenge/1`.
pub const AUTH_CHALLENGE_TYPE: &str = "seallink-auth-challenge/1";
/// `seallink-auth-upgrade/1`.
pub const AUTH_UPGRADE_TYPE: &str = "seallink-auth-upgrade/1";
/// Maximum challenge / upgrade lifetime `expires_at - issued_at` (seconds).
pub const MAX_AUTH_TTL_SECS: u64 = 120;

fn invalid(d: impl Into<String>) -> Refusal {
    Refusal::new(codes::AUTH_CHALLENGE_INVALID, d)
}
fn unpinned(d: impl Into<String>) -> Refusal {
    Refusal::new(codes::AUTH_KEY_UNPINNED, d)
}

/// Options of [`verify_auth_challenge`].
#[derive(Clone, Debug, Default)]
pub struct AuthChallengeOptions<'a> {
    /// Service-configured OIDC / SSO audience (`expected_audience`).
    pub expected_audience: Option<&'a str>,
    /// Service-observed RFC 9266 `tls-exporter` digest (`expected_channel_binding`).
    pub expected_channel_binding: Option<&'a str>,
    /// Explicit FIDO2 `rp_id` (`expected_rp_id`); otherwise `rp_id` must match the host of
    /// `service_id`.
    pub expected_rp_id: Option<&'a str>,
    /// Named mode: the presented `AuthEntryProof` (`auth_proof`).
    pub auth_proof: Option<&'a Value>,
    /// Named mode: manifest channels (`manifests`), origin material, pinned registration.
    pub owner: OwnerOptions<'a>,
    /// Do not append the `nonce` entry (read-only sub-validation by a parent flow).
    pub read_only: bool,
}

/// Result of a successful authentication.
#[derive(Clone, Debug)]
pub struct VerifiedAuth {
    /// `id(challenge)` hex (the journaled `invocation_id`).
    pub id: String,
    /// The authenticated key `(auth_alg, auth_pubkey, rp_id?)`.
    pub auth_alg: String,
    pub auth_pubkey: String,
    pub rp_id: Option<String>,
    /// Named mode: verified `(name, registration)` (existing accounts MUST keep their original
    /// `(name, registration, owner_policy)` binding).
    pub name: Option<String>,
    pub registration: Option<Outpoint>,
    pub resolved: Option<ResolvedName>,
    pub origin: Option<OriginGate>,
    /// Named mode: the verified `AuthEntryProof`.
    pub auth_entry: Option<VerifiedSetEntry>,
}

/// The stored service challenge record for `nonce` (`journal.auth_nonces[nonce]`), refusing an
/// unknown, used or already consumed nonce (`AUTH_CHALLENGE_INVALID`).
fn challenge_record(journal: &FencedJournal, nonce: &str) -> RResult<Value> {
    let st = journal.state();
    let rec = st.auth_nonces.get(nonce).cloned().ok_or_else(|| invalid("nonce was not issued by this service"))?;
    if rec.bool_of("used") == Some(true) || st.nonces.contains_key(nonce) {
        return Err(invalid("nonce already consumed"));
    }
    Ok(rec)
}

/// Exact equality of an optional payload member with the stored record and the service's
/// configured expectation (`AUTH_CHALLENGE_INVALID`).
fn check_optional(payload: &Value, rec: Option<&Value>, key: &str, expected: Option<&str>) -> RResult<()> {
    let got = payload.str_of(key);
    if let Some(r) = rec {
        if (r.get(key).is_some() || got.is_some()) && r.str_of(key) != got {
            return Err(invalid(format!("{key} != stored challenge record")));
        }
    }
    if let Some(e) = expected {
        if got != Some(e) {
            return Err(invalid(format!("{key} != expected {key}")));
        }
    }
    Ok(())
}

/// FIDO2 `rp_id` binding (`AUTH_CHALLENGE_INVALID`).
fn check_rp_id(payload: &Value, service_id: &str, expected_rp_id: Option<&str>) -> RResult<()> {
    let alg = payload.str_of("auth_alg").and_then(Alg::from_name);
    if alg.is_some_and(|a| a.is_fido2()) {
        let rp = payload.str_of("rp_id").unwrap_or_default();
        if !rp_id_matches_service(rp, service_id, expected_rp_id) {
            return Err(invalid(format!("rp_id {rp:?} does not match service_id {service_id:?} / expected_rp_id")));
        }
    }
    Ok(())
}

/// Append the durable `nonce` entry (`scope = "auth"`).
fn consume_nonce(journal: &mut FencedJournal, payload: &Value, id: &str, scope: &str, expires_key: &str) -> RResult<()> {
    let body = sl_core::obj! {
        "scope" => scope,
        "nonce" => payload.str_of("nonce").unwrap_or_default(),
        "invocation_id" => id,
        "expires_at" => payload.u64_of(expires_key).unwrap_or(0)
    };
    journal.append("nonce", body)?;
    Ok(())
}

/// Named mode (SPEC-03 §5 item 2): resolve `name`, origin gate with `forbid_ward = true`,
/// confirmed manifest, the presented `AuthEntryProof` (missing -> `AUTH_KEY_UNPINNED`) against
/// `manifest.sets.auth`, the entry key `(network, owner, auth_alg, auth_pubkey, rp_id?)`
/// (`AUTH_KEY_UNPINNED`), the enrolled `presence` (`WIRE_SIGNATURE`) and `entry.seal`
/// (`SEAL_SPENT` / `SEAL_UNAVAILABLE`).
#[allow(clippy::too_many_arguments)]
fn verify_named(view: &ChainView, cfg: &IdentityConfig, doc: &Value, payload: &Value, name: &str, auth_proof: Option<&Value>, owner: &OwnerOptions<'_>, mut journal: Option<&mut FencedJournal>) -> RResult<(ResolvedName, OriginGate, VerifiedSetEntry)> {
    let resolved = resolve_owner(view, cfg, name, owner)?;
    let gate = origin_gate(view, cfg, &resolved, &owner.origin, true, journal.as_deref_mut())?;
    let manifest = resolve_owner_manifest(view, &resolved, owner, journal.as_deref_mut())?;
    let Some(ap) = auth_proof else {
        return Err(unpinned(format!("{name}: named authentication without AuthEntryProof")));
    };
    let parsed = parse_entry_proof(ap, SetKind::Auth, cfg)?;
    let so = SetEntryOptions { owner: owner.clone(), skip_seal: true, ..Default::default() };
    let mut se = verify_set_entry_anchored(view, cfg, &parsed, resolved.clone(), manifest, gate.clone(), None, &so)?;
    let expected = auth_policy(payload).ok_or_else(|| unpinned("auth_alg / auth_pubkey malformed"))?;
    if key_spec_policy(&se.entry) != expected || se.entry.str_of("owner") != Some(name) || se.entry.str_of("network") != payload.str_of("network") {
        return Err(unpinned(format!("{name}: AuthEntry does not pin (auth_alg, auth_pubkey, rp_id)")));
    }
    if let Some(s) = se.entry.get("seal").cloned() {
        se.seal = Some(crate::sets::check_seal(view, cfg, &s, journal)?);
    }
    verify_bound(doc, &expected, key_spec_presence(&se.entry), cfg)?;
    Ok((resolved, gate, se))
}

/// `verify_auth_challenge(...)` (SPEC-03 §5 items 1–3, RUNNERS.md §4.3):
///
/// 1. wire pipeline (`WIRE_*`, Step 9a `ACTION_UNSUPPORTED`, `payload.rp_id ==
///    signatures.policy.rp_id`);
/// 2. fenced journal continuity (`JOURNAL_LOST` / `JOURNAL_FENCED`);
/// 3. consistent chain observation (`CHAIN_*`); `network` / `genesis` (`CHAIN_MISMATCH`);
/// 4. `service_id` equals the service's own id and the stored record; `(nonce, issued_at,
///    expires_at)`, `audience`, `channel_binding` equal the stored record and the configured
///    expectations; unknown / reused nonce (`AUTH_CHALLENGE_INVALID`);
/// 5. `issued_at <= now < expires_at` and `expires_at - issued_at <= 120`
///    (`AUTH_CHALLENGE_EXPIRED`);
/// 6. FIDO2 `rp_id` vs `expected_rp_id` / `service_id` host (`AUTH_CHALLENGE_INVALID`);
/// 7. signature under `(auth_alg, auth_pubkey, rp_id?)` (`WIRE_SIGNATURE`);
/// 8. named mode (see [`verify_named`]);
/// 9. durable `nonce` consumption (`scope = "auth"`).
pub fn verify_auth_challenge(view: &ChainView, cfg: &IdentityConfig, challenge: &Value, service_id: &str, journal: &mut FencedJournal, opts: &AuthChallengeOptions<'_>) -> RResult<VerifiedAuth> {
    let w = wire_check(challenge, cfg, AUTH_CHALLENGE_TYPE)?;
    let payload = w.payload().clone();
    check_journal(Some(journal))?;
    let obs = observe(view, cfg)?;
    check_chain_pin(&payload, cfg)?;
    let nonce = payload.str_of("nonce").unwrap_or_default();
    if payload.str_of("service_id") != Some(service_id) {
        return Err(invalid("challenge service_id != this service"));
    }
    let rec = challenge_record(journal, nonce)?;
    if rec.str_of("service_id") != Some(service_id) || rec.u64_of("issued_at") != payload.u64_of("issued_at") || rec.u64_of("expires_at") != payload.u64_of("expires_at") {
        return Err(invalid("(service_id, issued_at, expires_at) != stored challenge record"));
    }
    check_optional(&payload, Some(&rec), "audience", opts.expected_audience)?;
    check_optional(&payload, Some(&rec), "channel_binding", opts.expected_channel_binding)?;
    check_lifetime(&payload, &obs)?;
    check_rp_id(&payload, service_id, opts.expected_rp_id)?;
    let expected = auth_policy(&payload).ok_or_else(|| invalid("auth_alg / auth_pubkey malformed"))?;
    verify_bound(challenge, &expected, Presence::None, cfg)?;
    let mut out = VerifiedAuth {
        id: sl_core::to_hex(&w.object_id()),
        auth_alg: payload.str_of("auth_alg").unwrap_or_default().to_string(),
        auth_pubkey: payload.str_of("auth_pubkey").unwrap_or_default().to_string(),
        rp_id: payload.str_of("rp_id").map(String::from),
        name: None,
        registration: None,
        resolved: None,
        origin: None,
        auth_entry: None,
    };
    if let Some(name) = payload.str_of("name") {
        let (resolved, gate, se) = verify_named(view, cfg, challenge, &payload, name, opts.auth_proof, &opts.owner, Some(journal))?;
        out.name = Some(name.to_string());
        out.registration = Some(resolved.registration.clone());
        out.resolved = Some(resolved);
        out.origin = Some(gate);
        out.auth_entry = Some(se);
    }
    if !opts.read_only {
        consume_nonce(journal, &payload, &out.id, "auth", "expires_at")?;
    }
    Ok(out)
}

/// `issued_at <= now < expires_at` and `expires_at - issued_at <= 120` (`AUTH_CHALLENGE_EXPIRED`).
fn check_lifetime(payload: &Value, obs: &Observation) -> RResult<()> {
    let (iat, exp) = (payload.u64_of("issued_at").unwrap_or(u64::MAX), payload.u64_of("expires_at").unwrap_or(0));
    if exp.saturating_sub(iat) > MAX_AUTH_TTL_SECS {
        return Err(Refusal::new(codes::AUTH_CHALLENGE_EXPIRED, format!("lifetime {}s > 120s", exp - iat)));
    }
    if !(iat <= obs.now && obs.now < exp) {
        return Err(Refusal::new(codes::AUTH_CHALLENGE_EXPIRED, format!("now {} outside [{iat}, {exp})", obs.now)));
    }
    Ok(())
}

/// Options of [`verify_auth_upgrade`] (RUNNERS.md §4.3 `auth_upgrade` inputs).
#[derive(Clone, Debug, Default)]
pub struct AuthUpgradeOptions<'a> {
    /// The service's own id (`expected_service_id`).
    pub expected_service_id: &'a str,
    /// Provisional cell key `(expected_provisional_auth_alg, expected_provisional_auth_pubkey,
    /// expected_provisional_rp_id?)`.
    pub provisional_auth_alg: &'a str,
    pub provisional_auth_pubkey: &'a str,
    pub provisional_rp_id: Option<&'a str>,
    /// Provisional `account_id` (`expected_account_id`).
    pub expected_account_id: Option<&'a str>,
    pub expected_audience: Option<&'a str>,
    pub expected_channel_binding: Option<&'a str>,
    pub expected_rp_id: Option<&'a str>,
    /// The presented `AuthEntryProof`.
    pub auth_proof: Option<&'a Value>,
    /// Manifest channels, origin material.
    pub owner: OwnerOptions<'a>,
    /// Do not append the `nonce` entry.
    pub read_only: bool,
}

/// `verify_auth_upgrade(...)` (SPEC-03 §5 item 4, RUNNERS.md §4.3):
///
/// 1. wire pipeline; journal continuity; observation; `network` / `genesis`;
/// 2. `service_id`, `account_id`, `audience`, `channel_binding` (`AUTH_CHALLENGE_INVALID`);
/// 3. the verifier-issued nonce: known, unused, and its stored record matches
///    `(service_id, issued_at, expires_at)` (`AUTH_CHALLENGE_INVALID`; a missing journal
///    cannot prove issuance and refuses the same way);
/// 4. lifetime (`AUTH_CHALLENGE_EXPIRED`);
/// 5. same provisional `(auth_alg, auth_pubkey, rp_id?)` (`AUTH_KEY_UNPINNED`), FIDO2 `rp_id`
///    binding (`AUTH_CHALLENGE_INVALID`), signature (`WIRE_SIGNATURE`);
/// 6. named resolution and `firstupdate_txid` = the confirmed registration's
///    `OP_NAME_FIRSTUPDATE` (`NAME_OWNER_MISMATCH`) at `>= operator_min_depth`
///    (`CHAIN_DEPTH_INSUFFICIENT`), then the named-mode `AuthEntryProof` checks;
/// 7. durable `nonce` consumption (`scope = "auth"`).
pub fn verify_auth_upgrade(view: &ChainView, cfg: &IdentityConfig, upgrade: &Value, journal: Option<&mut FencedJournal>, opts: &AuthUpgradeOptions<'_>) -> RResult<VerifiedAuth> {
    let w = wire_check(upgrade, cfg, AUTH_UPGRADE_TYPE)?;
    let payload = w.payload().clone();
    let mut journal = journal;
    check_journal(journal.as_deref())?;
    let obs = observe(view, cfg)?;
    check_chain_pin(&payload, cfg)?;
    let service_id = opts.expected_service_id;
    if payload.str_of("service_id") != Some(service_id) {
        return Err(invalid("upgrade service_id != this service"));
    }
    if let Some(a) = opts.expected_account_id {
        if payload.str_of("account_id") != Some(a) {
            return Err(invalid("account_id != provisional account"));
        }
    }
    let nonce = payload.str_of("nonce").unwrap_or_default();
    let rec = match journal.as_deref() {
        Some(j) => Some(challenge_record(j, nonce)?),
        None => None,
    };
    check_optional(&payload, rec.as_ref(), "audience", opts.expected_audience)?;
    check_optional(&payload, rec.as_ref(), "channel_binding", opts.expected_channel_binding)?;
    // SPEC-GAP IDEN-G7
    let Some(rec) = rec else {
        return Err(invalid("no service journal: the upgrade nonce cannot be proven issued"));
    };
    if rec.str_of("service_id").is_some_and(|s| s != service_id) || rec.u64_of("issued_at").is_some_and(|t| Some(t) != payload.u64_of("issued_at")) || rec.u64_of("expires_at").is_some_and(|t| Some(t) != payload.u64_of("expires_at")) {
        return Err(invalid("(service_id, issued_at, expires_at) != issued nonce record"));
    }
    let (iat, exp) = (payload.u64_of("issued_at").unwrap_or(u64::MAX), payload.u64_of("expires_at").unwrap_or(0));
    // SPEC-GAP IDEN-G6
    if exp <= iat {
        return Err(invalid("expires_at <= issued_at"));
    }
    check_lifetime(&payload, &obs)?;
    if payload.str_of("auth_alg") != Some(opts.provisional_auth_alg) || payload.str_of("auth_pubkey") != Some(opts.provisional_auth_pubkey) {
        return Err(unpinned("(auth_alg, auth_pubkey) != provisional cell key"));
    }
    if let Some(rp) = opts.provisional_rp_id {
        if payload.str_of("rp_id") != Some(rp) {
            return Err(unpinned("rp_id != provisional rp_id"));
        }
    }
    check_rp_id(&payload, service_id, opts.expected_rp_id)?;
    let expected = auth_policy(&payload).ok_or_else(|| invalid("auth_alg / auth_pubkey malformed"))?;
    verify_bound(upgrade, &expected, Presence::None, cfg)?;
    let name = payload.str_of("name").unwrap_or_default().to_string();
    let resolved = resolve_owner(view, cfg, &name, &opts.owner)?;
    // SPEC-GAP IDEN-G8
    let fu = payload.str_of("firstupdate_txid").unwrap_or_default();
    if resolved.registration.txid != fu {
        return Err(Refusal::new(codes::NAME_OWNER_MISMATCH, format!("{name}: firstupdate_txid {fu} is not the confirmed registration {}", resolved.registration)));
    }
    let fu_height = resolved.steps.first().map(|s| s.height).unwrap_or(0);
    let depth = view.tip_height.unwrap_or(0).saturating_add(1).saturating_sub(fu_height);
    sl_chain::check_depth(&cfg.chain, depth, 1)?;
    let (resolved, gate, se) = verify_named(view, cfg, upgrade, &payload, &name, opts.auth_proof, &opts.owner, journal.as_deref_mut())?;
    let id = sl_core::to_hex(&w.object_id());
    if !opts.read_only {
        if let Some(j) = journal {
            consume_nonce(j, &payload, &id, "auth", "expires_at")?;
        }
    }
    Ok(VerifiedAuth {
        id,
        auth_alg: payload.str_of("auth_alg").unwrap_or_default().to_string(),
        auth_pubkey: payload.str_of("auth_pubkey").unwrap_or_default().to_string(),
        rp_id: payload.str_of("rp_id").map(String::from),
        name: Some(name),
        registration: Some(resolved.registration.clone()),
        resolved: Some(resolved),
        origin: Some(gate),
        auth_entry: Some(se),
    })
}
