//! Chain-anchored salted sparse set entries (SPEC-03 §3.1 item 1, `SL-IDEN-006`, `SL-IDEN-008`):
//! `AuthEntryProof`, `DeviceEntryProof`, `CertEntryProof`, `MemberEntryProof`.
//!
//! [`verify_set_entry`] is the unified entry point (RUNNERS.md §4.2 `set_entry`):
//!
//! 1. `set_kind` is one of `auth | devices | certs | members` (`WIRE_MEMBER`);
//! 2. the proof wrapper is closed `{head, entry, proof}` (`WIRE_MEMBER`); `head` passes the
//!    wire pipeline as `seallink-set-head/1` and `entry` as the kind's entry type (`WIRE_TYPE`,
//!    `WIRE_MEMBER`, `ACTION_UNSUPPORTED`, `WIRE_KEY`, ...); `proof` is a
//!    `SetEntryMerkleProof` (16..34 steps, `WIRE_MEMBER`);
//! 3. (standalone: the SPEC-02 §4 consistent observation, `CHAIN_*`) the owner resolves on the
//!    active chain (`resolve_name`: `NAME_*`) and passes the origin
//!    gate with `forbid_ward = false` (`ORIGIN_UNVERIFIED`, `SUBJECT_ENDED`, ...);
//! 4. the owner manifest is the one pinned by the confirmed `m.h` (`MANIFEST_MISMATCH` /
//!    `MANIFEST_UNAVAILABLE`, SL-IDEN-008 `MANIFEST_ROLLBACK`);
//! 5. `manifest.sets[kind]` exists ([`unpinned_code`]) and the head matches it: `set_kind`,
//!    `network`, `owner`, `content_addr(head) == sets[kind].sha256`, `seq`; the entry's
//!    `network` / `owner` match the head; exactly `D` steps; Merkle inclusion of
//!    `H_tag(entry.type, JCS(entry))` in `head.merkle_root` ([`mismatch_code`]);
//! 6. SL-IDEN-003 disjointness of a disclosed `bip340` auth / device key (`NAME_VALUE_INVALID`);
//! 7. `entry.seal` unspent at `>= max(required_depth, operator_min_depth)` with the fenced
//!    journal (`SEAL_SPENT` with durable closure, `SEAL_UNAVAILABLE`).
//!
//! [`verify_cert_entry_proof`] and [`verify_member_entry_proof`] add the statement / `NamePin`
//! bindings.

use crate::config::IdentityConfig;
use crate::origin::{origin_gate, OriginGate, OriginInputs};
use crate::util::{key_spec_alg, wire_check};
use sl_chain::{check_disjointness, evaluate_seal, evaluate_seal_journaled, resolve_manifest, resolve_name, ChainView, DisclosedKeys, FencedJournal, Outpoint, RResult, Refusal, ResolveOptions, ResolvedManifest, ResolvedName};
use sl_core::{codes, Map, Value};
use sl_crypto::Alg;
use sl_merkle::sparse_set::{set_leaf_digest, verify_set_entry_proof};
use sl_merkle::MerkleProof;

pub use sl_merkle::sparse_set::SetKind;

/// `seallink-set-head/1`.
pub const SET_HEAD_TYPE: &str = "seallink-set-head/1";
/// `common.schema.json#/$defs/SetEntryMerkleProof` (unified 16..34 steps).
pub const SET_ENTRY_MERKLE_PROOF: &str = "schemas/common.schema.json#/$defs/SetEntryMerkleProof";

/// Parse a `set_kind` (`WIRE_MEMBER` if not one of the four entry-based sets).
pub fn parse_set_kind(s: &str) -> RResult<SetKind> {
    SetKind::from_set_kind(s).ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, format!("unknown set_kind {s:?}")))
}

/// Refusal code of a set-entry proof that does not match the confirmed manifest set (head,
/// entry owner, depth, Merkle inclusion): `AUTH_KEY_UNPINNED` for `auth` (SPEC-03 §5.2), else
/// `MANIFEST_MISMATCH`.
// SPEC-GAP IDEN-G2
pub fn mismatch_code(kind: SetKind) -> &'static str {
    match kind {
        SetKind::Auth => codes::AUTH_KEY_UNPINNED,
        _ => codes::MANIFEST_MISMATCH,
    }
}

/// Refusal code when the confirmed manifest carries no `sets[kind]` pin: `AUTH_KEY_UNPINNED`
/// (auth), `DEVICE_UNAUTHORIZED` (devices: no active device entry can exist, SPEC-03 §6.1),
/// else `MANIFEST_MISMATCH`.
// SPEC-GAP IDEN-G2
pub fn unpinned_code(kind: SetKind) -> &'static str {
    match kind {
        SetKind::Auth => codes::AUTH_KEY_UNPINNED,
        SetKind::Devices => codes::DEVICE_UNAUTHORIZED,
        _ => codes::MANIFEST_MISMATCH,
    }
}

/// A structurally valid set-entry proof `{head, entry, proof}`.
#[derive(Clone, Debug)]
pub struct EntryProof {
    pub kind: SetKind,
    /// `seallink-set-head/1` (wire-valid).
    pub head: Value,
    /// The kind's entry object (wire-valid).
    pub entry: Value,
    /// The `SetEntryMerkleProof`.
    pub proof: MerkleProof,
}

/// Structural (wire-level) validation of a set-entry proof wrapper for `kind` (steps 2 of
/// [`verify_set_entry`]). The head's `set_kind` and the exact step count are *semantic* checks
/// ([`mismatch_code`]), not schema checks.
// SPEC-GAP IDEN-G1
pub fn parse_entry_proof(v: &Value, kind: SetKind, cfg: &IdentityConfig) -> RResult<EntryProof> {
    let member = |d: &str| Refusal::new(codes::WIRE_MEMBER, d.to_string());
    let m = v.as_object().ok_or_else(|| member("set-entry proof is not an object"))?;
    if m.len() != 3 || !["head", "entry", "proof"].iter().all(|k| m.contains_key(k)) {
        return Err(member("set-entry proof must be exactly {head, entry, proof}"));
    }
    let head = m.get("head").unwrap();
    let entry = m.get("entry").unwrap();
    let proof = m.get("proof").unwrap();
    wire_check(head, cfg, SET_HEAD_TYPE).map_err(|r| r.context("set-entry proof head"))?;
    wire_check(entry, cfg, kind.entry_type()).map_err(|r| r.context("set-entry proof entry"))?;
    sl_core::schemas().validate(SET_ENTRY_MERKLE_PROOF, proof).map_err(|e| Refusal::new(codes::WIRE_MEMBER, format!("set-entry proof: {e}")))?;
    let proof = MerkleProof::from_json(proof).map_err(|e| Refusal::new(codes::WIRE_MEMBER, format!("set-entry proof: {e}")))?;
    Ok(EntryProof { kind, head: head.clone(), entry: entry.clone(), proof })
}

/// How the owner of a set (or a signed object's issuer) is resolved and its manifest found.
#[derive(Clone, Debug, Default)]
pub struct OwnerOptions<'a> {
    /// Pinned registration (e.g. `issuer.registration`).
    pub expected_registration: Option<Outpoint>,
    /// Pinned owner policy (e.g. `issuer.owner_policy`).
    pub expected_owner_policy: Option<Value>,
    /// The presented owner manifest (must hash to the confirmed `m.h`, `MANIFEST_MISMATCH`).
    pub owner_manifest: Option<&'a Value>,
    /// Inline manifest channel (`manifests` input: `{sha256 | name: manifest}`), consulted
    /// when no `owner_manifest` is presented; then the snapshot cache.
    pub manifests: Option<&'a Value>,
    /// Journal a new manifest head (SL-IDEN-008) when a journal is supplied (default `false`:
    /// SPEC-03 entry points only *check* journaled heads; see SPEC-GAP IDEN-G14).
    pub record_manifest_head: bool,
    /// Presented origin material for the origin gate.
    pub origin: OriginInputs<'a>,
}

/// Resolve `name` live at tip (writer-verified history, `NAME_*`).
pub fn resolve_owner(view: &ChainView, cfg: &IdentityConfig, name: &str, opts: &OwnerOptions<'_>) -> RResult<ResolvedName> {
    let ro = ResolveOptions {
        expected_registration: opts.expected_registration.clone(),
        expected_owner_policy: opts.expected_owner_policy.clone(),
        max_history_steps: Some(cfg.chain.max_history_steps),
        ..Default::default()
    };
    resolve_name(view, &cfg.chain, name, &ro)
}

/// Verify the owner's manifest against the confirmed `m` pin (SPEC-03 §3.2 / §4): a presented
/// `owner_manifest` must hash to `m.h` (`MANIFEST_MISMATCH`); otherwise the inline `manifests`
/// channel and the snapshot cache are consulted (`MANIFEST_UNAVAILABLE`). Full wire / schema,
/// `seq`, `owner`, `network`, role-policy disjointness and SL-IDEN-008 monotonicity follow
/// (`sl_chain::resolve_manifest`).
// SPEC-GAP IDEN-G3
pub fn resolve_owner_manifest(view: &ChainView, resolved: &ResolvedName, opts: &OwnerOptions<'_>, journal: Option<&mut FencedJournal>) -> RResult<ResolvedManifest> {
    let inline_storage;
    let inline = match opts.owner_manifest {
        Some(m) => {
            let h = sl_core::to_hex(&sl_core::content_addr(m));
            match resolved.value().manifest.as_ref() {
                None => return Err(Refusal::new(codes::MANIFEST_MISMATCH, format!("{}: presented owner_manifest but the name carries no m pin", resolved.name))),
                Some(pin) if pin.h != h => return Err(Refusal::new(codes::MANIFEST_MISMATCH, format!("{}: owner_manifest {h} != confirmed m.h {}", resolved.name, pin.h))),
                Some(_) => {}
            }
            let mut map = Map::new();
            map.insert(h, m.clone());
            inline_storage = Value::Object(map);
            Some(&inline_storage)
        }
        None => opts.manifests,
    };
    let record = opts.record_manifest_head && journal.is_some();
    resolve_manifest(view, resolved, inline, journal, record)
}

/// Options of [`verify_set_entry`].
#[derive(Clone, Debug, Default)]
pub struct SetEntryOptions<'a> {
    pub owner: OwnerOptions<'a>,
    /// Skip the `entry.seal` evaluation (e.g. the caller evaluates it later in its own order).
    pub skip_seal: bool,
    /// Override [`unpinned_code`] (missing `sets[kind]` pin).
    pub unpinned_code: Option<&'static str>,
    /// Override [`mismatch_code`].
    pub mismatch_code: Option<&'static str>,
    /// Ward handling of the origin gate (RUNNERS.md §3.2: `false` for set entries).
    pub forbid_ward: bool,
    /// Run the SPEC-02 §4 consistent observation before resolving the owner (standalone
    /// verification; composite callers observe once themselves).
    pub observe: bool,
}

/// A verified set entry.
#[derive(Clone, Debug)]
pub struct VerifiedSetEntry {
    pub kind: SetKind,
    /// The resolved owner.
    pub resolved: ResolvedName,
    /// The owner's verified manifest.
    pub manifest: ResolvedManifest,
    /// Origin gate outcome for the owner.
    pub origin: OriginGate,
    pub head: Value,
    pub entry: Value,
    /// `H_tag(entry.type, JCS(entry))`.
    pub leaf_digest: [u8; 32],
    /// `(confirmed_height, depth)` of `entry.seal` (if evaluated).
    pub seal: Option<(u64, u64)>,
}

/// Unified chain-anchored set-entry verification (`verify_set_entry`, see the module docs for
/// the exact order).
pub fn verify_set_entry(view: &ChainView, cfg: &IdentityConfig, entry_proof: &Value, kind: SetKind, owner_name: &str, mut journal: Option<&mut FencedJournal>, opts: &SetEntryOptions<'_>) -> RResult<VerifiedSetEntry> {
    let parsed = parse_entry_proof(entry_proof, kind, cfg)?;
    if opts.observe {
        crate::util::observe(view, cfg)?;
    }
    let resolved = resolve_owner(view, cfg, owner_name, &opts.owner)?;
    let gate = origin_gate(view, cfg, &resolved, &opts.owner.origin, opts.forbid_ward, journal.as_deref_mut())?;
    let manifest = resolve_owner_manifest(view, &resolved, &opts.owner, journal.as_deref_mut())?;
    verify_set_entry_anchored(view, cfg, &parsed, resolved, manifest, gate, journal, opts)
}

/// Steps 5–7 of [`verify_set_entry`] for an already resolved owner and verified manifest.
#[allow(clippy::too_many_arguments)]
pub fn verify_set_entry_anchored(
    view: &ChainView,
    cfg: &IdentityConfig,
    parsed: &EntryProof,
    resolved: ResolvedName,
    manifest: ResolvedManifest,
    origin: OriginGate,
    journal: Option<&mut FencedJournal>,
    opts: &SetEntryOptions<'_>,
) -> RResult<VerifiedSetEntry> {
    let kind = parsed.kind;
    let mcode = opts.mismatch_code.unwrap_or(mismatch_code(kind));
    let ucode = opts.unpinned_code.unwrap_or(unpinned_code(kind));
    let mismatch = |d: String| Refusal::new(mcode, format!("{} sets.{}: {d}", resolved.name, kind.as_str()));
    let Some((pin_seq, pin_sha)) = manifest.set_pin(kind.as_str()) else {
        return Err(Refusal::new(ucode, format!("{}: confirmed manifest carries no sets.{} pin", resolved.name, kind.as_str())));
    };
    let head = &parsed.head;
    let entry = &parsed.entry;
    if head.str_of("set_kind") != Some(kind.as_str()) {
        return Err(mismatch(format!("head.set_kind {:?} != {:?}", head.str_of("set_kind"), kind.as_str())));
    }
    if head.str_of("network") != manifest.manifest.str_of("network") || head.str_of("owner") != manifest.manifest.str_of("owner") {
        return Err(mismatch("head (network, owner) != manifest (network, owner)".into()));
    }
    if sl_core::to_hex(&sl_core::content_addr(head)) != pin_sha {
        return Err(mismatch("content_addr(head) != manifest set pin sha256".into()));
    }
    if head.u64_of("seq") != Some(pin_seq) {
        return Err(mismatch(format!("head.seq {:?} != manifest set pin seq {pin_seq}", head.u64_of("seq"))));
    }
    if entry.str_of("network") != head.str_of("network") || entry.str_of("owner") != head.str_of("owner") {
        return Err(mismatch("entry (network, owner) != head (network, owner)".into()));
    }
    let leaf = set_leaf_digest(entry).map_err(|e| mismatch(e.to_string()))?;
    let root = head.str_of("merkle_root").and_then(sl_core::hex32).ok_or_else(|| mismatch("head.merkle_root malformed".into()))?;
    verify_set_entry_proof(&parsed.proof, kind.depth(), &leaf, &root).map_err(|e| mismatch(format!("Merkle inclusion: {e}")))?;
    // SL-IDEN-003: a disclosed bip340 auth / device key joins the disjointness context.
    if matches!(kind, SetKind::Auth | SetKind::Devices) && key_spec_alg(entry) == Some(Alg::Bip340) {
        if let Some(k) = entry.str_of("key") {
            let disclosed = DisclosedKeys { role_policies: manifest.role_policies.clone(), entry_keys: vec![k.to_string()] };
            check_disjointness(resolved.value(), Some(resolved.owner_policy()), &disclosed)?;
        }
    }
    let seal = match (entry.get("seal"), opts.skip_seal) {
        (Some(s), false) => Some(check_seal(view, cfg, s, journal)?),
        _ => None,
    };
    Ok(VerifiedSetEntry { kind, resolved, manifest, origin, head: head.clone(), entry: entry.clone(), leaf_digest: leaf, seal })
}

/// A revocable seal unspent at `>= max(required_depth, operator_min_depth)`; with a journal a
/// persisted closure refuses and a newly observed spend is durably closed (`SEAL_SPENT`).
pub fn check_seal(view: &ChainView, cfg: &IdentityConfig, seal: &Value, journal: Option<&mut FencedJournal>) -> RResult<(u64, u64)> {
    let depth = cfg.seal_depth();
    match journal {
        Some(j) => evaluate_seal_journaled(view, &cfg.chain, seal, depth, j),
        None => evaluate_seal(view, &cfg.chain, seal, depth)?.into_result(),
    }
}

// ---------------------------------------------------------------------------
// CertEntryProof
// ---------------------------------------------------------------------------

/// `true` iff the cert entry commits exactly this statement: `(network, owner = issuer.name,
/// statement_kind, statement_id = id(statement), statement_content_addr =
/// content_addr(statement), seq)`.
pub fn cert_entry_matches(entry: &Value, statement: &Value) -> bool {
    let p = sl_core::payload_of(statement);
    entry.str_of("network") == p.str_of("network")
        && entry.str_of("owner") == p.get("issuer").and_then(|i| i.str_of("name"))
        && entry.str_of("statement_kind") == p.str_of("statement_kind")
        && entry.str_of("statement_id") == Some(sl_core::to_hex(&sl_core::object_id(statement)).as_str())
        && entry.str_of("statement_content_addr") == Some(sl_core::to_hex(&sl_core::content_addr(statement)).as_str())
        && entry.u64_of("seq").is_some()
        && entry.u64_of("seq") == p.u64_of("seq")
}

/// Options of [`verify_cert_entry_proof`].
#[derive(Clone, Debug, Default)]
pub struct CertEntryOptions<'a> {
    /// Owner resolution / manifest (the owner is `statement.issuer`).
    pub owner: OwnerOptions<'a>,
    /// Options of the full statement verification.
    pub statement: crate::statement::StatementOptions<'a>,
}

/// A verified `CertEntryProof` and its statement.
#[derive(Clone, Debug)]
pub struct VerifiedCertEntry {
    pub set_entry: VerifiedSetEntry,
    pub statement: crate::statement::VerifiedStatement,
}

/// `verify_cert_entry_proof(cert_proof, statement, chain, ...)` (SPEC-03 §3.1 `certs`,
/// RUNNERS.md §4.2): statement wire validity (`WIRE_*`), `verify_set_entry("certs")` for the
/// statement issuer, the entry/statement binding ([`cert_entry_matches`],
/// `MANIFEST_MISMATCH`), then the full [`crate::verify_statement`].
pub fn verify_cert_entry_proof(view: &ChainView, cfg: &IdentityConfig, cert_proof: &Value, statement: &Value, mut journal: Option<&mut FencedJournal>, opts: &CertEntryOptions<'_>) -> RResult<VerifiedCertEntry> {
    let w = wire_check(statement, cfg, crate::statement::STATEMENT_TYPE)?;
    let issuer = w.payload().get("issuer").cloned().unwrap_or(Value::Null);
    let issuer_name = issuer.str_of("name").unwrap_or_default().to_string();
    let mut owner = opts.owner.clone();
    owner.expected_registration = issuer.get("registration").and_then(Outpoint::from_value);
    owner.expected_owner_policy = issuer.get("owner_policy").cloned();
    let so = SetEntryOptions { owner, observe: true, ..Default::default() };
    let se = verify_set_entry(view, cfg, cert_proof, SetKind::Certs, &issuer_name, journal.as_deref_mut(), &so)?;
    if !cert_entry_matches(&se.entry, statement) {
        return Err(Refusal::new(codes::MANIFEST_MISMATCH, "CertEntry does not commit the presented statement"));
    }
    let vs = crate::statement::verify_statement(view, cfg, statement, journal, &opts.statement)?;
    Ok(VerifiedCertEntry { set_entry: se, statement: vs })
}

// ---------------------------------------------------------------------------
// MemberEntryProof
// ---------------------------------------------------------------------------

/// `true` iff the member entry pins exactly `member_pin` (`NamePin`: `name`, `registration`,
/// canonical `owner_policy`).
pub fn member_entry_matches(entry: &Value, member_pin: &Value) -> bool {
    let jcs = |v: Option<&Value>| v.map(Value::to_jcs);
    entry.str_of("name").is_some()
        && entry.str_of("name") == member_pin.str_of("name")
        && jcs(entry.get("registration")) == jcs(member_pin.get("registration"))
        && jcs(entry.get("owner_policy")) == jcs(member_pin.get("owner_policy"))
}

/// `verify_member_entry_proof(...)` (RUNNERS.md §4.2): `verify_set_entry("members")` for the
/// operator, exact `NamePin` equality with `member_pin` (`MANIFEST_MISMATCH`), and the member
/// seal at `>= operator_min_depth` (`SEAL_SPENT` / `SEAL_UNAVAILABLE`).
pub fn verify_member_entry_proof(view: &ChainView, cfg: &IdentityConfig, member_proof: &Value, member_pin: &Value, operator_name: &str, mut journal: Option<&mut FencedJournal>, opts: &SetEntryOptions<'_>) -> RResult<VerifiedSetEntry> {
    let o = SetEntryOptions { skip_seal: true, ..opts.clone() };
    let mut se = verify_set_entry(view, cfg, member_proof, SetKind::Members, operator_name, journal.as_deref_mut(), &o)?;
    if !member_entry_matches(&se.entry, member_pin) {
        return Err(Refusal::new(codes::MANIFEST_MISMATCH, "MemberEntry does not pin the requested member NamePin"));
    }
    if !opts.skip_seal {
        if let Some(s) = se.entry.get("seal").cloned() {
            se.seal = Some(check_seal(view, cfg, &s, journal)?);
        }
    }
    Ok(se)
}
