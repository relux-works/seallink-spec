//! SPEC-07 §2 replaceable services and exclusive cut-over (`SL-SERV-002`, `SL-SERV-003`):
//! `verify_migration` for `mode = "stage"` and `mode = "activate"` (the normative default).
//!
//! # Order ([`verify_migration`])
//!
//! 1. optional module `service-migration` enabled, else `ACTION_UNSUPPORTED` with zero journal
//!    writes ([`migration_gate`]);
//! 2. `mode ∈ {"stage", "activate"}` (`SERVICE_MIGRATION_INVALID`);
//! 3. a `ChainView` is present (`SERVICE_MIGRATION_INVALID`);
//! 4. `seallink-migration/1` wire pipeline (`WIRE_*`) and `(network, genesis)` pins
//!    (`CHAIN_MISMATCH`);
//! 5. `local_executor_pin` FIRST: mandatory for `activate`, optional for `stage`; it must be a
//!    `NamePin` equal to `migration.dest_executor` (`GRANT_EXECUTOR_MISMATCH`);
//! 6. closed `MigrationExportBundle` schema (`SERVICE_MIGRATION_INVALID`);
//! 7. consistent chain observation (`CHAIN_*`) and, when a journal is supplied, its partition and
//!    continuity (`JOURNAL_*`);
//! 8. source signature: `source_executor` resolved live (`NAME_*`), its confirmed manifest
//!    (`MANIFEST_*`) declares `service.receipt_key` (`SERVICE_MIGRATION_INVALID`), and the
//!    migration is signed by exactly that key (`WIRE_SIGNATURE`);
//! 9. canonical `MigrationInventory` allowlist + commitment ([`crate::inventory::check_inventory`],
//!    `SERVICE_MIGRATION_INVALID`).
//!
//! `stage` stops here: zero journal writes, zero effects on imported state. `activate` then
//! requires ALL four proofs in order:
//!
//! * (a) a valid source-signed `migration-fence` statement matching
//!   `(migration_id, holder, dest_executor, source_journal_pos, source_journal_commitment,
//!   inventory_sha256)` and every `predecessor_grant_seals[]` entry confirmed spent on the
//!   active chain at depth `>= operator_min_depth` with a matching compiled script
//!   (`SERVICE_MIGRATION_INVALID`);
//! * (b) holder assent: `seallink-assent/1` with `target_type = "seallink-migration/1"`,
//!   `target_id = id(migration)`, `party_name = holder.name`, fresh at `now`
//!   (`SERVICE_MIGRATION_INVALID`); the holder resolved live (`NAME_*`) and passed through the
//!   origin gate (`ORIGIN_UNVERIFIED`, `ORIGIN_BINDING_INVALID`, ...); an autonomous holder signs
//!   with its confirmed `link.grant` (`SERVICE_MIGRATION_INVALID`), a ward holder through
//!   `guardian_approvals[]` with `event_class = "custody_change"` (SL-ORIG-006 codes);
//! * (c) the holder's confirmed manifest (`MANIFEST_*`) pins `dest_executor`'s exact `NamePin`
//!   for `service_type` (`SERVICE_PROVIDER_UNBOUND`);
//! * (d) a valid `dest_executor`-signed `migration-accept` statement (issuer == `dest_executor`
//!   == `local_executor_pin`, subject `{migration_id, holder, source_executor,
//!   inventory_sha256}`) and no applied `migration_id` in the journal
//!   (`SERVICE_MIGRATION_INVALID`).
//!
//! Only then is ONE `migration-applied` `JournalEntry` appended.

use crate::inventory::{check_export_bundle_schema, check_inventory};
use crate::statement::{verify_fence_statement, verify_receipt_key_statement};
use crate::util::{fail, id_hex, is_name_pin, name_pin_eq, present, receipt_key_policy, recode, verify_bound_signatures};
use sl_chain::{evaluate_parsed_seal, ChainView, FencedJournal, Outpoint, ResolveOptions, ResolvedName, RoleOptions, Seal, SealState};
use sl_core::{codes, Value};
use sl_crypto::{PolicyKind, SetOpts};
use sl_exec::ExecOptions;
use sl_journal::{RResult, Refusal};
use sl_origin::{ApprovalOptions, EventClass, GateOptions, GateOutcome};

/// The optional module tag.
pub const MIGRATION_MODULE: &str = "service-migration";
/// `seallink-migration/1`.
pub const MIGRATION_TYPE: &str = "seallink-migration/1";
/// `seallink-assent/1`.
pub const ASSENT_TYPE: &str = "seallink-assent/1";
/// Maximum assent lifetime / age (SPEC-05 §2.2 item 1: `<= 72` hours).
pub const MAX_ASSENT_SECS: u64 = 259_200;

/// Migration verification mode (SPEC-07 §2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationMode {
    /// Step 1: staging before source fencing; zero journal writes.
    Stage,
    /// Step 4: activation with all four proofs and the `migration-applied` entry.
    Activate,
}

impl MigrationMode {
    /// Parse `"stage"` / `"activate"`; anything else (including RUNNERS.md's `"fence"`) is
    /// unknown (`SERVICE_MIGRATION_INVALID`).
    // SPEC-GAP SERV-G8
    pub fn parse(s: &str) -> Option<MigrationMode> {
        match s {
            "stage" => Some(MigrationMode::Stage),
            "activate" => Some(MigrationMode::Activate),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            MigrationMode::Stage => "stage",
            MigrationMode::Activate => "activate",
        }
    }
}

/// Inputs of [`verify_migration`] (RUNNERS.md §4.6 `migration`).
#[derive(Clone, Copy, Debug)]
pub struct MigrationRequest<'a> {
    /// `seallink-migration/1` envelope signed by the source `service.receipt_key`.
    pub migration: &'a Value,
    /// `MigrationExportBundle`.
    pub export_bundle: &'a Value,
    /// Requested mode (verbatim; default `"activate"`).
    pub mode: &'a str,
    /// This destination executor's own `NamePin`.
    pub local_executor_pin: Option<&'a Value>,
    /// Holder `seallink-assent/1` (falls back to `export_bundle.holder_assent`).
    pub holder_assent: Option<&'a Value>,
    /// Destination `migration-accept` statement (falls back to `export_bundle.dest_accept_stmt`).
    pub dest_accept_stmt: Option<&'a Value>,
    /// Inline manifest channel (`content_addr -> manifest`).
    pub manifests: Option<&'a Value>,
    /// Holder origin material.
    pub origin_bundle: Option<&'a Value>,
    pub origin_bundles_by_oid: Option<&'a Value>,
}

/// A verified migration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMigration {
    pub mode: MigrationMode,
    pub migration_id: String,
    /// `id(seallink-migration/1)` hex.
    pub object_id: String,
    pub holder_name: String,
    pub source_name: String,
    pub dest_name: String,
    pub inventory_sha256: String,
    /// Holder is a verified ward (activate only).
    pub holder_is_ward: bool,
    /// Journal position of the appended `migration-applied` entry (activate only).
    pub applied_pos: Option<u64>,
}

fn invalid<T>(d: impl Into<String>) -> RResult<T> {
    fail(codes::SERVICE_MIGRATION_INVALID, d)
}

/// Step 1 module gate: `ACTION_UNSUPPORTED` (fail closed, zero journal writes) unless the
/// verifier declares `service-migration` (SPEC-07 §2.2, CONFORMANCE.md §1.1).
pub fn migration_gate(opts: &ExecOptions) -> RResult<()> {
    if !opts.module_enabled(MIGRATION_MODULE) {
        return fail(codes::ACTION_UNSUPPORTED, "service-migration module not enabled");
    }
    Ok(())
}

/// Resolve a `NamePin` live at tip (writer-verified, pinned registration and owner policy).
fn resolve_pin(view: &ChainView, opts: &ExecOptions, pin: &Value) -> RResult<ResolvedName> {
    let name = pin.str_of("name").unwrap_or_default();
    let ro = ResolveOptions {
        expected_registration: pin.get("registration").and_then(Outpoint::from_value),
        expected_owner_policy: pin.get("owner_policy").cloned(),
        max_history_steps: Some(opts.chain.max_history_steps),
        defer_rebind_frames: true,
        ..Default::default()
    };
    sl_chain::resolve_name(view, &opts.chain, name, &ro)
}

/// Verify a `seallink-migration/1` cut-over (see the module docs for the exact order).
///
/// Resolution, chain, manifest and origin refusals of the migration, its source and its holder
/// propagate with their own codes; the content of the four activation proofs (statements
/// including their inner failures, assent, predecessor seals, inventory) and a missing source
/// `service.receipt_key` refuse `SERVICE_MIGRATION_INVALID`.
// SPEC-GAP SERV-G12
pub fn verify_migration(view: Option<&ChainView>, opts: &ExecOptions, mut journal: Option<&mut FencedJournal>, req: &MigrationRequest<'_>) -> RResult<VerifiedMigration> {
    migration_gate(opts)?;
    let Some(mode) = MigrationMode::parse(req.mode) else {
        return invalid(format!("unknown migration mode {:?}", req.mode));
    };
    let Some(view) = view else {
        return invalid("migration verification requires a live ChainView");
    };
    // Step 4: wire + chain pins.
    let w = sl_wire::verify_wire_value(req.migration, &opts.wire_typed(MIGRATION_TYPE)).map_err(Refusal::from)?;
    let mp = w.payload().clone();
    if mp.str_of("network") != Some(opts.chain.pinned_network.as_str()) || mp.str_of("genesis") != Some(opts.chain.pinned_genesis.as_str()) {
        return fail(codes::CHAIN_MISMATCH, format!("migration bound to ({:?}, {:?}) != pinned chain", mp.str_of("network"), mp.str_of("genesis")));
    }
    let object_id = sl_core::to_hex(&w.object_id());
    let dest = mp.get("dest_executor").cloned().unwrap_or(Value::Null);
    let source = mp.get("source_executor").cloned().unwrap_or(Value::Null);
    let holder = mp.get("holder").cloned().unwrap_or(Value::Null);
    // Step 5: local executor pin FIRST.
    match present(req.local_executor_pin) {
        None if mode == MigrationMode::Activate => return fail(codes::GRANT_EXECUTOR_MISMATCH, "activate requires local_executor_pin"),
        Some(pin) if !is_name_pin(pin) || !name_pin_eq(pin, &dest) => return fail(codes::GRANT_EXECUTOR_MISMATCH, "migration.dest_executor != local_executor_pin"),
        _ => {}
    }
    // Step 6: closed export bundle.
    check_export_bundle_schema(req.export_bundle)?;
    // Step 7: observation and journal.
    let now = sl_exec::invoke::observe(view, opts, 1, &[req.migration])?;
    if let Some(j) = journal.as_deref_mut() {
        sl_exec::invoke::check_journal(j, opts)?;
    }
    // Step 8: source signature.
    let source_resolved = resolve_pin(view, opts, &source)?;
    let sm = sl_chain::resolve_manifest(view, &source_resolved, req.manifests, journal.as_deref_mut(), false)?;
    let Some(rk) = sm.manifest.get("service").and_then(|s| s.str_of("receipt_key")) else {
        return invalid(format!("{}: confirmed manifest declares no service.receipt_key", source_resolved.name));
    };
    verify_bound_signatures(req.migration, &receipt_key_policy(rk), "seallink-migration/1")?;
    // Step 9: inventory.
    check_inventory(req.export_bundle, &mp)?;
    let migration_id = mp.str_of("migration_id").unwrap_or_default().to_string();
    let mut out = VerifiedMigration {
        mode,
        migration_id: migration_id.clone(),
        object_id: object_id.clone(),
        holder_name: holder.str_of("name").unwrap_or_default().to_string(),
        source_name: source.str_of("name").unwrap_or_default().to_string(),
        dest_name: dest.str_of("name").unwrap_or_default().to_string(),
        inventory_sha256: mp.str_of("inventory_sha256").unwrap_or_default().to_string(),
        holder_is_ward: false,
        applied_pos: None,
    };
    if mode == MigrationMode::Stage {
        return Ok(out);
    }
    let Some(journal) = journal else {
        return invalid("activate requires the destination FencedJournal");
    };
    // (a) fence + predecessor closure.
    proof_a_fence(view, opts, req, &mp, journal)?;
    // (b) holder assent + origin binding.
    let holder_resolved = resolve_pin(view, opts, &holder)?;
    out.holder_is_ward = proof_b_holder_assent(view, opts, req, &holder, &holder_resolved, &object_id, now, journal)?;
    // (c) confirmed provider pin.
    let hm = sl_chain::resolve_manifest(view, &holder_resolved, req.manifests, Some(journal), false)?;
    let st = mp.str_of("service_type");
    let pinned = hm.manifest.arr_of("providers").iter().any(|p| p.str_of("service_type") == st && p.get("provider").is_some_and(|pp| name_pin_eq(pp, &dest)));
    if !pinned {
        return fail(codes::SERVICE_PROVIDER_UNBOUND, format!("holder {} confirmed manifest does not pin dest_executor {} for {st:?}", holder_resolved.name, out.dest_name));
    }
    // (d) destination acceptance + uniqueness.
    let accept = present(req.dest_accept_stmt).or_else(|| present(req.export_bundle.get("dest_accept_stmt")));
    let Some(accept) = accept else {
        return invalid("activate requires the dest_executor migration-accept statement");
    };
    let local = present(req.local_executor_pin).unwrap_or(&dest);
    let va = verify_receipt_key_statement(view, opts, accept, "migration-accept", local, req.manifests, Some(journal)).map_err(recode(codes::SERVICE_MIGRATION_INVALID, "migration-accept"))?;
    let s = &va.subject;
    let subject_ok = s.str_of("migration_id") == Some(migration_id.as_str())
        && s.get("holder").is_some_and(|h| name_pin_eq(h, &holder))
        && s.get("source_executor").is_some_and(|x| name_pin_eq(x, &source))
        && s.str_of("inventory_sha256") == mp.str_of("inventory_sha256");
    if !subject_ok {
        return invalid("migration-accept subject != {migration_id, holder, source_executor, inventory_sha256}");
    }
    if journal.state().migrations_applied.contains(&migration_id) {
        return invalid(format!("migration_id {migration_id} already applied in FencedJournal"));
    }
    // Apply.
    let body = sl_core::obj! {
        "migration_id" => migration_id.as_str(),
        "holder_name" => out.holder_name.as_str(),
        "source_name" => out.source_name.as_str(),
        "inventory_sha256" => out.inventory_sha256.as_str(),
        "recorded_at" => now
    };
    let a = journal.append("migration-applied", body)?;
    out.applied_pos = Some(a.pos);
    Ok(out)
}

/// Proof (a): signed `migration-fence` + confirmed spend of every predecessor grant seal.
fn proof_a_fence(view: &ChainView, opts: &ExecOptions, req: &MigrationRequest<'_>, mp: &Value, journal: &mut FencedJournal) -> RResult<()> {
    let Some(fence) = present(req.export_bundle.get("fencing_statement")) else {
        return invalid("activate requires a source-signed migration-fence statement (source not fenced)");
    };
    let source = mp.get("source_executor").cloned().unwrap_or(Value::Null);
    let vf = verify_fence_statement(view, opts, fence, &source, req.manifests, Some(journal)).map_err(recode(codes::SERVICE_MIGRATION_INVALID, "migration-fence"))?;
    let s = &vf.subject;
    let eb = req.export_bundle;
    let ok = s.str_of("migration_id") == mp.str_of("migration_id")
        && s.get("holder").zip(mp.get("holder")).is_some_and(|(a, b)| name_pin_eq(a, b))
        && s.get("dest_executor").zip(mp.get("dest_executor")).is_some_and(|(a, b)| name_pin_eq(a, b))
        && s.u64_of("source_journal_pos").is_some()
        && s.u64_of("source_journal_pos") == eb.u64_of("source_journal_pos")
        && s.str_of("source_journal_commitment") == eb.str_of("source_journal_commitment")
        && s.str_of("inventory_sha256") == mp.str_of("inventory_sha256");
    if !ok {
        return invalid("migration-fence subject does not match (migration_id, holder, dest_executor, source_journal_pos, source_journal_commitment, inventory_sha256)");
    }
    let min_depth = opts.chain.effective_depth(1);
    for (i, sv) in s.arr_of("predecessor_grant_seals").iter().enumerate() {
        let seal = Seal::from_value(sv).map_err(recode(codes::SERVICE_MIGRATION_INVALID, &format!("predecessor_grant_seals[{i}]")))?;
        match evaluate_parsed_seal(view, &opts.chain, &seal, 1) {
            SealState::Revoked(sp) if sp.confirmed && sp.depth >= min_depth => {}
            SealState::Revoked(sp) => {
                return invalid(format!("predecessor_grant_seals[{i}] spend {:?} not confirmed at depth >= {min_depth} (confirmed {}, depth {})", sp.spend_txid, sp.confirmed, sp.depth));
            }
            SealState::Unspent { .. } => return invalid(format!("predecessor_grant_seals[{i}] still unspent (a closing receipt is not revocation)")),
            SealState::Unavailable(r) => return invalid(format!("predecessor_grant_seals[{i}] unverifiable: {r}")),
        }
    }
    Ok(())
}

/// Proof (b): holder assent and exact origin binding. Returns `true` for a ward holder.
#[allow(clippy::too_many_arguments)]
fn proof_b_holder_assent(view: &ChainView, opts: &ExecOptions, req: &MigrationRequest<'_>, holder: &Value, resolved: &ResolvedName, migration_object_id: &str, now: u64, journal: &mut FencedJournal) -> RResult<bool> {
    let assent = present(req.holder_assent).or_else(|| present(req.export_bundle.get("holder_assent")));
    let Some(assent) = assent else {
        return invalid("activate requires the holder seallink-assent/1");
    };
    let w = sl_wire::verify_wire_value(assent, &opts.wire_typed(ASSENT_TYPE)).map_err(|e| recode(codes::SERVICE_MIGRATION_INVALID, "holder_assent")(Refusal::from(e)))?;
    let p = w.payload();
    if p.str_of("network") != Some(opts.chain.pinned_network.as_str()) || p.str_of("genesis") != Some(opts.chain.pinned_genesis.as_str()) {
        return invalid("holder_assent bound to a different chain");
    }
    if p.str_of("target_type") != Some(MIGRATION_TYPE) {
        return invalid(format!("holder_assent.target_type {:?} != {MIGRATION_TYPE}", p.str_of("target_type")));
    }
    if p.str_of("target_id") != Some(migration_object_id) {
        return invalid("holder_assent.target_id != id(seallink-migration/1)");
    }
    if p.str_of("party_name") != holder.str_of("name") {
        return invalid("holder_assent.party_name != migration.holder.name");
    }
    // SPEC-GAP SERV-G4
    let (ia, ea) = (p.u64_of("issued_at").unwrap_or(u64::MAX), p.u64_of("expires_at").unwrap_or(0));
    if !(ia <= now && now < ea) || ea - ia > MAX_ASSENT_SECS {
        return invalid(format!("holder_assent window [{ia}, {ea}) not fresh at now {now}"));
    }
    // Origin gate (exact effective binding == holder).
    let ocfg = opts.origin_config();
    let bundles = sl_identity::OriginInputs { origin_bundle: req.origin_bundle, origin_bundles_by_oid: req.origin_bundles_by_oid };
    let bundle = bundles.bundle_for(sl_origin::detect_origin_id(resolved));
    // SPEC-GAP SERV-G5
    let gate = sl_origin::origin_gate(view, &ocfg, Some(resolved), bundle, &GateOptions::live(false), Some(journal))?;
    if let GateOutcome::Origin(st) = &gate {
        if let Some(b) = &st.binding {
            let eff = sl_core::obj! { "name" => b.name.as_str(), "registration" => b.registration.to_value(), "owner_policy" => b.owner_policy.to_json() };
            if !name_pin_eq(&eff, holder) {
                return fail(codes::ORIGIN_BINDING_INVALID, "origin effective_binding != migration.holder NamePin");
            }
        }
        if st.is_ward() {
            let ao = ApprovalOptions { derived_class: Some(EventClass::CustodyChange), write_closures: true, ..Default::default() };
            sl_origin::verify_guardian_approvals(view, &ocfg, st, assent, &ao, Some(journal))?;
            return Ok(true);
        }
    }
    // Autonomous holder: BIP-340 assent under the confirmed `link.grant`.
    let Some(sig_policy) = assent.get("signatures").and_then(|s| s.get("policy")).cloned() else {
        return invalid("autonomous holder assent must carry signatures (not guardian_approvals)");
    };
    let role = sl_chain::resolve_role_policy(view, resolved, "grant", &RoleOptions { presented_role_policy: Some(sig_policy.clone()), ..Default::default() }, None, false)
        .map_err(recode(codes::SERVICE_MIGRATION_INVALID, "holder link.grant"))?;
    if role.policy.to_jcs() != sig_policy.to_jcs() {
        return invalid("holder_assent signatures.policy != holder link.grant policy");
    }
    let pol = sl_crypto::policy_from_value(&role.policy).map_err(|c| Refusal::new(codes::SERVICE_MIGRATION_INVALID, format!("holder link.grant policy: {}", c.as_str())))?;
    sl_crypto::verify_envelope(assent, Some(&pol), &SetOpts { kind: PolicyKind::Threshold, ..Default::default() }).map_err(|c| Refusal::new(codes::SERVICE_MIGRATION_INVALID, format!("holder_assent signatures: {}", c.as_str())))?;
    let lineage = sl_chain::select_lineage(view, &resolved.name, Some(&resolved.registration))?;
    let genesis = view.genesis.clone().unwrap_or_else(|| opts.chain.pinned_genesis.clone());
    sl_chain::check_compromise(view, &genesis, &resolved.name, lineage, "grant", &role.policy, resolved.eval_height, Some(journal), true)?;
    Ok(false)
}

/// `id(seallink-migration/1)` hex of a migration envelope.
pub fn migration_object_id(migration: &Value) -> String {
    id_hex(migration)
}
