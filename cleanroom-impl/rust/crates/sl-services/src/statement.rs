//! Provider-signed `seallink-statement/1` objects of the service-migration module
//! (`migration-fence`, `migration-accept`, SPEC-07 §2.2 steps 2 and 4 (a)/(d)).
//!
//! * `migration-fence` uses the SPEC-03 entry point `sl_identity::verify_statement`, whose
//!   signer class for this kind is the issuer's confirmed manifest `service.receipt_key`.
//! * `migration-accept` is verified by [`verify_receipt_key_statement`]: the vectors sign it with
//!   the destination's confirmed manifest `service.receipt_key` (SPEC-GAP SERV-G1), which the
//!   SPEC-03 `link.grant`-only signer class of `verify_statement` does not accept.

use crate::util::{fail, name_pin_eq, receipt_key_policy, verify_bound_signatures};
use sl_chain::{ChainView, FencedJournal, Outpoint};
use sl_core::{codes, Value};
use sl_exec::ExecOptions;
use sl_identity::{OriginInputs, OwnerOptions, StatementOptions, STATEMENT_TYPE};
use sl_journal::{RResult, Refusal};

/// A verified provider statement.
#[derive(Clone, Debug)]
pub struct VerifiedProviderStatement {
    /// `id(statement)` hex.
    pub statement_id: String,
    /// `payload.subject`.
    pub subject: Value,
}

/// Verify a `migration-fence` statement through `sl_identity::verify_statement` (wire, chain
/// observation, pins, `not_before <= now < not_after`, issuer resolution and origin gate,
/// `service.receipt_key` binding, optional seal), then require `statement_kind` and the exact
/// issuer `NamePin` (`SERVICE_MIGRATION_INVALID`).
pub fn verify_fence_statement(view: &ChainView, opts: &ExecOptions, stmt: &Value, expected_issuer: &Value, manifests: Option<&Value>, journal: Option<&mut FencedJournal>) -> RResult<VerifiedProviderStatement> {
    let p = sl_core::payload_of(stmt);
    if p.str_of("statement_kind") != Some("migration-fence") {
        return fail(codes::SERVICE_MIGRATION_INVALID, format!("fencing_statement.statement_kind {:?} != migration-fence", p.str_of("statement_kind")));
    }
    if !p.get("issuer").is_some_and(|i| name_pin_eq(i, expected_issuer)) {
        return fail(codes::SERVICE_MIGRATION_INVALID, "fencing_statement.issuer != migration.source_executor NamePin");
    }
    let icfg = opts.identity_config();
    let so = StatementOptions { owner: OwnerOptions { manifests, record_manifest_head: false, ..Default::default() }, ..Default::default() };
    let v = sl_identity::verify_statement(view, &icfg, stmt, journal, &so)?;
    if v.signer != sl_identity::SignerClass::ReceiptKey {
        return fail(codes::SERVICE_MIGRATION_INVALID, "migration-fence not authorized by the source service.receipt_key");
    }
    Ok(VerifiedProviderStatement { statement_id: v.statement_id, subject: p.get("subject").cloned().unwrap_or(Value::Null) })
}

/// Verify a provider statement signed by its issuer's confirmed manifest `service.receipt_key`:
///
/// 1. SPEC-01 §7 wire pipeline as `seallink-statement/1` (Step 7b `service-migration` gate);
/// 2. `statement_kind == kind`, `issuer` equals `expected_issuer` exactly (`NamePin`);
/// 3. a privileged kind is never device-signed (`DEVICE_UNAUTHORIZED`);
/// 4. consistent chain observation, `(network, genesis)` pins (`CHAIN_*`);
/// 5. `not_before <= now < not_after` (`INVOKE_TIME_INVALID`);
/// 6. issuer resolved live pinned to `(registration, owner_policy)` (`NAME_*`), origin gate with
///    `forbid_ward = true`;
/// 7. the issuer's confirmed manifest (`MANIFEST_*`) declares `service.receipt_key` and the
///    statement is signed by exactly that key (`WIRE_SIGNATURE`);
/// 8. optional `payload.seal` unspent (`SEAL_SPENT` / `SEAL_UNAVAILABLE`).
// SPEC-GAP SERV-G1
pub fn verify_receipt_key_statement(view: &ChainView, opts: &ExecOptions, stmt: &Value, kind: &str, expected_issuer: &Value, manifests: Option<&Value>, mut journal: Option<&mut FencedJournal>) -> RResult<VerifiedProviderStatement> {
    let icfg = opts.identity_config();
    let w = sl_identity::util::wire_check(stmt, &icfg, STATEMENT_TYPE)?;
    let p = w.payload().clone();
    if p.str_of("statement_kind") != Some(kind) {
        return fail(codes::SERVICE_MIGRATION_INVALID, format!("statement_kind {:?} != {kind}", p.str_of("statement_kind")));
    }
    let issuer = p.get("issuer").cloned().unwrap_or(Value::Null);
    if !name_pin_eq(&issuer, expected_issuer) {
        return fail(codes::SERVICE_MIGRATION_INVALID, format!("{kind} issuer != expected provider NamePin"));
    }
    if stmt.get("signatures").and_then(|s| s.get("policy")).is_some_and(|pol| pol.get("alg").is_some()) {
        return fail(codes::DEVICE_UNAUTHORIZED, format!("{kind} statements are never device-signed"));
    }
    let obs = sl_identity::util::observe(view, &icfg)?;
    sl_identity::util::check_chain_pin(&p, &icfg)?;
    let (nb, na) = (p.u64_of("not_before").unwrap_or(u64::MAX), p.u64_of("not_after").unwrap_or(0));
    if !(nb <= obs.now && obs.now < na) {
        return fail(codes::INVOKE_TIME_INVALID, format!("{kind} window [{nb}, {na}) does not contain now {}", obs.now));
    }
    let name = issuer.str_of("name").unwrap_or_default().to_string();
    let owner = OwnerOptions {
        expected_registration: issuer.get("registration").and_then(Outpoint::from_value),
        expected_owner_policy: issuer.get("owner_policy").cloned(),
        manifests,
        record_manifest_head: false,
        ..Default::default()
    };
    let resolved = sl_identity::resolve_owner(view, &icfg, &name, &owner)?;
    sl_identity::origin_gate(view, &icfg, &resolved, &OriginInputs::default(), true, journal.as_deref_mut())?;
    let m = sl_identity::resolve_owner_manifest(view, &resolved, &owner, journal.as_deref_mut())?;
    let Some(rk) = m.manifest.get("service").and_then(|s| s.str_of("receipt_key")) else {
        return fail(codes::WIRE_SIGNATURE, format!("{name}: confirmed manifest declares no service.receipt_key"));
    };
    verify_bound_signatures(stmt, &receipt_key_policy(rk), kind)?;
    if let Some(seal) = p.get("seal") {
        sl_identity::check_seal(view, &icfg, seal, journal).map_err(|r: Refusal| r.context(format!("{kind} seal")))?;
    }
    Ok(VerifiedProviderStatement { statement_id: sl_core::to_hex(&w.object_id()), subject: p.get("subject").cloned().unwrap_or(Value::Null) })
}
