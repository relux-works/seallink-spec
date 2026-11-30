//! Runners for SPEC-07 migration & federation (sl-services), RUNNERS.md §4.6: `migration`,
//! `federation`.
//!
//! Both build a fresh verifier from the RUNNERS.md §2 defaults (+ §2.1 module selection), check
//! the optional module gate BEFORE the runner `journal` snapshot is materialized (a disabled
//! module refuses `ACTION_UNSUPPORTED` with zero journal writes whatever the journal holds),
//! then call the `sl-services` entry point with `chain = null` / an absent `journal` passed
//! through as `None`.

use crate::case::Case;
use crate::outcome::Outcome;
use crate::registry::Registry;
use crate::runners::exec::{exec_options, refusal};
use sl_chain::{ChainView, FencedJournal};
use sl_core::Value;
use sl_services::{federation_gate, migration_gate, verify_federation_disclosure, verify_migration, FederationRequest, MigrationRequest};

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("migration", run_migration);
    reg.register("federation", run_federation);
}

fn present<'a>(case: &'a Case, key: &str) -> Option<&'a Value> {
    case.input(key).filter(|v| !v.is_null())
}

fn view_of(case: &Case) -> Option<ChainView> {
    present(case, "chain").map(ChainView::from_value)
}

fn journal_of(case: &Case) -> Result<Option<FencedJournal>, Outcome> {
    match present(case, "journal") {
        None => Ok(None),
        Some(j) => FencedJournal::from_value(j).map(Some).map_err(refusal),
    }
}

/// Opt-in diagnostics: `SL_SERVICES_TRACE=1` prints every case's outcome and detail to stderr.
fn trace(case: &Case, out: &Outcome) {
    if std::env::var_os("SL_SERVICES_TRACE").is_some() {
        eprintln!("[{}] {} -> {} :: {}", case.runner, case.id, out, out.detail);
    }
}

fn zero_writes(case: &Case, j: Option<&FencedJournal>, out: Outcome) -> Outcome {
    trace(case, &out);
    if case.input_bool_or("expect_zero_writes", false) {
        if let Some(w) = j.map(FencedJournal::writes).filter(|w| *w != 0) {
            return Outcome::harness_error(format!("expected zero journal writes, got {w} ({out})"));
        }
    }
    out
}

/// `migration`: `verify_migration(...)` (SPEC-07 §2, module `service-migration`).
fn run_migration(case: &Case) -> Outcome {
    let cfg = case.config();
    let opts = exec_options(&cfg);
    if let Err(r) = migration_gate(&opts) {
        return refusal(r);
    }
    let (Ok(migration), Ok(export_bundle)) = (case.require("migration"), case.require("export_bundle")) else {
        return Outcome::harness_error("migration: missing required input migration / export_bundle");
    };
    let view = view_of(case);
    let mut journal = match journal_of(case) {
        Ok(j) => j,
        Err(o) => return o,
    };
    let req = MigrationRequest {
        migration,
        export_bundle,
        mode: cfg.mode.as_str(),
        local_executor_pin: present(case, "local_executor_pin"),
        holder_assent: present(case, "holder_assent"),
        dest_accept_stmt: present(case, "dest_accept_stmt"),
        manifests: present(case, "manifests"),
        origin_bundle: present(case, "origin_bundle"),
        origin_bundles_by_oid: present(case, "origin_bundles_by_oid"),
    };
    let out = match verify_migration(view.as_ref(), &opts, journal.as_mut(), &req) {
        Ok(v) => Outcome::admit().with_detail(format!("{} migration {} ({} -> {}) applied_pos {:?}", v.mode.as_str(), v.migration_id, v.source_name, v.dest_name, v.applied_pos)),
        Err(r) => refusal(r),
    };
    zero_writes(case, journal.as_ref(), out)
}

/// `federation`: `verify_federation_disclosure(...)` (SPEC-07 §3, module `federated-screening`).
fn run_federation(case: &Case) -> Outcome {
    let cfg = case.config();
    let opts = exec_options(&cfg);
    if let Err(r) = federation_gate(&opts) {
        return refusal(r);
    }
    let (Ok(grant), Ok(peer_ctx), Ok(policy)) = (case.require("grant"), case.require("peer_ctx"), case.require("policy")) else {
        return Outcome::harness_error("federation: missing required input grant / peer_ctx / policy");
    };
    let view = view_of(case);
    let mut journal = match journal_of(case) {
        Ok(j) => j,
        Err(o) => return o,
    };
    let req = FederationRequest { grant, peer_ctx, policy };
    let out = match verify_federation_disclosure(view.as_ref(), &opts, journal.as_mut(), &req) {
        Ok(v) => Outcome::admit().with_detail(format!("{} grant {} ({:?}) nonce_pos {:?}", v.phase.as_str(), v.grant_id, v.issuer_status, v.nonce_pos)),
        Err(r) => refusal(r),
    };
    zero_writes(case, journal.as_ref(), out)
}
