//! Runner area modules. Each exposes `pub fn register(reg: &mut Registry)`.

use crate::registry::Registry;

pub mod wire;
pub mod ledger;
pub mod chain;
pub mod journal;
pub mod origin;
pub mod exec;
pub mod sessions;
pub mod contracts;
pub mod logs;
pub mod identity;
pub mod services;
pub mod tier2;
pub mod multistep;

/// Area names, in registration order.
pub const AREAS: &[&str] = &["wire", "ledger", "chain", "journal", "origin", "exec", "sessions", "contracts", "logs", "identity", "services", "tier2", "multistep"];

/// Call every area's `register` (recording the area of each runner).
pub fn register_all(reg: &mut Registry) {
    reg.set_area("wire");
    wire::register(reg);
    reg.set_area("ledger");
    ledger::register(reg);
    reg.set_area("chain");
    chain::register(reg);
    reg.set_area("journal");
    journal::register(reg);
    reg.set_area("origin");
    origin::register(reg);
    reg.set_area("exec");
    exec::register(reg);
    reg.set_area("sessions");
    sessions::register(reg);
    reg.set_area("contracts");
    contracts::register(reg);
    reg.set_area("logs");
    logs::register(reg);
    reg.set_area("identity");
    identity::register(reg);
    reg.set_area("services");
    services::register(reg);
    reg.set_area("tier2");
    tier2::register(reg);
    reg.set_area("multistep");
    multistep::register(reg);
    reg.set_area("");
}

/// Suggested area of each contract runner (documentation / `--runners` report).
pub fn suggested_area(runner: &str) -> Option<&'static str> {
    Some(match runner {
        "wire_raw" | "raw_wire" => "wire",
        "script_parse" | "opreturn_decode" => "ledger",
        "init_verifier" | "chain_obs" | "seal" | "single_use_seal" | "name_resolve" | "issuer_role" | "historical_rereg" => "chain",
        "continuity" | "replay_journal_tamper" | "journal_cas_fence" | "journal_entry_wire" => "journal",
        "origin_status" => "origin",
        "invocation" | "two_phase_commit" | "commit_edge" | "single_use_anti_dos" => "exec",
        "bearer_session" | "session_lifecycle" => "sessions",
        "assent" | "contract_assents" | "termination" | "verdict" => "contracts",
        "credential" | "notary_act" | "release" | "log_checkpoint" | "log_fraud" | "artifact_ticket" => "logs",
        "set_entry" | "cert_entry_proof" | "member_entry_proof" | "statement" | "auth_challenge" | "auth_upgrade" | "owner_command" => "identity",
        "migration" | "federation" => "services",
        "tier2_name_history" => "tier2",
        "multi_step_journal" | "sibling_rows_replay" | "restart_recovery" => "multistep",
        _ => return None,
    })
}
