//! Runner registry: runner name → `fn(&Case) -> Outcome`.

use crate::case::Case;
use crate::outcome::Outcome;
use std::collections::BTreeMap;

/// A runner: executes one case and reports its outcome. Panics are caught by the harness
/// and count as failures.
pub type RunnerFn = fn(&Case) -> Outcome;

/// Every runner name of `schemas/runner-contract.schema.json` (union of the
/// `MatrixCase` and `SecurityCase` `runner` enums; RUNNERS.md §4 tables).
// SPEC-GAP CONF-G4: 45 runners, although RUNNERS.md §4 is headed "All 44 Runners".
pub const KNOWN_RUNNERS: &[&str] = &[
    // §4.1 wire, script & primitive
    "wire_raw",
    "raw_wire",
    "script_parse",
    "opreturn_decode",
    // §4.2 ledger, identity, manifest & set
    "init_verifier",
    "chain_obs",
    "seal",
    "single_use_seal",
    "name_resolve",
    "issuer_role",
    "set_entry",
    "cert_entry_proof",
    "member_entry_proof",
    "statement",
    // §4.3 authentication & owner control
    "auth_challenge",
    "auth_upgrade",
    "owner_command",
    // §4.4 origin, guardianship & contracts
    "origin_status",
    "assent",
    "contract_assents",
    "termination",
    "verdict",
    "historical_rereg",
    // §4.5 credentials, notary, releases, 0x14 logs, PROFILE-artifact
    "credential",
    "notary_act",
    "release",
    "log_checkpoint",
    "log_fraud",
    "artifact_ticket",
    "tier2_name_history",
    // §4.6 grants, two-phase execution, journal & optional modules
    "invocation",
    "two_phase_commit",
    "commit_edge",
    "single_use_anti_dos",
    "sibling_rows_replay",
    "restart_recovery",
    "multi_step_journal",
    "continuity",
    "replay_journal_tamper",
    "journal_cas_fence",
    "journal_entry_wire",
    "bearer_session",
    "session_lifecycle",
    "migration",
    "federation",
];

/// One registered runner.
#[derive(Clone, Copy)]
pub struct RunnerEntry {
    pub run: RunnerFn,
    /// Area module that registered it (`wire`, `ledger`, ...).
    pub area: &'static str,
}

/// Runner name → function.
#[derive(Clone, Default)]
pub struct Registry {
    map: BTreeMap<&'static str, RunnerEntry>,
    current_area: &'static str,
}

impl Registry {
    /// Empty registry.
    pub fn new() -> Registry {
        Registry { map: BTreeMap::new(), current_area: "" }
    }

    /// Registry with every area module's runners ([`crate::runners::register_all`]).
    pub fn with_all() -> Registry {
        let mut r = Registry::new();
        crate::runners::register_all(&mut r);
        r
    }

    /// Set the area recorded for subsequent registrations.
    pub fn set_area(&mut self, area: &'static str) {
        self.current_area = area;
    }

    /// Register `name`. Panics if `name` is not a runner of the contract or is already registered.
    pub fn register(&mut self, name: &'static str, run: RunnerFn) {
        assert!(KNOWN_RUNNERS.contains(&name), "sl-conform: {name:?} is not a runner of schemas/runner-contract.schema.json");
        if let Some(prev) = self.map.get(name) {
            panic!("sl-conform: runner {name:?} registered twice (areas {:?} and {:?})", prev.area, self.current_area);
        }
        self.map.insert(name, RunnerEntry { run, area: self.current_area });
    }

    pub fn get(&self, name: &str) -> Option<RunnerFn> {
        self.map.get(name).map(|e| e.run)
    }

    pub fn entry(&self, name: &str) -> Option<&RunnerEntry> {
        self.map.get(name)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.map.contains_key(name)
    }

    /// Registered names (sorted).
    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.map.keys().copied()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}
