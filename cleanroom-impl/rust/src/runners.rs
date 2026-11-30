use crate::chain::{
    canonical_eq, check_chain_observation, check_rebracket, evaluate_seal, evaluate_single_use_seal,
    resolve_manifest_with_persist, resolve_name, resolve_role_policy,
    validate_verifier_config, verify_member_entry_proof, verify_set_entry, ResolveNameOpts,
    VerifierConfig,
};
use crate::contracts::{
    verify_assent, verify_contract_assents, verify_credential, verify_log_checkpoint,
    verify_log_fraud, verify_notary_act, verify_release, verify_termination, verify_verdict,
    VerifyAssentOpts, VerifyCredentialOpts, VerifyLogCheckpointOpts, VerifyNotaryActOpts,
    VerifyReleaseOpts,
};
use crate::crypto::{content_addr, decode_hex_strict};
use crate::grants::{
    commit_result, verify_auth_challenge, verify_auth_upgrade, verify_cert_entry_proof,
    verify_invocation, verify_owner_command, verify_statement, VerifyAuthChallengeOpts,
    VerifyAuthUpgradeOpts, VerifyInvocationOpts, VerifyOwnerCommandOpts, VerifyStatementOpts,
};
use crate::jcs::jcs_encode;
use crate::journal::FencedJournal;
use crate::Verdict;
use crate::ledger::{decode_opreturn, parse_name_output};
use crate::modules::{
    verify_artifact_ticket, verify_bearer_session, verify_federation_disclosure, verify_migration,
    verify_session_open, verify_tier2_name_history_page, VerifyBearerSessionOpts,
    VerifyMigrationOpts, VerifyTier2Opts,
};
use crate::origin::{
    verify_issuer_role_at_height, verify_origin_and_status, OriginStatusOpts,
};
use crate::schemas::{verify_wire_bytes, verify_wire_object};
use num_bigint::BigUint;
use num_traits::Zero;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseResult {
    pub verdict: String,
    pub refusal: Option<String>,
    pub detail: Option<String>,
}

impl CaseResult {
    pub fn admit() -> Self {
        Self {
            verdict: "ADMIT".to_string(),
            refusal: None,
            detail: None,
        }
    }
    pub fn verdict_str(v: &str) -> Self {
        Self {
            verdict: v.to_string(),
            refusal: None,
            detail: None,
        }
    }
    pub fn uncertain() -> Self {
        Self {
            verdict: "UNCERTAIN".to_string(),
            refusal: None,
            detail: None,
        }
    }
    pub fn refuse(code: impl Into<String>) -> Self {
        Self {
            verdict: "REFUSE".to_string(),
            refusal: Some(code.into()),
            detail: None,
        }
    }
    pub fn fail(msg: impl Into<String>) -> Self {
        Self {
            verdict: "RUNNER_ASSERTION_FAILED".to_string(),
            refusal: None,
            detail: Some(msg.into()),
        }
    }
}

fn from_res<T>(r: Result<T, String>) -> CaseResult {
    match r {
        Ok(_) => CaseResult::admit(),
        Err(c) => CaseResult::refuse(c),
    }
}

fn parse_origin_bundles_map(v: Option<&Value>) -> Option<HashMap<String, Value>> {
    let obj = v?.as_object()?;
    let mut map = HashMap::new();
    for (k, val) in obj {
        map.insert(k.clone(), val.clone());
    }
    Some(map)
}

fn parse_enabled_modules(case_module: &str, inputs: &Value) -> HashSet<String> {
    if let Some(arr) = inputs.get("enabled_modules").and_then(|v| v.as_array()) {
        return arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
    }
    let mut set = HashSet::new();
    set.insert("core".to_string());
    if !case_module.is_empty() && case_module != "core" {
        set.insert(case_module.to_string());
    }
    set
}

pub fn build_verifier_config(case_module: &str, inputs: &Value) -> Result<VerifierConfig, String> {
    let mut cfg = VerifierConfig::default();
    cfg.enabled_modules = parse_enabled_modules(case_module, inputs);

    if let Some(net) = inputs.get("pinned_network").and_then(|v| v.as_str()) {
        cfg.pinned_network = net.to_string();
    }
    if let Some(gen_s) = inputs.get("pinned_genesis").and_then(|v| v.as_str()) {
        cfg.pinned_genesis = gen_s.to_string();
    }
    if let Some(d) = inputs.get("operator_min_depth").and_then(|v| v.as_u64()) {
        cfg.operator_min_depth = d;
    }
    if let Some(b) = inputs.get("allow_window_only").and_then(|v| v.as_bool()) {
        cfg.allow_window_only = b;
    }
    if let Some(pins) = inputs
        .get("trusted_origin_issuer_pins")
        .and_then(|v| v.as_array())
    {
        cfg.trusted_origin_issuer_pins = pins.clone();
    }
    if let Some(n) = inputs.get("max_history_steps").and_then(|v| v.as_u64()) {
        cfg.max_history_steps = n as usize;
    }
    if let Some(n) = inputs.get("max_automaton_steps").and_then(|v| v.as_u64()) {
        cfg.max_automaton_steps = n as usize;
    }
    if let Some(n) = inputs.get("max_total_0x14_steps").and_then(|v| v.as_u64()) {
        cfg.max_total_0x14_steps = n as usize;
    }
    if let Some(b) = inputs
        .get("require_observation_bracket")
        .and_then(|v| v.as_bool())
    {
        cfg.require_observation_bracket = b;
    }
    if let Some(arr) = inputs
        .get("allowed_fido2_origins")
        .and_then(|v| v.as_array())
    {
        cfg.allowed_fido2_origins = arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
    }
    if let Some(b) = inputs.get("allow_reinstatement").and_then(|v| v.as_bool()) {
        cfg.allow_reinstatement = b;
    }
    if let Some(b) = inputs.get("is_foreign_service").and_then(|v| v.as_bool()) {
        cfg.is_foreign_service = b;
    }

    validate_verifier_config(&cfg)?;
    Ok(cfg)
}

fn default_jid() -> &'static str {
    "0000000000000000000000000000000000000000000000000000000000000000"
}

pub fn build_journal(inputs: &Value, cfg: &VerifierConfig) -> FencedJournal {
    let mut j = if let Some(jv) = inputs.get("journal").filter(|v| v.is_object()) {
        FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis)
    } else if let Some(jid) = inputs.get("journal_id").and_then(|v| v.as_str()) {
        FencedJournal::new(jid, &cfg.pinned_network, &cfg.pinned_genesis)
    } else {
        FencedJournal::new(default_jid(), &cfg.pinned_network, &cfg.pinned_genesis)
    };

    if let Some(ew) = inputs.get("external_witness").and_then(|v| v.as_object()) {
        let mut w = j.witness.borrow_mut();
        if let Some(jid) = ew.get("journal_id").and_then(|v| v.as_str()) {
            w.journal_id = jid.to_string();
        }
        if let Some(p) = ew.get("pos").and_then(|v| v.as_u64()) {
            w.pos = p;
        }
        if let Some(c) = ew.get("commitment").and_then(|v| v.as_str()) {
            w.commitment = c.to_string();
        }
        if let Some(wt) = ew.get("active_write_token").and_then(|v| v.as_u64()) {
            w.active_write_token = wt;
        }
        if let Some(wt) = ew.get("write_token").and_then(|v| v.as_u64()) {
            w.active_write_token = wt;
        }
        if let Some(r) = ew.get("readable").and_then(|v| v.as_bool()) {
            w.readable = r;
        }
    }
    if let Some(wt) = inputs.get("write_token").and_then(|v| v.as_u64()) {
        j.write_token = wt;
    }
    j
}

fn check_balances(j: &FencedJournal, balances: &[Value], context: &str) -> Result<(), String> {
    for b in balances {
        let scope = b["scope"].as_str().unwrap_or("");
        let qkey = b["qkey"].as_str().unwrap_or("");
        let bucket_id = b["bucket_id"].as_str().unwrap_or("");
        let expected: u128 = if let Some(n) = b["expected"].as_u64() {
            n as u128
        } else if let Some(s) = b["expected"].as_str() {
            s.parse::<u128>().unwrap_or(0)
        } else {
            0
        };
        let actual = *j
            .quotas_used
            .get(&(scope.to_string(), qkey.to_string(), bucket_id.to_string()))
            .unwrap_or(&0);
        if actual != expected {
            return Err(format!(
                "{}: balance mismatch for ({}, {}, {}): expected {}, got {}",
                context, scope, qkey, bucket_id, expected, actual
            ));
        }
    }
    Ok(())
}

fn replay_roundtrip(j: &FencedJournal) -> Result<FencedJournal, String> {
    let w = j.witness.borrow();
    let w_pos = w.pos;
    let w_commit = w.commitment.clone();
    let active = w.active_write_token == j.write_token;
    drop(w);
    FencedJournal::replay_persisted_entries(
        &j.journal_id,
        &j.network,
        &j.genesis,
        &j.entries,
        &j.receipt_store,
        Some(w_pos),
        Some(&w_commit),
        true,
        active,
    )
}

fn outcome_to_result(out: &crate::grants::InvocationOutcome) -> CaseResult {
    match &out.verdict {
        Verdict::Admit => CaseResult::admit(),
        Verdict::AdmitWard => CaseResult::verdict_str("ADMIT_WARD"),
        Verdict::AdmitAutonomous => CaseResult::verdict_str("ADMIT_AUTONOMOUS"),
        Verdict::Uncertain => CaseResult::uncertain(),
        Verdict::Refuse(c) => CaseResult::refuse(c.clone()),
    }
}

fn check_step_expect(step: &Value, got: &CaseResult) -> Result<(), String> {
    let want_v = step["want_verdict"].as_str().unwrap_or("ADMIT");
    let want_r = step.get("want_refusal").and_then(|v| v.as_str());
    let label = step.get("label").and_then(|v| v.as_str()).unwrap_or("?");
    if got.verdict != want_v || got.refusal.as_deref() != want_r {
        return Err(format!(
            "step '{}' expected ({}, {:?}), got ({}, {:?})",
            label, want_v, want_r, got.verdict, got.refusal
        ));
    }
    Ok(())
}

fn parse_biguint_val(v: Option<&Value>) -> BigUint {
    let Some(val) = v else {
        return BigUint::zero();
    };
    if let Some(n) = val.as_u64() {
        return BigUint::from(n);
    }
    if let Some(s) = val.as_str() {
        if let Some(hex_s) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            if let Some(b) = BigUint::parse_bytes(hex_s.as_bytes(), 16) {
                return b;
            }
        }
        if let Some(b) = BigUint::parse_bytes(s.as_bytes(), 10) {
            return b;
        }
        if let Some(b) = BigUint::parse_bytes(s.as_bytes(), 16) {
            return b;
        }
    }
    BigUint::zero()
}

pub fn run_case(runner: &str, case_module: &str, inputs: &Value) -> CaseResult {
    match runner {
        // ---- 4.1 Wire, Script & Primitive Runners ----
        "wire_raw" => run_wire_raw(case_module, inputs),
        "raw_wire" => run_raw_wire(case_module, inputs),
        "script_parse" => run_script_parse(inputs),
        "opreturn_decode" => run_opreturn_decode(inputs),

        // ---- 4.2 Ledger, Identity, Manifest & Set Runners ----
        "init_verifier" => match build_verifier_config(case_module, inputs) {
            Ok(_) => CaseResult::admit(),
            Err(e) => CaseResult::refuse(e),
        },
        "chain_obs" => run_chain_obs(case_module, inputs),
        "seal" => run_seal(case_module, inputs),
        "single_use_seal" => run_single_use_seal(case_module, inputs),
        "name_resolve" => run_name_resolve(case_module, inputs),
        "issuer_role" => run_issuer_role(case_module, inputs),
        "set_entry" => run_set_entry(case_module, inputs),
        "cert_entry_proof" => run_cert_entry_proof(case_module, inputs),
        "member_entry_proof" => run_member_entry_proof(case_module, inputs),
        "statement" => run_statement(case_module, inputs),

        // ---- 4.3 Authentication & Owner Control Runners ----
        "auth_challenge" => run_auth_challenge(case_module, inputs),
        "auth_upgrade" => run_auth_upgrade(case_module, inputs),
        "owner_command" => run_owner_command(case_module, inputs),

        // ---- 4.4 Origin, Guardianship & Contract Runners ----
        "origin_status" => run_origin_status(case_module, inputs),
        "assent" => run_assent(case_module, inputs),
        "contract_assents" => run_contract_assents(case_module, inputs),
        "termination" => run_termination(case_module, inputs),
        "verdict" => run_verdict(case_module, inputs),
        "historical_rereg" => run_historical_rereg(case_module, inputs),

        // ---- 4.5 Credentials, Notary, Releases, 0x14 Logs & Artifact Runners ----
        "credential" => run_credential(case_module, inputs),
        "notary_act" => run_notary_act(case_module, inputs),
        "release" => run_release(case_module, inputs),
        "log_checkpoint" => run_log_checkpoint(case_module, inputs),
        "log_fraud" => run_log_fraud(case_module, inputs),
        "artifact_ticket" => run_artifact_ticket(case_module, inputs),
        "tier2_name_history" => run_tier2_name_history(case_module, inputs),

        // ---- 4.6 Grants, Two-Phase Execution, Journal & Optional Module Runners ----
        "invocation" => run_invocation(case_module, inputs),
        "two_phase_commit" => run_two_phase_commit(case_module, inputs),
        "commit_edge" => run_commit_edge(case_module, inputs),
        "single_use_anti_dos" => run_single_use_anti_dos(case_module, inputs),
        "sibling_rows_replay" => run_sibling_rows_replay(case_module, inputs),
        "restart_recovery" => run_restart_recovery(case_module, inputs),
        "multi_step_journal" => run_multi_step_journal(case_module, inputs),
        "continuity" => run_continuity(case_module, inputs),
        "replay_journal_tamper" => run_replay_journal_tamper(case_module, inputs),
        "journal_cas_fence" => run_journal_cas_fence(case_module, inputs),
        "journal_entry_wire" => run_journal_entry_wire(case_module, inputs),
        "bearer_session" => run_bearer_session(case_module, inputs),
        "session_lifecycle" => run_session_lifecycle(case_module, inputs),
        "migration" => run_migration(case_module, inputs),
        "federation" => run_federation(case_module, inputs),

        other => CaseResult::fail(format!("unknown runner '{}'", other)),
    }
}

// ============================================================================
// 4.1 Wire, Script & Primitive Runners
// ============================================================================

fn run_wire_raw(case_module: &str, inputs: &Value) -> CaseResult {
    let mods = parse_enabled_modules(case_module, inputs);
    let raw_hex = inputs["raw_hex"].as_str().unwrap_or("");
    let raw = match hex::decode(raw_hex) {
        Ok(b) => b,
        Err(_) => return CaseResult::refuse("WIRE_UTF8"),
    };
    if let Some(max_b) = inputs.get("max_bytes").and_then(|v| v.as_u64()) {
        if raw.len() > max_b as usize {
            return CaseResult::refuse("WIRE_SIZE");
        }
    }
    from_res(verify_wire_bytes(&raw, None, &mods, &[]))
}

fn run_raw_wire(case_module: &str, inputs: &Value) -> CaseResult {
    let mods = parse_enabled_modules(case_module, inputs);
    let expected_type = inputs.get("expected_type").and_then(|v| v.as_str());
    let max_b = inputs
        .get("max_wire_bytes")
        .or_else(|| inputs.get("max_bytes_override"))
        .and_then(|v| v.as_u64());

    if let Some(s) = inputs.get("raw_bytes_utf8").and_then(|v| v.as_str()) {
        let raw = s.as_bytes();
        if let Some(mb) = max_b {
            if raw.len() > mb as usize {
                return CaseResult::refuse("WIRE_SIZE");
            }
        }
        return from_res(verify_wire_bytes(raw, expected_type, &mods, &[]));
    }
    if let Some(h) = inputs.get("raw_bytes_hex").and_then(|v| v.as_str()) {
        let raw = match hex::decode(h) {
            Ok(b) => b,
            Err(_) => return CaseResult::refuse("WIRE_UTF8"),
        };
        if let Some(mb) = max_b {
            if raw.len() > mb as usize {
                return CaseResult::refuse("WIRE_SIZE");
            }
        }
        return from_res(verify_wire_bytes(&raw, expected_type, &mods, &[]));
    }
    if let Some(obj) = inputs.get("object") {
        if let Some(mb) = max_b {
            if let Ok(enc) = jcs_encode(obj) {
                if enc.len() > mb as usize {
                    return CaseResult::refuse("WIRE_SIZE");
                }
            }
        }
        return from_res(verify_wire_object(obj, expected_type, &mods, &[]));
    }
    CaseResult::refuse("WIRE_JSON")
}

fn run_script_parse(inputs: &Value) -> CaseResult {
    let script_hex = inputs["script_hex"].as_str().unwrap_or("");
    let raw = match decode_hex_strict(script_hex) {
        Some(b) => b,
        None => return CaseResult::refuse("CHAIN_SCRIPT_UNSUPPORTED"),
    };
    match parse_name_output(&raw) {
        Ok(_) => CaseResult::admit(),
        Err(code) => CaseResult::refuse(code),
    }
}

fn run_opreturn_decode(inputs: &Value) -> CaseResult {
    let script_hex = inputs["script_hex"].as_str().unwrap_or("");
    let raw = match decode_hex_strict(script_hex) {
        Some(b) => b,
        None => return CaseResult::refuse("CHAIN_FRAME_INVALID"),
    };
    match decode_opreturn(&raw) {
        Ok(_) => CaseResult::admit(),
        Err(code) => CaseResult::refuse(code),
    }
}

// ============================================================================
// 4.2 Ledger, Identity, Manifest & Set Runners
// ============================================================================

fn run_chain_obs(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let risk_class = inputs
        .get("risk_class")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);
    let rebracket = inputs
        .get("rebracket")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if rebracket {
        from_res(check_rebracket(chain, &cfg, risk_class))
    } else {
        from_res(check_chain_observation(chain, &cfg, risk_class))
    }
}

fn run_seal(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let seal = &inputs["seal"];
    let req_depth = inputs
        .get("required_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(cfg.operator_min_depth);
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    from_res(evaluate_seal(
        seal,
        chain,
        &cfg,
        req_depth,
        journal_opt.as_mut(),
    ))
}

fn run_single_use_seal(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let seal = &inputs["seal"];
    let inv_ca = inputs["invocation_content_addr"].as_str().unwrap_or("");
    let use_txid = inputs.get("use_txid").and_then(|v| v.as_str());
    let req_depth = inputs
        .get("required_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(cfg.operator_min_depth);
    from_res(evaluate_single_use_seal(
        seal, use_txid, inv_ca, req_depth, chain, &cfg, None, None,
    ))
}

fn run_name_resolve(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let name = inputs["name"].as_str().unwrap_or("");
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));

    let mut disclosed_roles = HashMap::new();
    let check_role = inputs.get("check_role").and_then(|v| v.as_str());
    let presented_role_policy = inputs.get("presented_role_policy").filter(|v| !v.is_null());
    if let (Some(role), Some(prp)) = (check_role, presented_role_policy) {
        disclosed_roles.insert(role.to_string(), prp.clone());
    }
    let empty_keys = Vec::new();
    let opts = ResolveNameOpts {
        expected_registration: inputs.get("expected_registration").filter(|v| !v.is_null()),
        expected_owner_policy: inputs.get("expected_owner_policy").filter(|v| !v.is_null()),
        at_height: inputs.get("at_height").and_then(|v| v.as_u64()),
        recent_block_height: inputs.get("recent_block_height").and_then(|v| v.as_u64()),
        require_writer: inputs
            .get("require_writer")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        require_history: inputs
            .get("require_history")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        allow_unresolved_0x13: false,
        disclosed_role_policies: &disclosed_roles,
        disclosed_bip340_keys: &empty_keys,
    };

    let resolved = match resolve_name(name, chain, &cfg, &opts) {
        Ok(r) => r,
        Err(e) => return CaseResult::refuse(e),
    };

    if let Some(role) = check_role {
        if let Err(e) = resolve_role_policy(
            &resolved,
            role,
            presented_role_policy,
            opts.recent_block_height,
            chain,
            journal_opt.as_mut(),
        ) {
            return CaseResult::refuse(e);
        }
    }

    if inputs
        .get("check_manifest")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let manifests = inputs.get("manifests").filter(|v| !v.is_null());
        if let Err(e) = resolve_manifest_with_persist(
            &resolved,
            manifests,
            None,
            chain,
            &cfg,
            journal_opt.as_mut(),
            true,
        ) {
            return CaseResult::refuse(e);
        }
    }

    CaseResult::admit()
}

fn run_issuer_role(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let envelope = &inputs["envelope"];
    let issuer_pin = &inputs["issuer_pin"];
    let role = inputs["role"].as_str().unwrap_or("");
    let anchor_height = inputs["anchor_height"].as_u64().unwrap_or(0);
    let resolve_at_tip = inputs
        .get("resolve_at_tip")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let origin_bundle = inputs.get("origin_bundle").filter(|v| !v.is_null());
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));

    from_res(verify_issuer_role_at_height(
        issuer_pin,
        envelope,
        role,
        anchor_height,
        chain,
        &cfg,
        journal_opt.as_mut(),
        origin_bundle,
        resolve_at_tip,
    ))
}

fn run_set_entry(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let entry_proof = &inputs["entry_proof"];
    let owner_name = inputs["owner_name"].as_str().unwrap_or("");
    let set_kind = inputs["set_kind"].as_str().unwrap_or("");
    let req_depth = inputs
        .get("required_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(cfg.operator_min_depth);
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let res = verify_set_entry(
        entry_proof,
        set_kind,
        owner_name,
        chain,
        &cfg,
        inputs.get("expected_registration").filter(|v| !v.is_null()),
        inputs.get("expected_owner_policy").filter(|v| !v.is_null()),
        inputs.get("owner_manifest").filter(|v| !v.is_null()),
        inputs.get("manifests").filter(|v| !v.is_null()),
        req_depth,
        journal_opt.as_mut(),
    );
    match res {
        Ok((resolved, _, _)) => {
            // Check origin on owner if present (forbid_ward = false per RUNNERS.md §3.2)
            let ob_map = parse_origin_bundles_map(inputs.get("origin_bundles_by_oid"));
            if let Err(e) = crate::contracts::check_origin_for_resolved_name(
                &resolved,
                inputs.get("origin_bundle").filter(|v| !v.is_null()),
                ob_map.as_ref(),
                false,
                false,
                None,
                chain,
                &cfg,
                journal_opt.as_mut(),
            ) {
                return CaseResult::refuse(e);
            }
            CaseResult::admit()
        }
        Err(e) => CaseResult::refuse(e),
    }
}

fn run_cert_entry_proof(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let cert_proof = &inputs["cert_proof"];
    let statement = &inputs["statement"];
    let owner_manifest = &inputs["owner_manifest"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let ob_map = parse_origin_bundles_map(inputs.get("origin_bundles_by_oid"));
    let opts = VerifyStatementOpts {
        is_foreign_service: inputs
            .get("is_foreign_service")
            .and_then(|v| v.as_bool())
            .unwrap_or(cfg.is_foreign_service),
        device_proof: inputs.get("device_proof").filter(|v| !v.is_null()),
        owner_manifest: Some(owner_manifest),
        manifests: inputs.get("manifests").filter(|v| !v.is_null()),
        expected_policy: None,
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        origin_bundles_by_oid: ob_map.as_ref(),
        private_body_hex: inputs.get("private_body_hex").and_then(|v| v.as_str()),
        private_body_salt_hex: inputs.get("private_body_salt_hex").and_then(|v| v.as_str()),
    };
    from_res(verify_cert_entry_proof(
        cert_proof,
        statement,
        owner_manifest,
        chain,
        &cfg,
        journal_opt.as_mut(),
        &opts,
    ))
}

fn run_member_entry_proof(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let member_proof = &inputs["member_proof"];
    let member_pin = &inputs["member_pin"];
    let operator_name = inputs["operator_name"].as_str().unwrap_or("");
    let req_depth = inputs
        .get("required_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(cfg.operator_min_depth);
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    from_res(verify_member_entry_proof(
        member_proof,
        member_pin,
        operator_name,
        chain,
        &cfg,
        inputs.get("expected_registration").filter(|v| !v.is_null()),
        inputs.get("expected_owner_policy").filter(|v| !v.is_null()),
        inputs.get("operator_manifest").filter(|v| !v.is_null()),
        inputs.get("manifests").filter(|v| !v.is_null()),
        req_depth,
        journal_opt.as_mut(),
    ))
}

fn run_statement(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let statement = &inputs["statement"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let ob_map = parse_origin_bundles_map(inputs.get("origin_bundles_by_oid"));
    let opts = VerifyStatementOpts {
        is_foreign_service: inputs
            .get("is_foreign_service")
            .and_then(|v| v.as_bool())
            .unwrap_or(cfg.is_foreign_service),
        device_proof: inputs.get("device_proof").filter(|v| !v.is_null()),
        owner_manifest: inputs.get("owner_manifest").filter(|v| !v.is_null()),
        manifests: inputs.get("manifests").filter(|v| !v.is_null()),
        expected_policy: inputs.get("expected_policy").filter(|v| !v.is_null()),
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        origin_bundles_by_oid: ob_map.as_ref(),
        private_body_hex: inputs.get("private_body_hex").and_then(|v| v.as_str()),
        private_body_salt_hex: inputs.get("private_body_salt_hex").and_then(|v| v.as_str()),
    };
    from_res(verify_statement(
        statement,
        chain,
        &cfg,
        journal_opt.as_mut(),
        &opts,
    ))
}

// ============================================================================
// 4.3 Authentication & Owner Control Runners
// ============================================================================

fn run_auth_challenge(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let challenge = &inputs["challenge"];
    let mut journal = build_journal(inputs, &cfg);
    let opts = VerifyAuthChallengeOpts {
        service_id: inputs["service_id"].as_str().unwrap_or(""),
        expected_audience: inputs.get("expected_audience").and_then(|v| v.as_str()),
        expected_channel_binding: inputs
            .get("expected_channel_binding")
            .and_then(|v| v.as_str()),
        expected_rp_id: inputs.get("expected_rp_id").and_then(|v| v.as_str()),
        expected_registration: inputs
            .get("expected_registration")
            .or_else(|| inputs.get("expect_registration"))
            .filter(|v| !v.is_null()),
        auth_proof: inputs.get("auth_proof").filter(|v| !v.is_null()),
        manifests: inputs.get("manifests").filter(|v| !v.is_null()),
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
    };
    from_res(verify_auth_challenge(
        challenge,
        chain,
        &cfg,
        &mut journal,
        &opts,
    ))
}

fn run_auth_upgrade(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let upgrade = &inputs["upgrade"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let opts = VerifyAuthUpgradeOpts {
        expected_service_id: inputs["expected_service_id"].as_str().unwrap_or(""),
        expected_provisional_auth_pubkey: inputs["expected_provisional_auth_pubkey"]
            .as_str()
            .unwrap_or(""),
        expected_provisional_auth_alg: inputs
            .get("expected_provisional_auth_alg")
            .and_then(|v| v.as_str())
            .unwrap_or("bip340"),
        expected_provisional_rp_id: inputs
            .get("expected_provisional_rp_id")
            .and_then(|v| v.as_str()),
        expected_account_id: inputs.get("expected_account_id").and_then(|v| v.as_str()),
        expected_audience: inputs.get("expected_audience").and_then(|v| v.as_str()),
        expected_channel_binding: inputs
            .get("expected_channel_binding")
            .and_then(|v| v.as_str()),
        expected_rp_id: inputs.get("expected_rp_id").and_then(|v| v.as_str()),
        auth_proof: &inputs["auth_proof"],
        manifests: &inputs["manifests"],
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
    };
    from_res(verify_auth_upgrade(
        upgrade,
        chain,
        &cfg,
        journal_opt.as_mut(),
        &opts,
    ))
}

fn run_owner_command(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let command = &inputs["command"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let opts = VerifyOwnerCommandOpts {
        is_foreign_service: inputs
            .get("is_foreign_service")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        expected_target_executor: inputs
            .get("expected_target_executor")
            .and_then(|v| v.as_str()),
        device_proof: &inputs["device_proof"],
        owner_manifest: inputs.get("owner_manifest").filter(|v| !v.is_null()),
        manifests: inputs.get("manifests").filter(|v| !v.is_null()),
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        persist_nonce: true,
    };
    from_res(verify_owner_command(
        command,
        chain,
        &cfg,
        journal_opt.as_mut(),
        &opts,
    ))
}

// ============================================================================
// 4.4 Origin, Guardianship & Contract Runners
// ============================================================================

fn run_origin_status(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let origin_bundle = &inputs["origin_bundle"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));

    let opts = OriginStatusOpts {
        at_height: inputs.get("at_height").and_then(|v| v.as_u64()),
        at_time: inputs.get("at_time").and_then(|v| v.as_u64()),
        historical_existence_only: inputs
            .get("historical_existence_only")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        forbid_ward: false,
        assert_binding_id: inputs
            .get("assert_binding_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    };

    match verify_origin_and_status(origin_bundle, chain, &cfg, &opts, journal_opt.as_mut()) {
        Ok(st) => {
            if let Some(abid) = inputs.get("assert_binding_id").and_then(|v| v.as_str()) {
                if st.active_binding_id != abid {
                    return CaseResult::refuse("ORIGIN_BINDING_INVALID");
                }
            }
            if let Some(en) = inputs.get("expect_active_name").and_then(|v| v.as_str()) {
                if st.active_name != en {
                    return CaseResult::fail(format!(
                        "expect_active_name '{}', got '{}'",
                        en, st.active_name
                    ));
                }
            }
            if let Some(eb) = inputs.get("expect_recovery_burned").and_then(|v| v.as_bool()) {
                if st.recovery_burned != eb {
                    return CaseResult::fail(format!(
                        "expect_recovery_burned {}, got {}",
                        eb, st.recovery_burned
                    ));
                }
            }
            if let Some(ero) = inputs
                .get("expect_recovery_outcome")
                .and_then(|v| v.as_str())
            {
                if st.recovery_outcome != ero {
                    return CaseResult::fail(format!(
                        "expect_recovery_outcome '{}', got '{}'",
                        ero, st.recovery_outcome
                    ));
                }
            }
            if let Some(erbo) = inputs.get("expect_rebind_outcome").and_then(|v| v.as_str()) {
                if st.rebind_outcome != erbo {
                    return CaseResult::fail(format!(
                        "expect_rebind_outcome '{}', got '{}'",
                        erbo, st.rebind_outcome
                    ));
                }
            }
            if st.capacity == "ward" {
                CaseResult::verdict_str("ADMIT_WARD")
            } else {
                CaseResult::verdict_str("ADMIT_AUTONOMOUS")
            }
        }
        Err(e) => CaseResult::refuse(e),
    }
}

fn run_assent(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let contract = &inputs["contract"];
    let assent = &inputs["assent"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let opts = VerifyAssentOpts {
        anchor_height: inputs.get("anchor_height").and_then(|v| v.as_u64()),
        anchor_time: inputs.get("anchor_time").and_then(|v| v.as_u64()),
        contract_anchor_txid: inputs.get("contract_anchor_txid").and_then(|v| v.as_str()),
        assent_anchor_txid: inputs.get("assent_anchor_txid").and_then(|v| v.as_str()),
        assent_batch_proof: inputs.get("assent_batch_proof").filter(|v| !v.is_null()),
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        origin_bundles_by_oid: None,
    };
    from_res(verify_assent(
        assent,
        contract,
        chain,
        &cfg,
        journal_opt.as_mut(),
        &opts,
    ))
}

fn run_contract_assents(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let contract = &inputs["contract"];
    let assents = inputs["assents"].as_array().cloned().unwrap_or_default();
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let ob_map = parse_origin_bundles_map(inputs.get("origin_bundles_by_oid"));
    from_res(verify_contract_assents(
        contract,
        &assents,
        chain,
        &cfg,
        journal_opt.as_mut(),
        inputs.get("anchor_height").and_then(|v| v.as_u64()),
        inputs.get("anchor_time").and_then(|v| v.as_u64()),
        inputs.get("contract_anchor_txid").and_then(|v| v.as_str()),
        inputs.get("assent_anchors").filter(|v| !v.is_null()),
        inputs.get("origin_bundle").filter(|v| !v.is_null()),
        ob_map.as_ref(),
    ))
}

fn run_termination(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let contract = &inputs["contract"];
    let termination = &inputs["termination"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let ob_map = parse_origin_bundles_map(inputs.get("origin_bundles_by_oid"));
    from_res(verify_termination(
        termination,
        contract,
        chain,
        &cfg,
        journal_opt.as_mut(),
        inputs.get("spend_txid").and_then(|v| v.as_str()),
        inputs.get("origin_bundle").filter(|v| !v.is_null()),
        ob_map.as_ref(),
    ))
}

fn run_verdict(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let contract = &inputs["contract"];
    let verdict = &inputs["verdict"];
    from_res(verify_verdict(
        verdict,
        contract,
        chain,
        &cfg,
        inputs.get("prev_verdict").filter(|v| !v.is_null()),
        inputs.get("anchor_txid").and_then(|v| v.as_str()),
    ))
}

fn run_historical_rereg(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let name = inputs["name"].as_str().unwrap_or("");
    let empty_roles = HashMap::new();
    let empty_keys = Vec::new();

    // 1. New holder live resolve_name -> ADMIT
    let new_opts = ResolveNameOpts {
        expected_registration: Some(&inputs["new_registration"]),
        expected_owner_policy: Some(&inputs["new_owner_policy"]),
        at_height: None,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: false,
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    if let Err(e) = resolve_name(name, chain, &cfg, &new_opts) {
        return CaseResult::fail(format!("new holder resolve_name failed: {}", e));
    }

    // 2. Old holder live resolve_name -> NAME_OWNER_MISMATCH
    let old_opts = ResolveNameOpts {
        expected_registration: Some(&inputs["old_registration"]),
        expected_owner_policy: Some(&inputs["old_owner_policy"]),
        at_height: None,
        recent_block_height: None,
        require_writer: true,
        require_history: true,
        allow_unresolved_0x13: false,
        disclosed_role_policies: &empty_roles,
        disclosed_bip340_keys: &empty_keys,
    };
    match resolve_name(name, chain, &cfg, &old_opts) {
        Err(e) if e == "NAME_OWNER_MISMATCH" => {}
        other => {
            return CaseResult::fail(format!(
                "old holder live resolve_name expected NAME_OWNER_MISMATCH, got {:?}",
                other.err()
            ));
        }
    }

    // 3. Old historical eternal credential -> ADMIT
    let old_cred_opts = VerifyCredentialOpts {
        anchor_txid: inputs["old_anchor_txid"].as_str(),
        ..Default::default()
    };
    if let Err(e) = verify_credential(&inputs["old_credential"], chain, &cfg, None, &old_cred_opts)
    {
        return CaseResult::fail(format!("old historical credential failed: {}", e));
    }

    // 4. Post-expiry credential -> NAME_EXPIRED
    let pe_cred_opts = VerifyCredentialOpts {
        anchor_txid: inputs["post_expiry_anchor_txid"].as_str(),
        ..Default::default()
    };
    match verify_credential(
        &inputs["post_expiry_credential"],
        chain,
        &cfg,
        None,
        &pe_cred_opts,
    ) {
        Err(e) if e == "NAME_EXPIRED" => {}
        other => {
            return CaseResult::fail(format!(
                "post_expiry_credential expected NAME_EXPIRED, got {:?}",
                other.err()
            ));
        }
    }

    CaseResult::admit()
}

// ============================================================================
// 4.5 Credentials, Notary, Releases, 0x14 Logs & Artifact Runners
// ============================================================================

fn run_credential(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let credential = &inputs["credential"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let supported_kinds: Option<HashSet<String>> = inputs
        .get("supported_kinds")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        });
    let opts = VerifyCredentialOpts {
        anchor_txid: inputs.get("anchor_txid").and_then(|v| v.as_str()),
        supported_kinds: supported_kinds.as_ref(),
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        issuer_origin_bundle: inputs.get("issuer_origin_bundle").filter(|v| !v.is_null()),
        withdrawal_doc: inputs.get("withdrawal_doc").filter(|v| !v.is_null()),
        log_ctx: inputs.get("log_ctx").filter(|v| !v.is_null()),
        expected_log_id: inputs.get("expected_log_id").and_then(|v| v.as_str()),
        heartbeat_max_blocks: inputs.get("heartbeat_max_blocks").and_then(|v| v.as_u64()),
        allow_reinstatement: inputs.get("allow_reinstatement").and_then(|v| v.as_bool()),
    };
    from_res(verify_credential(
        credential,
        chain,
        &cfg,
        journal_opt.as_mut(),
        &opts,
    ))
}

fn run_notary_act(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let notary_act = inputs
        .get("notary")
        .or_else(|| inputs.get("notary_act"))
        .unwrap_or(&Value::Null);
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let allowed_notaries: Option<Vec<Value>> = inputs
        .get("allowed_notaries")
        .and_then(|v| v.as_array())
        .cloned();
    let opts = VerifyNotaryActOpts {
        anchor_txid: inputs.get("anchor_txid").and_then(|v| v.as_str()),
        allowed_notaries: allowed_notaries.as_deref(),
        expected_notary_name: inputs.get("expected_notary_name").and_then(|v| v.as_str()),
        expected_child_binding: inputs
            .get("expected_child_binding")
            .filter(|v| !v.is_null()),
        contract_obj: inputs.get("contract_obj").filter(|v| !v.is_null()),
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        log_ctx: inputs.get("log_ctx").filter(|v| !v.is_null()),
        expected_log_id: inputs.get("expected_log_id").and_then(|v| v.as_str()),
        heartbeat_max_blocks: inputs.get("heartbeat_max_blocks").and_then(|v| v.as_u64()),
        allow_reinstatement: inputs.get("allow_reinstatement").and_then(|v| v.as_bool()),
    };
    from_res(verify_notary_act(
        notary_act,
        chain,
        &cfg,
        journal_opt.as_mut(),
        &opts,
    ))
}

fn run_release(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let release = &inputs["release"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let opts = VerifyReleaseOpts {
        anchor_txid: inputs.get("anchor_txid").and_then(|v| v.as_str()),
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        log_ctx: inputs.get("log_ctx").filter(|v| !v.is_null()),
        expected_log_id: inputs.get("expected_log_id").and_then(|v| v.as_str()),
        heartbeat_max_blocks: inputs.get("heartbeat_max_blocks").and_then(|v| v.as_u64()),
        allow_reinstatement: inputs.get("allow_reinstatement").and_then(|v| v.as_bool()),
    };
    from_res(verify_release(
        release,
        chain,
        &cfg,
        journal_opt.as_mut(),
        &opts,
    ))
}

fn run_log_checkpoint(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let cp = &inputs["checkpoint"];
    let cp_txid = inputs["checkpoint_txid"].as_str().unwrap_or("");
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let before_entries = journal_opt.as_ref().map(|j| j.entries.len()).unwrap_or(0);
    let before_closures = journal_opt
        .as_ref()
        .map(|j| j.closure_write_count)
        .unwrap_or(0);

    let pred_chain_vec: Option<Vec<Value>> = inputs
        .get("predecessor_chain")
        .and_then(|v| v.as_array())
        .cloned();
    let req_depth = inputs
        .get("required_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(cfg.operator_min_depth);

    let opts = VerifyLogCheckpointOpts {
        required_depth: req_depth,
        is_head: inputs
            .get("is_head")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        genesis_seal: inputs.get("genesis_seal").filter(|v| !v.is_null()),
        prev_checkpoint: inputs.get("prev_checkpoint").filter(|v| !v.is_null()),
        prev_checkpoint_txid: inputs.get("prev_checkpoint_txid").and_then(|v| v.as_str()),
        predecessor_chain: pred_chain_vec.as_deref(),
        predecessor_terminal_checkpoint: inputs
            .get("predecessor_terminal_checkpoint")
            .filter(|v| !v.is_null()),
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        persist_head: true,
        missing_anchor_code: "CRED_ANCHOR_MISSING",
    };

    let res = verify_log_checkpoint(cp, cp_txid, chain, &cfg, journal_opt.as_mut(), &opts);

    let after_entries = journal_opt.as_ref().map(|j| j.entries.len()).unwrap_or(0);
    let after_closures = journal_opt
        .as_ref()
        .map(|j| j.closure_write_count)
        .unwrap_or(0);
    let delta_entries = after_entries.saturating_sub(before_entries);
    let delta_closures = after_closures.saturating_sub(before_closures);

    if let Some(ecw) = inputs.get("expect_closure_written").and_then(|v| v.as_bool()) {
        if ecw != (delta_closures > 0) {
            return CaseResult::fail(format!(
                "expect_closure_written={}, delta_closures={}",
                ecw, delta_closures
            ));
        }
    }
    if let Some(ejw) = inputs.get("expect_journal_writes").and_then(|v| v.as_u64()) {
        if delta_entries as u64 != ejw {
            return CaseResult::fail(format!(
                "expect_journal_writes={}, got {}",
                ejw, delta_entries
            ));
        }
    }

    match res {
        Ok(info) => {
            if let Some(elht) = inputs.get("expect_log_head_txid").and_then(|v| v.as_str()) {
                if let Some(ref j) = journal_opt {
                    let head_tx = j
                        .log_heads
                        .get(&info.log_id)
                        .map(|h| h.checkpoint_txid.as_str());
                    if head_tx != Some(elht) {
                        return CaseResult::fail(format!(
                            "expect_log_head_txid={}, got {:?}",
                            elht, head_tx
                        ));
                    }
                }
            }
            if inputs
                .get("replay_restart_check")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                if let Some(ref j) = journal_opt {
                    let replayed = match replay_roundtrip(j) {
                        Ok(r) => r,
                        Err(e) => {
                            return CaseResult::fail(format!("replay_restart_check failed: {}", e))
                        }
                    };
                    if replayed.commitment != j.commitment || replayed.pos != j.pos {
                        return CaseResult::fail("replay_restart_check commitment mismatch");
                    }
                    if let Some(elht) = inputs.get("expect_log_head_txid").and_then(|v| v.as_str())
                    {
                        let rtx = replayed
                            .log_heads
                            .get(&info.log_id)
                            .map(|h| h.checkpoint_txid.as_str());
                        if rtx != Some(elht) {
                            return CaseResult::fail(format!(
                                "replayed log_head_txid expected {}, got {:?}",
                                elht, rtx
                            ));
                        }
                    }
                }
            }
            CaseResult::admit()
        }
        Err(e) => CaseResult::refuse(e),
    }
}

fn run_log_fraud(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let fraud = &inputs["fraud"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let before_entries = journal_opt.as_ref().map(|j| j.entries.len()).unwrap_or(0);
    let before_closures = journal_opt
        .as_ref()
        .map(|j| j.closure_write_count)
        .unwrap_or(0);

    let res = verify_log_fraud(
        fraud,
        chain,
        &cfg,
        journal_opt.as_mut(),
        inputs.get("origin_bundle").filter(|v| !v.is_null()),
    );

    let after_entries = journal_opt.as_ref().map(|j| j.entries.len()).unwrap_or(0);
    let after_closures = journal_opt
        .as_ref()
        .map(|j| j.closure_write_count)
        .unwrap_or(0);
    if inputs
        .get("expect_zero_closures")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && after_closures != before_closures
    {
        return CaseResult::fail(format!(
            "expect_zero_closures violated: {} -> {}",
            before_closures, after_closures
        ));
    }
    if inputs
        .get("expect_zero_writes")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && after_entries != before_entries
    {
        return CaseResult::fail(format!(
            "expect_zero_writes violated: {} -> {}",
            before_entries, after_entries
        ));
    }

    match res {
        Ok(()) => {
            // Optional post-fraud check against ticket or release
            if let (Some(pt), Some(pp)) = (
                inputs.get("post_fraud_ticket").filter(|v| !v.is_null()),
                inputs.get("post_fraud_policy").filter(|v| !v.is_null()),
            ) {
                let mut tcfg = cfg.clone();
                tcfg.enabled_modules
                    .insert("artifact-notarization".to_string());
                return from_res(verify_artifact_ticket(
                    pt,
                    pp,
                    chain,
                    &tcfg,
                    journal_opt.as_mut(),
                    None,
                    None,
                ));
            }
            if let Some(pr) = inputs.get("post_fraud_release").filter(|v| !v.is_null()) {
                let ropts = VerifyReleaseOpts {
                    log_ctx: inputs.get("post_fraud_log_ctx").filter(|v| !v.is_null()),
                    ..Default::default()
                };
                return from_res(verify_release(
                    pr,
                    chain,
                    &cfg,
                    journal_opt.as_mut(),
                    &ropts,
                ));
            }
            CaseResult::admit()
        }
        Err(e) => CaseResult::refuse(e),
    }
}

fn run_artifact_ticket(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let chain = &inputs["chain"];
    let policy = &inputs["policy"];
    let ticket = &inputs["ticket"];
    let mut journal_opt = inputs
        .get("journal")
        .filter(|v| v.is_object())
        .map(|jv| FencedJournal::from_dict(jv, &cfg.pinned_network, &cfg.pinned_genesis));
    let ob_map = parse_origin_bundles_map(inputs.get("origin_bundles_by_oid"));
    let prov: Option<Vec<Value>> = inputs
        .get("provisional_revocations")
        .and_then(|v| v.as_array())
        .cloned();
    from_res(verify_artifact_ticket(
        ticket,
        policy,
        chain,
        &cfg,
        journal_opt.as_mut(),
        ob_map.as_ref(),
        prov.as_deref(),
    ))
}

fn run_tier2_name_history(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let page = &inputs["page"];
    let opts = VerifyTier2Opts {
        expected_owner_policy: &inputs["expected_owner_policy"],
        trusted_checkpoint: inputs.get("trusted_checkpoint").filter(|v| !v.is_null()),
        minimum_chainwork: parse_biguint_val(inputs.get("minimum_chainwork")),
        current_time: inputs.get("current_time").and_then(|v| v.as_u64()),
        allow_unresolved_voluntary_rebind: inputs
            .get("allow_unresolved_voluntary_rebind")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };
    match verify_tier2_name_history_page(page, &cfg, &opts) {
        Ok(res) => {
            if let Some(eoa) = inputs
                .get("expect_owner_authored")
                .and_then(|v| v.as_array())
            {
                let want: Vec<bool> = eoa.iter().filter_map(|v| v.as_bool()).collect();
                if res.owner_authored_flags != want {
                    return CaseResult::fail(format!(
                        "expect_owner_authored {:?}, got {:?}",
                        want, res.owner_authored_flags
                    ));
                }
            }
            if inputs
                .get("expect_final_owner_policy_is_none")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                && res.final_owner_policy.is_some()
            {
                return CaseResult::fail(format!(
                    "expect_final_owner_policy_is_none violated: got {:?}",
                    res.final_owner_policy
                ));
            }
            if let Some(encp) = inputs
                .get("expect_next_cursor_owner_policy")
                .filter(|v| !v.is_null())
            {
                let actual = res
                    .next_cursor_owner_policy
                    .as_ref()
                    .or(res.final_owner_policy.as_ref());
                if !actual.map(|a| canonical_eq(a, encp)).unwrap_or(false) {
                    return CaseResult::fail(format!(
                        "expect_next_cursor_owner_policy mismatch: got {:?}",
                        actual
                    ));
                }
            }
            if let Some(enhc) = inputs
                .get("expect_next_header_checkpoint")
                .filter(|v| !v.is_null())
            {
                if !canonical_eq(&res.next_header_checkpoint, enhc) {
                    return CaseResult::fail(format!(
                        "expect_next_header_checkpoint mismatch: expected {}, got {}",
                        enhc, res.next_header_checkpoint
                    ));
                }
            }
            CaseResult::admit()
        }
        Err(e) => CaseResult::refuse(e),
    }
}

// ============================================================================
// 4.6 Grants, Two-Phase Execution, Journal & Optional Module Runners
// ============================================================================

fn run_invocation(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let before_entries = journal.entries.len();
    let before_closures = journal.closure_write_count;

    let write_race_str = inputs.get("write_race").and_then(|v| {
        v.as_str().or_else(|| if v.as_bool() == Some(true) { Some("fence") } else { None })
    });
    let opts = VerifyInvocationOpts {
        use_txid: inputs.get("use_txid").and_then(|v| v.as_str()),
        actual_message_meta: inputs.get("actual_message_meta").filter(|v| !v.is_null()),
        raw_message_hex: inputs.get("raw_message_hex").and_then(|v| v.as_str()),
        write_race: write_race_str,
        persist_reservation: true,
    };

    let out = verify_invocation(
        &inputs["invocation"],
        &inputs["bundle"],
        &inputs["executor_cfg"],
        &inputs["chain"],
        &cfg,
        &mut journal,
        &opts,
    );

    if inputs
        .get("expect_zero_closures")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && journal.closure_write_count != before_closures
    {
        return CaseResult::fail(format!(
            "expect_zero_closures violated: {} -> {}",
            before_closures, journal.closure_write_count
        ));
    }
    if inputs
        .get("expect_zero_writes")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && journal.entries.len() != before_entries
    {
        return CaseResult::fail(format!(
            "expect_zero_writes violated: {} -> {}",
            before_entries,
            journal.entries.len()
        ));
    }

    outcome_to_result(&out)
}

fn run_two_phase_commit(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let opts = VerifyInvocationOpts {
        use_txid: inputs.get("use_txid").and_then(|v| v.as_str()),
        actual_message_meta: inputs.get("actual_message_meta").filter(|v| !v.is_null()),
        raw_message_hex: inputs.get("raw_message_hex").and_then(|v| v.as_str()),
        write_race: None,
        persist_reservation: true,
    };

    // Phase 1: admit_and_reserve
    let p1 = verify_invocation(
        &inputs["invocation"],
        &inputs["bundle"],
        &inputs["executor_cfg"],
        &inputs["chain"],
        &cfg,
        &mut journal,
        &opts,
    );
    if !matches!(p1.verdict, Verdict::Admit) {
        return outcome_to_result(&p1);
    }

    // Optional retry before commit -> MUST return UNCERTAIN with 0 writes
    if inputs
        .get("retry_before_commit")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let before = journal.entries.len();
        let retry = verify_invocation(
            &inputs["invocation"],
            &inputs["bundle"],
            &inputs["executor_cfg"],
            &inputs["chain"],
            &cfg,
            &mut journal,
            &opts,
        );
        if journal.entries.len() != before {
            return CaseResult::fail("retry_before_commit wrote to journal");
        }
        return outcome_to_result(&retry);
    }

    // Phase 2: commit_result
    let Some(receipt_env) = inputs.get("receipt_env").filter(|v| !v.is_null()) else {
        return CaseResult::fail("missing receipt_env in two_phase_commit");
    };
    if let Err(e) = commit_result(
        receipt_env,
        &inputs["executor_cfg"],
        &cfg,
        &mut journal,
        inputs.get("actual_quota_usage").filter(|v| !v.is_null()),
        None,
    ) {
        return CaseResult::refuse(e);
    }

    // Serialize & replay into fresh FencedJournal (optionally dropping receipt blob!)
    let mut rstore = journal.receipt_store.clone();
    if inputs
        .get("drop_receipt_blob_on_restart")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        rstore.clear();
    }
    let w = journal.witness.borrow();
    let (w_pos, w_commit) = (w.pos, w.commitment.clone());
    drop(w);
    let mut replayed = match FencedJournal::replay_persisted_entries(
        &journal.journal_id,
        &journal.network,
        &journal.genesis,
        &journal.entries,
        &rstore,
        Some(w_pos),
        Some(&w_commit),
        true,
        true,
    ) {
        Ok(r) => r,
        Err(e) => return CaseResult::refuse(e),
    };

    // Post-restart idempotent replay (0 writes!)
    let before = replayed.entries.len();
    let p_retry = verify_invocation(
        &inputs["invocation"],
        &inputs["bundle"],
        &inputs["executor_cfg"],
        &inputs["chain"],
        &cfg,
        &mut replayed,
        &opts,
    );
    if replayed.entries.len() != before {
        return CaseResult::fail("post-restart replay wrote to journal");
    }
    if let Some(eca) = inputs
        .get("expect_cached_receipt_ca")
        .and_then(|v| v.as_str())
    {
        if p_retry.cached_receipt_ca.as_deref() != Some(eca) {
            return CaseResult::fail(format!(
                "expect_cached_receipt_ca '{}', got {:?}",
                eca, p_retry.cached_receipt_ca
            ));
        }
    }
    outcome_to_result(&p_retry)
}

fn run_commit_edge(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let opts = VerifyInvocationOpts {
        use_txid: inputs.get("use_txid").and_then(|v| v.as_str()),
        actual_message_meta: inputs.get("actual_message_meta").filter(|v| !v.is_null()),
        raw_message_hex: inputs.get("raw_message_hex").and_then(|v| v.as_str()),
        write_race: None,
        persist_reservation: true,
    };

    let skip_p1 = inputs
        .get("skip_phase1")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !skip_p1 {
        let p1 = verify_invocation(
            &inputs["invocation"],
            &inputs["bundle"],
            &inputs["executor_cfg"],
            &inputs["chain"],
            &cfg,
            &mut journal,
            &opts,
        );
        if !matches!(p1.verdict, Verdict::Admit) {
            return outcome_to_result(&p1);
        }
    }

    if inputs
        .get("self_contained_restart")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        journal = match replay_roundtrip(&journal) {
            Ok(r) => r,
            Err(e) => return CaseResult::refuse(e),
        };
    }

    // Primary commit_result
    let res1 = commit_result(
        &inputs["receipt_env"],
        &inputs["executor_cfg"],
        &cfg,
        &mut journal,
        inputs.get("actual_quota_usage").filter(|v| !v.is_null()),
        inputs.get("override_grant_id").and_then(|v| v.as_str()),
    );
    if let Err(e) = res1 {
        return CaseResult::refuse(e);
    }

    // Assertions right after primary commit
    if let Some(et) = inputs.get("expect_total_entries").and_then(|v| v.as_u64()) {
        if journal.entries.len() as u64 != et {
            return CaseResult::fail(format!(
                "expect_total_entries={}, got {}",
                et,
                journal.entries.len()
            ));
        }
    }
    if let Some(ehc) = inputs
        .get("expect_head_commitment")
        .and_then(|v| v.as_str())
    {
        if journal.commitment != ehc {
            return CaseResult::fail(format!(
                "expect_head_commitment={}, got {}",
                ehc, journal.commitment
            ));
        }
    }
    if let Some(eso) = inputs
        .get("expect_settlement_order")
        .and_then(|v| v.as_array())
    {
        let last = journal.entries.last();
        let actual_order: Vec<String> = last
            .and_then(|e| e["body"]["settlements"].as_array())
            .map(|arr| {
                arr.iter()
                    .map(|l| {
                        let acc = l["account"].as_str().unwrap_or("");
                        let ro = l
                            .get("row_ordinal")
                            .and_then(|v| v.as_u64())
                            .map(|n| n.to_string())
                            .unwrap_or_default();
                        let qk = l["quota_kind"].as_str().unwrap_or("");
                        let u = l["unit"].as_str().unwrap_or("");
                        format!("{}:{}:{}:{}", acc, ro, qk, u)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let want: Vec<String> = eso
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
        if actual_order != want {
            return CaseResult::fail(format!(
                "expect_settlement_order {:?}, got {:?}",
                want, actual_order
            ));
        }
    }
    if let Some(esra) = inputs
        .get("expect_settlement_recorded_at")
        .and_then(|v| v.as_u64())
    {
        let actual = journal
            .entries
            .last()
            .and_then(|e| e["body"]["recorded_at"].as_u64());
        if actual != Some(esra) {
            return CaseResult::fail(format!(
                "expect_settlement_recorded_at {}, got {:?}",
                esra, actual
            ));
        }
    }

    // Optional second_receipt_env
    if let Some(r2) = inputs.get("second_receipt_env").filter(|v| !v.is_null()) {
        let before = journal.entries.len();
        match commit_result(
            r2,
            &inputs["executor_cfg"],
            &cfg,
            &mut journal,
            inputs.get("actual_quota_usage").filter(|v| !v.is_null()),
            inputs.get("override_grant_id").and_then(|v| v.as_str()),
        ) {
            Ok(_) => {
                // Idempotent same receipt MUST write 0 new entries!
                if content_addr(r2).ok() == content_addr(&inputs["receipt_env"]).ok()
                    && journal.entries.len() != before
                {
                    return CaseResult::fail("idempotent second_receipt_env wrote to journal");
                }
            }
            Err(e) => return CaseResult::refuse(e),
        }
    }

    // Optional admit_replay_after_p2
    if let Some(arp) = inputs
        .get("admit_replay_after_p2")
        .and_then(|v| v.as_object())
    {
        let out = verify_invocation(
            &inputs["invocation"],
            &inputs["bundle"],
            &inputs["executor_cfg"],
            &inputs["chain"],
            &cfg,
            &mut journal,
            &opts,
        );
        let got = outcome_to_result(&out);
        if let Err(msg) = check_step_expect(&Value::Object(arp.clone()), &got) {
            return CaseResult::fail(msg);
        }
    }

    // Optional extra_commits
    if let Some(ecs) = inputs.get("extra_commits").and_then(|v| v.as_array()) {
        for ec in ecs {
            if ec
                .get("restart_before")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                journal = match replay_roundtrip(&journal) {
                    Ok(r) => r,
                    Err(e) => return CaseResult::fail(format!("restart_before failed: {}", e)),
                };
            }
            let before = journal.entries.len();
            let got = from_res(commit_result(
                &ec["receipt_env"],
                &inputs["executor_cfg"],
                &cfg,
                &mut journal,
                None,
                None,
            ));
            if let Err(msg) = check_step_expect(ec, &got) {
                return CaseResult::fail(msg);
            }
            if ec
                .get("expect_zero_writes")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                && journal.entries.len() != before
            {
                return CaseResult::fail("extra_commit expect_zero_writes violated");
            }
            if let Some(ep) = ec.get("expect_pos").and_then(|v| v.as_u64()) {
                if journal.pos != ep {
                    return CaseResult::fail(format!(
                        "extra_commit expect_pos={}, got {}",
                        ep, journal.pos
                    ));
                }
            }
            if let Some(cbs) = ec.get("check_balances").and_then(|v| v.as_array()) {
                if let Err(msg) = check_balances(&journal, cbs, "extra_commit") {
                    return CaseResult::fail(msg);
                }
            }
        }
    }

    if let Some(esucc) = inputs
        .get("expect_single_use_closure_count")
        .and_then(|v| v.as_u64())
    {
        let cnt = journal
            .entries
            .iter()
            .filter(|e| {
                e["kind"].as_str() == Some("settlement")
                    && e["body"]
                        .get("single_use_consumed")
                        .and_then(|v| v.as_bool())
                        == Some(true)
            })
            .count() as u64;
        if cnt != esucc {
            return CaseResult::fail(format!(
                "expect_single_use_closure_count={}, got {}",
                esucc, cnt
            ));
        }
    }

    // Optional post_restart_new_invocation
    if let Some(prni) = inputs
        .get("post_restart_new_invocation")
        .filter(|v| !v.is_null())
    {
        let mut replayed = match replay_roundtrip(&journal) {
            Ok(r) => r,
            Err(e) => return CaseResult::refuse(e),
        };
        let out = verify_invocation(
            prni,
            &inputs["bundle"],
            &inputs["executor_cfg"],
            &inputs["chain"],
            &cfg,
            &mut replayed,
            &opts,
        );
        return outcome_to_result(&out);
    }

    CaseResult::admit()
}

fn run_single_use_anti_dos(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let before = journal.entries.len();

    // 1. Foreign 0x11 presentation -> MUST refuse SEAL_SPENT with 0 journal writes!
    let f_opts = VerifyInvocationOpts {
        use_txid: inputs["foreign_use_txid"].as_str(),
        actual_message_meta: inputs.get("actual_message_meta").filter(|v| !v.is_null()),
        raw_message_hex: None,
        write_race: None,
        persist_reservation: true,
    };
    let f_out = verify_invocation(
        &inputs["foreign_invocation"],
        &inputs["bundle"],
        &inputs["executor_cfg"],
        &inputs["chain"],
        &cfg,
        &mut journal,
        &f_opts,
    );
    match f_out.verdict {
        Verdict::Refuse(ref c) if c == "SEAL_SPENT" => {}
        other => {
            return CaseResult::fail(format!(
                "foreign single-use expected REFUSE/SEAL_SPENT, got {:?}",
                other
            ));
        }
    }
    if journal.entries.len() != before {
        return CaseResult::fail("foreign single-use wrote to journal (poisoned grant)");
    }

    // 2. Legitimate grantee presentation -> MUST ADMIT!
    let g_opts = VerifyInvocationOpts {
        use_txid: inputs["good_use_txid"].as_str(),
        actual_message_meta: inputs.get("actual_message_meta").filter(|v| !v.is_null()),
        raw_message_hex: None,
        write_race: None,
        persist_reservation: true,
    };
    let g_out = verify_invocation(
        &inputs["good_invocation"],
        &inputs["bundle"],
        &inputs["executor_cfg"],
        &inputs["chain"],
        &cfg,
        &mut journal,
        &g_opts,
    );
    outcome_to_result(&g_out)
}

fn run_sibling_rows_replay(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let chain = &inputs["chain"];
    let exec_cfg = &inputs["executor_cfg"];
    let steps = inputs["steps"].as_array().cloned().unwrap_or_default();

    for st in &steps {
        let opts = VerifyInvocationOpts {
            use_txid: None,
            actual_message_meta: st.get("actual_message_meta").filter(|v| !v.is_null()),
            raw_message_hex: None,
            write_race: None,
            persist_reservation: true,
        };
        let out = verify_invocation(
            &st["invocation"],
            &st["bundle"],
            exec_cfg,
            chain,
            &cfg,
            &mut journal,
            &opts,
        );
        let got = outcome_to_result(&out);
        if let Err(msg) = check_step_expect(st, &got) {
            return CaseResult::fail(msg);
        }
    }

    let cbs = inputs["check_balances"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if let Err(msg) = check_balances(&journal, &cbs, "live") {
        return CaseResult::fail(msg);
    }

    let replayed = match replay_roundtrip(&journal) {
        Ok(r) => r,
        Err(e) => return CaseResult::fail(format!("replay failed: {}", e)),
    };
    if replayed.commitment != journal.commitment || replayed.pos != journal.pos {
        return CaseResult::fail("replayed commitment/pos mismatch");
    }
    if let Err(msg) = check_balances(&replayed, &cbs, "replayed") {
        return CaseResult::fail(msg);
    }
    CaseResult::admit()
}

fn run_restart_recovery(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let exec_cfg = &inputs["executor_cfg"];

    let pre = inputs["pre_restart_steps"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for st in &pre {
        let opts = VerifyInvocationOpts {
            use_txid: st.get("use_txid").and_then(|v| v.as_str()),
            actual_message_meta: st.get("actual_message_meta").filter(|v| !v.is_null()),
            raw_message_hex: st.get("raw_message_hex").and_then(|v| v.as_str()),
            write_race: None,
            persist_reservation: true,
        };
        let out = verify_invocation(
            &st["invocation"],
            &st["bundle"],
            exec_cfg,
            &st["chain"],
            &cfg,
            &mut journal,
            &opts,
        );
        let got = outcome_to_result(&out);
        if let Err(msg) = check_step_expect(st, &got) {
            return CaseResult::fail(msg);
        }
        if matches!(out.verdict, Verdict::Admit) {
            if let Some(renv) = st.get("receipt_env").filter(|v| !v.is_null()) {
                if let Err(e) = commit_result(
                    renv,
                    exec_cfg,
                    &cfg,
                    &mut journal,
                    st.get("actual_quota_usage").filter(|v| !v.is_null()),
                    None,
                ) {
                    return CaseResult::fail(format!(
                        "pre_restart commit_result failed: {}",
                        e
                    ));
                }
            }
        }
    }

    // Replay into fresh FencedJournal and verify exact state reconstruction
    let mut replayed = match replay_roundtrip(&journal) {
        Ok(r) => r,
        Err(e) => return CaseResult::fail(format!("restart replay failed: {}", e)),
    };
    if replayed.commitment != journal.commitment
        || replayed.pos != journal.pos
        || replayed.quotas_used != journal.quotas_used
        || replayed.quota_watermarks != journal.quota_watermarks
        || replayed.settled_invocations != journal.settled_invocations
    {
        return CaseResult::fail("restart reconstructed state diverged from live journal");
    }

    let post = inputs["post_restart_steps"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for st in &post {
        let before = replayed.entries.len();
        let opts = VerifyInvocationOpts {
            use_txid: st.get("use_txid").and_then(|v| v.as_str()),
            actual_message_meta: st.get("actual_message_meta").filter(|v| !v.is_null()),
            raw_message_hex: st.get("raw_message_hex").and_then(|v| v.as_str()),
            write_race: None,
            persist_reservation: true,
        };
        let out = verify_invocation(
            &st["invocation"],
            &st["bundle"],
            exec_cfg,
            &st["chain"],
            &cfg,
            &mut replayed,
            &opts,
        );
        let got = outcome_to_result(&out);
        if let Err(msg) = check_step_expect(st, &got) {
            return CaseResult::fail(msg);
        }
        if st
            .get("expect_zero_writes")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && replayed.entries.len() != before
        {
            return CaseResult::fail("post_restart expect_zero_writes violated");
        }
        if let Some(eca) = st.get("expect_cached_receipt_ca").and_then(|v| v.as_str()) {
            if out.cached_receipt_ca.as_deref() != Some(eca) {
                return CaseResult::fail(format!(
                    "post_restart expect_cached_receipt_ca {}, got {:?}",
                    eca, out.cached_receipt_ca
                ));
            }
        }
    }

    CaseResult::admit()
}

fn run_multi_step_journal(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let steps = inputs["steps"].as_array().cloned().unwrap_or_default();

    for st in &steps {
        let kind = st["kind"].as_str().unwrap_or("");
        let before_entries = journal.entries.len();
        let before_closures = journal.closure_write_count;

        if kind == "replay_restart" {
            journal = match replay_roundtrip(&journal) {
                Ok(r) => r,
                Err(e) => return CaseResult::fail(format!("replay_restart failed: {}", e)),
            };
            continue;
        }
        if kind == "record_closure" {
            let subj = st["subject"].clone();
            let cause = st["cause"].as_str().unwrap_or("SEAL_SPENT");
            let obs_at = st.get("observed_at").and_then(|v| v.as_u64()).unwrap_or(0);
            let obs_h = st.get("observed_height").and_then(|v| v.as_u64());
            if let Err(e) = journal.record_closure(subj, cause, obs_at, obs_h, None) {
                return CaseResult::fail(format!("record_closure failed: {}", e));
            }
            if let Some(ed) = st.get("expect_entries_delta").and_then(|v| v.as_u64()) {
                let d = journal.entries.len().saturating_sub(before_entries) as u64;
                if d != ed {
                    return CaseResult::fail(format!(
                        "record_closure expect_entries_delta {}, got {}",
                        ed, d
                    ));
                }
            }
            continue;
        }

        let got = match kind {
            "invocation" => {
                let opts = VerifyInvocationOpts {
                    use_txid: st.get("use_txid").and_then(|v| v.as_str()),
                    actual_message_meta: st.get("actual_message_meta").filter(|v| !v.is_null()),
                    raw_message_hex: st.get("raw_message_hex").and_then(|v| v.as_str()),
                    write_race: None,
                    persist_reservation: true,
                };
                outcome_to_result(&verify_invocation(
                    &st["invocation"],
                    &st["bundle"],
                    &st["executor_cfg"],
                    &st["chain"],
                    &cfg,
                    &mut journal,
                    &opts,
                ))
            }
            "credential" => {
                let opts = VerifyCredentialOpts {
                    anchor_txid: st.get("anchor_txid").and_then(|v| v.as_str()),
                    origin_bundle: st.get("origin_bundle").filter(|v| !v.is_null()),
                    ..Default::default()
                };
                from_res(verify_credential(
                    &st["credential"],
                    &st["chain"],
                    &cfg,
                    Some(&mut journal),
                    &opts,
                ))
            }
            "federation" => {
                let mut fcfg = cfg.clone();
                fcfg.enabled_modules
                    .insert("federated-screening".to_string());
                from_res(verify_federation_disclosure(
                    &st["grant"],
                    &st["policy"],
                    &st["peer_ctx"],
                    Some(&st["chain"]),
                    &fcfg,
                    Some(&mut journal),
                ))
            }
            "auth_challenge" => {
                let opts = VerifyAuthChallengeOpts {
                    service_id: st["service_id"].as_str().unwrap_or(""),
                    expected_audience: st.get("expected_audience").and_then(|v| v.as_str()),
                    expected_channel_binding: st
                        .get("expected_channel_binding")
                        .and_then(|v| v.as_str()),
                    expected_rp_id: st.get("expected_rp_id").and_then(|v| v.as_str()),
                    expected_registration: st
                        .get("expected_registration")
                        .filter(|v| !v.is_null()),
                    auth_proof: st.get("auth_proof").filter(|v| !v.is_null()),
                    manifests: st.get("manifests").filter(|v| !v.is_null()),
                    origin_bundle: st.get("origin_bundle").filter(|v| !v.is_null()),
                };
                from_res(verify_auth_challenge(
                    &st["challenge"],
                    &st["chain"],
                    &cfg,
                    &mut journal,
                    &opts,
                ))
            }
            "auth_upgrade" => {
                let opts = VerifyAuthUpgradeOpts {
                    expected_service_id: st["expected_service_id"].as_str().unwrap_or(""),
                    expected_provisional_auth_pubkey: st["expected_provisional_auth_pubkey"]
                        .as_str()
                        .unwrap_or(""),
                    expected_provisional_auth_alg: st
                        .get("expected_provisional_auth_alg")
                        .and_then(|v| v.as_str())
                        .unwrap_or("bip340"),
                    expected_provisional_rp_id: st
                        .get("expected_provisional_rp_id")
                        .and_then(|v| v.as_str()),
                    expected_account_id: st.get("expected_account_id").and_then(|v| v.as_str()),
                    expected_audience: st.get("expected_audience").and_then(|v| v.as_str()),
                    expected_channel_binding: st
                        .get("expected_channel_binding")
                        .and_then(|v| v.as_str()),
                    expected_rp_id: st.get("expected_rp_id").and_then(|v| v.as_str()),
                    auth_proof: &st["auth_proof"],
                    manifests: &st["manifests"],
                    origin_bundle: st.get("origin_bundle").filter(|v| !v.is_null()),
                };
                from_res(verify_auth_upgrade(
                    &st["upgrade"],
                    &st["chain"],
                    &cfg,
                    Some(&mut journal),
                    &opts,
                ))
            }
            "owner_command" => {
                let opts = VerifyOwnerCommandOpts {
                    is_foreign_service: st
                        .get("is_foreign_service")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    expected_target_executor: st
                        .get("expected_target_executor")
                        .and_then(|v| v.as_str()),
                    device_proof: &st["device_proof"],
                    owner_manifest: st.get("owner_manifest").filter(|v| !v.is_null()),
                    manifests: st.get("manifests").filter(|v| !v.is_null()),
                    origin_bundle: st.get("origin_bundle").filter(|v| !v.is_null()),
                    persist_nonce: true,
                };
                from_res(verify_owner_command(
                    &st["command"],
                    &st["chain"],
                    &cfg,
                    Some(&mut journal),
                    &opts,
                ))
            }
            "statement" => {
                let opts = VerifyStatementOpts {
                    is_foreign_service: st
                        .get("is_foreign_service")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    device_proof: st.get("device_proof").filter(|v| !v.is_null()),
                    owner_manifest: st.get("owner_manifest").filter(|v| !v.is_null()),
                    manifests: st.get("manifests").filter(|v| !v.is_null()),
                    origin_bundle: st.get("origin_bundle").filter(|v| !v.is_null()),
                    ..Default::default()
                };
                from_res(verify_statement(
                    &st["statement"],
                    &st["chain"],
                    &cfg,
                    Some(&mut journal),
                    &opts,
                ))
            }
            "origin_status" => {
                let oopts = OriginStatusOpts::default();
                match verify_origin_and_status(
                    &st["origin_bundle"],
                    &st["chain"],
                    &cfg,
                    &oopts,
                    Some(&mut journal),
                ) {
                    Ok(os) => {
                        if os.capacity == "ward" {
                            CaseResult::verdict_str("ADMIT_WARD")
                        } else {
                            CaseResult::verdict_str("ADMIT_AUTONOMOUS")
                        }
                    }
                    Err(e) => CaseResult::refuse(e),
                }
            }
            "manifest" => {
                let empty_roles = HashMap::new();
                let empty_keys = Vec::new();
                let r_opts = ResolveNameOpts {
                    expected_registration: st
                        .get("expected_registration")
                        .filter(|v| !v.is_null()),
                    expected_owner_policy: st
                        .get("expected_owner_policy")
                        .filter(|v| !v.is_null()),
                    at_height: None,
                    recent_block_height: None,
                    require_writer: true,
                    require_history: true,
                    allow_unresolved_0x13: false,
                    disclosed_role_policies: &empty_roles,
                    disclosed_bip340_keys: &empty_keys,
                };
                match resolve_name(
                    st["name"].as_str().unwrap_or(""),
                    &st["chain"],
                    &cfg,
                    &r_opts,
                ) {
                    Ok(res) => from_res(resolve_manifest_with_persist(
                        &res,
                        st.get("manifests").filter(|v| !v.is_null()),
                        None,
                        &st["chain"],
                        &cfg,
                        Some(&mut journal),
                        true,
                    )),
                    Err(e) => CaseResult::refuse(e),
                }
            }
            other => return CaseResult::fail(format!("unknown multi_step kind '{}'", other)),
        };

        if let Err(msg) = check_step_expect(st, &got) {
            return CaseResult::fail(msg);
        }
        if let Some(ed) = st.get("expect_entries_delta").and_then(|v| v.as_u64()) {
            let d = journal.entries.len().saturating_sub(before_entries) as u64;
            if d != ed {
                let lbl = st.get("label").and_then(|v| v.as_str()).unwrap_or("?");
                return CaseResult::fail(format!(
                    "step '{}' expect_entries_delta {}, got {}",
                    lbl, ed, d
                ));
            }
        }
        if let Some(cd) = st.get("expect_closures_delta").and_then(|v| v.as_u64()) {
            let d = journal.closure_write_count.saturating_sub(before_closures) as u64;
            if d != cd {
                let lbl = st.get("label").and_then(|v| v.as_str()).unwrap_or("?");
                return CaseResult::fail(format!(
                    "step '{}' expect_closures_delta {}, got {}",
                    lbl, cd, d
                ));
            }
        }
    }

    if let Some(ehc) = inputs
        .get("expect_head_commitment")
        .and_then(|v| v.as_str())
    {
        if journal.commitment != ehc {
            return CaseResult::fail(format!(
                "expect_head_commitment {}, got {}",
                ehc, journal.commitment
            ));
        }
    }

    CaseResult::admit()
}

fn run_continuity(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let j = build_journal(inputs, &cfg);
    from_res(j.check_continuity())
}

fn run_replay_journal_tamper(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let jid = inputs["journal_id"].as_str().unwrap_or("");
    let entries = inputs["entries"].as_array().cloned().unwrap_or_default();
    let mut rstore = HashMap::new();
    if let Some(rs) = inputs.get("receipt_store").and_then(|v| v.as_object()) {
        for (k, v) in rs {
            rstore.insert(k.clone(), v.clone());
        }
    }
    let w_pos = inputs.get("witness_pos").and_then(|v| v.as_u64());
    let w_commit = inputs.get("witness_commitment").and_then(|v| v.as_str());
    let req_w = inputs
        .get("require_witness")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let wt_active = inputs
        .get("write_token_active")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    from_res(FencedJournal::replay_persisted_entries(
        jid,
        &cfg.pinned_network,
        &cfg.pinned_genesis,
        &entries,
        &rstore,
        w_pos,
        w_commit,
        req_w,
        wt_active,
    ))
}

fn run_journal_cas_fence(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let jid = inputs["journal_id"].as_str().unwrap_or(default_jid());
    let mut replica_a = FencedJournal::new(jid, &cfg.pinned_network, &cfg.pinned_genesis);
    // Replica B shares the same external witness and fences Replica A by incrementing active_write_token!
    replica_a.witness.borrow_mut().fence();
    let body = json!({
        "scope": "invocation",
        "nonce": "1111111111111111111111111111111111111111111111111111111111111111",
        "invocation_id": "2222222222222222222222222222222222222222222222222222222222222222",
        "expires_at": 1800000000u64,
    });
    from_res(replica_a.append("nonce", body))
}

fn run_journal_entry_wire(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let jid = inputs["journal_id"].as_str().unwrap_or(default_jid());
    let kind = inputs["kind"].as_str().unwrap_or("");
    let body = inputs["body"].clone();
    let mut j = FencedJournal::new(jid, &cfg.pinned_network, &cfg.pinned_genesis);
    let before_pos = j.pos;
    let before_commit = j.commitment.clone();
    match j.append(kind, body) {
        Ok(_) => {
            let last = j.entries.last().unwrap();
            let jcs = match jcs_encode(last) {
                Ok(s) => s,
                Err(e) => return CaseResult::refuse(e),
            };
            if let Some(gt) = inputs.get("expect_gt_16384").and_then(|v| v.as_bool()) {
                if gt && jcs.len() <= 16384 {
                    return CaseResult::fail(format!(
                        "expect_gt_16384 failed: len={}",
                        jcs.len()
                    ));
                }
            }
            if let Some(ex) = inputs.get("expect_exact_bytes").and_then(|v| v.as_u64()) {
                if jcs.len() as u64 != ex {
                    return CaseResult::fail(format!(
                        "expect_exact_bytes={}, got {}",
                        ex,
                        jcs.len()
                    ));
                }
            }
            from_res(verify_wire_bytes(
                jcs.as_bytes(),
                Some("seallink-journal-entry/1"),
                &cfg.enabled_modules,
                &[],
            ))
        }
        Err(e) => {
            if j.pos != before_pos || j.commitment != before_commit {
                return CaseResult::fail("failed append mutated journal state");
            }
            CaseResult::refuse(e)
        }
    }
}

fn run_bearer_session(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let before = journal.entries.len();
    let ob_map = parse_origin_bundles_map(inputs.get("origin_bundles_by_oid"));
    let opts = VerifyBearerSessionOpts {
        token: inputs["token"].as_str().unwrap_or(""),
        slot_binding: inputs["slot_binding"].as_str().unwrap_or(""),
        action: inputs.get("action").and_then(|v| v.as_str()),
        target: inputs.get("target").and_then(|v| v.as_str()),
        arguments: inputs.get("arguments").filter(|v| !v.is_null()),
        actual_message_meta: inputs.get("actual_message_meta").filter(|v| !v.is_null()),
        grant_env: inputs.get("grant_env").filter(|v| !v.is_null()),
        parent_grant_env: inputs.get("parent_grant_env").filter(|v| !v.is_null()),
        contract_env: inputs.get("contract_env").filter(|v| !v.is_null()),
        framework_contract_env: inputs
            .get("framework_contract_env")
            .filter(|v| !v.is_null()),
        disclosed_clauses: inputs.get("disclosed_clauses").filter(|v| !v.is_null()),
        executor_cfg: inputs.get("executor_cfg").filter(|v| !v.is_null()),
        manifests: inputs.get("manifests").filter(|v| !v.is_null()),
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        origin_bundles_by_oid: ob_map.as_ref(),
    };
    let res = verify_bearer_session(&inputs["chain"], &cfg, &mut journal, &opts);
    if inputs
        .get("expect_zero_writes")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && journal.entries.len() != before
    {
        return CaseResult::fail(format!(
            "bearer_session expect_zero_writes violated: {} -> {}",
            before,
            journal.entries.len()
        ));
    }
    from_res(res)
}

fn run_session_lifecycle(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let top_exec_cfg = &inputs["executor_cfg"];
    let top_manifests = inputs.get("manifests").filter(|v| !v.is_null());
    let steps = inputs["steps"].as_array().cloned().unwrap_or_default();
    let mut last_token: Option<String> = None;

    for st in &steps {
        let kind = st["kind"].as_str().unwrap_or("");
        let before = journal.entries.len();

        if kind == "replay_restart" {
            journal = match replay_roundtrip(&journal) {
                Ok(r) => r,
                Err(e) => return CaseResult::fail(format!("session replay_restart failed: {}", e)),
            };
            continue;
        }

        let got = match kind {
            "session_open" => {
                let res = verify_session_open(
                    &st["session_open"],
                    &st["bundle"],
                    top_exec_cfg,
                    &st["chain"],
                    &cfg,
                    &mut journal,
                    st.get("bearer_token").and_then(|v| v.as_str()),
                );
                match res {
                    Ok((_sid, tok_opt)) => {
                        if let Some(tok) = tok_opt {
                            last_token = Some(tok);
                        }
                        if let Some(ebt) = st.get("expect_bearer_token").and_then(|v| v.as_bool())
                        {
                            let has_tok = last_token.is_some();
                            if ebt != has_tok {
                                return CaseResult::fail(format!(
                                    "expect_bearer_token={}, has_tok={}",
                                    ebt, has_tok
                                ));
                            }
                        }
                        CaseResult::admit()
                    }
                    Err(e) => CaseResult::refuse(e),
                }
            }
            "bearer_session" => {
                let raw_tok = st["token"].as_str().unwrap_or("");
                let tok_resolved = if raw_tok == "__FROM_OPEN__" {
                    last_token.as_deref().unwrap_or("")
                } else {
                    raw_tok
                };
                // Explicit per-step executor_cfg / manifests overrides top-level (even if null/{}!)
                let eff_exec_cfg: Option<&Value> = if st.as_object().map(|m| m.contains_key("executor_cfg")).unwrap_or(false) {
                    st.get("executor_cfg").filter(|v| !v.is_null())
                } else {
                    Some(top_exec_cfg)
                };
                let eff_manifests: Option<&Value> = if st.as_object().map(|m| m.contains_key("manifests")).unwrap_or(false) {
                    st.get("manifests").filter(|v| !v.is_null())
                } else {
                    top_manifests
                };
                let opts = VerifyBearerSessionOpts {
                    token: tok_resolved,
                    slot_binding: st["slot_binding"].as_str().unwrap_or(""),
                    action: st.get("action").and_then(|v| v.as_str()),
                    target: st.get("target").and_then(|v| v.as_str()),
                    arguments: st.get("arguments").filter(|v| !v.is_null()),
                    actual_message_meta: st.get("actual_message_meta").filter(|v| !v.is_null()),
                    grant_env: st.get("grant_env").filter(|v| !v.is_null()),
                    parent_grant_env: st.get("parent_grant_env").filter(|v| !v.is_null()),
                    contract_env: st.get("contract_env").filter(|v| !v.is_null()),
                    framework_contract_env: st
                        .get("framework_contract_env")
                        .filter(|v| !v.is_null()),
                    disclosed_clauses: st.get("disclosed_clauses").filter(|v| !v.is_null()),
                    executor_cfg: eff_exec_cfg,
                    manifests: eff_manifests,
                    origin_bundle: st.get("origin_bundle").filter(|v| !v.is_null()),
                    origin_bundles_by_oid: None,
                };
                from_res(verify_bearer_session(&st["chain"], &cfg, &mut journal, &opts))
            }
            other => {
                return CaseResult::fail(format!("unknown session_lifecycle step '{}'", other))
            }
        };

        if let Err(msg) = check_step_expect(st, &got) {
            return CaseResult::fail(msg);
        }
        if st
            .get("expect_zero_writes")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && journal.entries.len() != before
        {
            return CaseResult::fail("session_lifecycle expect_zero_writes violated");
        }
        if let Some(edc) = st.get("expect_debit_count").and_then(|v| v.as_u64()) {
            let actual_debits = journal
                .entries
                .last()
                .filter(|e| e["kind"].as_str() == Some("session-use"))
                .and_then(|e| e["body"]["debits"].as_array())
                .map(|a| a.len() as u64)
                .unwrap_or(0);
            if actual_debits != edc {
                return CaseResult::fail(format!(
                    "expect_debit_count={}, got {}",
                    edc, actual_debits
                ));
            }
        }
        if let Some(cbs) = st.get("check_balances").and_then(|v| v.as_array()) {
            if let Err(msg) = check_balances(&journal, cbs, "session_lifecycle") {
                return CaseResult::fail(msg);
            }
        }
    }

    CaseResult::admit()
}

fn run_migration(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let mut journal = build_journal(inputs, &cfg);
    let before = journal.entries.len();
    let ob_map = parse_origin_bundles_map(inputs.get("origin_bundles_by_oid"));
    let mode = inputs
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("activate");
    let opts = VerifyMigrationOpts {
        mode,
        local_executor_pin: inputs.get("local_executor_pin").filter(|v| !v.is_null()),
        holder_assent: inputs.get("holder_assent").filter(|v| !v.is_null()),
        dest_accept_stmt: inputs.get("dest_accept_stmt").filter(|v| !v.is_null()),
        manifests: &inputs["manifests"],
        origin_bundle: inputs.get("origin_bundle").filter(|v| !v.is_null()),
        origin_bundles_by_oid: ob_map.as_ref(),
    };
    let res = verify_migration(
        &inputs["migration"],
        &inputs["export_bundle"],
        inputs.get("chain").filter(|v| !v.is_null()),
        &cfg,
        &mut journal,
        &opts,
    );
    if inputs
        .get("expect_zero_writes")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && journal.entries.len() != before
    {
        return CaseResult::fail(format!(
            "migration expect_zero_writes violated: {} -> {}",
            before,
            journal.entries.len()
        ));
    }
    from_res(res)
}

fn run_federation(case_module: &str, inputs: &Value) -> CaseResult {
    let cfg = match build_verifier_config(case_module, inputs) {
        Ok(c) => c,
        Err(e) => return CaseResult::refuse(e),
    };
    let has_journal = inputs.get("journal").filter(|v| !v.is_null()).is_some();
    let mut journal = if has_journal {
        Some(build_journal(inputs, &cfg))
    } else {
        None
    };
    from_res(verify_federation_disclosure(
        &inputs["grant"],
        &inputs["policy"],
        &inputs["peer_ctx"],
        inputs.get("chain").filter(|v| !v.is_null()),
        &cfg,
        journal.as_mut(),
    ))
}
