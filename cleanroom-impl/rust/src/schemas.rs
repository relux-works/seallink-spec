use crate::constraints::validate_capability_constraints;
use crate::crypto::{
    is_valid_bip340_pk, is_valid_device_pk, is_valid_ed25519_pk, is_valid_p256_compressed_pk,
    is_valid_secp256k1_compressed_pk, is_valid_x25519_pk, signing_digest,
    verify_bip340_signature_set, verify_device_signature_set, guardian_approval_digest,
};
use crate::jcs::{jcs_encode, parse_jcs_bytes};
use crate::ledger::{
    extract_script_policy_xcoords, validate_branch_key_spec_semantics,
    validate_script_policy_semantics,
};
use once_cell::sync::Lazy;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

pub struct ObjectTypeSpec {
    pub type_name: String,
    pub signed: bool,
    pub module: String,
    pub max_bytes: usize,
    pub schema_ref: String,
}

pub struct RequiredQuotaSpec {
    pub kind: String,
    pub resource: String,
    pub unit: String,
}

pub struct ActionSpec {
    pub action: String,
    pub service_type: String,
    pub args_schema_ref: String,
    pub result_schema_ref: String,
    pub target_pattern: regex::Regex,
    pub target_authority: String,
    pub external_mutation: bool,
    pub discloses_data: bool,
    pub allows_executor_ref: bool,
    pub allows_bearer_session: bool,
    pub requires_contract: bool,
    pub require_seal: bool,
    pub risk_class: u64,
    pub mechanical: bool,
    pub quota_consuming: bool,
    pub required_quotas: Vec<RequiredQuotaSpec>,
    pub allowed_where_predicates: HashMap<String, Vec<String>>,
    pub guardian_event_class: String,
    pub args_validator: jsonschema::Validator,
    pub result_validator: jsonschema::Validator,
}

pub struct RegistryBundle {
    pub repo_root: PathBuf,
    pub object_types: HashMap<String, ObjectTypeSpec>,
    pub refusal_codes: HashSet<String>,
    pub actions: HashMap<String, ActionSpec>,
    pub forbidden_locator_schemes: HashSet<String>,
    pub allowed_locator_schemes: HashSet<String>,
    pub type_validators: HashMap<String, jsonschema::Validator>,
    pub name_value_validator: jsonschema::Validator,
    pub clause_object_validator: jsonschema::Validator,
    pub auth_entry_proof_validator: jsonschema::Validator,
    pub device_entry_proof_validator: jsonschema::Validator,
    pub cert_entry_proof_validator: jsonschema::Validator,
    pub member_entry_proof_validator: jsonschema::Validator,
    pub authority_frame_validator: jsonschema::Validator,
    pub gatekeeper_policy_validator: jsonschema::Validator,
    pub smt_proof_validator: jsonschema::Validator,
    pub batch_merkle_proof_validator: jsonschema::Validator,
    pub checkpoints_inclusion_proof_validator: jsonschema::Validator,
    pub state_record_inclusion_validator: jsonschema::Validator,
    pub predecessor_terminal_checkpoint_validator: jsonschema::Validator,
    pub trusted_header_checkpoint_validator: jsonschema::Validator,
    pub migration_export_bundle_validator: jsonschema::Validator,
    pub migration_inventory_validator: jsonschema::Validator,
    pub artifact_schemes: HashSet<String>,
}

pub static REGISTRIES: Lazy<RegistryBundle> = Lazy::new(load_registries);

pub fn repo_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("cleanroom-impl/rust must sit inside repo root")
        .to_path_buf()
}

fn read_json_file(path: &Path) -> Value {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("failed to parse JSON {}: {}", path.display(), e))
}

fn compile_ref_validator(
    registry: &jsonschema::Registry<'_>,
    schema_rel_ref: &str,
) -> jsonschema::Validator {
    let base_url = "https://seallink.org/releases/v1.0.0-draft.16/";
    let full_ref = format!("{}{}", base_url, schema_rel_ref);
    let wrapper = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": full_ref,
    });
    jsonschema::draft202012::options()
        .with_registry(registry)
        .build(&wrapper)
        .unwrap_or_else(|e| panic!("failed to compile schema ref {}: {}", full_ref, e))
}

fn load_registries() -> RegistryBundle {
    let root = repo_root();
    let schemas_dir = root.join("schemas");
    let registry_dir = root.join("registry");

    let schema_files = [
        "common.schema.json",
        "card.schema.json",
        "contract.schema.json",
        "credential.schema.json",
        "grant.schema.json",
        "guardian.schema.json",
        "invocation.schema.json",
        "log.schema.json",
        "manifest.schema.json",
        "name-value.schema.json",
        "origin.schema.json",
        "profile-agent.schema.json",
        "profile-artifact.schema.json",
        "profile-mail.schema.json",
    ];

    let mut reg_builder = jsonschema::Registry::new();
    for fname in &schema_files {
        let val = read_json_file(&schemas_dir.join(fname));
        let id = val
            .get("$id")
            .and_then(|v| v.as_str())
            .expect("schema missing $id")
            .to_string();
        reg_builder = reg_builder
            .add(id, val)
            .unwrap_or_else(|e| panic!("invalid schema resource {}: {}", fname, e));
    }
    let js_registry = reg_builder
        .prepare()
        .expect("failed to build jsonschema Registry");

    // object-types.json
    let ot_json = read_json_file(&registry_dir.join("object-types.json"));
    let mut object_types = HashMap::new();
    let mut type_validators = HashMap::new();
    for entry in ot_json["types"].as_array().expect("types array") {
        let type_name = entry["type"].as_str().unwrap().to_string();
        let signed = entry["signed"].as_bool().unwrap();
        let module = entry["module"].as_str().unwrap().to_string();
        let max_bytes = entry["max_bytes"].as_u64().unwrap() as usize;
        let schema_ref = entry["schema"].as_str().unwrap().to_string();
        let validator = compile_ref_validator(&js_registry, &schema_ref);
        type_validators.insert(type_name.clone(), validator);
        object_types.insert(
            type_name.clone(),
            ObjectTypeSpec {
                type_name,
                signed,
                module,
                max_bytes,
                schema_ref,
            },
        );
    }

    // refusal-codes.json
    let rc_json = read_json_file(&registry_dir.join("refusal-codes.json"));
    let mut refusal_codes = HashSet::new();
    for entry in rc_json["codes"].as_array().expect("codes array") {
        refusal_codes.insert(entry["code"].as_str().unwrap().to_string());
    }

    // locator-schemes.json
    let ls_json = read_json_file(&registry_dir.join("locator-schemes.json"));
    let mut forbidden_locator_schemes = HashSet::new();
    for s in ls_json["forbidden_schemes"].as_array().unwrap() {
        forbidden_locator_schemes.insert(s.as_str().unwrap().to_string());
    }
    let mut allowed_locator_schemes = HashSet::new();
    for entry in ls_json["allowed_schemes"].as_array().unwrap() {
        allowed_locator_schemes.insert(entry["scheme"].as_str().unwrap().to_string());
    }

    // actions.json
    let act_json = read_json_file(&registry_dir.join("actions.json"));
    let mut actions = HashMap::new();
    for entry in act_json["actions"].as_array().unwrap() {
        let action = entry["action"].as_str().unwrap().to_string();
        let args_schema_ref = entry["args_schema"].as_str().unwrap().to_string();
        let result_schema_ref = entry["result_schema"].as_str().unwrap().to_string();
        let args_validator = compile_ref_validator(&js_registry, &args_schema_ref);
        let result_validator = compile_ref_validator(&js_registry, &result_schema_ref);
        let mut allowed_where = HashMap::new();
        if let Some(obj) = entry["allowed_where_predicates"].as_object() {
            for (k, v) in obj {
                let ops: Vec<String> = v
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect();
                allowed_where.insert(k.clone(), ops);
            }
        }
        let mut req_quotas = Vec::new();
        if let Some(arr) = entry["required_quotas"].as_array() {
            for q in arr {
                req_quotas.push(RequiredQuotaSpec {
                    kind: q["kind"].as_str().unwrap().to_string(),
                    resource: q["resource"].as_str().unwrap().to_string(),
                    unit: q["unit"].as_str().unwrap().to_string(),
                });
            }
        }
        actions.insert(
            action.clone(),
            ActionSpec {
                action,
                service_type: entry["service_type"].as_str().unwrap().to_string(),
                args_schema_ref,
                result_schema_ref,
                target_pattern: regex::Regex::new(entry["target_pattern"].as_str().unwrap())
                    .unwrap(),
                target_authority: entry["target_authority"].as_str().unwrap().to_string(),
                external_mutation: entry["external_mutation"].as_bool().unwrap(),
                discloses_data: entry["discloses_data"].as_bool().unwrap(),
                allows_executor_ref: entry["allows_executor_ref"].as_bool().unwrap(),
                allows_bearer_session: entry["allows_bearer_session"].as_bool().unwrap(),
                requires_contract: entry["requires_contract"].as_bool().unwrap(),
                require_seal: entry["require_seal"].as_bool().unwrap(),
                risk_class: entry["risk_class"].as_u64().unwrap(),
                mechanical: entry["mechanical"].as_bool().unwrap(),
                quota_consuming: entry["quota_consuming"].as_bool().unwrap(),
                required_quotas: req_quotas,
                allowed_where_predicates: allowed_where,
                guardian_event_class: entry["guardian_event_class"].as_str().unwrap().to_string(),
                args_validator,
                result_validator,
            },
        );
    }

    // artifact-schemes.json
    let as_json = read_json_file(&registry_dir.join("artifact-schemes.json"));
    let mut artifact_schemes = HashSet::new();
    if let Some(arr) = as_json.get("schemes").and_then(|v| v.as_array()) {
        for entry in arr {
            if let Some(s) = entry.get("scheme").and_then(|v| v.as_str()) {
                artifact_schemes.insert(s.to_string());
            }
        }
    }

    let name_value_validator = compile_ref_validator(&js_registry, "schemas/name-value.schema.json");
    let clause_object_validator =
        compile_ref_validator(&js_registry, "schemas/contract.schema.json#/$defs/ClauseObject");
    let auth_entry_proof_validator = compile_ref_validator(
        &js_registry,
        "schemas/manifest.schema.json#/$defs/AuthEntryProof",
    );
    let device_entry_proof_validator = compile_ref_validator(
        &js_registry,
        "schemas/manifest.schema.json#/$defs/DeviceEntryProof",
    );
    let cert_entry_proof_validator = compile_ref_validator(
        &js_registry,
        "schemas/manifest.schema.json#/$defs/CertEntryProof",
    );
    let member_entry_proof_validator = compile_ref_validator(
        &js_registry,
        "schemas/manifest.schema.json#/$defs/MemberEntryProof",
    );
    let authority_frame_validator = compile_ref_validator(
        &js_registry,
        "schemas/profile-agent.schema.json#/$defs/AuthorityFrame",
    );
    let gatekeeper_policy_validator = compile_ref_validator(
        &js_registry,
        "schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy",
    );
    let smt_proof_validator =
        compile_ref_validator(&js_registry, "schemas/log.schema.json#/$defs/SmtProof");
    let batch_merkle_proof_validator = compile_ref_validator(
        &js_registry,
        "schemas/log.schema.json#/$defs/BatchMerkleProof",
    );
    let checkpoints_inclusion_proof_validator = compile_ref_validator(
        &js_registry,
        "schemas/log.schema.json#/$defs/CheckpointsInclusionProof",
    );
    let state_record_inclusion_validator = compile_ref_validator(
        &js_registry,
        "schemas/log.schema.json#/$defs/StateRecordInclusion",
    );
    let predecessor_terminal_checkpoint_validator = compile_ref_validator(
        &js_registry,
        "schemas/log.schema.json#/$defs/PredecessorTerminalCheckpoint",
    );
    let trusted_header_checkpoint_validator = compile_ref_validator(
        &js_registry,
        "schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint",
    );
    let migration_export_bundle_validator = compile_ref_validator(
        &js_registry,
        "schemas/invocation.schema.json#/$defs/MigrationExportBundle",
    );
    let migration_inventory_validator = compile_ref_validator(
        &js_registry,
        "schemas/invocation.schema.json#/$defs/MigrationInventory",
    );

    RegistryBundle {
        repo_root: root,
        object_types,
        refusal_codes,
        actions,
        forbidden_locator_schemes,
        allowed_locator_schemes,
        type_validators,
        name_value_validator,
        clause_object_validator,
        auth_entry_proof_validator,
        device_entry_proof_validator,
        cert_entry_proof_validator,
        member_entry_proof_validator,
        authority_frame_validator,
        gatekeeper_policy_validator,
        smt_proof_validator,
        batch_merkle_proof_validator,
        checkpoints_inclusion_proof_validator,
        state_record_inclusion_validator,
        predecessor_terminal_checkpoint_validator,
        trusted_header_checkpoint_validator,
        migration_export_bundle_validator,
        migration_inventory_validator,
        artifact_schemes,
    }
}

pub fn default_core_modules() -> HashSet<String> {
    let mut s = HashSet::new();
    s.insert("core".to_string());
    s
}

pub fn extract_object_type(obj: &Value) -> Option<&str> {
    let map = obj.as_object()?;
    if let Some(t) = map.get("type") {
        return t.as_str();
    }
    if let Some(p) = map.get("payload").and_then(|v| v.as_object()) {
        return p.get("type").and_then(|v| v.as_str());
    }
    None
}

// ============================================================================
// Step 1-9b Wire Validation Pipeline (SPEC-01 §7)
// ============================================================================

/// Full byte-level wire validation (Steps 1 through 9b).
pub fn verify_wire_bytes(
    raw: &[u8],
    expected_type: Option<&str>,
    enabled_modules: &HashSet<String>,
    allowed_fido2_origins: &[String],
) -> Result<Value, String> {
    let obj = parse_jcs_bytes(raw, None, false).map_err(|e| e.to_string())?;
    verify_wire_parsed(
        &obj,
        raw.len(),
        expected_type,
        enabled_modules,
        allowed_fido2_origins,
    )?;
    Ok(obj)
}

/// Wire validation starting from an already-parsed JSON Value (re-serializes canonically
/// to run Steps 1-9b faithfully when test fixtures provide JSON objects instead of raw bytes).
pub fn verify_wire_object(
    obj: &Value,
    expected_type: Option<&str>,
    enabled_modules: &HashSet<String>,
    allowed_fido2_origins: &[String],
) -> Result<(), String> {
    // Check null/depth/number/string rules on the Value by canonicalizing and re-parsing
    let canonical = jcs_encode(obj).map_err(|e| e.to_string())?;
    let parsed = parse_jcs_bytes(canonical.as_bytes(), None, false).map_err(|e| e.to_string())?;
    verify_wire_parsed(
        &parsed,
        canonical.len(),
        expected_type,
        enabled_modules,
        allowed_fido2_origins,
    )
}

/// Wire validation for Steps 6-9b (after Steps 1-5 passed).
pub fn verify_wire_parsed(
    obj: &Value,
    byte_len: usize,
    expected_type: Option<&str>,
    enabled_modules: &HashSet<String>,
    allowed_fido2_origins: &[String],
) -> Result<(), String> {
    let regs = &*REGISTRIES;

    // Step 6: Registered type check -> WIRE_TYPE (non-object payload -> WIRE_MEMBER!)
    if let Some(p) = obj.get("payload") {
        if !p.is_object() {
            return Err("WIRE_MEMBER".to_string());
        }
    }
    let type_name = extract_object_type(obj).ok_or_else(|| "WIRE_TYPE".to_string())?;
    let type_spec = regs
        .object_types
        .get(type_name)
        .ok_or_else(|| "WIRE_TYPE".to_string())?;
    if let Some(exp) = expected_type {
        if type_name != exp {
            return Err("WIRE_TYPE".to_string());
        }
    }

    // Step 7: Per-type max_bytes -> WIRE_SIZE
    if byte_len > type_spec.max_bytes {
        return Err("WIRE_SIZE".to_string());
    }

    // Step 7b: Object-type and sub-kind optional-module gate -> ACTION_UNSUPPORTED
    check_step_7b_module_gate(obj, type_spec, enabled_modules)?;

    // Step 8: Closed Draft 2020-12 JSON Schema + 4 cross-field membership checks -> WIRE_MEMBER
    let validator = regs
        .type_validators
        .get(type_name)
        .ok_or_else(|| "WIRE_TYPE".to_string())?;
    if !validator.is_valid(obj) {
        return Err("WIRE_MEMBER".to_string());
    }
    check_step_8_cross_field_membership(obj, type_name, regs)?;

    // Step 9a: Optional webauthn-fido2 module gate -> ACTION_UNSUPPORTED
    if !enabled_modules.contains("webauthn-fido2") && contains_fido2_construct(obj, type_name) {
        return Err("ACTION_UNSUPPORTED".to_string());
    }

    // Step 9b.1: WIRE_INTEGER pass
    check_step_9b_1_integers(obj, type_name)?;

    // Step 9b.2: WIRE_STRING pass (LocatorUri against registry/locator-schemes.json)
    check_step_9b_2_locators(obj, type_name, regs)?;

    // Step 9b.3: WIRE_KEY pass (schema-path-driven across the entire document)
    check_step_9b_3_keys(obj, type_name)?;

    // Step 9b.4: WIRE_SIGNATURE pass (embedded policies + signed envelope crypto)
    check_step_9b_4_signatures(obj, type_name, allowed_fido2_origins)?;

    // Step 9b.5: WIRE_CONSTRAINT pass (Constraint Algebra & quota deduplication)
    check_step_9b_5_constraints(obj, type_name, regs)?;

    // Step 9b.6: CHAIN_SCRIPT_UNSUPPORTED pass (ScriptPolicy semantics + tier2 branch ban)
    check_step_9b_6_scripts(obj, type_name)?;

    Ok(())
}

/// Validate a standalone ClauseObject (disclosed contract clause).
pub fn verify_clause_object_bytes(
    raw: &[u8],
    enabled_modules: &HashSet<String>,
) -> Result<Value, String> {
    let obj = parse_jcs_bytes(raw, None, true).map_err(|e| e.to_string())?;
    verify_clause_object(&obj, enabled_modules)?;
    Ok(obj)
}

pub fn verify_clause_object(
    obj: &Value,
    _enabled_modules: &HashSet<String>,
) -> Result<(), String> {
    let regs = &*REGISTRIES;
    if !regs.clause_object_validator.is_valid(obj) {
        return Err("WIRE_MEMBER".to_string());
    }
    if let Some(mt) = obj.get("machine_terms").and_then(|v| v.as_object()) {
        if let (Some(nb), Some(na)) = (
            mt.get("not_before_height").and_then(|v| v.as_u64()),
            mt.get("not_after_height").and_then(|v| v.as_u64()),
        ) {
            if na <= nb {
                return Err("WIRE_INTEGER".to_string());
            }
        }
        if let Some(caps) = mt.get("capabilities").and_then(|v| v.as_array()) {
            for cap in caps {
                check_capability_constraints(cap, regs)?;
            }
        }
    }
    Ok(())
}

// ============================================================================
// Step 7b: Object-Type / Sub-Kind Module Gate
// ============================================================================

fn check_step_7b_module_gate(
    obj: &Value,
    spec: &ObjectTypeSpec,
    enabled_modules: &HashSet<String>,
) -> Result<(), String> {
    if spec.module != "core" && !enabled_modules.contains(&spec.module) {
        return Err("ACTION_UNSUPPORTED".to_string());
    }
    let payload = obj.get("payload").and_then(|v| v.as_object());
    match spec.type_name.as_str() {
        "seallink-statement/1" => {
            if let Some(sk) = payload
                .and_then(|p| p.get("statement_kind"))
                .and_then(|v| v.as_str())
            {
                if (sk == "migration-accept" || sk == "migration-fence")
                    && !enabled_modules.contains("service-migration")
                {
                    return Err("ACTION_UNSUPPORTED".to_string());
                }
            }
        }
        "seallink-assent/1" => {
            if let Some(tt) = payload
                .and_then(|p| p.get("target_type"))
                .and_then(|v| v.as_str())
            {
                if tt == "seallink-migration/1" && !enabled_modules.contains("service-migration") {
                    return Err("ACTION_UNSUPPORTED".to_string());
                }
            }
        }
        "seallink-owner-command/1" => {
            if let Some(cmd) = payload
                .and_then(|p| p.get("command"))
                .and_then(|v| v.as_str())
            {
                if cmd == "approve-pii-disclosure"
                    && !enabled_modules.contains("federated-screening")
                {
                    return Err("ACTION_UNSUPPORTED".to_string());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// Step 8: Post-Schema Cross-Field Membership Invariants
// ============================================================================

fn check_step_8_cross_field_membership(
    obj: &Value,
    type_name: &str,
    regs: &RegistryBundle,
) -> Result<(), String> {
    match type_name {
        "seallink-receipt/1" => {
            if let Some(code) = obj["payload"].get("refusal_code").and_then(|v| v.as_str()) {
                if !regs.refusal_codes.contains(code) {
                    return Err("WIRE_MEMBER".to_string());
                }
            }
        }
        "seallink-contract/1" => {
            let mut seen = HashSet::new();
            if let Some(parties) = obj.get("parties").and_then(|v| v.as_array()) {
                for p in parties {
                    if let Some(pid) = p.get("party_id").and_then(|v| v.as_str()) {
                        if !seen.insert(pid) {
                            return Err("WIRE_MEMBER".to_string());
                        }
                    }
                }
            }
        }
        "seallink-notary/1" => {
            let p = &obj["payload"];
            if p.get("act_kind").and_then(|v| v.as_str()) == Some("contract-ruling") {
                let target = p.get("target_sha256").and_then(|v| v.as_str());
                let cid = p
                    .get("details")
                    .and_then(|d| d.get("contract_id"))
                    .and_then(|v| v.as_str());
                if target != cid {
                    return Err("WIRE_MEMBER".to_string());
                }
            }
        }
        "seallink-manifest/1" => {
            if let Some(providers) = obj.get("providers").and_then(|v| v.as_array()) {
                let mut seen = HashSet::new();
                for p in providers {
                    let st = p.get("service_type").and_then(|v| v.as_str()).unwrap_or("");
                    let lbl = p.get("label").and_then(|v| v.as_str()).unwrap_or("");
                    if !seen.insert((st, lbl)) {
                        return Err("WIRE_MEMBER".to_string());
                    }
                }
            }
        }
        "seallink-journal-entry/1" => {
            if obj.get("kind").and_then(|v| v.as_str()) == Some("settlement") {
                let body = &obj["body"];
                if body.get("outcome").and_then(|v| v.as_str()) == Some("uncertain") {
                    if let Some(setts) = body.get("settlements").and_then(|v| v.as_array()) {
                        for s in setts {
                            if s.get("released").and_then(|v| v.as_str()) != Some("0") {
                                return Err("WIRE_MEMBER".to_string());
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// Step 9a: Optional webauthn-fido2 Module Gate
// ============================================================================

fn contains_fido2_construct(obj: &Value, type_name: &str) -> bool {
    fn walk(val: &Value, path: &[&str], type_name: &str) -> bool {
        // Skip opaque user maps (Credential.claims, Credential.claim_commitments,
        // Origin.claims.identity_commitments, ArtifactIdentity.params, Invocation.arguments)
        match type_name {
            "seallink-credential/1"
                if path == ["payload", "claims"]
                    || path == ["payload", "claim_commitments"] =>
            {
                return false;
            }
            "seallink-origin/1"
                if path == ["payload", "claims", "identity_commitments"] =>
            {
                return false;
            }
            "seallink-invocation/1" if path == ["payload", "arguments"] => {
                return false;
            }
            "seallink-release/1" | "seallink-ticket/1"
                if path.ends_with(&["artifact_identity", "params"]) =>
            {
                return false;
            }
            _ => {}
        }

        match val {
            Value::Object(map) => {
                for (k, v) in map {
                    match k.as_str() {
                        "alg" | "auth_alg" => {
                            if matches!(v.as_str(), Some("fido2-es256" | "fido2-eddsa")) {
                                return true;
                            }
                        }
                        "presence" | "min_presence" => {
                            if matches!(v.as_str(), Some("up" | "uv")) {
                                return true;
                            }
                        }
                        "authenticator_data_hex" | "client_data_hex" => {
                            return true;
                        }
                        _ => {}
                    }
                    let mut next_path = path.to_vec();
                    next_path.push(k.as_str());
                    if walk(v, &next_path, type_name) {
                        return true;
                    }
                }
                false
            }
            Value::Array(arr) => arr.iter().any(|item| walk(item, path, type_name)),
            _ => false,
        }
    }

    walk(obj, &[], type_name)
}

// ============================================================================
// Step 9b.1: WIRE_INTEGER Pass
// ============================================================================

fn parse_u128_str(s: &str) -> Option<u128> {
    let v = s.parse::<u128>().ok()?;
    if v <= u64::MAX as u128 {
        Some(v)
    } else {
        None
    }
}

fn check_step_9b_1_integers(obj: &Value, type_name: &str) -> Result<(), String> {
    match type_name {
        "seallink-receipt/1" => {
            if let Some(arr) = obj["payload"].get("settlements").and_then(|v| v.as_array()) {
                for item in arr {
                    let res = item
                        .get("reserved")
                        .and_then(|v| v.as_str())
                        .and_then(parse_u128_str)
                        .ok_or_else(|| "WIRE_INTEGER".to_string())?;
                    let set = item
                        .get("settled")
                        .and_then(|v| v.as_str())
                        .and_then(parse_u128_str)
                        .ok_or_else(|| "WIRE_INTEGER".to_string())?;
                    let rel = item
                        .get("released")
                        .and_then(|v| v.as_str())
                        .and_then(parse_u128_str)
                        .ok_or_else(|| "WIRE_INTEGER".to_string())?;
                    if res != set + rel {
                        return Err("WIRE_INTEGER".to_string());
                    }
                }
            }
        }
        "seallink-contract/1" => {
            if let Some(win) = obj.get("window").and_then(|v| v.as_object()) {
                if let (Some(nb), Some(na)) = (
                    win.get("not_before_height").and_then(|v| v.as_u64()),
                    win.get("not_after_height").and_then(|v| v.as_u64()),
                ) {
                    if na <= nb {
                        return Err("WIRE_INTEGER".to_string());
                    }
                }
            }
            if let Some(indices) = obj.get("machine_clause_indices").and_then(|v| v.as_array()) {
                let cc_len = obj["clause_commitments"]
                    .as_array()
                    .map(|a| a.len() as u64)
                    .unwrap_or(0);
                let mut prev: Option<u64> = None;
                for item in indices {
                    let idx = item.as_u64().ok_or_else(|| "WIRE_INTEGER".to_string())?;
                    if idx >= cc_len {
                        return Err("WIRE_INTEGER".to_string());
                    }
                    if let Some(p) = prev {
                        if idx <= p {
                            return Err("WIRE_INTEGER".to_string());
                        }
                    }
                    prev = Some(idx);
                }
            }
        }
        "seallink-notary/1" => {
            let p = &obj["payload"];
            if p.get("act_kind").and_then(|v| v.as_str()) == Some("contract-ruling") {
                if let Some(indices) = p
                    .get("details")
                    .and_then(|d| d.get("disclosed_clause_indices"))
                    .and_then(|v| v.as_array())
                {
                    let mut prev: Option<u64> = None;
                    for item in indices {
                        let idx = item.as_u64().ok_or_else(|| "WIRE_INTEGER".to_string())?;
                        if let Some(p_idx) = prev {
                            if idx <= p_idx {
                                return Err("WIRE_INTEGER".to_string());
                            }
                        }
                        prev = Some(idx);
                    }
                }
            }
        }
        "seallink-grant/1" => {
            let p = &obj["payload"];
            let nb = p
                .get("not_before_height")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "WIRE_INTEGER".to_string())?;
            let na = p
                .get("not_after_height")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "WIRE_INTEGER".to_string())?;
            if na <= nb {
                return Err("WIRE_INTEGER".to_string());
            }
            if p.get("revocation")
                .and_then(|r| r.get("mode"))
                .and_then(|v| v.as_str())
                == Some("window_only")
            {
                if na - nb > 12 {
                    return Err("WIRE_INTEGER".to_string());
                }
            }
        }
        "seallink-credential/1" => {
            let p = &obj["payload"];
            if let (Some(nb), Some(na)) = (
                p.get("not_before_height").and_then(|v| v.as_u64()),
                p.get("not_after_height").and_then(|v| v.as_u64()),
            ) {
                if na <= nb {
                    return Err("WIRE_INTEGER".to_string());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// Step 9b.2: WIRE_STRING Pass (LocatorUri & SSRF IP Literal Checks)
// ============================================================================

pub fn is_non_global_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 unspecified
    if o[0] == 0 {
        return true;
    }
    // 10.0.0.0/8 RFC1918
    if o[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 CGNAT
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return true;
    }
    // 127.0.0.0/8 loopback
    if o[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 link-local
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12 RFC1918
    if o[0] == 172 && (o[1] & 0xf0) == 16 {
        return true;
    }
    // 192.0.0.0/24 IETF protocol assignments
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return true;
    }
    // 192.168.0.0/16 RFC1918
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // 198.18.0.0/15 benchmark
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return true;
    }
    // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved/broadcast (includes 255.255.255.255)
    if o[0] >= 224 {
        return true;
    }
    false
}

pub fn is_non_global_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let b = ip.octets();
    // ::/128 unspecified or ::1/128 loopback or ::/96 IPv4-compatible
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    // ::ffff:0:0/96 IPv4-mapped (blocked unconditionally by registry/locator-schemes.json!)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
        return true;
    }
    // 64:ff9b::/96 and 64:ff9b:1::/48 NAT64
    if s[0] == 0x0064 && s[1] == 0xff9b {
        if (s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 0x0001 {
            return true;
        }
    }
    // 100::/64 discard-only
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return true;
    }
    // 2001::/32 Teredo
    if s[0] == 0x2001 && s[1] == 0 {
        return true;
    }
    // 2002::/16 6to4
    if s[0] == 0x2002 {
        return true;
    }
    // fc00::/7 ULA
    if (b[0] & 0xfe) == 0xfc {
        return true;
    }
    // fe80::/10 link-local
    if b[0] == 0xfe && (b[1] & 0xc0) == 0x80 {
        return true;
    }
    // fec0::/10 site-local
    if b[0] == 0xfe && (b[1] & 0xc0) == 0xc0 {
        return true;
    }
    // ff00::/8 multicast
    if b[0] == 0xff {
        return true;
    }
    false
}

fn parse_authority_host_port(authority: &str) -> Result<(&str, Option<u16>), ()> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err(());
    }
    let (host, port_str) = if authority.starts_with('[') {
        let close = authority.find(']').ok_or(())?;
        let host = &authority[1..close];
        if host.contains('%') {
            return Err(()); // forbid IPv6 zone IDs
        }
        let rest = &authority[close + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(p) = rest.strip_prefix(':') {
            Some(p)
        } else {
            return Err(());
        };
        // Must parse as valid IPv6 literal
        let ipv6: Ipv6Addr = host.parse().map_err(|_| ())?;
        if is_non_global_ipv6(ipv6) {
            return Err(());
        }
        (host, port)
    } else if let Some(colon) = authority.rfind(':') {
        let h = &authority[..colon];
        let p = &authority[colon + 1..];
        if h.contains(':') {
            return Err(()); // unbracketed IPv6
        }
        (h, Some(p))
    } else {
        (authority, None)
    };

    if host.is_empty() {
        return Err(());
    }
    let port_num = if let Some(ps) = port_str {
        if ps.is_empty() || !ps.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let p: u32 = ps.parse().map_err(|_| ())?;
        if p == 0 || p > 65535 {
            return Err(());
        }
        Some(p as u16)
    } else {
        None
    };

    // Check IPv4 literal or localhost
    if !authority.starts_with('[') {
        if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
            if is_non_global_ipv4(ipv4) {
                return Err(());
            }
        } else {
            let lower = host.to_ascii_lowercase();
            if lower == "localhost" || lower.ends_with(".localhost") {
                return Err(());
            }
            // Check numeric IPv4 tricks (e.g. single integer or octal/hex IPv4?)
            if host.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
        }
    }

    Ok((host, port_num))
}

pub fn validate_locator_uri(uri: &str, regs: &RegistryBundle) -> Result<(), String> {
    if uri.len() > 512 || uri.is_empty() {
        return Err("WIRE_STRING".to_string());
    }
    if uri.bytes().any(|b| b < 0x21 || b >= 0x7f || b == b'\\') {
        return Err("WIRE_STRING".to_string());
    }
    let (scheme, rest) = uri
        .split_once(':')
        .ok_or_else(|| "WIRE_STRING".to_string())?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if regs.forbidden_locator_schemes.contains(&scheme_lower) {
        return Err("WIRE_STRING".to_string());
    }
    if !regs.allowed_locator_schemes.contains(&scheme_lower) {
        // Unrecognized non-forbidden future RFC 3986 scheme passes wire validation
        return Ok(());
    }

    match scheme_lower.as_str() {
        "https" | "sftp" => {
            let after_slashes = rest
                .strip_prefix("//")
                .ok_or_else(|| "WIRE_STRING".to_string())?;
            let (authority, _path) = match after_slashes.find('/') {
                Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
                None => (after_slashes, ""),
            };
            parse_authority_host_port(authority).map_err(|_| "WIRE_STRING".to_string())?;
        }
        "blossom" => {
            // Strictly blossom://<host>[:<port>]/<64hex>
            let after_slashes = rest
                .strip_prefix("//")
                .ok_or_else(|| "WIRE_STRING".to_string())?;
            let (authority, path) = after_slashes
                .split_once('/')
                .ok_or_else(|| "WIRE_STRING".to_string())?;
            parse_authority_host_port(authority).map_err(|_| "WIRE_STRING".to_string())?;
            if path.len() != 64
                || !path
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("WIRE_STRING".to_string());
            }
        }
        "ipfs" => {
            // ipfs://<cidv1>[/<path>]
            let after_slashes = rest
                .strip_prefix("//")
                .ok_or_else(|| "WIRE_STRING".to_string())?;
            let (cid, _path) = match after_slashes.find('/') {
                Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
                None => (after_slashes, ""),
            };
            if cid.len() < 8
                || !cid.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err("WIRE_STRING".to_string());
            }
        }
        "magnet" => {
            // magnet:?xt=urn:btmh:1220<64hex> (or legacy xt=urn:btih:...); forbid tr/ws/xs/as/x.pe
            let query = rest
                .strip_prefix('?')
                .ok_or_else(|| "WIRE_STRING".to_string())?;
            let mut has_valid_xt = false;
            for param in query.split('&') {
                if param.is_empty() {
                    continue;
                }
                let (k, v) = param.split_once('=').unwrap_or((param, ""));
                let kl = k.to_ascii_lowercase();
                if kl == "tr"
                    || kl.starts_with("tr.")
                    || kl == "ws"
                    || kl.starts_with("ws.")
                    || kl == "xs"
                    || kl.starts_with("xs.")
                    || kl == "as"
                    || kl.starts_with("as.")
                    || kl == "x.pe"
                    || kl.starts_with("x.pe.")
                {
                    return Err("WIRE_STRING".to_string());
                }
                if kl == "xt" || kl.starts_with("xt.") {
                    if let Some(h) = v.strip_prefix("urn:btmh:1220") {
                        if h.len() == 64
                            && h.bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        {
                            has_valid_xt = true;
                        } else {
                            return Err("WIRE_STRING".to_string());
                        }
                    } else if let Some(h) = v.strip_prefix("urn:btih:") {
                        let valid_hex40 = h.len() == 40
                            && h.bytes().all(|b| b.is_ascii_hexdigit());
                        let valid_b32 = h.len() == 32
                            && h.bytes().all(|b| {
                                b.is_ascii_uppercase()
                                    || b.is_ascii_lowercase()
                                    || (b'2'..=b'7').contains(&b)
                            });
                        if valid_hex40 || valid_b32 {
                            has_valid_xt = true;
                        } else {
                            return Err("WIRE_STRING".to_string());
                        }
                    } else {
                        return Err("WIRE_STRING".to_string());
                    }
                }
            }
            if !has_valid_xt {
                return Err("WIRE_STRING".to_string());
            }
        }
        "nostr" => {
            // nostr:<nip19> where nip19 starts with nevent1, naddr1, note1, npub1, nprofile1
            let prefixes = ["nevent1", "naddr1", "note1", "npub1", "nprofile1"];
            let mut matched = None;
            for pfx in &prefixes {
                if let Some(data) = rest.strip_prefix(pfx) {
                    matched = Some(data);
                    break;
                }
            }
            let data = matched.ok_or_else(|| "WIRE_STRING".to_string())?;
            const BECH32_CHARS: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
            if data.len() < 6 || !data.chars().all(|c| BECH32_CHARS.contains(c)) {
                return Err("WIRE_STRING".to_string());
            }
        }
        "seallink" => {
            // seallink://<name>[/<path>]
            let after_slashes = rest
                .strip_prefix("//")
                .ok_or_else(|| "WIRE_STRING".to_string())?;
            if after_slashes.is_empty() || after_slashes.contains('@') {
                return Err("WIRE_STRING".to_string());
            }
            let first = after_slashes.as_bytes()[0];
            if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
                return Err("WIRE_STRING".to_string());
            }
        }
        _ => {}
    }

    Ok(())
}

fn check_step_9b_2_locators(
    obj: &Value,
    type_name: &str,
    regs: &RegistryBundle,
) -> Result<(), String> {
    match type_name {
        "seallink-card/1" => {
            if let Some(av) = obj.get("avatar") {
                if let Some(locs) = av.get("locators").and_then(|v| v.as_array()) {
                    for l in locs {
                        validate_locator_uri(l.as_str().unwrap_or(""), regs)?;
                    }
                }
            }
            if let Some(avs) = obj.get("avatars").and_then(|v| v.as_object()) {
                for av in avs.values() {
                    if let Some(locs) = av.get("locators").and_then(|v| v.as_array()) {
                        for l in locs {
                            validate_locator_uri(l.as_str().unwrap_or(""), regs)?;
                        }
                    }
                }
            }
            if let Some(links) = obj.get("links").and_then(|v| v.as_array()) {
                for link in links {
                    if let Some(u) = link.get("url").and_then(|v| v.as_str()) {
                        validate_locator_uri(u, regs)?;
                    }
                }
            }
        }
        "seallink-statement/1" => {
            let p = &obj["payload"];
            if p.get("statement_kind").and_then(|v| v.as_str()) == Some("profile-section") {
                if let Some(locs) = p
                    .get("locators")
                    .or_else(|| p.get("subject").and_then(|s| s.get("locators")))
                    .and_then(|v| v.as_array())
                {
                    for l in locs {
                        validate_locator_uri(l.as_str().unwrap_or(""), regs)?;
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// Step 9b.3: WIRE_KEY Pass (Schema-Path-Driven)
// ============================================================================

fn check_bip340_key(v: &Value) -> Result<(), String> {
    let s = v.as_str().ok_or_else(|| "WIRE_KEY".to_string())?;
    if is_valid_bip340_pk(s) {
        Ok(())
    } else {
        Err("WIRE_KEY".to_string())
    }
}

fn check_secp256k1_key(v: &Value) -> Result<(), String> {
    let s = v.as_str().ok_or_else(|| "WIRE_KEY".to_string())?;
    if is_valid_secp256k1_compressed_pk(s) {
        Ok(())
    } else {
        Err("WIRE_KEY".to_string())
    }
}

fn check_branch_key_spec_keys(v: &Value) -> Result<(), String> {
    if let Some(s) = v.as_str() {
        if !is_valid_secp256k1_compressed_pk(s) {
            return Err("WIRE_KEY".to_string());
        }
    } else if let Some(obj) = v.as_object() {
        if let Some(pks) = obj.get("pks").and_then(|x| x.as_array()) {
            for pk in pks {
                check_secp256k1_key(pk)?;
            }
        }
    }
    Ok(())
}

fn check_script_policy_keys(v: &Value) -> Result<(), String> {
    let obj = match v.as_object() {
        Some(o) => o,
        None => return Ok(()),
    };
    match obj.get("kind").and_then(|k| k.as_str()) {
        Some("key") => {
            if let Some(pk) = obj.get("pk") {
                check_secp256k1_key(pk)?;
            }
        }
        Some("multisig") => {
            if let Some(pks) = obj.get("pks").and_then(|x| x.as_array()) {
                for pk in pks {
                    check_secp256k1_key(pk)?;
                }
            }
        }
        Some("branch") => {
            if let Some(keys) = obj.get("keys").and_then(|x| x.as_object()) {
                for (k, val) in keys {
                    match k.as_str() {
                        "a" | "b" | "arbiter" | "disposer" | "challenger" => {
                            check_branch_key_spec_keys(val)?;
                        }
                        "issuer" | "grantee" | "guardian" => {
                            check_secp256k1_key(val)?;
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_threshold_policy_keys(v: &Value) -> Result<(), String> {
    if let Some(pks) = v.get("pks").and_then(|x| x.as_array()) {
        for pk in pks {
            check_bip340_key(pk)?;
        }
    }
    Ok(())
}

fn check_device_threshold_policy_keys(v: &Value) -> Result<(), String> {
    let alg = v.get("alg").and_then(|x| x.as_str()).unwrap_or("bip340");
    if let Some(pks) = v.get("pks").and_then(|x| x.as_array()) {
        for pk in pks {
            let s = pk.as_str().ok_or_else(|| "WIRE_KEY".to_string())?;
            if !is_valid_device_pk(alg, s) {
                return Err("WIRE_KEY".to_string());
            }
        }
    }
    Ok(())
}

fn check_device_key_core_keys(v: &Value) -> Result<(), String> {
    let alg = v.get("alg").and_then(|x| x.as_str()).unwrap_or("bip340");
    if let Some(key) = v.get("key").and_then(|x| x.as_str()) {
        if !is_valid_device_pk(alg, key) {
            return Err("WIRE_KEY".to_string());
        }
    }
    Ok(())
}

fn check_signature_set_keys(v: &Value, is_device: bool) -> Result<(), String> {
    let policy = match v.get("policy") {
        Some(p) => p,
        None => return Ok(()),
    };
    let alg = if is_device {
        policy.get("alg").and_then(|x| x.as_str()).unwrap_or("bip340")
    } else {
        "bip340"
    };
    if is_device {
        check_device_threshold_policy_keys(policy)?;
    } else {
        check_threshold_policy_keys(policy)?;
    }
    if let Some(sigs) = v.get("sigs").and_then(|x| x.as_array()) {
        for entry in sigs {
            if let Some(pk) = entry.get("pk").and_then(|x| x.as_str()) {
                if !is_valid_device_pk(alg, pk) {
                    return Err("WIRE_KEY".to_string());
                }
            }
        }
    }
    Ok(())
}

fn check_guardian_approvals_keys(v: &Value) -> Result<(), String> {
    if let Some(arr) = v.as_array() {
        for entry in arr {
            if let Some(sigs) = entry.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
    }
    Ok(())
}

fn check_name_pin_keys(v: &Value) -> Result<(), String> {
    if let Some(op) = v.get("owner_policy") {
        check_script_policy_keys(op)?;
    }
    if let Some(rp) = v.get("role_policy") {
        check_threshold_policy_keys(rp)?;
    }
    Ok(())
}

fn check_seal_keys(v: &Value) -> Result<(), String> {
    if let Some(sp) = v.get("script_policy") {
        check_script_policy_keys(sp)?;
    }
    Ok(())
}

fn check_log_binding_spec_keys(v: &Value) -> Result<(), String> {
    if let Some(gs) = v.get("genesis_seal") {
        check_seal_keys(gs)?;
    }
    Ok(())
}

fn check_step_9b_3_keys(obj: &Value, type_name: &str) -> Result<(), String> {
    match type_name {
        "seallink-manifest/1" => {
            if let Some(svc) = obj.get("service") {
                if let Some(rk) = svc.get("receipt_key") {
                    check_bip340_key(rk)?;
                }
            }
            if let Some(provs) = obj.get("providers").and_then(|v| v.as_array()) {
                for pr in provs {
                    if let Some(np) = pr.get("provider") {
                        check_name_pin_keys(np)?;
                    }
                    if let Some(tk) = pr.get("transport_key") {
                        check_bip340_key(tk)?;
                    }
                }
            }
            if let Some(rps) = obj.get("role_policies").and_then(|v| v.as_object()) {
                for rp in rps.values() {
                    check_threshold_policy_keys(rp)?;
                }
            }
            for blk in &["cred", "notary", "release"] {
                if let Some(log) = obj.get(*blk).and_then(|b| b.get("log")) {
                    check_log_binding_spec_keys(log)?;
                }
            }
        }
        "seallink-card/1" | "seallink-set-head/1" | "seallink-cert-entry/1"
        | "seallink-credential-withdrawal/1" | "seallink-issuance/1" => {}
        "seallink-auth-entry/1" | "seallink-device-entry/1" => {
            check_device_key_core_keys(obj)?;
            if let Some(s) = obj.get("seal") {
                check_seal_keys(s)?;
            }
        }
        "seallink-member-entry/1" => {
            if let Some(op) = obj.get("owner_policy") {
                check_script_policy_keys(op)?;
            }
            if let Some(s) = obj.get("seal") {
                check_seal_keys(s)?;
            }
        }
        "seallink-statement/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(s) = p.get("seal") {
                check_seal_keys(s)?;
            }
            match p.get("statement_kind").and_then(|v| v.as_str()) {
                Some("transport-binding") => {
                    if let Some(subj) = p.get("subject") {
                        let ka = subj.get("key_alg").and_then(|v| v.as_str()).unwrap_or("");
                        let kh = subj.get("key_hex").and_then(|v| v.as_str()).unwrap_or("");
                        match ka {
                            "bip340" => {
                                if !is_valid_bip340_pk(kh) {
                                    return Err("WIRE_KEY".to_string());
                                }
                            }
                            "ed25519" => {
                                if !is_valid_ed25519_pk(kh) {
                                    return Err("WIRE_KEY".to_string());
                                }
                            }
                            "x25519" => {
                                if !is_valid_x25519_pk(kh) {
                                    return Err("WIRE_KEY".to_string());
                                }
                            }
                            "p256" => {
                                if !is_valid_p256_compressed_pk(kh) {
                                    return Err("WIRE_KEY".to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Some("identity-link") => {
                    if let Some(peer) = p.get("subject").and_then(|s| s.get("peer")) {
                        check_name_pin_keys(peer)?;
                    }
                }
                Some("root-rotate") => {
                    if let Some(nrp) = p.get("subject").and_then(|s| s.get("new_role_policy")) {
                        check_threshold_policy_keys(nrp)?;
                    }
                }
                Some("migration-accept") => {
                    if let Some(subj) = p.get("subject") {
                        if let Some(h) = subj.get("holder") {
                            check_name_pin_keys(h)?;
                        }
                        if let Some(se) = subj.get("source_executor") {
                            check_name_pin_keys(se)?;
                        }
                    }
                }
                Some("migration-fence") => {
                    if let Some(subj) = p.get("subject") {
                        if let Some(h) = subj.get("holder") {
                            check_name_pin_keys(h)?;
                        }
                        if let Some(de) = subj.get("dest_executor") {
                            check_name_pin_keys(de)?;
                        }
                    }
                }
                _ => {}
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, true)?;
            }
            if let Some(ga) = obj.get("guardian_approvals") {
                check_guardian_approvals_keys(ga)?;
            }
        }
        "seallink-owner-command/1" => {
            let p = &obj["payload"];
            if let Some(o) = p.get("owner") {
                check_name_pin_keys(o)?;
            }
            if let Some(te) = p.get("target_executor") {
                if let Some(np) = te.get("name_pin") {
                    check_name_pin_keys(np)?;
                }
                if let Some(k) = te.get("key") {
                    check_bip340_key(k)?;
                }
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, true)?;
            }
        }
        "seallink-auth-challenge/1" | "seallink-auth-upgrade/1" => {
            let p = &obj["payload"];
            let alg = p.get("auth_alg").and_then(|v| v.as_str()).unwrap_or("");
            let pk = p.get("auth_pubkey").and_then(|v| v.as_str()).unwrap_or("");
            if !is_valid_device_pk(alg, pk) {
                return Err("WIRE_KEY".to_string());
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, true)?;
            }
        }
        "seallink-origin/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(sik) = p.get("subject_initial_key") {
                check_bip340_key(sik)?;
            }
            if let Some(bs) = p.get("binding_seal") {
                check_seal_keys(bs)?;
            }
            if let Some(nb) = p.get("name_binding") {
                if let Some(iop) = nb.get("intended_owner_policy") {
                    check_script_policy_keys(iop)?;
                }
            }
            if let Some(ss) = p.get("status_seal") {
                check_seal_keys(ss)?;
            }
            if let Some(gp) = p.get("guardian_policy") {
                if let Some(k) = gp.get("disposer_pk") {
                    check_branch_key_spec_keys(k)?;
                }
                if let Some(k) = gp.get("arbiter_pk") {
                    check_branch_key_spec_keys(k)?;
                }
                if let Some(k) = gp.get("challenger_pk") {
                    check_branch_key_spec_keys(k)?;
                }
                if let Some(rs) = gp.get("roster_seal") {
                    check_seal_keys(rs)?;
                }
                if let Some(slots) = gp.get("initial_slots").and_then(|v| v.as_array()) {
                    for sl in slots {
                        if let Some(s) = sl.get("seal") {
                            check_seal_keys(s)?;
                        }
                    }
                }
            }
            if let Some(nr) = p.get("name_recovery") {
                if let Some(k) = nr.get("disposer_pk") {
                    check_branch_key_spec_keys(k)?;
                }
                if let Some(k) = nr.get("arbiter_pk") {
                    check_branch_key_spec_keys(k)?;
                }
                if let Some(rs) = nr.get("recovery_seal") {
                    check_seal_keys(rs)?;
                }
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-name-binding/1" => {
            if let Some(op) = obj.get("owner_policy") {
                check_script_policy_keys(op)?;
            }
            if let Some(nrp) = obj.get("next_recovery_policy") {
                check_script_policy_keys(nrp)?;
            }
        }
        "seallink-guardian/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(g) = p.get("guardian") {
                check_name_pin_keys(g)?;
            }
            if let Some(sp) = p.get("active_seal_policy") {
                check_script_policy_keys(sp)?;
            }
            if let Some(sp) = p.get("pending_seal_policy") {
                check_script_policy_keys(sp)?;
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-guardian-roster/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(k) = p.get("disposer_pk") {
                check_branch_key_spec_keys(k)?;
            }
            if let Some(k) = p.get("arbiter_pk") {
                check_branch_key_spec_keys(k)?;
            }
            if let Some(k) = p.get("challenger_pk") {
                check_branch_key_spec_keys(k)?;
            }
            if let Some(sp) = p.get("next_roster_policy") {
                check_script_policy_keys(sp)?;
            }
            if let Some(sc) = p.get("slot_changes").and_then(|v| v.as_array()) {
                for ch in sc {
                    if let Some(sp) = ch.get("new_vacant_policy") {
                        check_script_policy_keys(sp)?;
                    }
                }
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-capacity/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(sp) = p.get("next_status_policy") {
                check_script_policy_keys(sp)?;
            }
            if let Some(sp) = p.get("subject_new_owner_policy") {
                check_script_policy_keys(sp)?;
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-end/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-contract/1" => {
            if let Some(parties) = obj.get("parties").and_then(|v| v.as_array()) {
                for pt in parties {
                    if let Some(np) = pt.get("name_pin") {
                        check_name_pin_keys(np)?;
                    }
                    if let Some(sp) = pt.get("signing_policy") {
                        check_threshold_policy_keys(sp)?;
                    }
                }
            }
            if let Some(seal) = obj.get("seal") {
                check_seal_keys(seal)?;
            }
            if let Some(asp) = obj.get("arbiter_signing_policy") {
                check_threshold_policy_keys(asp)?;
            }
            if let Some(ao) = obj.get("assent_output") {
                check_seal_keys(ao)?;
            }
            if let Some(m) = obj.get("moderation") {
                if let Some(mk) = m.get("moderator_key") {
                    check_bip340_key(mk)?;
                }
            }
        }
        "seallink-assent/1" | "seallink-termination/1" | "seallink-verdict/1" => {
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
            if let Some(ga) = obj.get("guardian_approvals") {
                check_guardian_approvals_keys(ga)?;
            }
        }
        "seallink-credential/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(subj) = p.get("subject") {
                if let Some(k) = subj.get("key") {
                    check_bip340_key(k)?;
                }
                if let Some(np) = subj.get("name_pin") {
                    check_name_pin_keys(np)?;
                }
            }
            if let Some(rs) = p.get("revocation_seal") {
                check_seal_keys(rs)?;
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-credential-break/1" => {
            if let Some(cp) = obj.get("compromised_policy") {
                check_threshold_policy_keys(cp)?;
            }
        }
        "seallink-notary/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(s) = p.get("seal") {
                check_seal_keys(s)?;
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-grant/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(rec) = p.get("recipient") {
                match rec.get("mode").and_then(|v| v.as_str()) {
                    Some("key") => check_device_key_core_keys(rec)?,
                    Some("name") => {
                        if let Some(op) = rec.get("owner_policy") {
                            check_script_policy_keys(op)?;
                        }
                    }
                    Some("group") => {
                        if let Some(th) = rec.get("threshold") {
                            check_device_threshold_policy_keys(th)?;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(ex) = p.get("executor") {
                if let Some(np) = ex.get("name_pin") {
                    check_name_pin_keys(np)?;
                }
                if let Some(k) = ex.get("key") {
                    check_bip340_key(k)?;
                }
            }
            if let Some(er) = p.get("executor_ref") {
                if let Some(po) = er.get("provider_of") {
                    check_name_pin_keys(po)?;
                }
            }
            if let Some(rev) = p.get("revocation") {
                if let Some(s) = rev.get("seal") {
                    check_seal_keys(s)?;
                }
            }
            if let Some(del) = p.get("delegate") {
                if let Some(k) = del.get("key") {
                    check_bip340_key(k)?;
                }
                if let Some(csk) = del.get("child_seal_key") {
                    check_secp256k1_key(csk)?;
                }
                if let Some(notary) = del.get("notary") {
                    if let Some(np) = notary.get("name_pin") {
                        check_name_pin_keys(np)?;
                    }
                    if let Some(k) = notary.get("key") {
                        check_bip340_key(k)?;
                    }
                }
                if let Some(pools) = del.get("pools").and_then(|v| v.as_array()) {
                    for pool in pools {
                        if let Some(sp) = pool.get("script_policy") {
                            check_script_policy_keys(sp)?;
                        }
                        if let Some(ssp) = pool.get("stop_script_policy") {
                            check_script_policy_keys(ssp)?;
                        }
                    }
                }
                if let Some(groups) = del.get("groups").and_then(|v| v.as_array()) {
                    for grp in groups {
                        if let Some(rr) = grp.get("recipient_rule") {
                            match rr.get("mode").and_then(|v| v.as_str()) {
                                Some("exact_key") => check_device_key_core_keys(rr)?,
                                Some("exact_name") => {
                                    if let Some(op) = rr.get("owner_policy") {
                                        check_script_policy_keys(op)?;
                                    }
                                }
                                Some("member_class") => {
                                    if let Some(org) = rr.get("org") {
                                        check_name_pin_keys(org)?;
                                    }
                                }
                                _ => {}
                            }
                        }
                        if let Some(tpl) = grp.get("template") {
                            if let Some(ex) = tpl.get("executor") {
                                if let Some(np) = ex.get("name_pin") {
                                    check_name_pin_keys(np)?;
                                }
                                if let Some(k) = ex.get("key") {
                                    check_bip340_key(k)?;
                                }
                            }
                        }
                    }
                }
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
            if let Some(ga) = obj.get("guardian_approvals") {
                check_guardian_approvals_keys(ga)?;
            }
        }
        "seallink-invocation/1" => {
            let p = &obj["payload"];
            if let Some(ex) = p.get("executor") {
                if let Some(np) = ex.get("name_pin") {
                    check_name_pin_keys(np)?;
                }
                if let Some(k) = ex.get("key") {
                    check_bip340_key(k)?;
                }
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, true)?;
            }
        }
        "seallink-receipt/1" => {
            let p = &obj["payload"];
            if let Some(ex) = p.get("executor") {
                if let Some(np) = ex.get("name_pin") {
                    check_name_pin_keys(np)?;
                }
                if let Some(k) = ex.get("key") {
                    check_bip340_key(k)?;
                }
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-session-open/1" => {
            let p = &obj["payload"];
            if let Some(ex) = p.get("executor") {
                if let Some(np) = ex.get("name_pin") {
                    check_name_pin_keys(np)?;
                }
                if let Some(k) = ex.get("key") {
                    check_bip340_key(k)?;
                }
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, true)?;
            }
        }
        "seallink-journal-entry/1" => {
            if let Some(body) = obj.get("body") {
                if let Some(sp) = body.get("next_log_policy") {
                    check_script_policy_keys(sp)?;
                }
                if let Some(sp) = body.get("handover_next_policy") {
                    check_script_policy_keys(sp)?;
                }
            }
        }
        "seallink-migration/1" => {
            let p = &obj["payload"];
            if let Some(h) = p.get("holder") {
                check_name_pin_keys(h)?;
            }
            if let Some(se) = p.get("source_executor") {
                check_name_pin_keys(se)?;
            }
            if let Some(de) = p.get("dest_executor") {
                check_name_pin_keys(de)?;
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-release/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-log-checkpoint/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(sp) = p.get("next_log_policy") {
                check_script_policy_keys(sp)?;
            }
            if let Some(sp) = p.get("handover_next_policy") {
                check_script_policy_keys(sp)?;
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-log-revocation/1" | "seallink-log-reinstatement/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_name_pin_keys(iss)?;
            }
            if let Some(sigs) = obj.get("signatures") {
                check_signature_set_keys(sigs, false)?;
            }
        }
        "seallink-log-fraud/1" => {
            // Fraud proofs embed nested signed objects (checkpoints, revocations, etc.)
            for field in &[
                "checkpoint",
                "checkpoint_a",
                "checkpoint_b",
                "prev_checkpoint",
                "revocation",
                "reinstatement",
                "prev_record",
                "later_record",
                "conflicting_checkpoint",
            ] {
                if let Some(sub) = obj.get(*field) {
                    if let Some(st) = extract_object_type(sub) {
                        check_step_9b_3_keys(sub, st)?;
                    }
                }
            }
            if let Some(arr) = obj.get("predecessor_chain").and_then(|v| v.as_array()) {
                for sub in arr {
                    if let Some(st) = extract_object_type(sub) {
                        check_step_9b_3_keys(sub, st)?;
                    }
                }
            }
        }
        "seallink-ticket/1" => {
            if let Some(rel) = obj.get("release").and_then(|r| r.get("record")) {
                check_step_9b_3_keys(rel, "seallink-release/1")?;
            }
            if let Some(rel_cp) = obj.get("release").and_then(|r| r.get("checkpoint")) {
                check_step_9b_3_keys(rel_cp, "seallink-log-checkpoint/1")?;
            }
            if let Some(atts) = obj.get("attestations").and_then(|v| v.as_array()) {
                for att in atts {
                    if let Some(act) = att.get("act") {
                        check_step_9b_3_keys(act, "seallink-notary/1")?;
                    }
                    if let Some(cp) = att.get("checkpoint") {
                        check_step_9b_3_keys(cp, "seallink-log-checkpoint/1")?;
                    }
                }
            }
            if let Some(abs) = obj.get("absent_notary_proofs").and_then(|v| v.as_array()) {
                for item in abs {
                    if let Some(cp) = item.get("checkpoint") {
                        check_step_9b_3_keys(cp, "seallink-log-checkpoint/1")?;
                    }
                }
            }
        }
        "seallink-tier2-name-history/1" => {
            if let Some(op) = obj.get("cursor_owner_policy") {
                check_script_policy_keys(op)?;
            }
            if let Some(op) = obj.get("next_cursor").and_then(|c| c.get("owner_policy")) {
                check_script_policy_keys(op)?;
            }
            if let Some(op) = obj.get("final_owner_policy") {
                check_script_policy_keys(op)?;
            }
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// Step 9b.4: WIRE_SIGNATURE Pass
// ============================================================================

pub fn check_threshold_policy_ordering(policy: &Value) -> Result<(), String> {
    let m = policy
        .get("m")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    let pks = policy
        .get("pks")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
    if m < 1 || (m as usize) > pks.len() || pks.len() > 32 {
        return Err("WIRE_SIGNATURE".to_string());
    }
    let mut prev: Option<&str> = None;
    for pk in pks {
        let s = pk.as_str().ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
        if let Some(p) = prev {
            if s <= p {
                return Err("WIRE_SIGNATURE".to_string());
            }
        }
        prev = Some(s);
    }
    Ok(())
}

fn check_embedded_policies(obj: &Value, type_name: &str) -> Result<(), String> {
    match type_name {
        "seallink-manifest/1" => {
            if let Some(rps) = obj.get("role_policies").and_then(|v| v.as_object()) {
                for rp in rps.values() {
                    check_threshold_policy_ordering(rp)?;
                }
            }
        }
        "seallink-statement/1" => {
            let p = &obj["payload"];
            if let Some(rp) = p.get("issuer").and_then(|i| i.get("role_policy")) {
                check_threshold_policy_ordering(rp)?;
            }
            if p.get("statement_kind").and_then(|v| v.as_str()) == Some("root-rotate") {
                if let Some(nrp) = p.get("subject").and_then(|s| s.get("new_role_policy")) {
                    check_threshold_policy_ordering(nrp)?;
                }
            }
        }
        "seallink-contract/1" => {
            if let Some(parties) = obj.get("parties").and_then(|v| v.as_array()) {
                for pt in parties {
                    if let Some(sp) = pt.get("signing_policy") {
                        check_threshold_policy_ordering(sp)?;
                    }
                }
            }
            if let Some(asp) = obj.get("arbiter_signing_policy") {
                check_threshold_policy_ordering(asp)?;
            }
        }
        "seallink-credential-break/1" => {
            if let Some(cp) = obj.get("compromised_policy") {
                check_threshold_policy_ordering(cp)?;
            }
        }
        "seallink-grant/1" => {
            let p = &obj["payload"];
            if let Some(rp) = p.get("issuer").and_then(|i| i.get("role_policy")) {
                check_threshold_policy_ordering(rp)?;
            }
            if let Some(th) = p.get("recipient").and_then(|r| r.get("threshold")) {
                check_threshold_policy_ordering(th)?;
            }
        }
        "seallink-origin/1"
        | "seallink-guardian/1"
        | "seallink-guardian-roster/1"
        | "seallink-capacity/1"
        | "seallink-end/1"
        | "seallink-credential/1"
        | "seallink-notary/1"
        | "seallink-release/1"
        | "seallink-log-checkpoint/1"
        | "seallink-log-revocation/1"
        | "seallink-log-reinstatement/1" => {
            if let Some(rp) = obj["payload"].get("issuer").and_then(|i| i.get("role_policy")) {
                check_threshold_policy_ordering(rp)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_device_signature_type(type_name: &str) -> bool {
    matches!(
        type_name,
        "seallink-owner-command/1"
            | "seallink-statement/1"
            | "seallink-auth-challenge/1"
            | "seallink-auth-upgrade/1"
            | "seallink-invocation/1"
            | "seallink-session-open/1"
    )
}

fn check_step_9b_4_signatures(
    obj: &Value,
    type_name: &str,
    allowed_fido2_origins: &[String],
) -> Result<(), String> {
    check_embedded_policies(obj, type_name)?;

    if let Some(sigs) = obj.get("signatures") {
        let policy = &sigs["policy"];
        check_threshold_policy_ordering(policy)?;
        let digest = signing_digest(obj).map_err(|_| "WIRE_SIGNATURE".to_string())?;

        // For auth-challenge / auth-upgrade with fido2-*, payload.rp_id == signatures.policy.rp_id
        if matches!(
            type_name,
            "seallink-auth-challenge/1" | "seallink-auth-upgrade/1"
        ) {
            let p_alg = obj["payload"]
                .get("auth_alg")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if p_alg == "fido2-es256" || p_alg == "fido2-eddsa" {
                let p_rp = obj["payload"].get("rp_id").and_then(|v| v.as_str());
                let s_rp = policy.get("rp_id").and_then(|v| v.as_str());
                if p_rp.is_none() || p_rp != s_rp {
                    return Err("WIRE_SIGNATURE".to_string());
                }
            }
        }

        if is_device_signature_type(type_name) {
            verify_device_signature_set(sigs, &digest, "up", allowed_fido2_origins)
                .map_err(|e| e.to_string())?;
        } else {
            verify_bip340_signature_set(sigs, &digest).map_err(|e| e.to_string())?;
        }
    }

    if let Some(ga) = obj.get("guardian_approvals").and_then(|v| v.as_array()) {
        let base_digest = signing_digest(obj).map_err(|_| "WIRE_SIGNATURE".to_string())?;
        let mut prev_slot: Option<u64> = None;
        for entry in ga {
            let slot = entry
                .get("slot")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
            if slot < 1 || slot > 32 {
                return Err("WIRE_SIGNATURE".to_string());
            }
            if let Some(ps) = prev_slot {
                if slot <= ps {
                    return Err("WIRE_SIGNATURE".to_string());
                }
            }
            prev_slot = Some(slot);
            let gname = entry
                .get("guardian_name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
            let sigs = entry
                .get("signatures")
                .ok_or_else(|| "WIRE_SIGNATURE".to_string())?;
            check_threshold_policy_ordering(&sigs["policy"])?;
            let ad = guardian_approval_digest(&base_digest, slot as u32, gname);
            verify_bip340_signature_set(sigs, &ad).map_err(|e| e.to_string())?;
        }
    }

    Ok(())
}

// ============================================================================
// Step 9b.5: WIRE_CONSTRAINT Pass
// ============================================================================

fn check_capability_constraints(cap: &Value, regs: &RegistryBundle) -> Result<(), String> {
    let action = cap.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let allowed_where = regs
        .actions
        .get(action)
        .map(|spec| &spec.allowed_where_predicates);
    validate_capability_constraints(cap, allowed_where).map_err(|e| e.to_string())
}

fn check_step_9b_5_constraints(
    obj: &Value,
    type_name: &str,
    regs: &RegistryBundle,
) -> Result<(), String> {
    if type_name == "seallink-grant/1" {
        let p = &obj["payload"];
        if let Some(caps) = p.get("capabilities").and_then(|v| v.as_array()) {
            for cap in caps {
                check_capability_constraints(cap, regs)?;
            }
        }
        if let Some(groups) = p
            .get("delegate")
            .and_then(|d| d.get("groups"))
            .and_then(|v| v.as_array())
        {
            for grp in groups {
                if let Some(caps) = grp
                    .get("template")
                    .and_then(|t| t.get("capabilities"))
                    .and_then(|v| v.as_array())
                {
                    for cap in caps {
                        check_capability_constraints(cap, regs)?;
                    }
                }
            }
        }
    } else if type_name == "seallink-session-open/1" {
        if let Some(quotas) = obj["payload"].get("quotas").and_then(|v| v.as_array()) {
            let mut seen_q: HashSet<(String, String, String, String)> = HashSet::new();
            for q in quotas {
                let kind = q.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let resource = q.get("resource").and_then(|v| v.as_str()).unwrap_or("");
                let unit = q.get("unit").and_then(|v| v.as_str()).unwrap_or("");
                let window = q.get("window").and_then(|v| v.as_str()).unwrap_or("");
                if !seen_q.insert((
                    kind.to_string(),
                    resource.to_string(),
                    unit.to_string(),
                    window.to_string(),
                )) {
                    return Err("WIRE_CONSTRAINT".to_string());
                }
            }
        }
    }
    Ok(())
}

// ============================================================================
// Step 9b.6: CHAIN_SCRIPT_UNSUPPORTED Pass
// ============================================================================

fn check_sp(v: &Value) -> Result<(), String> {
    validate_script_policy_semantics(v).map_err(|e| e.to_string())
}

fn check_bks(v: &Value) -> Result<(), String> {
    validate_branch_key_spec_semantics(v).map_err(|e| e.to_string())
}

fn check_np_scripts(v: &Value) -> Result<(), String> {
    if let Some(op) = v.get("owner_policy") {
        check_sp(op)?;
    }
    Ok(())
}

fn check_seal_scripts(v: &Value) -> Result<(), String> {
    if let Some(sp) = v.get("script_policy") {
        check_sp(sp)?;
    }
    Ok(())
}

fn check_step_9b_6_scripts(obj: &Value, type_name: &str) -> Result<(), String> {
    match type_name {
        "seallink-manifest/1" => {
            if let Some(provs) = obj.get("providers").and_then(|v| v.as_array()) {
                for pr in provs {
                    if let Some(np) = pr.get("provider") {
                        check_np_scripts(np)?;
                    }
                }
            }
            for blk in &["cred", "notary", "release"] {
                if let Some(gs) = obj
                    .get(*blk)
                    .and_then(|b| b.get("log"))
                    .and_then(|l| l.get("genesis_seal"))
                {
                    check_seal_scripts(gs)?;
                }
            }
        }
        "seallink-auth-entry/1" | "seallink-device-entry/1" => {
            if let Some(s) = obj.get("seal") {
                check_seal_scripts(s)?;
            }
        }
        "seallink-member-entry/1" => {
            if let Some(op) = obj.get("owner_policy") {
                check_sp(op)?;
            }
            if let Some(s) = obj.get("seal") {
                check_seal_scripts(s)?;
            }
        }
        "seallink-statement/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_np_scripts(iss)?;
            }
            if let Some(s) = p.get("seal") {
                check_seal_scripts(s)?;
            }
            if let Some(subj) = p.get("subject") {
                for k in &["peer", "holder", "source_executor", "dest_executor"] {
                    if let Some(np) = subj.get(*k) {
                        check_np_scripts(np)?;
                    }
                }
            }
        }
        "seallink-owner-command/1" => {
            let p = &obj["payload"];
            if let Some(o) = p.get("owner") {
                check_np_scripts(o)?;
            }
            if let Some(np) = p.get("target_executor").and_then(|e| e.get("name_pin")) {
                check_np_scripts(np)?;
            }
        }
        "seallink-origin/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_np_scripts(iss)?;
            }
            let mut origin_ops: Vec<(String, u64)> = Vec::new();
            let mut add_seal_op = |s: &Value| {
                if let (Some(tx), Some(vo)) = (
                    s.get("txid").and_then(|v| v.as_str()),
                    s.get("vout").and_then(|v| v.as_u64()),
                ) {
                    origin_ops.push((tx.to_string(), vo));
                }
            };
            if let Some(bs) = p.get("binding_seal") {
                check_seal_scripts(bs)?;
                add_seal_op(bs);
            }
            if let Some(iop) = p
                .get("claims")
                .and_then(|c| c.get("intended_owner_policy"))
                .or_else(|| p.get("name_binding").and_then(|nb| nb.get("intended_owner_policy")))
            {
                check_sp(iop)?;
            }
            if let Some(ss) = p.get("status_seal") {
                check_seal_scripts(ss)?;
                add_seal_op(ss);
            }
            if let Some(nr) = p.get("name_recovery") {
                for k in &["disposer_pk", "arbiter_pk"] {
                    if let Some(v) = nr.get(*k) {
                        check_bks(v)?;
                    }
                }
                if let Some(rs) = nr.get("recovery_seal") {
                    check_seal_scripts(rs)?;
                    add_seal_op(rs);
                }
                if nr.get("mode").and_then(|v| v.as_str()) == Some("dual_party_delayed") {
                    if let (Some(dp), Some(ap), Some(rs)) = (
                        nr.get("disposer_pk"),
                        nr.get("arbiter_pk"),
                        nr.get("recovery_seal").and_then(|r| r.get("script_policy")),
                    ) {
                        let dxs: HashSet<[u8; 32]> =
                            crate::ledger::extract_branch_key_spec_xcoords(dp)
                                .map_err(|e| e.to_string())?
                                .into_iter()
                                .collect();
                        let axs = crate::ledger::extract_branch_key_spec_xcoords(ap)
                            .map_err(|e| e.to_string())?;
                        if dp == ap || axs.iter().any(|x| dxs.contains(x)) {
                            return Err("ORIGIN_UNVERIFIED".to_string());
                        }
                        let exp_both = crate::ledger::canonical_both_of_2(dp, ap)
                            .map_err(|e| e.to_string())?;
                        let exp_comp = crate::ledger::compile_script_policy(&exp_both)
                            .map_err(|e| e.to_string())?;
                        let act_comp =
                            crate::ledger::compile_script_policy(rs).map_err(|e| e.to_string())?;
                        if act_comp.script_pubkey != exp_comp.script_pubkey {
                            return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
                        }
                    }
                }
            }
            if let Some(gp) = p.get("guardian_policy") {
                for k in &["disposer_pk", "arbiter_pk", "challenger_pk"] {
                    if let Some(v) = gp.get(*k) {
                        check_bks(v)?;
                    }
                }
                if let Some(rs) = gp.get("roster_seal") {
                    check_seal_scripts(rs)?;
                }
                if let Some(slots) = gp.get("slots").and_then(|v| v.as_array()) {
                    for sl in slots {
                        if let Some(s) = sl.get("vacant_utxo") {
                            check_seal_scripts(s)?;
                        }
                    }
                }
                validate_guardian_policy(gp, None, &origin_ops)?;
            } else {
                let mut uniq = HashSet::new();
                for op in &origin_ops {
                    if !uniq.insert(op.clone()) {
                        return Err("ORIGIN_UNVERIFIED".to_string());
                    }
                }
            }
        }
        "seallink-name-binding/1" => {
            if let Some(op) = obj.get("owner_policy") {
                check_sp(op)?;
            }
            if let Some(nrp) = obj.get("next_recovery_policy") {
                check_sp(nrp)?;
            }
        }
        "seallink-guardian/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_np_scripts(iss)?;
            }
            if let Some(g) = p.get("guardian") {
                check_np_scripts(g)?;
            }
            if let Some(sp) = p.get("active_policy") {
                check_sp(sp)?;
            }
            if let Some(sp) = p.get("pending_policy") {
                check_sp(sp)?;
            }
        }
        "seallink-guardian-roster/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_np_scripts(iss)?;
            }
            for k in &["disposer_pk", "arbiter_pk", "challenger_pk"] {
                if let Some(v) = p.get(*k) {
                    check_bks(v)?;
                }
            }
            if let Some(sp) = p.get("next_roster_policy") {
                check_sp(sp)?;
            }
            if let Some(sc) = p.get("slots").and_then(|v| v.as_array()) {
                for ch in sc {
                    if let Some(sp) = ch.get("new_vacant_policy") {
                        check_sp(sp)?;
                    }
                }
            }
        }
        "seallink-capacity/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_np_scripts(iss)?;
            }
            if let Some(sp) = p.get("next_status_policy") {
                check_sp(sp)?;
            }
            if let Some(sp) = p.get("subject_new_owner_policy") {
                check_sp(sp)?;
            }
        }
        "seallink-end/1" => {
            if let Some(iss) = obj["payload"].get("issuer") {
                check_np_scripts(iss)?;
            }
        }
        "seallink-contract/1" => {
            if let Some(parties) = obj.get("parties").and_then(|v| v.as_array()) {
                for pt in parties {
                    if let Some(np) = pt.get("name_pin") {
                        check_np_scripts(np)?;
                    }
                }
            }
            if let Some(s) = obj.get("seal") {
                check_seal_scripts(s)?;
            }
            if let Some(ao) = obj.get("assent_output") {
                check_seal_scripts(ao)?;
            }
        }
        "seallink-credential/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_np_scripts(iss)?;
            }
            if let Some(np) = p.get("subject").and_then(|s| s.get("name_pin")) {
                check_np_scripts(np)?;
            }
            if let Some(rs) = p.get("revocation_seal") {
                check_seal_scripts(rs)?;
            }
        }
        "seallink-notary/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_np_scripts(iss)?;
            }
            if let Some(s) = p.get("seal") {
                check_seal_scripts(s)?;
            }
        }
        "seallink-grant/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_np_scripts(iss)?;
            }
            if let Some(op) = p.get("recipient").and_then(|r| r.get("owner_policy")) {
                check_sp(op)?;
            }
            if let Some(np) = p.get("executor").and_then(|e| e.get("name_pin")) {
                check_np_scripts(np)?;
            }
            if let Some(po) = p.get("executor_ref").and_then(|e| e.get("provider_of")) {
                check_np_scripts(po)?;
            }
            if let Some(s) = p.get("revocation").and_then(|r| r.get("seal")) {
                check_seal_scripts(s)?;
            }
            if let Some(del) = p.get("delegate") {
                if let Some(np) = del.get("notary").and_then(|n| n.get("name_pin")) {
                    check_np_scripts(np)?;
                }
                if let Some(pools) = del.get("pools").and_then(|v| v.as_array()) {
                    for pool in pools {
                        if let Some(sp) = pool.get("script_policy") {
                            check_sp(sp)?;
                        }
                        if let Some(ssp) = pool.get("stop_script_policy") {
                            check_sp(ssp)?;
                        }
                    }
                }
                if let Some(groups) = del.get("groups").and_then(|v| v.as_array()) {
                    for grp in groups {
                        if let Some(rr) = grp.get("recipient_rule") {
                            if let Some(op) = rr.get("owner_policy") {
                                check_sp(op)?;
                            }
                            if let Some(org) = rr.get("org") {
                                check_np_scripts(org)?;
                            }
                        }
                        if let Some(np) = grp
                            .get("template")
                            .and_then(|t| t.get("executor"))
                            .and_then(|e| e.get("name_pin"))
                        {
                            check_np_scripts(np)?;
                        }
                    }
                }
            }
        }
        "seallink-invocation/1" | "seallink-receipt/1" | "seallink-session-open/1" => {
            if let Some(np) = obj["payload"].get("executor").and_then(|e| e.get("name_pin")) {
                check_np_scripts(np)?;
            }
        }
        "seallink-journal-entry/1" => {
            if let Some(body) = obj.get("body") {
                if let Some(sp) = body.get("next_log_policy") {
                    check_sp(sp)?;
                }
                if let Some(sp) = body.get("handover_next_policy") {
                    check_sp(sp)?;
                }
            }
        }
        "seallink-migration/1" => {
            let p = &obj["payload"];
            for k in &["holder", "source_executor", "dest_executor"] {
                if let Some(np) = p.get(*k) {
                    check_np_scripts(np)?;
                }
            }
        }
        "seallink-release/1" | "seallink-log-revocation/1" | "seallink-log-reinstatement/1" => {
            if let Some(iss) = obj["payload"].get("issuer") {
                check_np_scripts(iss)?;
            }
        }
        "seallink-log-checkpoint/1" => {
            let p = &obj["payload"];
            if let Some(iss) = p.get("issuer") {
                check_np_scripts(iss)?;
            }
            if let Some(sp) = p.get("next_log_policy") {
                check_sp(sp)?;
            }
            if let Some(sp) = p.get("handover_next_policy") {
                check_sp(sp)?;
            }
        }
        "seallink-log-fraud/1" => {
            for field in &[
                "checkpoint",
                "checkpoint_a",
                "checkpoint_b",
                "prev_checkpoint",
                "revocation",
                "reinstatement",
                "prev_record",
                "later_record",
                "conflicting_checkpoint",
            ] {
                if let Some(sub) = obj.get(*field) {
                    if let Some(st) = extract_object_type(sub) {
                        check_step_9b_6_scripts(sub, st)?;
                    }
                }
            }
            if let Some(arr) = obj.get("predecessor_chain").and_then(|v| v.as_array()) {
                for sub in arr {
                    if let Some(st) = extract_object_type(sub) {
                        check_step_9b_6_scripts(sub, st)?;
                    }
                }
            }
        }
        "seallink-ticket/1" => {
            if let Some(rel) = obj.get("release").and_then(|r| r.get("record")) {
                check_step_9b_6_scripts(rel, "seallink-release/1")?;
            }
            if let Some(rel_cp) = obj.get("release").and_then(|r| r.get("checkpoint")) {
                check_step_9b_6_scripts(rel_cp, "seallink-log-checkpoint/1")?;
            }
            if let Some(atts) = obj.get("attestations").and_then(|v| v.as_array()) {
                for att in atts {
                    if let Some(act) = att.get("act") {
                        check_step_9b_6_scripts(act, "seallink-notary/1")?;
                    }
                    if let Some(cp) = att.get("checkpoint") {
                        check_step_9b_6_scripts(cp, "seallink-log-checkpoint/1")?;
                    }
                }
            }
            if let Some(abs) = obj.get("absent_notary_proofs").and_then(|v| v.as_array()) {
                for item in abs {
                    if let Some(cp) = item.get("checkpoint") {
                        check_step_9b_6_scripts(cp, "seallink-log-checkpoint/1")?;
                    }
                }
            }
        }
        "seallink-tier2-name-history/1" => {
            for op in [
                obj.get("cursor_owner_policy"),
                obj.get("next_cursor").and_then(|c| c.get("owner_policy")),
                obj.get("final_owner_policy"),
            ]
            .into_iter()
            .flatten()
            {
                check_sp(op)?;
                if op.get("kind").and_then(|v| v.as_str()) == Some("branch") {
                    return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// Name Value Parsing & SL-IDEN-003 Disjointness (SPEC-03 §1)
// ============================================================================

const NAME_VALUE_CASE_FOLD_ALIASES: &[&str] = &[
    "LINK", "LINk", "LIN\u{212a}", "LInK", "LInk", "LIn\u{212a}", "LiNK", "LiNk", "LiN\u{212a}",
    "LinK", "Link", "Lin\u{212a}", "M", "NOSTR", "NOSTr", "NOStR", "NOStr", "NOsTR", "NOsTr",
    "NOstR", "NOstr", "NO\u{017f}TR", "NO\u{017f}Tr", "NO\u{017f}tR", "NO\u{017f}tr", "NoSTR",
    "NoSTr", "NoStR", "NoStr", "NosTR", "NosTr", "NostR", "Nostr", "No\u{017f}TR", "No\u{017f}Tr",
    "No\u{017f}tR", "No\u{017f}tr", "lINK", "lINk", "lIN\u{212a}", "lInK", "lInk", "lIn\u{212a}",
    "liNK", "liNk", "liN\u{212a}", "linK", "lin\u{212a}", "nOSTR", "nOSTr", "nOStR", "nOStr",
    "nOsTR", "nOsTr", "nOstR", "nOstr", "nO\u{017f}TR", "nO\u{017f}Tr", "nO\u{017f}tR",
    "nO\u{017f}tr", "noSTR", "noSTr", "noStR", "noStr", "nosTR", "nosTr", "nostR", "no\u{017f}TR",
    "no\u{017f}Tr", "no\u{017f}tR", "no\u{017f}tr",
];

pub fn parse_name_value(raw: &[u8]) -> Result<Value, String> {
    if raw.len() > 520 {
        return Err("NAME_VALUE_INVALID".to_string());
    }
    let obj = parse_jcs_bytes(raw, Some(520), false).map_err(|e| {
        if e == "WIRE_DUPLICATE" {
            "WIRE_DUPLICATE".to_string()
        } else {
            e.to_string()
        }
    })?;
    validate_name_value_object(&obj)?;
    Ok(obj)
}

pub fn validate_name_value_object(obj: &Value) -> Result<(), String> {
    let map = obj
        .as_object()
        .ok_or_else(|| "NAME_VALUE_INVALID".to_string())?;
    for k in map.keys() {
        if NAME_VALUE_CASE_FOLD_ALIASES.contains(&k.as_str()) {
            return Err("WIRE_DUPLICATE".to_string());
        }
    }
    if !REGISTRIES.name_value_validator.is_valid(obj) {
        return Err("NAME_VALUE_INVALID".to_string());
    }
    // Validate curve points in link.* and nostr
    if let Some(link) = map.get("link").and_then(|v| v.as_object()) {
        for role in &["grant", "cred", "notary", "release"] {
            if let Some(s) = link.get(*role).and_then(|v| v.as_str()) {
                if !is_valid_bip340_pk(s) {
                    return Err("WIRE_KEY".to_string());
                }
            }
        }
    }
    if let Some(nostr) = map.get("nostr") {
        if let Some(s) = nostr.as_str() {
            if !is_valid_bip340_pk(s) {
                return Err("WIRE_KEY".to_string());
            }
        } else if let Some(names) = nostr.get("names").and_then(|v| v.as_object()) {
            for pk in names.values() {
                if let Some(s) = pk.as_str() {
                    if !is_valid_bip340_pk(s) {
                        return Err("WIRE_KEY".to_string());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Canonical SHA-256 policy hash of a role entry in `name_value.link.<role>`.
pub fn canonical_role_policy_hash(role_val: &Value) -> Result<String, String> {
    if let Some(k) = role_val.as_str() {
        let pol = json!({"m": 1, "pks": [k]});
        let s = jcs_encode(&pol).map_err(|e| e.to_string())?;
        Ok(crate::crypto::sha256_hex(s.as_bytes()))
    } else if let Some(p) = role_val.get("p").and_then(|v| v.as_str()) {
        Ok(p.to_string())
    } else {
        Err("NAME_VALUE_INVALID".to_string())
    }
}

/// SL-IDEN-003 pairwise key & dormant `{"p": H}` policy-pin disjointness check.
pub fn check_name_disjointness(
    name_val: &Value,
    owner_policy: Option<&Value>,
    disclosed_role_policies: &HashMap<String, Value>,
    disclosed_bip340_keys: &[String],
) -> Result<(), String> {
    let mut seen_xcoords: HashSet<String> = HashSet::new();
    let mut add_xcoord = |x: &str| -> Result<(), String> {
        if !seen_xcoords.insert(x.to_string()) {
            return Err("NAME_VALUE_INVALID".to_string());
        }
        Ok(())
    };

    // 1. owner_policy x-coordinates
    if let Some(op) = owner_policy {
        let xcoords = extract_script_policy_xcoords(op).map_err(|_| "NAME_VALUE_INVALID".to_string())?;
        for x in xcoords {
            let hx = hex::encode(x);
            add_xcoord(&hx)?;
        }
    }

    // 2. link.{grant, cred, notary, release}: policy hash disjointness + direct/expanded keys
    let mut role_hashes: HashSet<String> = HashSet::new();
    let mut dormant_pins: HashMap<String, String> = HashMap::new(); // role -> pin_hash
    if let Some(link) = name_val.get("link").and_then(|v| v.as_object()) {
        for role in &["grant", "cred", "notary", "release"] {
            if let Some(rv) = link.get(*role) {
                let ph = canonical_role_policy_hash(rv)?;
                if !role_hashes.insert(ph.clone()) {
                    return Err("NAME_VALUE_INVALID".to_string());
                }
                if let Some(k) = rv.as_str() {
                    add_xcoord(k)?;
                } else if rv.get("p").is_some() {
                    if let Some(pol) = disclosed_role_policies.get(*role) {
                        // Verify the disclosed policy matches the pin before adding its keys
                        let s = jcs_encode(pol).map_err(|_| "WIRE_SIGNATURE".to_string())?;
                        if crate::crypto::sha256_hex(s.as_bytes()) == ph {
                            if let Some(pks) = pol.get("pks").and_then(|v| v.as_array()) {
                                for pk in pks {
                                    if let Some(pk_s) = pk.as_str() {
                                        add_xcoord(pk_s)?;
                                    }
                                }
                            }
                        }
                    } else {
                        dormant_pins.insert((*role).to_string(), ph);
                    }
                }
            }
        }
    }

    // 3. nostr key (direct string or names._)
    if let Some(nostr) = name_val.get("nostr") {
        if let Some(s) = nostr.as_str() {
            add_xcoord(s)?;
        } else if let Some(u) = nostr
            .get("names")
            .and_then(|n| n.get("_"))
            .and_then(|v| v.as_str())
        {
            add_xcoord(u)?;
        }
    }

    // 4. Disclosed bip340 keys (from sets.auth or sets.devices)
    for k in disclosed_bip340_keys {
        add_xcoord(k)?;
    }

    // 5. Check every known xcoord against every dormant {"p": H} pin!
    if !dormant_pins.is_empty() {
        let dormant_set: HashSet<&str> = dormant_pins.values().map(|s| s.as_str()).collect();
        for x in &seen_xcoords {
            let single_pol = json!({"m": 1, "pks": [x]});
            let s = jcs_encode(&single_pol).map_err(|_| "NAME_VALUE_INVALID".to_string())?;
            let h = crate::crypto::sha256_hex(s.as_bytes());
            if dormant_set.contains(h.as_str()) {
                return Err("NAME_VALUE_INVALID".to_string());
            }
        }
    }

    Ok(())
}

/// Helper to build a JSON object from sorted pairs if needed.
pub fn json_obj_map(val: &Value) -> Option<&Map<String, Value>> {
    val.as_object()
}

/// Exact integer required guardian count for quorum `{num, den, min}` against `revision_size`.
pub fn guardian_quorum_required(num: u64, den: u64, min_req: u64, revision_size: u64) -> u64 {
    let ceil_div = (num * revision_size + den - 1) / den;
    min_req.max(ceil_div)
}

/// SL-ORIG-016 & SL-ORIG-015 Guardianship Policy / Roster Consistency Validation.
pub fn validate_guardian_policy(
    gp: &Value,
    prev_roster: Option<&Value>,
    extra_outpoints: &[(String, u64)],
) -> Result<(), String> {
    let rev_size = gp
        .get("revision_size")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "WIRE_INTEGER".to_string())?;
    if rev_size < 1 || rev_size > 32 {
        return Err("WIRE_INTEGER".to_string());
    }

    // 1. Rational quorum bounds & monotonicity -> WIRE_INTEGER
    let quorums = gp
        .get("quorums")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "WIRE_INTEGER".to_string())?;
    let classes = [
        "routine_read",
        "effect_grant",
        "contract_assent",
        "custody_change",
    ];
    let mut reqs = [0u64; 4];
    for (idx, cls) in classes.iter().enumerate() {
        let q = quorums
            .get(*cls)
            .and_then(|v| v.as_object())
            .ok_or_else(|| "WIRE_INTEGER".to_string())?;
        let num = q
            .get("num")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "WIRE_INTEGER".to_string())?;
        let den = q
            .get("den")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "WIRE_INTEGER".to_string())?;
        let min_req = q
            .get("min")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "WIRE_INTEGER".to_string())?;
        if num < 1 || den < 1 || den > 32 || num > den || min_req < 1 || min_req > rev_size {
            return Err("WIRE_INTEGER".to_string());
        }
        reqs[idx] = guardian_quorum_required(num, den, min_req, rev_size);
    }
    if !(reqs[0] <= reqs[1] && reqs[1] <= reqs[2] && reqs[2] <= reqs[3]) {
        return Err("WIRE_INTEGER".to_string());
    }

    // 2. Exact slot coverage {1..=revision_size} -> WIRE_INTEGER
    let slots = gp
        .get("slots")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "WIRE_INTEGER".to_string())?;
    if slots.len() as u64 != rev_size {
        return Err("WIRE_INTEGER".to_string());
    }
    let mut seen_slots = HashSet::new();
    for sl in slots {
        let snum = sl
            .get("slot")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "WIRE_INTEGER".to_string())?;
        if snum < 1 || snum > rev_size || !seen_slots.insert(snum) {
            return Err("WIRE_INTEGER".to_string());
        }
    }

    // 3. Key independence: disposer_pk != arbiter_pk (and disjoint x-coords) -> ORIGIN_UNVERIFIED
    let disposer_pk = gp
        .get("disposer_pk")
        .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
    let arbiter_pk = gp
        .get("arbiter_pk")
        .ok_or_else(|| "ORIGIN_UNVERIFIED".to_string())?;
    if disposer_pk == arbiter_pk {
        return Err("ORIGIN_UNVERIFIED".to_string());
    }
    let disp_x = crate::ledger::extract_branch_key_spec_xcoords(disposer_pk)
        .map_err(|e| e.to_string())?;
    let arb_x = crate::ledger::extract_branch_key_spec_xcoords(arbiter_pk)
        .map_err(|e| e.to_string())?;
    let disp_set: HashSet<[u8; 32]> = disp_x.into_iter().collect();
    if arb_x.iter().any(|x| disp_set.contains(x)) {
        return Err("ORIGIN_UNVERIFIED".to_string());
    }

    // 4. Distinct outpoints across extra_outpoints, roster_seal, and vacant_utxos -> ORIGIN_UNVERIFIED
    let mut seen_outpoints: HashSet<(String, u64)> = HashSet::new();
    for op in extra_outpoints {
        if !seen_outpoints.insert(op.clone()) {
            return Err("ORIGIN_UNVERIFIED".to_string());
        }
    }
    if let Some(rs) = gp.get("roster_seal").and_then(|v| v.as_object()) {
        if let (Some(txid), Some(vout)) = (
            rs.get("txid").and_then(|v| v.as_str()),
            rs.get("vout").and_then(|v| v.as_u64()),
        ) {
            if !seen_outpoints.insert((txid.to_string(), vout)) {
                return Err("ORIGIN_UNVERIFIED".to_string());
            }
        }
    }
    for sl in slots {
        if let Some(vu) = sl.get("vacant_utxo").and_then(|v| v.as_object()) {
            if let (Some(txid), Some(vout)) = (
                vu.get("txid").and_then(|v| v.as_str()),
                vu.get("vout").and_then(|v| v.as_u64()),
            ) {
                if !seen_outpoints.insert((txid.to_string(), vout)) {
                    return Err("ORIGIN_UNVERIFIED".to_string());
                }
            }
        }
    }

    // 5. Script bindings: roster_seal / next_roster_policy == both_of_2(disposer_pk, arbiter_pk)
    let expected_both = crate::ledger::canonical_both_of_2(disposer_pk, arbiter_pk)
        .map_err(|e| e.to_string())?;
    let expected_both_compiled =
        crate::ledger::compile_script_policy(&expected_both).map_err(|e| e.to_string())?;
    if let Some(sp) = gp.get("roster_seal").and_then(|r| r.get("script_policy")) {
        let comp = crate::ledger::compile_script_policy(sp).map_err(|e| e.to_string())?;
        if comp.script_pubkey != expected_both_compiled.script_pubkey {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
        }
    }
    if let Some(sp) = gp.get("next_roster_policy") {
        let comp = crate::ledger::compile_script_policy(sp).map_err(|e| e.to_string())?;
        if comp.script_pubkey != expected_both_compiled.script_pubkey {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
        }
    }

    // 6. Roster transition with prev_roster (SL-ORIG-015): disposer/arbiter change forbids retain_*
    if let Some(pr) = prev_roster {
        let key_changed =
            pr.get("disposer_pk") != Some(disposer_pk) || pr.get("arbiter_pk") != Some(arbiter_pk);
        for sl in slots {
            if let Some(act) = sl.get("action").and_then(|v| v.as_str()) {
                if key_changed && (act == "retain_active" || act == "retain_vacant") {
                    return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
                }
                if act == "new_vacant" {
                    if let Some(nvp) = sl.get("new_vacant_policy") {
                        let comp = crate::ledger::compile_script_policy(nvp)
                            .map_err(|e| e.to_string())?;
                        if comp.script_pubkey != expected_both_compiled.script_pubkey {
                            return Err("CHAIN_SCRIPT_UNSUPPORTED".to_string());
                        }
                    }
                }
            }
        }
    }

    Ok(())
}
