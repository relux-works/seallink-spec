//! `registry/*.json` loader.
//!
//! Every registry file is kept verbatim as a [`Value`] (see [`Registry::file`]);
//! the commonly used ones also get typed views or keyed lookups.

use crate::paths::{load_json_file, repo_root, LoadError};
use crate::value::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

/// The ten normative registry files (stems).
pub const REGISTRY_FILES: &[&str] = &[
    "actions",
    "artifact-schemes",
    "constraints",
    "crypto-algorithms",
    "key-roles",
    "locator-schemes",
    "object-types",
    "opreturn-actions",
    "refusal-codes",
    "service-types",
];

/// One `registry/object-types.json` `types[]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectType {
    /// e.g. `seallink-grant/1`.
    pub type_name: String,
    pub signed: bool,
    /// `core` or an optional module tag (`bearer-sessions`, ...).
    pub module: String,
    /// Step 7 per-type ceiling.
    pub max_bytes: u64,
    /// Schema reference as written in the registry (`schemas/x.schema.json[#/$defs/Y]`).
    pub schema: String,
    pub wire_role: String,
    pub auth_mechanism: String,
    pub owning_spec: String,
    pub signer_roles: Vec<String>,
}

/// One `registry/refusal-codes.json` `codes[]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusalCodeInfo {
    pub code: String,
    pub category: String,
    pub owning_spec: String,
    pub creates_closure: bool,
    pub retryable: bool,
}

/// All registry files.
#[derive(Clone, Debug)]
pub struct Registry {
    files: BTreeMap<String, Value>,
    object_types: Vec<ObjectType>,
    refusal_codes: Vec<RefusalCodeInfo>,
}

fn s(v: &Value, k: &str) -> String {
    v.str_of(k).unwrap_or_default().to_string()
}

impl Registry {
    /// Load every `registry/*.json` under `root` (the ten normative files must exist).
    pub fn load(root: &Path) -> Result<Registry, LoadError> {
        let dir = root.join("registry");
        let mut files = BTreeMap::new();
        let rd = std::fs::read_dir(&dir).map_err(|e| LoadError(format!("{}: {e}", dir.display())))?;
        for ent in rd {
            let p = ent.map_err(|e| LoadError(e.to_string()))?.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                let stem = p.file_stem().unwrap().to_string_lossy().to_string();
                files.insert(stem, load_json_file(&p)?);
            }
        }
        for f in REGISTRY_FILES {
            if !files.contains_key(*f) {
                return Err(LoadError(format!("missing registry/{f}.json")));
            }
        }
        let object_types = files["object-types"]
            .arr_of("types")
            .iter()
            .map(|t| ObjectType {
                type_name: s(t, "type"),
                signed: t.bool_of("signed").unwrap_or(false),
                module: s(t, "module"),
                max_bytes: t.u64_of("max_bytes").unwrap_or(0),
                schema: s(t, "schema"),
                wire_role: s(t, "wire_role"),
                auth_mechanism: s(t, "auth_mechanism"),
                owning_spec: s(t, "owning_spec"),
                signer_roles: t.arr_of("signer_roles").iter().filter_map(|r| r.as_str().map(String::from)).collect(),
            })
            .collect();
        let refusal_codes = files["refusal-codes"]
            .arr_of("codes")
            .iter()
            .map(|c| RefusalCodeInfo {
                code: s(c, "code"),
                category: s(c, "category"),
                owning_spec: s(c, "owning_spec"),
                creates_closure: c.bool_of("creates_closure").unwrap_or(false),
                retryable: c.bool_of("retryable").unwrap_or(false),
            })
            .collect();
        Ok(Registry { files, object_types, refusal_codes })
    }

    /// Raw registry document by stem (`"actions"`, `"object-types"`, ...).
    pub fn file(&self, stem: &str) -> Option<&Value> {
        self.files.get(stem)
    }

    /// All loaded stems.
    pub fn stems(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    fn find<'a>(&'a self, stem: &str, list: &str, key: &str, want: &str) -> Option<&'a Value> {
        self.files.get(stem)?.arr_of(list).iter().find(|e| e.str_of(key) == Some(want))
    }

    // ---- object-types ----

    pub fn object_types(&self) -> &[ObjectType] {
        &self.object_types
    }
    pub fn object_type(&self, type_name: &str) -> Option<&ObjectType> {
        self.object_types.iter().find(|t| t.type_name == type_name)
    }
    /// `reserved_internal_domains` (tags that are never object types).
    pub fn reserved_internal_domains(&self) -> Vec<&str> {
        self.files["object-types"].arr_of("reserved_internal_domains").iter().filter_map(Value::as_str).collect()
    }

    // ---- refusal-codes ----

    pub fn refusal_codes(&self) -> &[RefusalCodeInfo] {
        &self.refusal_codes
    }
    pub fn refusal_code(&self, code: &str) -> Option<&RefusalCodeInfo> {
        self.refusal_codes.iter().find(|c| c.code == code)
    }
    pub fn is_registered_refusal(&self, code: &str) -> bool {
        self.refusal_code(code).is_some()
    }

    // ---- keyed lookups (raw entries) ----

    /// `actions.json` `actions[]` entries.
    pub fn actions(&self) -> &[Value] {
        self.files["actions"].arr_of("actions")
    }
    /// `actions.json` entry by `action` (e.g. `"mail/read"`).
    pub fn action(&self, action: &str) -> Option<&Value> {
        self.find("actions", "actions", "action", action)
    }
    /// `crypto-algorithms.json` `algorithms[]`.
    pub fn algorithms(&self) -> &[Value] {
        self.files["crypto-algorithms"].arr_of("algorithms")
    }
    /// Algorithm by `id` (e.g. `"bip340"`, `"fido2-es256"`).
    pub fn algorithm(&self, id: &str) -> Option<&Value> {
        self.find("crypto-algorithms", "algorithms", "id", id)
    }
    /// `constraints.json` `predicates[]` entry by `op`.
    pub fn constraint_predicate(&self, op: &str) -> Option<&Value> {
        self.find("constraints", "predicates", "op", op)
    }
    /// `constraints.json` `standard_quota_kinds[]` entry by `kind`.
    pub fn quota_kind(&self, kind: &str) -> Option<&Value> {
        self.find("constraints", "standard_quota_kinds", "kind", kind)
    }
    /// `key-roles.json` `roles[]` entry by `role`.
    pub fn key_role(&self, role: &str) -> Option<&Value> {
        self.find("key-roles", "roles", "role", role)
    }
    /// `locator-schemes.json` document.
    pub fn locator_schemes(&self) -> &Value {
        &self.files["locator-schemes"]
    }
    /// `opreturn-actions.json` `actions[]` entry by action byte (`code` `"0x01"`...).
    pub fn opreturn_action(&self, code: u8) -> Option<&Value> {
        self.find("opreturn-actions", "actions", "code", &format!("0x{code:02x}"))
    }
    /// `opreturn-actions.json` `locator_types[]` entry by byte.
    pub fn opreturn_locator_type(&self, code: u8) -> Option<&Value> {
        self.find("opreturn-actions", "locator_types", "code", &format!("0x{code:02x}"))
    }
    /// `service-types.json` `standard_types[]` entry by `service_type`.
    pub fn service_type(&self, st: &str) -> Option<&Value> {
        self.find("service-types", "standard_types", "service_type", st)
    }
    /// `artifact-schemes.json` `schemes[]` entry by `scheme`.
    pub fn artifact_scheme(&self, scheme: &str) -> Option<&Value> {
        self.find("artifact-schemes", "schemes", "scheme", scheme)
    }
}

/// Process-wide registry loaded from [`repo_root`]; panics if loading fails.
pub fn registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Registry::load(repo_root()).unwrap_or_else(|e| panic!("sl-core registry: {e}")))
}
