//! Normative registries (`registry/*.json`) loaded verbatim at start-up.

use crate::json::{parse_file, Value};
use crate::schema::SchemaSet;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct ObjectType {
    pub name: String,
    pub signed: bool,
    pub module: String,
    pub max_bytes: usize,
    pub schema: String,
}

#[derive(Clone, Debug)]
pub struct ActionProfile {
    pub action: String,
    pub raw: Value,
}

impl ActionProfile {
    pub fn flag(&self, k: &str) -> bool {
        self.raw.bool_at(k).unwrap_or(false)
    }
    pub fn s(&self, k: &str) -> &str {
        self.raw.str_at(k).unwrap_or("")
    }
}

pub struct Registry {
    pub root: PathBuf,
    pub schemas: SchemaSet,
    pub object_types: BTreeMap<String, ObjectType>,
    pub refusal_codes: BTreeSet<String>,
    pub closing_codes: BTreeSet<String>,
    pub actions: BTreeMap<String, ActionProfile>,
    /// action byte -> allowed locator bytes
    pub opreturn_locators: BTreeMap<u8, Vec<u8>>,
    pub opreturn_status: BTreeMap<u8, String>,
    pub forbidden_schemes: BTreeSet<String>,
    pub allowed_schemes: BTreeSet<String>,
    pub artifact_schemes: Value,
    pub constraints: Value,
}

fn hex_byte(s: &str) -> Option<u8> {
    u8::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

impl Registry {
    pub fn load(repo_root: &Path) -> Result<Registry, String> {
        let schemas = SchemaSet::load(repo_root)?;
        let reg = repo_root.join("registry");
        let ot = parse_file(&reg.join("object-types.json"))?;
        let mut object_types = BTreeMap::new();
        for t in ot.arr_at("types").ok_or("object-types: types")? {
            let name = t.str_at("type").ok_or("type")?.to_string();
            object_types.insert(
                name.clone(),
                ObjectType {
                    name,
                    signed: t.bool_at("signed").unwrap_or(false),
                    module: t.str_at("module").unwrap_or("core").to_string(),
                    max_bytes: t.u64_at("max_bytes").unwrap_or(0) as usize,
                    schema: t.str_at("schema").unwrap_or("").to_string(),
                },
            );
        }
        let rc = parse_file(&reg.join("refusal-codes.json"))?;
        let mut refusal_codes = BTreeSet::new();
        let mut closing_codes = BTreeSet::new();
        for c in rc.arr_at("codes").ok_or("refusal-codes: codes")? {
            let code = c.str_at("code").ok_or("code")?.to_string();
            if c.bool_at("creates_closure").unwrap_or(false) {
                closing_codes.insert(code.clone());
            }
            refusal_codes.insert(code);
        }
        let ac = parse_file(&reg.join("actions.json"))?;
        let mut actions = BTreeMap::new();
        for a in ac.arr_at("actions").ok_or("actions")? {
            let name = a.str_at("action").ok_or("action")?.to_string();
            actions.insert(
                name.clone(),
                ActionProfile {
                    action: name,
                    raw: a.clone(),
                },
            );
        }
        let op = parse_file(&reg.join("opreturn-actions.json"))?;
        let mut opreturn_locators = BTreeMap::new();
        let mut opreturn_status = BTreeMap::new();
        for a in op.arr_at("actions").ok_or("opreturn actions")? {
            let code = hex_byte(a.str_at("code").ok_or("code")?).ok_or("code hex")?;
            let locs: Vec<u8> = a
                .arr_at("allowed_locators")
                .map(|l| l.iter().filter_map(|x| x.as_str().and_then(hex_byte)).collect())
                .unwrap_or_default();
            opreturn_locators.insert(code, locs);
            opreturn_status.insert(code, a.str_at("status").unwrap_or("").to_string());
        }
        let ls = parse_file(&reg.join("locator-schemes.json"))?;
        let forbidden_schemes = ls
            .arr_at("forbidden_schemes")
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let allowed_schemes = ls
            .arr_at("allowed_schemes")
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.str_at("scheme").map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let artifact_schemes = parse_file(&reg.join("artifact-schemes.json"))?;
        let constraints = parse_file(&reg.join("constraints.json"))?;
        Ok(Registry {
            root: repo_root.to_path_buf(),
            schemas,
            object_types,
            refusal_codes,
            closing_codes,
            actions,
            opreturn_locators,
            opreturn_status,
            forbidden_schemes,
            allowed_schemes,
            artifact_schemes,
            constraints,
        })
    }

    pub fn action(&self, name: &str) -> Option<&ActionProfile> {
        self.actions.get(name)
    }
}

/// Locate the repository root: `$SEALLINK_SPEC_ROOT`, else walk up from the crate directory
/// until a directory containing `registry/` and `vectors/` is found.
pub fn find_repo_root() -> PathBuf {
    if let Ok(p) = std::env::var("SEALLINK_SPEC_ROOT") {
        return PathBuf::from(p);
    }
    let mut cur = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        if cur.join("registry").is_dir() && cur.join("vectors").is_dir() {
            return cur;
        }
        if !cur.pop() {
            return PathBuf::from(".");
        }
    }
}
