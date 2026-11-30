//! Schema-path index: which `$defs` each instance location matched during Step 8.
//!
//! The Step 9b passes are *schema-path-driven* (SPEC-01 §7 9b.3: "Validate EVERY typed key
//! field at its schema-defined path"): instead of guessing field names, they use the `$ref`
//! targets traversed on the successful Draft 2020-12 evaluation path
//! ([`sl_core::SchemaSet::validate_traced`]).

use sl_core::{RefMatch, Value};
use std::collections::{BTreeMap, BTreeSet};

/// `$defs` name → instance JSON pointers (deduplicated, document order).
#[derive(Clone, Debug, Default)]
pub struct RefIndex {
    by_def: BTreeMap<String, BTreeSet<String>>,
    opaque: Vec<String>,
}

/// Split a JSON pointer into its unescaped segments.
pub fn segments(ptr: &str) -> Vec<String> {
    if ptr.is_empty() {
        return Vec::new();
    }
    ptr[1..].split('/').map(|s| s.replace("~1", "/").replace("~0", "~")).collect()
}

/// Escape one pointer segment.
pub fn escape(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

/// `ptr` + `/seg`.
pub fn join(ptr: &str, seg: &str) -> String {
    format!("{ptr}/{}", escape(seg))
}

/// Parent pointer (`""` for the root or a top-level member).
pub fn parent(ptr: &str) -> &str {
    match ptr.rfind('/') {
        Some(i) => &ptr[..i],
        None => "",
    }
}

/// `true` iff `ptr` equals `prefix` or lies below it.
pub fn is_within(ptr: &str, prefix: &str) -> bool {
    ptr == prefix || (ptr.starts_with(prefix) && ptr.as_bytes().get(prefix.len()) == Some(&b'/'))
}

impl RefIndex {
    /// Build from the traced refs of the root schema plus the registered root `$defs` name
    /// (`root_def`, e.g. `Credential` for `schemas/credential.schema.json#/$defs/Credential`).
    pub fn new(doc: &Value, root_type: &str, root_def: Option<&str>, refs: &[RefMatch]) -> RefIndex {
        let mut by_def: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in refs {
            if let Some(d) = &r.def_name {
                by_def.entry(d.clone()).or_default().insert(r.instance_path.clone());
            }
        }
        if let Some(d) = root_def {
            by_def.entry(d.to_string()).or_default().insert(String::new());
        }
        let mut idx = RefIndex { by_def, opaque: Vec::new() };
        idx.opaque = idx.compute_opaque(doc, root_type);
        idx
    }

    /// Instance pointers that matched `def` (sorted, deduplicated).
    pub fn paths(&self, def: &str) -> Vec<&str> {
        self.by_def.get(def).map(|s| s.iter().map(String::as_str).collect()).unwrap_or_default()
    }

    /// Instance pointers that matched any of `defs` (sorted, deduplicated).
    pub fn paths_any(&self, defs: &[&str]) -> Vec<&str> {
        let mut out: BTreeSet<&str> = BTreeSet::new();
        for d in defs {
            if let Some(s) = self.by_def.get(*d) {
                out.extend(s.iter().map(String::as_str));
            }
        }
        out.into_iter().collect()
    }

    /// `true` iff `ptr` matched `def`.
    pub fn matched(&self, ptr: &str, def: &str) -> bool {
        self.by_def.get(def).is_some_and(|s| s.contains(ptr))
    }

    /// Every (def, pointer) pair.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.by_def.iter().flat_map(|(d, s)| s.iter().map(move |p| (d.as_str(), p.as_str())))
    }

    /// User-keyed opaque maps skipped by the 9a / 9b.3 scans (SPEC-01 §7 9b.3:
    /// `Credential.claims`, `Credential.claim_commitments`, `Origin.claims.identity_commitments`,
    /// `ArtifactIdentity.params`, `Invocation.arguments`).
    pub fn opaque_prefixes(&self) -> &[String] {
        &self.opaque
    }

    /// `true` iff `ptr` lies inside an opaque map.
    pub fn is_opaque(&self, ptr: &str) -> bool {
        self.opaque.iter().any(|p| is_within(ptr, p))
    }

    fn compute_opaque(&self, doc: &Value, root_type: &str) -> Vec<String> {
        // Base of an object's typed members: its `payload` for a signed envelope.
        let base = |p: &str| -> String {
            match doc.pointer(p) {
                Some(v) if v.get("payload").is_some_and(Value::is_object) => join(p, "payload"),
                _ => p.to_string(),
            }
        };
        let mut out = Vec::new();
        let mut creds: BTreeSet<String> = self.paths("Credential").into_iter().map(String::from).collect();
        let mut invs: BTreeSet<String> = self.paths("Invocation").into_iter().map(String::from).collect();
        let mut origins: BTreeSet<String> = BTreeSet::new();
        match root_type {
            "seallink-credential/1" => {
                creds.insert(String::new());
            }
            "seallink-invocation/1" => {
                invs.insert(String::new());
            }
            "seallink-origin/1" => {
                origins.insert(String::new());
            }
            _ => {}
        }
        for c in &creds {
            let b = base(c);
            out.push(join(&b, "claims"));
            out.push(join(&b, "claim_commitments"));
        }
        for i in &invs {
            out.push(join(&base(i), "arguments"));
        }
        for o in &origins {
            out.push(join(&join(&base(o), "claims"), "identity_commitments"));
        }
        for a in self.paths("ArtifactIdentity") {
            out.push(join(a, "params"));
        }
        out
    }
}
