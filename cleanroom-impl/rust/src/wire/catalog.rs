//! All schema/resource resolution is local. Never open a path supplied by a vector.
use jsonschema::{Draft, Registry, Validator};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

pub(super) struct Catalog {
    docs: HashMap<String, Value>,
    names: HashMap<String, String>,
    resources: Registry<'static>,
    validators: Mutex<HashMap<String, Arc<Validator>>>,
    pub types: Value,
    pub actions: Value,
    pub codes: Value,
    pub locators: Value,
}
type Dictionaries = Mutex<HashMap<PathBuf, Arc<Catalog>>>;
static CATALOG: OnceLock<Dictionaries> = OnceLock::new();
pub(super) fn get(root: &Path) -> Result<Arc<Catalog>, String> {
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let mut c = CATALOG
        .get_or_init(Default::default)
        .lock()
        .map_err(|e| e.to_string())?;
    if let Some(v) = c.get(&root) {
        return Ok(v.clone());
    }
    let read = |n: &str| -> Result<Value, String> {
        let b = std::fs::read(root.join(n)).map_err(|e| format!("{n}: {e}"))?;
        serde_json::from_slice(&b).map_err(|e| format!("{n}: {e}"))
    };
    let mut docs = HashMap::new();
    let mut names = HashMap::new();
    let mut r = Registry::new();
    let schemas = [
        "common",
        "manifest",
        "card",
        "invocation",
        "origin",
        "guardian",
        "credential",
        "contract",
        "grant",
        "log",
        "name-value",
        "profile-mail",
        "profile-agent",
        "profile-artifact",
        "runner-contract",
    ];
    for n in schemas
        .iter()
        .map(|k| format!("schemas/{k}.schema.json"))
        .chain(std::iter::once(
            "conformance/schemas/chainview.schema.json".into(),
        ))
    {
        let v = read(&n)?;
        let id = v["$id"].as_str().ok_or("no schema id")?.to_owned();
        names.insert(n, id.clone());
        r = r.add(id.clone(), v.clone()).map_err(|e| e.to_string())?;
        docs.insert(id, v);
    }
    let v = Arc::new(Catalog {
        docs,
        names,
        resources: r.prepare().map_err(|e| e.to_string())?,
        validators: Default::default(),
        types: read("registry/object-types.json")?,
        actions: read("registry/actions.json")?,
        codes: read("registry/refusal-codes.json")?,
        locators: read("registry/locator-schemes.json")?,
    });
    c.insert(root, v.clone());
    Ok(v)
}
impl Catalog {
    pub fn absolute(&self, reference: &str) -> Result<String, String> {
        let (file, ptr) = reference.split_once('#').unwrap_or((reference, ""));
        let id = self
            .names
            .get(file)
            .or_else(|| self.docs.get_key_value(file).map(|x| x.0))
            .ok_or_else(|| format!("unregistered schema {file}"))?;
        Ok(format!("{id}#{ptr}"))
    }
    pub fn valid(&self, uri: &str, v: &Value) -> Result<bool, String> {
        let mut m = self.validators.lock().map_err(|e| e.to_string())?;
        let validator = if let Some(x) = m.get(uri) {
            x.clone()
        } else {
            let validator = Arc::new(
                jsonschema::options()
                    .with_draft(Draft::Draft202012)
                    .with_registry(&self.resources)
                    .build(&json!({"$ref":uri}))
                    .map_err(|e| format!("invalid offline schema {uri}: {e}"))?,
            );
            m.insert(uri.to_owned(), validator.clone());
            validator
        };
        drop(m);
        Ok(validator.is_valid(v))
    }
    // Project the actual, successful schema branches onto the instance. Unlike a
    // recursive field-name scan this never interprets a user's "pk" claim as a key.
    pub fn visit<'v>(
        &self,
        uri: &str,
        v: &'v Value,
        items: &mut Vec<(String, &'v Value)>,
    ) -> Result<(), String> {
        let (doc, ptr) = uri.split_once('#').unwrap_or((uri, ""));
        let s = self
            .docs
            .get(doc)
            .and_then(|d| d.pointer(ptr))
            .ok_or_else(|| format!("unresolved schema {uri}"))?;
        if let Some(r) = s["$ref"].as_str() {
            let r = url::Url::parse(doc)
                .and_then(|u| u.join(r))
                .map_err(|e| e.to_string())?;
            let mut r = r.to_string();
            if !r.contains('#') {
                r.push('#')
            }
            if let Some((_, k)) = r.split_once("#/$defs/") {
                items.push((k.to_owned(), v))
            }
            self.visit(&r, v, items)?;
        }
        for (i, _) in s["allOf"].as_array().into_iter().flatten().enumerate() {
            self.visit(&format!("{uri}/allOf/{i}"), v, items)?
        }
        for k in ["anyOf", "oneOf"] {
            for (i, _) in s[k].as_array().into_iter().flatten().enumerate() {
                let sub = format!("{uri}/{k}/{i}");
                if self.valid(&sub, v)? {
                    self.visit(&sub, v, items)?
                }
            }
        }
        if s.get("if").is_some() {
            let k = if self.valid(&format!("{uri}/if"), v)? {
                "then"
            } else {
                "else"
            };
            if s.get(k).is_some() {
                self.visit(&format!("{uri}/{k}"), v, items)?
            }
        }
        if let Some(m) = v.as_object() {
            for (k, x) in m {
                if s["properties"].get(k).is_some() {
                    let k = k.replace('~', "~0").replace('/', "~1");
                    self.visit(&format!("{uri}/properties/{k}"), x, items)?
                } else if s["additionalProperties"].is_object() {
                    self.visit(&format!("{uri}/additionalProperties"), x, items)?
                }
            }
        }
        if s["items"].is_object() {
            for x in v.as_array().into_iter().flatten() {
                self.visit(&format!("{uri}/items"), x, items)?
            }
        }
        Ok(())
    }
}
pub fn schema_valid(root: &Path, reference: &str, v: &Value) -> Result<bool, String> {
    let c = get(root)?;
    c.valid(&c.absolute(reference)?, v)
}
