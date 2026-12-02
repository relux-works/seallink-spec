use jsonschema::{Draft, Registry, Validator};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

macro_rules! schema {
    ($file:literal) => {
        (
            concat!("schemas/", $file, ".schema.json"),
            include_str!(concat!("../../../../schemas/", $file, ".schema.json")),
        )
    };
}

const SCHEMAS: &[(&str, &str)] = &[
    schema!("card"),
    schema!("common"),
    schema!("contract"),
    schema!("credential"),
    schema!("grant"),
    schema!("guardian"),
    schema!("invocation"),
    schema!("log"),
    schema!("manifest"),
    schema!("name-value"),
    schema!("origin"),
    schema!("profile-agent"),
    schema!("profile-artifact"),
    schema!("profile-mail"),
    schema!("runner-contract"),
    (
        "conformance/schemas/chainview.schema.json",
        include_str!("../../../../conformance/schemas/chainview.schema.json"),
    ),
];

pub(super) static OBJECTS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../registry/object-types.json"))
        .expect("object types")
});
pub(super) static ACTIONS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../registry/actions.json"))
        .expect("action registry")
});

const TYPED: &[&str] = &[
    "XOnlyPubkey64",
    "P256Pubkey66",
    "Ed25519Pubkey64",
    "X25519Pubkey64",
    "CompressedPubkey66",
    "ThresholdPolicy",
    "DeviceThresholdPolicy",
    "LocatorUri",
    "RelayUri",
    "HttpsUri",
    "ConstraintPredicate",
    "Capability",
    "ScriptPolicy",
    "OwnerScriptPolicy",
    "BranchKeySpec",
    "SingleUseScriptPolicy",
    "P2wpkhScriptPolicy",
    "ContractSealScriptPolicy",
    "DeviceSignatureSet",
];

struct Catalog {
    registry: Registry<'static>,
    ids: HashMap<&'static str, String>,
    compiled: Mutex<HashMap<String, Arc<Validator>>>,
}

impl Catalog {
    fn load() -> Result<Self, String> {
        let mut registry = Registry::new();
        let mut ids = HashMap::new();
        for &(filename, source) in SCHEMAS {
            let mut doc: Value = serde_json::from_str(source).map_err(|e| e.to_string())?;
            let id = doc["$id"].as_str().ok_or("missing schema ID")?.to_owned();
            if filename == "schemas/common.schema.json" {
                // Non-asserting annotations let semantic passes follow exactly the
                // schema branches that succeeded, including conditional key algorithms.
                for name in TYPED {
                    doc["$defs"][*name]["x-rust-semantic-type"] = json!(name);
                }
            }
            ids.insert(filename, id.clone());
            registry = registry.add(id, doc).map_err(|e| e.to_string())?;
        }
        Ok(Self {
            registry: registry.prepare().map_err(|e| e.to_string())?,
            ids,
            compiled: Mutex::new(HashMap::new()),
        })
    }

    fn validator(&self, reference: &str) -> Result<Arc<Validator>, String> {
        let mut cache = self.compiled.lock().map_err(|_| "schema cache poisoned")?;
        if let Some(v) = cache.get(reference) {
            return Ok(Arc::clone(v));
        }
        let (file, fragment) = reference.split_once('#').unwrap_or((reference, ""));
        let id = self
            .ids
            .get(file)
            .ok_or_else(|| format!("unknown schema {file}"))?;
        let v = jsonschema::options()
            .with_registry(&self.registry)
            .with_draft(Draft::Draft202012)
            .build(&json!({"$ref": format!("{id}#{fragment}")}))
            .map_err(|e| e.to_string())?;
        let v = Arc::new(v);
        cache.insert(reference.to_owned(), Arc::clone(&v));
        Ok(v)
    }
}

fn validator(reference: &str) -> Result<Arc<Validator>, String> {
    static CATALOG: OnceLock<Result<Catalog, String>> = OnceLock::new();
    CATALOG
        .get_or_init(Catalog::load)
        .as_ref()
        .map_err(String::clone)?
        .validator(reference)
}

pub fn validate_schema(reference: &str, value: &Value) -> Result<bool, String> {
    Ok(validator(reference)?.is_valid(value))
}

fn object_schema(value: &Value) -> Result<&'static str, String> {
    let t = value.get("payload").unwrap_or(value)["type"]
        .as_str()
        .ok_or("WIRE_TYPE")?;
    OBJECTS["types"]
        .as_array()
        .expect("registered types")
        .iter()
        .find(|entry| entry["type"] == t)
        .and_then(|entry| entry["schema"].as_str())
        .ok_or_else(|| "WIRE_TYPE".into())
}

pub fn schema_valid(value: &Value) -> Result<bool, String> {
    validate_schema(object_schema(value)?, value)
}

pub(super) fn typed_paths(value: &Value) -> Result<BTreeSet<(String, String)>, String> {
    let evaluation = validator(object_schema(value)?)?.evaluate(value);
    if !evaluation.is_valid() {
        return Err("WIRE_MEMBER".into());
    }
    let mut paths = BTreeSet::new();
    for a in evaluation.iter_annotations() {
        let annotation = a.annotations.value();
        let tag = annotation
            .get("x-rust-semantic-type")
            .and_then(Value::as_str)
            .or_else(|| {
                a.schema_location
                    .ends_with("/x-rust-semantic-type")
                    .then(|| annotation.as_str())
                    .flatten()
            });
        if let Some(tag) = tag {
            paths.insert((tag.into(), a.instance_location.as_str().into()));
        }
    }
    Ok(paths)
}
