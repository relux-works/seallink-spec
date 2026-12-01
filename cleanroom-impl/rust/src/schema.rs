//! Draft 2020-12 validation with offline resolution of the pinned schema resources.
//! Semantic checks follow references through the same applicable schema branches.
use crate::{constraints, ledger, locator, wire};
use jsonschema::{Draft, Registry, Validator};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, LazyLock, Mutex},
};

fn parse(s: &str) -> Value {
    serde_json::from_str(s).expect("bundled normative JSON")
}
macro_rules! resources {
    ($($name:literal),+)=>{ [ $( (concat!($name,".schema.json"),parse(include_str!(concat!("../../../schemas/",$name,".schema.json"))))),+ ].into_iter().collect() };
}
static DOCS: LazyLock<HashMap<&str, Value>> = LazyLock::new(|| {
    resources!(
        "card",
        "common",
        "contract",
        "credential",
        "grant",
        "guardian",
        "invocation",
        "log",
        "manifest",
        "name-value",
        "origin",
        "profile-agent",
        "profile-artifact",
        "profile-mail",
        "runner-contract"
    )
});
static OBJECTS: LazyLock<Value> =
    LazyLock::new(|| parse(include_str!("../../../registry/object-types.json")));
static ACTIONS: LazyLock<Value> =
    LazyLock::new(|| parse(include_str!("../../../registry/actions.json")));
static REFUSALS: LazyLock<Value> =
    LazyLock::new(|| parse(include_str!("../../../registry/refusal-codes.json")));
static REGISTRY: LazyLock<Registry<'static>> = LazyLock::new(|| {
    let mut b = Registry::new();
    for d in DOCS.values() {
        b = b
            .add(d["$id"].as_str().unwrap(), d)
            .expect("registered schema URI");
    }
    b.prepare().expect("offline schema registry")
});
type Cache = Mutex<HashMap<(String, String), Arc<Validator>>>;
static VALIDATORS: LazyLock<Cache> = LazyLock::new(|| Mutex::new(HashMap::new()));
fn valid_at(file: &str, path: &str, obj: &Value) -> bool {
    let Some(doc) = DOCS.get(file) else {
        return false;
    };
    if !doc
        .pointer(path)
        .is_some_and(|s| s.is_object() || s.is_boolean())
    {
        return false;
    }
    let v = {
        let mut cache = VALIDATORS.lock().expect("validation cache");
        cache
            .entry((file.into(), path.into()))
            .or_insert_with(|| {
                let uri = format!("{}#{}", doc["$id"].as_str().unwrap(), path);
                Arc::new(
                    jsonschema::options()
                        .with_draft(Draft::Draft202012)
                        .with_registry(&REGISTRY)
                        .build(&json!({"$ref":uri}))
                        .expect("pinned schema compiled"),
                )
            })
            .clone()
    };
    v.is_valid(obj)
}
pub(crate) fn refusal_codes() -> impl Iterator<Item = &'static str> {
    REFUSALS["codes"]
        .as_array()
        .expect("registered codes")
        .iter()
        .map(|r| r["code"].as_str().expect("registered code string"))
}
pub fn valid_schema(file: &str, v: &Value) -> bool {
    valid_at(file, "", v)
}
pub fn valid_def(file: &str, def: &str, v: &Value) -> bool {
    valid_at(file, &ptr("/$defs", def), v)
}
pub fn entry(t: &str) -> Option<&'static Value> {
    OBJECTS["types"].as_array()?.iter().find(|r| r["type"] == t)
}
pub fn action(k: &Value) -> Option<&'static Value> {
    ACTIONS["actions"]
        .as_array()?
        .iter()
        .find(|r| r["action"] == *k)
}
fn target(t: &str) -> Option<(&'static str, &'static str)> {
    let r = entry(t)?["schema"].as_str()?.strip_prefix("schemas/")?;
    Some(r.split_once('#').unwrap_or((r, "")))
}
pub fn validate(t: &str, v: &Value) -> Result<(), &'static str> {
    let (f, path) = target(t).ok_or("WIRE_TYPE")?;
    if !valid_at(f, path, v) {
        return Err("WIRE_MEMBER");
    }
    let p = v.get("payload").unwrap_or(v);
    let member_ok = match t {
        "seallink-receipt/1" => p.get("refusal_code").is_none_or(|code| {
            REFUSALS["codes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["code"] == *code)
        }),
        "seallink-contract/1" => constraints::unique_tuples(&p["parties"], &["party_id"]),
        "seallink-notary/1" if p["act_kind"] == "contract-ruling" => {
            p["target_sha256"] == p["details"]["contract_id"]
        }
        "seallink-manifest/1" => {
            constraints::unique_tuples(&p["providers"], &["service_type", "label"])
        }
        _ => true,
    };
    member_ok.then_some(()).ok_or("WIRE_MEMBER")
}
fn rows(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn ordered_indices(v: &Value, ceiling: u64) -> bool {
    let mut prev = None;
    rows(v).all(|x| {
        x.as_u64().is_some_and(|n| {
            let good = n < ceiling && prev.is_none_or(|p| p < n);
            prev = Some(n);
            good
        })
    })
}
fn integer_pass(t: &str, p: &Value) -> bool {
    match t {
        "seallink-grant/1" | "seallink-credential/1" | "seallink-contract/1" => {
            let w = if t == "seallink-contract/1" {
                &p["window"]
            } else {
                p
            };
            if let (Some(lo), Some(hi)) = (
                w["not_before_height"].as_u64(),
                w["not_after_height"].as_u64(),
            ) {
                if hi <= lo || p["revocation"]["mode"] == "window_only" && hi - lo > 12 {
                    return false;
                }
            }
            ordered_indices(
                &p["machine_clause_indices"],
                rows(&p["clause_commitments"]).count() as u64,
            )
        }
        "seallink-notary/1" => ordered_indices(&p["details"]["disclosed_clause_indices"], u64::MAX),
        "seallink-receipt/1" => rows(&p["settlements"]).all(|r| {
            let n = |k: &str| r[k].as_str()?.parse::<u64>().ok();
            n("settled")
                .and_then(|s| s.checked_add(n("released")?))
                .is_some_and(|sum| Some(sum) == n("reserved"))
        }),
        _ => true,
    }
}
fn ptr(base: &str, tail: &str) -> String {
    format!("{base}/{}", tail.replace('~', "~0").replace('/', "~1"))
}
#[derive(Default)]
struct Checks {
    fido: bool,
    locator: bool,
    key: bool,
    threshold: bool,
    constraint: bool,
    script: bool,
}
impl Checks {
    fn typed(&mut self, kind: &str, v: &Value) {
        let alg = match kind {
            "XOnlyPubkey64" => Some("bip340"),
            "CompressedPubkey66" => Some("secp256k1"),
            "P256Pubkey66" => Some("p256"),
            "Ed25519Pubkey64" => Some("ed25519"),
            "X25519Pubkey64" => Some("x25519"),
            _ => None,
        };
        if let Some(a) = alg {
            self.key |= !v.as_str().is_some_and(|k| wire::key_valid(a, k))
        }
        match kind {
            "LocatorUri" => self.locator |= !v.as_str().is_some_and(locator::valid),
            "ThresholdPolicy" | "DeviceThresholdPolicy" => {
                let keys = rows(&v["pks"]).collect::<Vec<_>>();
                self.threshold |= v["m"]
                    .as_u64()
                    .is_none_or(|m| m == 0 || m > keys.len() as u64)
                    || keys.windows(2).any(|w| w[0].as_str() >= w[1].as_str())
            }
            "ScriptPolicy"
            | "OwnerScriptPolicy"
            | "P2wpkhScriptPolicy"
            | "SingleUseScriptPolicy"
            | "ContractSealScriptPolicy" => self.script |= ledger::compile(v).is_err(),
            "BranchKeySpec" if v.is_object() => {
                let a = rows(&v["pks"]).collect::<Vec<_>>();
                self.script |= v["m"].as_u64().is_none_or(|m| m == 0 || m > a.len() as u64)
                    || a.windows(2).any(|w| w[0].as_str() >= w[1].as_str())
            }
            "ConstraintPredicate" => self.constraint |= !constraints::well_formed(v),
            "Capability" => {
                self.constraint |= !unique_quotas(&v["quotas"]);
                if let (Some(a), Some(conds)) = (action(&v["action"]), v["where"].as_object()) {
                    self.constraint |= conds.iter().any(|(k, p)| {
                        p.as_object().into_iter().flatten().any(|(op, _)| {
                            !rows(&a["allowed_where_predicates"][k]).any(|allowed| allowed == op)
                        })
                    });
                }
            }
            _ => (),
        }
    }

    fn walk(&mut self, file: &str, path: &str, s: &Value, v: &Value) {
        if let Some(link) = s["$ref"].as_str() {
            let (newfile, sub) = link.split_once('#').unwrap_or((link, ""));
            let f = if newfile.is_empty() { file } else { newfile };
            let d = &DOCS[f];
            self.typed(sub.rsplit('/').next().unwrap_or(""), v);
            self.walk(f, sub, d.pointer(sub).expect("registered definition"), v);
        }
        for section in ["allOf", "oneOf", "anyOf"] {
            for (i, branch) in rows(&s[section]).enumerate() {
                let bp = format!("{path}/{section}/{i}");
                if section == "allOf" || valid_at(file, &bp, v) {
                    self.walk(file, &bp, branch, v)
                }
            }
        }
        if s.get("if").is_some() {
            let b = if valid_at(file, &ptr(path, "if"), v) {
                "then"
            } else {
                "else"
            };
            if let Some(bs) = s.get(b) {
                self.walk(file, &ptr(path, b), bs, v)
            }
        }
        if let Some(object) = v.as_object() {
            for (k, val) in object {
                if let Some(prop) = s["properties"].get(k) {
                    if matches!(k.as_str(), "alg" | "auth_alg")
                        && val
                            .as_str()
                            .is_some_and(|a| matches!(a, "fido2-es256" | "fido2-eddsa"))
                        || matches!(k.as_str(), "min_presence" | "presence")
                            && matches!(val.as_str(), Some("up" | "uv"))
                        || matches!(k.as_str(), "authenticator_data_hex" | "client_data_hex")
                    {
                        self.fido = true
                    }
                    self.walk(file, &ptr(&ptr(path, "properties"), k), prop, val);
                } else if s["additionalProperties"].is_object() {
                    self.walk(
                        file,
                        &ptr(path, "additionalProperties"),
                        &s["additionalProperties"],
                        val,
                    )
                }
            }
        }
        if let Some(item) = s.get("items") {
            for val in rows(v) {
                self.walk(file, &ptr(path, "items"), item, val)
            }
        }
    }
}
fn unique_quotas(v: &Value) -> bool {
    constraints::unique_tuples(v, &["kind", "resource", "unit", "window"])
}
fn origin_structure(p: &Value) -> Result<(), &'static str> {
    let nr = &p["name_recovery"];
    let gp = &p["guardian_policy"];
    let mut outpoints = HashSet::new();
    for seal in [
        &p["binding_seal"],
        &p["status_seal"],
        &gp["roster_seal"],
        &nr["recovery_seal"],
    ]
    .into_iter()
    .chain(rows(&gp["slots"]).map(|s| &s["vacant_utxo"]))
    .filter(|s| s.get("txid").is_some())
    {
        if !outpoints.insert((&seal["txid"], &seal["vout"])) {
            return Err("ORIGIN_UNVERIFIED");
        }
    }
    if nr["mode"] == "dual_party_delayed" {
        fn coords(v: &Value) -> HashSet<&str> {
            v.as_str()
                .into_iter()
                .chain(rows(&v["pks"]).filter_map(Value::as_str))
                .filter_map(|k| k.get(2..))
                .collect()
        }
        if !coords(&nr["disposer_pk"]).is_disjoint(&coords(&nr["arbiter_pk"])) {
            return Err("ORIGIN_UNVERIFIED");
        }
        let sp = &nr["recovery_seal"]["script_policy"];
        let k = &sp["keys"];
        let (a, b) = (&nr["disposer_pk"], &nr["arbiter_pk"]);
        if sp["template"] != "both_of_2"
            || !((&k["a"] == a && &k["b"] == b) || (&k["a"] == b && &k["b"] == a))
        {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
    }
    if gp.is_object() {
        crate::origin::guardian_policy(gp)?
    }
    Ok(())
}
pub fn semantics(t: &str, v: &Value, opts: &Value) -> Result<(), &'static str> {
    let (file, path) = target(t).ok_or("WIRE_TYPE")?;
    let mut c = Checks::default();
    c.walk(file, path, DOCS[file].pointer(path).unwrap(), v);
    let p = v.get("payload").unwrap_or(v);
    if c.fido && !rows(&opts["enabled_modules"]).any(|m| m == "webauthn-fido2") {
        return Err("ACTION_UNSUPPORTED");
    }
    if !integer_pass(t, p) {
        return Err("WIRE_INTEGER");
    }
    if c.locator {
        return Err("WIRE_STRING");
    }
    if c.key {
        return Err("WIRE_KEY");
    }
    if c.threshold {
        return Err("WIRE_SIGNATURE");
    }
    if v.get("signatures").is_some() || v.get("guardian_approvals").is_some() {
        wire::wire_envelope(v, opts)?
    }
    if c.constraint || t == "seallink-session-open/1" && !unique_quotas(&p["quotas"]) {
        return Err("WIRE_CONSTRAINT");
    }
    if c.script
        || t == "seallink-tier2-name-history/1"
            && [
                &p["cursor_owner_policy"],
                &p["next_cursor"]["owner_policy"],
                &p["final_owner_policy"],
            ]
            .iter()
            .any(|x| x["kind"] == "branch")
    {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    if t == "seallink-origin/1" {
        origin_structure(p)?
    }
    Ok(())
}
