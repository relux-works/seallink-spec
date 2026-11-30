//! The 520-byte name value (SPEC-03 §1, `SL-IDEN-001..003`, `schemas/name-value.schema.json`).

use sl_core::{codes, LfContext, Value, WireParseOptions};
use sl_journal::{refuse, RResult, Refusal};
use sl_ledger::ScriptPolicy;
use std::collections::BTreeMap;

/// SealLink protocol limit on name value bytes.
pub const MAX_NAME_VALUE_BYTES: usize = 520;
/// The four authority roles of `link`.
pub const ROLES: [&str; 4] = ["grant", "cred", "notary", "release"];

/// `link.<role>`: a direct `xonly_64hex` key or an on-chain threshold pin `{"p": sha256}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RolePin {
    Key(String),
    PolicyHash(String),
}

/// Canonical 1-of-1 policy `{"m":1,"pks":[k]}`.
pub fn single_key_policy(k: &str) -> Value {
    sl_core::obj! { "m" => 1u64, "pks" => sl_core::arr![k] }
}

/// `SHA256(canonical_JCS(policy))` hex.
pub fn policy_sha256(policy: &Value) -> String {
    sl_core::to_hex(&sl_core::jcs_sha256(policy))
}

impl RolePin {
    /// Canonical policy hash: `SHA256(JCS({"m":1,"pks":[k]}))` for a direct key, else `p`
    /// (so `k` and `{"p": SHA256(JCS({"m":1,"pks":[k]}))}` are the same policy).
    pub fn policy_hash(&self) -> String {
        match self {
            RolePin::Key(k) => policy_sha256(&single_key_policy(k)),
            RolePin::PolicyHash(h) => h.clone(),
        }
    }

    /// Resolve the full `ThresholdPolicy`: a direct key resolves to `{"m":1,"pks":[k]}` (a
    /// presented policy must then equal it); a `{"p": h}` pin needs a presented policy with
    /// `SHA256(JCS(policy)) == h`. Any mismatch or missing preimage refuses `WIRE_SIGNATURE`.
    pub fn resolve(&self, presented: Option<&Value>) -> RResult<Value> {
        match self {
            RolePin::Key(k) => {
                let p = single_key_policy(k);
                if let Some(pp) = presented {
                    if pp.to_jcs() != p.to_jcs() {
                        return refuse(codes::WIRE_SIGNATURE, "presented role policy != on-chain role key");
                    }
                }
                Ok(p)
            }
            RolePin::PolicyHash(h) => {
                let Some(pp) = presented else {
                    return refuse(codes::WIRE_SIGNATURE, "hash-pinned role policy without presented preimage");
                };
                if !sl_core::schemas().is_valid("schemas/common.schema.json#/$defs/ThresholdPolicy", pp) {
                    return refuse(codes::WIRE_SIGNATURE, "presented role policy is not a ThresholdPolicy");
                }
                if &policy_sha256(pp) != h {
                    return refuse(codes::WIRE_SIGNATURE, "SHA256(JCS(presented role policy)) != on-chain pin");
                }
                Ok(pp.clone())
            }
        }
    }
}

/// `m`: the manifest head pin `{"h", "s"}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestPin {
    /// `content_addr(manifest)` hex.
    pub h: String,
    /// `manifest.seq`.
    pub s: u64,
}

/// A parsed, grammar-valid name value.
#[derive(Clone, Debug, PartialEq)]
pub struct NameValue {
    /// The parsed JSON object (unknown owner-defined members retained).
    pub raw: Value,
    /// `link.{grant,cred,notary,release}`.
    pub roles: BTreeMap<String, RolePin>,
    /// `link.origin`.
    pub origin: Option<String>,
    /// `m`.
    pub manifest: Option<ManifestPin>,
    /// `nostr` key (direct, or NIP-05 `names._`).
    pub nostr: Option<String>,
}

fn simple_fold(c: char) -> char {
    match c {
        '\u{017F}' => 's',
        '\u{212A}' => 'k',
        c => c.to_lowercase().next().unwrap_or(c),
    }
}

/// `true` iff `key` is a Unicode simple case-fold alias (not the exact spelling) of `link`,
/// `m` or `nostr`.
pub fn is_reserved_alias(key: &str) -> bool {
    let folded: String = key.chars().map(simple_fold).collect();
    matches!(folded.as_str(), "link" | "m" | "nostr") && folded != key
}

impl NameValue {
    /// Parse name value bytes: `<= 520` bytes, Restricted JCS (`WIRE_DUPLICATE` on duplicate
    /// members; any other failure `NAME_VALUE_INVALID`), top-level case-fold aliases of
    /// `link` / `m` / `nostr` (`WIRE_DUPLICATE`), then `schemas/name-value.schema.json`
    /// (`NAME_VALUE_INVALID`). An empty value (`OP_0` push, the Namecoin default) carries no
    /// SealLink members and reads as `{}`.
    pub fn parse(bytes: &[u8]) -> RResult<NameValue> {
        let invalid = |d: String| Refusal::new(codes::NAME_VALUE_INVALID, d);
        if bytes.is_empty() {
            // SPEC-GAP CHAIN-G6
            return Ok(NameValue { raw: Value::Object(Default::default()), roles: BTreeMap::new(), origin: None, manifest: None, nostr: None });
        }
        if bytes.len() > MAX_NAME_VALUE_BYTES {
            return Err(invalid(format!("name value is {} bytes > 520", bytes.len())));
        }
        let opts = WireParseOptions { lf: LfContext::None, ..Default::default() };
        let v = sl_core::parse_wire_with(bytes, &opts).map_err(|e| {
            if e.code == codes::WIRE_DUPLICATE {
                Refusal::from(e)
            } else {
                invalid(format!("not Restricted JCS: {e}"))
            }
        })?;
        if let Some(m) = v.as_object() {
            if let Some(k) = m.keys().find(|k| is_reserved_alias(k)) {
                return refuse(codes::WIRE_DUPLICATE, format!("case-fold alias {k:?} of a reserved member"));
            }
        }
        sl_core::schemas().validate("schemas/name-value.schema.json", &v).map_err(|e| invalid(e.to_string()))?;
        let mut roles = BTreeMap::new();
        let link = v.get("link");
        for r in ROLES {
            match link.and_then(|l| l.get(r)) {
                None => {}
                Some(Value::String(k)) => {
                    roles.insert(r.to_string(), RolePin::Key(k.clone()));
                }
                Some(p) => {
                    let h = p.str_of("p").ok_or_else(|| invalid(format!("link.{r} malformed")))?;
                    roles.insert(r.to_string(), RolePin::PolicyHash(h.to_string()));
                }
            }
        }
        let manifest = v.get("m").and_then(|m| Some(ManifestPin { h: m.str_of("h")?.to_string(), s: m.u64_of("s")? }));
        let nostr = match v.get("nostr") {
            Some(Value::String(k)) => Some(k.clone()),
            Some(o) => o.get("names").and_then(|n| n.str_of("_")).map(String::from),
            None => None,
        };
        Ok(NameValue { origin: link.and_then(|l| l.str_of("origin")).map(String::from), raw: v, roles, manifest, nostr })
    }

    /// `link.<role>`.
    pub fn role(&self, role: &str) -> Option<&RolePin> {
        self.roles.get(role)
    }
}

/// Key-disjointness context for [`check_disjointness`]: role policy preimages and disclosed keys
/// known in the current verification context (SL-IDEN-003 selective-disclosure boundary).
#[derive(Clone, Debug, Default)]
pub struct DisclosedKeys {
    /// Expanded `{"p": H}` preimages `role -> ThresholdPolicy` (only entries whose hash equals
    /// the on-chain pin are used).
    pub role_policies: BTreeMap<String, Value>,
    /// Disclosed `bip340` `AuthEntry` / `DeviceEntry` keys (x-only hex).
    pub entry_keys: Vec<String>,
}

/// SL-IDEN-003 disjointness (`NAME_VALUE_INVALID`): every x-coordinate in `owner_policy`,
/// `link.*` (direct or via a known `{"p": H}` preimage), `nostr` and disclosed entries must be
/// pairwise disjoint across these slots; no two roles may share a canonical policy hash; and no
/// `{"p": H}` pin may equal `SHA256(JCS({"m":1,"pks":[k]}))` for any known key `k` of another slot.
pub fn check_disjointness(value: &NameValue, owner_policy: Option<&ScriptPolicy>, disclosed: &DisclosedKeys) -> RResult<()> {
    let invalid = |d: String| refuse(codes::NAME_VALUE_INVALID, d);
    // slot name -> x-only keys
    let mut slots: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(p) = owner_policy {
        slots.push(("owner_policy".into(), p.all_keys().iter().map(|k| sl_core::to_hex(&k.x_only())).collect()));
    }
    for (r, pin) in &value.roles {
        let keys = match pin {
            RolePin::Key(k) => vec![k.clone()],
            RolePin::PolicyHash(h) => match disclosed.role_policies.get(r) {
                Some(pp) if &policy_sha256(pp) == h => pp.arr_of("pks").iter().filter_map(|k| k.as_str().map(String::from)).collect(),
                _ => Vec::new(),
            },
        };
        slots.push((format!("link.{r}"), keys));
    }
    if let Some(n) = &value.nostr {
        slots.push(("nostr".into(), vec![n.clone()]));
    }
    for (i, k) in disclosed.entry_keys.iter().enumerate() {
        slots.push((format!("entry[{i}]"), vec![k.clone()]));
    }
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for (slot, keys) in &slots {
        for k in keys {
            if let Some(other) = seen.get(k.as_str()) {
                if *other != slot.as_str() {
                    return invalid(format!("key {k} shared by {other} and {slot}"));
                }
            }
            seen.insert(k.as_str(), slot.as_str());
        }
    }
    let mut hashes: BTreeMap<String, &str> = BTreeMap::new();
    for (r, pin) in &value.roles {
        let h = pin.policy_hash();
        if let Some(o) = hashes.insert(h, r.as_str()) {
            return invalid(format!("link.{o} and link.{r} share one canonical policy hash"));
        }
    }
    for (r, pin) in &value.roles {
        if let RolePin::PolicyHash(h) = pin {
            for (slot, keys) in &slots {
                if slot == &format!("link.{r}") {
                    continue;
                }
                if keys.iter().any(|k| &policy_sha256(&single_key_policy(k)) == h) {
                    return invalid(format!("link.{r} pin equals the 1-of-1 policy hash of a {slot} key"));
                }
            }
        }
    }
    Ok(())
}
