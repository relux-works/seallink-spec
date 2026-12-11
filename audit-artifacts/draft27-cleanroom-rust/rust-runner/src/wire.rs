use crate::{primitives, Outcome};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, LazyLock, Mutex},
};

type Check = Result<(), String>;
fn fail<T>(code: &str) -> Result<T, String> {
    Err(code.to_owned())
}
pub(crate) fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
const SAFE: u64 = 9_007_199_254_740_991;
const MAX: usize = 1_048_576;

// Keep lexical errors separate from whole-tree semantic errors so even an
// invalid number token can be followed by a higher-priority duplicate/null.
struct Reader<'a> {
    input: &'a str,
    at: usize,
    duplicate: bool,
    null: bool,
    bad_number: bool,
    surrogate: bool,
}
impl Reader<'_> {
    fn rest(&self) -> &str {
        &self.input[self.at..]
    }
    fn byte(&self) -> Option<u8> {
        self.input.as_bytes().get(self.at).copied()
    }
    fn space(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }
    fn take(&mut self, b: u8) -> bool {
        if self.byte() == Some(b) {
            self.at += 1;
            true
        } else {
            false
        }
    }
    fn string(&mut self) -> Result<Vec<u16>, String> {
        if !self.take(b'"') {
            return fail("WIRE_JSON");
        }
        let mut units = Vec::new();
        loop {
            let c = self.rest().chars().next().ok_or("WIRE_JSON")?;
            self.at += c.len_utf8();
            match c {
                '"' => return Ok(units),
                '\\' => {
                    let b = self.byte().ok_or("WIRE_JSON")?;
                    self.at += 1;
                    let u = match b {
                        b'"' | b'\\' | b'/' => b as u16,
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => 10,
                        b'r' => 13,
                        b't' => 9,
                        b'u' => {
                            let digits = self.rest().as_bytes().get(..4).ok_or("WIRE_JSON")?;
                            if !digits.iter().all(u8::is_ascii_hexdigit) {
                                return fail("WIRE_JSON");
                            }
                            let u = u16::from_str_radix(&self.rest()[..4], 16)
                                .map_err(|_| "WIRE_JSON")?;
                            self.at += 4;
                            u
                        }
                        _ => return fail("WIRE_JSON"),
                    };
                    units.push(u);
                }
                c if c < ' ' => return fail("WIRE_JSON"),
                c => units.extend_from_slice(c.encode_utf16(&mut [0; 2])),
            }
        }
    }
    fn decode(&mut self, units: &[u16]) -> String {
        String::from_utf16(units).unwrap_or_else(|_| {
            self.surrogate = true;
            String::from_utf16_lossy(units)
        })
    }
    fn value(&mut self, depth: usize) -> Result<Value, String> {
        self.space();
        if depth > 16 && matches!(self.byte(), Some(b'{' | b'[')) {
            return fail("WIRE_SIZE");
        }
        if self.take(b'{') {
            let mut obj = Map::new();
            let mut seen = BTreeSet::new();
            self.space();
            if !self.take(b'}') {
                loop {
                    self.space();
                    let u = self.string()?;
                    let key = self.decode(&u);
                    if !seen.insert(u) {
                        self.duplicate = true;
                    }
                    self.space();
                    if !self.take(b':') {
                        return fail("WIRE_JSON");
                    }
                    obj.insert(key, self.value(depth + 1)?);
                    self.space();
                    if self.take(b'}') {
                        break;
                    }
                    if !self.take(b',') {
                        return fail("WIRE_JSON");
                    }
                }
            }
            return Ok(Value::Object(obj));
        }
        if self.take(b'[') {
            let mut a = Vec::new();
            self.space();
            if !self.take(b']') {
                loop {
                    a.push(self.value(depth + 1)?);
                    self.space();
                    if self.take(b']') {
                        break;
                    }
                    if !self.take(b',') {
                        return fail("WIRE_JSON");
                    }
                }
            }
            return Ok(Value::Array(a));
        }
        if self.byte() == Some(b'"') {
            let u = self.string()?;
            return Ok(self.decode(&u).into());
        }
        for (token, v) in [
            ("null", Value::Null),
            ("true", true.into()),
            ("false", false.into()),
        ] {
            if self.rest().starts_with(token) {
                self.at += token.len();
                self.null |= v.is_null();
                return Ok(v);
            }
        }
        let start = self.at;
        while matches!(
            self.byte(),
            Some(b'0'..=b'9' | b'.' | b'+' | b'-' | b'e' | b'E')
        ) {
            self.at += 1;
        }
        let token = &self.input[start..self.at];
        if !token.bytes().any(|c| c.is_ascii_digit()) {
            return fail("WIRE_JSON");
        }
        if token.len() <= 16
            && (token.len() == 1 || !token.starts_with('0'))
            && token.bytes().all(|b| b.is_ascii_digit())
        {
            if let Ok(n) = token.parse::<u64>() {
                if n <= SAFE {
                    return Ok(n.into());
                }
            }
        }
        self.bad_number = true;
        Ok(0.into())
    }
}
fn valid_text(s: &str, lf: bool) -> bool {
    s.chars().all(|c| {
        let n = c as u32;
        (n >= 32 || (lf && c == '\n'))
            && !(127..=159).contains(&n)
            && !(0xfdd0..=0xfdef).contains(&n)
            && n & 0xffff < 0xfffe
    })
}
fn permitted_lf(v: &Value, allow_untyped: bool) -> Option<&'static str> {
    if allow_untyped {
        return v
            .as_object()
            .filter(|o| {
                o.keys()
                    .all(|k| matches!(k.as_str(), "text" | "title" | "machine_terms"))
            })
            .map(|_| "text");
    }
    if let Some(payload) = v.get("payload") {
        return match payload["type"].as_str() {
            Some("seallink-grant/1") => Some("payload.terms_text"),
            Some("seallink-termination/1") => Some("payload.reason"),
            _ => None,
        };
    }
    match v["type"].as_str() {
        Some("seallink-grant/1") => Some("terms_text"),
        Some("seallink-termination/1") => Some("reason"),
        Some("seallink-card/1") => Some("role"),
        _ => None,
    }
}

fn strings(v: &Value, lf_path: Option<&str>) -> bool {
    match v {
        Value::Object(m) => m.iter().all(|(key, value)| {
            let permitted = lf_path.and_then(|path| {
                let (next, remainder) = path.split_once('.').unwrap_or((path, ""));
                (next == key).then_some(remainder)
            });
            valid_text(key, false) && strings(value, permitted)
        }),
        Value::Array(a) => a.iter().all(|value| strings(value, None)),
        Value::String(s) => valid_text(s, lf_path == Some("")),
        _ => true,
    }
}

pub fn parse_jcs(raw: &[u8]) -> Result<Value, String> {
    parse_capped(raw, MAX, false)
}
fn parse_capped(raw: &[u8], cap: usize, allow_untyped: bool) -> Result<Value, String> {
    if raw.len() > cap {
        return fail("WIRE_SIZE");
    }
    let input = std::str::from_utf8(raw).map_err(|_| "WIRE_JSON")?;
    if !input.starts_with('{')
        || raw
            .last()
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        return fail("WIRE_JSON");
    }
    let (mut depth, mut quoted, mut escaped) = (0u8, false, false);
    for &byte in raw {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > 16 {
                        return fail("WIRE_SIZE");
                    }
                }
                b'}' | b']' if depth == 0 => break,
                b'}' | b']' => depth -= 1,
                _ => {}
            }
        }
    }
    let mut r = Reader {
        input,
        at: 0,
        duplicate: false,
        null: false,
        bad_number: false,
        surrogate: false,
    };
    let v = r.value(1)?;
    if r.at != raw.len() {
        return fail("WIRE_JSON");
    }
    if r.duplicate {
        return fail("WIRE_DUPLICATE");
    }
    if r.null {
        return fail("WIRE_VALUE");
    }
    if r.bad_number {
        return fail("WIRE_NUMBER");
    }
    if r.surrogate || !strings(&v, permitted_lf(&v, allow_untyped)) {
        return fail("WIRE_STRING");
    }
    if primitives::jcs(&v) != raw {
        return fail("WIRE_NOT_CANONICAL");
    }
    Ok(v)
}

static TYPES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../contract/registry/object-types.json")).unwrap()
});
static CODES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../contract/registry/refusal-codes.json")).unwrap()
});
pub(crate) static ACTIONS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../contract/registry/actions.json")).unwrap()
});
pub(crate) fn action_profile(
    action: &Value,
    cfg: &Value,
) -> Option<std::borrow::Cow<'static, Value>> {
    let name = action.as_str()?;
    let registered = list(&ACTIONS["actions"])
        .iter()
        .find(|p| p["action"] == *action);
    let Some(local) = cfg["action_profiles"].get(name) else {
        return registered.map(std::borrow::Cow::Borrowed);
    };
    let mut effective = registered.cloned().unwrap_or_else(|| {
        json!({
            "action": name, "external_mutation": false, "discloses_data": false,
            "quota_consuming": false, "allows_executor_ref": false, "allows_bearer_session": false,
            "requires_contract": false, "require_seal": true, "mechanical": true,
            "risk_class": 1, "target_authority": "none"
        })
    });
    effective
        .as_object_mut()?
        .extend(local.as_object()?.clone());
    Some(std::borrow::Cow::Owned(effective))
}

pub(crate) fn action_arguments(profile: &Value, args: &Value) -> Check {
    match profile.get("args_schema") {
        Some(Value::String(path)) => schema(path, args),
        Some(inline) => jsonschema::validator_for(inline)
            .ok()
            .filter(|validator| validator.is_valid(args))
            .map(|_| ())
            .ok_or_else(|| "WIRE_MEMBER".into()),
        None => Ok(()),
    }
}
const BASE: &str = "https://seallink.org/releases/v1.0.0-draft.27/";
#[derive(Copy, Clone, PartialEq, Eq)]
enum Pass {
    Structure,
    Keys,
    Locators,
}
struct Schemas(Pass);
impl jsonschema::Retrieve for Schemas {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let name = uri
            .as_str()
            .strip_prefix(BASE)
            .ok_or("unknown schema origin")?;
        if name == "conformance/schemas/chainview.schema.json" {
            return Ok(serde_json::from_str(include_str!(
                "../contract/conformance/schemas/chainview.schema.json"
            ))?);
        }
        macro_rules! sources {($($file:literal),*)=>{match name{$(concat!("schemas/",$file,".schema.json")=>include_str!(concat!("../contract/schemas/",$file,".schema.json")),)* _=>return Err("unknown schema".into())}}}
        let mut doc: Value = serde_json::from_str(sources!(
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
        ))?;
        if name == "schemas/common.schema.json" {
            let formats: &[(&str, &str)] = match self.0 {
                Pass::Keys => &[
                    ("XOnlyPubkey64", "bip340"),
                    ("CompressedPubkey66", "secp256k1"),
                    ("P256Pubkey66", "p256"),
                    ("Ed25519Pubkey64", "ed25519"),
                    ("X25519Pubkey64", "x25519"),
                ],
                Pass::Locators => &[
                    ("LocatorUri", "sl-locator"),
                    ("RelayUri", "sl-relay"),
                    ("HttpsUri", "sl-https"),
                ],
                _ => &[],
            };
            for &(name, format) in formats {
                doc["$defs"][name]["format"] = json!(format);
            }
        }
        Ok(doc)
    }
}
static VALIDATORS: LazyLock<Mutex<HashMap<String, Arc<jsonschema::Validator>>>> =
    LazyLock::new(Default::default);
pub fn schema(path: &str, v: &Value) -> Check {
    validate_with(path, v, Pass::Structure)
}
fn validate_with(path: &str, v: &Value, pass: Pass) -> Check {
    let key = format!("{}:{path}", pass as usize);
    let validator = {
        let mut m = VALIDATORS
            .lock()
            .map_err(|_| "UNIMPLEMENTED: validator cache")?;
        if let Some(c) = m.get(&key) {
            c.clone()
        } else {
            let base = json!({"$schema":"https://json-schema.org/draft/2020-12/schema","$ref":format!("{BASE}{path}")});
            let mut opts = jsonschema::options()
                .with_retriever(Schemas(pass))
                .should_validate_formats(true)
                .with_format("sl-locator", |v: &str| locator(v, None))
                .with_format("sl-https", |v: &str| locator(v, Some("https")))
                .with_format("sl-relay", |v: &str| locator(v, Some("wss")));
            for alg in ["bip340", "secp256k1", "p256", "ed25519", "x25519"] {
                opts = opts.with_format(alg, move |v: &str| primitives::valid_key(alg, v));
            }
            let c = Arc::new(
                opts.build(&base)
                    .map_err(|e| format!("UNIMPLEMENTED: schema {path}: {e}"))?,
            );
            m.insert(key, c.clone());
            c
        }
    };
    if validator.is_valid(v) {
        Ok(())
    } else {
        fail(match pass {
            Pass::Structure => "WIRE_MEMBER",
            Pass::Locators => "WIRE_STRING",
            Pass::Keys => "WIRE_KEY",
        })
    }
}
mod locator;
pub(crate) use locator::locator;

fn distinct<'a>(v: &'a Value, fields: &[&str]) -> bool {
    let mut seen = BTreeSet::new();
    list(v).iter().all(|o| {
        seen.insert(
            fields
                .iter()
                .map(|f| primitives::jcs(&o[*f]))
                .collect::<Vec<_>>(),
        )
    })
}
fn validate_members(p: &Value) -> Check {
    let ok = match s(&p["type"]) {
        "seallink-receipt/1" => p
            .get("refusal_code")
            .is_none_or(|c| list(&CODES["codes"]).iter().any(|x| x["code"] == *c)),
        "seallink-contract/1" => distinct(&p["parties"], &["party_id"]),
        "seallink-notary/1" if p["act_kind"] == "artifact-notarization" => {
            distinct(&p["details"]["claims"], &["claim_id"])
        }
        "seallink-ticket/1" => {
            for entry in list(&p["notarizations"]) {
                validate_members(&entry["notary_act"]["payload"])?;
            }
            true
        }
        "seallink-notary/1"
            if p["act"] == "contract-ruling" || p["act_kind"] == "contract-ruling" =>
        {
            p["target_sha256"] == p["details"]["contract_id"]
        }
        "seallink-manifest/1" => distinct(&p["providers"], &["service_type", "label"]),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        fail("WIRE_MEMBER")
    }
}
fn window(p: &Value) -> bool {
    match (
        p["not_before_height"].as_u64(),
        p["not_after_height"].as_u64(),
    ) {
        (Some(a), Some(b)) => b > a,
        _ => true,
    }
}
fn asc_indices(v: &Value) -> bool {
    list(v).windows(2).all(|w| w[0].as_u64() < w[1].as_u64())
}
fn integer(p: &Value) -> Check {
    let ok = match s(&p["type"]) {
        "seallink-receipt/1" => list(&p["settlements"]).iter().all(|row| {
            let n = |k: &str| s(&row[k]).parse::<u64>().ok();
            n("settled")
                .zip(n("released"))
                .and_then(|(x, y)| x.checked_add(y))
                == n("reserved")
        }),
        "seallink-contract/1" => {
            window(&p["window"])
                && asc_indices(&p["machine_clause_indices"])
                && list(&p["machine_clause_indices"]).iter().all(|n| {
                    n.as_u64()
                        .is_some_and(|n| n < list(&p["clause_commitments"]).len() as u64)
                })
        }
        "seallink-notary/1" => asc_indices(&p["details"]["disclosed_clause_indices"]),
        "seallink-grant/1" => {
            window(p)
                && (p["revocation"]["mode"] != "window_only"
                    || p["not_after_height"]
                        .as_u64()
                        .zip(p["not_before_height"].as_u64())
                        .is_some_and(|(a, b)| a.saturating_sub(b) <= 12))
        }
        "seallink-credential/1" => window(p),
        "seallink-origin/1" => {
            if let Some(g) = p.get("guardian_policy") {
                crate::constraints::guardian_integer(g)?
            }
            true
        }
        "seallink-guardian-roster/1" => {
            crate::constraints::guardian_integer(p)?;
            p["prev_revision"]
                .as_u64()
                .is_none_or(|prev| prev.checked_add(1) == p["revision"].as_u64())
        }
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        fail("WIRE_INTEGER")
    }
}
// Only visit protocol-defined members. Opaque maps contain keys selected by
// the application; treating these as signature or quota fields is incorrect.
fn walk<'a>(v: &'a Value, kind: &str, out: &mut Vec<&'a Value>) {
    match v {
        Value::Object(o) => {
            out.push(v);
            for (k, child) in o {
                if matches!(
                    k.as_str(),
                    "where"
                        | "arguments"
                        | "avatars"
                        | "params"
                        | "identity_commitments"
                        | "claim_commitments"
                ) || k == "claims" && kind == "seallink-credential/1"
                {
                    continue;
                }
                walk(child, kind, out)
            }
        }
        Value::Array(a) => {
            for x in a {
                walk(x, kind, out)
            }
        }
        _ => {}
    }
}
fn fido(v: &Value) -> bool {
    ["alg", "auth_alg"]
        .iter()
        .any(|k| matches!(s(&v[*k]), "fido2-es256" | "fido2-eddsa"))
        || ["presence", "min_presence"]
            .iter()
            .any(|k| matches!(s(&v[*k]), "up" | "uv"))
        || v.get("client_data_hex").is_some()
        || v.get("authenticator_data_hex").is_some()
}
fn signatures(v: &Value, p: &Value, objects: &[&Value], i: &Value) -> Check {
    for o in objects {
        if let (Some(m), Some(pks)) = (o["m"].as_u64(), o["pks"].as_array()) {
            // BranchKeySpec / ScriptPolicy multisig checks belong to the script pass.
            if pks.first().is_some_and(|x| s(x).len() == 66) && o.get("alg").is_none() {
                continue;
            }
            if !(1..=pks.len() as u64).contains(&m)
                || pks.len() > 32
                || !pks.windows(2).all(|w| s(&w[0]) < s(&w[1]))
                || !primitives::distinct_policy_points(o["alg"].as_str().unwrap_or("bip340"), pks)
            {
                return fail("WIRE_SIGNATURE");
            }
        }
    }
    let typ = s(&p["type"]);
    let digest = primitives::signing_digest(p);
    let check = |set: &Value, d: &[u8]| -> Check {
        let policy = &set["policy"];
        if matches!(typ, "seallink-auth-challenge/1" | "seallink-auth-upgrade/1") {
            let alg = policy["alg"].as_str().unwrap_or("bip340");
            if policy["m"] != 1
                || Some(alg) != p["auth_alg"].as_str()
                || policy["pks"].as_array().map(Vec::as_slice)
                    != Some(std::slice::from_ref(&p["auth_pubkey"]))
                || alg.starts_with("fido2-") && policy["rp_id"] != p["rp_id"]
            {
                return fail("WIRE_SIGNATURE");
            }
        }
        let mut ctx = json!({"expected_rp_id":policy["rp_id"]});
        // The expected service is independently bound at the domain entrypoint;
        // the wire stage validates signature self-consistency and RP syntax.
        for k in ["allowed_fido2_origins", "allow_localhost_fido2"] {
            if let Some(x) = i.get(k) {
                ctx[k] = x.clone()
            }
        }
        if primitives::check_set(set, d, &ctx) {
            Ok(())
        } else {
            fail("WIRE_SIGNATURE")
        }
    };
    if let Some(set) = v.get("signatures") {
        check(set, &digest)?
    }
    let mut last = 0;
    for a in list(&v["guardian_approvals"]) {
        let slot = a["slot"].as_u64().unwrap_or(0);
        if slot <= last {
            return fail("WIRE_SIGNATURE");
        }
        last = slot;
        let mut msg = digest.to_vec();
        msg.extend_from_slice(&(slot as u32).to_be_bytes());
        msg.extend_from_slice(s(&a["guardian_name"]).as_bytes());
        check(
            &a["signatures"],
            &primitives::tagged("seallink-guardian-approval/1", &msg),
        )?
    }
    Ok(())
}
fn structural_origin(p: &Value) -> Check {
    let nr = &p["name_recovery"];
    let mut seen = BTreeSet::new();
    for seal in [
        p.get("binding_seal"),
        p.get("status_seal"),
        nr.get("recovery_seal"),
        p["guardian_policy"].get("roster_seal"),
    ]
    .into_iter()
    .flatten()
    .chain(
        list(&p["guardian_policy"]["slots"])
            .iter()
            .filter_map(|s| s.get("vacant_utxo")),
    ) {
        if !seen.insert((s(&seal["txid"]), seal["vout"].as_u64())) {
            return fail("ORIGIN_UNVERIFIED");
        }
    }
    if let Some(g) = p.get("guardian_policy") {
        crate::constraints::guardian_struct(g, None)?
    }
    if nr["mode"] == "dual_party_delayed" {
        let a = &nr["disposer_pk"];
        let b = &nr["arbiter_pk"];
        if !crate::constraints::xcoords(a).is_disjoint(&crate::constraints::xcoords(b)) {
            return fail("ORIGIN_UNVERIFIED");
        }
        if !crate::constraints::same_policy(&nr["recovery_seal"]["script_policy"], a, b) {
            return fail("CHAIN_SCRIPT_UNSUPPORTED");
        }
    }
    Ok(())
}
pub(crate) fn capability_semantics(o: &Value) -> Check {
    if let Some(m) = o["where"].as_object() {
        let reg = list(&ACTIONS["actions"])
            .iter()
            .find(|a| a["action"] == o["action"]);
        for (k, pred) in m {
            if !crate::constraints::valid(pred) {
                return fail("WIRE_CONSTRAINT");
            }
            if let Some(a) = reg {
                let ops = &a["allowed_where_predicates"][k];
                if !pred.as_object().is_some_and(|p| {
                    p.keys()
                        .all(|key| list(ops).iter().any(|op| op.as_str() == Some(key)))
                }) {
                    return fail("WIRE_CONSTRAINT");
                }
            }
        }
    }
    for k in ["quotas", "pools"] {
        if !distinct(&o[k], &["kind", "resource", "unit", "window"]) {
            return fail("WIRE_CONSTRAINT");
        }
    }
    Ok(())
}
fn semantics(v: &Value, p: &Value, i: &Value, path: &str) -> Check {
    let typ = s(&p["type"]);
    let mut objects = Vec::new();
    walk(v, typ, &mut objects);
    let enabled = |m: &str| list(&i["enabled_modules"]).iter().any(|x| x == m);
    if !enabled("webauthn-fido2") && objects.iter().any(|o| fido(o)) {
        return fail("ACTION_UNSUPPORTED");
    }
    for object in &objects {
        if object["type"].is_string() {
            integer(object)?;
        }
    }
    validate_with(path, v, Pass::Locators)?;
    if typ == "seallink-card/1"
        && list(&p["transports"])
            .iter()
            .any(|item| !locator::transport_endpoint(s(&item["transport"]), s(&item["address"])))
        || (typ == "seallink-statement/1"
            && p["statement_kind"] == "transport-binding"
            && !locator::transport_endpoint(
                s(&p["subject"]["transport"]),
                s(&p["subject"]["endpoint"]),
            ))
    {
        return fail("WIRE_STRING");
    }
    validate_with(path, v, Pass::Keys)?;
    for o in &objects {
        if o.get("sigs").is_some() && o.get("policy").is_some() {
            let alg = o["policy"]["alg"].as_str().unwrap_or("bip340");
            if !list(&o["sigs"])
                .iter()
                .all(|x| primitives::valid_key(alg, s(&x["pk"])))
            {
                return fail("WIRE_KEY");
            }
        }
    }
    signatures(v, p, &objects, i)?;
    for o in &objects {
        capability_semantics(o)?;
        if o["type"] == "seallink-grant/1" {
            for group in list(&o["delegate"]["groups"]) {
                for range in list(&group["ranges"]) {
                    let count = range["count"].as_u64().ok_or("WIRE_CONSTRAINT")?;
                    if ["first", "stop_first"]
                        .iter()
                        .filter_map(|k| range[k].as_u64())
                        .any(|first| first.checked_add(count).is_none_or(|end| end > 1u64 << 32))
                    {
                        return fail("WIRE_CONSTRAINT");
                    }
                }
            }
        }
    }
    for o in &objects {
        if let (Some(m), Some(pks)) = (o["m"].as_u64(), o["pks"].as_array()) {
            if o.get("alg").is_none() && pks.first().is_some_and(|p| s(p).len() == 66) {
                let coords: BTreeSet<_> = pks.iter().filter_map(|p| s(p).get(2..)).collect();
                if m == 0
                    || m > pks.len() as u64
                    || coords.len() != pks.len()
                    || !pks.windows(2).all(|w| s(&w[0]) < s(&w[1]))
                {
                    return fail("CHAIN_SCRIPT_UNSUPPORTED");
                }
            }
        }
        if matches!(s(&o["kind"]), "key" | "branch" | "multisig" | "single_use")
            && (o.get("pk").is_some()
                || o.get("keys").is_some()
                || o.get("pks").is_some()
                || o.get("issuer").is_some())
        {
            crate::ledger::compile(o)?;
        }
    }
    if typ == "seallink-tier2-name-history/1"
        && [
            &p["cursor_owner_policy"],
            &p["next_cursor"]["owner_policy"],
            &p["next_cursor"]["at_height_snapshot"]["owner_policy"],
            &p["final_owner_policy"],
        ]
        .iter()
        .any(|v| v["kind"] == "branch")
    {
        return fail("CHAIN_SCRIPT_UNSUPPORTED");
    }
    if typ == "seallink-origin/1" {
        structural_origin(p)?
    } else if typ == "seallink-guardian-roster/1" {
        crate::constraints::guardian_struct(p, None)?;
        let mut vouts = BTreeSet::new();
        for v in p.get("next_roster_vout").into_iter().chain(
            list(&p["slots"])
                .iter()
                .filter_map(|s| s.get("new_vacant_vout")),
        ) {
            if !vouts.insert(v.as_u64()) {
                return fail("ORIGIN_UNVERIFIED");
            }
        }
    }
    Ok(())
}
pub fn verify(raw: &[u8], i: &Value) -> Outcome {
    if i["max_bytes"]
        .as_u64()
        .is_some_and(|n| raw.len() as u64 > n)
    {
        return fail("WIRE_SIZE");
    }
    let clause_input = i["allow_untyped"] == true && i.get("object").is_none();
    let v = parse_capped(
        raw,
        if i["expected_type"] == "seallink-tier2-name-history/1" {
            4 * MAX
        } else {
            MAX
        },
        clause_input,
    )?;
    if clause_input {
        if raw.len() > 65536 {
            return fail("WIRE_SIZE");
        }
        schema("schemas/contract.schema.json#/$defs/ClauseObject", &v)?;
        let terms = &v["machine_terms"];
        if !window(terms) {
            return fail("WIRE_INTEGER");
        }
        for cap in list(&terms["capabilities"]) {
            capability_semantics(cap)?;
        }
        return Ok("ADMIT");
    }
    let p = v.get("payload").unwrap_or(&v);
    if !p.is_object() {
        return fail("WIRE_MEMBER");
    }
    let typ = p.get("type").and_then(Value::as_str).ok_or("WIRE_TYPE")?;
    let r = list(&TYPES["types"])
        .iter()
        .find(|r| r["type"] == typ)
        .ok_or("WIRE_TYPE")?;
    if i["expected_type"].as_str().is_some_and(|t| t != typ) {
        return fail("WIRE_TYPE");
    }
    let limit = r["max_bytes"].as_u64().unwrap_or(0);
    if [
        Some(limit),
        i["max_wire_bytes"].as_u64(),
        i["max_bytes_override"].as_u64(),
    ]
    .into_iter()
    .flatten()
    .any(|n| raw.len() as u64 > n)
    {
        return fail("WIRE_SIZE");
    }
    let module = match (
        typ,
        s(&p["statement_kind"]),
        s(&p["target_type"]),
        s(&p["command"]),
    ) {
        ("seallink-journal-entry/1", _, _, _)
            if matches!(s(&p["kind"]), "session-state" | "session-use")
                || p["kind"] == "nonce" && p["body"]["scope"] == "session-open"
                || p["kind"] == "reservation"
                    && list(&p["body"]["reservations"])
                        .iter()
                        .any(|v| v["account"] == "session")
                || p["kind"] == "settlement"
                    && list(&p["body"]["settlements"])
                        .iter()
                        .any(|v| v["account"] == "session") =>
        {
            "bearer-sessions"
        }
        ("seallink-journal-entry/1", _, _, _)
            if p["kind"] == "migration-applied"
                || p["kind"] == "statement-head"
                    && matches!(
                        s(&p["body"]["statement_kind"]),
                        "migration-accept" | "migration-fence"
                    ) =>
        {
            "service-migration"
        }
        ("seallink-cert-entry/1", "migration-accept" | "migration-fence", _, _) => {
            "service-migration"
        }
        ("seallink-statement/1", "migration-accept" | "migration-fence", _, _)
        | ("seallink-assent/1", _, "seallink-migration/1", _)
            if v.get("payload").is_some() =>
        {
            "service-migration"
        }
        ("seallink-receipt/1", _, _, _)
            if v.get("payload").is_some()
                && list(&p["settlements"])
                    .iter()
                    .any(|v| v["account"] == "session") =>
        {
            "bearer-sessions"
        }
        ("seallink-owner-command/1", _, _, "approve-pii-disclosure")
            if v.get("payload").is_some() =>
        {
            "federated-screening"
        }
        _ => s(&r["module"]),
    };
    if module != "core" && !list(&i["enabled_modules"]).iter().any(|m| m == module) {
        return fail("ACTION_UNSUPPORTED");
    }
    let path = s(&r["schema"]);
    schema(path, &v)?;
    validate_members(p)?;
    semantics(&v, p, i, path)?;
    Ok("ADMIT")
}
pub fn run(i: &Value) -> Outcome {
    if let Some(raw) = i["raw_bytes_utf8"].as_str() {
        return verify(raw.as_bytes(), i);
    }
    if let Some(h) = i.get("raw_bytes_hex").or_else(|| i.get("raw_hex")) {
        return verify(&hex::decode(s(h)).map_err(|_| "WIRE_JSON")?, i);
    }
    if let Some(v) = i.get("object") {
        return verify(&primitives::jcs(v), i);
    }
    fail("WIRE_JSON")
}
