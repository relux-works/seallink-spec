//! Chain-anchored identities and scoped authority from SPEC-02 and SPEC-03.
use crate::{ledger, wire, Outcome};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

mod authority;
mod sets;
pub use authority::verify_authority;
pub use sets::{manifest, set};

type R<T> = Result<T, &'static str>;
const HISTORY: &str = "NAME_HISTORY_UNAVAILABLE";
const OWNER: &str = "NAME_OWNER_MISMATCH";
const INVALID: &str = "NAME_VALUE_INVALID";
const SCRIPT: &str = "CHAIN_SCRIPT_UNSUPPORTED";
const UNIMPLEMENTED: &str = "unsupported origin or journal operation";

fn strv(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}
fn arr(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn hash(v: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(v)))
}
fn outpoint(u: &Value) -> Value {
    json!({"txid":u["txid"],"vout":u["vout"]})
}
fn reg_key(reg: &Value) -> String {
    format!("{}:{}", strv(&reg["txid"]), num(&reg["vout"]))
}
fn single(key: &Value) -> Value {
    json!({"m":1,"pks":[key]})
}
fn canonical_pin(v: &Value) -> Option<String> {
    if v.is_string() {
        Some(hash(&single(v)))
    } else {
        v["p"].as_str().map(str::to_owned)
    }
}
fn spk(p: &Value) -> R<Vec<u8>> {
    if p["kind"] == "unknown_unspent_spk" {
        return Err(HISTORY);
    }
    ledger::compile(p).map(|(s, _)| s)
}
fn owner_key_coords(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(s) if s.len() == 66 && (s.starts_with("02") || s.starts_with("03")) => {
            out.insert(s[2..].into());
        }
        Value::Object(o) => {
            for v in o.values() {
                owner_key_coords(v, out);
            }
        }
        Value::Array(xs) => {
            for v in xs {
                owner_key_coords(v, out);
            }
        }
        _ => {}
    }
}
pub(crate) fn disjoint(v: &Value, owner: &Value, policies: &Value, extra: Option<&Value>) -> R<()> {
    let mut groups = BTreeMap::<String, String>::new();
    let mut keys = BTreeSet::new();
    owner_key_coords(owner, &mut keys);
    for k in keys {
        groups.insert(k, "owner".into());
    }
    let mut insert = |k: &Value, role: &str| -> R<()> {
        if let Some(key) = k.as_str() {
            if let Some(prev) = groups.insert(key.to_string(), role.into()) {
                if prev != role {
                    return Err(INVALID);
                }
            }
        }
        Ok(())
    };
    insert(
        v["nostr"]
            .get("names")
            .map(|n| &n["_"])
            .unwrap_or(&v["nostr"]),
        "nostr",
    )?;
    if let Some(key) = extra {
        insert(key, "disclosed")?;
    }
    let mut pins = BTreeMap::new();
    for role in ["grant", "cred", "release", "notary"] {
        let pin = &v["link"][role];
        if pin.is_null() {
            continue;
        }
        let h = canonical_pin(pin).ok_or(INVALID)?;
        if pins.insert(h.clone(), role).is_some() {
            return Err(INVALID);
        }
        insert(pin, role)?;
        if let Some(policy) = policies.get(role) {
            if hash(policy) != h {
                return Err("WIRE_SIGNATURE");
            }
            for key in arr(&policy["pks"]) {
                insert(key, role)?;
            }
        }
    }
    for (key, group) in groups {
        if let Some(role) = pins.get(&hash(&single(&json!(key)))) {
            if *role != group {
                return Err(INVALID);
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub(crate) raw: Value,
    pub(crate) value: Value,
    pub(crate) spk: Vec<u8>,
    pub(crate) authored: bool,
    pub(crate) frame: Option<Value>,
}
#[derive(Clone, Debug)]
pub struct Resolved {
    pub name: String,
    pub registration: Value,
    pub update: Value,
    pub value: Value,
    pub origin: Option<String>,
    lineage: Value,
    history: Vec<Entry>,
    at: Option<u64>,
}

pub(crate) fn name_value(s: &str) -> R<Value> {
    if s.len() > 520 {
        return Err(INVALID);
    }
    let v = wire::parse_name_value(s.as_bytes()).map_err(|e| {
        if e == "WIRE_DUPLICATE" {
            e
        } else {
            INVALID
        }
    })?;
    static ALIASES: std::sync::LazyLock<BTreeSet<String>> = std::sync::LazyLock::new(|| {
        let schema: Value =
            serde_json::from_str(include_str!("../../../schemas/name-value.schema.json"))
                .expect("bundled name-value schema");
        arr(&schema["propertyNames"]["not"]["enum"])
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    });
    if v.as_object()
        .ok_or(INVALID)?
        .keys()
        .any(|k| ALIASES.contains(k))
    {
        return Err("WIRE_DUPLICATE");
    }
    if !crate::schema::valid_schema("name-value.schema.json", &v) {
        return Err(INVALID);
    }
    Ok(v)
}

fn update_frame(u: &Value, first: u64) -> R<Option<Value>> {
    let frame = ledger::frame_in(u)?;
    if let Some(f) = &frame {
        if f["action"] == "0x0b" && !(first..=num(&u["confirmed_height"])).contains(&num(&f["h_c"]))
        {
            return Err("CHAIN_FRAME_INVALID");
        }
    }
    Ok(frame)
}
pub(crate) fn parse_update(
    name: &str,
    u: &Value,
    prev: Option<&Entry>,
    first: u64,
    historical: bool,
) -> R<Entry> {
    let policy = spk(&u["owner_policy"])?;
    let err = if historical { HISTORY } else { SCRIPT };
    let bytes = wire::unhex(strv(&u["output_script_hex"])).ok_or(err)?;
    let parsed = ledger::parse_name(&bytes).map_err(|_| err)?;
    if parsed["name"] != name
        || parsed["op"] != u["op"]
        || parsed["trailing_script_pubkey"] != wire::hex(&policy)
    {
        return Err(err);
    }
    let v = name_value(parsed["value"].as_str().ok_or(INVALID)?)?;
    disjoint(&v, &u["owner_policy"], &Value::Null, None)?;
    let authored = if let Some(previous) = prev {
        let input = &u["prev_input"];
        if u["op"] != "NAME_UPDATE" || outpoint(input) != outpoint(&previous.raw) {
            return Err(HISTORY);
        }
        let witness = spk(&input["witness_policy"])?;
        let flags = arr(&input["sighash_bytes"]);
        !flags.is_empty()
            && flags.iter().all(|x| x == 1)
            && witness == previous.spk
            && previous.spk == policy
    } else {
        if u["op"] != "NAME_FIRSTUPDATE" {
            return Err(HISTORY);
        }
        u["firstupdate_self_funded"] == true
    };
    let frame = if authored {
        update_frame(u, first)?
    } else {
        None
    };
    Ok(Entry {
        raw: u.clone(),
        value: v,
        spk: policy,
        authored,
        frame,
    })
}
pub(crate) fn lineage<'a>(
    chain: &'a Value,
    name: &str,
    registration: &Value,
    at: Option<u64>,
) -> R<&'a Value> {
    let live = &chain["names"][name];
    if !live.is_null() && (registration.is_null() || &live["registration"] == registration) {
        return Ok(live);
    }
    if at.is_some() && !registration.is_null() {
        if let Some(r) = arr(&chain["name_registrations"][name])
            .iter()
            .find(|r| &r["registration"] == registration)
        {
            return Ok(r);
        }
    }
    if live["history_truncated"] == true && arr(&live["updates"]).is_empty() {
        return Err(HISTORY);
    }
    if arr(&chain["name_registrations"][name])
        .iter()
        .any(|r| r["history_truncated"] == true && arr(&r["updates"]).is_empty())
    {
        return Err(HISTORY);
    }
    Err(if live.is_null() {
        "NAME_NOT_FOUND"
    } else {
        OWNER
    })
}

pub fn resolve(
    i: &Value,
    name: &str,
    registration: &Value,
    owner: &Value,
    at: Option<u64>,
) -> R<Resolved> {
    let chain = &i["chain"];
    ledger::confirmed_blocks(chain)?;
    let line = lineage(chain, name, registration, at)?;
    let us = arr(&line["updates"]);
    let tip = num(&chain["tip_height"]);
    let target = at.unwrap_or(tip);
    if line["history_truncated"] == true
        || line["first_error_height"]
            .as_u64()
            .is_some_and(|h| target >= h)
    {
        return Err(HISTORY);
    }
    if us.len() as u64 > i["max_history_steps"].as_u64().unwrap_or(4096)
        || us.is_empty()
        || outpoint(&us[0]) != line["registration"]
    {
        return Err(HISTORY);
    }
    let n = us
        .iter()
        .take_while(|u| u["confirmed_height"].as_u64().is_some_and(|h| h <= target))
        .count();
    if n == 0 {
        return Err(HISTORY);
    }
    let first = num(&us[0]["confirmed_height"]);
    let mut history: Vec<Entry> = Vec::new();
    let mut origin = None;
    let mut voluntary_rebind = false;
    for (idx, u) in us[..n].iter().enumerate() {
        let h = u["confirmed_height"].as_u64().ok_or(HISTORY)?;
        if h > tip
            || chain["blocks"]
                .get(strv(&u["block_hash"]))
                .and_then(Value::as_u64)
                != Some(h)
        {
            return Err("CHAIN_UNHEALTHY");
        }
        if history
            .last()
            .is_some_and(|p| h < num(&p.raw["confirmed_height"]))
        {
            return Err(HISTORY);
        }
        let e = parse_update(name, u, history.last(), first, idx + 1 < n)?;
        if e.authored {
            if let Some(oid) = e.value["link"]["origin"].as_str() {
                if origin.as_deref().is_some_and(|id| id != oid) {
                    return Err("ORIGIN_UNVERIFIED");
                }
                origin = Some(oid.into());
            }
            if let Some(f) = &e.frame {
                if f["action"] == "0x13" {
                    voluntary_rebind = true;
                }
                if f["critical_scope"] == "forward_only" {
                    return Err("ORIGIN_STATUS_INCOMPLETE");
                }
            }
        }
        history.push(e);
    }
    let e = history.last().ok_or(HISTORY)?;
    let expiry = if chain["network"] == "regtest" {
        30
    } else {
        36000
    };
    if target.saturating_sub(num(&e.raw["confirmed_height"])) >= expiry {
        return Err("NAME_EXPIRED");
    }
    if !owner.is_null() && spk(owner)? != e.spk {
        return Err(OWNER);
    }
    if i["require_writer"] != false && !e.authored {
        return Err("NAME_WRITER_UNVERIFIED");
    }
    let resolved = Resolved {
        name: name.into(),
        registration: line["registration"].clone(),
        update: e.raw.clone(),
        value: e.value.clone(),
        origin,
        lineage: line.clone(),
        history,
        at,
    };
    if voluntary_rebind {
        if resolved.origin.is_none()
            || (i["origin_bundle"].is_null() && i["origin_bundles_by_oid"].is_null())
        {
            return Err("ORIGIN_STATUS_INCOMPLETE");
        }
        gate(i, &resolved, false)?;
    }
    Ok(resolved)
}

pub fn role(i: &Value, res: &Resolved, role: &str, presented: &Value) -> R<Value> {
    let pin = &res.value["link"][role];
    let expected = canonical_pin(pin).ok_or("NAME_ROLE_CHANGED")?;
    let policy = if presented.is_null() && pin.is_string() {
        single(pin)
    } else {
        presented.clone()
    };
    if hash(&policy) != expected {
        return Err("WIRE_SIGNATURE");
    }
    disjoint(
        &res.value,
        &res.update["owner_policy"],
        &json!({role: &policy}),
        None,
    )?;
    if let Some(recent) = i["recent_block_height"].as_u64() {
        let start = res
            .history
            .iter()
            .rposition(|e| num(&e.raw["confirmed_height"]) <= recent)
            .ok_or(HISTORY)?;
        for e in &res.history[start..] {
            if e.spk != spk(&res.update["owner_policy"])? {
                return Err(OWNER);
            }
            if !e.authored {
                return Err("NAME_WRITER_UNVERIFIED");
            }
            if canonical_pin(&e.value["link"][role]).as_ref() != Some(&expected) {
                return Err("NAME_ROLE_CHANGED");
            }
        }
    }
    if res.at.is_none() {
        let mut prev = res.history.last().ok_or(HISTORY)?.clone();
        for m in arr(&res.lineage["mempool_updates"]) {
            if m["unparseable"] == true {
                return Err(HISTORY);
            }
            let next = parse_update(
                &res.name,
                m,
                Some(&prev),
                num(&res.history[0].raw["confirmed_height"]),
                false,
            )?;
            if next.spk != prev.spk {
                return Err(OWNER);
            }
            if next.authored && canonical_pin(&next.value["link"][role]).as_ref() != Some(&expected)
            {
                return Err("NAME_ROLE_CHANGED");
            }
            prev = next;
        }
    }
    Ok(policy)
}

pub fn issuer(i: &Value, pin: &Value, env: &Value, r: &str, h: u64) -> R<()> {
    let name = strv(&pin["name"]);
    let res = resolve(i, name, &pin["registration"], &pin["owner_policy"], Some(h))?;
    let policy = if pin["role_policy"].is_null() {
        &env["signatures"]["policy"]
    } else {
        &pin["role_policy"]
    };
    let expected = role(i, &res, r, policy)?;
    if env["signatures"]["policy"] != expected {
        return Err("WIRE_SIGNATURE");
    }
    wire::verify_envelope(env, None, &[], None)?;
    compromise(i, &res, r, &expected, h)
}

pub fn compromise(i: &Value, res: &Resolved, r: &str, expected: &Value, h: u64) -> R<()> {
    let name = &res.name;
    let journal = &i["journal"];
    if !journal.is_null() {
        let chain = &i["chain"];
        let state = crate::grants::Journal::from_seed(
            journal,
            strv(&chain["network"]),
            strv(&chain["genesis"]),
        )?
        .state;
        let closed = state["closures"]
            .as_object()
            .into_iter()
            .flat_map(|o| o.values())
            .any(|c| {
                let s = &c["subject"];
                c["cause"] == "CRED_ISSUER_CLOSED"
                    && s["name"] == res.name
                    && s["registration"] == res.registration
                    && s["role"] == r
                    && s["policy_sha256"] == hash(expected)
                    && s["cutoff_height"]
                        .as_u64()
                        .is_some_and(|cutoff| h >= cutoff)
            });
        if closed {
            return Err("CRED_ISSUER_CLOSED");
        }
    }
    // Compromise is retroactive across the *same* registration, including after expiry.
    let first = num(&res.history[0].raw["confirmed_height"]);
    let mut prev = None;
    for u in arr(&res.lineage["updates"]) {
        if i["chain"]["blocks"]
            .get(strv(&u["block_hash"]))
            .and_then(Value::as_u64)
            != u["confirmed_height"].as_u64()
        {
            return Err("CHAIN_UNHEALTHY");
        }
        let e = parse_update(name.as_str(), u, prev.as_ref(), first, true)?;
        if i["require_custody_chain"] == true && prev.is_some() && !e.authored {
            return Err("NAME_WRITER_UNVERIFIED");
        }
        if let Some(f) = &e.frame {
            if f["action"] == "0x0b" && h >= num(&f["h_c"]) {
                let b = json!({"type":"seallink-credential-break/1","genesis":i["chain"]["genesis"],"issuer":{"name":name,"registration":res.registration},"role":r,"compromised_policy":expected,"name_input":outpoint(&u["prev_input"]),"h_c":f["h_c"]});
                if f["commitment"]
                    == wire::hex(&wire::tagged("seallink-credential-break/1", &wire::jcs(&b)))
                {
                    return Err("CRED_ISSUER_CLOSED");
                }
            }
        }
        prev = Some(e);
    }
    Ok(())
}

fn gate(i: &Value, r: &Resolved, forbid: bool) -> R<()> {
    if r.origin.is_none() {
        return Ok(());
    }
    let pin = json!({"name":r.name,"registration":r.registration,"owner_policy":r.update["owner_policy"]});
    thread_local! {static RESOLVING: std::cell::RefCell<BTreeSet<(String,String,Option<u64>)>>=const {std::cell::RefCell::new(BTreeSet::new())};}
    let token = (r.name.clone(), r.origin.clone().unwrap_or_default(), r.at);
    if !RESOLVING.with(|stack| stack.borrow_mut().insert(token.clone())) {
        return Err("ORIGIN_UNVERIFIED");
    }
    let result =
        crate::origin::actor(i, &pin, r.origin.as_deref(), r.at, forbid).map_err(|o| match o {
            Outcome::Refuse(c) => crate::identity::authority::static_code(&c),
            _ => UNIMPLEMENTED,
        });
    RESOLVING.with(|stack| stack.borrow_mut().remove(&token));
    result
}

fn require_outcome(actual: Option<Outcome>, want: &Outcome) -> R<()> {
    match actual {
        Some(actual) if &actual == want => Ok(()),
        Some(Outcome::Refuse(code)) => Err(authority::static_code(&code)),
        _ => Err(UNIMPLEMENTED),
    }
}

fn historical_rereg(i: &Value) -> R<()> {
    ledger::observe(i)?;
    let name = strv(&i["name"]);
    let new = resolve(
        i,
        name,
        &i["new_registration"],
        &i["new_owner_policy"],
        None,
    );
    let old = resolve(
        i,
        name,
        &i["old_registration"],
        &i["old_owner_policy"],
        None,
    );
    let verify = |credential: &str, txid: &str| {
        let mut inputs = i.clone();
        inputs["credential"] = i[credential].clone();
        inputs["anchor_txid"] = i[txid].clone();
        crate::artifacts::run("credential", &inputs)
    };
    let valid = verify("old_credential", "old_anchor_txid");
    let expired = verify("post_expiry_credential", "post_expiry_anchor_txid");
    new?;
    if old.err() != Some(OWNER) {
        return Err(UNIMPLEMENTED);
    }
    require_outcome(valid, &Outcome::Admit)?;
    require_outcome(expired, &Outcome::Refuse("NAME_EXPIRED".into()))
}

fn execute(name: &str, i: &Value) -> Option<R<()>> {
    Some(match name {
        "historical_rereg" => historical_rereg(i),
        "init_verifier" => (|| {
            for pin in arr(&i["trusted_origin_issuer_pins"]) {
                if !crate::schema::valid_def("common.schema.json", "NamePin", pin)
                    || spk(&pin["owner_policy"]).is_err()
                {
                    return Err("ORIGIN_UNVERIFIED");
                }
            }
            if let Some(p) = i.get("binding_profile") {
                let expiry = num(&p["name_expiry_blocks"]);
                let delay = num(&p["voluntary_rebind_max_delay_blocks"]);
                if expiry == 0
                    || delay == 0
                    || num(&p["recency_window_blocks"]) == 0
                    || delay > expiry.saturating_sub(1000)
                {
                    return Err("ORIGIN_UNVERIFIED");
                }
            }
            Ok(())
        })(),
        "name_resolve" => (|| {
            let r = resolve(
                i,
                strv(&i["name"]),
                &i["expected_registration"],
                &i["expected_owner_policy"],
                i["at_height"].as_u64(),
            )?;
            if let Some(role_name) = i["check_role"].as_str() {
                role(i, &r, role_name, &i["presented_role_policy"])?;
            }
            if i["check_manifest"] == true {
                manifest(i, &r, &Value::Null, &mut i["journal"].clone())?;
            }
            Ok(())
        })(),
        "issuer_role" => (|| {
            issuer(
                i,
                &i["issuer_pin"],
                &i["envelope"],
                strv(&i["role"]),
                num(&i["anchor_height"]),
            )?;
            let p = &i["issuer_pin"];
            let r = resolve(
                i,
                strv(&p["name"]),
                &p["registration"],
                &p["owner_policy"],
                Some(num(&i["anchor_height"])),
            )?;
            gate(i, &r, false)
        })(),
        "set_entry" | "cert_entry_proof" | "member_entry_proof" => sets::entrypoint(name, i),
        "auth_challenge" | "auth_upgrade" | "owner_command" | "statement" => {
            authority::entrypoint(name, i)
        }
        _ => return None,
    })
}
pub fn run(name: &str, i: &Value) -> Option<Outcome> {
    execute(name, i).map(|r| match r {
        Ok(()) => Outcome::Admit,
        Err(UNIMPLEMENTED) => Outcome::Unsupported(UNIMPLEMENTED.into()),
        Err(e) => Outcome::Refuse(e.into()),
    })
}
