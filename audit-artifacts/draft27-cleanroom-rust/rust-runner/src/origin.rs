use crate::{ledger, primitives as crypto, wire, Outcome};
use serde_json::{json, Value};
use std::collections::HashSet;

const HISTORY: &str = "NAME_HISTORY_UNAVAILABLE";
const INVALID: &str = "NAME_VALUE_INVALID";
const SCRIPT: &str = "CHAIN_SCRIPT_UNSUPPORTED";
const ORIGIN: &str = "ORIGIN_UNVERIFIED";
const MAIN: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
const MAX_UINT: u64 = 9_007_199_254_740_991;

fn unknown<T>(reason: &str) -> Result<T, String> {
    Err(format!("UNIMPLEMENTED: {reason}"))
}
fn arr(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn outpoint(u: &Value) -> Value {
    json!({"txid":u["txid"], "vout":u["vout"]})
}
fn schema(path: &str, v: &Value) -> bool {
    wire::schema(path, v).is_ok()
}
fn canonical_owner(p: &Value) -> Result<Vec<u8>, String> {
    if p["kind"] == "unknown_unspent_spk" {
        return Err(HISTORY.into());
    }
    if !schema("schemas/common.schema.json#/$defs/OwnerScriptPolicy", p) {
        return Err(SCRIPT.into());
    }
    Ok(ledger::compile(p)?.0)
}

fn trusted_pin(pin: &Value) -> bool {
    let Some(mut obj) = pin.as_object().cloned() else {
        return false;
    };
    if obj
        .remove("valid_from_height")
        .is_some_and(|h| !schema("schemas/common.schema.json#/$defs/Uint53", &h))
    {
        return false;
    }
    schema(
        "schemas/common.schema.json#/$defs/ActorRegistrationPin",
        &Value::Object(obj),
    )
}
fn constructor(i: &Value) -> Outcome {
    let net = i["pinned_network"].as_str().unwrap_or("main");
    let genesis = i["pinned_genesis"].as_str().unwrap_or(MAIN);
    if !schema("schemas/common.schema.json#/$defs/Hex64", &json!(genesis))
        || (net == "main" && genesis != MAIN)
    {
        return Err("CHAIN_MISMATCH".into());
    }
    if i.get("allowed_fido2_origins")
        .is_some_and(|list| !crypto::native_origins(list))
    {
        return Err(ORIGIN.into());
    }
    if let Some(mods) = i.get("enabled_modules") {
        let allowed = [
            "core",
            "bearer-sessions",
            "service-migration",
            "federated-screening",
            "artifact-notarization",
            "webauthn-fido2",
        ];
        let list = mods.as_array().ok_or(ORIGIN)?;
        if !list.contains(&json!("core"))
            || list
                .iter()
                .any(|m| !m.as_str().is_some_and(|s| allowed.contains(&s)))
        {
            return Err(ORIGIN.into());
        }
    }
    if let Some(pins) = i.get("trusted_origin_issuer_pins") {
        for pin in pins.as_array().ok_or(ORIGIN)? {
            if !trusted_pin(pin) {
                return Err(ORIGIN.into());
            }
        }
    }
    if let Some(bp) = i.get("binding_profile") {
        let n = bp["network"].as_str().ok_or(ORIGIN)?;
        let reg = bp["is_regtest"].as_bool().ok_or(ORIGIN)?;
        let uint = |k: &str| {
            bp[k]
                .as_u64()
                .filter(|n| *n > 0 && *n <= MAX_UINT)
                .ok_or(ORIGIN)
        };
        let expiry = uint("name_expiry_blocks")?;
        let delay = uint("voluntary_rebind_max_delay_blocks")?;
        let recency = uint("recency_window_blocks")?;
        if n != net || (!reg && delay > expiry.saturating_sub(1000)) {
            return Err(ORIGIN.into());
        }
        if matches!(n, "main" | "regtest") {
            // SPEC-02 §2.1 fixes these profile constants for both registered Namecoin networks.
            if reg != (n == "regtest")
                || expiry != if reg { 30 } else { 36000 }
                || delay != 35000
                || recency != 432
                || bp
                    .get("max_name_history_entries")
                    .is_some_and(|v| v != 16384)
                || bp
                    .get("block_time_lag_slack_seconds")
                    .is_some_and(|v| v != 7200)
                || bp
                    .get("supports_namecoin_tier2_spv")
                    .is_some_and(|v| v != true)
            {
                return Err(ORIGIN.into());
            }
        } else {
            // Non-Namecoin local profiles keep their own bounded constants and
            // must use a qualified network name. No main/regtest defaults are
            // inferred from a substring of that name.
            if !schema("schemas/common.schema.json#/$defs/Network", &json!(n))
                || bp.as_object().is_none_or(|m| {
                    m.keys().any(|k| {
                        !matches!(
                            k.as_str(),
                            "network"
                                | "is_regtest"
                                | "name_expiry_blocks"
                                | "recency_window_blocks"
                                | "voluntary_rebind_max_delay_blocks"
                                | "block_time_lag_slack_seconds"
                                | "max_name_history_entries"
                                | "supports_namecoin_tier2_spv"
                        )
                    })
                })
                || bp
                    .get("block_time_lag_slack_seconds")
                    .is_some_and(|v| v.as_u64().is_none_or(|n| n > MAX_UINT))
                || bp
                    .get("max_name_history_entries")
                    .is_some_and(|v| v.as_u64().is_none_or(|n| n == 0 || n > MAX_UINT))
                || bp
                    .get("supports_namecoin_tier2_spv")
                    .is_some_and(|v| !v.is_boolean())
            {
                return Err(ORIGIN.into());
            }
        }
    } else if !matches!(net, "main" | "regtest") {
        return Err("CHAIN_MISMATCH".into());
    }
    Ok("ADMIT")
}

pub struct Resolved {
    pub segment_start: Option<u64>,
    pub stopped_at_h_seg: Option<u64>,
    pub origin_capacity: Option<&'static str>,
    pub anchoring_txid: Value,
    pub registration: Value,
    pub owner_policy: Value,
    pub value: Value,
    pub height: u64,
    pub manifest: Option<Value>,
}

pub(crate) fn keys<'a>(v: &'a Value, result: &mut Vec<&'a str>) {
    match v {
        Value::String(s) if s.len() == 66 => result.push(&s[2..]),
        Value::Object(obj) => {
            for value in obj.values() {
                keys(value, result)
            }
        }
        Value::Array(objects) => {
            for value in objects {
                keys(value, result)
            }
        }
        _ => {}
    }
}
fn policy_hash(pin: &Value) -> Option<String> {
    if let Some(k) = pin.as_str() {
        Some(crypto::object_id(&json!({"m":1,"pks":[k]})))
    } else {
        pin["p"].as_str().map(str::to_owned)
    }
}
pub(crate) fn nostr_keys(value: &Value) -> HashSet<&str> {
    let nostr = &value["nostr"];
    nostr
        .as_str()
        .into_iter()
        .chain(
            nostr["names"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .filter_map(Value::as_str),
        )
        .chain(
            nostr["relays"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.keys())
                .map(String::as_str),
        )
        .collect()
}
pub(crate) fn check_nostr_keys(value: &Value) -> bool {
    nostr_keys(value)
        .into_iter()
        .all(|k| crypto::valid_key("bip340", k))
}

// Compare only the normatively enumerated subsets: all for at most eight
// keys, pairs and all-but-one for 9..15, and the full set at every size.
fn collides_with_role(keys: &[&str], hashes: &HashSet<&str>) -> bool {
    if hashes.is_empty() {
        return false;
    }
    let any_threshold = |subset: &[&str]| {
        (1..=subset.len())
            .any(|m| hashes.contains(crypto::object_id(&json!({"m":m,"pks":subset})).as_str()))
    };
    if any_threshold(keys) {
        return true;
    }
    match keys.len() {
        3..=8 => (1..(1u32 << keys.len()) - 1)
            .filter(|mask| mask.count_ones() >= 2)
            .any(|mask| {
                let subset: Vec<_> = keys
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, k)| *k)
                    .collect();
                any_threshold(&subset)
            }),
        9..=15 => (0..keys.len()).any(|i| {
            let subset: Vec<_> = keys
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, k)| *k)
                .collect();
            any_threshold(&subset) || keys[i + 1..].iter().any(|k| any_threshold(&[keys[i], k]))
        }),
        _ => false,
    }
}

pub(crate) fn check_disjoint(
    value: &Value,
    owner: &Value,
    manifest: &Value,
    expanded: Option<(&str, &Value)>,
) -> Result<(), String> {
    let mut owner_keys = Vec::new();
    keys(owner, &mut owner_keys);
    owner_keys.sort_unstable();
    owner_keys.dedup();
    let mut known = owner_keys.clone();
    let mut pins = Vec::new();
    let mut groups = vec![(None, owner_keys)];
    if let Some(branches) = owner["keys"].as_object() {
        for branch in branches.values().filter(|b| b["pks"].is_array()) {
            let mut subclause = Vec::new();
            keys(branch, &mut subclause);
            subclause.sort_unstable();
            groups.push((None, subclause));
        }
    }
    let mut hashes = HashSet::new();
    for role in ["grant", "cred", "notary", "release"] {
        let Some(pin) = value["link"].get(role) else {
            continue;
        };
        let hash = policy_hash(pin).ok_or(INVALID)?;
        if !hashes.insert(hash.clone()) {
            return Err(INVALID.into());
        }
        let policy = expanded
            .filter(|(r, _)| *r == role)
            .map(|(_, p)| p)
            .or_else(|| manifest["role_policies"].get(role));
        if let Some(policy) = policy {
            if crypto::object_id(policy) != hash {
                return Err("WIRE_SIGNATURE".into());
            }
            let mut group: Vec<_> = arr(&policy["pks"])
                .iter()
                .filter_map(Value::as_str)
                .collect();
            known.extend(group.iter().copied());
            group.sort_unstable();
            groups.push((Some(role), group));
        } else if let Some(k) = pin.as_str() {
            known.push(k);
        }
        if pin.is_object() {
            pins.push((role, hash));
        }
    }
    known.extend(nostr_keys(value));
    known.extend(manifest["service"]["receipt_key"].as_str());
    let mut seen = HashSet::new();
    if known
        .iter()
        .any(|k| !seen.insert(*k) || !crypto::valid_key("bip340", k))
    {
        return Err(INVALID.into());
    }
    for (role, hash) in &pins {
        let own = groups
            .iter()
            .find(|(r, _)| *r == Some(*role))
            .map(|(_, g)| g);
        for k in &known {
            if own.is_some_and(|g| g.contains(k)) {
                continue;
            }
            if crypto::object_id(&json!({"m":1,"pks":[k]})) == *hash {
                return Err(INVALID.into());
            }
        }
    }
    for (role, group) in groups {
        let other_hashes = pins
            .iter()
            .filter(|(r, _)| Some(*r) != role)
            .map(|(_, h)| h.as_str())
            .collect();
        if collides_with_role(&group, &other_hashes) {
            return Err(INVALID.into());
        }
    }
    Ok(())
}
pub(crate) fn value_from(parsed: &Value, policy: &Value, target: bool) -> Result<Value, String> {
    let raw = parsed["value"].as_str().ok_or(INVALID)?.as_bytes();
    if raw.len() > 520 {
        return Err(INVALID.into());
    }
    let value = if raw.is_empty() {
        json!({})
    } else {
        wire::parse_jcs(raw).map_err(|e| {
            if e == "WIRE_DUPLICATE" {
                e
            } else {
                INVALID.into()
            }
        })?
    };
    if !target {
        return Ok(value);
    }
    static RAW_SCHEMA: &str = include_str!("../contract/schemas/name-value.schema.json");
    static ALIASES: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
        serde_json::from_str::<Value>(RAW_SCHEMA).unwrap()["propertyNames"]["not"]["enum"].clone()
    });
    if value
        .as_object()
        .is_some_and(|o| o.keys().any(|k| arr(&ALIASES).contains(&json!(k))))
    {
        return Err("WIRE_DUPLICATE".into());
    }
    if !schema("schemas/name-value.schema.json", &value) || !check_nostr_keys(&value) {
        return Err(INVALID.into());
    }
    for urls in value["nostr"]["relays"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
    {
        if arr(urls).iter().any(|u| {
            !u.as_str()
                .is_some_and(|uri| wire::locator(uri, Some("wss")))
        }) {
            return Err(INVALID.into());
        }
    }
    check_disjoint(&value, policy, &Value::Null, None)?;
    Ok(value)
}
fn lineage<'a>(chain: &'a Value, name: &str, reg: &Value) -> Result<&'a Value, String> {
    let live = chain["names"].get(name);
    if live.is_some_and(|l| l["history_truncated"] == true && arr(&l["updates"]).is_empty()) {
        return Err(HISTORY.into());
    }
    if live.is_none()
        && arr(&chain["name_registrations"][name])
            .iter()
            .any(|l| l["history_truncated"] == true && arr(&l["updates"]).is_empty())
    {
        return Err(HISTORY.into());
    }
    if reg.is_null() {
        return live.ok_or_else(|| "NAME_NOT_FOUND".into());
    }
    if let Some(match_reg) = live.filter(|l| l["registration"] == *reg) {
        return Ok(match_reg);
    }
    arr(&chain["name_registrations"][name])
        .iter()
        .find(|l| l["registration"] == *reg)
        .ok_or_else(|| {
            if live.is_none() && chain["name_registrations"].get(name).is_none() {
                "NAME_NOT_FOUND".into()
            } else {
                "NAME_OWNER_MISMATCH".into()
            }
        })
}
fn is_signed(u: &Value, prev: &Value) -> Result<bool, String> {
    let input = &u["prev_input"];
    if input["witness_policy"]["kind"] == "unknown_unspent_spk"
        || prev["owner_policy"]["kind"] == "unknown_unspent_spk"
    {
        return Err(HISTORY.into());
    }
    if prev["owner_policy"]["kind"] == "unsupported_script" {
        return Ok(false);
    }
    let sigs = arr(&input["sighash_bytes"]);
    Ok(input["txid"] == prev["txid"]
        && input["vout"] == prev["vout"]
        && input["witness_policy"] == prev["owner_policy"]
        && !sigs.is_empty()
        && sigs.iter().all(|v| v == 1))
}

fn history_frames(u: &Value, reg_height: u64) -> Result<Vec<Value>, String> {
    let mut frames = Vec::new();
    let mut scan = |script: &Value, sats: &Value| -> Result<(), String> {
        let bytes = hex::decode(script.as_str().ok_or("CHAIN_FRAME_INVALID")?)
            .map_err(|_| "CHAIN_FRAME_INVALID")?;
        if !ledger::slnk(&bytes) {
            return Ok(());
        }
        let frame = ledger::decode_frame(&bytes)?;
        if frame.is_null() {
            return Ok(());
        }
        if sats != 0 || !frames.is_empty() {
            return Err("CHAIN_FRAME_INVALID".into());
        }
        if frame["action"] == "0x0b"
            && frame["h_c"]
                .as_u64()
                .is_none_or(|h| h < reg_height || h > u["confirmed_height"].as_u64().unwrap_or(0))
        {
            return Err("CHAIN_FRAME_INVALID".into());
        }
        frames.push(frame);
        Ok(())
    };
    if let Some(records) = u.get("opreturns") {
        for r in records.as_array().ok_or("CHAIN_FRAME_INVALID")? {
            scan(&r["script_pubkey_hex"], &r["value_sat"])?;
        }
    } else if let Some(raw) = u.get("opreturn_hex") {
        scan(raw, &json!(0))?;
    }
    Ok(frames)
}
/// An authenticated on-chain break and the custody segment in which it was issued.
pub struct CompromiseBreak {
    pub update: Value,
    pub frame: Value,
    pub segment_start: Option<u64>,
}

struct Update<'a> {
    u: &'a Value,
    h: u64,
    authored: bool,
    signed: bool,
    value: Value,
    frames: Vec<Value>,
}

/// A ChainView may project only selected transactions. When both the name
/// history and an indexed input list exist, the two records identify one spend.
pub fn missing_name_input(chain: &Value, update: &Value) -> bool {
    let Some(prev) = update.get("prev_input") else {
        return update["op"] == "NAME_UPDATE";
    };
    let Some(id) = update["txid"].as_str() else {
        return false;
    };
    chain["txs"][id]["inputs"].as_array().is_some_and(|inputs| {
        !inputs
            .iter()
            .any(|inp| inp["prev_txid"] == prev["txid"] && inp["prev_vout"] == prev["vout"])
    })
}

fn read_update<'a>(
    u: &'a Value,
    name: &str,
    prev: Option<&Value>,
    target: bool,
    requirement: bool,
    reg_height: u64,
) -> Result<Update<'a>, String> {
    let policy = &u["owner_policy"];
    let h = u["confirmed_height"].as_u64().unwrap_or(u64::MAX);
    let script_error = if target { SCRIPT } else { HISTORY };
    let bytes = hex::decode(u["output_script_hex"].as_str().ok_or(script_error)?)
        .map_err(|_| script_error)?;
    let parsed = ledger::name_prefix_raw(&bytes).map_err(|_| script_error)?;
    if parsed["name"] != name || parsed["op"] != u["op"] {
        return Err(script_error.into());
    }
    let tail = parsed["trailing_script_pubkey"]
        .as_str()
        .ok_or(script_error)?;
    let concrete = match policy["kind"].as_str() {
        Some("unsupported_script") => {
            if target {
                return Err(SCRIPT.into());
            }
            if policy.get("spk_hex").is_some_and(|p| p != tail) {
                return Err(script_error.into());
            }
            false
        }
        Some("unknown_unspent_spk") => {
            if policy["spk_hex"] != tail
                || !(tail.starts_with("0014") && tail.len() == 44
                    || tail.starts_with("0020") && tail.len() == 68)
            {
                return Err(HISTORY.into());
            }
            // An unspent policy cannot authorize a same-script write. A
            // provable transfer is inert and needs no unspent key preimage.
            let previous = prev
                .and_then(|p| p["output_script_hex"].as_str())
                .and_then(|s| hex::decode(s).ok())
                .and_then(|s| ledger::name_prefix_raw(&s).ok());
            let sponsored_firstupdate = prev.is_none()
                && u["op"] == "NAME_FIRSTUPDATE"
                && u["firstupdate_self_funded"] != true;
            if !sponsored_firstupdate
                && !previous.is_some_and(|p| p["trailing_script_pubkey"] != tail)
            {
                return Err(HISTORY.into());
            }
            false
        }
        _ => {
            if hex::encode(canonical_owner(policy)?) != tail {
                return Err(script_error.into());
            }
            true
        }
    };
    let signed = if let Some(p) = prev {
        is_signed(u, p)?
    } else {
        u["firstupdate_self_funded"] == true && concrete
    };
    let authored = concrete && signed && prev.is_none_or(|p| p["owner_policy"] == *policy);
    if requirement && prev.is_some_and(|p| outpoint(p) != outpoint(&u["prev_input"])) {
        return Err(HISTORY.into());
    }
    let value = if authored {
        if parsed["minimal_pushes"] != true {
            return Err(SCRIPT.into());
        }
        value_from(&parsed, policy, target)?
    } else {
        json!({})
    };
    let frames = if authored {
        history_frames(u, reg_height)?
    } else {
        Vec::new()
    };
    Ok(Update {
        u,
        h,
        signed,
        authored,
        value,
        frames,
    })
}

/// Select the supplied evidence for one of the actors in a multi-party call.
/// Discovery does not authenticate a transition: origin_for verifies that separately.
pub(crate) fn scope_bundle(i: &Value, name: &Value, registration: &Value) -> Value {
    let c = &i["chain"];
    let mut scoped = i.clone();
    let mut bundles = Vec::new();
    if let Some(b) = i.get("origin_bundle").filter(|v| v.is_object()) {
        bundles.push(b);
    }
    bundles.extend(
        i["origin_bundles_by_oid"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values()),
    );
    for b in bundles {
        let p = &b["origin"]["payload"];
        let initial = &b["name_binding"];
        let matches = |doc: &Value| &doc["registration"] == registration && &doc["name"] == name;
        if matches(initial)
            || arr(&b["recovery_bindings"])
                .iter()
                .chain(arr(&b["voluntary_rebind_bindings"]))
                .any(matches)
        {
            scoped["origin_bundle"] = b.clone();
            return scoped;
        }
        let mut regs = Vec::new();
        if let Some(id) = b["name_binding_txid"].as_str() {
            if let Ok(frame) = ledger::frame_from_tx(&c["txs"][id]) {
                if frame["action"] == "0x0c" {
                    regs.push(json!({"txid":frame["reg_txid"],"vout":frame["reg_vout"]}));
                }
            }
        }
        // 0x0c advances only by spending the old dedicated recovery seal.
        let mut coin = outpoint(&p["name_recovery"]["recovery_seal"]);
        let policy = &p["name_recovery"];
        if policy["mode"] == "dual_party_delayed" {
            let script = state::both(&policy["disposer_pk"], &policy["arbiter_pk"]);
            let script = super::ledger::compile(&script)
                .ok()
                .map(|(bytes, _)| hex::encode(bytes));
            for _ in 0..256 {
                let Some((txid, tx)) =
                    c["txs"].as_object().into_iter().flatten().find(|(_, tx)| {
                        arr(&tx["inputs"]).iter().any(|a| {
                            a["prev_txid"] == coin["txid"] && a["prev_vout"] == coin["vout"]
                        })
                    })
                else {
                    break;
                };
                let Ok(f) = ledger::frame_from_tx(tx) else {
                    break;
                };
                if f["action"] != "0x0c" {
                    break;
                }
                regs.push(json!({"txid":f["reg_txid"],"vout":f["reg_vout"]}));
                let Some(vout) = tx["outputs"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .find(|(_, o)| {
                        script
                            .as_deref()
                            .is_some_and(|s| o["script_pubkey_hex"] == s)
                    })
                    .and_then(|(v, _)| v.parse::<u64>().ok())
                else {
                    break;
                };
                coin = json!({"txid":txid,"vout":vout});
            }
        }
        let mut seen = HashSet::new();
        while let Some(reg) = regs.pop() {
            if &reg == registration {
                scoped["origin_bundle"] = b.clone();
                return scoped;
            }
            if !seen.insert(crypto::object_id(&reg)) {
                continue;
            }
            if seen.len() > 256 {
                scoped["origin_bundle"] = b.clone();
                return scoped;
            }
            for line in c["names"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .chain(
                    c["name_registrations"]
                        .as_object()
                        .into_iter()
                        .flat_map(|m| m.values())
                        .flat_map(arr),
                )
            {
                if line["registration"] != reg {
                    continue;
                }
                let history = arr(&line["updates"]);
                for u in history {
                    for f in history_frames(u, history[0]["confirmed_height"].as_u64().unwrap_or(0))
                        .into_iter()
                        .flatten()
                        .filter(|f| f["action"] == "0x13")
                    {
                        regs.push(json!({"txid":f["b2_reg_txid"],"vout":f["b2_reg_vout"]}));
                    }
                }
            }
        }
    }
    scoped.as_object_mut().unwrap().remove("origin_bundle");
    scoped
}

/// Validate the presenter's origin evidence independently of a checkpoint signature.
/// Only an authenticated issuer-history pin can associate an origin with this name.
pub(crate) fn verify_rebound_pin(i: &Value, pin: &Value, height: u64) -> Result<(), String> {
    let explicit = i.get("origin_bundle").filter(|v| !v.is_null());
    if explicit.is_none() && i["origin_bundles_by_oid"].is_null() {
        return Ok(());
    }
    let name = pin["name"].as_str().ok_or(HISTORY)?;
    let l = lineage(&i["chain"], name, &pin["registration"])?;
    let updates = arr(&l["updates"]);
    let start = updates
        .first()
        .and_then(|u| u["confirmed_height"].as_u64())
        .ok_or(HISTORY)?;
    let mut expected = None;
    for (n, u) in updates.iter().enumerate() {
        let h = u["confirmed_height"].as_u64().ok_or(HISTORY)?;
        if h > height {
            break;
        }
        if i["chain"]["blocks"][u["block_hash"].as_str().ok_or(HISTORY)?] != h {
            return Err(HISTORY.into());
        }
        let prev = n.checked_sub(1).map(|j| &updates[j]);
        let update = read_update(u, name, prev, false, true, start)?;
        if let Some(oid) = update.value["link"]["origin"].as_str() {
            if expected.as_deref().is_some_and(|old| old != oid) {
                return Err(ORIGIN.into());
            }
            expected = Some(oid.to_owned());
        }
    }
    let bundle = explicit.or_else(|| {
        expected
            .as_ref()
            .and_then(|oid| i["origin_bundles_by_oid"].get(oid))
    });
    let Some(bundle) = bundle else {
        return if expected.is_some() {
            Err(ORIGIN.into())
        } else {
            Ok(())
        };
    };
    let env = &bundle["origin"];
    wire::run(&json!({"object":env, "expected_type":"seallink-origin/1","enabled_modules":i["enabled_modules"]})).map_err(|_| ORIGIN)?;
    let oid = crypto::object_id(&env["payload"]);
    if expected.as_ref().is_some_and(|e| e != &oid) {
        return Err(ORIGIN.into());
    }
    let mut scoped = i.clone();
    scoped["at_height"] = height.into();
    scoped["origin_bundle"] = bundle.clone();
    origin_for(&scoped, Some(pin)).map(|_| ())
}

pub fn resolve_party(i: &Value) -> Result<Resolved, String> {
    let resolved = resolve(i)?;
    if resolved.origin_capacity == Some("ward") {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
    }
    Ok(resolved)
}
pub(crate) fn resolve_before_origin(i: &Value) -> Result<Resolved, String> {
    resolve_inner(i, true).map(|v| v.0)
}
pub fn resolve(i: &Value) -> Result<Resolved, String> {
    ledger::observation(i)?;
    if i["check_manifest"] == true && !i["journal"].is_null() {
        crate::journal::continuity(&i["journal"], i)?;
    }
    resolve_inner(i, false).map(|v| v.0)
}
// A log checkpoint is signed by the role active at its own height. Later ordinary
// ownership rotations are irrelevant; only authenticated compromise breaks survive.
pub(crate) fn checkpoint_breaks(
    i: &Value,
    env: &Value,
    role: &str,
    pin: &Value,
) -> Result<Vec<CompromiseBreak>, String> {
    ledger::observation(i)?;
    let (r, breaks) = resolve_inner(i, false)?;
    if policy_hash(&r.value["link"][role]).as_deref()
        != Some(&crypto::object_id(&pin["role_policy"]))
    {
        return Err("WIRE_SIGNATURE".into());
    }
    check_disjoint(
        &r.value,
        &r.owner_policy,
        &Value::Null,
        Some((role, &pin["role_policy"])),
    )?;
    signature(env, &pin["role_policy"], i)?;
    Ok(breaks)
}
pub fn breaks(i: &Value) -> Result<Vec<CompromiseBreak>, String> {
    ledger::observation(i)?;
    resolve_inner(i, false).map(|v| v.1)
}
// SPEC-02 §3.3: later updates do not consume a historical query's walk budget.
fn history_within_budget(hist: &[Value], at: u64, requested: Option<u64>) -> bool {
    let budget = requested.unwrap_or(16384).min(16384);
    hist.iter()
        .take_while(|u| u["confirmed_height"].as_u64().is_some_and(|h| h <= at))
        .count() as u64
        <= budget
}
fn resolve_inner(
    i: &Value,
    origin_internal: bool,
) -> Result<(Resolved, Vec<CompromiseBreak>), String> {
    resolve_with_role_history(i, origin_internal, None)
}

fn resolve_with_role_history(
    i: &Value,
    origin_internal: bool,
    retirement: Option<(&str, &mut Option<u64>)>,
) -> Result<(Resolved, Vec<CompromiseBreak>), String> {
    let chain = &i["chain"];
    let name = i["name"].as_str().ok_or("NAME_NOT_FOUND")?;
    if i["at_height"].is_null() && !i["expected_registration"].is_null() {
        if let Some(live) = chain["names"].get(name) {
            if live["history_truncated"] == true && arr(&live["updates"]).is_empty() {
                return Err(HISTORY.into());
            }
            if live["registration"] != i["expected_registration"] {
                return Err("NAME_OWNER_MISMATCH".into());
            }
        }
    }
    let line = lineage(chain, name, &i["expected_registration"])?;
    let tip = chain["tip_height"].as_u64().ok_or(HISTORY)?;
    let at = i["at_height"].as_u64().unwrap_or(tip);
    let base_history = arr(&line["updates"]);
    // Only the terminal unspent outpoint can take a caller-supplied policy
    // opening. For a spent historical entry its spender must establish policy.
    let mut opened;
    let hist = if let (Some(last), Some(expected)) =
        (base_history.last(), i.get("expected_owner_policy"))
    {
        if last["owner_policy"]["kind"] == "unknown_unspent_spk"
            && last["confirmed_height"].as_u64().is_some_and(|h| h <= at)
        {
            let spk = hex::encode(canonical_owner(expected)?);
            if last["owner_policy"]["spk_hex"] != spk {
                return Err("NAME_OWNER_MISMATCH".into());
            }
            opened = base_history.to_vec();
            opened.last_mut().unwrap()["owner_policy"] = expected.clone();
            opened.as_slice()
        } else {
            base_history
        }
    } else {
        base_history
    };
    let first = hist.first().ok_or(HISTORY)?;
    let start = first["confirmed_height"].as_u64().ok_or(HISTORY)?;
    let role = i["check_role"].as_str();
    let incomplete = line["history_truncated"] == true;
    let first_error = line["first_error_height"].as_u64();
    let historical = i["at_height"].is_u64();
    if (incomplete && (!historical || first_error.is_none()))
        || first_error.is_some_and(|h| h <= at)
        || !history_within_budget(hist, at, i["max_history_steps"].as_u64())
        || first["op"] != "NAME_FIRSTUPDATE"
        || outpoint(first) != line["registration"]
    {
        return Err(HISTORY.into());
    }
    let target = hist
        .iter()
        .take_while(|u| u["confirmed_height"].as_u64().is_some_and(|h| h <= at))
        .count()
        .checked_sub(1)
        .ok_or(HISTORY)?;
    let mut visited = Vec::new();
    let mut origins = HashSet::new();
    let mut saw_rebind = false;
    let mut breaks = Vec::new();
    // Replaying a later break requires the intervening custody chain, even for a
    // historical signature. Later unrelated values have no bearing on that signature.
    let carries_break = |u: &Value| {
        u["opreturn_hex"]
            .as_str()
            .is_some_and(|s| s.starts_with("6a05534c4e4b0b"))
            || arr(&u["opreturns"]).iter().any(|r| {
                r["script_pubkey_hex"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("6a05534c4e4b0b"))
            })
    };
    let mut segment_start = None;
    let mut stopped_at_h_seg = None;
    for (n, u) in hist.iter().enumerate() {
        let prev = n.checked_sub(1).map(|p| &hist[p]);
        let h = u["confirmed_height"].as_u64().ok_or(HISTORY)?;
        let bh = u["block_hash"].as_str().ok_or(HISTORY)?;
        if chain["blocks"][bh] != h
            || h > tip
            || prev.is_some_and(|p| p["confirmed_height"].as_u64().is_none_or(|p| p > h))
            || (n > 0 && u["op"] != "NAME_UPDATE")
        {
            return Err(HISTORY.into());
        }
        if let Some(indexed) = u["txid"].as_str().and_then(|id| chain["txs"].get(id)) {
            if indexed["block_hash"] != u["block_hash"]
                || indexed["confirmed_height"] != u["confirmed_height"]
            {
                return Err(HISTORY.into());
            }
            if let Some(out) = u["vout"].as_u64().and_then(|n| ledger::output(indexed, n)) {
                if out["script_pubkey_hex"] != u["output_script_hex"] {
                    return Err(HISTORY.into());
                }
            }
        }
        if missing_name_input(chain, u) {
            return Err(HISTORY.into());
        }
        if let Some(p) = prev {
            if outpoint(p) != outpoint(&u["prev_input"]) {
                return Err(HISTORY.into());
            }
            if p["owner_policy"] != u["owner_policy"] && !is_signed(u, p)? {
                if historical && h > at && role.is_none() {
                    if first_error.is_some_and(|error| error < h)
                        || (incomplete && first_error.is_none())
                    {
                        return Err(HISTORY.into());
                    }
                    // Authenticate the transfer itself before trusting the segment boundary.
                    read_update(u, name, Some(p), false, true, start)?;
                    stopped_at_h_seg = Some(h);
                    break;
                }
                segment_start = Some(h);
            }
        }
        if n > target && role.is_none() && !carries_break(u) {
            continue;
        }
        let candidate = read_update(
            u,
            name,
            prev,
            n == target,
            i["require_history"] != false,
            // A post-break backdate below the registration itself is also inert.
            if segment_start.is_some() { 0 } else { start },
        );
        let step = match candidate {
            Err(e) if n > target && role.is_none() && e == "CHAIN_FRAME_INVALID" => continue,
            other => other?,
        };
        if n > target && role.is_some() && step.u["owner_policy"] != hist[target]["owner_policy"] {
            return Err("NAME_OWNER_MISMATCH".into());
        }
        if n <= target && step.authored {
            if let Some(origin) = step.value["link"]["origin"].as_str() {
                origins.insert(origin.to_owned());
            }
        }
        for f in &step.frames {
            if f["action"] == "0x0b"
                && segment_start.is_none_or(|floor| f["h_c"].as_u64().is_some_and(|h| h >= floor))
            {
                breaks.push(CompromiseBreak {
                    update: u.clone(),
                    frame: f.clone(),
                    segment_start,
                });
            }
            if n <= target && f["action"] == "0x13" {
                saw_rebind = true;
            }
            if n <= target && f["critical_scope"] == "forward_only" {
                return Err("ORIGIN_STATUS_INCOMPLETE".into());
            }
        }
        if n <= target {
            visited.push(step);
        }
    }
    if incomplete && stopped_at_h_seg.is_none() {
        return Err(HISTORY.into());
    }
    let selected = visited.last().ok_or(HISTORY)?;
    if at
        >= selected.h.saturating_add(if chain["network"] == "regtest" {
            30
        } else {
            36000
        })
    {
        return Err("NAME_EXPIRED".into());
    }
    if let Some(pol) = i.get("expected_owner_policy") {
        canonical_owner(pol)?;
        if selected.u["owner_policy"] != *pol {
            return Err("NAME_OWNER_MISMATCH".into());
        }
    }
    if i["require_writer"] != false && !selected.authored {
        return Err("NAME_WRITER_UNVERIFIED".into());
    }
    let mut capacity = None;
    if !origin_internal && (!origins.is_empty() || saw_rebind || !i["origin_bundle"].is_null()) {
        if origins.len() > 1 {
            return Err(ORIGIN.into());
        }
        let mut ctx = i.clone();
        if let Some(id) = origins.iter().next() {
            if let Some(bundle) = i["origin_bundles_by_oid"].get(id) {
                ctx["origin_bundle"] = bundle.clone();
            }
        }
        if ctx["origin_bundle"].is_null() {
            return Err(if saw_rebind {
                "ORIGIN_STATUS_INCOMPLETE"
            } else {
                ORIGIN
            }
            .into());
        }
        let subject = ctx["origin_bundle"]["origin"]
            .get("payload")
            .ok_or(ORIGIN)?;
        if origins.iter().any(|id| *id != crypto::object_id(subject)) {
            let binding = &ctx["origin_bundle"]["name_binding"];
            return Err(
                if binding["name"] == name && binding["registration"] == line["registration"] {
                    "ORIGIN_BINDING_INVALID"
                } else {
                    ORIGIN
                }
                .into(),
            );
        }
        let pin = json!({"name":name,"registration":line["registration"],"owner_policy":selected.u["owner_policy"]});
        for k in [
            "check_role",
            "check_manifest",
            "presented_role_policy",
            "expected_owner_policy",
            "expected_registration",
            "historical_existence_only",
        ] {
            ctx.as_object_mut().unwrap().remove(k);
        }
        let status = origin_for(&ctx, Some(&pin))?;
        capacity = Some(if status == "ADMIT_WARD" {
            "ward"
        } else {
            "autonomous"
        });
    }
    if let Some(role) = role {
        validate_role(i, name, role, &visited, line, start)?;
    }
    if let Some((policy_hash, result)) = retirement {
        *result = latest_grant_retirement(name, policy_hash, &visited, line, start, tip)?;
    }
    let mut result = Resolved {
        segment_start,
        stopped_at_h_seg,
        origin_capacity: capacity,
        anchoring_txid: selected.u["txid"].clone(),
        value: selected.value.clone(),
        registration: line["registration"].clone(),
        owner_policy: selected.u["owner_policy"].clone(),
        height: selected.h,
        manifest: None,
    };
    if i["check_manifest"] == true {
        result.manifest = Some(manifest(i, &result)?);
    }
    Ok((result, breaks))
}

/// The caller authenticates the grant envelope before using this evidence
/// to append a role closure. Only signed changes to a previously active
/// policy establish its retirement at a confirmed height (or tip + 1).
pub(crate) fn grant_retired_before(i: &Value, issuer: &Value) -> Result<Option<u64>, String> {
    let mut args = scope_bundle(i, &issuer["name"], &issuer["registration"]);
    args["name"] = issuer["name"].clone();
    args["expected_registration"] = issuer["registration"].clone();
    args["expected_owner_policy"] = issuer["owner_policy"].clone();
    args["require_writer"] = true.into();
    for key in [
        "check_role",
        "check_manifest",
        "at_height",
        "presented_role_policy",
    ] {
        args.as_object_mut().unwrap().remove(key);
    }
    ledger::observation(&args)?;
    let mut height = None;
    let hash = crypto::object_id(&issuer["role_policy"]);
    resolve_with_role_history(&args, false, Some((&hash, &mut height)))?;
    Ok(height)
}

fn latest_grant_retirement(
    name: &str,
    requested: &str,
    steps: &[Update],
    line: &Value,
    start: u64,
    tip: u64,
) -> Result<Option<u64>, String> {
    let mut active = false;
    let mut retired = None;
    let mut observe = |step: &Update, height: u64, previous: Option<&Value>| {
        if previous.is_some_and(|p| p["owner_policy"] != step.u["owner_policy"]) {
            active = false;
        }
        if step.authored {
            let current = policy_hash(&step.value["link"]["grant"]).as_deref() == Some(requested);
            if active && !current {
                retired = Some(height);
            }
            active = current;
        }
    };
    let mut previous = None;
    for step in steps {
        observe(step, step.h, previous);
        previous = Some(step.u);
    }
    for update in arr(&line["mempool_updates"]) {
        if update["unparseable"] == true {
            return Err(HISTORY.into());
        }
        let step = read_update(update, name, previous, true, true, start)?;
        observe(&step, tip.checked_add(1).ok_or(HISTORY)?, previous);
        previous = Some(update);
    }
    Ok(retired)
}

fn validate_role(
    i: &Value,
    name: &str,
    role: &str,
    steps: &[Update],
    line: &Value,
    start: u64,
) -> Result<(), String> {
    let sel = steps.last().ok_or(HISTORY)?;
    let last_writer = steps
        .iter()
        .rev()
        .take_while(|s| s.u["owner_policy"] == sel.u["owner_policy"])
        .find(|s| s.authored)
        .ok_or("NAME_ROLE_CHANGED")?;
    let baseline = policy_hash(&last_writer.value["link"][role]).ok_or("NAME_ROLE_CHANGED")?;
    let since = i["recent_block_height"].as_u64();
    if let Some(since) = since {
        let first = steps
            .iter()
            .rposition(|s| s.h <= since)
            .ok_or("NAME_OWNER_MISMATCH")?;
        if steps[first].u["owner_policy"] != sel.u["owner_policy"] {
            return Err("NAME_OWNER_MISMATCH".into());
        }
        let at = &steps[first];
        if !at.authored || policy_hash(&at.value["link"][role]).as_ref() != Some(&baseline) {
            return Err("NAME_ROLE_CHANGED".into());
        }
        for step in steps.iter().skip_while(|step| step.h < since) {
            if step.u["owner_policy"] != sel.u["owner_policy"] {
                if step.h == since {
                    continue;
                }
                return Err("NAME_OWNER_MISMATCH".into());
            }
            if step.authored && policy_hash(&step.value["link"][role]).as_ref() != Some(&baseline) {
                return Err("NAME_ROLE_CHANGED".into());
            }
        }
    }
    if i["at_height"].is_null() {
        let mut prev = sel.u;
        for u in arr(&line["mempool_updates"]) {
            if u["unparseable"] == true {
                return Err(HISTORY.into());
            }
            let step = read_update(u, name, Some(prev), true, true, start)?;
            if u["owner_policy"] != sel.u["owner_policy"] {
                return Err("NAME_OWNER_MISMATCH".into());
            }
            if step.authored && policy_hash(&step.value["link"][role]).as_ref() != Some(&baseline) {
                return Err("NAME_ROLE_CHANGED".into());
            }
            prev = u;
        }
    }
    let presented = i.get("presented_role_policy");
    if selected_policy_needed(&sel.value["link"][role], presented)
        && presented.is_none_or(|p| crypto::object_id(p) != baseline)
    {
        return Err("WIRE_SIGNATURE".into());
    }
    if let Some(policy) = presented {
        check_disjoint(
            &sel.value,
            &sel.u["owner_policy"],
            &Value::Null,
            Some((role, policy)),
        )?;
    }
    Ok(())
}
fn selected_policy_needed(pin: &Value, presented: Option<&Value>) -> bool {
    pin.is_object() || presented.is_some()
}

fn manifest(i: &Value, resolved: &Resolved) -> Result<Value, String> {
    let name = i["name"].as_str().ok_or("MANIFEST_UNAVAILABLE")?;
    let head = &resolved.value["m"];
    let hash = head["h"].as_str().ok_or("MANIFEST_UNAVAILABLE")?;
    let m = i["manifests"]
        .get(hash)
        .or_else(|| i["manifests"].get(name))
        .or_else(|| i["chain"]["manifests"].get(hash))
        .or_else(|| i["chain"]["manifests"].get(name))
        .ok_or("MANIFEST_UNAVAILABLE")?;
    if m["network"] != i["chain"]["network"]
        || m["owner"] != name
        || m["type"] != "seallink-manifest/1"
        || m["seq"] != head["s"]
        || crypto::object_id(m) != hash
    {
        return Err("MANIFEST_MISMATCH".into());
    }
    wire::run(&json!({"object":m,"enabled_modules":i["enabled_modules"]}))?;
    check_disjoint(&resolved.value, &resolved.owner_policy, m, None)?;
    for (role, p) in m["role_policies"].as_object().into_iter().flatten() {
        if policy_hash(&resolved.value["link"][role]).as_deref() != Some(&crypto::object_id(p)) {
            return Err("MANIFEST_MISMATCH".into());
        }
    }
    if !i["journal"].is_null() {
        let mut journal = crate::journal::Journal::from_seed(&i["journal"], i)?;
        if let Some(body) =
            crate::identity::manifest_body(i, resolved, m, &resolved.anchoring_txid)?
        {
            if i["record_head"] != false {
                journal.append("manifest-head", &body)?;
            }
        }
    }
    Ok(m.clone())
}

fn check_chain_scope(obj: &Value, c: &Value) -> Result<(), String> {
    let p = obj.get("payload").unwrap_or(obj);
    if p["network"] != c["network"] || p["genesis"] != c["genesis"] {
        return Err("CHAIN_MISMATCH".into());
    }
    Ok(())
}
fn ingress(obj: &Value, kind: &str, i: &Value) -> Result<(), String> {
    wire::run(&json!({"object":obj,"expected_type":kind,"enabled_modules":i["enabled_modules"]}))?;
    check_chain_scope(obj, &i["chain"])
}
fn signature(env: &Value, policy: &Value, i: &Value) -> Result<(), String> {
    if env["signatures"]["policy"] != *policy
        || !crypto::check_set(
            &env["signatures"],
            &crypto::signing_digest(&env["payload"]),
            i,
        )
    {
        return Err("WIRE_SIGNATURE".into());
    }
    Ok(())
}
pub(crate) fn anchored<'a>(
    i: &'a Value,
    id: &Value,
    action: &str,
    digest: &str,
    code: &str,
) -> Result<(&'a Value, u64), String> {
    let chain = &i["chain"];
    let tx = chain["txs"].get(id.as_str().ok_or(code)?).ok_or(code)?;
    let h = tx["confirmed_height"].as_u64().ok_or(code)?;
    let tip = chain["tip_height"].as_u64().ok_or(code)?;
    let bh = tx["block_hash"].as_str().ok_or(code)?;
    if h > tip || chain["blocks"][bh] != h {
        return Err(code.into());
    }
    if tip - h + 1 < i["operator_min_depth"].as_u64().unwrap_or(1).max(1) {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    let frame = ledger::frame_from_tx(tx)?;
    if frame["action"] != action || frame["commitment"] != digest {
        return Err(code.into());
    }
    ledger::witness_profile(chain, tx)?;
    Ok((tx, h))
}
fn verdict(i: &Value) -> Outcome {
    let contract = &i["contract"];
    let env = &i["verdict"];
    ingress(contract, "seallink-contract/1", i)?;
    ingress(env, "seallink-verdict/1", i)?;
    ledger::observation_with_spines(i, &HashSet::new(), 2)?;
    if !i["journal"].is_null() {
        crate::journal::continuity(&i["journal"], i)?;
    }
    let p = &env["payload"];
    let moderation = &contract["moderation"];
    let key = &moderation["moderator_key"];
    let policy = json!({"m":1,"pks":[key]});
    let invariant = |v: &Value| {
        v["contract_id"] == crypto::object_id(contract)
            && v["rules_sha256"] == moderation["rules_sha256"]
    };
    if key.is_null() || !invariant(p) {
        return Err("CONTRACT_TERMS_MISMATCH".into());
    }
    contracts::neutral_disjoint(i, contracts::parties(contract)?, &policy)?;
    signature(env, &policy, i)?;
    let ord = p["ordinal"].as_u64().ok_or("CONTRACT_TERMS_MISMATCH")?;
    if ord > 1 {
        let prev = i.get("prev_verdict").ok_or("CONTRACT_TERMS_MISMATCH")?;
        ingress(prev, "seallink-verdict/1", i)?;
        let q = &prev["payload"];
        signature(prev, &policy, i)?;
        if !invariant(q)
            || p["grant_id"] != q["grant_id"]
            || q["ordinal"] != ord - 1
            || p["prev_verdict_id"] != crypto::object_id(q)
        {
            return Err("CONTRACT_TERMS_MISMATCH".into());
        }
    } else if p.get("prev_verdict_id").is_some() {
        return Err("CONTRACT_TERMS_MISMATCH".into());
    }
    if let Some(id) = i.get("anchor_txid") {
        anchored(
            i,
            id,
            "0x03",
            &hex::encode(crypto::signing_digest(p)),
            "CHAIN_FRAME_INVALID",
        )?;
    }
    Ok("ADMIT")
}

pub(crate) fn role_closure(
    i: &Value,
    pin: &Value,
    role: &str,
    h: u64,
    breaks: &[CompromiseBreak],
) -> Result<(), String> {
    role_closure_before(i, pin, role, h, breaks, None)
}
pub(crate) fn compromise_cutoff(
    i: &Value,
    pin: &Value,
    role: &str,
    breaks: &[CompromiseBreak],
) -> Result<Option<u64>, String> {
    compromise_cutoff_before(i, pin, role, breaks, None)
}

fn compromise_cutoff_before(
    i: &Value,
    pin: &Value,
    role: &str,
    breaks: &[CompromiseBreak],
    confirmed_by: Option<u64>,
) -> Result<Option<u64>, String> {
    let policy = &pin["role_policy"];
    let mut earliest = None;
    for observation in breaks {
        let (u, f) = (&observation.update, &observation.frame);
        if confirmed_by
            .is_some_and(|limit| u["confirmed_height"].as_u64().is_none_or(|n| n >= limit))
        {
            continue;
        }
        let cutoff = f["h_c"].as_u64().ok_or("CHAIN_FRAME_INVALID")?;
        let obj = json!({"type":"seallink-credential-break/1","genesis":i["chain"]["genesis"],"issuer":{"name":pin["name"],"registration":pin["registration"]},
            "role":role,"compromised_policy":policy,"name_input":outpoint(&u["prev_input"]),"h_c":f["h_c"]});
        if f["commitment"] == hex::encode(crypto::signing_digest(&obj)) {
            earliest = Some(earliest.map_or(cutoff, |prev: u64| prev.min(cutoff)));
        }
    }
    Ok(earliest)
}

fn role_closure_before(
    i: &Value,
    pin: &Value,
    role: &str,
    h: u64,
    breaks: &[CompromiseBreak],
    confirmed_by: Option<u64>,
) -> Result<(), String> {
    let policy = &pin["role_policy"];
    if compromise_cutoff_before(i, pin, role, breaks, confirmed_by)?
        .is_some_and(|cutoff| h >= cutoff)
    {
        return Err("CRED_ISSUER_CLOSED".into());
    }
    let journal = &i["journal"];
    let entries = arr(&journal["initial_entries"])
        .iter()
        .filter(|e| e["kind"] == "closure")
        .map(|e| &e["body"]);
    for closure in entries.chain(arr(&journal["closures"])).chain(
        journal["closures"]
            .as_object()
            .into_iter()
            .flat_map(|map| map.values()),
    ) {
        let s = &closure["subject"];
        if confirmed_by.is_some_and(|limit| {
            closure["observed_height"]
                .as_u64()
                .is_none_or(|n| n >= limit)
        }) {
            continue;
        }
        if closure["cause"] == "CRED_ISSUER_CLOSED"
            && s["subject_kind"] == "role"
            && s["name"] == pin["name"]
            && s["registration"] == pin["registration"]
            && s["role"] == role
            && s["policy_sha256"] == crypto::object_id(policy)
            && s["cutoff_height"]
                .as_u64()
                .is_some_and(|cutoff| h >= cutoff)
        {
            return Err("CRED_ISSUER_CLOSED".into());
        }
    }
    Ok(())
}

pub(crate) fn issuer(
    i: &Value,
    env: &Value,
    pin: &Value,
    role: &str,
    h: u64,
    require_custody: bool,
) -> Result<(), String> {
    issuer_at(i, env, pin, role, h, require_custody, h)
}
pub(crate) fn issuer_at(
    i: &Value,
    env: &Value,
    pin: &Value,
    role: &str,
    h: u64,
    require_custody: bool,
    compromise_height: u64,
) -> Result<(), String> {
    verify_issuer(
        i,
        env,
        pin,
        role,
        h,
        require_custody,
        Some(compromise_height),
    )
}
// Authority-spine callers omit the retroactive content-key cutoff only after
// verifying the dedicated UTXO spend, frame commitment and Profile W.
fn verify_issuer(
    i: &Value,
    env: &Value,
    pin: &Value,
    role: &str,
    h: u64,
    require_custody: bool,
    cutoff: Option<u64>,
) -> Result<(), String> {
    verify_issuer_before(i, env, pin, role, h, require_custody, cutoff, None)
}
pub(crate) fn fraud_issuer_at(
    i: &Value,
    env: &Value,
    pin: &Value,
    role: &str,
    h: u64,
    intro: u64,
) -> Result<(), String> {
    // A subsequently published backdated break cannot establish an operator fault at introduction.
    verify_issuer_before(i, env, pin, role, h, false, Some(intro), Some(intro))
}
fn verify_issuer_before(
    i: &Value,
    env: &Value,
    pin: &Value,
    role: &str,
    h: u64,
    require_custody: bool,
    cutoff: Option<u64>,
    confirmed_by: Option<u64>,
) -> Result<(), String> {
    let mut args = i.clone();
    args["name"] = pin["name"].clone();
    args["expected_registration"] = pin["registration"].clone();
    args["expected_owner_policy"] = pin["owner_policy"].clone();
    args["at_height"] = json!(h);
    // Resolve ownership and origin at the signature height. Role closure evaluation
    // consults subsequent 0x0b frames under this same registration.
    if let Some(o) = args.as_object_mut() {
        o.remove("check_role");
        o.remove("check_manifest");
    }
    if require_custody {
        let l = lineage(
            &i["chain"],
            pin["name"].as_str().ok_or("NAME_NOT_FOUND")?,
            &pin["registration"],
        )?;
        for pair in arr(&l["updates"]).windows(2) {
            let (prev, u) = (&pair[0], &pair[1]);
            if u["confirmed_height"]
                .as_u64()
                .is_none_or(|height| height > h)
            {
                break;
            }
            if u["owner_policy"] != prev["owner_policy"] && !is_signed(u, prev)? {
                return Err("NAME_WRITER_UNVERIFIED".into());
            }
        }
    }
    args.as_object_mut().unwrap().retain(|k, _| {
        !k.starts_with("expect_") && k != "assert_binding_id" && k != "historical_existence_only"
    });
    let (resolved, breaks) = resolve_inner(&args, false)?;
    if resolved.origin_capacity == Some("ward") {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
    }
    let observed = &resolved.value["link"][role];
    // A NamePin omits role_policy. A direct on-chain key supplies the complete
    // policy. A hash commitment must be opened by a matching policy.
    let mut expanded;
    let pin = if pin.get("role_policy").is_none() {
        expanded = pin.clone();
        expanded["role_policy"] = if let Some(key) = observed.as_str() {
            json!({"m": 1, "pks": [key]})
        } else {
            let presented = &env["signatures"]["policy"];
            if observed["p"] != crypto::object_id(presented) {
                return Err("WIRE_SIGNATURE".into());
            }
            presented.clone()
        };
        &expanded
    } else {
        pin
    };
    if policy_hash(observed).as_deref() != Some(&crypto::object_id(&pin["role_policy"])) {
        return Err("WIRE_SIGNATURE".into());
    }
    check_disjoint(
        &resolved.value,
        &resolved.owner_policy,
        &Value::Null,
        Some((role, &pin["role_policy"])),
    )?;
    signature(env, &pin["role_policy"], i)?;
    if let Some(compromise_height) = cutoff {
        role_closure_before(i, pin, role, compromise_height, &breaks, confirmed_by)?;
    }
    Ok(())
}

pub(crate) fn origin_status(i: &Value) -> Result<VerifiedOrigin, String> {
    origin_for_inner(i, None, None)
}
// A single resolution may recursively authenticate issuers and guardians in
// several sibling branches. The bound applies to each active ancestry, not
// all origin IDs ever touched by the call.
thread_local! { static ANCESTORS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) }; }
struct Ancestry;
impl Drop for Ancestry {
    fn drop(&mut self) {
        ANCESTORS.with_borrow_mut(|path| {
            path.pop();
        });
    }
}
pub(crate) fn durable_status(i: &Value, journal: &mut crate::journal::Journal) -> Outcome {
    let mut ctx = i.clone();
    ctx["journal"] = journal.domain_seed();
    origin_for_inner(&ctx, None, Some(journal)).map(|s| s.verdict)
}
fn origin_for(i: &Value, required_pin: Option<&Value>) -> Outcome {
    origin_for_inner(i, required_pin, None).map(|s| s.verdict)
}
pub(crate) struct VerifiedOrigin {
    pub(crate) verdict: &'static str,
    pub(crate) binding_id: Value,
    pub(crate) recovery_seal: Value,
    active_pin: Option<Value>,
}
fn origin_for_inner(
    i: &Value,
    required_pin: Option<&Value>,
    journal: Option<&mut crate::journal::Journal>,
) -> Result<VerifiedOrigin, String> {
    let chain = &i["chain"];
    let b = &i["origin_bundle"];
    let env = b.get("origin").ok_or(ORIGIN)?;
    let p = &env["payload"];
    let oid = crypto::object_id(p);
    let entered = ANCESTORS.with_borrow_mut(|path| {
        if path.len() >= 8 || path.contains(&oid) {
            false
        } else {
            path.push(oid.clone());
            true
        }
    });
    if !entered {
        return Err(ORIGIN.into());
    }
    let _active = Ancestry;
    ingress(env, "seallink-origin/1", i)?;
    let spine_outpoints = [
        p.get("status_seal"),
        p["guardian_policy"].get("roster_seal"),
        p["name_recovery"].get("recovery_seal"),
    ]
    .into_iter()
    .flatten()
    .chain(
        arr(&p["guardian_policy"]["slots"])
            .iter()
            .filter_map(|s| s.get("vacant_utxo")),
    )
    .filter_map(|v| Some((v["txid"].as_str()?.to_owned(), v["vout"].as_u64()?)))
    .collect();
    ledger::observation_with_spines(i, &spine_outpoints, 1)?;
    if b.get("recovery_bindings").is_some_and(|ds| !ds.is_array())
        || b.get("voluntary_rebind_bindings")
            .is_some_and(|ds| !ds.is_array())
    {
        return Err("ORIGIN_STATUS_INCOMPLETE".into());
    }
    if i["journal"]["closures"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .chain(
            arr(&i["journal"]["initial_entries"])
                .iter()
                .filter(|e| e["kind"] == "closure")
                .map(|e| &e["body"]),
        )
        .any(|cl| {
            cl["cause"] == "SUBJECT_ENDED"
                && cl["subject"]["subject_kind"] == "origin"
                && cl["subject"]["subject_id"] == oid
        })
    {
        return Err("SUBJECT_ENDED".into());
    }
    let gp = &p["guardian_policy"];
    if gp.is_object()
        && ["disposer_pk", "arbiter_pk"]
            .iter()
            .any(|k| gp["challenger_pk"].is_string() && gp["challenger_pk"] == gp[*k])
    {
        return Err(ORIGIN.into());
    }
    let (_, h) = anchored(
        i,
        &b["origin_anchor_txid"],
        "0x09",
        &crypto::object_id(env),
        ORIGIN,
    )?;
    let eval = i["at_height"]
        .as_u64()
        .or_else(|| chain["tip_height"].as_u64())
        .ok_or(ORIGIN)?;
    if eval < h {
        return Err(ORIGIN.into());
    }
    let pin = &p["issuer"];
    let trusted = arr(&i["trusted_origin_issuer_pins"]).iter().any(|t| {
        trusted_pin(t)
            && t["name"] == pin["name"]
            && t["registration"] == pin["registration"]
            && t["valid_from_height"].as_u64().unwrap_or(0) <= h
    });
    if !trusted {
        return Err(ORIGIN.into());
    }
    let mut auth = i.clone();
    auth.as_object_mut().unwrap().remove("origin_bundle");

    issuer(&auth, env, pin, "cred", h, true).map_err(|e| {
        if e == "NAME_NOT_FOUND" || e == "NAME_OWNER_MISMATCH" {
            ORIGIN.into()
        } else {
            e
        }
    })?;
    if i["historical_existence_only"] == true {
        for key in ["binding_seal", "status_seal"] {
            let coin = &p[key];
            state::seal(
                i,
                coin,
                &coin["script_policy"],
                eval,
                "ORIGIN_STATUS_INCOMPLETE",
            )?;
        }
        if let Some(doc) = b.get("name_binding") {
            ingress(doc, "seallink-name-binding/1", i).map_err(|_| "ORIGIN_BINDING_INVALID")?;
            if doc["origin_id"] != oid
                || doc["binding_mode"] != "initial"
                || doc["seq"] != 1
                || doc["name"] != p["claims"]["intended_name"]
                || doc["owner_policy"] != p["claims"]["intended_owner_policy"]
            {
                return Err("ORIGIN_BINDING_INVALID".into());
            }
        }
        return Ok(VerifiedOrigin {
            verdict: if gp.is_null() {
                "ADMIT_AUTONOMOUS"
            } else {
                "ADMIT_WARD"
            },
            binding_id: Value::Null,
            recovery_seal: Value::Null,
            active_pin: None,
        });
    }
    let bind_tx_id = b["name_binding_txid"]
        .as_str()
        .ok_or("ORIGIN_BINDING_INVALID")?;
    let bind_tx = chain["txs"]
        .get(bind_tx_id)
        .ok_or("ORIGIN_BINDING_INVALID")?;
    let frame = ledger::frame_from_tx(bind_tx).map_err(|_| "ORIGIN_BINDING_INVALID")?;
    let initial_id = frame["commitment"]
        .as_str()
        .ok_or("ORIGIN_BINDING_INVALID")?;
    let seal = &p["binding_seal"];
    let shex = hex::encode(ledger::compile(&seal["script_policy"])?.0);
    if !seal["txid"]
        .as_str()
        .and_then(|id| {
            seal["vout"]
                .as_u64()
                .and_then(|vout| ledger::output(&chain["txs"][id], vout))
        })
        .is_some_and(|o| o["script_pubkey_hex"] == shex)
    {
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    let (tbind, hbind) = anchored(
        i,
        &b["name_binding_txid"],
        "0x0c",
        initial_id,
        "ORIGIN_BINDING_INVALID",
    )?;
    // The registration comes from committed bytes; a superseded initial
    // document is neither a source of consensus state nor a required input.
    let bind = json!({"origin_id":oid,"name":p["claims"]["intended_name"],
        "owner_policy":p["claims"]["intended_owner_policy"],
        "registration":{"txid":frame["reg_txid"],"vout":frame["reg_vout"]}});
    if hbind > eval
        || !arr(&tbind["inputs"]).iter().any(|inp| {
            inp["prev_txid"] == p["binding_seal"]["txid"]
                && inp["prev_vout"] == p["binding_seal"]["vout"]
        })
    {
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    let line = lineage(
        chain,
        bind["name"].as_str().ok_or("ORIGIN_BINDING_INVALID")?,
        &bind["registration"],
    )
    .map_err(|_| "ORIGIN_BINDING_INVALID")?;
    let first = arr(&line["updates"])
        .first()
        .ok_or("ORIGIN_BINDING_INVALID")?;
    let fu = first["confirmed_height"]
        .as_u64()
        .ok_or("ORIGIN_BINDING_INVALID")?;
    if fu <= h
        || fu > hbind
        || first["firstupdate_self_funded"] != true
        || first["owner_policy"] != bind["owner_policy"]
    {
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    if first["block_hash"]
        .as_str()
        .and_then(|bh| chain["blocks"].get(bh))
        .and_then(Value::as_u64)
        != Some(fu)
    {
        return Err("ORIGIN_STATUS_INCOMPLETE".into());
    }
    let superseded = arr(&line["updates"]).iter().skip(1).any(|update| {
        update["confirmed_height"]
            .as_u64()
            .is_some_and(|h| h <= hbind)
    });
    let initial = read_update(
        first,
        bind["name"].as_str().unwrap(),
        None,
        !superseded,
        true,
        fu,
    )?;
    if initial.value["link"]["origin"] != oid {
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    if let Some(card) = b.get("card") {
        if card["kind"] != p["origin_class"] {
            return Err(ORIGIN.into());
        }
    }
    state::finish(
        i,
        p,
        &bind,
        initial_id,
        eval,
        hbind,
        line,
        required_pin,
        journal,
    )
}

fn historical_rereg(i: &Value) -> Outcome {
    let mut q = i.clone();
    q["expected_registration"] = i["new_registration"].clone();
    q["expected_owner_policy"] = i["new_owner_policy"].clone();
    resolve(&q)?;
    q["expected_registration"] = i["old_registration"].clone();
    q["expected_owner_policy"] = i["old_owner_policy"].clone();
    match resolve(&q) {
        Err(e) if e == "NAME_OWNER_MISMATCH" => {}
        Err(e) => return Err(e),
        Ok(_) => return Err("POSTCONDITION: retired registration resolved live".into()),
    }
    let mut credential = i.clone();
    credential["credential"] = i["old_credential"].clone();
    credential["anchor_txid"] = i["old_anchor_txid"].clone();
    crate::logs::run("credential", &credential)?;
    credential["credential"] = i["post_expiry_credential"].clone();
    credential["anchor_txid"] = i["post_expiry_anchor_txid"].clone();
    match crate::logs::run("credential", &credential) {
        Err(e) if e == "NAME_EXPIRED" => Ok("ADMIT"),
        Err(e) => Err(e),
        Ok(_) => Err("POSTCONDITION: credential after name expiry accepted".into()),
    }
}
pub fn run(runner: &str, i: &Value) -> Outcome {
    match runner {
        "init_verifier" => constructor(i),
        "name_resolve" => resolve(i).map(|_| "ADMIT"),
        "historical_rereg" => historical_rereg(i),
        "origin_status" => origin_status(i).map(|s| s.verdict),
        "issuer_role" => {
            check_chain_scope(&i["envelope"], &i["chain"])?;
            if !i["journal"].is_null() {
                crate::journal::continuity(&i["journal"], i)?;
            }
            ledger::observation(i)?;
            let h = if i["resolve_at_tip"] == true {
                &i["chain"]["tip_height"]
            } else {
                &i["anchor_height"]
            };
            let role = i["role"].as_str().ok_or("WIRE_MEMBER")?;
            issuer(
                i,
                &i["envelope"],
                &i["issuer_pin"],
                role,
                h.as_u64().ok_or(HISTORY)?,
                i["require_custody_chain"] == true,
            )?;
            Ok("ADMIT")
        }
        "verdict" => verdict(i),
        "assent" | "contract_assents" | "termination" => contracts::run(runner, i),
        _ => unknown(runner),
    }
}

mod contracts;
pub(crate) use contracts::{current_ward_pin, parties as contract_parties};
pub(crate) use contracts::{verify_ward, verify_ward_with_journal};

mod state;

#[cfg(test)]
mod history_limit_tests {
    use super::*;
    // Exercise the same budget predicate used by resolution, independently of
    // transaction authentication. Neither an unconfirmed record nor a future
    // suffix is a confirmed entry at the requested evaluation height.
    #[test]
    fn historical_prefix_at_the_consensus_limit() {
        let mut h: Vec<_> = (1..=16385)
            .map(|height| json!({"confirmed_height":height}))
            .collect();
        h.push(json!({"in_mempool":true}));
        assert!(history_within_budget(&h, 16384, None));
        assert!(!history_within_budget(&h, 16385, Some(20000)));
        assert!(!history_within_budget(&h, 16384, Some(16383)));
    }
}

#[cfg(test)]
mod role_disclosure_tests {
    use super::*;

    #[test]
    fn revealing_a_role_excludes_only_its_own_pin() {
        let grant_key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let other_key = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        let grant = json!({"m":1, "pks":[grant_key, other_key]});
        let mut name = json!({"link":{"grant":{"p":crypto::object_id(&grant)}}});
        let check = |value: &Value| {
            check_disjoint(value, &Value::Null, &Value::Null, Some(("grant", &grant)))
        };
        assert_eq!(check(&name), Ok(()));
        // Another role's dormant quorum over a proper subset still collides.
        name["link"]["cred"] = json!({"p":crypto::object_id(&json!({"m":1,"pks":[other_key]}))});
        assert_eq!(check(&name), Err(INVALID.into()));
    }
}
