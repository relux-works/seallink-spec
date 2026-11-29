//! Domain checks consume only the presentation and the locally configured observation.
//! A path whose remaining checks have not been implemented is never an admission.
use crate::{ledger, wire};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashSet},
    path::Path,
};

type V = Value;
type R<T> = Result<T, String>;
const TODO: &str = "incomplete verifier path";
const MAIN: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
fn s(v: &V) -> &str {
    v.as_str().unwrap_or("")
}
fn array(v: &V) -> &[V] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn num(v: &V) -> Option<u64> {
    v.as_u64().filter(|n| *n < 1 << 53)
}
fn uint(v: &V, error: &str) -> R<u64> {
    num(v).ok_or_else(|| error.to_string())
}
fn guard(ok: bool, code: &str) -> R<()> {
    if ok { Ok(()) } else { Err(code.into()) }
}
fn hex32(v: &V) -> bool {
    s(v).len() == 64
        && s(v)
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hash(v: &V) -> String {
    hex::encode(Sha256::digest(wire::canonical(v)))
}
fn digest(v: &V) -> String {
    hex::encode(wire::tagged(s(&v["type"]), &wire::canonical(v)))
}
fn threshold(key: &V) -> V {
    json!({"m":1,"pks":[key]})
}
fn role_hash(pin: &V) -> Option<String> {
    if pin.is_string() {
        Some(hash(&threshold(pin)))
    } else {
        pin["p"].as_str().map(str::to_owned)
    }
}
fn regkey(o: &V) -> String {
    format!("{}:{}", s(&o["txid"]), o["vout"])
}
fn option<'a>(i: &'a V, cfg: &'a V, k: &str) -> &'a V {
    i.get(k).unwrap_or(&cfg[k])
}
fn depth(i: &V, cfg: &V) -> u64 {
    num(option(i, cfg, "required_depth"))
        .unwrap_or(1)
        .max(num(option(i, cfg, "operator_min_depth")).unwrap_or(1))
        .max(1)
}
fn current(v: &V, chain: &V) -> bool {
    v["height"] == chain["tip_height"] && v["hash"] == chain["tip_hash"]
}
fn matching_chain(p: &V, chain: &V) -> R<()> {
    guard(
        p["network"] == chain["network"] && p["genesis"] == chain["genesis"],
        "CHAIN_MISMATCH",
    )
}
pub fn observation(chain: &V, i: &V, cfg: &V, recheck: bool) -> R<()> {
    let net = option(i, cfg, "pinned_network").as_str().unwrap_or("main");
    let genesis = option(i, cfg, "pinned_genesis").as_str().unwrap_or(MAIN);

    let b = &chain["observation_bracket"];
    if option(i, cfg, "require_observation_bracket")
        .as_bool()
        .unwrap_or(true)
        || !b.is_null()
    {
        guard(
            b["consistent"] == true && current(&b["start"], chain) && current(&b["end"], chain),
            "CHAIN_OBSERVATION_VOID",
        )?;
        if let Some(initial) = b.get("initial_snapshot") {
            guard(
                current(&initial["start"], initial) && current(&initial["end"], initial),
                "CHAIN_OBSERVATION_VOID",
            )?;
        }
        if b["pre_effect_rechecked"] == true {
            guard(
                current(&b["pre_effect_start"], chain) && current(&b["pre_effect_end"], chain),
                "CHAIN_OBSERVATION_VOID",
            )?;
        }
    }
    if let Some(t) = chain.get("rebracket_tip") {
        guard(current(t, chain), "CHAIN_OBSERVATION_VOID")?;
    }
    guard(
        matches!(net, "main" | "regtest")
            && (net != "main" || genesis == MAIN)
            && chain["network"] == net
            && chain["genesis"] == genesis,
        "CHAIN_MISMATCH",
    )?;
    let h = uint(&chain["tip_height"], "CHAIN_UNHEALTHY")?;
    guard(
        hex32(&chain["tip_hash"])
            && chain["in_ibd"] == false
            && chain["txindex"] == true
            && chain["node_reachable"] == true
            && uint(&chain["best_header_height"], "CHAIN_UNHEALTHY")? <= h + 1,
        "CHAIN_UNHEALTHY",
    )?;
    let mut count = 0;
    for peer in array(&chain["comparison_peers"]) {
        if peer["healthy"] == true {
            let ph = uint(&peer["height"], "CHAIN_UNHEALTHY")?;
            guard(hex32(&peer["hash_at_tip"]), "CHAIN_UNHEALTHY")?;
            guard(
                ph <= h && peer["hash_at_tip"] == chain["tip_hash"],
                "CHAIN_NODE_DISAGREEMENT",
            )?;
            count += 1;
        }
    }
    guard(count > 0, "CHAIN_UNHEALTHY")?;
    let now = uint(&chain["now"], "CHAIN_CLOCK_ERROR")?;
    let wm = uint(&chain["clock_watermark"], "CHAIN_CLOCK_ERROR")?;
    let header = uint(&chain["tip_header_time"], "CHAIN_CLOCK_ERROR")?;
    let first = uint(&chain["tip_first_sight"], "CHAIN_CLOCK_ERROR")?;
    guard(
        now >= wm
            && header <= now + 600
            && !(net != "regtest" && chain["clock_source"] == "regtest_deterministic"),
        "CHAIN_CLOCK_ERROR",
    )?;
    let age = if num(option(i, cfg, "risk_class")) == Some(2) {
        5400
    } else {
        3600
    };
    guard(
        now.saturating_sub(first.min(header)) <= age,
        "CHAIN_TIP_STALE",
    )?;
    if recheck {
        if let Some(t) = chain.get("rebracket_tip") {
            let clock = num(&t["now"]).unwrap_or(now);
            let hdr = num(&t["header_time"]).unwrap_or(header);
            let seen = num(&t["first_sight"]).unwrap_or(first);
            guard(
                clock >= wm.max(now) && hdr <= clock + 600,
                "CHAIN_CLOCK_ERROR",
            )?;
            guard(
                clock.saturating_sub(seen.min(hdr)) <= age,
                "CHAIN_TIP_STALE",
            )?;
        }
    }
    Ok(())
}
// A supplied height does not by itself tie a transaction to the active chain.
pub fn confirmed(chain: &V, tx: &V, d: u64, missing: &str) -> R<u64> {
    let h = uint(&tx["confirmed_height"], missing)?;
    let tip = uint(&chain["tip_height"], "CHAIN_UNHEALTHY")?;
    guard(h <= tip, missing)?;
    guard(
        hex32(&tx["block_hash"]) && chain["blocks"][s(&tx["block_hash"])].as_u64() == Some(h),
        missing,
    )?;
    guard(tip - h + 1 >= d, "CHAIN_DEPTH_INSUFFICIENT")?;
    Ok(h)
}
fn spend_input<'a>(tx: &'a V, seal: &V) -> Option<&'a V> {
    array(&tx["inputs"])
        .iter()
        .find(|i| i["prev_txid"] == seal["txid"] && i["prev_vout"] == seal["vout"])
}
fn output<'a>(tx: &'a V, seal: &V) -> &'a V {
    &tx["outputs"][seal["vout"].to_string()]
}
fn wire_obj(root: &Path, obj: &V, kind: &str, cfg: &V) -> R<()> {
    let mut c = cfg.clone();
    c["expected_type"] = json!(kind);
    let p = obj.get("payload").unwrap_or(obj);
    guard(p["type"] == kind, "WIRE_TYPE")?;
    wire::verify(root, &wire::canonical(obj), &c)
}

pub fn run(runner: &str, i: &V, cfg: &V, root: &Path) -> Option<R<String>> {
    let result = inner(runner, i, cfg, root);
    if matches!(&result,Err(e) if e==TODO) {
        None
    } else {
        Some(result)
    }
}
pub fn auth_with_journal(
    runner: &str,
    i: &V,
    cfg: &V,
    root: &Path,
    journal: &mut V,
) -> Option<R<String>> {
    let mut inputs = i.clone();
    inputs["journal"] = journal.clone();
    let result = domains::with_journal(runner, &inputs, cfg, root, journal);
    if matches!(&result,Err(e) if e==TODO) {
        None
    } else {
        Some(result)
    }
}
pub fn invoke_with_journal(i: &V, cfg: &V, root: &Path, journal: &mut V) -> Option<R<String>> {
    let mut opts = i.clone();
    opts["journal"] = journal.clone();
    let result = domains::invocation(root, &i["chain"], &opts, cfg, journal);
    if matches!(&result,Err(e) if e==TODO) {
        None
    } else {
        Some(result)
    }
}
fn inner(runner: &str, i: &V, cfg: &V, root: &Path) -> R<String> {
    let c = &i["chain"];
    match runner {
        "init_verifier" => {
            let pins = option(i, cfg, "trusted_origin_issuer_pins");
            guard(
                pins.is_array()
                    && array(pins).iter().all(|p| {
                        p["name"].is_string()
                            && hex32(&p["registration"]["txid"])
                            && num(&p["registration"]["vout"]).is_some()
                            && p["owner_policy"].is_object()
                    }),
                "ORIGIN_UNVERIFIED",
            )?;
            let net = option(i, cfg, "pinned_network").as_str().unwrap_or("main");
            let genesis = option(i, cfg, "pinned_genesis").as_str().unwrap_or(MAIN);
            guard(
                net == "regtest" || (net == "main" && genesis == MAIN),
                "CHAIN_MISMATCH",
            )?;
            for p in array(pins) {
                guard(
                    wire::schema_valid(root, "schemas/common.schema.json#/$defs/NamePin", p)?,
                    "ORIGIN_UNVERIFIED",
                )?;
                ledger_policy(&p["owner_policy"])?;
            }
        }
        "chain_obs" => observation(c, i, cfg, i["rebracket"] == true)?,
        "seal" | "single_use_seal" => {
            observation(c, i, cfg, false)?;
            seal(
                c,
                &i["seal"],
                depth(i, cfg),
                if runner == "single_use_seal" {
                    Some((&i["use_txid"], &i["invocation_content_addr"]))
                } else {
                    None
                },
            )?;
        }
        "name_resolve" => {
            observation(c, i, cfg, false)?;
            let n = resolve(
                root,
                c,
                s(&i["name"]),
                &i["expected_registration"],
                &i["expected_owner_policy"],
                num(&i["at_height"]),
                i,
                cfg,
            )?;
            if let Some(role) = i["check_role"].as_str() {
                role_policy(&n, role, &i["presented_role_policy"], i, root, cfg)?;
            }
            if i["check_manifest"] == true {
                manifest(root, c, &n, i, &V::Null, cfg)?;
            }
        }
        "issuer_role" => {
            observation(c, i, cfg, false)?;
            issuer(
                root,
                c,
                &i["issuer_pin"],
                s(&i["role"]),
                &i["envelope"],
                uint(&i["anchor_height"], "CHAIN_FRAME_INVALID")?,
                i["resolve_at_tip"] == true,
                i,
                cfg,
            )?;
        }
        "origin_status" => return origin(root, c, &i["origin_bundle"], i, cfg),
        _ => return domains::run(runner, i, cfg, root),
    }
    Ok("ADMIT".into())
}
fn ledger_policy(p: &V) -> R<(Vec<u8>, Vec<u8>)> {
    ledger::compile(p).map_err(|e| e.to_string())
}
fn frames(tx: &V) -> R<Vec<V>> {
    let mut frames = vec![];
    let raw = if let Some(a) = tx["opreturns"].as_array() {
        a.iter()
            .map(|o| (&o["script_pubkey_hex"], num(&o["value_sat"])))
            .collect::<Vec<_>>()
    } else {
        let outputs = tx["outputs"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .map(|o| (&o["script_pubkey_hex"], num(&o["value_sat"])))
            .filter(|(spk, _)| s(spk).starts_with("6a"))
            .collect::<Vec<_>>();
        if let Some(raw) = tx["opreturn_hex"].as_str() {
            if raw.starts_with("6a05534c4e4b") {
                guard(
                    outputs.iter().any(|(spk, _)| s(spk) == raw),
                    "CHAIN_FRAME_INVALID",
                )?;
            }
        }
        outputs
    };
    for (s0, value) in raw {
        let bytes = hex::decode(s(s0)).map_err(|_| "CHAIN_FRAME_INVALID")?;
        if bytes.starts_with(&[0x6a, 5, b'S', b'L', b'N', b'K']) {
            guard(value == Some(0), "CHAIN_FRAME_INVALID")?;
            let f = ledger::decode_frame(&bytes).map_err(|_| "CHAIN_FRAME_INVALID")?;
            if !f.is_null() {
                frames.push(f);
            }
        }
    }
    Ok(frames)
}
fn anchor_frame(tx: &V, action: u8, commit: &str) -> R<()> {
    let f = frames(tx)?;
    guard(
        f.len() == 1 && f[0]["action"] == format!("0x{action:02x}") && f[0]["commitment"] == commit,
        "CHAIN_FRAME_INVALID",
    )
}
pub fn seal(chain: &V, p: &V, d: u64, single: Option<(&V, &V)>) -> R<()> {
    let (spk, script) = ledger_policy(&p["script_policy"])?;
    if single.is_some() {
        guard(
            p["script_policy"]["template"] == "single_use_1_of_2",
            "CHAIN_SCRIPT_UNSUPPORTED",
        )?;
    }
    let tx = &chain["txs"][s(&p["txid"])];
    confirmed(chain, tx, d, "SEAL_UNAVAILABLE")?;
    let o = output(tx, p);
    guard(
        o.is_object() && o["script_pubkey_hex"] == hex::encode(spk),
        "SEAL_UNAVAILABLE",
    )?;
    let Some(id) = o["spent_by_txid"].as_str() else {
        guard(o["absent_from_utxo"] != true, "SEAL_SPENT")?;
        return guard(single.is_none(), "SEAL_UNAVAILABLE");
    };
    let t = &chain["txs"][id];
    let input = spend_input(t, p).ok_or("SEAL_UNAVAILABLE")?;
    if t.get("confirmed_height").is_some() {
        confirmed(chain, t, 1, "SEAL_UNAVAILABLE")?;
    } else {
        guard(
            t["mempool"] == true || t["in_mempool"] == true,
            "SEAL_UNAVAILABLE",
        )?;
    }
    let Some((use_id, target)) = single else {
        return Err("SEAL_SPENT".into());
    };
    let w = array(&input["witness"]);
    guard(
        w.len() == 3 && w[2] == hex::encode(script) && strict_all(s(&w[0])) && w[1] == "",
        "SEAL_SPENT",
    )?;
    anchor_frame(t, 0x11, s(target)).map_err(|_| "SEAL_SPENT")?;
    guard(use_id == id, "SEAL_SPENT")?;
    confirmed(chain, t, d, "CHAIN_DEPTH_INSUFFICIENT")?;
    Ok(())
}
// BIP-66 strict ASN.1 INTEGER encoding with SIGHASH_ALL as the final byte.
fn strict_all(s: &str) -> bool {
    let Ok(b) = hex::decode(s) else { return false };
    if !(9..=73).contains(&b.len())
        || b[0] != 0x30
        || b[b.len() - 1] != 1
        || usize::from(b[1]) + 3 != b.len()
        || b[2] != 2
    {
        return false;
    }
    let r = b[3] as usize;
    if r == 0
        || r + 6 >= b.len()
        || b[4] & 128 != 0
        || (r > 1 && b[4] == 0 && b[5] & 128 == 0)
        || b[4 + r] != 2
    {
        return false;
    }
    let n = b[5 + r] as usize;
    n > 0
        && 7 + r + n == b.len()
        && b[6 + r] & 128 == 0
        && !(n > 1 && b[6 + r] == 0 && b[7 + r] & 128 == 0)
}
struct Update {
    raw: V,
    value: V,
    authored: bool,
    owner: V,
}
struct Name {
    name: String,
    reg: V,
    confirmed: Vec<Update>,
    pending: Vec<Update>,
    origin: V,
}
impl Name {
    fn head(&self) -> &Update {
        self.confirmed
            .last()
            .expect("resolve requires nonempty history")
    }
}
fn collect_x(v: &V, keys: &mut Vec<String>) {
    match v {
        V::String(k) if k.len() == 66 && (k.starts_with("02") || k.starts_with("03")) => {
            keys.push(k[2..].into())
        }
        V::Array(a) => a.iter().for_each(|i| collect_x(i, keys)),
        V::Object(a) => a.values().for_each(|i| collect_x(i, keys)),
        _ => {}
    }
}
fn disjoint(val: &V, owner: &V, expand: &V, extra: Option<&V>) -> R<()> {
    let mut keys = vec![];
    collect_x(owner, &mut keys);
    let mut pins = HashSet::new();
    let mut dormant = vec![];
    let nostr = val["nostr"]
        .as_str()
        .or_else(|| val["nostr"]["names"]["_"].as_str());
    if let Some(k) = nostr {
        keys.push(k.into())
    }
    for r in ["cred", "grant", "notary", "release"] {
        let pin = &val["link"][r];
        if pin.is_null() {
            continue;
        }
        let h = role_hash(pin).ok_or("NAME_VALUE_INVALID")?;
        guard(pins.insert(h.clone()), "NAME_VALUE_INVALID")?;
        if let Some(k) = pin.as_str() {
            keys.push(k.into())
        } else if let Some(p) = expand.get(r) {
            guard(hash(p) == h, "WIRE_SIGNATURE")?;
            keys.extend(array(&p["pks"]).iter().map(|v| s(v).to_string()));
        } else {
            dormant.push(h);
        }
    }
    if let Some(k) = extra {
        keys.push(s(k).into());
    }
    let mut distinct = HashSet::new();
    for k in keys {
        guard(
            !dormant.contains(&hash(&threshold(&json!(k)))) && distinct.insert(k),
            "NAME_VALUE_INVALID",
        )?;
    }
    Ok(())
}
fn parse_update(root: &Path, name: &str, u: &V, pinned: &V, prev: Option<&Update>) -> R<Update> {
    let err = "CHAIN_SCRIPT_UNSUPPORTED";
    let bytes = hex::decode(u["output_script_hex"].as_str().ok_or(err)?).map_err(|_| err)?;
    let parsed = ledger::parse_name(&bytes).map_err(|e| e.to_string())?;
    guard(parsed["op"] == u["op"] && parsed["name"] == name, err)?;
    let mut owner = u["owner_policy"].clone();
    if owner["kind"] == "unknown_unspent_spk" {
        guard(
            owner["spk_hex"] == parsed["trailing_script_pubkey"] && !pinned.is_null(),
            err,
        )?;
        owner = pinned.clone();
    }
    let (spk, _) = ledger_policy(&owner)?;
    guard(parsed["trailing_script_pubkey"] == hex::encode(spk), err)?;
    let val = parsed["value"].as_str().ok_or("NAME_VALUE_INVALID")?;
    let value = wire::parse(val.as_bytes()).map_err(|e| {
        if e == "WIRE_DUPLICATE" {
            e
        } else {
            "NAME_VALUE_INVALID".into()
        }
    })?;
    guard(value.is_object() && val.len() <= 520, "NAME_VALUE_INVALID")?;
    // Canonical byte comparison also rejects duplicate serialized members; casefold aliases have their own refusal.
    let props = value.as_object().unwrap();
    for k in props.keys() {
        let folded = k.replace('K', "k").replace('ſ', "s").to_ascii_lowercase();
        guard(
            k == &folded || !matches!(folded.as_str(), "link" | "m" | "nostr"),
            "WIRE_DUPLICATE",
        )?;
    }
    guard(
        wire::canonical(&value) == val.as_bytes(),
        "NAME_VALUE_INVALID",
    )?;
    guard(
        wire::schema_valid(root, "schemas/name-value.schema.json", &value)?,
        "NAME_VALUE_INVALID",
    )?;
    disjoint(&value, &owner, &V::Null, None)?;
    let authored = match prev {
        None => {
            guard(u["op"] == "NAME_FIRSTUPDATE", "NAME_HISTORY_UNAVAILABLE")?;
            u["firstupdate_self_funded"] == true
        }
        Some(p) => {
            let previn = &u["prev_input"];
            guard(
                u["op"] == "NAME_UPDATE"
                    && previn["txid"] == p.raw["txid"]
                    && previn["vout"] == p.raw["vout"],
                "NAME_HISTORY_UNAVAILABLE",
            )?;
            let sighashes = array(&previn["sighash_bytes"]);
            previn["witness_policy"] == p.owner
                && p.owner == owner
                && !sighashes.is_empty()
                && sighashes.iter().all(|e| e.as_u64() == Some(1))
        }
    };
    Ok(Update {
        raw: u.clone(),
        value,
        owner,
        authored,
    })
}
fn resolve(
    root: &Path,
    chain: &V,
    name: &str,
    reg: &V,
    owner: &V,
    at: Option<u64>,
    i: &V,
    cfg: &V,
) -> R<Name> {
    let mut lineage = &chain["names"][name];
    if at.is_some() && !reg.is_null() && lineage["registration"] != *reg {
        lineage = array(&chain["name_registrations"][name])
            .iter()
            .find(|l| l["registration"] == *reg)
            .unwrap_or(&V::Null);
    }
    guard(lineage.is_object(), "NAME_NOT_FOUND")?;
    if !owner.is_null() {
        ledger_policy(owner)?;
    }
    guard(
        reg.is_null() || lineage["registration"] == *reg,
        "NAME_OWNER_MISMATCH",
    )?;
    let h = at.unwrap_or(uint(&chain["tip_height"], "CHAIN_UNHEALTHY")?);
    let require_history = option(i, cfg, "require_history").as_bool().unwrap_or(true);
    if require_history {
        guard(
            lineage["history_truncated"] != true
                && num(&lineage["first_error_height"]).is_none_or(|n| n > h),
            "NAME_HISTORY_UNAVAILABLE",
        )?;
    }
    let raw = array(&lineage["updates"]);
    let mut confirmed: Vec<Update> = vec![];
    let mut origin = chain["registered_bindings"][regkey(&lineage["registration"])].clone();
    for u in raw {
        let uh = uint(&u["confirmed_height"], "NAME_HISTORY_UNAVAILABLE")?;
        if uh > h {
            continue;
        }
        guard(
            confirmed.len() < num(option(i, cfg, "max_history_steps")).unwrap_or(4096) as usize,
            "NAME_HISTORY_UNAVAILABLE",
        )?;
        if let Some(last) = confirmed.last() {
            guard(
                num(&last.raw["confirmed_height"]).is_some_and(|n| n <= uh),
                "NAME_HISTORY_UNAVAILABLE",
            )?;
        } else {
            guard(
                u["txid"] == lineage["registration"]["txid"]
                    && u["vout"] == lineage["registration"]["vout"],
                "NAME_HISTORY_UNAVAILABLE",
            )?;
        }
        let update = parse_update(root, name, u, owner, confirmed.last())?;
        let input = &u["prev_input"];
        let frame_auth = if let Some(last) = confirmed.last() {
            input["witness_policy"] == last.owner
                && !array(&input["sighash_bytes"]).is_empty()
                && array(&input["sighash_bytes"]).iter().all(|sig| sig == 1)
        } else {
            u["firstupdate_self_funded"] == true
        };
        if frame_auth {
            let f = frames(u)?;
            guard(f.len() <= 1, "CHAIN_FRAME_INVALID")?;
            if let Some(frame) = f.first() {
                if frame["action"] == "0x0b" {
                    guard(
                        num(&frame["h_c"]).is_some_and(|hc| hc <= uh),
                        "CHAIN_FRAME_INVALID",
                    )?;
                }
                if frame["critical_scope"] == "forward_only" || frame["action"] == "0x13" {
                    return Err("ORIGIN_STATUS_INCOMPLETE".into());
                }
            }
        }
        if update.authored {
            if let Some(oid) = update.value["link"].get("origin") {
                guard(origin.is_null() || origin == *oid, "ORIGIN_UNVERIFIED")?;
                origin = oid.clone();
            }
        }
        confirmed.push(update)
    }
    let last = confirmed.last().ok_or("NAME_NOT_FOUND")?;
    let expiry = num(&last.raw["confirmed_height"]).unwrap()
        + if chain["network"] == "regtest" {
            30
        } else {
            36000
        };
    guard(h < expiry, "NAME_EXPIRED")?;
    guard(
        owner.is_null() || last.owner == *owner,
        "NAME_OWNER_MISMATCH",
    )?;
    guard(
        !option(i, cfg, "require_writer").as_bool().unwrap_or(true) || last.authored,
        "NAME_WRITER_UNVERIFIED",
    )?;
    let mut pending = vec![];
    if at.is_none() {
        for u in array(&lineage["mempool_updates"]) {
            guard(u["unparseable"] != true, "NAME_HISTORY_UNAVAILABLE")?;
            pending.push(parse_update(root, name, u, owner, Some(last))?);
        }
    }
    Ok(Name {
        name: name.into(),
        reg: lineage["registration"].clone(),
        confirmed,
        pending,
        origin,
    })
}
fn manifest(root: &Path, chain: &V, n: &Name, i: &V, explicit: &V, cfg: &V) -> R<V> {
    let pin = &n.head().value["m"];
    guard(!pin.is_null(), "MANIFEST_UNAVAILABLE")?;
    let ca = s(&pin["h"]);
    let name = &n.name;
    let man = if !explicit.is_null() {
        explicit
    } else {
        i["manifests"]
            .get(ca)
            .or_else(|| i["manifests"].get(name))
            .or_else(|| chain["manifests"].get(ca))
            .ok_or("MANIFEST_UNAVAILABLE")?
    };
    guard(
        hash(man) == ca
            && man["seq"] == pin["s"]
            && man["owner"] == n.name
            && man["network"] == chain["network"],
        "MANIFEST_MISMATCH",
    )?;
    wire_obj(root, man, "seallink-manifest/1", cfg)?;
    disjoint(
        &n.head().value,
        &n.head().owner,
        &man["role_policies"],
        None,
    )?;
    for old in array(&i["journal"]["manifest_heads"]) {
        if old["name"] == n.name && old["reg_key"] == regkey(&n.reg) {
            let orphan = old["anchoring_txid"]
                .as_str()
                .is_some_and(|id| chain["txs"].get(id).is_none());
            if !orphan {
                guard(
                    num(&man["seq"]) > num(&old["seq"])
                        || (man["seq"] == old["seq"] && old["sha256"] == ca),
                    "MANIFEST_ROLLBACK",
                )?;
            }
        }
    }
    Ok(man.clone())
}
fn role_policy(n: &Name, role: &str, p: &V, i: &V, _root: &Path, _cfg: &V) -> R<V> {
    let pin = &n.head().value["link"][role];
    let mut policy = p.clone();
    if pin.is_string() {
        let k = threshold(pin);
        guard(p.is_null() || *p == k, "WIRE_SIGNATURE")?;
        policy = k;
    }
    guard(
        !policy.is_null() && role_hash(pin).as_deref() == Some(&hash(&policy)),
        "WIRE_SIGNATURE",
    )?;
    let mut expanded = json!({});
    expanded[role] = policy.clone();
    disjoint(&n.head().value, &n.head().owner, &expanded, None)?;
    if let Some(r) = num(&i["recent_block_height"]) {
        let base = n
            .confirmed
            .iter()
            .rposition(|u| num(&u.raw["confirmed_height"]).is_some_and(|h| h <= r))
            .ok_or("NAME_HISTORY_UNAVAILABLE")?;
        for u in &n.confirmed[base..] {
            guard(u.authored, "NAME_WRITER_UNVERIFIED")?;
            guard(u.owner == n.head().owner, "NAME_OWNER_MISMATCH")?;
            guard(
                role_hash(&u.value["link"][role]) == role_hash(pin),
                "NAME_ROLE_CHANGED",
            )?;
        }
    }
    if role == "grant" {
        for u in &n.pending {
            if u.authored {
                guard(
                    role_hash(&u.value["link"][role]) == role_hash(pin),
                    "NAME_ROLE_CHANGED",
                )?;
            }
        }
    }
    Ok(policy)
}
fn issuer(
    root: &Path,
    c: &V,
    p: &V,
    role: &str,
    env: &V,
    h: u64,
    live: bool,
    i: &V,
    cfg: &V,
) -> R<()> {
    let payload = &env["payload"];
    wire_obj(root, env, s(&payload["type"]), cfg)?;
    matching_chain(payload, c)?;
    let name = s(&p["name"]);
    let n = resolve(
        root,
        c,
        name,
        &p["registration"],
        &p["owner_policy"],
        (!live).then_some(h),
        i,
        cfg,
    )?;
    let sigpolicy = role_policy(&n, role, &p["role_policy"], i, root, cfg)?;
    guard(env["signatures"]["policy"] == sigpolicy, "WIRE_SIGNATURE")?;
    let mut past = None;
    let mut prev: Option<Update> = None;
    let line = if c["names"][name]["registration"] == p["registration"] {
        &c["names"][name]
    } else {
        array(&c["name_registrations"][name])
            .iter()
            .find(|l| l["registration"] == p["registration"])
            .ok_or("NAME_HISTORY_UNAVAILABLE")?
    };
    for u in array(&line["updates"]) {
        let up = parse_update(root, name, u, &p["owner_policy"], prev.as_ref())?;
        if let Some(pr) = prev.as_ref() {
            let witness = &u["prev_input"];
            if witness["witness_policy"] == pr.owner
                && !array(&witness["sighash_bytes"]).is_empty()
                && array(&witness["sighash_bytes"]).iter().all(|s| s == 1)
            {
                for f in frames(u)? {
                    if f["action"] == "0x0b" {
                        let cutoff = uint(&f["h_c"], "CHAIN_FRAME_INVALID")?;
                        if num(&u["confirmed_height"]).is_some_and(|a| a >= cutoff) {
                            let doc = json!({"type":"seallink-credential-break/1","genesis":c["genesis"],"issuer":{"name":name,"registration":p["registration"]},"role":role,"compromised_policy":sigpolicy,"name_input":{"txid":pr.raw["txid"],"vout":pr.raw["vout"]},"h_c":cutoff});
                            if digest(&doc) == f["commitment"] {
                                past = Some(past.map_or(cutoff, |n: u64| n.min(cutoff)));
                            }
                        }
                    }
                }
            }
        }
        prev = Some(up)
    }
    if let Some(cutoff) = past {
        guard(h < cutoff, "CRED_ISSUER_CLOSED")?;
    }
    if !n.origin.is_null() {
        return Err(
            if i["issuer_origin_bundle"].is_null() && i["origin_bundle"].is_null() {
                "ORIGIN_UNVERIFIED"
            } else {
                TODO
            }
            .into(),
        );
    }
    Ok(())
}
fn both(a: &V, b: &V) -> V {
    let (a, b) = if wire::canonical(a) < wire::canonical(b) {
        (a, b)
    } else {
        (b, a)
    };
    json!({"kind":"branch","template":"both_of_2","keys":{"a":a,"b":b}})
}
pub fn guardian_consistency(p: &V, previous: &V) -> R<()> {
    let size = uint(&p["revision_size"], "WIRE_INTEGER")?;
    guard((1..=32).contains(&size), "WIRE_INTEGER")?;
    let mut floor = 0;
    for event in [
        "routine_read",
        "effect_grant",
        "contract_assent",
        "custody_change",
    ] {
        let q = &p["quorums"][event];
        let n = uint(&q["num"], "WIRE_INTEGER")?;
        let d = uint(&q["den"], "WIRE_INTEGER")?;
        let min = uint(&q["min"], "WIRE_INTEGER")?;
        guard(
            n >= 1 && n <= d && d <= 32 && min >= 1 && min <= size,
            "WIRE_INTEGER",
        )?;
        let t = (n * size).div_ceil(d).max(min);
        guard(t >= floor, "WIRE_INTEGER")?;
        floor = t;
    }
    let mut nums = BTreeSet::new();
    for a in array(&p["slots"]) {
        guard(
            num(&a["slot"]).is_some_and(|n| n > 0 && n <= size && nums.insert(n)),
            "WIRE_INTEGER",
        )?;
    }
    guard(nums.len() as u64 == size, "WIRE_INTEGER")?;
    let mut keys = vec![];
    collect_x(&p["disposer_pk"], &mut keys);
    collect_x(&p["arbiter_pk"], &mut keys);
    guard(
        keys.iter().collect::<HashSet<_>>().len() == keys.len(),
        "ORIGIN_UNVERIFIED",
    )?;
    let b = both(&p["disposer_pk"], &p["arbiter_pk"]);
    ledger_policy(&b)?;
    let mut seals = HashSet::new();
    if let Some(roster) = p.get("roster_seal") {
        guard(roster["script_policy"] == b, "CHAIN_SCRIPT_UNSUPPORTED")?;
        seals.insert(regkey(roster));
    }
    if let Some(next) = p.get("next_roster_policy") {
        guard(*next == b, "CHAIN_SCRIPT_UNSUPPORTED")?;
    }
    let changed = !previous.is_null()
        && (previous["disposer_pk"] != p["disposer_pk"]
            || previous["arbiter_pk"] != p["arbiter_pk"]);
    for a in array(&p["slots"]) {
        if let Some(o) = a.get("vacant_utxo") {
            guard(seals.insert(regkey(o)), "ORIGIN_UNVERIFIED")?;
        }
        if changed {
            guard(a["action"] == "new_vacant", "CHAIN_SCRIPT_UNSUPPORTED")?;
        }
        if let Some(k) = a.get("new_vacant_policy") {
            guard(k == &b, "CHAIN_SCRIPT_UNSUPPORTED")?;
        }
    }
    if !previous.is_null() && p.get("effective_delay_blocks").is_some() {
        guard(
            num(&p["effective_delay_blocks"]) >= num(&previous["appointment_delay_blocks"]),
            "GUARDIAN_INACTIVE",
        )?;
    }
    Ok(())
}
fn pin_eq(a: &V, b: &V) -> bool {
    a.is_object()
        && b.is_object()
        && ["name", "registration", "owner_policy"]
            .iter()
            .all(|k| a[*k] == b[*k])
}
fn origin(root: &Path, c: &V, b: &V, i: &V, cfg: &V) -> R<String> {
    let env = &b["origin"];
    let p = &env["payload"];
    guard(!env.is_null(), "ORIGIN_UNVERIFIED")?;
    wire_obj(root, env, "seallink-origin/1", cfg)?;
    matching_chain(p, c)?;
    guard(
        array(option(i, cfg, "trusted_origin_issuer_pins"))
            .iter()
            .any(|t| pin_eq(t, &p["issuer"])),
        "ORIGIN_UNVERIFIED",
    )?;
    observation(c, i, cfg, false)?;
    let d = depth(i, cfg);
    let h = num(&i["at_height"]).unwrap_or(uint(&c["tip_height"], "CHAIN_UNHEALTHY")?);
    let gp = &p["guardian_policy"];
    let recovery = &p["name_recovery"];
    let bseal = &p["binding_seal"];
    let st = &p["status_seal"];
    if !gp.is_null() {
        guardian_consistency(gp, &V::Null)?;
    }
    if recovery["mode"] == "dual_party_delayed" {
        let both = both(&recovery["disposer_pk"], &recovery["arbiter_pk"]);
        ledger_policy(&both).map_err(|_| "ORIGIN_UNVERIFIED")?;
        guard(
            recovery["recovery_seal"]["script_policy"] == both,
            "ORIGIN_UNVERIFIED",
        )?;
    }
    let seals = [
        Some(bseal),
        Some(st),
        gp.get("roster_seal"),
        recovery.get("recovery_seal"),
    ];
    let mut outpoints = HashSet::new();
    for o in seals
        .into_iter()
        .flatten()
        .chain(array(&gp["slots"]).iter().map(|s| &s["vacant_utxo"]))
    {
        guard(outpoints.insert(regkey(o)), "ORIGIN_UNVERIFIED")?;
    }
    let a = &c["txs"][s(&b["origin_anchor_txid"])];
    let ha = confirmed(c, a, d, "ORIGIN_UNVERIFIED")?;
    guard(ha <= h, "ORIGIN_UNVERIFIED")?;
    anchor_frame(a, 9, &hash(env)).map_err(|_| "ORIGIN_UNVERIFIED")?;
    issuer(root, c, &p["issuer"], "cred", env, ha, false, i, cfg)?;
    for (o, is_spine) in seals.into_iter().flatten().map(|x| (x, true)).chain(
        array(&gp["slots"])
            .iter()
            .map(|s| (&s["vacant_utxo"], false)),
    ) {
        let tx = &c["txs"][s(&o["txid"])];
        let oh = confirmed(c, tx, d, "ORIGIN_STATUS_INCOMPLETE")?;
        guard(oh <= h, "ORIGIN_STATUS_INCOMPLETE")?;
        let policy = if is_spine {
            o["script_policy"].clone()
        } else {
            both(&gp["disposer_pk"], &gp["arbiter_pk"])
        };
        guard(
            output(tx, o)["script_pubkey_hex"] == hex::encode(ledger_policy(&policy)?.0),
            "CHAIN_SCRIPT_UNSUPPORTED",
        )?;
    }
    let bind = &b["name_binding"];
    let historical = i["historical_existence_only"] == true;
    if !bind.is_null() || !historical {
        guard(!bind.is_null(), "ORIGIN_BINDING_INVALID")?;
        wire_obj(root, bind, "seallink-name-binding/1", cfg)?;
        guard(
            bind["genesis"] == p["genesis"]
                && bind["network"] == p["network"]
                && bind["binding_mode"] == "initial"
                && bind["seq"] == 1
                && bind["origin_id"] == hash(p)
                && bind["name"] == p["claims"]["intended_name"]
                && bind["owner_policy"] == p["claims"]["intended_owner_policy"],
            "ORIGIN_BINDING_INVALID",
        )?;
        let bt = &c["txs"][s(&b["name_binding_txid"])];
        let bh = confirmed(c, bt, d, "ORIGIN_BINDING_INVALID")?;
        guard(
            bh <= h && bh > ha && spend_input(bt, bseal).is_some(),
            "ORIGIN_BINDING_INVALID",
        )?;
        let creation = output(&c["txs"][s(&bseal["txid"])], bseal);
        funding_witness(
            spend_input(bt, bseal).ok_or("ORIGIN_BINDING_INVALID")?,
            creation,
        )
        .map_err(|_| "ORIGIN_BINDING_INVALID")?;
        anchor_frame(bt, 12, &hash(bind)).map_err(|_| "ORIGIN_BINDING_INVALID")?;
        let name = s(&bind["name"]);
        let mut opts = i.clone();
        opts["require_writer"] = false.into();
        let n = resolve(
            root,
            c,
            name,
            &bind["registration"],
            &bind["owner_policy"],
            Some(bh),
            &opts,
            cfg,
        )?;
        let first = &n.confirmed[0];
        guard(
            first.value["link"]["origin"] == hash(p)
                && num(&first.raw["confirmed_height"]).is_some_and(|x| ha < x && x <= bh),
            "ORIGIN_BINDING_INVALID",
        )?;
        let registered = &c["registered_bindings"][regkey(&bind["registration"])];
        guard(
            registered.is_null() || registered == &bind["origin_id"],
            "ORIGIN_BINDING_INVALID",
        )?;
        if let Some(card) = b.get("card") {
            guard(
                card["kind"] == p["origin_class"] && card["name"] == bind["name"],
                "ORIGIN_UNVERIFIED",
            )?;
        }
    }
    if historical {
        return Ok(if gp.is_null() {
            "ADMIT_AUTONOMOUS"
        } else {
            "ADMIT_WARD"
        }
        .into());
    }
    let status = output(&c["txs"][s(&st["txid"])], st);
    if status["absent_from_utxo"] == true || status["spent_by_txid"].is_string() {
        let why = "ORIGIN_STATUS_INCOMPLETE";
        let id = s(&status["spent_by_txid"]);
        let tx = &c["txs"][id];
        guard(spend_input(tx, st).is_some(), why)?;
        let hh = confirmed(c, tx, d, why)?;
        if hh <= h {
            let rec = [b.get("capacity_record"), b.get("end_record")]
                .into_iter()
                .flatten()
                .find(|r| anchor_frame(tx, 9, &hash(r)).is_ok())
                .ok_or(why)?;
            let body = &rec["payload"];
            guard(
                body["origin_id"] == hash(p)
                    && body["status_prev_outpoint"]["txid"] == st["txid"]
                    && body["status_prev_outpoint"]["vout"] == st["vout"],
                why,
            )?;
            let cap_auth = p.get("capacity_authority").unwrap_or(&p["issuer"]);
            let authorized = if body["type"] == "seallink-end/1" {
                p.get("end_authority").unwrap_or(cap_auth)
            } else {
                cap_auth
            };
            guard(pin_eq(&body["issuer"], authorized), why)?;
            issuer(root, c, &body["issuer"], "cred", rec, hh, false, i, cfg)?;
            if body["type"] == "seallink-end/1" {
                return Err("SUBJECT_ENDED".into());
            }
            return Err(TODO.into());
        }
    }
    if !gp.is_null() && p["origin_class"] == "person" {
        let majority = uint(&b["opened_majority_unix"], "ORIGIN_STATUS_INCOMPLETE")?;
        let mut bytes = hex::decode(s(&b["majority_salt_hex"])).map_err(|_| "ORIGIN_UNVERIFIED")?;
        guard(bytes.len() == 32, "ORIGIN_UNVERIFIED")?;
        bytes.extend(wire::canonical(&json!({"majority_unix":majority})));
        guard(
            p["claims"]["majority_commitment"]
                == hex::encode(wire::tagged("seallink-clause/1", &bytes)),
            "ORIGIN_UNVERIFIED",
        )?;
    }
    if !gp.is_null() && p["origin_class"] == "person" {
        let t = uint(&b["opened_majority_unix"], "ORIGIN_STATUS_INCOMPLETE")?;
        let clock = &c["credible_utc_interval"];
        let (lo, hi) = if let Some(tm) = num(&i["at_time"]) {
            (tm, tm)
        } else {
            let t = array(clock);
            guard(t.len() == 2, "GUARDIAN_TIME_BOUNDARY")?;
            (
                uint(&t[0], "GUARDIAN_TIME_BOUNDARY")?,
                uint(&t[1], "GUARDIAN_TIME_BOUNDARY")?,
            )
        };
        guard(lo <= hi, "GUARDIAN_TIME_BOUNDARY")?;
        if lo < t {
            guard(
                hi < t && num(&c["tip_median_time_past"]).is_some_and(|mtp| mtp < t),
                "GUARDIAN_TIME_BOUNDARY",
            )?;
        } else if b["capacity_record"].is_null() && array(&b["recovery_bindings"]).is_empty() {
            return Err("GUARDIAN_TRANSFER_PENDING".into());
        }
    }
    let closures = &i["journal"]["closures"];
    if closures.get(format!("origin:{}", hash(p))).is_some() {
        return Err("SUBJECT_ENDED".into());
    }
    if gp.is_null()
        && recovery["mode"] == "none"
        && b["capacity_record"].is_null()
        && b["end_record"].is_null()
        && array(&b["recovery_bindings"]).is_empty()
        && array(&b["voluntary_rebind_bindings"]).is_empty()
    {
        let n = resolve(
            root,
            c,
            s(&bind["name"]),
            &bind["registration"],
            &bind["owner_policy"],
            num(&i["at_height"]),
            i,
            cfg,
        )?;
        guard(n.origin == hash(p), "ORIGIN_BINDING_INVALID")?;
        return Ok("ADMIT_AUTONOMOUS".into());
    }
    // Roster revision and governed recovery require walking their complete spines.
    Err(TODO.into())
}
#[path = "verifier/domains.rs"]
mod domains;

#[cfg(test)]
mod tests {
    use super::*;
    fn view() -> Value {
        let id = "01".repeat(32);
        let tip = json!({"height":80,"hash":id});
        json!({"network":"main","genesis":MAIN,"tip_height":80,"tip_hash":id,
        "in_ibd":false,"txindex":true,"node_reachable":true,"best_header_height":81,
        "clock_watermark":7000,"now":10000,"tip_header_time":9100,"tip_first_sight":9900,
        "comparison_peers":[{"id":"independent","healthy":true,"height":80,"hash_at_tip":id}],
        "observation_bracket":{"consistent":true,"start":tip,"end":tip}})
    }
    // An otherwise healthy peer cannot rescue an inconsistent reading node bracket.
    #[test]
    fn bracket_precedes_peer_and_network() {
        let mut c = view();
        let opt = json!({});
        assert_eq!(observation(&c, &opt, &opt, false), Ok(()));
        c["observation_bracket"]["consistent"] = false.into();
        c["network"] = "regtest".into();
        c["comparison_peers"][0]["height"] = 100.into();
        assert_eq!(
            observation(&c, &opt, &opt, false),
            Err("CHAIN_OBSERVATION_VOID".into())
        );
    }
    // Risk class changes the dual-age ceiling; a later recheck may not regress the decision clock.
    #[test]
    fn recheck_clock_and_risk_age() {
        let mut c = view();
        let opt = json!({});
        c["tip_first_sight"] = 6000.into();
        assert_eq!(
            observation(&c, &opt, &opt, false),
            Err("CHAIN_TIP_STALE".into())
        );
        let relaxed = json!({"risk_class":2});
        assert_eq!(observation(&c, &relaxed, &opt, false), Ok(()));
        c["rebracket_tip"] = json!({"hash":c["tip_hash"],"height":80,"now":9999});
        assert_eq!(
            observation(&c, &relaxed, &opt, true),
            Err("CHAIN_CLOCK_ERROR".into())
        );
    }
    // A height appearing in an active snapshot is insufficient: the transaction's own block hash must match.
    #[test]
    fn confirmation_requires_named_active_block() {
        let mut c = view();
        let id = "82".repeat(32);
        c["blocks"] = json!({id.clone():79});
        let t = json!({"confirmed_height":79,"block_hash":id});
        assert_eq!(confirmed(&c, &t, 2, "SEAL_UNAVAILABLE"), Ok(79));
        assert_eq!(
            confirmed(&c, &t, 3, "SEAL_UNAVAILABLE"),
            Err("CHAIN_DEPTH_INSUFFICIENT".into())
        );
        assert_eq!(
            confirmed(&c, &json!({"confirmed_height":79}), 1, "SEAL_UNAVAILABLE"),
            Err("SEAL_UNAVAILABLE".into())
        );
        c["blocks"][id] = 75.into();
        assert_eq!(
            confirmed(&c, &t, 1, "SEAL_UNAVAILABLE"),
            Err("SEAL_UNAVAILABLE".into())
        );
    }
    // A terminal SIGHASH_ALL byte does not authenticate malformed DER, redundant sign padding or another sighash mode.
    #[test]
    fn strict_signature_encoding() {
        assert!(strict_all("300602010102010101"));
        for s in [
            "300602010102010181",
            "300602018002010101",
            "30070202000102010101",
            "300602010102000101",
            "30060201",
        ] {
            assert!(!strict_all(s), "{s}");
        }
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    fn key(n: u8) -> k256::schnorr::SigningKey {
        k256::schnorr::SigningKey::from_bytes(&[n; 32]).unwrap()
    }
    fn pk(k: &k256::schnorr::SigningKey) -> String {
        hex::encode(k.verifying_key().to_bytes())
    }
    fn signed(payload: V, k: &k256::schnorr::SigningKey) -> V {
        let digest = wire::tagged(s(&payload["type"]), &wire::canonical(&payload));
        let sig = k.sign_raw(&digest, &[0x42; 32]).unwrap();
        json!({"payload":payload,"signatures":{"policy":{"pks":[pk(k)],"m":1},"sigs":[{"pk":pk(k),"sig":hex::encode(sig.to_bytes())}]}})
    }
    // A fully signed zero-tx cognitive grant can reserve one start. The exact retry
    // stays uncertain and a separately signed over-budget request cannot advance the journal.
    #[test]
    fn one_window_grant_reserves_once() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let (grant_key, caller, owner, executor) = (key(4), key(5), key(7), key(8));
        let name = "id/station";
        let target = "station:id/station:slot";
        let genesis = MAIN;
        let reg = json!({"txid":"12".repeat(32),"vout":0});
        let owner = json!({"kind":"key","pk":format!("02{}",pk(&owner))});
        let issuer = json!({"name":name,"registration":reg,"owner_policy":owner,"role_policy":threshold(&json!(pk(&grant_key)))});
        let node = json!({"name":name,"key":pk(&executor)});
        let h = 600000;
        let recent = "81".repeat(32);
        let grant = signed(
            json!({"type":"seallink-grant/1","network":"main","genesis":genesis,"issuer":issuer,"executor":node,"recipient":{"mode":"key","key":pk(&caller)},"revocation":{"mode":"window_only"},"recent_block":recent,"not_before_height":h,"not_after_height":h+10,"capabilities":[{"action":"agent/brief","target":target,"quotas":[{"kind":"seallink/count","max":"1","unit":"starts","resource":target,"window":"term"}]}]}),
            &grant_key,
        );
        let grant_id = hash(&grant["payload"]);
        let invoke = signed(
            json!({"type":"seallink-invocation/1","network":"main","genesis":genesis,"executor":node,"action":"agent/brief","target":target,"arguments":{"task_id":"one","brief_sha256":"78".repeat(32),"max_duration_sec":"5"},"proof_path":[{"grant_id":grant_id}],"iat":10000,"exp":10100,"nonce":"13".repeat(32)}),
            &caller,
        );
        let val = wire::canonical(&json!({"link":{"grant":pk(&grant_key)}}));
        let mut spk = vec![0x52, name.len() as u8];
        spk.extend(name.as_bytes());
        spk.extend([20]);
        spk.extend([1; 20]);
        if val.len() > 75 {
            spk.push(0x4c)
        }
        spk.push(val.len() as u8);
        spk.extend(val);
        spk.extend([0x6d, 0x6d]);
        spk.extend(ledger_policy(&owner).unwrap().0);
        let tip = json!({"height":h,"hash":recent});
        let c = json!({"network":"main","genesis":genesis,"tip_height":h,"tip_hash":recent,"in_ibd":false,"node_reachable":true,"txindex":true,"best_header_height":h,"now":10001,"clock_watermark":10000,"tip_header_time":9999,"tip_first_sight":10000,"comparison_peers":[{"id":"p","healthy":true,"height":h,"hash_at_tip":recent}],"observation_bracket":{"consistent":true,"start":tip,"end":tip,"pre_effect_start":tip,"pre_effect_end":tip,"pre_effect_rechecked":true},"blocks":{recent.clone():h},"names":{name:{"registration":reg,"updates":[{"op":"NAME_FIRSTUPDATE","txid":reg["txid"],"vout":0,"owner_policy":owner,"confirmed_height":h-2,"output_script_hex":hex::encode(spk),"firstupdate_self_funded":true}]}}});
        let mut i = json!({"chain":c,"invocation":invoke,"bundle":{"grants":[grant]},"executor_cfg":{"key":pk(&executor),"name":name,"pin":{"name":name,"owner_policy":owner,"registration":reg},"actions":["agent/brief"]},"allow_window_only":true});
        let cfg = crate::harness::config("core", &i);
        let mut j = json!({"journal_id":"ef".repeat(32)});
        assert_eq!(
            invoke_with_journal(&i, &cfg, &root, &mut j),
            Some(Ok("ADMIT".into()))
        );
        let once = j.clone();
        assert_eq!(j["pos"], 1);
        assert_eq!(j["entries"][0]["body"]["reservations"][0]["amount"], "1");
        assert_eq!(
            invoke_with_journal(&i, &cfg, &root, &mut j),
            Some(Ok("UNCERTAIN".into()))
        );
        assert_eq!(j, once);
        let mut p = i["invocation"]["payload"].clone();
        p["nonce"] = "14".repeat(32).into();
        i["invocation"] = signed(p, &caller);
        assert_eq!(
            invoke_with_journal(&i, &cfg, &root, &mut j),
            Some(Err("QUOTA_EXCEEDED".into()))
        );
        assert_eq!(j, once);
        // A provisional receipt retains the complete reservation. A separately signed
        // terminal receipt can release it exactly once; repeating or contradicting the
        // terminal receipt never changes the balance or the witness a second time.
        let line = json!({"account":"own","kind":"seallink/count","resource":target,"unit":"starts","window":"term","reserved":"1","settled":"1","released":"0"});
        let rp = json!({"type":"seallink-receipt/1","network":"main","genesis":genesis,"executor_name":name,"invocation_id":once["entries"][0]["body"]["invocation_id"],"grant_id":grant_id,"action":"agent/brief","outcome":"uncertain","tip_height":h,"tip_hash":recent,"recorded_at":10002,"settlements":[line]});
        let provisional = signed(rp.clone(), &executor);
        assert_eq!(
            commit_with_journal(&i, &cfg, &root, &mut j, &provisional),
            Some(Ok("ADMIT".into()))
        );
        assert_eq!(j["pos"], 2);
        let pending = j.clone();
        assert_eq!(
            commit_with_journal(&i, &cfg, &root, &mut j, &provisional),
            Some(Ok("ADMIT".into()))
        );
        assert_eq!(j, pending);
        let mut terminal = rp.clone();
        terminal["outcome"] = "executed".into();
        terminal["recorded_at"] = 10003.into();
        terminal["result_sha256"] = "18".repeat(32).into();
        terminal["settlements"][0]["settled"] = "0".into();
        terminal["settlements"][0]["released"] = "1".into();
        let t = signed(terminal.clone(), &executor);
        assert_eq!(
            commit_with_journal(&i, &cfg, &root, &mut j, &t),
            Some(Ok("ADMIT".into()))
        );
        assert_eq!(j["quotas_used"][0]["used"], 0);
        assert_eq!(j["pos"], 3);
        assert_eq!(j["receipt_store"][hash(&t)], t);
        let finalized = j.clone();
        assert_eq!(
            commit_with_journal(&i, &cfg, &root, &mut j, &t),
            Some(Ok("ADMIT".into()))
        );
        terminal["recorded_at"] = 10004.into();
        let conflict = signed(terminal, &executor);
        assert_eq!(
            commit_with_journal(&i, &cfg, &root, &mut j, &conflict),
            Some(Err("INVOKE_REPLAY".into()))
        );
        assert_eq!(j, finalized);
    }
}

/// Resolves the pinned owner's confirmed manifest and active binding.
pub fn bound_manifest(root: &Path, chain: &V, pin: &V, i: &V, cfg: &V) -> R<V> {
    observation(chain, i, cfg, false)?;
    let n = resolve(
        root,
        chain,
        s(&pin["name"]),
        &pin["registration"],
        &pin["owner_policy"],
        None,
        i,
        cfg,
    )?;
    domains::gate(root, chain, &n, i, cfg, false)?;
    manifest(root, chain, &n, i, &V::Null, cfg)
}
/// Checks the requested policy against the confirmed name, including grant-role
/// retirement. A caller validating a signed record also needs its height and compromise check.
pub fn bound_role(root: &Path, chain: &V, pin: &V, role: &str, p: &V, i: &V, cfg: &V) -> R<()> {
    observation(chain, i, cfg, false)?;
    let n = resolve(
        root,
        chain,
        s(&pin["name"]),
        &pin["registration"],
        &pin["owner_policy"],
        None,
        i,
        cfg,
    )?;
    domains::gate(root, chain, &n, i, cfg, false)?;
    role_policy(&n, role, p, i, root, cfg)?;
    Ok(())
}

/// Profile-W projection for a validated full-node transaction. The previous
/// program authenticates the last witness element before we inspect signature
/// flags. Ledger consensus has already executed the witness script.
fn funding_witness(input: &V, prev: &V) -> R<()> {
    const E: &str = "CHAIN_TX_CONSTRUCTION";
    guard(input["script_sig_hex"] == "", E)?;
    let w = array(&input["witness"]);
    let spk = hex::decode(s(&prev["script_pubkey_hex"])).map_err(|_| E)?;
    if spk.starts_with(&[0, 20]) && spk.len() == 22 {
        guard(w.len() == 2 && strict_all(s(&w[0])), E)?;
        let key = hex::decode(s(&w[1])).map_err(|_| E)?;
        guard(
            key.len() == 33
                && k256::PublicKey::from_sec1_bytes(&key).is_ok()
                && ripemd::Ripemd160::digest(Sha256::digest(&key))[..] == spk[2..],
            E,
        )?;
    } else if spk.starts_with(&[0, 32]) && spk.len() == 34 {
        guard(w.len() >= 2, E)?;
        let script = hex::decode(s(w.last().ok_or(E)?)).map_err(|_| E)?;
        guard(Sha256::digest(&script)[..] == spk[2..], E)?;
        let stack = &w[..w.len() - 1];
        // Supported v1 spending branches use only DER-ALL signatures, NULLDUMMY and selectors.
        guard(
            stack.iter().any(|x| strict_all(s(x)))
                && stack
                    .iter()
                    .all(|x| strict_all(s(x)) || x == "" || x == "01"),
            E,
        )?;
    } else {
        return Err(E.into());
    }
    Ok(())
}

fn witness_tx(c: &V, tx: &V) -> R<()> {
    guard(!array(&tx["inputs"]).is_empty(), "CHAIN_TX_CONSTRUCTION")?;
    for input in array(&tx["inputs"]) {
        let parent = &c["txs"][s(&input["prev_txid"])];
        let o = &parent["outputs"][input["prev_vout"].to_string()];
        funding_witness(input, o)?;
    }
    Ok(())
}

/// Authenticates the root issuance preimage, active transaction membership,
/// recency, native witness construction and exact seal+1 linkage. Callers must
/// separately resolve issuer authority and evaluate the seal's current spend state.
pub fn root_anchor(root: &Path, c: &V, grant: &V, step: &V, cfg: &V) -> R<u64> {
    let first = &grant["payload"];
    let rev = &first["revocation"];
    wire_obj(root, grant, "seallink-grant/1", cfg)?;
    matching_chain(first, c)?;
    guard(
        step["grant_id"] == hash(first) && first.get("parent").is_none(),
        "CHAIN_FRAME_INVALID",
    )?;
    let r = num(&c["blocks"][s(&first["recent_block"])]);
    let tx = &c["txs"][s(&step["issuance_txid"])];
    let mut prep = json!({"type":"seallink-issuance/1","genesis":first["genesis"],"grant_id":hash(first),"grant_content_addr":hash(grant)});
    if let Some(id) = first.get("contract_id") {
        prep["contract_id"] = id.clone();
    }
    let fs = frames(tx)?;
    guard(fs.len() == 1, "CHAIN_FRAME_INVALID")?;
    let target = digest(&prep);
    if fs[0]["action"] == "0x02" {
        let proof = &step["batch_proof"];
        guard(proof["leaf_digest"] == target, "CHAIN_FRAME_INVALID")?;
        ledger::merkle_proof(proof, s(&fs[0]["commitment"]), 16)
            .map_err(|_| "CHAIN_FRAME_INVALID")?;
    } else {
        anchor_frame(tx, 1, &target)?;
    }
    let a = confirmed(
        c,
        tx,
        depth(&V::Null, cfg).max(num(&first["min_depth"]).unwrap_or(1)),
        "CHAIN_FRAME_INVALID",
    )?;
    let rh = r.ok_or("CHAIN_RECENCY_INVALID")?;
    guard(rh < a && a <= rh + 432, "CHAIN_RECENCY_INVALID")?;
    let q = &rev["seal"];
    let linked = json!({"txid":q["txid"],"vout":uint(&q["vout"],"CHAIN_TX_CONSTRUCTION")?+1});
    guard(
        rev["construction"] == "W"
            && spend_input(tx, &linked).is_some()
            && spend_input(tx, q).is_none(),
        "CHAIN_TX_CONSTRUCTION",
    )?;
    let creation = &c["txs"][s(&q["txid"])];
    witness_tx(c, creation)?;
    witness_tx(c, tx)?;
    let ch = confirmed(c, creation, depth(&V::Null, cfg), "SEAL_UNAVAILABLE")?;
    guard(ch <= a, "CHAIN_TX_CONSTRUCTION")?;
    for inp in array(&tx["inputs"]) {
        if inp["prev_txid"] == linked["txid"] && inp["prev_vout"] == linked["vout"] {
            continue;
        }
        let hprev = confirmed(
            c,
            &c["txs"][s(&inp["prev_txid"])],
            1,
            "CHAIN_TX_CONSTRUCTION",
        )?;
        guard(hprev < a, "CHAIN_TX_CONSTRUCTION")?;
    }

    guard(
        output(creation, q)["script_pubkey_hex"]
            == hex::encode(ledger_policy(&q["script_policy"])?.0),
        "CHAIN_SCRIPT_UNSUPPORTED",
    )?;
    Ok(a)
}
#[path = "verifier/settlement.rs"]
mod settlement;
pub fn commit_with_journal(
    i: &V,
    cfg: &V,
    root: &Path,
    journal: &mut V,
    receipt: &V,
) -> Option<R<String>> {
    let result = settlement::commit(root, i, cfg, journal, receipt);
    if matches!(&result,Err(e) if e==TODO) {
        None
    } else {
        Some(result)
    }
}

/// The origin identifier associated with an authenticated registration, even
/// after a later update omits the origin link. This identifier alone is not a
/// certified capacity or class.
pub fn bound_origin_id(root: &Path, chain: &V, pin: &V, i: &V, cfg: &V) -> R<V> {
    observation(chain, i, cfg, false)?;
    let n = resolve(
        root,
        chain,
        s(&pin["name"]),
        &pin["registration"],
        &pin["owner_policy"],
        None,
        i,
        cfg,
    )?;
    Ok(n.origin)
}
pub fn bound_origin_gate(
    root: &Path,
    chain: &V,
    pin: &V,
    i: &V,
    cfg: &V,
    forbid_ward: bool,
) -> R<()> {
    observation(chain, i, cfg, false)?;
    let n = resolve(
        root,
        chain,
        s(&pin["name"]),
        &pin["registration"],
        &pin["owner_policy"],
        None,
        i,
        cfg,
    )?;
    domains::gate(root, chain, &n, i, cfg, forbid_ward)
}

pub fn observe(runner: &str, i: &V, cfg: &V, root: &Path) -> Option<V> {
    if runner == "origin_status" && i["historical_existence_only"] != true {
        let b = &i["origin_bundle"];
        let v = origin(root, &i["chain"], b, i, cfg).ok()?;
        if v == "ADMIT_AUTONOMOUS"
            && b["origin"]["payload"]["name_recovery"]["mode"] == "none"
            && b["capacity_record"].is_null()
        {
            let bind = &b["name_binding"];
            return Some(
                json!({"binding_id":hash(bind),"active_name":bind["name"],"effective_binding":bind,"verdict":v}),
            );
        }
    }
    None
}

#[cfg(test)]
mod frame_tests {
    use super::*;
    // A script hint cannot attest its output amount. Either of the two quantified
    // ChainView forms can corroborate zero; both nonzero and absent evidence fail.
    #[test]
    fn frame_requires_amount() {
        let id = "a1".repeat(32);
        let spk = format!("6a05534c4e4b092201{id}00");
        for t in [
            json!({"opreturn_hex":spk}),
            json!({"opreturn_hex":spk,"outputs":{"4":{"script_pubkey_hex":spk,"value_sat":1}}}),
        ] {
            assert_eq!(anchor_frame(&t, 9, &id), Err("CHAIN_FRAME_INVALID".into()));
        }
        for t in [
            json!({"opreturn_hex":spk,"outputs":{"4":{"script_pubkey_hex":spk,"value_sat":0}}}),
            json!({"opreturns":[{"script_pubkey_hex":spk,"value_sat":0,"vout":4}]}),
        ] {
            assert_eq!(anchor_frame(&t, 9, &id), Ok(()));
        }
    }
}
