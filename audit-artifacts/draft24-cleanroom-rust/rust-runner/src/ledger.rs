pub mod delegation;
mod direct;
mod script;
use crate::Outcome;
pub use direct::{batch_verify, direct};
pub use script::{compile, name_prefix, name_prefix_raw, valid_key};
use serde_json::{json, Value};
use std::collections::HashSet;

const MAIN: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
const FRAME: &str = "CHAIN_FRAME_INVALID";
const W: &str = "CHAIN_TX_CONSTRUCTION";
const VOID: &str = "CHAIN_OBSERVATION_VOID";
const HEALTH: &str = "CHAIN_UNHEALTHY";
const CLOCK: &str = "CHAIN_CLOCK_ERROR";
fn uint(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| *n < 1 << 53)
}
fn hash(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| {
        s.len() == 64
            && s.bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    })
}
pub fn output(tx: &Value, vout: u64) -> Option<&Value> {
    match &tx["outputs"] {
        Value::Array(a) => a.get(usize::try_from(vout).ok()?),
        Value::Object(m) => m.get(&vout.to_string()),
        _ => None,
    }
}
fn depth(chain: &Value, tx: &Value) -> Option<u64> {
    let h = uint(&tx["confirmed_height"])?;
    let tip = uint(&chain["tip_height"])?;
    (tip >= h && uint(&chain["blocks"][hash(&tx["block_hash"])?]) == Some(h)).then(|| tip - h + 1)
}
pub fn funding_heights(
    chain: &Value,
    tx: &Value,
    anchor_h: u64,
    same_height_allowed: &[(&str, u64)],
) -> Result<(), String> {
    let ins = tx["inputs"].as_array().filter(|a| !a.is_empty()).ok_or(W)?;
    for i in ins {
        let id = hash(&i["prev_txid"]).ok_or(W)?;
        let v = i["prev_vout"].as_u64().ok_or(W)?;
        let prev = &chain["txs"][id];
        let h = uint(&prev["confirmed_height"]).ok_or(W)?;
        if depth(chain, prev).is_none()
            || output(prev, v).is_none()
            || h > anchor_h
            || (h == anchor_h && !same_height_allowed.contains(&(id, v)))
        {
            return Err(W.into());
        }
    }
    Ok(())
}
pub use script::selector;
pub fn witness_profile(chain: &Value, tx: &Value) -> Result<(), String> {
    let ins = tx["inputs"].as_array().filter(|a| !a.is_empty()).ok_or(W)?;
    if ins.iter().all(|i| script::input_ok(chain, i)) {
        Ok(())
    } else {
        Err(W.into())
    }
}
pub fn decode_frame(b: &[u8]) -> Result<Value, String> {
    if b.starts_with(b"\x6a\x05SLSC") {
        return Ok(Value::Null);
    }
    if !(9..=83).contains(&b.len())
        || !b.starts_with(b"\x6a\x05SLNK")
        || b[7] as usize != b.len() - 8
    {
        return Err(FRAME.into());
    }
    let a = b[6];
    let action = format!("0x{a:02x}");
    let p = &b[8..];
    if (0x15..=0x1f).contains(&a) {
        return Ok(json!({"action":action,"critical_scope":"forward_only"}));
    }
    if a == 0 || a == 6 || a > 0x2f || p[0] != 1 {
        return Err(FRAME.into());
    }
    let mut v = if matches!(a, 11 | 12 | 19) {
        let n = match a {
            11 => 42,
            12 => 70,
            _ => 74,
        };
        if p.len() != n || p[n - 1] != 0 {
            return Err(FRAME.into());
        }
        let mut v = json!({"loc_type":"0x00"});
        if a == 11 {
            v["h_c"] = json!(u64::from_le_bytes(p[33..41].try_into().unwrap()));
        } else if a == 12 {
            v["reg_txid"] = json!(hex::encode(&p[33..65]));
            v["reg_vout"] = json!(u32::from_le_bytes(p[65..69].try_into().unwrap()));
        } else {
            v["b2_reg_txid"] = json!(hex::encode(&p[33..65]));
            v["b2_reg_vout"] = json!(u32::from_le_bytes(p[65..69].try_into().unwrap()));
            v["delay_blocks"] = json!(u32::from_le_bytes(p[69..73].try_into().unwrap()));
        }
        v
    } else {
        if !matches!(p.len(), 34 | 66) {
            return Err(FRAME.into());
        }
        let loc = p[33];
        if (loc == 0) != (p.len() == 34)
            || loc > 5
            || loc == 2 && a != 2 && a < 0x20
            || matches!(a, 0x0e | 0x10 | 0x11) && loc != 0
        {
            return Err(FRAME.into());
        }
        let mut v = json!({"loc_type":format!("0x{loc:02x}")});
        if loc != 0 {
            v["pointer"] = json!(hex::encode(&p[34..]));
        }
        v
    };
    v["action"] = json!(action);
    v["version"] = json!(1);
    v["commitment"] = json!(hex::encode(&p[1..33]));
    if a >= 0x20 {
        v["advisory"] = json!(true);
    }
    Ok(v)
}
/// Recognize a SLNK discriminator even if its enclosing push is malformed.
/// The descriptor and the value are then independently checked by decode_frame.
pub fn slnk(b: &[u8]) -> bool {
    if b.first() != Some(&0x6a) {
        return false;
    }
    let start = match b.get(1) {
        Some(0x4c) => 3,
        Some(0x4d) => 4,
        Some(0x4e) => 6,
        _ => 2,
    };
    b.get(start..start + 4) == Some(b"SLNK")
}
pub fn frame_from_tx(tx: &Value) -> Result<Value, String> {
    fn item(o: &Value) -> Result<Option<(String, Value)>, String> {
        let raw = o["script_pubkey_hex"].as_str().ok_or(FRAME)?;
        let b = hex::decode(raw).map_err(|_| FRAME)?;
        if !slnk(&b) {
            return Ok(None);
        }
        if o["value_sat"].as_u64() != Some(0) {
            return Err(FRAME.into());
        }
        Ok(Some((raw.to_owned(), decode_frame(&b)?)))
    }
    let mut indexed = None;
    let mut inspect = |i: u64, o: &Value| -> Result<(), String> {
        if let Some(frame) = item(o)? {
            if indexed.replace((i, frame)).is_some() {
                return Err(FRAME.into());
            }
        }
        Ok(())
    };
    if let Some(m) = tx["outputs"].as_object() {
        for (k, o) in m {
            inspect(k.parse().map_err(|_| FRAME)?, o)?;
        }
    }
    if let Some(a) = tx["outputs"].as_array() {
        for (i, o) in a.iter().enumerate() {
            inspect(i as u64, o)?;
        }
    }
    let mut projected = None;
    if let Some(a) = tx["opreturns"].as_array() {
        for o in a {
            if let Some(frame) = item(o)? {
                if let Some(i) = o["vout"].as_u64() {
                    if let Some(exact) = output(tx, i) {
                        if exact["script_pubkey_hex"] != o["script_pubkey_hex"]
                            || exact["value_sat"] != o["value_sat"]
                        {
                            return Err(FRAME.into());
                        }
                    }
                    if indexed.as_ref().is_some_and(|(k, _)| *k != i) {
                        return Err(FRAME.into());
                    }
                }
                if projected.replace(frame).is_some() {
                    return Err(FRAME.into());
                }
            }
        }
    }
    let actual = match (projected, indexed) {
        (Some(p), Some((_, v))) if p != v => return Err(FRAME.into()),
        (_, Some((_, p))) => Some(p),
        _ => None,
    };
    if let Some((_, frame)) = actual {
        return Ok(frame);
    }
    if let Some(raw) = tx["opreturn_hex"].as_str() {
        let b = hex::decode(raw).map_err(|_| FRAME)?;
        // A malformed bare frame is admissible negative evidence, but valid
        // bytes alone carry neither a value nor proof that a vout exists.
        decode_frame(&b)?;
        return Err(FRAME.into());
    }
    Err(FRAME.into())
}
pub fn physical(chain: &Value) -> Result<(), String> {
    let mut heights = HashSet::new();
    if let Some(blocks) = chain["blocks"].as_object() {
        for (id, v) in blocks {
            let h = uint(v).ok_or(VOID)?;
            if id.len() != 64 || !heights.insert(h) || h > uint(&chain["tip_height"]).ok_or(VOID)? {
                return Err(VOID.into());
            }
        }
    }
    let mut inputs = HashSet::new();
    let mut absent = HashSet::new();
    if let Some(ids) = chain["absent_txids"].as_array() {
        for id in ids {
            let id = hash(id).ok_or(VOID)?;
            if !absent.insert(id) || chain["txs"].get(id).is_some() {
                return Err(VOID.into());
            }
        }
    }
    if let Some(txs) = chain["txs"].as_object() {
        for (txid, tx) in txs {
            let confirmed = tx.get("confirmed_height").is_some();
            if confirmed && depth(chain, tx).is_none() {
                return Err(VOID.into());
            }
            if !confirmed && tx["in_mempool"] != true && tx["mempool"] != true {
                continue;
            }
            for i in tx["inputs"].as_array().into_iter().flatten() {
                let id = hash(&i["prev_txid"]).ok_or(VOID)?;
                let vout = uint(&i["prev_vout"]).ok_or(VOID)?;
                if !inputs.insert((id, vout)) || absent.contains(id) {
                    return Err(VOID.into());
                }
                let prev = &chain["txs"][id];
                if let Some(out) = output(prev, vout) {
                    if out["spent_by_txid"].as_str().is_some_and(|s| s != txid) {
                        return Err(VOID.into());
                    }
                }
                if confirmed
                    && !prev.is_null()
                    && (uint(&prev["confirmed_height"]).is_none()
                        || uint(&prev["confirmed_height"]) > uint(&tx["confirmed_height"]))
                {
                    return Err(VOID.into());
                }
            }
        }
    }
    Ok(())
}
pub fn observation(i: &Value) -> Outcome {
    observation_with_spines(i, &HashSet::new(), i["risk_class"].as_u64().unwrap_or(1))
}
pub(crate) fn observation_with_spines(
    i: &Value,
    spines: &HashSet<(String, u64)>,
    risk_class: u64,
) -> Outcome {
    let c = &i["chain"];
    let tip = uint(&c["tip_height"]).ok_or(VOID)?;
    let id = hash(&c["tip_hash"]).ok_or(VOID)?;
    let b = &c["observation_bracket"];
    let r = c.get("rebracket_tip");
    if i["require_observation_bracket"].as_bool() != Some(false) || !b.is_null() {
        if b["consistent"] != true
            || b["start"] != b["end"]
            || b["start"]["hash"] != id
            || b["start"]["height"] != tip
        {
            return Err(VOID.into());
        }
    }
    if let Some(r) = r.filter(|r| r.is_object()) {
        if r["hash"] != id || r["height"] != tip {
            return Err(VOID.into());
        }
    }
    if c["blocks"].get(id).is_some_and(|h| uint(h) != Some(tip)) {
        return Err(VOID.into());
    }
    let n = i["pinned_network"].as_str().unwrap_or("main");
    let g = i["pinned_genesis"].as_str().unwrap_or(MAIN);
    if c["network"] != n
        || c["genesis"] != g
        || !matches!(n, "main" | "regtest")
        || n == "main" && g != MAIN
    {
        return Err("CHAIN_MISMATCH".into());
    }
    if c["node_reachable"] != true
        || c["in_ibd"] != false
        || c["txindex"] != true
        || uint(&c["best_header_height"]).ok_or(HEALTH)? > tip + 1
    {
        return Err(HEALTH.into());
    }
    let peers = c["comparison_peers"].as_array().ok_or(HEALTH)?;
    let mut healthy = false;
    for p in peers.iter().filter(|p| p["healthy"] == true) {
        let h = uint(&p["height"]).ok_or(HEALTH)?;
        let peer = hash(&p["hash_at_tip"]).ok_or(HEALTH)?;
        if h > tip || peer != id {
            return Err("CHAIN_NODE_DISAGREEMENT".into());
        }
        healthy = true;
    }
    if !healthy {
        return Err(HEALTH.into());
    }
    let wm = uint(&c["clock_watermark"]).ok_or(CLOCK)?;
    let check = |now: u64, header: u64, seen: u64| -> Result<(), String> {
        if now < wm || header.max(seen).saturating_sub(now) > 600 {
            return Err(CLOCK.into());
        }
        let max_age = if risk_class == 2 { 5400 } else { 3600 };
        if now.saturating_sub(header.min(seen)) > max_age {
            return Err("CHAIN_TIP_STALE".into());
        }
        Ok(())
    };
    if let Some(source) = c.get("clock_source") {
        if !matches!(
            source.as_str(),
            Some("operational_utc" | "operational_memory" | "operational_persisted")
        ) && !(n == "regtest" && source == "regtest_deterministic")
        {
            return Err(CLOCK.into());
        }
    }
    let now = uint(&c["now"]).ok_or(CLOCK)?;
    let header = uint(&c["tip_header_time"]).ok_or(CLOCK)?;
    let first = uint(&c["tip_first_sight"]).ok_or(CLOCK)?;
    check(now, header, first)?;
    if i["rebracket"] == true {
        if let Some(r) = r {
            if !r.is_object() {
                return Err(CLOCK.into());
            }
            let value =
                |k: &str, default: u64| r.get(k).map_or(Ok(default), |v| uint(v).ok_or(CLOCK));
            let decision_now = value("now", now)?;
            if decision_now < now || decision_now < value("clock_watermark", wm)? {
                return Err(CLOCK.into());
            }
            check(
                decision_now,
                value("header_time", header)?,
                value("first_sight", first)?,
            )?;
        }
    }
    // Missing confirmation evidence on a requested origin spine prevents a
    // complete walk. Unrelated corpus inconsistencies belong to the fixture audit.
    if !spines.is_empty() {
        for tx in c["txs"]
            .as_object()
            .into_iter()
            .flat_map(|txs| txs.values())
        {
            let spends_spine = tx["inputs"].as_array().into_iter().flatten().any(|input| {
                input["prev_txid"]
                    .as_str()
                    .zip(input["prev_vout"].as_u64())
                    .is_some_and(|(id, v)| spines.contains(&(id.to_owned(), v)))
            });
            if spends_spine && tx["confirmed_height"].is_u64() && depth(c, tx).is_none() {
                return Err("ORIGIN_STATUS_INCOMPLETE".into());
            }
        }
    }
    Ok("ADMIT")
}
fn seal(i: &Value, single: bool) -> Outcome {
    observation(i)?;
    let c = &i["chain"];
    let s = &i["seal"];
    let p = &s["script_policy"];
    let (spk, ws) = compile(p)?;
    if single != (p["template"] == "single_use_1_of_2") {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    }
    let txid = hash(&s["txid"]).ok_or("SEAL_UNAVAILABLE")?;
    let v = uint(&s["vout"]).ok_or("SEAL_UNAVAILABLE")?;
    let tx = &c["txs"][txid];
    let required = uint(&i["required_depth"])
        .unwrap_or(1)
        .max(uint(&i["operator_min_depth"]).unwrap_or(1))
        .max(1);
    if depth(c, tx).unwrap_or(0) < required {
        return Err("SEAL_UNAVAILABLE".into());
    }
    let out = output(tx, v).ok_or("SEAL_UNAVAILABLE")?;
    if out["script_pubkey_hex"] != hex::encode(spk) {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    }
    witness_profile(c, tx)?;
    let found = c["txs"].as_object().into_iter().flatten().find(|(_, t)| {
        (depth(c, t).is_some() || t["in_mempool"] == true || t["mempool"] == true)
            && t["inputs"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|i| i["prev_txid"] == txid && i["prev_vout"] == v)
    });
    let Some((spender, st)) = found else {
        if out["absent_from_utxo"] == true {
            return Err("SEAL_SPENT".into());
        }
        if out.get("spent_by_txid").is_some() || single {
            return Err("SEAL_UNAVAILABLE".into());
        }
        return Ok("ADMIT");
    };
    if !single {
        return Err("SEAL_SPENT".into());
    }
    let input = st["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["prev_txid"] == txid && i["prev_vout"] == v)
        .unwrap();
    let w = &input["witness"];
    if w.as_array().map(Vec::len) != Some(3)
        || w[1]
            .as_str()
            .and_then(|h| hex::decode(h).ok())
            .as_deref()
            .and_then(script::selector)
            != Some(false)
        || w[2] != hex::encode(ws)
        || !script::input_ok(c, input)
    {
        return Err("SEAL_SPENT".into());
    }
    let frame = frame_from_tx(st).map_err(|_| "SEAL_SPENT")?;
    if i["use_txid"] != spender.as_str()
        || frame["action"] != "0x11"
        || frame["commitment"] != i["invocation_content_addr"]
    {
        return Err("SEAL_SPENT".into());
    }
    witness_profile(c, st)?;
    if depth(c, st).unwrap_or(0) < required {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    Ok("ADMIT")
}
pub fn run(runner: &str, i: &Value) -> Outcome {
    match runner {
        "chain_obs" => observation(i),
        "seal" | "single_use_seal" => seal(i, runner == "single_use_seal"),
        "script_parse" => name_prefix(
            &hex::decode(i["script_hex"].as_str().unwrap_or(""))
                .map_err(|_| "CHAIN_SCRIPT_UNSUPPORTED")?,
        )
        .map(|_| "ADMIT"),
        "opreturn_decode" => decode_frame(
            &hex::decode(
                i.get("script_pubkey_hex")
                    .unwrap_or(&i["script_hex"])
                    .as_str()
                    .unwrap_or(""),
            )
            .map_err(|_| FRAME)?,
        )
        .map(|_| "ADMIT"),
        _ => Err(format!("UNIMPLEMENTED: {runner}")),
    }
}
