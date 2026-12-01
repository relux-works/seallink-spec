//! Namecoin Binding Profile v1 (SPEC-02).
use crate::{Case, Outcome};
use ripemd::Ripemd160;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

mod direct;
mod script;
pub use direct::{batch_proof, direct};
pub use script::{compile, decode_frame, parse_name};

const FRAME: &str = "CHAIN_FRAME_INVALID";
const SCRIPT: &str = "CHAIN_SCRIPT_UNSUPPORTED";
const CONSTRUCT: &str = "CHAIN_TX_CONSTRUCTION";
const HEALTH: &str = "CHAIN_UNHEALTHY";
const VOID: &str = "CHAIN_OBSERVATION_VOID";
const CLOCK: &str = "CHAIN_CLOCK_ERROR";
const MAIN: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
type R<T> = Result<T, &'static str>;

fn hex(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(2 * data.len());
    for v in data {
        write!(&mut out, "{v:02x}").unwrap();
    }
    out
}
fn unhex(s: &str, err: &'static str) -> R<Vec<u8>> {
    if s.len() % 2 != 0
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(err);
    }
    (0..s.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&s[n..n + 2], 16).map_err(|_| err))
        .collect()
}
fn bytes(v: &Value, err: &'static str) -> R<Vec<u8>> {
    unhex(v.as_str().ok_or(err)?, err)
}
fn h64(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn uint(v: &Value, err: &'static str) -> R<u64> {
    v.as_u64()
        .filter(|n| *n <= 9_007_199_254_740_991)
        .ok_or(err)
}
fn hash160(b: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(b)).into()
}

fn active(c: &Value, t: &Value) -> R<()> {
    if let Some(raw) = t.get("confirmed_height") {
        let h = uint(raw, HEALTH)?;
        let bh = h64(&t["block_hash"]).ok_or(HEALTH)?;
        if h > uint(&c["tip_height"], HEALTH)? || c["blocks"][bh].as_u64() != Some(h) {
            return Err("CHAIN_DEPTH_INSUFFICIENT");
        }
    } else if t.get("block_hash").is_some() {
        return Err(HEALTH);
    }
    Ok(())
}
pub fn confirmed_blocks(c: &Value) -> R<()> {
    for tx in c["txs"].as_object().ok_or(HEALTH)?.values() {
        active(c, tx)?;
    }
    let check_lineage = |n: &Value| -> R<()> {
        for u in n["updates"].as_array().ok_or(HEALTH)? {
            uint(&u["confirmed_height"], HEALTH)?;
            active(c, u)?;
        }
        Ok(())
    };
    if let Some(names) = c["names"].as_object() {
        for n in names.values() {
            check_lineage(n)?;
        }
    }
    if let Some(names) = c["name_registrations"].as_object() {
        for registrations in names.values() {
            for n in registrations.as_array().ok_or(HEALTH)? {
                check_lineage(n)?;
            }
        }
    }
    Ok(())
}

pub fn observe(i: &Value) -> R<()> {
    let c = &i["chain"];
    let network = i["pinned_network"].as_str().unwrap_or("main");
    let genesis = i["pinned_genesis"].as_str().unwrap_or(MAIN);
    if c["network"] != network
        || c["genesis"] != genesis
        || (network != "main" && network != "regtest")
        || h64(&c["genesis"]).is_none()
        || (network == "main" && genesis != MAIN)
    {
        return Err("CHAIN_MISMATCH");
    }
    let h = uint(&c["tip_height"], HEALTH)?;
    let hash = h64(&c["tip_hash"]).ok_or(HEALTH)?;
    let same_tip = |v: &Value| v["height"].as_u64() == Some(h) && v["hash"] == hash;
    let bracket = &c["observation_bracket"];
    let check = i["require_observation_bracket"].as_bool().unwrap_or(true);
    if (check || !bracket.is_null())
        && (bracket["consistent"] != true
            || !same_tip(&bracket["start"])
            || bracket["start"] != bracket["end"])
    {
        return Err(VOID);
    }
    if c["blocks"].get(hash).is_some_and(|v| v.as_u64() != Some(h)) {
        return Err(VOID);
    }
    let re = c.get("rebracket_tip");
    if let Some(v) = re {
        if !v.is_object() {
            return Err(CLOCK);
        }
        if !same_tip(v) {
            return Err(VOID);
        }
    }
    if c["node_reachable"] != true
        || c["in_ibd"] != false
        || c["txindex"] != true
        || uint(&c["best_header_height"], HEALTH)? > h + 1
    {
        return Err(HEALTH);
    }
    let mut any = false;
    for peer in c["comparison_peers"].as_array().ok_or(HEALTH)? {
        if peer["healthy"] != true {
            continue;
        }
        let ph = uint(&peer["height"], HEALTH)?;
        let p_hash = h64(&peer["hash_at_tip"]).ok_or(HEALTH)?;
        if ph > h || p_hash != hash {
            return Err("CHAIN_NODE_DISAGREEMENT");
        }
        any = true;
    }
    if !any {
        return Err(HEALTH);
    }
    if network != "regtest" && c["clock_source"] == "regtest_deterministic" {
        return Err(CLOCK);
    }
    let now = uint(&c["now"], CLOCK)?;
    let water = uint(&c["clock_watermark"], CLOCK)?;
    let header = uint(&c["tip_header_time"], CLOCK)?;
    let first = uint(&c["tip_first_sight"], CLOCK)?;
    let limit = if i["risk_class"] == 2 { 5400 } else { 3600 };
    let check_age = |n: u64, t: u64, f: u64| -> R<()> {
        if n < water || t > n + 600 {
            return Err(CLOCK);
        }
        if n.saturating_sub(t.min(f)) > limit {
            return Err("CHAIN_TIP_STALE");
        }
        Ok(())
    };
    check_age(now, header, first)?;
    if let Some(v) = re {
        let field = |s: &str, default| v.get(s).map(|x| uint(x, CLOCK)).unwrap_or(Ok(default));
        let n = field("now", now)?;
        if n < now {
            return Err(CLOCK);
        }
        check_age(
            n,
            field("header_time", header)?,
            field("first_sight", first)?,
        )?;
    }
    confirmed_blocks(c)
}

// BIP-66 checks only signature encoding. Tier-1 consensus authentication is
// supplied by the local full node, including ECDSA verification.
fn all_der(sig: &[u8]) -> bool {
    if !(9..=73).contains(&sig.len())
        || sig[0] != 0x30
        || sig[1] as usize + 3 != sig.len()
        || sig.last() != Some(&1)
    {
        return false;
    }
    let mut body = &sig[2..sig.len() - 1];
    for _ in 0..2 {
        if body.len() < 3 || body[0] != 2 {
            return false;
        }
        let n = body[1] as usize;
        let Some((v, rest)) = body[2..].split_at_checked(n) else {
            return false;
        };
        if v.is_empty() || v[0] & 0x80 != 0 || v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
            return false;
        }
        body = rest;
    }
    body.is_empty()
}
fn prevout<'a>(chain: &'a Value, input: &'a Value) -> R<&'a Value> {
    let txid = h64(&input["prev_txid"]).ok_or(CONSTRUCT)?;
    let vout = u32::try_from(input["prev_vout"].as_u64().ok_or(CONSTRUCT)?)
        .map_err(|_| CONSTRUCT)?
        .to_string();
    if let Some(tx) = chain["txs"].get(txid) {
        let spk = tx["outputs"][&vout]
            .get("script_pubkey_hex")
            .ok_or(CONSTRUCT)?;
        if input
            .get("prevout_script_pubkey_hex")
            .is_some_and(|hint| hint != spk)
        {
            return Err(CONSTRUCT);
        }
        Ok(spk)
    } else {
        input.get("prevout_script_pubkey_hex").ok_or(CONSTRUCT)
    }
}
pub fn profile_w(chain: &Value, tx: &Value) -> R<()> {
    active(chain, tx)?;
    let inputs = tx["inputs"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or(CONSTRUCT)?;
    for input in inputs {
        if input["script_sig_hex"] != "" {
            return Err(CONSTRUCT);
        }
        let w = input["witness"]
            .as_array()
            .filter(|a| (2..=100).contains(&a.len()))
            .ok_or(CONSTRUCT)?;
        let (tail, stack) = w.split_last().unwrap();
        let tail = bytes(tail, CONSTRUCT)?;
        let prev = bytes(prevout(chain, input)?, CONSTRUCT)?;
        let prog = script::program(&prev).map_err(|_| CONSTRUCT)?;
        let bound = if prog[1] == 20 {
            w.len() == 2
                && tail.len() == 33
                && matches!(tail[0], 2 | 3)
                && k256::PublicKey::from_sec1_bytes(&tail).is_ok()
                && hash160(&tail) == prog[2..]
        } else {
            Sha256::digest(&tail)[..] == prog[2..]
        };
        if !bound {
            return Err(CONSTRUCT);
        }
        let mut sig_found = false;
        for v in stack {
            if v == "" || v == "01" {
                continue;
            }
            if !all_der(&bytes(v, CONSTRUCT)?) {
                return Err(CONSTRUCT);
            }
            sig_found = true;
        }
        if !sig_found {
            return Err(CONSTRUCT);
        }
    }
    Ok(())
}
pub fn frame_in(tx: &Value) -> R<Option<Value>> {
    if let Some(outputs) = tx.get("opreturns") {
        let mut frame = None;
        for op in outputs.as_array().ok_or(FRAME)? {
            let raw = bytes(&op["script_pubkey_hex"], FRAME)?;
            if raw.starts_with(b"\x6a\x05SLSC") {
                continue;
            }
            if !raw.starts_with(b"\x6a\x05SLNK") {
                // Detect the reserved header when its first push was encoded
                // non-minimally. Arbitrary application data may contain SLNK.
                if raw.starts_with(b"\x6a\x4c\x05SLNK")
                    || raw.starts_with(b"\x6a\x4d\x05\x00SLNK")
                    || raw.starts_with(b"\x6a\x4e\x05\x00\x00\x00SLNK")
                {
                    return Err(FRAME);
                }
                continue;
            }
            if op["value_sat"].as_u64() != Some(0) || frame.is_some() {
                return Err(FRAME);
            }
            frame = decode_frame(&raw)?;
        }
        if let Some(compact) = tx.get("opreturn_hex") {
            if decode_frame(&bytes(compact, FRAME)?)? != frame {
                return Err(FRAME);
            }
        }
        Ok(frame)
    } else if let Some(op) = tx.get("opreturn_hex") {
        decode_frame(&bytes(op, FRAME)?)
    } else {
        Ok(None)
    }
}

fn depth(c: &Value, t: &Value) -> u64 {
    match (c["tip_height"].as_u64(), t["confirmed_height"].as_u64()) {
        (Some(tip), Some(h)) if h <= tip => tip - h + 1,
        _ => 0,
    }
}
pub(crate) fn seal_output<'a>(chain: &'a Value, s: &Value, min: u64) -> R<&'a Value> {
    if chain["node_reachable"] != true {
        return Err(HEALTH);
    }
    confirmed_blocks(chain)?;
    let (spk, _) = compile(&s["script_policy"])?;
    let tx = &chain["txs"][h64(&s["txid"]).ok_or("SEAL_UNAVAILABLE")?];
    let output = &tx["outputs"][s["vout"].as_u64().ok_or("SEAL_UNAVAILABLE")?.to_string()];
    if depth(chain, tx) < min.max(1) || output.is_null() {
        return Err("SEAL_UNAVAILABLE");
    }
    if bytes(&output["script_pubkey_hex"], SCRIPT)? != spk {
        return Err(SCRIPT);
    }
    profile_w(chain, tx)?;
    Ok(output)
}
pub(crate) fn observed_spend<'a>(
    c: &'a Value,
    s: &Value,
    o: &Value,
) -> R<Option<(&'a str, &'a Value, &'a Value)>> {
    let mut spend = None;
    for (id, tx) in c["txs"].as_object().ok_or(HEALTH)? {
        if depth(c, tx) == 0 && tx["in_mempool"] != true && tx["mempool"] != true {
            continue;
        }
        let Some(input) = tx["inputs"].as_array().and_then(|items| {
            items
                .iter()
                .find(|i| i["prev_txid"] == s["txid"] && i["prev_vout"] == s["vout"])
        }) else {
            continue;
        };
        if spend.is_some() {
            return Err(HEALTH);
        }
        spend = Some((id.as_str(), tx, input));
    }
    if let Some(id) = o.get("spent_by_txid") {
        if spend.map(|t| t.0) != h64(id) || spend.is_none() {
            return Err("SEAL_UNAVAILABLE");
        }
    }
    Ok(spend)
}
pub fn seal(c: &Value, s: &Value, d: u64) -> R<()> {
    let o = seal_output(c, s, d)?;
    if o["absent_from_utxo"] == true || observed_spend(c, s, o)?.is_some() {
        return Err("SEAL_SPENT");
    }
    Ok(())
}
pub fn single_use(c: &Value, i: &Value, d: u64) -> R<()> {
    let s = &i["seal"];
    if c["node_reachable"] != true {
        return Err(HEALTH);
    }
    if s["script_policy"]["template"] != "single_use_1_of_2" {
        return Err(SCRIPT);
    }
    let o = seal_output(c, s, d)?;
    let Some((id, tx, input)) = observed_spend(c, s, o)? else {
        return Err(if o["absent_from_utxo"] == true {
            "SEAL_SPENT"
        } else {
            "SEAL_UNAVAILABLE"
        });
    };
    profile_w(c, tx)?;
    let stack = input["witness"].as_array().ok_or(CONSTRUCT)?;
    if stack.len() != 3 || stack[1] != "" || i["use_txid"] != id {
        return Err("SEAL_SPENT");
    }
    let frame = frame_in(tx)?.ok_or("SEAL_SPENT")?;
    if frame["action"] != "0x11" || frame["commitment"] != i["invocation_content_addr"] {
        return Err("SEAL_SPENT");
    }
    if depth(c, tx) < d.max(1) {
        return Err("CHAIN_DEPTH_INSUFFICIENT");
    }
    Ok(())
}
pub fn run(name: &str, i: &Value) -> Option<Outcome> {
    let d = i["required_depth"]
        .as_u64()
        .unwrap_or(1)
        .max(i["operator_min_depth"].as_u64().unwrap_or(1));
    let r = match name {
        "chain_obs" => observe(i),
        "seal" => seal(&i["chain"], &i["seal"], d),
        "single_use_seal" => single_use(&i["chain"], i, d),
        "script_parse" => bytes(&i["script_hex"], SCRIPT)
            .and_then(|s| parse_name(&s))
            .map(|_| ()),
        "opreturn_decode" => bytes(
            i.get("script_hex").unwrap_or(&i["script_pubkey_hex"]),
            FRAME,
        )
        .and_then(|s| decode_frame(&s))
        .map(|_| ()),
        _ => return None,
    };
    Some(
        r.map(|_| Outcome::Admit)
            .unwrap_or_else(|e| Outcome::Refuse(e.into())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn all_confirmed_transactions_must_be_attested_even_if_unrelated() {
        let bh = "c1".repeat(32);
        let first = "a2".repeat(32);
        let second = "b3".repeat(32);
        let tx = json!({"confirmed_height":12,"block_hash":bh});
        let mut chain = json!({"blocks":{&bh:12},"tip_height":13,"txs":{&first:tx,&second:tx}});
        assert_eq!(confirmed_blocks(&chain), Ok(()));
        chain["txs"][&second]["confirmed_height"] = json!(11);
        assert_eq!(confirmed_blocks(&chain), Err("CHAIN_DEPTH_INSUFFICIENT"));
        chain["txs"][&second]["confirmed_height"] = Value::Null;
        assert_eq!(confirmed_blocks(&chain), Err(HEALTH));
    }

    #[test]
    fn profile_w_checks_the_second_input_and_namecoin_prefix() {
        let pk = "03b6fb5e620f4be7987ea6b240b5f731d5814691dd57429b68eb522a6bc0080b3b";
        let key_program = compile(&json!({"kind":"key","pk":pk})).unwrap().0;
        let (_, script) = compile(&json!({"kind":"branch","template":"either_of_2","keys":{
            "a":"0369e5deb1493971e5a903489ace178570c135b0c2099e70659654915f5ada1a82","b":pk}}))
        .unwrap();
        let parent = "a0".repeat(32);
        let from = "b1".repeat(32);
        let sig = "300602010102010101";
        let name_program = format!("53026964006d750020{}", hex(&Sha256::digest(&script)));
        let chain = json!({"txs":{&parent:{"outputs":{"0":{"script_pubkey_hex":name_program}}}}});
        let mut tx = json!({"inputs":[
            {"prev_txid":from,"prev_vout":0,"prevout_script_pubkey_hex":hex(&key_program),"script_sig_hex":"","witness":[sig,pk]},
            {"prev_txid":parent,"prev_vout":0,"script_sig_hex":"","witness":["",sig,hex(&script)]}
        ]});
        assert_eq!(profile_w(&chain, &tx), Ok(()));
        tx["inputs"][1]["witness"][2] = json!("00");
        assert_eq!(profile_w(&chain, &tx), Err(CONSTRUCT));
        tx["inputs"][1]["witness"][2] = json!(hex(&script));
        tx["inputs"][1]["witness"][1] = json!("300602010102010102");
        assert_eq!(profile_w(&chain, &tx), Err(CONSTRUCT));
    }

    #[test]
    fn parser_rejects_a_shortened_rebind_frame() {
        let mut bytes = vec![0x6a, 5, b'S', b'L', b'N', b'K', 0x13, 72, 1];
        bytes.resize(80, 0);
        bytes[75] = 144;
        assert_eq!(decode_frame(&bytes).unwrap().unwrap()["delay_blocks"], 144);
        bytes.pop();
        assert_eq!(decode_frame(&bytes), Err(FRAME));
    }
}
