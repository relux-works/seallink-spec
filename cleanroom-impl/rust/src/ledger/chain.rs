use super::script::{hash160, native_v0, strip_name};
use super::*;
use std::collections::{HashMap, HashSet};
const MAIN_GENESIS: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";

fn uint(v: &Value, err: &'static str) -> R<u64> {
    v.as_u64().filter(|n| *n <= (1 << 53) - 1).ok_or(err)
}
fn hash(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
pub(super) fn height(c: &Value, tx: &Value) -> R<u64> {
    let h = uint(&tx["confirmed_height"], VOID)?;
    let bh = tx["block_hash"].as_str().ok_or(VOID)?;
    if !hash(&tx["block_hash"])
        || c["blocks"].get(bh).and_then(Value::as_u64) != Some(h)
        || h > uint(&c["tip_height"], VOID)?
    {
        return Err(VOID);
    }
    Ok(h)
}
/// Verify every active hash/height claim in the snapshot, including funding transactions.
pub fn active_chain(c: &Value) -> R<()> {
    let tip = uint(&c["tip_height"], VOID)?;
    if !hash(&c["tip_hash"]) {
        return Err(VOID);
    }
    let blocks = c["blocks"].as_object().ok_or(VOID)?;
    let mut heights = HashSet::new();
    for (h, v) in blocks {
        let n = uint(v, VOID)?;
        if n > tip || !hash(&json!(h)) || !heights.insert(n) {
            return Err(VOID);
        }
    }
    if blocks
        .get(c["tip_hash"].as_str().unwrap())
        .and_then(Value::as_u64)
        != Some(tip)
    {
        return Err(VOID);
    }
    let mut times = HashMap::new();
    let mut record_time = |n: u64, t: &Value| -> R<()> {
        let mtp = uint(t, VOID)?;
        if times.insert(n, mtp).is_some_and(|other| other != mtp) {
            return Err(VOID);
        }
        Ok(())
    };
    if let Some(map) = c.get("block_times") {
        for (k, t) in map.as_object().ok_or(VOID)? {
            let n = k.parse::<u64>().map_err(|_| VOID)?;
            if k != &n.to_string() || n > tip {
                return Err(VOID);
            }
            record_time(n, t)?;
        }
    }
    let mut check_record = |tx: &Value, confirmed: bool| -> R<()> {
        if confirmed || tx.get("confirmed_height").is_some() {
            let h = height(c, tx)?;
            if let Some(t) = tx.get("block_time") {
                record_time(h, t)?
            }
        } else if tx.get("block_hash").is_some() {
            return Err(VOID);
        }
        Ok(())
    };
    for (k, tx) in c["txs"].as_object().ok_or(VOID)? {
        if !hash(&json!(k)) || !tx.is_object() {
            return Err(VOID);
        }
        check_record(tx, false)?;
    }
    let mut check_lineage = |line: &Value| -> R<()> {
        for update in line["updates"].as_array().ok_or(VOID)? {
            check_record(update, true)?;
            let id = update["txid"].as_str().ok_or(VOID)?;
            if let Some(tx) = c["txs"].get(id) {
                // The same transaction cannot be confirmed in two active blocks or
                // have two different scripts at an indexed output.
                if tx["block_hash"] != update["block_hash"]
                    || tx["confirmed_height"] != update["confirmed_height"]
                {
                    return Err(VOID);
                }
                let index = update["vout"].as_u64().ok_or(VOID)?.to_string();
                if let Some(output) = tx["outputs"].get(index) {
                    if output["script_pubkey_hex"] != update["output_script_hex"] {
                        return Err(VOID);
                    }
                }
            }
        }
        Ok(())
    };
    for line in c["names"].as_object().ok_or(VOID)?.values() {
        check_lineage(line)?
    }
    if let Some(reg) = c.get("name_registrations") {
        for lines in reg.as_object().ok_or(VOID)?.values() {
            for line in lines.as_array().ok_or(VOID)? {
                check_lineage(line)?
            }
        }
    }
    Ok(())
}
fn bracket(c: &Value, p: &Value) -> bool {
    hash(&p["hash"])
        && p["hash"] == c["tip_hash"]
        && p["height"].is_u64()
        && p["height"] == c["tip_height"]
}
pub fn observe(i: &Value) -> R<()> {
    let c = &i["chain"];
    let network = i
        .get("pinned_network")
        .and_then(Value::as_str)
        .unwrap_or("main");
    let genesis = i
        .get("pinned_genesis")
        .and_then(Value::as_str)
        .unwrap_or(MAIN_GENESIS);
    if !matches!(network, "main" | "regtest")
        || (network == "main" && genesis != MAIN_GENESIS)
        || c["network"] != network
        || c["genesis"] != genesis
        || !hash(&c["genesis"])
    {
        return Err("CHAIN_MISMATCH");
    }
    let b = &c["observation_bracket"];
    if (i["require_observation_bracket"].as_bool().unwrap_or(true)
        || c.get("observation_bracket").is_some())
        && (b["consistent"] != true || !bracket(c, &b["start"]) || !bracket(c, &b["end"]))
    {
        return Err(VOID);
    }
    let recheck = i["rebracket"] == true;
    let re = c.get("rebracket_tip");
    if re.is_some_and(|p| !p.is_object()) && recheck {
        return Err(CLOCK);
    }
    if (recheck && re.is_none() && i["require_observation_bracket"].as_bool().unwrap_or(true))
        || re.is_some_and(|p| !bracket(c, p))
    {
        return Err(VOID);
    }
    let h = uint(&c["tip_height"], UNHEALTHY)?;
    if c["in_ibd"] != false
        || c["txindex"] != true
        || c["node_reachable"] != true
        || uint(&c["best_header_height"], UNHEALTHY)? > h + 1
    {
        return Err(UNHEALTHY);
    }
    let peers = c["comparison_peers"].as_array().ok_or(UNHEALTHY)?;
    let mut count = 0;
    for p in peers {
        if p["healthy"].as_bool().ok_or(UNHEALTHY)? {
            let ph = uint(&p["height"], UNHEALTHY)?;
            if !hash(&p["hash_at_tip"]) || p["id"].as_str().is_none_or(str::is_empty) {
                return Err(UNHEALTHY);
            }
            if ph > h || p["hash_at_tip"] != c["tip_hash"] {
                return Err("CHAIN_NODE_DISAGREEMENT");
            }
            count += 1
        }
    }
    if count == 0 {
        return Err(UNHEALTHY);
    }
    if network != "regtest" && c["clock_source"] == "regtest_deterministic" {
        return Err(CLOCK);
    }
    let watermark = uint(&c["clock_watermark"], CLOCK)?;
    let mut now = uint(&c["now"], CLOCK)?;
    let mut header = uint(&c["tip_header_time"], CLOCK)?;
    let mut sight = uint(&c["tip_first_sight"], CLOCK)?;
    if recheck {
        if let Some(p) = re {
            if let Some(t) = p.get("now") {
                now = uint(t, CLOCK)?
            }
            if let Some(t) = p.get("header_time") {
                header = uint(t, CLOCK)?
            }
            if let Some(t) = p.get("first_sight") {
                sight = uint(t, CLOCK)?
            }
        }
    }
    if now < watermark || header.saturating_sub(now) > 600 {
        return Err(CLOCK);
    }
    let cutoff = match i["risk_class"].as_u64().unwrap_or(1) {
        1 => 3600,
        2 => 5400,
        _ => return Err(UNHEALTHY),
    };
    if now.saturating_sub(header.min(sight)) > cutoff {
        return Err("CHAIN_TIP_STALE");
    }
    active_chain(c)
}
// Strict BIP-66 includes the sighash byte in the envelope length bound.
pub(super) fn der_all(s: &[u8]) -> bool {
    if !(9..=73).contains(&s.len())
        || s[0] != 0x30
        || s[1] as usize != s.len() - 3
        || s.last() != Some(&1)
    {
        return false;
    }
    let mut fields = &s[2..s.len() - 1];
    for _ in 0..2 {
        if fields.len() < 3 || fields[0] != 2 {
            return false;
        }
        let n = fields[1] as usize;
        if n == 0 || fields.len() < n + 2 {
            return false;
        }
        let int = &fields[2..2 + n];
        if int[0] & 0x80 != 0 || (n > 1 && int[0] == 0 && int[1] & 0x80 == 0) {
            return false;
        }
        fields = &fields[2 + n..];
    }
    fields.is_empty()
}
fn outpoint(input: &Value) -> R<(&str, u64)> {
    if !hash(&input["prev_txid"]) {
        return Err(CONSTRUCTION);
    }
    Ok((
        input["prev_txid"].as_str().unwrap(),
        input["prev_vout"]
            .as_u64()
            .filter(|v| *v <= u32::MAX as u64)
            .ok_or(CONSTRUCTION)?,
    ))
}
fn resolved_spk(c: &Value, input: &Value) -> R<Vec<u8>> {
    let (txid, vout) = outpoint(input)?;
    let hint = input.get("prevout_script_pubkey_hex");
    // An explicit hint can stand in for an unavailable transaction, never a contradictory indexed output.
    let raw = if let Some(tx) = c["txs"].get(txid) {
        let out = tx["outputs"]
            .get(vout.to_string())
            .and_then(|v| v.get("script_pubkey_hex"))
            .ok_or(CONSTRUCTION)?;
        if hint.is_some_and(|v| v != out) {
            return Err(CONSTRUCTION);
        }
        out
    } else {
        hint.ok_or(CONSTRUCTION)?
    };
    let script = bytes(raw, CONSTRUCTION)?;
    if native_v0(&script) {
        return Ok(script);
    }
    Ok(strip_name(&script).map_err(|_| CONSTRUCTION)?.0.to_vec())
}
pub fn witness(c: &Value, tx: &Value) -> R<()> {
    let inputs = tx["inputs"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or(CONSTRUCTION)?;
    let mut seen = HashSet::new();
    for input in inputs {
        if input["script_sig_hex"] != "" || !seen.insert(outpoint(input)?) {
            return Err(CONSTRUCTION);
        }
        let spk = resolved_spk(c, input)?;
        let stack = input["witness"]
            .as_array()
            .filter(|w| (2..=100).contains(&w.len()))
            .ok_or(CONSTRUCTION)?;
        let (last, args) = stack.split_last().ok_or(CONSTRUCTION)?;
        let last = bytes(last, CONSTRUCTION)?;
        let binding = match spk[1] {
            20 if stack.len() == 2
                && last.len() == 33
                && matches!(last[0], 2 | 3)
                && k256::PublicKey::from_sec1_bytes(&last).is_ok() =>
            {
                hash160(&last)
            }
            32 => Sha256::digest(&last).to_vec(),
            _ => return Err(CONSTRUCTION),
        };
        if binding != spk[2..] {
            return Err(CONSTRUCTION);
        }
        let mut sig = false;
        for item in args {
            let s = bytes(item, CONSTRUCTION)?;
            if s.is_empty() || s == [1] {
                continue;
            }
            if !der_all(&s) {
                return Err(CONSTRUCTION);
            }
            sig = true;
        }
        if !sig {
            return Err(CONSTRUCTION);
        }
    }
    Ok(())
}
/// Verify funding chronology. Exemptions are exact linkage outpoints supplied by the caller.
pub fn funding(c: &Value, tx: &Value, anchor_height: u64, exempt: &[(&str, u64)]) -> R<()> {
    for input in tx["inputs"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or(CONSTRUCTION)?
    {
        let out = outpoint(input)?;
        let parent = c["txs"].get(out.0).ok_or(CONSTRUCTION)?;
        let ph = height(c, parent).map_err(|_| CONSTRUCTION)?;
        if tx
            .get("confirmed_height")
            .and_then(Value::as_u64)
            .is_some_and(|own| ph > own)
            || parent["outputs"].get(out.1.to_string()).is_none()
            || ph > anchor_height
            || (ph == anchor_height && !exempt.contains(&out))
        {
            return Err(CONSTRUCTION);
        }
    }
    Ok(())
}
/// Evaluate a seal inside a fresh verifier as required by the dedicated suite runners.
pub fn evaluate_seal(i: &Value, single: bool) -> R<()> {
    observe(i)?;
    let depth = i["required_depth"]
        .as_u64()
        .unwrap_or(1)
        .max(i["operator_min_depth"].as_u64().unwrap_or(1))
        .max(1);
    live_seal(
        &i["chain"],
        &i["seal"],
        depth,
        single,
        None,
        &i["invocation_content_addr"],
        &i["use_txid"],
    )
}
pub(super) fn live_seal(
    c: &Value,
    s: &Value,
    depth: u64,
    single: bool,
    anchor_height: Option<u64>,
    invocation_addr: &Value,
    use_txid: &Value,
) -> R<()> {
    let p = &s["script_policy"];
    if single && p["template"] != "single_use_1_of_2" {
        return Err(SCRIPT);
    }
    let (expected_spk, _) = compile(p).map_err(|_| SCRIPT)?;
    let txid = s["txid"].as_str().ok_or("SEAL_UNAVAILABLE")?;
    let vout = s["vout"].as_u64().ok_or("SEAL_UNAVAILABLE")?;
    let t = c["txs"].get(txid).ok_or("SEAL_UNAVAILABLE")?;
    let tip = uint(&c["tip_height"], UNHEALTHY)?;
    let h = height(c, t).map_err(|_| "SEAL_UNAVAILABLE")?;
    if tip - h + 1 < depth {
        return Err("SEAL_UNAVAILABLE");
    }
    let o = t["outputs"]
        .get(vout.to_string())
        .ok_or("SEAL_UNAVAILABLE")?;
    if bytes(&o["script_pubkey_hex"], SCRIPT)? != expected_spk {
        return Err(SCRIPT);
    }
    witness(c, t)?;
    funding(c, t, anchor_height.unwrap_or(h), &[])?;
    let mut spend = None;
    for (id, tx) in c["txs"].as_object().ok_or(UNHEALTHY)? {
        if tx.get("confirmed_height").is_none() && tx["in_mempool"] != true && tx["mempool"] != true
        {
            continue;
        }
        if let Some(input) = tx["inputs"].as_array().and_then(|xs| {
            xs.iter()
                .find(|x| x["prev_txid"] == txid && x["prev_vout"] == vout)
        }) {
            if spend.replace((id, tx, input)).is_some() {
                return Err(UNHEALTHY);
            }
        }
    }
    if let Some(hint) = o.get("spent_by_txid") {
        if spend.is_none_or(|(id, _, _)| hint != id.as_str()) {
            return Err(UNHEALTHY);
        }
    }
    let Some((id, tx, input)) = spend else {
        if o["absent_from_utxo"] == true {
            return Err("SEAL_SPENT");
        }
        return if single {
            Err("SEAL_UNAVAILABLE")
        } else {
            Ok(())
        };
    };
    if !single {
        return Err("SEAL_SPENT");
    }
    witness(c, tx)?;
    let w = input["witness"].as_array().ok_or(CONSTRUCTION)?;
    if w.len() != 3 || w[1] != "" {
        return Err("SEAL_SPENT");
    }
    let (_, frame) = anchor_frame(tx).map_err(|_| "SEAL_SPENT")?;
    if frame["action"] != "0x11"
        || &frame["commitment"] != invocation_addr
        || use_txid.as_str() != Some(id.as_str())
    {
        return Err("SEAL_SPENT");
    }
    let spend_height = height(c, tx).map_err(|_| "CHAIN_DEPTH_INSUFFICIENT")?;
    funding(c, tx, spend_height, &[])?;
    if tip - spend_height + 1 < depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_signature_encoding() {
        let valid = [0x30, 6, 2, 1, 1, 2, 1, 2, 1];
        assert!(der_all(&valid));
        for i in [0, 1, 2, 3, 5, 6, 8] {
            let mut x = valid;
            x[i] = 0xff;
            assert!(!der_all(&x))
        }
        assert!(!der_all(&[0x30, 7, 2, 2, 0, 0x7f, 2, 1, 1, 1]));
    }
}

#[cfg(test)]
mod invariant_tests {
    use super::*;
    fn funding_case() -> (Value, Value) {
        let parent = "11".repeat(32);
        let block = "22".repeat(32);
        let tip = "33".repeat(32);
        let script = [0x51u8];
        let prevout = format!("0020{}", hex(&Sha256::digest(script)));
        let c = json!({
            "tip_hash":tip,"tip_height":10, "blocks":{&block:8,&tip:10},
            "txs":{&parent:{"block_hash":block,"confirmed_height":8,
                "outputs":{"0":{"script_pubkey_hex":prevout}}}},"names":{}
        });
        let spend = json!({"confirmed_height":10,"block_hash":tip,
            "inputs":[{"prev_txid":parent,"prev_vout":0,"script_sig_hex":"",
                "witness":["300602010102010201","51"],"prevout_script_pubkey_hex":prevout}]});
        (c, spend)
    }
    #[test]
    fn all_inputs_are_bound_and_scan_only_allows_two_selector_encodings() {
        let (chain, tx) = funding_case();
        witness(&chain, &tx).unwrap();
        let mut changed = tx.clone();
        changed["inputs"] = json!([]);
        assert_eq!(witness(&chain, &changed), Err(CONSTRUCTION));
        for raw in ["00", "02", "0100", "300602010102010202"] {
            let mut changed = tx.clone();
            changed["inputs"][0]["witness"]
                .as_array_mut()
                .unwrap()
                .insert(1, json!(raw));
            assert_eq!(witness(&chain, &changed), Err(CONSTRUCTION));
        }
        let mut changed = tx.clone();
        changed["inputs"][0]["prevout_script_pubkey_hex"] = json!("002000");
        assert_eq!(witness(&chain, &changed), Err(CONSTRUCTION));
    }
    #[test]
    fn funding_uses_active_confirmed_parents_even_with_explicit_script_hints() {
        let (mut chain, tx) = funding_case();
        active_chain(&chain).unwrap();
        funding(&chain, &tx, 10, &[]).unwrap();
        let id = tx["inputs"][0]["prev_txid"].as_str().unwrap();
        chain["txs"][id]["confirmed_height"] = json!(10);
        assert_eq!(active_chain(&chain), Err(VOID));
        assert_eq!(funding(&chain, &tx, 10, &[]), Err(CONSTRUCTION));
        chain["txs"][id]["block_hash"] = chain["tip_hash"].clone();
        assert_eq!(funding(&chain, &tx, 10, &[]), Err(CONSTRUCTION));
        funding(&chain, &tx, 10, &[(id, 0)]).unwrap();
        chain["txs"].as_object_mut().unwrap().remove(id);
        assert_eq!(funding(&chain, &tx, 10, &[]), Err(CONSTRUCTION));
        chain["blocks"]["44".repeat(32)] = json!(8);
        assert_eq!(active_chain(&chain), Err(VOID));
    }
    #[test]
    fn anchor_requires_one_indexed_zero_value_frame() {
        let script = format!("6a05534c4e4b012201{}00", "55".repeat(32));
        let mut t = json!({"opreturn_hex":script});
        assert_eq!(anchor_frame(&t), Err(FRAME));
        t["outputs"] = json!({"3":{"script_pubkey_hex":script,"value_sat":1}});
        assert_eq!(anchor_frame(&t), Err(FRAME));
        t["outputs"]["3"]["value_sat"] = json!(0);
        assert_eq!(anchor_frame(&t).unwrap().0, 3);
        t["outputs"]["7"] = t["outputs"]["3"].clone();
        assert_eq!(anchor_frame(&t), Err(FRAME));
    }
}
