//! Voluntary-only transitions for a verified initial binding. Recovery and
//! emancipation have their own transition evidence and are checked by status.
use super::*;
use crate::identity::Entry;

const INCOMPLETE: &str = "ORIGIN_STATUS_INCOMPLETE";
const INVALID: &str = "ORIGIN_BINDING_INVALID";
const VERSION: u64 = 0x7100;

pub(super) struct Active {
    pub pin: Value,
    pub binding_id: String,
    pub last: Option<&'static str>,
    pub steps: BTreeSet<u64>,
}

fn reg_id(frame: &Value) -> Value {
    json!({"txid":frame["b2_reg_txid"],"vout":frame["b2_reg_vout"]})
}
fn h(e: &Entry) -> u64 {
    e.raw["confirmed_height"].as_u64().unwrap_or_default()
}
fn registration(u: &Value) -> Value {
    json!({"txid":u["txid"],"vout":u["vout"]})
}

fn target<'a>(chain: &'a Value, r: &Value) -> Option<(&'a str, &'a Value)> {
    for (k, l) in chain["names"].as_object()?.iter() {
        if l["registration"] == *r {
            return Some((k, l));
        }
    }
    if let Some(all) = chain["name_registrations"].as_object() {
        for (k, ls) in all {
            if let Some(line) = array(ls).iter().find(|l| l["registration"] == *r) {
                return Some((k, line));
            }
        }
    }
    None
}

pub(super) fn history(
    i: &Value,
    name: &str,
    line: &Value,
    until: u64,
    stop: impl Fn(&Entry) -> bool,
) -> R<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut reached = until;
    let raw = array(&line["updates"]);
    let limit = i["max_history_steps"].as_u64().unwrap_or(4096);
    let first = raw.first().ok_or(INCOMPLETE)?;
    let first_h = first["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
    if registration(first) != line["registration"] || line["history_truncated"] == true {
        return Err(INCOMPLETE.into());
    }
    for u in raw {
        let cur = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if cur > until {
            break;
        }
        if entries.len() as u64 >= limit || entries.last().is_some_and(|e| h(e) > cur) {
            return Err(INCOMPLETE.into());
        }
        if i["chain"]["blocks"]
            .get(u["block_hash"].as_str().ok_or(INCOMPLETE)?)
            .and_then(Value::as_u64)
            != Some(cur)
        {
            return Err("CHAIN_DEPTH_INSUFFICIENT".into());
        }
        let e = identity::parse_update(name, u, entries.last(), first_h, true)?;
        if e.frame
            .as_ref()
            .is_some_and(|f| f["critical_scope"] == "forward_only")
        {
            return Err(INCOMPLETE.into());
        }
        let done = stop(&e);
        entries.push(e);
        if done {
            reached = cur;
            break;
        }
    }
    if line["first_error_height"]
        .as_u64()
        .is_some_and(|n| n <= reached)
    {
        return Err(INCOMPLETE.into());
    }
    Ok(entries)
}
pub(super) fn lifetime(i: &Value) -> u64 {
    if i["chain"]["network"] == "regtest" {
        30
    } else {
        36000
    }
}

fn binds_name_input(chain: &Value, tx: &Value, update: &Entry) -> R<bool> {
    let pin = &update.raw["prev_input"];
    let expected = ledger::compile(&pin["witness_policy"])?.0;
    let input = array(&tx["inputs"])
        .iter()
        .find(|v| v["prev_txid"] == pin["txid"] && v["prev_vout"] == pin["vout"])
        .ok_or(INVALID)?;
    let funding = &chain["txs"][pin["txid"].as_str().ok_or(INVALID)?];
    let prevout = if funding.is_null() {
        &input["prevout_script_pubkey_hex"]
    } else {
        &funding["outputs"][pin["vout"].as_u64().ok_or(INVALID)?.to_string()]["script_pubkey_hex"]
    };
    let bytes = wire::unhex(prevout.as_str().ok_or(INVALID)?).ok_or(INVALID)?;
    if bytes == expected {
        return Ok(true);
    }
    Ok(ledger::parse_name(&bytes)
        .is_ok_and(|p| p["trailing_script_pubkey"] == wire::hex(&expected)))
}

fn checked_rebind<'a>(i: &'a Value, proposal: &Entry, frame: &Value) -> R<&'a Value> {
    let id = proposal.raw["txid"].as_str().ok_or(INVALID)?;
    let (tx, th) = anchored(
        i,
        &json!(id),
        "0x13",
        frame["commitment"].as_str().ok_or(INVALID)?,
    )?;
    if th != h(proposal)
        || tx["block_hash"] != proposal.raw["block_hash"]
        || ledger::frame_in(tx)?.as_ref() != Some(frame)
        || tx["version"].as_u64() != Some(VERSION)
        || proposal.raw["version"].as_u64() != Some(VERSION)
        || !binds_name_input(&i["chain"], tx, proposal)?
        || proposal.value != json!({})
    {
        return Err(INVALID.into());
    }
    // "{}" is an exact canonical byte-string requirement for the Step 2 write.
    let script =
        wire::unhex(proposal.raw["output_script_hex"].as_str().ok_or(INVALID)?).ok_or(INVALID)?;
    if ledger::parse_name(&script)?["value"] != "{}" {
        return Err(INVALID.into());
    }
    Ok(tx)
}

pub(super) fn cancelled(
    i: &Value,
    entries: &[Entry],
    cid: &Value,
    start: u64,
    deadline: u64,
) -> R<Option<u64>> {
    for e in entries {
        if h(e) < start || h(e) >= deadline {
            continue;
        }
        if e.frame
            .as_ref()
            .is_some_and(|f| f["action"] == "0x10" && &f["commitment"] == cid)
        {
            let (tx, ch) = anchored(i, &e.raw["txid"], "0x10", cid.as_str().ok_or(INVALID)?)?;
            if ch != h(e)
                || e.raw["block_hash"] != tx["block_hash"]
                || !binds_name_input(&i["chain"], tx, e)?
            {
                return Err(INVALID.into());
            }
            return Ok(Some(h(e)));
        }
    }
    Ok(None)
}

struct Candidate<'a> {
    json: &'a Value,
    name: &'a str,
    line: &'a Value,
    frame: &'a Value,
    start: u64,
    deadline: u64,
    id: &'a str,
}
impl Candidate<'_> {
    fn activate(&self, i: &Value, old: &Value, proposal: &Entry, until: u64) -> R<u64> {
        let c = self.json;
        object(i, c, "seallink-name-binding/1")?;
        if c["binding_mode"] != "voluntary"
            || c["seq"].as_u64() != old["seq"].as_u64().and_then(|s| s.checked_add(1))
            || c["supersedes_binding_id"] != digest(old)
            || c["registration"] != reg_id(self.frame)
            || c["origin_id"] != old["origin_id"]
            || c["name"] != self.name
            || c["delay_blocks"] != self.frame["delay_blocks"]
            || digest(c) != self.id
        {
            return Err(INVALID.into());
        }
        let consent = &c["consent_outpoint"];
        let entries = history(i, self.name, self.line, until, |e| {
            h(e) >= self.deadline && e.authored && e.value["link"]["origin"] == c["origin_id"]
        })?;
        let offer = entries
            .iter()
            .position(|e| e.raw["txid"] == consent["txid"])
            .ok_or(INVALID)?;
        let offered = &entries[offer];
        let offer_h = h(offered);
        if offer_h >= self.start
            || !offered.authored
            || offered.raw["op"] != "NAME_UPDATE"
            || offered.raw["version"].as_u64() != Some(VERSION)
            || offered.raw["vout"] == consent["vout"]
            || offered.spk != ledger::compile(&c["owner_policy"])?.0
        {
            return Err(INVALID.into());
        }
        let id = consent["txid"].as_str().ok_or(INVALID)?;
        let offer_tx = &i["chain"]["txs"][id];
        if height(i, offer_tx)? != offer_h
            || offer_tx["version"].as_u64() != Some(VERSION)
            || offer_tx["block_hash"] != offered.raw["block_hash"]
            || !binds_name_input(&i["chain"], offer_tx, offered)?
        {
            return Err(INVALID.into());
        }
        ledger::profile_w(&i["chain"], offer_tx)?;
        let output = &offer_tx["outputs"][consent["vout"].as_u64().ok_or(INVALID)?.to_string()];
        if output["script_pubkey_hex"] != wire::hex(&offered.spk)
            || output
                .get("spent_by_txid")
                .is_some_and(|id| id != &proposal.raw["txid"])
        {
            return Err(INVALID.into());
        }
        let rebind = checked_rebind(i, proposal, self.frame)?;
        if !spends(rebind, consent) {
            return Err(INVALID.into());
        }
        if entries[..offer]
            .iter()
            .any(|e| e.authored && e.value["link"].get("origin").is_some())
        {
            return Err(INVALID.into());
        }
        let mut previous_h = offer_h;
        for e in &entries[offer..] {
            if !e.authored || e.spk != offered.spk || h(e) - previous_h >= lifetime(i) {
                return Err(INVALID.into());
            }
            if e.value["link"].get("origin").is_some() {
                if h(e) < self.deadline || e.value["link"]["origin"] != c["origin_id"] {
                    return Err(INVALID.into());
                }
                return Ok(h(e));
            }
            previous_h = h(e);
        }
        Err(INVALID.into())
    }
}

pub(super) fn resolve(
    i: &Value,
    b: &Value,
    initial: &Value,
    hb: u64,
    at: Option<u64>,
    autonomous: bool,
) -> R<Active> {
    let chain = &i["chain"];
    let until = at
        .or_else(|| chain["tip_height"].as_u64())
        .ok_or("CHAIN_UNHEALTHY")?;
    let min_d = b["origin"]["payload"]["name_recovery"]["delay_blocks"]
        .as_u64()
        .unwrap_or(0)
        .max(144);
    let mut binding = initial;
    let mut since = hb;
    let mut seen = BTreeSet::new();
    let mut heights = BTreeSet::new();
    let mut last = None;
    loop {
        let reg = &binding["registration"];
        let name = binding["name"].as_str().ok_or(INVALID)?;
        let line = identity::lineage(chain, name, reg, Some(until))?;
        let entries = history(i, name, line, until, |e| {
            h(e) >= since
                && e.frame.as_ref().is_some_and(|f| f["action"] == "0x13")
                && !seen.contains(e.raw["txid"].as_str().unwrap_or_default())
        })?;
        if entries.iter().any(|e| {
            e.authored
                && e.value["link"]
                    .get("origin")
                    .is_some_and(|v| v != &initial["origin_id"])
        }) {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        let end = entries.last().ok_or(INCOMPLETE)?;
        let next = end.frame.as_ref().filter(|f| {
            f["action"] == "0x13"
                && h(end) >= since
                && !seen.contains(end.raw["txid"].as_str().unwrap_or_default())
        });
        let Some(frame) = next else {
            if !end.authored {
                return Err("NAME_WRITER_UNVERIFIED".into());
            }
            if until.saturating_sub(h(end)) >= lifetime(i) {
                return Err("NAME_EXPIRED".into());
            }
            if at.is_none() && chain["names"][name]["registration"] != *reg {
                return Err(INVALID.into());
            }
            if at.is_none() && !array(&line["mempool_updates"]).is_empty() {
                return Err(Error::Incomplete(
                    "mempool descendants of active origin binding",
                ));
            }
            return Ok(Active {
                binding_id: digest(binding),
                pin: json!({"name":name,"registration":reg,"owner_policy":end.raw["owner_policy"]}),
                last,
                steps: heights,
            });
        };
        let txid = end.raw["txid"].as_str().ok_or(INVALID)?;
        seen.insert(txid.to_owned());
        let start = h(end);
        let delay = frame["delay_blocks"].as_u64().ok_or(INVALID)?;
        if !autonomous || !(min_d..=35000).contains(&delay) {
            last = Some("rejected");
            continue;
        }
        let r = reg_id(frame);
        let Some((target_name, target_line)) = target(chain, &r) else {
            last = Some("rejected");
            continue;
        };
        let first = &target_line["updates"][0];
        if first["op"] != "NAME_FIRSTUPDATE"
            || registration(first) != r
            || first["confirmed_height"].as_u64().is_none_or(|n| n > start)
        {
            last = Some("rejected");
            continue;
        }
        if r == *reg {
            return Err(INVALID.into());
        }
        let deadline = start.checked_add(delay).ok_or(INVALID)?;
        let window = until.min(deadline - 1);
        let old_window = history(i, name, line, window, |_| false)?;
        let new_window = history(i, target_name, target_line, window, |_| false)?;
        if !end.authored
            || !entries
                .get(entries.len().saturating_sub(2))
                .is_some_and(|e| e.authored)
        {
            last = Some("rejected");
            continue;
        }
        checked_rebind(i, end, frame)?;
        heights.insert(start);
        if heights.len() as u64 > i["max_automaton_steps"].as_u64().unwrap_or(1024) {
            return Err(INCOMPLETE.into());
        }
        let cancels = [
            cancelled(i, &old_window, &frame["commitment"], start, deadline)?,
            cancelled(i, &new_window, &frame["commitment"], start, deadline)?,
        ];
        if let Some(cancel) = cancels.into_iter().flatten().min() {
            heights.insert(cancel);
            if heights.len() as u64 > i["max_automaton_steps"].as_u64().unwrap_or(1024) {
                return Err(INCOMPLETE.into());
            }
            if old_window.iter().any(|e| {
                h(e) > start
                    && h(e) <= cancel
                    && e.frame.as_ref().is_some_and(|f| f["action"] == "0x13")
            }) {
                return Err(Error::Incomplete("overlapping pending voluntary proposals"));
            }
            last = Some("cancelled_restored");
            continue;
        }
        if until < deadline {
            return Err("RECOVERY_FORBIDDEN".into());
        }
        // Promotion precedes Step-3 verification and cannot return the old pin.
        heights.insert(deadline);
        let cid = frame["commitment"].as_str().ok_or(INVALID)?;
        let candidate = array(&b["voluntary_rebind_bindings"])
            .iter()
            .find(|v| digest(v) == cid)
            .ok_or(INCOMPLETE)?;
        let activation = Candidate {
            json: candidate,
            name: target_name,
            line: target_line,
            frame,
            start,
            deadline,
            id: cid,
        }
        .activate(i, binding, end, until)?;
        heights.insert(activation);
        if heights.len() as u64 > i["max_automaton_steps"].as_u64().unwrap_or(1024) {
            return Err(INCOMPLETE.into());
        }
        last = Some("promoted");
        binding = candidate;
        since = activation;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::BufReader;

    #[test]
    fn promotion_requires_offer_prevout_witness_and_matching_candidate() {
        // The published projection lacks the offer transaction's input. Add
        // the missing evidence in memory and check the resulting transitions.
        let file = File::open(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/security-conformance.json"
        ))
        .unwrap();
        let suite: Value = serde_json::from_reader(BufReader::new(file)).unwrap();
        let mut i = suite["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit")
            .unwrap()["inputs"]
            .clone();
        drop(suite);
        let b = i["origin_bundle"].clone();
        let c = &b["voluntary_rebind_bindings"][0];
        let initial = &b["name_binding"];
        let eval = |i: &Value, b: &Value| resolve(i, b, initial, 749010, None, true);
        assert!(eval(&i, &b).is_err());
        let name = c["name"].as_str().unwrap();
        let offer_id = c["consent_outpoint"]["txid"].as_str().unwrap();
        let offer = i["chain"]["names"][name]["updates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["txid"] == offer_id)
            .unwrap();
        let mut vin = i["chain"]["txs"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|t| array(&t["inputs"]))
            .find(|v| v["prev_txid"] == offer_id)
            .unwrap()
            .clone();
        vin["prev_txid"] = offer["prev_input"]["txid"].clone();
        vin["prev_vout"] = offer["prev_input"]["vout"].clone();
        i["chain"]["txs"][offer_id]["inputs"] = json!([vin]);
        let state = eval(&i, &b).map_err(Error::outcome).unwrap();
        assert_eq!(state.pin["registration"], c["registration"]);
        assert_eq!(state.binding_id, digest(c));
        assert_eq!(state.last, Some("promoted"));
        let mut withheld = b.clone();
        withheld["voluntary_rebind_bindings"] = json!([]);
        assert!(matches!(
            eval(&i, &withheld),
            Err(Error::Refused(INCOMPLETE))
        ));
    }
}
