//! SPEC-04 §6 governed recovery through a chain of continuation outpoints.
use super::*;

const INCOMPLETE: &str = "ORIGIN_STATUS_INCOMPLETE";
pub(super) struct State<'a> {
    pub binding: &'a Value,
    pub since: u64,
    pub seal: Option<Value>,
    pub last: Option<&'static str>,
    pub burned: bool,
    pub steps: BTreeSet<u64>,
}

fn previous<'a>(i: &'a Value, binding: &Value, h: u64) -> R<&'a Value> {
    let name = binding["name"].as_str().ok_or(INCOMPLETE)?;
    Ok(
        identity::lineage(&i["chain"], name, &binding["registration"], Some(h))
            .map_err(|_| INCOMPLETE)?,
    )
}

fn preimage_valid(
    i: &Value,
    c: &Value,
    old: &Value,
    seen: &BTreeSet<Vec<u8>>,
    h: u64,
    spk: &[u8],
) -> R<bool> {
    if object(i, c, "seallink-name-binding/1").is_err()
        || c["binding_mode"] != "recovery"
        || c["origin_id"] != old["origin_id"]
        || c["supersedes_binding_id"] != digest(old)
        || c["seq"].as_u64() != old["seq"].as_u64().and_then(|s| s.checked_add(1))
        || seen.contains(&wire::jcs(&c["registration"]))
        || !ledger::compile(&c["next_recovery_policy"]).is_ok_and(|p| p.0 == spk)
    {
        return Ok(false);
    }
    let line = previous(i, c, h)?;
    let name = c["name"].as_str().ok_or(INCOMPLETE)?;
    if line["history_truncated"] == true
        || line["first_error_height"].as_u64().is_some_and(|n| n <= h)
    {
        return Err(INCOMPLETE.into());
    }
    let first = &line["updates"][0];
    if first.is_null() {
        return Err(INCOMPLETE.into());
    }
    if first["confirmed_height"].as_u64().is_none_or(|n| n > h)
        || first["firstupdate_self_funded"] != true
        || first["op"] != "NAME_FIRSTUPDATE"
    {
        return Ok(false);
    }
    let entries = super::rebind::history(i, name, line, h, |_| false)?;
    let expected = ledger::compile(&c["owner_policy"])?.0;
    Ok(!entries.is_empty()
        && entries.iter().all(|e| {
            e.authored
                && e.spk == expected
                && e.value["link"]
                    .get("origin")
                    .is_none_or(|oid| oid == &old["origin_id"])
        })
        && entries[0].value["link"]["origin"] == old["origin_id"]
        && h - entries.last().unwrap().raw["confirmed_height"]
            .as_u64()
            .ok_or(INCOMPLETE)?
            < super::rebind::lifetime(i))
}

pub(super) fn walk<'a>(
    i: &Value,
    b: &'a Value,
    initial: &'a Value,
    hb: u64,
    at: Option<u64>,
) -> R<State<'a>> {
    let nr = &b["origin"]["payload"]["name_recovery"];
    let until = at
        .or_else(|| i["chain"]["tip_height"].as_u64())
        .ok_or("CHAIN_UNHEALTHY")?;
    let mut state = State {
        binding: initial,
        since: hb,
        seal: nr.get("recovery_seal").cloned(),
        last: None,
        burned: false,
        steps: BTreeSet::new(),
    };
    let mut seen = BTreeSet::from([wire::jcs(&initial["registration"])]);
    let mut last_transition = hb;
    let max = i["max_automaton_steps"].as_u64().unwrap_or(1024);
    while let Some(seal) = state.seal.as_ref() {
        let Some(id) = status::spend_id(i, seal, at)? else {
            break;
        };
        let tx = &i["chain"]["txs"][&id];
        let h = tx["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        height(i, tx)?;
        if h < last_transition {
            return Err(Error::Incomplete(
                "overlapping or out-of-order recovery proposals",
            ));
        }
        let name = state.binding["name"].as_str().ok_or(INCOMPLETE)?;
        let line = previous(i, state.binding, h)?;
        let prior = super::rebind::history(i, name, line, h, |_| false)?;
        if prior.iter().any(|e| {
            e.raw["confirmed_height"]
                .as_u64()
                .is_some_and(|n| n >= state.since)
                && e.frame.as_ref().is_some_and(|f| f["action"] == "0x13")
        }) {
            return Err(Error::Incomplete(
                "governed recovery crossing voluntary rebind events",
            ));
        }
        state.steps.insert(h);
        if state.steps.len() as u64 > max {
            return Err(INCOMPLETE.into());
        }
        let frame = ledger::frame_in(tx).ok().flatten();
        let Some(frame) = frame.filter(|f| {
            f["action"] == "0x0c"
                && ledger::profile_w(&i["chain"], tx).is_ok()
                && institutional_spend(tx, seal).is_ok()
        }) else {
            state.burned = true;
            state.seal = None;
            break;
        };
        let spk = ledger::compile(&institution(nr))?.0;
        let c = array(&b["recovery_bindings"])
            .iter()
            .find(|v| digest(v) == frame["commitment"]);
        let vout = if let Some(c) = c {
            let v = c["next_recovery_vout"].as_u64();
            if v.is_none_or(|n| {
                tx["outputs"][n.to_string()]["script_pubkey_hex"] != wire::hex(&spk)
            }) || !preimage_valid(i, c, state.binding, &seen, h, &spk)?
            {
                state.burned = true;
                state.seal = None;
                break;
            }
            v.ok_or(INCOMPLETE)?
        } else {
            let mut hits = tx["outputs"]
                .as_object()
                .ok_or(INCOMPLETE)?
                .iter()
                .filter(|(_, o)| o["script_pubkey_hex"] == wire::hex(&spk));
            let idx = hits
                .next()
                .ok_or(INCOMPLETE)?
                .0
                .parse::<u64>()
                .map_err(|_| INCOMPLETE)?;
            if hits.next().is_some() {
                return Err(INCOMPLETE.into());
            }
            idx
        };
        let deadline = h
            .checked_add(nr["delay_blocks"].as_u64().ok_or("WIRE_INTEGER")?)
            .ok_or(INCOMPLETE)?;
        let mut window = super::rebind::history(i, name, line, until.min(deadline - 1), |_| false)?;
        if window.iter().any(|e| {
            e.raw["confirmed_height"].as_u64().is_some_and(|n| n >= h)
                && e.frame.as_ref().is_some_and(|f| f["action"] == "0x13")
        }) {
            return Err(Error::Incomplete(
                "voluntary rebind crossing a pending recovery",
            ));
        }
        if let Some(t) = b["opened_majority_unix"].as_u64().filter(|_| {
            b["origin"]["payload"]["claims"]
                .get("majority_commitment")
                .is_some()
        }) {
            window.retain(|e| {
                i["chain"]["block_times"][e.raw["confirmed_height"].to_string()]
                    .as_u64()
                    .is_some_and(|mtime| mtime < t)
            })
        }
        let cancel = super::rebind::cancelled(i, &window, &frame["commitment"], h, deadline)?;
        state.seal = Some(json!({"txid":id,"vout":vout,"script_policy":institution(nr)}));
        if let Some(hc) = cancel {
            state.last = Some("cancelled_restored");
            state.steps.insert(hc);
            last_transition = hc;
        } else {
            let c = c.ok_or(INCOMPLETE)?;
            if until < deadline {
                return Err("RECOVERY_FORBIDDEN".into());
            }
            state.binding = c;
            state.since = deadline;
            last_transition = deadline;
            state.last = Some("promoted");
            state.steps.insert(deadline);
            seen.insert(wire::jcs(&c["registration"]));
        }
        if state.steps.len() as u64 > max {
            return Err(INCOMPLETE.into());
        }
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_distinguishes_malformed_spend_and_live_delay() {
        let t: Value = serde_json::from_str(include_str!(
            "../../../../vectors/trace-02-guardian-succession-assent.json"
        ))
        .unwrap();
        let branches = &t["name_recovery_positive_traces"];
        let chain = &branches["branch_a_timely_0x10_cancel_restores_b1"]["chain_state"];
        let bundle = json!({"origin":t["origin"]["object"],"recovery_bindings":[branches["candidate_b2"]["object"]]});
        let mut i = json!({"chain":chain});
        let initial = &t["name_binding"]["object"];
        let seal = &bundle["origin"]["payload"]["name_recovery"]["recovery_seal"];
        let tid = seal["txid"].as_str().unwrap();
        let spend = chain["txs"][tid]["outputs"]["0"]["spent_by_txid"]
            .as_str()
            .unwrap();
        let h = chain["txs"][spend]["confirmed_height"].as_u64().unwrap();
        let eval = |i: &Value| walk(i, &bundle, initial, 749010, Some(h));
        assert!(matches!(
            eval(&i),
            Err(Error::Refused("CHAIN_TX_CONSTRUCTION"))
        ));
        let mut funding =
            chain["txs"][t["name_binding_txid"].as_str().unwrap()]["inputs"][0].clone();
        funding["prev_txid"] = json!("12".repeat(32));
        i["chain"]["txs"][tid]["inputs"] = json!([funding]);
        let state = eval(&i).map_err(Error::outcome).unwrap();
        assert!(state.burned);
        assert!(state.seal.is_none());
        assert_eq!(state.binding, initial);
        i["chain"]["txs"][spend]["inputs"][0]["witness"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!(""));
        assert!(matches!(
            eval(&i),
            Err(Error::Refused("RECOVERY_FORBIDDEN"))
        ));
    }
}
