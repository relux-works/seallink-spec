use super::*;
use std::collections::BTreeSet;

pub(super) struct Active {
    pub name: String,
    pub registration: Value,
    pub owner_policy: Value,
    pub id: Value,
    pub outcome: Value,
    pub cancelled: Vec<Value>,
}
fn ops(l: &Value) -> Result<&[Value], String> {
    let a = l["updates"].as_array().ok_or(INCOMPLETE)?;
    if a.is_empty()
        || a.len() > 16384
        || l["history_truncated"] == true
        || a[0]["op"] != "NAME_FIRSTUPDATE"
        || outpoint(&a[0]) != l["registration"]
    {
        return Err(INCOMPLETE.into());
    }
    Ok(a)
}
fn read<'a>(
    c: &Value,
    l: &'a Value,
    n: usize,
    name: &str,
    cutoff: u64,
) -> Result<Update<'a>, String> {
    let updates = ops(l)?;
    let u = &updates[n];
    let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
    let prev = n.checked_sub(1).map(|k| &updates[k]);
    if h > cutoff
        || c["blocks"][u["block_hash"].as_str().ok_or(INCOMPLETE)?] != h
        || missing_name_input(c, u)
        || prev.is_some_and(|p| p["confirmed_height"].as_u64().is_none_or(|ph| ph > h))
        || l["first_error_height"].as_u64().is_some_and(|feh| feh <= h)
    {
        return Err(INCOMPLETE.into());
    }
    read_update(
        u,
        name,
        prev,
        true,
        true,
        updates[0]["confirmed_height"].as_u64().ok_or(INCOMPLETE)?,
    )
    .map_err(|e| if e == HISTORY { INCOMPLETE.into() } else { e })
}

fn cancellation(
    c: &Value,
    name: &str,
    l: &Value,
    o: &Offer,
    eval: u64,
) -> Result<Option<u64>, String> {
    let hi = eval.min(o.proposal + o.delay - 1);
    let mut cancel = None;
    for (n, u) in ops(l)?.iter().enumerate() {
        let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if h < o.proposal || h > hi {
            continue;
        }
        let step = read(c, l, n, name, hi)?;
        if step.authored
            && step
                .frames
                .iter()
                .any(|f| f["action"] == "0x10" && f["commitment"] == o.candidate)
        {
            cancel = Some(cancel.map_or(h, |prev: u64| prev.min(h)));
        }
    }
    Ok(cancel)
}

// Validate the interval itself. This excludes rotations after the maturity
// height, which can legitimately precede the subject's activation update.
fn invariant(c: &Value, o: &Offer, oid: &Value, expiry: u64) -> Result<bool, String> {
    let end = o.proposal + o.delay;
    let updates = ops(o.line)?;
    let mut last = None;
    let mut continuous = true;
    for (n, u) in updates.iter().enumerate() {
        let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if h > end {
            break;
        }
        let s = read(c, o.line, n, o.name, end)?;
        if n > 0
            && (h >= last.unwrap_or(0) + expiry
                || (!s.signed && u["owner_policy"] != updates[n - 1]["owner_policy"]))
        {
            continuous = false;
        }
        last = Some(h);
        if h < o.height {
            continue;
        }
        if !continuous || s.u["owner_policy"] != o.policy || !s.authored {
            return Ok(false);
        }
        if let Some(pin) = s.value["link"].get("origin") {
            if h < end || pin != oid {
                return Ok(false);
            }
        }
    }
    if o.line["first_error_height"]
        .as_u64()
        .is_some_and(|h| h <= end)
    {
        return Err(INCOMPLETE.into());
    }
    Ok(last.is_some_and(|h| end < h + expiry))
}
fn activation(
    c: &Value,
    o: &Offer,
    oid: &Value,
    eval: u64,
    expiry: u64,
) -> Result<Option<u64>, String> {
    let end = o.proposal + o.delay;
    let updates = ops(o.line)?;
    for (n, u) in updates.iter().enumerate() {
        let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if h < end || h > eval {
            continue;
        }
        let s = read(c, o.line, n, o.name, eval)?;
        if n > 0 {
            let old = &updates[n - 1];
            if h >= old["confirmed_height"].as_u64().ok_or(INCOMPLETE)? + expiry
                || (u["owner_policy"] != old["owner_policy"] && !s.signed)
            {
                return Err(BAD_BIND.into());
            }
        }
        if s.authored && u["op"] == "NAME_UPDATE" && s.value["link"]["origin"] == *oid {
            return Ok(Some(h));
        }
    }
    Ok(None)
}

fn event(heights: &mut BTreeSet<u64>, h: u64, initial: u64, max: u64) -> Result<(), String> {
    if h > initial {
        heights.insert(h);
    }
    if heights.len() as u64 > max {
        return Err(INCOMPLETE.into());
    }
    Ok(())
}

pub(super) fn walk(
    i: &Value,
    bind: &Value,
    initial: &Value,
    eval: u64,
    hbind: u64,
    autonomous: bool,
) -> Result<Active, String> {
    let c = &i["chain"];
    let oid = &bind["origin_id"];
    let expiry = if c["network"] == "regtest" { 30 } else { 36000 };
    let max = i["max_automaton_steps"].as_u64().unwrap_or(1024).min(1024);
    let mut scheduled = BTreeSet::new();
    let mut active = Active {
        name: bind["name"].as_str().ok_or(BAD_BIND)?.into(),
        registration: bind["registration"].clone(),
        owner_policy: bind["owner_policy"].clone(),
        id: json!(crypto::object_id(bind)),
        outcome: Value::Null,
        cancelled: Vec::new(),
    };
    let mut line = initial;
    let mut seen = HashSet::from([crypto::object_id(&active.registration)]);
    let mut earliest = hbind;
    let mut seq = 1;
    let mut final_offer: Option<(Value, Value, u64, Value)> = None;
    'active: loop {
        let updates = ops(line)?;
        let mut continuous = true;
        for (n, u) in updates.iter().enumerate() {
            let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
            if h > eval {
                break;
            }
            let step = read(c, line, n, &active.name, eval)?;
            if n > 0 {
                let prev = &updates[n - 1];
                if h >= prev["confirmed_height"].as_u64().ok_or(INCOMPLETE)? + expiry
                    || (!step.signed && u["owner_policy"] != prev["owner_policy"])
                {
                    continuous = false;
                }
            }
            if step.authored && step.value["link"].get("origin").is_some_and(|v| v != oid) {
                return Err(BAD_BIND.into());
            }
            if h < earliest || !step.authored {
                continue;
            }
            for fr in step.frames {
                if fr["action"] != "0x13" {
                    continue;
                }
                if !autonomous || !continuous || n == 0 || step.value != json!({}) {
                    active.outcome = json!("rejected");
                    continue;
                }
                let raw = hex::decode(u["output_script_hex"].as_str().ok_or(INCOMPLETE)?)
                    .map_err(|_| INCOMPLETE)?;
                if ledger::name_prefix(&raw)?["value"] != "{}" {
                    active.outcome = json!("rejected");
                    continue;
                }
                let prev = read(c, line, n - 1, &active.name, h)?;
                if !prev.authored {
                    active.outcome = json!("rejected");
                    continue;
                }
                let Some(o) = verify_offer(i, &active.name, line, u, &fr)? else {
                    active.outcome = json!("rejected");
                    continue;
                };
                let reg = &o.line["registration"];
                if seen.contains(&crypto::object_id(reg)) {
                    active.outcome = json!("rejected");
                    continue;
                }
                let first = &ops(o.line)?[0];
                let fu = first["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
                let current = ops(o.line)?
                    .iter()
                    .rev()
                    .find(|v| v["confirmed_height"].as_u64().is_some_and(|k| k <= h));
                if fu > h
                    || current.is_none_or(|v| {
                        v["confirmed_height"]
                            .as_u64()
                            .is_none_or(|height| h >= height + expiry)
                    })
                {
                    active.outcome = json!("rejected");
                    continue;
                }
                event(&mut scheduled, h, hbind, max)?;
                let cancels = [
                    cancellation(c, &active.name, line, &o, eval)?,
                    cancellation(c, o.name, o.line, &o, eval)?,
                ];
                if let Some(ch) = cancels.iter().flatten().min().copied() {
                    event(&mut scheduled, ch, hbind, max)?;
                    active.cancelled.push(o.candidate.clone());
                    active.outcome = json!("cancelled_restored");
                    earliest = ch;
                    continue;
                }
                let end = h + o.delay;
                if eval < end {
                    return Err("RECOVERY_FORBIDDEN".into());
                }
                event(&mut scheduled, end, hbind, max)?;
                if !invariant(c, &o, oid, expiry)? {
                    active.outcome = json!("aborted_b2_invalid");
                    earliest = end;
                    continue;
                }
                if line["first_error_height"]
                    .as_u64()
                    .is_some_and(|bad| bad < end)
                {
                    return Err(INCOMPLETE.into());
                }
                for (j, s) in updates.iter().enumerate().skip(n + 1) {
                    if s["confirmed_height"].as_u64().ok_or(INCOMPLETE)? >= end {
                        break;
                    }
                    read(c, line, j, &active.name, end)?;
                }
                // Consensus promotes the candidate before checking its off-chain
                // preimage. Only the live terminal candidate needs presentation.
                let activation = activation(c, &o, oid, eval, expiry)?;
                let docs = arr(&i["origin_bundle"]["voluntary_rebind_bindings"]);
                if activation.is_none() {
                    return Err(if docs
                        .iter()
                        .any(|doc| json!(crypto::object_id(doc)) == o.candidate)
                    {
                        BAD_BIND
                    } else {
                        INCOMPLETE
                    }
                    .into());
                }
                let activated = activation.unwrap();
                event(&mut scheduled, activated, hbind, max)?;
                final_offer = Some((
                    active.id.clone(),
                    o.consent.clone(),
                    o.delay,
                    o.policy.clone(),
                ));
                active.id = o.candidate;
                active.name = o.name.into();
                active.registration = reg.clone();
                active.owner_policy = o.policy;
                active.outcome = json!("promoted");
                line = o.line;
                seq += 1;
                seen.insert(crypto::object_id(reg));
                earliest = activated;
                continue 'active;
            }
        }
        if !continuous {
            return Err(BAD_BIND.into());
        }
        break;
    }
    if let Some((previous, consent, delay, p)) = final_offer {
        let docs = arr(&i["origin_bundle"]["voluntary_rebind_bindings"]);
        let doc = docs
            .iter()
            .find(|d| crypto::object_id(d) == active.id.as_str().unwrap_or(""))
            .ok_or(INCOMPLETE)?;
        ingress(doc, "seallink-name-binding/1", i).map_err(|_| BAD_BIND)?;
        if doc["binding_mode"] != "voluntary"
            || doc["origin_id"] != *oid
            || doc["registration"] != active.registration
            || doc["owner_policy"] != p
            || doc["name"] != active.name
            || doc["seq"] != seq
            || doc["supersedes_binding_id"] != previous
            || doc["delay_blocks"] != delay
            || doc["consent_outpoint"] != consent
        {
            return Err(BAD_BIND.into());
        }
    }
    let mut a = i.clone();
    for k in ["check_role", "check_manifest", "expected_owner_policy"] {
        a.as_object_mut().unwrap().remove(k);
    }
    a["require_writer"] = json!(true);
    a["at_height"] = json!(eval);
    a["name"] = json!(active.name);
    a["expected_registration"] = active.registration.clone();
    let (resolved, _) =
        resolve_inner(&a, true).map_err(|e| if e == HISTORY { INCOMPLETE.into() } else { e })?;
    active.owner_policy = resolved.owner_policy;
    Ok(active)
}
