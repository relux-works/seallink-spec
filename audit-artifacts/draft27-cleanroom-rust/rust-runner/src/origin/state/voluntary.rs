use super::*;
use std::collections::BTreeSet;

pub(super) struct Active {
    pub seq: u64,
    pub awaiting: bool,
    pub aborted_rebinds: u8,
    pub activation: Option<(u64, usize)>,
    pub maturity: Option<u64>,
    pub doc_fields: Value,
    pub seen: HashSet<String>,
    pub scheduled: BTreeSet<u64>,
    pub name: String,
    pub registration: Value,
    pub owner_policy: Value,
    pub id: Value,
    pub emancipated_by_majority: bool,
    pub emancipated: bool,
    pub recovery_seal: Value,
    pub outcome: Value,
    pub cancelled: Vec<Value>,
}
impl Active {
    pub fn initial(i: &Value, bind: &Value, id: &str) -> Result<Self, String> {
        Ok(Self {
            name: bind["name"].as_str().ok_or(BAD_BIND)?.to_owned(),
            registration: bind["registration"].clone(),
            owner_policy: bind["owner_policy"].clone(),
            id: json!(id),
            emancipated_by_majority: false,
            emancipated: false,
            recovery_seal: outpoint(
                &i["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"],
            ),
            outcome: Value::Null,
            cancelled: vec![],
            seq: 1,
            awaiting: false,
            aborted_rebinds: 0,
            activation: None,
            maturity: None,
            doc_fields: Value::Null,
            seen: HashSet::from([crypto::object_id(&bind["registration"])]),
            scheduled: BTreeSet::new(),
        })
    }
}
fn ops(l: &Value, _cutoff: u64) -> Result<&[Value], String> {
    let a = l["updates"].as_array().ok_or(INCOMPLETE)?;
    if a.is_empty()
        || (l["history_truncated"] == true && l["first_error_height"].as_u64().is_none())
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
    let updates = l["updates"].as_array().ok_or(INCOMPLETE)?;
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
        updates
            .get(n + 1)
            .is_none_or(|next| next["confirmed_height"].as_u64().is_none_or(|h| h > cutoff)),
        true,
        updates[0]["confirmed_height"].as_u64().ok_or(INCOMPLETE)?,
    )
    .map_err(|e| if e == HISTORY { INCOMPLETE.into() } else { e })
}

pub(super) fn require_live_depth(i: &Value, height: u64) -> Result<(), String> {
    if i.get("at_height").is_none() {
        let tip = i["chain"]["tip_height"].as_u64().ok_or(INCOMPLETE)?;
        if tip.checked_sub(height).map_or(0, |d| d + 1)
            < i["operator_min_depth"].as_u64().unwrap_or(1)
        {
            return Err("CHAIN_DEPTH_INSUFFICIENT".into());
        }
    }
    Ok(())
}
fn cancellation(
    i: &Value,
    name: &str,
    l: &Value,
    o: &Offer,
    eval: u64,
) -> Result<Option<u64>, String> {
    let c = &i["chain"];
    let limit = i["max_history_steps"].as_u64().unwrap_or(16384).min(16384) as usize;
    let hi = eval.min(o.proposal + o.delay - 1);
    let mut cancel = None;
    for (n, u) in ops(l, hi)?.iter().take(limit).enumerate() {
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
            cancel = Some(h);
            break;
        }
    }
    if l["first_error_height"]
        .as_u64()
        .is_some_and(|h| h <= cancel.unwrap_or(hi))
    {
        return Err(INCOMPLETE.into());
    }
    Ok(cancel)
}

// Validate the interval itself. This excludes rotations after the maturity
// height, which can legitimately precede the subject's activation update.
fn invariant(c: &Value, o: &Offer, oid: &Value, expiry: u64) -> Result<bool, String> {
    invariant_until(c, o, oid, expiry, o.proposal + o.delay)
}
fn invariant_until(
    c: &Value,
    o: &Offer,
    oid: &Value,
    expiry: u64,
    end: u64,
) -> Result<bool, String> {
    let updates = ops(o.line, end)?;
    let offer_spk = hex::encode(canonical_owner(&o.policy)?);
    // A confirmed change of the target script inside the protected interval
    // conclusively invalidates the offer, independently of older witnesses.
    for update in updates {
        let h = update["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if !(o.height..=end).contains(&h) {
            continue;
        }
        let raw = hex::decode(update["output_script_hex"].as_str().ok_or(INCOMPLETE)?)
            .map_err(|_| INCOMPLETE)?;
        let output = ledger::name_prefix_raw(&raw).map_err(|_| INCOMPLETE)?;
        if output["trailing_script_pubkey"] != offer_spk {
            return Ok(false);
        }
    }
    let mut last = None;
    let mut continuous = true;
    let mut cleared_at_maturity = false;
    let maturity = o.proposal + o.delay;
    for (n, u) in updates.iter().enumerate() {
        let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if h > end {
            break;
        }
        let s = read(c, o.line, n, o.name, end)?;
        if h >= o.height
            && s.authored
            && s.frames
                .iter()
                .any(|f| f["critical_scope"] == "forward_only")
        {
            return Err(INCOMPLETE.into());
        }
        if n > 0
            && (h >= last.unwrap_or(0) + expiry
                || (!s.signed && u["owner_policy"] != updates[n - 1]["owner_policy"]))
        {
            continuous = false;
        }
        last = Some(h);
        if !continuous
            || (h >= o.height
                && (s.u["owner_policy"] != o.policy || (!s.authored && !cleared_at_maturity)))
        {
            return Ok(false);
        }
        if let Some(pin) = s.value["link"].get("origin") {
            if pin != oid || h < maturity {
                return Ok(false);
            }
            if h == maturity && s.authored && u["op"] == "NAME_UPDATE" {
                cleared_at_maturity = true;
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
pub(super) fn activation(
    c: &Value,
    line: &Value,
    name: &str,
    end: u64,
    oid: &Value,
    eval: u64,
    expiry: u64,
) -> Result<Option<(u64, usize)>, String> {
    let updates = ops(line, eval)?;
    for (n, u) in updates.iter().enumerate() {
        let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if h < end || h > eval {
            continue;
        }
        let s = read(c, line, n, name, eval).map_err(|code| {
            if code == INVALID || code == "WIRE_DUPLICATE" {
                BAD_BIND.into()
            } else {
                code
            }
        })?;
        if n > 0 {
            let old = &updates[n - 1];
            if h >= old["confirmed_height"].as_u64().ok_or(INCOMPLETE)? + expiry
                || (u["owner_policy"] != old["owner_policy"] && !s.signed)
            {
                return Err(BAD_BIND.into());
            }
        }
        if s.authored && u["op"] == "NAME_UPDATE" && s.value["link"]["origin"] == *oid {
            let raw = hex::decode(u["output_script_hex"].as_str().ok_or(INCOMPLETE)?)
                .map_err(|_| INCOMPLETE)?;
            let parsed = ledger::name_prefix_raw(&raw).map_err(|_| INCOMPLETE)?;
            value_from(&parsed, &u["owner_policy"], true).map_err(|_| BAD_BIND)?;
            return Ok(Some((h, n)));
        }
    }
    if line["history_truncated"] == true
        && line["first_error_height"]
            .as_u64()
            .is_none_or(|h| h <= eval)
    {
        return Err(INCOMPLETE.into());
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
    initial_id: &str,
    eval: u64,
    hbind: u64,
    autonomous_from: Option<Emancipation>,
) -> Result<Active, String> {
    advance(
        i,
        &bind["origin_id"],
        initial,
        Active::initial(i, bind, initial_id)?,
        eval,
        hbind,
        hbind,
        autonomous_from,
        false,
    )
}
pub(super) fn advance<'a>(
    i: &'a Value,
    oid: &Value,
    mut line: &'a Value,
    mut active: Active,
    eval: u64,
    hbind: u64,
    mut earliest: u64,
    mut autonomous_from: Option<Emancipation>,
    intercept: bool,
) -> Result<Active, String> {
    let c = &i["chain"];
    let expiry = if c["network"] == "regtest" { 30 } else { 36000 };
    let max = i["max_automaton_steps"].as_u64().unwrap_or(1024).min(1024);
    'active: loop {
        let updates = ops(line, eval)?;
        let max_steps = i["max_history_steps"].as_u64().unwrap_or(16384).min(16384);
        let mut continuous = true;
        for (n, u) in updates.iter().enumerate() {
            let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
            if h > eval {
                break;
            }
            if n > 0
                && h >= updates[n - 1]["confirmed_height"]
                    .as_u64()
                    .ok_or(INCOMPLETE)?
                    .saturating_add(expiry)
            {
                return Err(BAD_BIND.into());
            }
            let step = read(c, line, n, &active.name, eval).map_err(|code| {
                if active.doc_fields["binding_mode"] == "voluntary"
                    && matches!(code.as_str(), INVALID | "WIRE_DUPLICATE")
                {
                    BAD_BIND.into()
                } else {
                    code
                }
            })?;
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
                if active.aborted_rebinds >= 16
                    || n as u64 >= max_steps
                    || !history_within_budget(updates, h, Some(max_steps))
                    || active
                        .activation
                        .is_some_and(|(ah, index)| h == ah && n <= index)
                {
                    continue;
                }
                if intercept && h == eval {
                    active.outcome = json!("rejected");
                    continue;
                }
                if autonomous_from.is_none_or(|t| {
                    h < t.height
                        || (h == t.height && t.update_index.is_some_and(|index| n <= index))
                }) || !continuous
                    || n == 0
                    || step.value != json!({})
                {
                    active.outcome = json!("rejected");
                    continue;
                }
                let raw = hex::decode(u["output_script_hex"].as_str().ok_or(INCOMPLETE)?)
                    .map_err(|_| INCOMPLETE)?;
                if !matches!(
                    ledger::name_prefix_raw(&raw)?["value"].as_str(),
                    Some("{}" | "")
                ) {
                    active.outcome = json!("rejected");
                    continue;
                }
                let prev = read(c, line, n - 1, &active.name, h)?;
                if !prev.authored {
                    active.outcome = json!("rejected");
                    continue;
                }
                for (j, other) in updates.iter().enumerate() {
                    if other["confirmed_height"].as_u64() != Some(h) {
                        continue;
                    }
                    let other = read(c, line, j, &active.name, h)?;
                    if other
                        .frames
                        .iter()
                        .any(|f| f["critical_scope"] == "forward_only")
                    {
                        return Err(INCOMPLETE.into());
                    }
                }
                let Some(o) = verify_offer(i, &active.name, line, u, &fr)? else {
                    active.outcome = json!("rejected");
                    continue;
                };
                let reg = &o.line["registration"];
                if active.seen.contains(&crypto::object_id(reg)) {
                    active.outcome = json!("rejected");
                    continue;
                }
                let first = &ops(o.line, h)?[0];
                let fu = first["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
                let current = ops(o.line, h)?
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
                if !history_within_budget(
                    arr(&o.line["updates"]),
                    h,
                    Some(max_steps.saturating_sub(1)),
                ) {
                    active.outcome = json!("rejected");
                    continue;
                }
                require_live_depth(i, h)?;
                event(&mut active.scheduled, h, hbind, max)?;
                if !invariant_until(c, &o, oid, expiry, h)? {
                    active.outcome = json!("rejected");
                    continue;
                }
                // A valid recovery spend intercepts the pending proposal before either
                // registration can cancel it at that same height (SPEC-04 §5.3 Phase 3).
                let cancel_horizon = if intercept {
                    eval.saturating_sub(1)
                } else {
                    eval
                };
                let first_cancel = cancellation(i, &active.name, line, &o, cancel_horizon)?;
                let b2_horizon = first_cancel.unwrap_or(cancel_horizon).min(h + o.delay - 1);
                let b2_cancel = cancellation(i, o.name, o.line, &o, b2_horizon)?;
                let cancels = [first_cancel, b2_cancel];
                if let Some(ch) = cancels.iter().flatten().min().copied() {
                    require_live_depth(i, ch)?;
                    event(&mut active.scheduled, ch, hbind, max)?;
                    active.cancelled.push(o.candidate.clone());
                    active.aborted_rebinds += 1;
                    active.outcome = json!("cancelled_restored");
                    earliest = ch;
                    continue;
                }
                let end = h + o.delay;
                if eval < end {
                    if intercept {
                        active.aborted_rebinds += 1;
                        active.outcome = json!("intercepted_by_0x0c");
                        return Ok(active);
                    }
                    return Err("RECOVERY_FORBIDDEN".into());
                }
                event(&mut active.scheduled, end, hbind, max)?;
                if !history_within_budget(updates, end, Some(max_steps))
                    || !history_within_budget(
                        arr(&o.line["updates"]),
                        end,
                        Some(max_steps.saturating_sub(1)),
                    )
                    || !invariant(c, &o, oid, expiry)?
                {
                    active.aborted_rebinds += 1;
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
                let activation = activation(c, o.line, o.name, end, oid, eval, expiry)?;
                let docs = arr(&i["origin_bundle"]["voluntary_rebind_bindings"]);
                if activation.is_none() && !intercept {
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
                let activated = activation.map_or(end, |(height, _)| height);
                if activation.is_some() {
                    require_live_depth(i, activated)?;
                    event(&mut active.scheduled, activated, hbind, max)?;
                }
                active.doc_fields = json!({"binding_mode":"voluntary","supersedes_binding_id":active.id,
                    "consent_outpoint":o.consent,"delay_blocks":o.delay,"owner_policy":o.policy});
                active.id = o.candidate;
                active.name = o.name.into();
                active.registration = reg.clone();
                active.owner_policy = o.policy;
                active.outcome = json!("promoted");
                active.awaiting = activation.is_none();
                active.aborted_rebinds = 0;
                active.activation = activation;
                active.maturity = Some(end);
                active.seq += 1;
                active.seen.insert(crypto::object_id(reg));
                if active.seen.len() > 256 {
                    return Err(INCOMPLETE.into());
                }
                if active.awaiting {
                    return Ok(active);
                }
                if let Some(state) = autonomous_from.as_mut() {
                    // The original handover index belongs to the superseded registration.
                    state.update_index = None;
                }
                line = o.line;
                earliest = activated;
                continue 'active;
            }
        }
        if !intercept && !history_within_budget(updates, eval, Some(max_steps)) {
            return Err(INCOMPLETE.into());
        }
        if !continuous && !intercept {
            return Err(BROKEN_LIVE_CUSTODY.into());
        }
        break;
    }
    if intercept {
        return Ok(active);
    }
    if active.doc_fields["binding_mode"] == "voluntary" {
        let doc = arr(&i["origin_bundle"]["voluntary_rebind_bindings"])
            .iter()
            .find(|d| crypto::object_id(d) == active.id.as_str().unwrap_or(""))
            .ok_or(INCOMPLETE)?;
        ingress(doc, "seallink-name-binding/1", i).map_err(|_| BAD_BIND)?;
        if doc["seq"] != active.seq
            || doc["origin_id"] != *oid
            || doc["name"] != active.name
            || doc["registration"] != active.registration
            || active
                .doc_fields
                .as_object()
                .unwrap()
                .iter()
                .any(|(k, v)| doc[k] != *v)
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
    let (resolved, _) = resolve_inner(&a, true).map_err(|e| match e.as_str() {
        HISTORY => INCOMPLETE.into(),
        "NAME_EXPIRED" => BAD_BIND.into(),
        "NAME_WRITER_UNVERIFIED" => BROKEN_LIVE_CUSTODY.into(),
        _ => e,
    })?;
    active.owner_policy = resolved.owner_policy;
    Ok(active)
}
