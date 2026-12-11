use super::voluntary::Active;
use super::*;
use std::collections::BTreeSet;

fn locate<'a>(
    c: &'a Value,
    reg: &Value,
    height: u64,
) -> Result<Option<(&'a str, &'a Value)>, String> {
    for (name, line) in c["names"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(n, l)| (n.as_str(), l))
        .chain(
            c["name_registrations"]
                .as_object()
                .into_iter()
                .flatten()
                .flat_map(|(n, ls)| arr(ls).iter().map(move |l| (n.as_str(), l))),
        )
    {
        if line["registration"] == *reg {
            return Ok(
                schema("schemas/common.schema.json#/$defs/NameStr", &json!(name))
                    .then_some((name, line)),
            );
        }
    }
    let id = reg["txid"].as_str().ok_or(INCOMPLETE)?;
    if c["txindex"] == true && arr(&c["absent_txids"]).contains(&reg["txid"]) {
        return Ok(None);
    }
    if let Some(tx) = c["txs"].get(id) {
        if tx["in_mempool"] == true || tx["confirmed_height"].as_u64().is_some_and(|h| h > height) {
            return Ok(None);
        }
        if let Some(out) = ledger::output(tx, reg["vout"].as_u64().ok_or(INCOMPLETE)?) {
            let raw = hex::decode(out["script_pubkey_hex"].as_str().ok_or(INCOMPLETE)?)
                .map_err(|_| INCOMPLETE)?;
            if raw.first() != Some(&0x52)
                || ledger::name_prefix_raw(&raw).is_ok_and(|op| {
                    !schema("schemas/common.schema.json#/$defs/NameStr", &op["name"])
                })
            {
                return Ok(None);
            }
        }
    }
    Err(INCOMPLETE.into())
}
fn prefix(l: &Value, h: u64, recovery_veto: bool) -> Result<&[Value], String> {
    let us = l["updates"].as_array().ok_or(INCOMPLETE)?;
    let error_height = l["first_error_height"].as_u64();
    if (l["history_truncated"] == true && error_height.is_none_or(|error| error <= h))
        || (!recovery_veto && error_height.is_some_and(|error| error <= h))
        || us.is_empty()
    {
        return Err(INCOMPLETE.into());
    }
    let end = us.partition_point(|u| u["confirmed_height"].as_u64().is_some_and(|n| n <= h));
    Ok(&us[..end])
}
fn proposals(l: &Value, from: u64, to: u64) -> bool {
    arr(&l["updates"])
        .iter()
        .filter(|u| {
            u["confirmed_height"]
                .as_u64()
                .is_some_and(|h| h >= from && h <= to)
        })
        .any(|u| {
            let is = |s: &Value| {
                s.as_str()
                    .is_some_and(|raw| raw.starts_with("6a05534c4e4b13"))
            };
            is(&u["opreturn_hex"])
                || arr(&u["opreturns"])
                    .iter()
                    .any(|o| is(&o["script_pubkey_hex"]))
        })
}
// MTP is monotone. Once an observed block within this horizon establishes
// majority, a sparse map need not repeat the time at the maturity block.
fn calendar_trigger_at(i: &Value, height: u64) -> Result<bool, String> {
    let Some(time) = i["origin_bundle"]["opened_majority_unix"].as_u64() else {
        return Ok(false);
    };
    let c = &i["chain"];
    let confirmed_time = |entry: &Value| {
        let h = entry["confirmed_height"].as_u64()?;
        (c["blocks"][entry["block_hash"].as_str()?] == h)
            .then_some((h, entry["block_time"].as_u64()?))
    };
    let histories = c["names"]
        .as_object()
        .into_iter()
        .flat_map(|entries| entries.values())
        .chain(
            c["name_registrations"]
                .as_object()
                .into_iter()
                .flat_map(|entries| entries.values())
                .flat_map(arr),
        );
    let times = c["block_times"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(h, t)| Some((h.parse::<u64>().ok()?, t.as_u64()?)))
        .chain(
            c["txs"]
                .as_object()
                .into_iter()
                .flat_map(|entries| entries.values())
                .filter_map(confirmed_time),
        )
        .chain(
            histories
                .flat_map(|line| arr(&line["updates"]))
                .filter_map(confirmed_time),
        );
    let mut at_height = false;
    for (h, t) in times {
        if h <= height && t >= time {
            return Ok(true);
        }
        at_height |= h == height;
    }
    let boundary = i["at_time"]
        .as_u64()
        .or(c["credible_utc_interval"][1].as_u64());
    if !at_height && boundary.is_some_and(|h| h >= time) {
        return Err(INCOMPLETE.into());
    }
    Ok(false)
}

pub(super) fn walk<'a>(
    i: &'a Value,
    base: &Value,
    initial_id: &str,
    mut line: &'a Value,
    eval: u64,
    hbind: u64,
    cap: Option<u64>,
) -> Result<(Active, Value, bool), String> {
    let c = &i["chain"];
    let b = &i["origin_bundle"];
    let p = &b["origin"]["payload"];
    let nr = &p["name_recovery"];
    let policy = both(&nr["disposer_pk"], &nr["arbiter_pk"]);
    let spk = hex::encode(ledger::compile(&policy)?.0);
    let mut op = outpoint(&nr["recovery_seal"]);
    let mut current = Active::initial(i, base, initial_id)?;
    let mut next_from = hbind;
    let mut prev = Value::Null;
    let mut final_vout = Value::Null;
    let mut autonomous_from = if p.get("guardian_policy").is_none() {
        Some(Emancipation {
            height: 0,
            update_index: None,
        })
    } else {
        None
    };
    let mut deferred_handover_error = None;
    if let (Some(k), Some(rec)) = (cap, b.get("capacity_record")) {
        match handover(
            line,
            k,
            &rec["payload"]["subject_new_owner_policy"],
            eval,
            &base["owner_policy"],
        ) {
            Ok(handover) => autonomous_from = handover,
            Err(code) => deferred_handover_error = Some(code),
        }
    }
    // Prior surfaces include revealed keys, hash-only outputs, and committed
    // childhood recovery policies. Each exemption is scoped to its own path.
    let mut prior_policies = vec![&base["owner_policy"]];
    let mut childhood_lineage = p.get("guardian_policy").is_some();
    let mut burned = false;
    let mut outcome = Value::Null;
    let delay = nr["delay_blocks"].as_u64().ok_or(INCOMPLETE)?;
    let expiry = if c["network"] == "regtest" { 30 } else { 36000 };
    let mut heights = BTreeSet::new();
    let max = i["max_automaton_steps"].as_u64().unwrap_or(1024).min(1024);
    for hop in 0..=256 {
        let out = ledger::output(
            &c["txs"][op["txid"].as_str().ok_or(INCOMPLETE)?],
            op["vout"].as_u64().ok_or(INCOMPLETE)?,
        )
        .ok_or(INCOMPLETE)?;
        let Some((id, tx)) = spending_at(c, &op, out, eval)? else {
            break;
        };
        let h = tx["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if h < next_from {
            return Err(INCOMPLETE.into());
        }
        let end = h + delay;
        let f = ledger::frame_from_tx(tx).unwrap_or(Value::Null);
        let mut continuations = vec![];
        if let Some(outs) = tx["outputs"].as_object() {
            for (k, o) in outs {
                if o["script_pubkey_hex"] == spk {
                    continuations.push(k.parse::<u64>().map_err(|_| INCOMPLETE)?);
                }
            }
        } else {
            for (v, o) in arr(&tx["outputs"]).iter().enumerate() {
                if o["script_pubkey_hex"] == spk {
                    continuations.push(v as u64)
                }
            }
        }
        if hop == 256
            || f["action"] != "0x0c"
            || continuations.len() != 1
            || ledger::witness_profile(c, tx).is_err()
        {
            burned = true;
            break;
        }
        if proposals(line, next_from, h) {
            current = voluntary::advance(
                i,
                &base["origin_id"],
                line,
                current,
                h,
                hbind,
                next_from,
                autonomous_from,
                true,
            )?;
            line = lineage(c, &current.name, &current.registration)?;
        }
        heights.insert(h);
        op = json!({"txid":id,"vout":continuations[0]});
        current.recovery_seal = op.clone();
        let next = ledger::output(tx, continuations[0]).ok_or(INCOMPLETE)?;
        let nxt =
            spending_at(c, &op, next, eval)?.and_then(|(_, tx)| tx["confirmed_height"].as_u64());
        let veto_horizon = eval.min(end - 1);
        let max_steps = i["max_history_steps"].as_u64();
        let limit = max_steps.unwrap_or(16384).min(16384) as usize;
        let confirmed = prefix(line, veto_horizon, true)?;
        let us = &confirmed[..confirmed.len().min(limit)];
        let mut cancel = None;
        let mut custody = true;
        for (n, u) in us.iter().enumerate() {
            if n > 0 && us[n - 1]["owner_policy"] != u["owner_policy"] && !is_signed(u, &us[n - 1])?
            {
                custody = false
            }
            let uh = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
            if uh < hbind || !u.get("opreturns").is_some() && !u.get("opreturn_hex").is_some() {
                continue;
            }
            // Skip semantic processing of hostile values/frames on the old
            // registration; only an authenticated self-update can cancel.
            let prior = n.checked_sub(1).map(|j| &us[j]);
            if !prior.is_some_and(|prev| {
                prev["owner_policy"] == u["owner_policy"] && is_signed(u, prev) == Ok(true)
            }) {
                continue;
            }
            let Ok(frames) =
                history_frames(u, us[0]["confirmed_height"].as_u64().ok_or(INCOMPLETE)?)
            else {
                continue;
            };
            if current.awaiting
                || current
                    .activation
                    .is_some_and(|(height, index)| uh == height && n <= index)
                || !custody
                || uh < h
                || !frames
                    .iter()
                    .any(|ch| ch["action"] == "0x10" && ch["commitment"] == f["commitment"])
            {
                continue;
            }
            if c["blocks"][u["block_hash"].as_str().ok_or(INCOMPLETE)?] != uh {
                return Err(INCOMPLETE.into());
            }
            let adult = autonomous_from.is_some_and(|k| uh > k.height);
            if !adult && p["claims"].get("majority_commitment").is_some() {
                let t = b["opened_majority_unix"].as_u64().ok_or(INCOMPLETE)?;
                if u["block_time"]
                    .as_u64()
                    .or(c["block_times"][uh.to_string()].as_u64())
                    .ok_or(INCOMPLETE)?
                    >= t
                {
                    continue;
                }
            }
            if !adult && cap.is_some_and(|k| uh >= k) {
                continue;
            }
            voluntary::require_live_depth(i, uh)?;
            cancel = Some(uh);
            break;
        }
        if nxt.is_some_and(|k| k < end && cancel.is_none_or(|ch| k < ch)) {
            // A spend while pending burns the continuation, but leaves the
            // already-open proposal eligible for cancellation or maturity.
            burned = true;
        }
        if let Some(h) = cancel {
            next_from = h;
            heights.insert(h);
            current.cancelled.push(f["commitment"].clone());
            outcome = json!("cancelled_restored");
            if burned {
                break;
            }
            continue;
        }
        if eval < end {
            return Err("RECOVERY_FORBIDDEN".into());
        }
        if line["history_truncated"] == true
            && line["first_error_height"]
                .as_u64()
                .is_none_or(|bad| bad < end)
        {
            return Err(INCOMPLETE.into());
        }
        heights.insert(end);
        next_from = end;
        let reg = json!({"txid":f["reg_txid"],"vout":f["reg_vout"]});
        let key = crypto::object_id(&reg);
        let mut promote = None;
        if !current.seen.contains(&key) {
            if let Some((name, target)) = locate(c, &reg, h)? {
                let updates = prefix(target, end, false)?;
                if let (Some(first), Some(last)) = (
                    updates.first(),
                    updates.last().filter(|_| updates.len() <= limit),
                ) {
                    let fh = first["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
                    let lh = last["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
                    if c["blocks"][first["block_hash"].as_str().ok_or(INCOMPLETE)?] != fh {
                        return Err(INCOMPLETE.into());
                    }
                    let unknown = first["owner_policy"]["kind"] == "unknown_unspent_spk";
                    let origin_ok = if first["firstupdate_self_funded"] != true {
                        // A registrar-authored firstupdate never binds the recovery target.
                        false
                    } else if unknown {
                        let bytes =
                            hex::decode(first["output_script_hex"].as_str().ok_or(INCOMPLETE)?)
                                .map_err(|_| INCOMPLETE)?;
                        let raw = ledger::name_prefix_raw(&bytes).map_err(|_| INCOMPLETE)?;
                        let tail = raw["trailing_script_pubkey"].as_str().ok_or(INCOMPLETE)?;
                        if raw["name"] != name
                            || raw["op"] != "NAME_FIRSTUPDATE"
                            || first["owner_policy"]["spk_hex"] != tail
                            || !(tail.starts_with("0014") && tail.len() == 44
                                || tail.starts_with("0020") && tail.len() == 68)
                        {
                            return Err(INCOMPLETE.into());
                        }
                        if raw["minimal_pushes"] != true {
                            false
                        } else {
                            let val = value_from(&raw, &first["owner_policy"], true)
                                .map_err(|_| INCOMPLETE)?;
                            if ["grant", "cred", "release", "notary"]
                                .iter()
                                .any(|k| val["link"].get(k).is_some())
                                || val.get("nostr").is_some()
                            {
                                return Err(INCOMPLETE.into());
                            }
                            val["link"]["origin"] == base["origin_id"]
                        }
                    } else {
                        read_update(first, name, None, updates.len() == 1, true, fh)
                            .is_ok_and(|s| s.value["link"]["origin"] == base["origin_id"])
                    };
                    let intact = updates.windows(2).all(|pair| {
                        let (prev, u) = (&pair[0], &pair[1]);
                        let ph = prev["confirmed_height"].as_u64();
                        let uh = u["confirmed_height"].as_u64();
                        ph.zip(uh).is_some_and(|(ph, uh)| {
                            ph <= uh
                                && uh < ph.saturating_add(expiry)
                                && u["block_hash"]
                                    .as_str()
                                    .is_some_and(|bh| c["blocks"][bh] == uh)
                        }) && (u["owner_policy"] == prev["owner_policy"]
                            || is_signed(u, prev) == Ok(true))
                    });
                    if fh <= h
                        && first["op"] == "NAME_FIRSTUPDATE"
                        && outpoint(first) == reg
                        && first["firstupdate_self_funded"] == true
                        && end < lh.saturating_add(expiry)
                        && intact
                        && origin_ok
                    {
                        promote = Some((name, target, &first["owner_policy"]));
                    }
                }
            }
        }
        if let Some((name, l, owner)) = promote {
            if let Some(state) = autonomous_from.as_mut() {
                state.update_index = None;
            }
            current.registration = reg;
            current.name = name.to_owned();
            current.owner_policy = owner.clone();
            prev = current.id.clone();
            current.id = f["commitment"].clone();
            // Retain every previous active lineage's pre-trigger keys. A policy
            // merely registered before the trigger but promoted after it is not
            // a childhood guardian policy.
            let majority = b["opened_majority_unix"].as_u64();
            let trigger = cap.is_some_and(|k| end >= k)
                || (autonomous_from.is_none() && calendar_trigger_at(i, end)?);
            if let Some(code) = deferred_handover_error.take() {
                if !trigger {
                    return Err(code);
                }
            }
            for u in arr(&line["updates"]) {
                let height = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
                if height > end {
                    break;
                }
                let pretrigger = cap.is_none_or(|capacity| height < capacity)
                    && majority.is_none_or(|t| u["block_time"].as_u64().is_none_or(|bt| bt < t));
                if childhood_lineage && pretrigger {
                    let prior_policy = &u["owner_policy"];
                    let already_revealed = prior_policy["kind"] == "unknown_unspent_spk"
                        && prior_policies.iter().any(|previous| {
                            let known = previous.get("owner_policy").unwrap_or(previous);
                            canonical_owner(known)
                                .is_ok_and(|spk| prior_policy["spk_hex"] == hex::encode(spk))
                        });
                    if !already_revealed {
                        prior_policies.push(u);
                    }
                }
            }
            childhood_lineage &= !trigger;
            final_vout = json!(continuations[0]);
            line = l;
            current.seq += 1;
            current.awaiting = false;
            current.aborted_rebinds = 0;
            current.activation = None;
            current.maturity = None;
            current.seen.insert(key);
            current.doc_fields = Value::Null;
            outcome = json!("promoted");
            if !trigger {
                let carried = arr(&b["recovery_bindings"])
                    .iter()
                    .find(|doc| json!(crypto::object_id(doc)) == current.id)
                    .map(|doc| &doc["owner_policy"]);
                if owner["kind"] == "unknown_unspent_spk" {
                    if let Some(policy) = carried.filter(|p| {
                        canonical_owner(p).is_ok_and(|spk| owner["spk_hex"] == hex::encode(spk))
                    }) {
                        prior_policies.push(policy);
                    }
                } else {
                    prior_policies.push(owner);
                }
            }
            let disjoint = |candidate: &Value, governed| -> Result<bool, String> {
                for prior in &prior_policies {
                    if !pretrigger_disjoint(candidate, prior, governed)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            };
            if trigger
                && autonomous_from.is_none()
                && matches!(owner["kind"].as_str(), Some("key" | "multisig"))
                && disjoint(owner, true)?
            {
                let ops = arr(&l["updates"]);
                if let Some((index, h)) = ops
                    .windows(2)
                    .enumerate()
                    .find(|(_, u)| {
                        u[1]["op"] == "NAME_UPDATE"
                            && u[1]["confirmed_height"].as_u64().is_some_and(|h| h <= eval)
                            && u[1]["owner_policy"] == *owner
                            && u[0]["owner_policy"] == *owner
                            && is_signed(&u[1], &u[0]) == Ok(true)
                    })
                    .and_then(|(index, u)| {
                        u[1]["confirmed_height"].as_u64().map(|h| (index + 1, h))
                    })
                {
                    voluntary::require_live_depth(i, h)?;
                    autonomous_from = Some(Emancipation {
                        height: end.max(h),
                        update_index: (h >= end).then_some(index),
                    });
                    current.emancipated_by_majority = cap.is_none_or(|k| end < k);
                }
            }
            if let (Some(k), Some(rec)) = (cap, b.get("capacity_record")) {
                if autonomous_from.is_none()
                    && !trigger
                    && disjoint(&rec["payload"]["subject_new_owner_policy"], false)?
                {
                    autonomous_from = handover(
                        line,
                        k,
                        &rec["payload"]["subject_new_owner_policy"],
                        eval,
                        &base["owner_policy"],
                    )?;
                }
            }
            if current.seen.len() > 256 {
                return Err(INCOMPLETE.into());
            }
        } else {
            outcome = json!("aborted_rec_invalid")
        }
        if burned {
            break;
        }
    }
    if let Some(code) = deferred_handover_error {
        return Err(code);
    }
    // A recovery opened while Step 3 was pending can defer activation until
    // its invalid target has been discarded. Recheck the surviving binding.
    if current.awaiting {
        let end = current.maturity.ok_or(INCOMPLETE)?;
        if let Some((h, index)) = voluntary::activation(
            c,
            line,
            &current.name,
            end,
            &base["origin_id"],
            eval,
            expiry,
        )? {
            voluntary::require_live_depth(i, h)?;
            current.awaiting = false;
            current.activation = Some((h, index));
        } else {
            let has_record = arr(&b["voluntary_rebind_bindings"])
                .iter()
                .any(|doc| json!(crypto::object_id(doc)) == current.id);
            return Err(if has_record { BAD_BIND } else { INCOMPLETE }.into());
        }
    }
    current.emancipated = autonomous_from.is_some_and(|k| k.height <= eval);
    if heights.iter().filter(|h| **h > hbind).count() as u64 > max {
        return Err(INCOMPLETE.into());
    }
    if proposals(line, next_from, eval) {
        current = voluntary::advance(
            i,
            &base["origin_id"],
            line,
            current,
            eval,
            hbind,
            next_from,
            autonomous_from,
            false,
        )?;
    }
    if current.seq > 1 && current.doc_fields.is_null() {
        let rec = arr(&b["recovery_bindings"])
            .iter()
            .find(|doc| json!(crypto::object_id(doc)) == current.id)
            .ok_or(INCOMPLETE)?;
        ingress(rec, "seallink-name-binding/1", i).map_err(|e| {
            if e == "CHAIN_MISMATCH" {
                e
            } else {
                BAD_BIND.into()
            }
        })?;
        if current.owner_policy["kind"] == "unknown_unspent_spk" {
            if current.owner_policy["spk_hex"]
                != hex::encode(canonical_owner(&rec["owner_policy"]).map_err(|_| BAD_BIND)?)
            {
                return Err(BAD_BIND.into());
            }
            current.owner_policy = rec["owner_policy"].clone();
        }
        if rec["binding_mode"] != "recovery"
            || rec["origin_id"] != base["origin_id"]
            || rec["seq"] != current.seq
            || rec["supersedes_binding_id"] != prev
            || rec["name"] != current.name
            || rec["owner_policy"] != current.owner_policy
            || rec["registration"] != current.registration
            || rec["next_recovery_vout"] != final_vout
            || rec["next_recovery_policy"] != policy
        {
            return Err(BAD_BIND.into());
        }
    }
    let mut ctx = i.clone();
    ctx["name"] = json!(current.name);
    ctx["at_height"] = json!(eval);
    ctx["expected_registration"] = current.registration.clone();
    ctx["require_writer"] = json!(true);
    for k in ["check_role", "check_manifest", "expected_owner_policy"] {
        ctx.as_object_mut().unwrap().remove(k);
    }
    if line["updates"]
        .as_array()
        .and_then(|a| a.last())
        .is_some_and(|u| u["owner_policy"]["kind"] == "unknown_unspent_spk")
    {
        ctx["expected_owner_policy"] = current.owner_policy.clone();
    }
    let (result, _) =
        resolve_inner(&ctx, true).map_err(|e| if e == HISTORY { INCOMPLETE.into() } else { e })?;
    if result.owner_policy["kind"] != "unknown_unspent_spk" {
        current.owner_policy = result.owner_policy;
    }
    Ok((current, outcome, burned))
}
