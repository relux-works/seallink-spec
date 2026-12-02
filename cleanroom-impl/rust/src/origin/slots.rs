//! SPEC-04 §§3.4–3.5. Authority derives from the spent slot and committed record.
use super::*;
use std::collections::BTreeMap;

#[derive(Clone)]
struct Slot {
    state: &'static str,
    seal: Value,
    record: Value,
    opened: u64,
    new_from: u64,
}
fn pair(a: &Value, b: &Value) -> Value {
    let (a, b) = if wire::jcs(a) < wire::jcs(b) {
        (a, b)
    } else {
        (b, a)
    };
    json!({"kind":"branch","template":"both_of_2","keys":{"a":a,"b":b}})
}
fn next(id: &str, vout: &Value, policy: &Value) -> Value {
    json!({"txid":id,"vout":vout,"script_policy":policy})
}
fn matches_output(t: &Value, idx: &Value, policy: &Value) -> R<bool> {
    Ok(
        t["outputs"][idx.as_u64().ok_or(MISSING)?.to_string()]["script_pubkey_hex"]
            == script(policy)?,
    )
}
fn present<'a>(b: &'a Value, k: &str, commit: &Value) -> R<Option<&'a Value>> {
    let Some(v) = b.get(k) else {
        return Ok(None);
    };
    Ok(v.as_array()
        .ok_or(MISSING)?
        .iter()
        .find(|x| commit == &wire::hex(&wire::sha(&wire::jcs(x)))))
}
fn vacancy(g: &Value) -> Value {
    pair(&g["disposer_pk"], &g["arbiter_pk"])
}
fn authorized(
    i: &Value,
    rec: &Value,
    g: &Value,
    n: u64,
    h: u64,
    s: &Slot,
    mods: &[&str],
) -> R<bool> {
    let b = &i["origin_bundle"];
    let c = &i["chain"];
    let op = &b["origin"]["payload"];
    let p = &rec["payload"];
    if p["origin_id"] != object_id(op)
        || p["slot"].as_u64() != Some(n)
        || p["revision"] != g["revision"]
        || p["prev_outpoint"] != super::op(&s.seal)
    {
        return Ok(false);
    }
    if wire::validate(rec, mods).is_err() || on_network(p, c).is_err() {
        return Ok(false);
    }
    if !pin_same(
        &p["issuer"],
        op.get("capacity_authority").unwrap_or(&op["issuer"]),
    ) {
        return Ok(false);
    }
    if authority(c, rec, &p["issuer"], h, mods).is_err() {
        return Ok(false);
    }
    let active = &p["active_policy"];
    if active["template"] != "either_of_2" {
        return Ok(false);
    }
    let keys = &active["keys"];
    let other = if keys["a"] == g["disposer_pk"] {
        &keys["b"]
    } else if keys["b"] == g["disposer_pk"] {
        &keys["a"]
    } else {
        return Ok(false);
    };
    if s.state == "initial_vacant" && p["activation_mode"] == "initial" {
        let disclosure = &b["initial_guardian_disclosures"][n.to_string()];
        let Some(salt) = disclosure["salt_hex"]
            .as_str()
            .and_then(|s| wire::decode(s).ok())
            .filter(|x| x.len() == 32)
        else {
            return Ok(false);
        };
        if disclosure
            .get("name_pin")
            .is_some_and(|pin| pin != &p["guardian"])
        {
            return Ok(false);
        }
        let declared = g["slots"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["slot"] == n)
            .ok_or(MISSING)?;
        let hash = wire::h_tag(
            "seallink-clause/1",
            &[salt, wire::jcs(&p["guardian"])].concat(),
        );
        if declared["initial_guardian_commitment"] != wire::hex(&hash) {
            return Ok(false);
        }
    } else if p["activation_mode"] == "appointed" {
        let pending = &p["pending_policy"];
        if pending["template"] != "guardian_slot_pending"
            || pending["keys"]["guardian"] != *other
            || pending["keys"]["disposer"] != g["disposer_pk"]
            || pending["keys"]["challenger"] != g["challenger_pk"]
            || pending["delay_blocks"] != g["appointment_delay_blocks"]
            || (s.new_from > 0 && h < s.new_from)
        {
            return Ok(false);
        }
    } else {
        return Ok(false);
    }
    let ah = object_id(p);
    let Some(assent) = b["guardian_assents"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| {
            let x = &a["payload"];
            x["target_type"] == "seallink-guardian/1"
                && x["target_id"] == ah
                && x["party_role"] == "guardian"
                && x["party_id"] == format!("slot-{n}")
                && x["party_name"] == p["guardian"]["name"]
        })
    else {
        return Ok(false);
    };
    let a = &assent["payload"];
    if on_network(a, c).is_err() || wire::validate(assent, mods).is_err() {
        return Ok(false);
    }
    let mtp = c["block_times"]
        .get(h.to_string())
        .and_then(Value::as_u64)
        .or_else(|| {
            c["txs"]
                .as_object()?
                .values()
                .find(|t| t["confirmed_height"] == h && t["block_time"].is_u64())?["block_time"]
                .as_u64()
        })
        .ok_or(MISSING)?;
    if mtp < a["issued_at"].as_u64().ok_or(MISSING)?
        || mtp >= a["expires_at"].as_u64().ok_or(MISSING)?
    {
        return Ok(false);
    }
    let args = json!({"chain":c,"issuer_pin":p["guardian"]});
    match crate::name::issuer(&args, assent, "grant", h, mods) {
        Ok(()) => Ok(true),
        Err(e) if e.starts_with("incomplete:") => Err(format!("{UNFINISHED}{e}")),
        Err(_) => Ok(false),
    }
}
fn trace(i: &Value, g: &Value, n: u64, slot: &mut Slot, at: u64, mods: &[&str]) -> R<()> {
    let c = &i["chain"];
    let b = &i["origin_bundle"];
    let min = i["operator_min_depth"].as_u64().unwrap_or(1).max(1);
    for _ in 0..=256 {
        if slot.state == "contested_burned" {
            return Ok(());
        }
        seal_output(c, &slot.seal, at)?;
        let spend = spender(c, &slot.seal, at);
        let (id, t) = match spend {
            Ok(Some(x)) => x,
            Ok(None) => return Ok(()),
            Err(_)
                if c["txs"]
                    .as_object()
                    .into_iter()
                    .flat_map(|x| x.values())
                    .any(|t| {
                        t["confirmed_height"].is_null()
                            && (t["in_mempool"] == true || t["mempool"] == true)
                            && spends(t, &slot.seal)
                    }) =>
            {
                if slot.state == "active" {
                    slot.state = "halt_pending";
                }
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let h = t["confirmed_height"].as_u64().ok_or(MISSING)?;
        if depth(c, h, min).is_err() {
            if slot.state == "active" {
                slot.state = "halt_pending";
            }
            return Ok(());
        }
        let f = ledger::anchor_frame(t)
            .ok()
            .map(|(_, f)| f)
            .unwrap_or(Value::Null);
        let policy = vacancy(g);
        let good = ledger::witness(c, t).is_ok() && ledger::funding(c, t, h, &[]).is_ok();
        if matches!(slot.state, "active" | "pending_delay")
            && good
            && matches_output(t, &json!(0), &policy)?
        {
            slot.state = "vacant";
            slot.seal = next(id, &json!(0), &policy);
            slot.record = Value::Null;
            continue;
        }
        if !good {
            slot.state = "contested_burned";
            return Ok(());
        }
        if slot.state == "pending_delay" && f["action"] == "0x0e" {
            let p = &slot.record["payload"];
            let d = slot.seal["script_policy"]["delay_blocks"]
                .as_u64()
                .ok_or(MISSING)?;
            let inp = t["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| input_spends(i, &slot.seal))
                .ok_or(MISSING)?;
            let wit = &inp["witness"];
            let seq = inp["sequence"].as_u64().unwrap_or(u64::MAX);
            if h >= slot.opened + d
                && f["commitment"] == object_id(p)
                && seq <= u32::MAX as u64
                && seq & 0x80400000 == 0
                && seq & 65535 >= d
                && wit
                    .as_array()
                    .is_some_and(|a| a.len() == 4 && a[1] == "" && a[2] == "")
                && matches_output(t, &json!(0), &p["active_policy"])?
            {
                slot.state = "active";
                slot.seal = next(id, &json!(0), &p["active_policy"]);
                continue;
            }
        }
        if matches!(slot.state, "initial_vacant" | "vacant")
            && matches!(f["action"].as_str(), Some("0x12" | "0x0d"))
        {
            if let Some(rec) = present(b, "guardian_records", &f["commitment"])? {
                let p = &rec["payload"];
                let initial = f["action"] == "0x12";
                let (vout, policy) = if initial {
                    (&p["active_vout"], &p["active_policy"])
                } else {
                    (&p["pending_vout"], &p["pending_policy"])
                };
                if (p["activation_mode"] == "initial") == initial
                    && authorized(i, rec, g, n, h, slot, mods)?
                    && matches_output(t, vout, policy)?
                {
                    slot.record = rec.clone();
                    slot.seal = next(id, vout, policy);
                    slot.opened = h;
                    slot.state = if initial { "active" } else { "pending_delay" };
                    continue;
                }
            }
        }
        slot.state = "contested_burned";
        return Ok(());
    }
    Err(MISSING.into())
}

pub(super) fn verify(i: &Value, at: u64, mods: &[&str]) -> R<(Value, Value, Value, Value)> {
    let c = &i["chain"];
    let b = &i["origin_bundle"];
    let op = &b["origin"]["payload"];
    let mut g = op["guardian_policy"].clone();
    for k in ["guardian_records", "guardian_assents", "roster_records"] {
        if b.get(k).is_some_and(|v| !v.is_array()) {
            return Err(MISSING.into());
        }
    }
    let original_delay = g["appointment_delay_blocks"].clone();
    let mut roster = g["roster_seal"].clone();
    let mut slots: BTreeMap<u64, Slot> = g["slots"]
        .as_array()
        .ok_or(MISSING)?
        .iter()
        .map(|s| {
            let mut seal = s["vacant_utxo"].clone();
            seal["script_policy"] = vacancy(&g);
            Ok((
                s["slot"].as_u64().ok_or(MISSING)?,
                Slot {
                    state: "initial_vacant",
                    seal,
                    record: Value::Null,
                    opened: 0,
                    new_from: 0,
                },
            ))
        })
        .collect::<R<_>>()?;
    for _ in 0..=256 {
        seal_output(c, &roster, at)?;
        let mut boundary = at;
        let spend = spender(c, &roster, at)?;
        let mut later = None;
        if let Some((id, t)) = spend {
            let h = t["confirmed_height"].as_u64().ok_or(MISSING)?;
            depth(c, h, i["operator_min_depth"].as_u64().unwrap_or(1))?;
            ledger::witness(c, t)?;
            ledger::funding(c, t, h, &[])?;
            let (_, f) = ledger::anchor_frame(t).map_err(|_| MISSING)?;
            if f["action"] != "0x0f" {
                return Err(MISSING.into());
            }
            let rec = present(b, "roster_records", &f["commitment"])?.ok_or(MISSING)?;
            let p = &rec["payload"];
            wire::validate(rec, mods)?;
            on_network(p, c)?;
            if !pin_same(
                &p["issuer"],
                op.get("capacity_authority").unwrap_or(&op["issuer"]),
            ) {
                return Err("WIRE_SIGNATURE".into());
            }
            if p["origin_id"] != object_id(op)
                || p["prev_roster_outpoint"] != super::op(&roster)
                || p["prev_revision"] != g["revision"]
                || p["revision"].as_u64() != g["revision"].as_u64().and_then(|v| v.checked_add(1))
            {
                return Err(MISSING.into());
            }
            authority(c, rec, &p["issuer"], h, mods)?;
            let eff = p["effective_delay_blocks"].as_u64().ok_or(MISSING)?;
            if eff < original_delay.as_u64().ok_or(MISSING)?
                || p["next_roster_policy"] != vacancy(p)
                || !matches_output(t, &p["next_roster_vout"], &p["next_roster_policy"])?
            {
                return Err(MISSING.into());
            }
            if h + eff <= at {
                boundary = h + eff;
                later = Some((id, t, p));
            }
        }
        for (&n, s) in &mut slots {
            trace(i, &g, n, s, boundary, mods)?;
        }
        let Some((id, t, new)) = later else {
            let states = Value::Object(
                slots
                    .iter()
                    .map(|(n, s)| (n.to_string(), json!(s.state)))
                    .collect(),
            );
            let records = Value::Object(
                slots
                    .iter()
                    .filter(|(_, s)| s.state == "active")
                    .map(|(n, s)| (n.to_string(), s.record.clone()))
                    .collect(),
            );
            let seals = Value::Object(
                slots
                    .iter()
                    .filter(|(_, s)| s.state == "active")
                    .map(|(n, s)| (n.to_string(), s.seal.clone()))
                    .collect(),
            );
            return Ok((g, states, records, seals));
        };
        let rotated =
            g["disposer_pk"] != new["disposer_pk"] || g["arbiter_pk"] != new["arbiter_pk"];
        let mut walked = BTreeMap::new();
        for s in new["slots"].as_array().ok_or(MISSING)? {
            let n = s["slot"].as_u64().ok_or(MISSING)?;
            let slot = match s["action"].as_str() {
                Some("new_vacant") => {
                    let pol = vacancy(new);
                    if s["new_vacant_policy"] != pol
                        || !matches_output(t, &s["new_vacant_vout"], &pol)?
                    {
                        return Err(MISSING.into());
                    }
                    Slot {
                        state: "vacant",
                        seal: next(id, &s["new_vacant_vout"], &pol),
                        record: Value::Null,
                        opened: 0,
                        new_from: boundary,
                    }
                }
                Some("retain_vacant" | "retain_active") => {
                    if rotated {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
                    }
                    let active = s["action"] == "retain_active";
                    let field = if active {
                        "active_outpoint"
                    } else {
                        "vacant_outpoint"
                    };
                    let old = slots
                        .iter()
                        .find(|(_, slot)| {
                            s[field] == super::op(&slot.seal)
                                && (if active {
                                    slot.state == "active"
                                        && s["guardian_id"] == object_id(&slot.record)
                                } else {
                                    matches!(slot.state, "initial_vacant" | "vacant")
                                })
                        })
                        .map(|(n, _)| *n)
                        .ok_or(MISSING)?;
                    slots.remove(&old).ok_or(MISSING)?
                }
                _ => return Err(MISSING.into()),
            };
            if walked.insert(n, slot).is_some() {
                return Err(MISSING.into());
            }
        }
        g = new.clone();
        g["appointment_delay_blocks"] = original_delay.clone();
        slots = walked;
        roster = next(id, &new["next_roster_vout"], &new["next_roster_policy"]);
    }
    Err(MISSING.into())
}
