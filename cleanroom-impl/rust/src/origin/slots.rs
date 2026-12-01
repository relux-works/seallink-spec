use super::*;
use std::collections::BTreeMap;

pub(super) enum State {
    Initial,
    Vacant,
    Pending,
    Active(Value),
    Burned,
}
impl State {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Initial => "initial_vacant",
            Self::Vacant => "vacant",
            Self::Pending => "pending_delay",
            Self::Active(_) => "active",
            Self::Burned => "contested_burned",
        }
    }
}
pub(super) type Roster = BTreeMap<u64, State>;

fn consent(i: &Value, b: &Value, r: &Value, anchor: &Value, h: u64) -> R<()> {
    let pin = &r["guardian"];
    let id = digest(r);
    let env = array(&b["guardian_assents"])
        .iter()
        .find(|env| env["payload"]["target_id"] == id)
        .ok_or("GUARDIAN_INACTIVE")?;
    object(i, env, "seallink-assent/1")?;
    let a = &env["payload"];
    if a["target_type"] != "seallink-guardian/1"
        || a["party_role"] != "guardian"
        || a["party_name"] != pin["name"]
        || a["party_id"] != format!("slot-{}", r["slot"].as_u64().ok_or("WIRE_INTEGER")?)
    {
        return Err("GUARDIAN_INACTIVE".into());
    }
    contracts::fresh(
        env,
        anchor["block_time"].as_u64().ok_or("CHAIN_FRAME_INVALID")?,
    )?;
    let res = identity::resolve(
        i,
        pin["name"].as_str().ok_or("WIRE_MEMBER")?,
        &pin["registration"],
        &pin["owner_policy"],
        Some(h),
    )?;
    if res.origin.is_some() {
        return Err(Error::Incomplete("origin-bound guardian consent"));
    }
    identity::issuer(i, pin, env, "grant", h)?;
    Ok(())
}

fn valid_record<'a>(
    i: &Value,
    b: &'a Value,
    slot: &Value,
    prev: &Value,
    tx: &Value,
    frame: &Value,
    h: u64,
    initial: bool,
) -> R<&'a Value> {
    let o = &b["origin"]["payload"];
    let g = &o["guardian_policy"];
    let env = array(&b["guardian_records"])
        .iter()
        .find(|v| digest(v) == frame["commitment"])
        .ok_or("GUARDIAN_INACTIVE")?;
    object(i, env, "seallink-guardian/1")?;
    let r = &env["payload"];
    let issuer = o.get("capacity_authority").unwrap_or(&o["issuer"]);
    if !same_reg(issuer, &r["issuer"]) {
        return Err("WIRE_SIGNATURE".into());
    }
    if r["origin_id"] != digest(o)
        || r["slot"] != slot["slot"]
        || r["revision"] != g["revision"]
        || r["prev_outpoint"] != status::outpoint(prev)
        || r["activation_mode"] != if initial { "initial" } else { "appointed" }
    {
        return Err("GUARDIAN_INACTIVE".into());
    }
    status::authority(i, &r["issuer"], env, h)?;
    let active = &r["active_policy"];
    if active["kind"] != "branch" || active["template"] != "either_of_2" {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    }
    let keys = &active["keys"];
    let guardian = if keys["a"] == g["disposer_pk"] {
        &keys["b"]
    } else if keys["b"] == g["disposer_pk"] {
        &keys["a"]
    } else {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    };
    ledger::compile(active)?;
    if initial {
        let idx = r["slot"].as_u64().ok_or("WIRE_INTEGER")?.to_string();
        let d = &b["initial_guardian_disclosures"][&idx];
        if d.get("name_pin").is_some_and(|pin| pin != &r["guardian"]) {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        let mut opening = wire::unhex(d["salt_hex"].as_str().ok_or("ORIGIN_UNVERIFIED")?)
            .ok_or("ORIGIN_UNVERIFIED")?;
        if opening.len() != 32 {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        opening.extend(wire::jcs(&r["guardian"]));
        if slot["initial_guardian_commitment"]
            != wire::hex(&wire::tagged("seallink-clause/1", &opening))
        {
            return Err("ORIGIN_UNVERIFIED".into());
        }
    } else {
        let expected = json!({"kind":"branch","template":"guardian_slot_pending","delay_blocks":r["effective_delay_blocks"],"keys":{"disposer":g["disposer_pk"],"challenger":g["challenger_pk"],"guardian":guardian}});
        if r["pending_policy"] != expected {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
        }
        if r["effective_delay_blocks"].as_u64().ok_or("WIRE_INTEGER")?
            < g["appointment_delay_blocks"]
                .as_u64()
                .ok_or("WIRE_INTEGER")?
        {
            return Err("GUARDIAN_INACTIVE".into());
        }
    }
    match (o["origin_class"].as_str(), r["term"]["mode"].as_str()) {
        (Some("agent"), Some("indefinite")) => {}
        (Some("person"), Some("calendar")) => {
            if r["term"]["not_after_unix"].as_u64().ok_or("WIRE_INTEGER")?
                > b["opened_majority_unix"]
                    .as_u64()
                    .ok_or("ORIGIN_STATUS_INCOMPLETE")?
            {
                return Err("GUARDIAN_INACTIVE".into());
            }
        }
        _ => return Err("GUARDIAN_INACTIVE".into()),
    }
    consent(i, b, r, tx, h)?;
    Ok(r)
}

fn slot_state(i: &Value, b: &Value, slot: &Value, at: Option<u64>) -> R<State> {
    let g = &b["origin"]["payload"]["guardian_policy"];
    let vacant = institution(g);
    let vacant_hex = wire::hex(&ledger::compile(&vacant)?.0);
    let mut seal = slot["vacant_utxo"].clone();
    seal["script_policy"] = vacant.clone();
    let mut state = State::Initial;
    let mut pending: Option<(&Value, u64)> = None;
    for index in 0..=256 {
        let Some(id) = status::spend_id(i, &seal, at)? else {
            return Ok(state);
        };
        if index == 256 {
            return Err("ORIGIN_STATUS_INCOMPLETE".into());
        }
        let tx = &i["chain"]["txs"][&id];
        let Some(h) = tx["confirmed_height"].as_u64() else {
            return Ok(if matches!(state, State::Active(_)) {
                State::Burned
            } else {
                state
            });
        };
        if height(i, tx).is_err() {
            return Ok(if matches!(state, State::Active(_)) {
                State::Burned
            } else {
                state
            });
        }
        ledger::profile_w(&i["chain"], tx)?;
        let frame = ledger::frame_in(tx)?.unwrap_or(Value::Null);
        let new_vacant = tx["outputs"]["0"]["script_pubkey_hex"] == vacant_hex;
        match (&state, frame["action"].as_str()) {
            (State::Initial, Some("0x12")) | (State::Initial | State::Vacant, Some("0x0d")) => {
                institutional_spend(tx, &seal)?;
                let initial = frame["action"] == "0x12";
                let r = valid_record(i, b, slot, &seal, tx, &frame, h, initial)?;
                let (vout, pol) = if initial {
                    (&r["active_vout"], &r["active_policy"])
                } else {
                    (&r["pending_vout"], &r["pending_policy"])
                };
                seal = json!({"txid":id,"vout":vout,"script_policy":pol});
                if initial {
                    state = State::Active(r.clone())
                } else {
                    pending = Some((r, h));
                    state = State::Pending
                }
            }
            (State::Pending, Some("0x0e")) => {
                let (r, app) = pending.take().ok_or("ORIGIN_STATUS_INCOMPLETE")?;
                let delay = r["effective_delay_blocks"].as_u64().ok_or("WIRE_INTEGER")?;
                let vin = array(&tx["inputs"])
                    .iter()
                    .find(|v| v["prev_txid"] == seal["txid"] && v["prev_vout"] == seal["vout"])
                    .ok_or("GUARDIAN_INACTIVE")?;
                let seq = vin["sequence"].as_u64().unwrap_or(u64::MAX);
                let stack = array(&vin["witness"]);
                if frame["commitment"] != digest(r)
                    || h < app + delay
                    || seq > u32::MAX as u64
                    || seq & 0x80400000 != 0
                    || (seq & 65535) < delay
                    || stack.len() != 4
                    || stack[1] != ""
                    || stack[2] != ""
                    || stack[3] != wire::hex(&ledger::compile(&r["pending_policy"])?.1)
                {
                    return Ok(State::Burned);
                }
                seal = json!({"txid":id,"vout":0,"script_policy":r["active_policy"]});
                state = State::Active(r.clone());
            }
            (State::Pending | State::Active(_), _) if new_vacant => {
                seal = json!({"txid":id,"vout":0,"script_policy":vacant});
                pending = None;
                state = State::Vacant;
            }
            _ => return Ok(State::Burned),
        }
    }
    Err("ORIGIN_STATUS_INCOMPLETE".into())
}

pub(super) fn walk(i: &Value, b: &Value, at: Option<u64>) -> R<Roster> {
    let mut states = Roster::new();
    for s in array(&b["origin"]["payload"]["guardian_policy"]["slots"]) {
        let id = s["slot"].as_u64().ok_or("WIRE_INTEGER")?;
        states.insert(id, slot_state(i, b, s, at)?);
    }
    Ok(states)
}

pub(super) fn approvals(
    i: &Value,
    env: &Value,
    s: &status::Verified,
    b: &Value,
    at: Option<u64>,
    class: &str,
) -> R<()> {
    if !s.ward {
        return Err("GUARDIAN_QUORUM_UNMET".into());
    }
    let p = &env["payload"];
    let ctx = p
        .get("guardian_context")
        .ok_or("WARD_AUTONOMOUS_FORBIDDEN")?;
    let g = &b["origin"]["payload"]["guardian_policy"];
    if ctx["ward_name"] != s.pin["name"] || ctx["origin_id"] != s.oid {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    if ctx["revision"] != g["revision"]
        || array(&env["guardian_approvals"])
            .iter()
            .any(|a| a["revision"] != ctx["revision"])
    {
        return Err("GUARDIAN_QUORUM_UNMET".into());
    }
    let eval_h = at
        .or_else(|| i["chain"]["tip_height"].as_u64())
        .ok_or("CHAIN_UNHEALTHY")?;
    let eval_t = if at.is_some() {
        i["anchor_time"].as_u64().ok_or("CHAIN_FRAME_INVALID")?
    } else {
        i["chain"]["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?
    };
    let mut names = BTreeSet::new();
    let mut registrations = BTreeSet::new();
    let mut signer_keys = BTreeSet::new();
    let mut resolved = Vec::new();
    for a in array(&env["guardian_approvals"]) {
        let sno = a["slot"].as_u64().ok_or("GUARDIAN_INACTIVE")?;
        let Some(State::Active(r)) = s.slots.get(&sno) else {
            return Err("GUARDIAN_INACTIVE".into());
        };
        let pin = &r["guardian"];
        if pin["name"] != a["guardian_name"]
            || !names.insert(pin["name"].as_str())
            || !registrations.insert(wire::jcs(&pin["registration"]))
            || array(&a["signatures"]["sigs"])
                .iter()
                .any(|sig| !signer_keys.insert(sig["pk"].as_str()))
        {
            return Err("GUARDIAN_INACTIVE".into());
        }
        if r["term"]["not_after_unix"]
            .as_u64()
            .is_some_and(|n| eval_t >= n)
            || r["term"]["ceiling_height"]
                .as_u64()
                .is_some_and(|n| eval_h >= n)
        {
            return Err("GUARDIAN_INACTIVE".into());
        }
        let res = identity::resolve(
            i,
            pin["name"].as_str().ok_or("GUARDIAN_INACTIVE")?,
            &pin["registration"],
            &pin["owner_policy"],
            at,
        )
        .map_err(|_| "GUARDIAN_INACTIVE")?;
        if res.origin.is_some() {
            return Err(Error::Incomplete("approving guardian origin chain"));
        }
        resolved.push((a, res));
    }
    for (a, res) in resolved {
        let policy = identity::role(i, &res, "grant", &a["signatures"]["policy"])?;
        identity::compromise(i, &res, "grant", &policy, eval_h)?;
    }
    let q = &g["quorums"][class];
    let n = g["revision_size"].as_u64().ok_or("WIRE_INTEGER")?;
    let num = q["num"].as_u64().ok_or("WIRE_INTEGER")?;
    let den = q["den"].as_u64().filter(|x| *x > 0).ok_or("WIRE_INTEGER")?;
    let required = (num * n)
        .div_ceil(den)
        .max(q["min"].as_u64().ok_or("WIRE_INTEGER")?);
    if ctx["event_class"] != class || (names.len() as u64) < required {
        return Err("GUARDIAN_QUORUM_UNMET".into());
    }
    Ok(())
}
