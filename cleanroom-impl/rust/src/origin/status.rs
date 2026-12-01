use super::*;

const INCOMPLETE: &str = "ORIGIN_STATUS_INCOMPLETE";
const INVALID: &str = "ORIGIN_BINDING_INVALID";

pub(super) struct Verified {
    pub ward: bool,
    pub oid: String,
    pub pin: Value,
    pub(super) binding_id: String,
    rebind_outcome: Option<&'static str>,
    recovery_outcome: Option<&'static str>,
    recovery_burned: bool,
    pub(super) recovery_seal: Option<Value>,
    pub slots: super::slots::Roster,
}

pub(super) fn bundle<'a>(i: &'a Value, oid: Option<&str>) -> Option<&'a Value> {
    oid.and_then(|key| i["origin_bundles_by_oid"].get(key))
        .or_else(|| i.get("origin_bundle").filter(|b| !b.is_null()))
}

fn depth(i: &Value) -> u64 {
    i["operator_min_depth"].as_u64().unwrap_or(1).max(1)
}

pub(super) fn spend_id(i: &Value, seal: &Value, at: Option<u64>) -> R<Option<String>> {
    let chain = &i["chain"];
    let out = ledger::seal_output(chain, seal, depth(i))?;
    let observed = ledger::observed_spend(chain, seal, out).map_err(|e| {
        if e == "SEAL_UNAVAILABLE" {
            INCOMPLETE
        } else {
            e
        }
    })?;
    if out["absent_from_utxo"] == true && observed.is_none() {
        return Err(INCOMPLETE.into());
    }
    Ok(observed
        .filter(|(_, t, _)| {
            at.is_none_or(|h| t["confirmed_height"].as_u64().is_some_and(|n| n <= h))
        })
        .map(|(id, _, _)| id.into()))
}

pub(super) fn outpoint(s: &Value) -> Value {
    json!({"txid":s["txid"],"vout":s["vout"]})
}

fn check_seals(i: &Value, p: &Value, at: Option<u64>) -> R<()> {
    let mut seals = vec![p["binding_seal"].clone(), p["status_seal"].clone()];

    if let Some(g) = p.get("guardian_policy") {
        guardian_policy(g)?;
        seals.push(g["roster_seal"].clone());
        for slot in array(&g["slots"]) {
            let mut seal = slot["vacant_utxo"].clone();
            seal["script_policy"] = institution(g);
            seals.push(seal.clone());
        }
        if spend_id(i, &g["roster_seal"], at)?.is_some() {
            return Err(Error::Incomplete("guardian roster transition proof"));
        }
    }
    let nr = &p["name_recovery"];
    if let Some(r) = nr.get("recovery_seal") {
        if ledger::compile(&institution(nr))?.0 != ledger::compile(&r["script_policy"])?.0 {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
        }
        seals.push(r.clone());
    }
    let mut set = BTreeSet::new();
    for seal in seals {
        if !set.insert(wire::jcs(&outpoint(&seal))) {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        ledger::seal_output(&i["chain"], &seal, depth(i))?;
    }
    Ok(())
}

pub(super) fn authority(i: &Value, pin: &Value, record: &Value, h: u64) -> R<()> {
    let res = identity::resolve(
        i,
        pin["name"].as_str().ok_or("ORIGIN_UNVERIFIED")?,
        &pin["registration"],
        &pin["owner_policy"],
        Some(h),
    )
    .map_err(|_| "ORIGIN_UNVERIFIED")?;
    if res.origin.is_some() {
        return Err(Error::Incomplete("origin-bound certifier authority chain"));
    }
    identity::issuer(i, pin, record, "cred", h)?;
    Ok(())
}

fn status_spine(i: &Value, b: &Value, p: &Value, oid: &str, at: Option<u64>) -> R<()> {
    let mut current = p["status_seal"].clone();
    let cap = p.get("capacity_authority").unwrap_or(&p["issuer"]);
    let end = p.get("end_authority").unwrap_or(cap);
    let mut changes = 0;
    let mut capacity = false;
    while let Some(id) = spend_id(i, &current, at)? {
        if changes >= 256 {
            return Err(INCOMPLETE.into());
        }
        changes += 1;
        let tx = &i["chain"]["txs"][&id];
        if !tx["confirmed_height"].is_u64() {
            return Err(INCOMPLETE.into());
        }
        let frame = ledger::frame_in(tx)?.ok_or(INCOMPLETE)?;
        if frame["action"] != "0x09" {
            return Err(INCOMPLETE.into());
        }
        let record = [b.get("end_record"), b.get("capacity_record")]
            .into_iter()
            .flatten()
            .find(|v| frame["commitment"] == digest(v))
            .ok_or(INCOMPLETE)?;
        let rp = &record["payload"];
        let is_end = rp["type"] == "seallink-end/1";
        object(
            i,
            record,
            if is_end {
                "seallink-end/1"
            } else {
                "seallink-capacity/1"
            },
        )?;
        if !same_reg(&rp["issuer"], if is_end { end } else { cap })
            || rp["status_prev_outpoint"] != outpoint(&current)
            || rp["origin_id"] != oid
        {
            return Err(INCOMPLETE.into());
        }
        let h = height(i, tx)?;
        ledger::profile_w(&i["chain"], tx)?;
        authority(i, &rp["issuer"], record, h)?;
        if is_end {
            return Err("SUBJECT_ENDED".into());
        }
        if capacity {
            return Err(INCOMPLETE.into());
        }
        capacity = true;
        current = json!({"txid":id,"vout":rp["next_status_vout"],"script_policy":rp["next_status_policy"]});
    }
    if capacity {
        return Err(Error::Incomplete(
            "subject handover after confirmed capacity record",
        ));
    }
    Ok(())
}

fn calendar(i: &Value, b: &Value, p: &Value, at: Option<u64>) -> R<()> {
    let Some(commit) = p["claims"].get("majority_commitment") else {
        return Ok(());
    };
    let t = b["opened_majority_unix"].as_u64().ok_or(INCOMPLETE)?;
    let mut opening = b["majority_salt_hex"]
        .as_str()
        .and_then(wire::unhex)
        .ok_or(INCOMPLETE)?;
    if opening.len() != 32 {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    opening.extend(wire::jcs(&json!({"majority_unix":t})));
    if *commit != wire::hex(&wire::tagged("seallink-clause/1", &opening)) {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    if at.is_some() {
        return Err(Error::Incomplete("historical ward time interval"));
    }
    let interval = &i["chain"]["credible_utc_interval"];
    let lo = interval[0].as_u64().ok_or("GUARDIAN_TIME_BOUNDARY")?;
    let hi = interval[1].as_u64().ok_or("GUARDIAN_TIME_BOUNDARY")?;
    if lo > hi {
        return Err("GUARDIAN_TIME_BOUNDARY".into());
    }
    if lo >= t {
        return Err("GUARDIAN_TRANSFER_PENDING".into());
    }
    if hi >= t
        || i["chain"]["tip_median_time_past"]
            .as_u64()
            .is_none_or(|n| n >= t)
    {
        return Err("GUARDIAN_TIME_BOUNDARY".into());
    }
    Ok(())
}

// An origin-bound certifier may itself require a NamePin check. Never let
// cyclic authority dependencies recurse through the public identity resolver.
thread_local! {
    static EVALUATING: std::cell::RefCell<BTreeSet<String>> = const {std::cell::RefCell::new(BTreeSet::new())};
}
struct InProgress(String);
impl Drop for InProgress {
    fn drop(&mut self) {
        EVALUATING.with(|v| {
            v.borrow_mut().remove(&self.0);
        });
    }
}
pub(super) fn verify(i: &Value, b: &Value, at: Option<u64>) -> R<Verified> {
    ledger::confirmed_blocks(&i["chain"])?;
    if at.is_some_and(|h| i["chain"]["tip_height"].as_u64().is_none_or(|tip| h > tip)) {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    let origin = b.get("origin").ok_or("ORIGIN_UNVERIFIED")?;
    object(i, origin, "seallink-origin/1")?;
    let p = &origin["payload"];
    let oid = digest(p);
    if !EVALUATING.with(|v| v.borrow_mut().insert(oid.clone())) {
        return Err(Error::Incomplete("cyclic origin certification dependency"));
    }
    let _active = InProgress(oid.clone());
    let issuer = &p["issuer"];
    if !array(&i["trusted_origin_issuer_pins"])
        .iter()
        .any(|pin| same_reg(pin, issuer))
    {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    let (_, h0) = anchored(i, &b["origin_anchor_txid"], "0x09", &digest(origin))?;
    authority(i, issuer, origin, h0)?;
    check_seals(i, p, at)?;
    let binding = b.get("name_binding").ok_or(INVALID)?;
    object(i, binding, "seallink-name-binding/1")?;
    let name = binding["name"].as_str().ok_or(INVALID)?;
    let bid = digest(binding);
    if binding["binding_mode"] != "initial"
        || binding["seq"] != 1
        || binding["origin_id"] != oid
        || binding["name"] != p["claims"]["intended_name"]
        || binding["owner_policy"] != p["claims"]["intended_owner_policy"]
    {
        return Err(INVALID.into());
    }
    if let Some(card) = b.get("card") {
        let card = card.get("payload").unwrap_or(card);
        if card["name"] != name || card["kind"] != p["origin_class"] {
            return Err("ORIGIN_UNVERIFIED".into());
        }
    }
    let (tx, hb) = anchored(i, &b["name_binding_txid"], "0x0c", &bid)?;
    if !spends(tx, &p["binding_seal"])
        || spend_id(i, &p["binding_seal"], at)?.as_deref() != b["name_binding_txid"].as_str()
    {
        return Err(INVALID.into());
    }
    let registration = &binding["registration"];
    let chain = &i["chain"];
    let line = if chain["names"][name]["registration"] == *registration {
        &chain["names"][name]
    } else {
        array(&chain["name_registrations"][name])
            .iter()
            .find(|l| l["registration"] == *registration)
            .ok_or(INVALID)?
    };
    let first = &line["updates"][0];
    let h_first = first["confirmed_height"].as_u64().ok_or(INVALID)?;
    if h_first <= h0
        || h_first > hb
        || at.is_some_and(|h| h < hb)
        || first["firstupdate_self_funded"] != true
    {
        return Err(INVALID.into());
    }
    let res = identity::resolve(
        i,
        name,
        registration,
        &binding["owner_policy"],
        Some(h_first),
    )?;
    if res.value["link"]["origin"] != oid || res.update["op"] != "NAME_FIRSTUPDATE" {
        return Err(INVALID.into());
    }
    status_spine(i, b, p, &oid, at)?;
    let recovery = super::recovery::walk(i, b, binding, hb, at)?;
    let ward = p.get("guardian_policy").is_some();
    if ward {
        calendar(i, b, p, at)?
    }
    let effective = super::rebind::resolve(i, b, recovery.binding, recovery.since, at, !ward)?;
    if effective.steps.union(&recovery.steps).count() as u64
        > i["max_automaton_steps"].as_u64().unwrap_or(1024)
    {
        return Err(INCOMPLETE.into());
    }
    if !i["journal"].is_null() {
        return Err(Error::Incomplete("origin status with durable closures"));
    }
    // Status-seal membership requires evidence of authority ownership. The draft
    // provides NamePins but no independent key binding for dedicated seal keys.
    if !status_control_provable(p) {
        return Err(Error::Incomplete(
            "status-seal key ownership for independently generated keys",
        ));
    }
    Ok(Verified {
        ward,
        oid,
        pin: effective.pin,
        binding_id: effective.binding_id,
        rebind_outcome: effective.last,
        recovery_outcome: recovery.last,
        recovery_burned: recovery.burned,
        recovery_seal: recovery.seal,
        slots: super::slots::walk(i, b, at)?,
    })
}

fn policy_keys<'a>(v: &'a Value, out: &mut BTreeSet<&'a str>) {
    if let Some(s) = v.as_str() {
        if s.len() == 66 {
            out.insert(s);
        }
    }
    if let Some(a) = v.as_array() {
        for e in a {
            policy_keys(e, out)
        }
    }
    if let Some(m) = v.as_object() {
        for e in m.values() {
            policy_keys(e, out)
        }
    }
}

fn status_control_provable(p: &Value) -> bool {
    let cap = p.get("capacity_authority").unwrap_or(&p["issuer"]);
    let end = p.get("end_authority").unwrap_or(cap);
    let mut authorized = BTreeSet::new();
    for pin in [cap, end] {
        policy_keys(&pin["owner_policy"], &mut authorized)
    }
    let mut used = BTreeSet::new();
    policy_keys(&p["status_seal"]["script_policy"], &mut used);
    !used.is_empty() && used.is_subset(&authorized)
}

pub(super) fn actor(
    i: &Value,
    pin: &Value,
    oid: Option<&str>,
    at: Option<u64>,
    forbid_ward: bool,
) -> R<()> {
    let Some(b) = bundle(i, oid) else {
        return if oid.is_some() {
            Err("ORIGIN_UNVERIFIED".into())
        } else {
            Ok(())
        };
    };
    let state = verify(i, b, at)?;
    if oid.is_some_and(|id| id != state.oid)
        || !same_reg(pin, &state.pin)
        || ledger::compile(&state.pin["owner_policy"])?.0
            != ledger::compile(&pin["owner_policy"])?.0
    {
        return Err(INVALID.into());
    }
    if forbid_ward && state.ward {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
    }
    Ok(())
}

pub(super) fn run(i: &Value) -> R<Outcome> {
    let s = verify(i, &i["origin_bundle"], i["at_height"].as_u64())?;
    if i.get("assert_binding_id")
        .is_some_and(|id| *id != s.binding_id)
    {
        return Err(INVALID.into());
    }
    if i.get("expect_active_name")
        .is_some_and(|n| n != &s.pin["name"])
        || i["expect_recovery_burned"]
            .as_bool()
            .is_some_and(|v| v != s.recovery_burned)
        || i["expect_recovery_outcome"]
            .as_str()
            .is_some_and(|v| Some(v) != s.recovery_outcome)
        || i["expect_rebind_outcome"]
            .as_str()
            .is_some_and(|v| Some(v) != s.rebind_outcome)
    {
        return Err(Error::Incomplete("origin runner postcondition mismatch"));
    }
    if let Some(expected) = i["expect_slot_states"].as_object() {
        if expected.iter().any(|(id, v)| {
            id.parse::<u64>()
                .ok()
                .and_then(|n| s.slots.get(&n))
                .is_none_or(|st| *v != st.label())
        }) {
            return Err(Error::Incomplete("guardian slot postcondition mismatch"));
        }
    }
    Ok(Outcome::Value(json!(if s.ward {
        "ADMIT_WARD"
    } else {
        "ADMIT_AUTONOMOUS"
    })))
}
