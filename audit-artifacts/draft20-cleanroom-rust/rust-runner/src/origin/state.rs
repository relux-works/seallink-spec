use super::*;
const BAD_BIND: &str = "ORIGIN_BINDING_INVALID";
const INCOMPLETE: &str = "ORIGIN_STATUS_INCOMPLETE";

fn seal<'a>(
    i: &'a Value,
    s: &Value,
    policy: &Value,
    eval: u64,
    code: &str,
) -> Result<&'a Value, String> {
    let chain = &i["chain"];
    let tx = chain["txs"]
        .get(s["txid"].as_str().ok_or(code)?)
        .ok_or(code)?;
    let h = tx["confirmed_height"]
        .as_u64()
        .filter(|h| *h <= eval)
        .ok_or(code)?;
    if chain["blocks"][tx["block_hash"].as_str().ok_or(code)?] != h {
        return Err(code.into());
    }
    if chain["tip_height"].as_u64().ok_or(code)? - h + 1
        < i["operator_min_depth"].as_u64().unwrap_or(1).max(1)
    {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    let out = ledger::output(tx, s["vout"].as_u64().ok_or(code)?).ok_or(code)?;
    if out["script_pubkey_hex"] != hex::encode(ledger::compile(policy)?.0) {
        return Err(code.into());
    }
    ledger::witness_profile(chain, tx)?;
    Ok(out)
}
fn spending_at<'a>(
    c: &'a Value,
    s: &Value,
    out: &'a Value,
    eval: u64,
) -> Result<Option<(&'a str, &'a Value)>, String> {
    let mut found = None;
    for (id, tx) in c["txs"].as_object().ok_or(INCOMPLETE)? {
        if arr(&tx["inputs"])
            .iter()
            .any(|inp| inp["prev_txid"] == s["txid"] && inp["prev_vout"] == s["vout"])
        {
            if let Some(prev) = found {
                if prev != (id.as_str(), tx) {
                    return Err(INCOMPLETE.into());
                }
            }
            found = Some((id.as_str(), tx));
        }
    }
    let named = out["spent_by_txid"]
        .as_str()
        .or(out["mempool_spent_by_txid"].as_str());
    if let Some(id) = named {
        if found.is_none_or(|(observed, _)| observed != id) {
            return Err(INCOMPLETE.into());
        }
    }
    let Some((id, tx)) = found else {
        if out["absent_from_utxo"] == true {
            return Err(INCOMPLETE.into());
        }
        return Ok(None);
    };
    if let Some(h) = tx["confirmed_height"].as_u64() {
        if h > eval {
            return Ok(None);
        }
        if c["blocks"][tx["block_hash"].as_str().ok_or(INCOMPLETE)?] != h {
            return Err(INCOMPLETE.into());
        }
        Ok(Some((id, tx)))
    } else if c["tip_height"].as_u64() == Some(eval) {
        Err(INCOMPLETE.into())
    } else {
        Ok(None)
    }
}
fn both(a: &Value, b: &Value) -> Value {
    let k = if crypto::jcs(a) < crypto::jcs(b) {
        json!({"a":a,"b":b})
    } else {
        json!({"a":b,"b":a})
    };
    json!({"kind":"branch","template":"both_of_2","keys":k})
}

fn status(i: &Value, p: &Value, eval: u64) -> Result<Option<(u64, Value)>, String> {
    let b = &i["origin_bundle"];
    let oid = crypto::object_id(p);
    let mut current = p["status_seal"].clone();
    let mut capacity = None;
    for _ in 0..2 {
        let output = seal(i, &current, &current["script_policy"], eval, INCOMPLETE)?;
        let Some((id, tx)) = spending_at(&i["chain"], &current, output, eval)? else {
            return Ok(capacity);
        };
        let f = ledger::frame_from_tx(tx).map_err(|_| INCOMPLETE)?;
        let mut matched = false;
        for (key, kind, auth) in [
            (
                "capacity_record",
                "seallink-capacity/1",
                "capacity_authority",
            ),
            ("end_record", "seallink-end/1", "end_authority"),
        ] {
            let Some(rec) = b.get(key) else { continue };
            let digest = crypto::object_id(rec);
            if f["action"] != "0x09" || f["commitment"] != digest {
                continue;
            }
            let q = &rec["payload"];
            check_chain_scope(rec, &i["chain"])?;
            let authority = p
                .get(auth)
                .or_else(|| p.get("capacity_authority"))
                .unwrap_or(&p["issuer"]);
            let pin = &q["issuer"];
            if q["origin_id"] != oid
                || q["status_prev_outpoint"] != outpoint(&current)
                || pin["name"] != authority["name"]
                || pin["registration"] != authority["registration"]
            {
                return Err(INCOMPLETE.into());
            }
            ingress(rec, kind, i).map_err(|e| {
                if e == "WIRE_SIGNATURE" {
                    INCOMPLETE.into()
                } else {
                    e
                }
            })?;
            let (_, h) = anchored(i, &json!(id), "0x09", &digest, INCOMPLETE)?;
            let mut a = i.clone();
            a.as_object_mut().unwrap().remove("origin_bundle");
            verify_issuer(&a, rec, pin, "cred", h, true, None).map_err(|e| {
                if e == "WIRE_SIGNATURE" {
                    INCOMPLETE.into()
                } else {
                    e
                }
            })?;
            if key == "end_record" {
                return Err("SUBJECT_ENDED".into());
            }
            if capacity.is_some() {
                return Err(INCOMPLETE.into());
            }
            capacity = Some((h, q["subject_new_owner_policy"].clone()));
            current = json!({"txid":id,"vout":q["next_status_vout"],"script_policy":q["next_status_policy"]});
            matched = true;
            break;
        }
        if !matched {
            return Err(INCOMPLETE.into());
        }
    }
    Err(INCOMPLETE.into())
}

struct Offer<'a> {
    name: &'a str,
    line: &'a Value,
    candidate: Value,
    consent: Value,
    policy: Value,
    height: u64,
    proposal: u64,
    delay: u64,
}
fn verify_offer<'a>(
    i: &'a Value,
    name: &str,
    line: &Value,
    u: &Value,
    fr: &Value,
) -> Result<Option<Offer<'a>>, String> {
    let c = &i["chain"];
    let mut found = None;
    let id = fr["b2_reg_txid"].as_str().ok_or(INCOMPLETE)?;
    let reg = json!({"txid":id,"vout":fr["b2_reg_vout"]});
    let mut candidates = c["names"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.iter())
        .map(|(n, l)| (n.as_str(), l))
        .chain(
            c["name_registrations"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.iter())
                .flat_map(|(n, ls)| arr(ls).iter().map(move |l| (n.as_str(), l))),
        );
    let target = candidates.find(|(_, l)| l["registration"] == reg);
    let Some((b2, history)) = target else {
        if arr(&c["absent_txids"]).contains(&json!(id)) {
            return Ok(None);
        }
        let t = &c["txs"][id];
        if !t.is_null() && t["confirmed_height"].as_u64().is_some() {
            if let Some(o) = ledger::output(t, fr["b2_reg_vout"].as_u64().ok_or(INCOMPLETE)?) {
                let raw = hex::decode(o["script_pubkey_hex"].as_str().ok_or(INCOMPLETE)?)
                    .map_err(|_| INCOMPLETE)?;
                if raw.first() != Some(&0x52) {
                    return Ok(None);
                }
            }
        }
        return Err(INCOMPLETE.into());
    };
    if history["history_truncated"] == true {
        return Err(INCOMPLETE.into());
    }
    if b2 == name && history["registration"] == line["registration"] {
        return Ok(None);
    }
    let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
    let tx = &c["txs"][u["txid"].as_str().ok_or(INCOMPLETE)?];
    if tx.is_null() {
        return Err(INCOMPLETE.into());
    }
    if tx["confirmed_height"] != h
        || tx["block_hash"] != u["block_hash"]
        || (u.get("version").is_some() && u["version"] != 0x7100)
        || tx["version"] != 0x7100
        || ledger::witness_profile(c, tx).is_err()
    {
        return Ok(None);
    }
    let delay = fr["delay_blocks"].as_u64().ok_or(INCOMPLETE)?;
    let nr = &i["origin_bundle"]["origin"]["payload"]["name_recovery"];
    if !(144.max(nr["delay_blocks"].as_u64().unwrap_or(0))..=35000).contains(&delay) {
        return Ok(None);
    }
    let us = arr(&history["updates"]);
    for input in arr(&tx["inputs"]) {
        let Some((n, offer)) = us
            .iter()
            .enumerate()
            .find(|(_, v)| v["txid"] == input["prev_txid"])
        else {
            continue;
        };
        let ho = offer["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if ho >= h || offer["vout"] == input["prev_vout"] {
            continue;
        }
        let t = &c["txs"][offer["txid"].as_str().ok_or(INCOMPLETE)?];
        if t.is_null() {
            return Err(INCOMPLETE.into());
        }
        if missing_name_input(c, offer) {
            return Err(INCOMPLETE.into());
        }
        let spk = canonical_owner(&offer["owner_policy"])?;
        let out =
            ledger::output(t, input["prev_vout"].as_u64().ok_or(INCOMPLETE)?).ok_or(INCOMPLETE)?;
        if out["script_pubkey_hex"] != hex::encode(spk) || t["version"] != 0x7100 {
            continue;
        }
        let prev = n.checked_sub(1).map(|n| &us[n]);
        let first = us.first().ok_or(INCOMPLETE)?;
        let op = read_update(
            offer,
            b2,
            prev,
            true,
            true,
            first["confirmed_height"].as_u64().ok_or(INCOMPLETE)?,
        )?;
        if op.authored
            && t["confirmed_height"] == ho
            && t["block_hash"] == offer["block_hash"]
            && (offer.get("version").is_none() || offer["version"] == 0x7100)
        {
            if found.is_some() {
                return unknown("multiple consent outputs match the same candidate registration");
            }
            found = Some(Offer {
                name: b2,
                line: history,
                candidate: fr["commitment"].clone(),
                consent: json!({"txid":offer["txid"],"vout":input["prev_vout"]}),
                policy: offer["owner_policy"].clone(),
                height: ho,
                proposal: h,
                delay,
            });
        }
    }
    Ok(found)
}

// A signed transfer does not itself assign adult status: only a later
// SIGHASH_ALL self-update by the independently held subject key can do so.
fn owner_xcoords(p: &Value) -> HashSet<&str> {
    let mut out = vec![];
    keys(p, &mut out);
    out.into_iter().collect()
}
fn handover(
    line: &Value,
    cap_h: u64,
    new: &Value,
    eval: u64,
    initial: &Value,
) -> Result<Option<u64>, String> {
    let newkeys = owner_xcoords(new);
    if !newkeys.is_disjoint(&owner_xcoords(initial)) {
        return Ok(None);
    }
    let mut transferred = false;
    for pair in arr(&line["updates"]).windows(2) {
        let (old, u) = (&pair[0], &pair[1]);
        let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if h > eval {
            break;
        }
        if h < cap_h {
            if !newkeys.is_disjoint(&owner_xcoords(&u["owner_policy"])) {
                return Ok(None);
            }
            continue;
        }
        let signed = is_signed(u, old)?;
        if u["owner_policy"] == *new && old["owner_policy"] != *new {
            transferred = signed
        } else if transferred && signed && u["owner_policy"] == *new && old["owner_policy"] == *new
        {
            return Ok(Some(h));
        } else if u["owner_policy"] != *new {
            transferred = false
        }
    }
    Ok(None)
}
pub(super) fn finish(
    i: &Value,
    p: &Value,
    bind: &Value,
    initial_id: &str,
    eval: u64,
    hbind: u64,
    line: &Value,
    required_pin: Option<&Value>,
    journal: Option<&mut crate::journal::Journal>,
) -> Outcome {
    let c = &i["chain"];
    let gp = &p["guardian_policy"];
    let nr = &p["name_recovery"];
    let b = &i["origin_bundle"];
    let mut seen = HashSet::new();
    let mut verify = |s: &Value, pol: &Value, code: &str| -> Result<&Value, String> {
        if !seen.insert(crypto::object_id(&outpoint(s))) {
            return Err(ORIGIN.into());
        }
        seal(i, s, pol, eval, code)
    };
    let binding = &p["binding_seal"];
    let bout = verify(binding, &binding["script_policy"], BAD_BIND)?;
    let spent = spending_at(c, binding, bout, eval)
        .map_err(|_| BAD_BIND)?
        .ok_or(BAD_BIND)?;
    if json!(spent.0) != b["name_binding_txid"] {
        return Err(BAD_BIND.into());
    }
    let st = &p["status_seal"];
    verify(st, &st["script_policy"], INCOMPLETE)?;
    if nr["mode"] == "none" && !arr(&b["recovery_bindings"]).is_empty() {
        return Err("RECOVERY_FORBIDDEN".into());
    }
    let mut recovery_spend = None;
    if nr["mode"] == "dual_party_delayed" {
        let s = &nr["recovery_seal"];
        let pol = both(&nr["disposer_pk"], &nr["arbiter_pk"]);
        let o = verify(s, &pol, INCOMPLETE)?;
        recovery_spend = spending_at(c, s, o, eval)?;
    }
    let mut slots = json!({});
    if !gp.is_null() {
        let s = &gp["roster_seal"];
        verify(s, &s["script_policy"], INCOMPLETE)?;
        let vacant = both(&gp["disposer_pk"], &gp["arbiter_pk"]);
        for slot in arr(&gp["slots"]) {
            verify(&slot["vacant_utxo"], &vacant, INCOMPLETE)?;
        }
    }
    let capacity = status(i, p, eval)?;
    let coop = if let Some((cap_h, new)) = &capacity {
        handover(line, *cap_h, new, eval, &bind["owner_policy"])?
    } else {
        None
    };
    let (final_state, rec_outcome, burned) = if recovery_spend.is_some() {
        recovery::walk(
            i,
            bind,
            initial_id,
            line,
            eval,
            hbind,
            capacity.as_ref().map(|(h, _)| *h),
        )?
    } else {
        (
            voluntary::walk(
                i,
                bind,
                line,
                initial_id,
                eval,
                hbind,
                if gp.is_null() { Some(0) } else { coop },
            )?,
            Value::Null,
            false,
        )
    };
    if final_state.id == initial_id {
        let doc = b.get("name_binding").ok_or(INCOMPLETE)?;
        ingress(doc, "seallink-name-binding/1", i)?;
        if crypto::object_id(doc) != initial_id
            || doc["binding_mode"] != "initial"
            || doc["seq"] != 1
            || ["origin_id", "name", "owner_policy", "registration"]
                .iter()
                .any(|k| doc[*k] != bind[*k])
        {
            return Err(BAD_BIND.into());
        }
    }
    if i["historical_existence_only"] == true {
        return Ok(if gp.is_null() {
            "ADMIT_AUTONOMOUS"
        } else {
            "ADMIT_WARD"
        });
    }
    let mut adult = gp.is_null() || coop.is_some();
    let mut by_majority = false;
    if !adult {
        let opened = b["opened_majority_unix"].as_u64();
        if let (Some(t), Some(hash)) = (opened, p["claims"].get("majority_commitment")) {
            let mut salt = hex::decode(b["majority_salt_hex"].as_str().ok_or(INCOMPLETE)?)
                .map_err(|_| ORIGIN)?;
            if salt.len() != 32 {
                return Err(ORIGIN.into());
            }
            salt.extend(crypto::jcs(&json!({"majority_unix":t})));
            if *hash != hex::encode(crypto::tagged("seallink-clause/1", &salt)) {
                return Err(ORIGIN.into());
            }
        }
        if let Some(promo) = final_state.recovery_promo {
            let cap_recovery = capacity.as_ref().is_some_and(|(k, _)| promo >= *k);
            let majority = opened.is_some_and(|t| {
                c["block_times"][promo.to_string()]
                    .as_u64()
                    .is_some_and(|v| v >= t)
            });
            if cap_recovery || majority {
                let successor = lineage(c, &final_state.name, &final_state.registration)?;
                let ops = arr(&successor["updates"]);
                let first = ops.first().ok_or(INCOMPLETE)?;
                let keys = owner_xcoords(&first["owner_policy"]);
                let old = arr(&line["updates"]);
                let disjoint = keys.is_disjoint(&owner_xcoords(&bind["owner_policy"]))
                    && old
                        .iter()
                        .filter(|u| {
                            if let Some((k, _)) = &capacity {
                                u["confirmed_height"].as_u64().is_none_or(|h| h < *k)
                            } else {
                                opened
                                    .is_some_and(|t| u["block_time"].as_u64().is_none_or(|v| v < t))
                            }
                        })
                        .all(|u| keys.is_disjoint(&owner_xcoords(&u["owner_policy"])));
                adult = disjoint
                    && ops.windows(2).any(|w| {
                        w[1]["confirmed_height"].as_u64().is_some_and(|h| h <= eval)
                            && w[1]["owner_policy"] == first["owner_policy"]
                            && w[0]["owner_policy"] == first["owner_policy"]
                            && is_signed(&w[1], &w[0]) == Ok(true)
                    });
                by_majority = adult && majority && !cap_recovery;
            }
        }
        if !adult && capacity.is_some() {
            return Err("GUARDIAN_TRANSFER_PENDING".into());
        }
        if !adult && p["claims"].get("majority_commitment").is_some() {
            let t = opened.ok_or(INCOMPLETE)?;
            let lo = c["credible_utc_interval"][0]
                .as_u64()
                .ok_or("GUARDIAN_TIME_BOUNDARY")?;
            let hi = c["credible_utc_interval"][1]
                .as_u64()
                .ok_or("GUARDIAN_TIME_BOUNDARY")?;
            let mtp = c["tip_median_time_past"]
                .as_u64()
                .ok_or("GUARDIAN_TIME_BOUNDARY")?;
            if i["at_time"].as_u64().unwrap_or(lo) >= t {
                return Err("GUARDIAN_TRANSFER_PENDING".into());
            }
            if hi < lo || hi >= t || mtp >= t {
                return Err("GUARDIAN_TIME_BOUNDARY".into());
            }
        }
    }
    if !adult {
        let roster = slots::evaluate_with_journal(i, p, eval, journal)?;
        for (k, v) in roster["slots"].as_object().into_iter().flatten() {
            slots[k] = v["state"].clone();
        }
    } else {
        for s in arr(&gp["slots"]) {
            slots[s["slot"].to_string()] = json!("closed");
        }
    }
    if i.get("expect_active_recovery_seal")
        .is_some_and(|v| outpoint(v) != final_state.recovery_seal)
    {
        return Err("POSTCONDITION: active recovery seal".into());
    }
    let name = &final_state.name;
    let rebind_outcome = final_state.outcome;
    if let Some(card) = b.get("card") {
        if card["name"] != *name {
            return Err(ORIGIN.into());
        }
    }
    if let Some(pin) = required_pin {
        if pin["name"] != *name
            || pin["registration"] != final_state.registration
            || pin["owner_policy"] != final_state.owner_policy
        {
            return Err(BAD_BIND.into());
        }
    }
    if let Some(request) = i.get("assert_binding_id") {
        if *request != final_state.id {
            return Err(if burned || final_state.cancelled.contains(request) {
                "RECOVERY_FORBIDDEN"
            } else {
                BAD_BIND
            }
            .into());
        }
    }
    if let Some(expected) = i.get("expect_active_name") {
        if *expected != *name {
            return Err("POSTCONDITION: active name".into());
        }
    }
    if i.get("expect_rebind_outcome")
        .is_some_and(|want| *want != rebind_outcome)
        || i.get("expect_recovery_burned")
            .is_some_and(|want| *want != burned)
        || i.get("expect_slot_states").is_some_and(|want| {
            want.as_object()
                .is_none_or(|m| m.iter().any(|(k, v)| slots[k] != *v))
        })
        || i.get("expect_recovery_outcome")
            .is_some_and(|want| *want != rec_outcome)
        || i.get("expect_emancipated_by_majority")
            .is_some_and(|w| *w != by_majority)
    {
        return Err("POSTCONDITION: origin state".into());
    }
    Ok(if adult {
        "ADMIT_AUTONOMOUS"
    } else {
        "ADMIT_WARD"
    })
}

mod recovery;
mod voluntary;

pub(super) mod slots;
