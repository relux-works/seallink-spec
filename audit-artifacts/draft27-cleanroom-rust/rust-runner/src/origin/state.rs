use super::*;
const BAD_BIND: &str = "ORIGIN_BINDING_INVALID";
const INCOMPLETE: &str = "ORIGIN_STATUS_INCOMPLETE";
// Internal result: the active binding lacks authenticated custody or a live writer.
const BROKEN_LIVE_CUSTODY: &str = "unverified-active-binding-custody";

pub(super) fn seal<'a>(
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
    ledger::witness_profile(chain, tx).map_err(|e| {
        if code == INCOMPLETE {
            code.to_string()
        } else {
            e
        }
    })?;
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
pub(super) fn both(a: &Value, b: &Value) -> Value {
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
        let h_origin = i["chain"]["txs"][b["origin_anchor_txid"].as_str().ok_or(INCOMPLETE)?]
            ["confirmed_height"]
            .as_u64()
            .ok_or(INCOMPLETE)?;
        if tx["confirmed_height"]
            .as_u64()
            .is_some_and(|h| h < h_origin)
        {
            return Err(INCOMPLETE.into());
        }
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
            if capacity.is_some() || p["guardian_policy"].is_null() {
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
fn name_prevout(c: &Value, input: &Value) -> Result<Option<Value>, String> {
    let txid = input["prev_txid"].as_str().ok_or(INCOMPLETE)?;
    let vout = input["prev_vout"].as_u64().ok_or(INCOMPLETE)?;
    let spk = ledger::output(&c["txs"][txid], vout)
        .and_then(|o| o["script_pubkey_hex"].as_str())
        .or(input["prevout_script_pubkey_hex"].as_str())
        .ok_or(INCOMPLETE)?;
    let bytes = hex::decode(spk).map_err(|_| INCOMPLETE)?;
    Ok(ledger::name_prefix_raw(&bytes).ok())
}

// Follow the actual name inputs of T_offer to its firstupdate. An unrelated
// fee input, native change, or a name with the same spelling in a different
// registration cannot establish consent. Do not query B2's history index here.
fn offer_lineage(
    c: &Value,
    reg: &Value,
    mut id: String,
    mut vout: u64,
    mut name_op: Value,
) -> Result<bool, String> {
    let mut is_offer = true;
    for _ in 0..16384 {
        let tx = &c["txs"][&id];
        let h = tx["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if tx["block_hash"]
            .as_str()
            .and_then(|b| c["blocks"][b].as_u64())
            != Some(h)
        {
            return Err(INCOMPLETE.into());
        }
        if name_op["op"] == "NAME_FIRSTUPDATE" {
            if reg["txid"] != id || reg["vout"] != vout {
                return Ok(false);
            }
            if !is_offer {
                return Ok(true);
            }
            for inp in arr(&tx["inputs"]) {
                if name_prevout(c, inp)?.is_some_and(|p| {
                    p["op"] == "NAME_NEW"
                        && p["trailing_script_pubkey"] == name_op["trailing_script_pubkey"]
                }) {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let mut next = None;
        for inp in arr(&tx["inputs"]) {
            let Some(prev) = name_prevout(c, inp)? else {
                continue;
            };
            if !matches!(
                prev["op"].as_str(),
                Some("NAME_UPDATE" | "NAME_FIRSTUPDATE")
            ) || prev["name_hex"] != name_op["name_hex"]
            {
                continue;
            }
            if is_offer && prev["trailing_script_pubkey"] != name_op["trailing_script_pubkey"] {
                return Ok(false);
            }
            if prev["trailing_script_pubkey"] != name_op["trailing_script_pubkey"]
                && ledger::witness_profile(c, &json!({"inputs":[inp]})).is_err()
            {
                return Ok(false);
            }
            if next
                .replace((
                    inp["prev_txid"].as_str().ok_or(INCOMPLETE)?.to_owned(),
                    inp["prev_vout"].as_u64().ok_or(INCOMPLETE)?,
                    prev,
                ))
                .is_some()
            {
                return Ok(false);
            }
        }
        let Some((next_id, next_vout, prev)) = next else {
            return Ok(false);
        };
        // The spend identifies the referenced firstupdate even if an archival
        // index is missing. B2 existence and truncation are checked next.
        if prev["op"] == "NAME_FIRSTUPDATE" {
            return Ok(reg["txid"] == next_id && reg["vout"] == next_vout);
        }
        id = next_id;
        vout = next_vout;
        name_op = prev;
        is_offer = false;
    }
    // The confirmed consent path alone now exceeds the candidate budget.
    // SPEC-04 §6 makes an over-budget B2 inert during voluntary rebinding.
    Ok(false)
}

fn confirms_consent(
    c: &Value,
    input: &Value,
    reg: &Value,
    h: u64,
    active_name: &str,
    target_name: Option<&str>,
) -> Result<bool, String> {
    let id = input["prev_txid"].as_str().ok_or(INCOMPLETE)?;
    let vout = input["prev_vout"].as_u64().ok_or(INCOMPLETE)?;
    let Some(tx) = c["txs"].get(id) else {
        return if c["txindex"] == true && arr(&c["absent_txids"]).contains(&input["prev_txid"]) {
            Ok(false)
        } else {
            Err(INCOMPLETE.into())
        };
    };
    if tx["in_mempool"] == true || tx["version"] != 0x7100 {
        return Ok(false);
    }
    let ho = tx["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
    if ho >= h {
        return Ok(false);
    }
    if tx["block_hash"]
        .as_str()
        .and_then(|b| c["blocks"][b].as_u64())
        != Some(ho)
    {
        return Err(INCOMPLETE.into());
    }
    let spent = ledger::output(tx, vout)
        .and_then(|o| o["script_pubkey_hex"].as_str())
        .ok_or(INCOMPLETE)?;
    if !(spent.starts_with("0014") && spent.len() == 44
        || spent.starts_with("0020") && spent.len() == 68)
        || ledger::witness_profile(c, tx).is_err()
    {
        return Ok(false);
    }
    for (n, out) in tx["outputs"].as_object().into_iter().flatten() {
        let n = n.parse::<u64>().map_err(|_| INCOMPLETE)?;
        if n == vout {
            continue;
        }
        let bytes = hex::decode(out["script_pubkey_hex"].as_str().ok_or(INCOMPLETE)?)
            .map_err(|_| INCOMPLETE)?;
        let Ok(op) = ledger::name_prefix_raw(&bytes) else {
            continue;
        };
        if op["name"].as_str().is_some_and(|offered_name| {
            offered_name != active_name && target_name.is_none_or(|name| name == offered_name)
        }) && matches!(op["op"].as_str(), Some("NAME_FIRSTUPDATE" | "NAME_UPDATE"))
            && op["trailing_script_pubkey"] == spent
            && offer_lineage(c, reg, id.to_owned(), n, op)?
        {
            return Ok(true);
        }
    }
    Ok(false)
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
    // The B1 spend alone is not consent. This check is independent of B2 availability.
    let consent_inputs: Vec<_> = arr(&tx["inputs"])
        .iter()
        .filter(|input| {
            input["prev_txid"] != u["prev_input"]["txid"]
                || input["prev_vout"] != u["prev_input"]["vout"]
        })
        .collect();
    if consent_inputs.is_empty() {
        return Ok(None);
    }
    let id = fr["b2_reg_txid"].as_str().ok_or(INCOMPLETE)?;
    let reg = json!({"txid":id,"vout":fr["b2_reg_vout"]});
    // Use a known active-chain registration to filter decoys. Defer all
    // registration availability errors until a qualifying consent is found.
    let registration_tx = &c["txs"][id];
    let confirmed_height = registration_tx["confirmed_height"].as_u64();
    let registration_confirmed = confirmed_height.is_some()
        && registration_tx["block_hash"]
            .as_str()
            .and_then(|bh| c["blocks"][bh].as_u64())
            == confirmed_height;
    let target_op = if registration_confirmed {
        ledger::output(
            registration_tx,
            fr["b2_reg_vout"].as_u64().ok_or(INCOMPLETE)?,
        )
        .and_then(|out| out["script_pubkey_hex"].as_str())
        .and_then(|s| hex::decode(s).ok())
        .and_then(|bytes| ledger::name_prefix_raw(&bytes).ok())
    } else {
        None
    };
    let mut eligible = Vec::new();
    for input in consent_inputs {
        if confirms_consent(
            c,
            input,
            &reg,
            h,
            name,
            target_op
                .as_ref()
                .filter(|op| op["op"] == "NAME_FIRSTUPDATE")
                .and_then(|op| op["name"].as_str()),
        )? {
            eligible.push(input);
        }
    }
    if eligible.len() != 1 {
        return Ok(None);
    }
    if confirmed_height.is_some() && !registration_confirmed {
        return Err(INCOMPLETE.into());
    }
    if registration_confirmed
        && (confirmed_height.is_some_and(|height| height > h)
            || target_op.as_ref().is_none_or(|op| {
                op["op"] != "NAME_FIRSTUPDATE"
                    || !schema("schemas/common.schema.json#/$defs/NameStr", &op["name"])
                    || !op["trailing_script_pubkey"].as_str().is_some_and(|s| {
                        (s.len() == 44 && s.starts_with("0014"))
                            || (s.len() == 68 && s.starts_with("0020"))
                    })
            }))
    {
        return Ok(None);
    }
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
        if c["txindex"] == true && arr(&c["absent_txids"]).contains(&json!(id)) {
            return Ok(None);
        }
        let t = &c["txs"][id];
        if t["in_mempool"] == true && t["confirmed_height"].is_null() {
            return Ok(None);
        }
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
    if !schema("schemas/common.schema.json#/$defs/NameStr", &json!(b2))
        || (b2 == name && history["registration"] == line["registration"])
    {
        return Ok(None);
    }
    if history["history_truncated"] == true
        && history["first_error_height"]
            .as_u64()
            .is_none_or(|bad| bad <= h)
    {
        return Err(INCOMPLETE.into());
    }
    let us = arr(&history["updates"]);
    if !history_within_budget(us, h, i["max_history_steps"].as_u64()) {
        return Ok(None);
    }
    for input in eligible {
        let Some((n, offer)) = us
            .iter()
            .enumerate()
            .find(|(_, v)| v["txid"] == input["prev_txid"])
        else {
            return Err(INCOMPLETE.into());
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
        let spk = canonical_owner(&offer["owner_policy"]).map_err(|e| {
            if e == HISTORY {
                INCOMPLETE.to_owned()
            } else {
                e
            }
        })?;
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
                return Ok(None);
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
pub(super) fn owner_xcoords(p: &Value) -> HashSet<&str> {
    let mut out = vec![];
    keys(p, &mut out);
    out.into_iter().collect()
}
/// SPEC-04 §5.1. A hash-only childhood script can match either compressed
/// representative of a BIP-340 key. Superseded P2WSH has the Path-2 exception.
pub(super) fn pretrigger_disjoint(
    owner: &Value,
    prior: &Value,
    governed: bool,
) -> Result<bool, String> {
    use ripemd::Ripemd160;
    use sha2::{Digest, Sha256};

    let p = prior.get("owner_policy").unwrap_or(prior);
    if !matches!(
        p["kind"].as_str(),
        Some("unknown_unspent_spk" | "unsupported_script")
    ) {
        return Ok(owner_xcoords(owner).is_disjoint(&owner_xcoords(p)));
    }
    let raw = if let Some(hex) = p["spk_hex"].as_str() {
        hex::decode(hex).map_err(|_| INCOMPLETE)?
    } else {
        let raw = hex::decode(prior["output_script_hex"].as_str().ok_or(INCOMPLETE)?)
            .map_err(|_| INCOMPLETE)?;
        let parsed = ledger::name_prefix_raw(&raw).map_err(|_| INCOMPLETE)?;
        hex::decode(
            parsed["trailing_script_pubkey"]
                .as_str()
                .ok_or(INCOMPLETE)?,
        )
        .map_err(|_| INCOMPLETE)?
    };
    let hash = match raw.as_slice() {
        [0, 20, h @ ..] if h.len() == 20 => h,
        [0x76, 0xa9, 20, h @ .., 0x88, 0xac] if h.len() == 20 => h,
        [0, 32, h @ ..] if h.len() == 32 => {
            if ledger::compile(owner)?.0 == raw {
                return Ok(false);
            }
            return if governed {
                Ok(true)
            } else {
                Err(INCOMPLETE.into())
            };
        }
        _ => {
            return if governed {
                Ok(true)
            } else {
                Err(INCOMPLETE.into())
            }
        }
    };
    for x in owner_xcoords(owner) {
        let x = hex::decode(x).map_err(|_| INCOMPLETE)?;
        for sign in [2, 3] {
            let pubkey = [&[sign][..], &x].concat();
            if &Ripemd160::digest(Sha256::digest(&pubkey))[..] == hash {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

#[derive(Clone, Copy)]
struct Emancipation {
    height: u64,
    update_index: Option<usize>,
}

fn handover(
    line: &Value,
    cap_h: u64,
    new: &Value,
    eval: u64,
    initial: &Value,
) -> Result<Option<Emancipation>, String> {
    let newkeys = owner_xcoords(new);
    if !newkeys.is_disjoint(&owner_xcoords(initial)) {
        return Ok(None);
    }
    let mut transferred = false;
    for (index, pair) in arr(&line["updates"]).windows(2).enumerate() {
        let (old, u) = (&pair[0], &pair[1]);
        let h = u["confirmed_height"].as_u64().ok_or(INCOMPLETE)?;
        if h > eval {
            break;
        }
        if h < cap_h {
            if !pretrigger_disjoint(new, u, false)? {
                return Ok(None);
            }
            continue;
        }
        let signed = is_signed(u, old)?;
        if u["owner_policy"] == *new && old["owner_policy"] != *new {
            transferred = signed
        } else if transferred && signed && u["owner_policy"] == *new && old["owner_policy"] == *new
        {
            // The same-block tail still has to preserve authenticated custody.
            // A non-owner transfer before this block closes cannot complete handover.
            let updates = arr(&line["updates"]);
            for tail in updates[index + 1..]
                .windows(2)
                .take_while(|pair| pair[1]["confirmed_height"] == h)
            {
                let next = &tail[1]["owner_policy"];
                if tail[0]["owner_policy"] != *next {
                    if !is_signed(&tail[1], &tail[0])?
                        || !pretrigger_disjoint(next, initial, false)?
                    {
                        return Ok(None);
                    }
                    for prior in updates
                        .iter()
                        .take_while(|u| u["confirmed_height"].as_u64().is_some_and(|ph| ph < cap_h))
                    {
                        if !pretrigger_disjoint(next, prior, false)? {
                            return Ok(None);
                        }
                    }
                }
            }
            return Ok(Some(Emancipation {
                height: h,
                update_index: Some(index + 1),
            }));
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
) -> Result<VerifiedOrigin, String> {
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
    let coop = if let Some((cap_h, new)) = capacity.as_ref().filter(|_| recovery_spend.is_none()) {
        handover(line, *cap_h, new, eval, &bind["owner_policy"])?
    } else {
        None
    };
    if let Some(adult) = coop {
        voluntary::require_live_depth(i, adult.height)?;
    }
    // On Path 1, a concealed pre-trigger script bars any claim of disjoint
    // emancipation even if a calendar ward has no capacity record yet.
    if recovery_spend.is_none() && !gp.is_null() && capacity.is_none() {
        if let Some(t) = b["opened_majority_unix"].as_u64() {
            let reached = i["at_time"]
                .as_u64()
                .or(c["credible_utc_interval"][0].as_u64())
                .is_some_and(|now| now >= t);
            if reached {
                for u in arr(&line["updates"]) {
                    if u["confirmed_height"].as_u64().is_some_and(|h| h <= eval)
                        && u["block_time"].as_u64().is_none_or(|bt| bt < t)
                        && matches!(
                            u["owner_policy"]["kind"].as_str(),
                            Some("unknown_unspent_spk" | "unsupported_script")
                        )
                    {
                        pretrigger_disjoint(&bind["owner_policy"], u, false)?;
                    }
                }
            }
        }
    }
    let (final_state, rec_outcome, burned) = if recovery_spend.is_some() {
        recovery::walk(
            i,
            bind,
            initial_id,
            line,
            eval,
            hbind,
            capacity.as_ref().map(|(h, _)| *h),
        )
    } else {
        voluntary::walk(
            i,
            bind,
            line,
            initial_id,
            eval,
            hbind,
            if gp.is_null() {
                Some(Emancipation {
                    height: 0,
                    update_index: None,
                })
            } else {
                coop
            },
        )
        .map(|active| (active, Value::Null, false))
    }
    .map_err(|e| match e.as_str() {
        HISTORY => INCOMPLETE.to_owned(),
        BROKEN_LIVE_CUSTODY | "NAME_WRITER_UNVERIFIED"
            if capacity.is_some() && coop.is_none() && !gp.is_null() =>
        {
            if p["claims"].get("majority_commitment").is_some()
                && b.get("opened_majority_unix").is_none()
            {
                INCOMPLETE.to_owned()
            } else {
                "GUARDIAN_TRANSFER_PENDING".to_owned()
            }
        }
        BROKEN_LIVE_CUSTODY => BAD_BIND.to_owned(),
        _ => e,
    })?;
    if final_state.seq == 1 {
        let doc = b.get("name_binding").ok_or(BAD_BIND)?;
        ingress(doc, "seallink-name-binding/1", i).map_err(|code| {
            if code == "CHAIN_MISMATCH" {
                code
            } else {
                BAD_BIND.to_owned()
            }
        })?;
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
    if i.get("assert_binding_id")
        .is_some_and(|pin| final_state.cancelled.contains(pin))
    {
        return Err("RECOVERY_FORBIDDEN".into());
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
        if final_state.emancipated {
            adult = true;
            by_majority = final_state.emancipated_by_majority;
        }
        if !adult && capacity.is_some() {
            if p["claims"].get("majority_commitment").is_some() && opened.is_none() {
                return Err(INCOMPLETE.into());
            }
            return Err("GUARDIAN_TRANSFER_PENDING".into());
        }
        if !adult && p["claims"].get("majority_commitment").is_some() {
            let t = opened.ok_or(INCOMPLETE)?;
            if let Some(historical_time) = i["at_height"].as_u64().and_then(|h| {
                i["at_time"]
                    .as_u64()
                    .or_else(|| c["block_times"][h.to_string()].as_u64())
            }) {
                if historical_time >= t {
                    return Err("GUARDIAN_TRANSFER_PENDING".into());
                }
            } else {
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
    Ok(VerifiedOrigin {
        verdict: if adult {
            "ADMIT_AUTONOMOUS"
        } else {
            "ADMIT_WARD"
        },
        binding_id: final_state.id,
        recovery_seal: final_state.recovery_seal,
        active_pin: Some(
            json!({"name":name, "registration":final_state.registration, "owner_policy":final_state.owner_policy}),
        ),
    })
}

mod recovery;
mod voluntary;

pub(super) mod slots;

#[cfg(test)]
mod consent_order_controls {
    use super::*;
    fn outcome(i: &Value, name: &str) -> Result<bool, String> {
        let line = &i["chain"]["names"][name];
        for u in arr(&line["updates"]) {
            let t = &i["chain"]["txs"][u["txid"].as_str().unwrap()];
            if let Ok(f) = ledger::frame_from_tx(t) {
                if f["action"] == "0x13" {
                    return verify_offer(i, name, line, u, &f).map(|o| o.is_some());
                }
            }
        }
        panic!("fixture missing rebind frame")
    }

    // With identical absent target history, a real confirmed consent requires
    // the missing history, ordinary fee funding does not, and losing T_offer
    // itself cannot be silently treated as evidence of absent consent.
    #[test]
    fn actual_offer_before_missing_target_lineage() {
        let data = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-cases.json"),
        )
        .unwrap();
        let suite: Value = serde_json::from_slice(&data).unwrap();
        let mut i = arr(&suite["cases"])
            .iter()
            .find(|c| c["id"] == "d19-dec2c-post-maturity-b2-key-rotation-admit")
            .unwrap()["inputs"]
            .clone();
        let source = i["origin_bundle"]["name_binding"]["name"]
            .as_str()
            .unwrap()
            .to_string();
        let target = i["expect_active_name"].as_str().unwrap().to_string();
        assert_eq!(outcome(&i, &source), Ok(true));
        let proposal = arr(&i["chain"]["names"][&source]["updates"])
            .iter()
            .find(|u| {
                ledger::frame_from_tx(&i["chain"]["txs"][u["txid"].as_str().unwrap()])
                    .is_ok_and(|f| f["action"] == "0x13")
            })
            .unwrap();
        let txid = proposal["txid"].as_str().unwrap().to_string();
        let f = ledger::frame_from_tx(&i["chain"]["txs"][&txid]).unwrap();
        let reg = json!({"txid":f["b2_reg_txid"],"vout":f["b2_reg_vout"]});
        let (ix, offer_id) = arr(&i["chain"]["txs"][&txid]["inputs"])
            .iter()
            .enumerate()
            .find(|(_, a)| {
                confirms_consent(
                    &i["chain"],
                    a,
                    &reg,
                    proposal["confirmed_height"].as_u64().unwrap(),
                    &source,
                    Some(&target),
                ) == Ok(true)
            })
            .map(|(k, a)| (k, a["prev_txid"].as_str().unwrap().to_owned()))
            .unwrap();
        i["chain"]["names"]
            .as_object_mut()
            .unwrap()
            .remove(&target)
            .unwrap();
        if let Some(m) = i["chain"]["name_registrations"].as_object_mut() {
            m.remove(&target);
        }
        assert_eq!(outcome(&i, &source), Err(INCOMPLETE.into()));
        let mut no_consent = i.clone();
        no_consent["chain"]["txs"][&txid]["inputs"]
            .as_array_mut()
            .unwrap()
            .remove(ix);
        assert_eq!(outcome(&no_consent, &source), Ok(false));
        // A nonempty set of additional inputs remains; one is ordinary funding.
        assert!(
            no_consent["chain"]["txs"][&txid]["inputs"]
                .as_array()
                .unwrap()
                .len()
                > 1
        );
        i["chain"]["txs"]
            .as_object_mut()
            .unwrap()
            .remove(&offer_id)
            .unwrap();
        assert_eq!(outcome(&i, &source), Err(INCOMPLETE.into()));
    }
}
