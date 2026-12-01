//! Origin, guardianship and contract checks from SPEC-04 and SPEC-05.
use crate::{identity, ledger, wire, Outcome};
use serde_json::{json, Value};
use std::collections::BTreeSet;

mod contracts;
mod rebind;
mod recovery;
mod slots;
mod status;

type R<T> = Result<T, Error>;

enum Error {
    Refused(&'static str),
    Incomplete(&'static str),
}
impl From<&'static str> for Error {
    fn from(code: &'static str) -> Self {
        Self::Refused(code)
    }
}
impl Error {
    fn outcome(self) -> Outcome {
        match self {
            Self::Refused(s) => Outcome::Refuse(s.into()),
            Self::Incomplete(s) => Outcome::Unsupported(s.into()),
        }
    }
}

fn array(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn digest(value: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(value)))
}
fn typed(env: &Value) -> R<String> {
    let p = &env["payload"];
    Ok(wire::hex(&wire::tagged(
        p["type"].as_str().ok_or("WIRE_TYPE")?,
        &wire::jcs(p),
    )))
}
fn object(i: &Value, value: &Value, kind: &str) -> R<()> {
    wire::validate(value, Some(kind), i)?;
    let payload = value.get("payload").unwrap_or(value);
    if payload["network"] != i["chain"]["network"] || payload["genesis"] != i["chain"]["genesis"] {
        return Err("CHAIN_MISMATCH".into());
    }
    Ok(())
}

fn height(i: &Value, tx: &Value) -> R<u64> {
    let h = tx["confirmed_height"]
        .as_u64()
        .ok_or("CHAIN_DEPTH_INSUFFICIENT")?;
    let tip = i["chain"]["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
    let needed = i["operator_min_depth"].as_u64().unwrap_or(1).max(1);
    if h > tip || tip - h + 1 < needed {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    let hash = tx["block_hash"]
        .as_str()
        .ok_or("CHAIN_DEPTH_INSUFFICIENT")?;
    if i["chain"]["blocks"][hash].as_u64() != Some(h) {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    Ok(h)
}

fn anchored<'a>(i: &'a Value, id: &Value, action: &str, commitment: &str) -> R<(&'a Value, u64)> {
    let chain = &i["chain"];
    let tx = chain["txs"]
        .get(id.as_str().ok_or("CHAIN_FRAME_INVALID")?)
        .ok_or("CHAIN_FRAME_INVALID")?;
    let h = height(i, tx)?;
    let frame = ledger::frame_in(tx)?.ok_or("CHAIN_FRAME_INVALID")?;
    if frame["action"] != action || frame["commitment"] != commitment {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    ledger::profile_w(chain, tx)?;
    Ok((tx, h))
}

fn spends(tx: &Value, seal: &Value) -> bool {
    seal["txid"].is_string()
        && seal["vout"].is_u64()
        && array(&tx["inputs"])
            .iter()
            .any(|vin| vin["prev_txid"] == seal["txid"] && vin["prev_vout"] == seal["vout"])
}

fn same_reg(a: &Value, b: &Value) -> bool {
    a["name"].is_string()
        && a["name"] == b["name"]
        && a["registration"].is_object()
        && a["registration"] == b["registration"]
}

fn keys(spec: &Value) -> Vec<&str> {
    spec.as_str()
        .into_iter()
        .chain(array(&spec["pks"]).iter().filter_map(Value::as_str))
        .filter_map(|pk| pk.get(2..))
        .collect()
}

fn institution(policy: &Value) -> Value {
    let mut pair = [&policy["disposer_pk"], &policy["arbiter_pk"]];
    pair.sort_by_key(|v| wire::jcs(v));
    json!({"kind":"branch","template":"both_of_2","keys":{"a":pair[0],"b":pair[1]}})
}

pub fn guardian_policy(policy: &Value) -> Result<(), &'static str> {
    let n = policy["revision_size"]
        .as_u64()
        .filter(|n| (1..=32).contains(n))
        .ok_or("WIRE_INTEGER")?;
    let slots = array(&policy["slots"]);
    let mut numbers = BTreeSet::new();
    let mut last = 0;
    for class in [
        "routine_read",
        "effect_grant",
        "contract_assent",
        "custody_change",
    ] {
        let q = &policy["quorums"][class];
        let den = q["den"]
            .as_u64()
            .filter(|n| (1..=32).contains(n))
            .ok_or("WIRE_INTEGER")?;
        let num = q["num"]
            .as_u64()
            .filter(|n| (1..=den).contains(n))
            .ok_or("WIRE_INTEGER")?;
        let min = q["min"]
            .as_u64()
            .filter(|m| (1..=n).contains(m))
            .ok_or("WIRE_INTEGER")?;
        let required = min.max((num * n).div_ceil(den));
        if last > required {
            return Err("WIRE_INTEGER");
        }
        last = required;
    }
    if slots.len() != n as usize
        || slots.iter().any(|slot| {
            let idx = slot["slot"].as_u64().unwrap_or(0);
            idx == 0 || idx > n || !numbers.insert(idx)
        })
    {
        return Err("WIRE_INTEGER");
    }
    let disposer = keys(&policy["disposer_pk"]);
    let arbiter = keys(&policy["arbiter_pk"]);
    if disposer.is_empty() || arbiter.is_empty() || disposer.iter().any(|x| arbiter.contains(x)) {
        return Err("ORIGIN_UNVERIFIED");
    }
    let institutional = institution(policy);
    let expected = ledger::compile(&institutional)?.0;
    let mut outpoints = BTreeSet::new();
    let mut vouts = BTreeSet::new();
    if let Some(seal) = policy.get("roster_seal") {
        if ledger::compile(&seal["script_policy"])?.0 != expected {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
        outpoints.insert((seal["txid"].as_str(), seal["vout"].as_u64()));
    }
    if let Some(p) = policy.get("next_roster_policy") {
        if ledger::compile(p)?.0 != expected {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
    }
    if let Some(v) = policy["next_roster_vout"].as_u64() {
        vouts.insert(v);
    }
    for slot in slots {
        if let Some(out) = slot.get("vacant_utxo") {
            if !outpoints.insert((out["txid"].as_str(), out["vout"].as_u64())) {
                return Err("ORIGIN_UNVERIFIED");
            }
        }
        if let Some(v) = slot["new_vacant_vout"].as_u64() {
            if !vouts.insert(v) {
                return Err("ORIGIN_STATUS_INCOMPLETE");
            }
            if ledger::compile(&slot["new_vacant_policy"])?.0 != expected {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
        }
    }
    Ok(())
}

pub fn guardian_transition(prev: &Value, current: &Value) -> Result<(), &'static str> {
    guardian_policy(current)?;
    if prev["disposer_pk"] != current["disposer_pk"] || prev["arbiter_pk"] != current["arbiter_pk"]
    {
        if array(&current["slots"])
            .iter()
            .any(|s| s["action"] != "new_vacant")
        {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
    }
    if current["revision"].as_u64() != prev["revision"].as_u64().and_then(|x| x.checked_add(1)) {
        return Err("ORIGIN_STATUS_INCOMPLETE");
    }
    if let (Some(delay), Some(floor)) = (
        current["effective_delay_blocks"].as_u64(),
        prev["appointment_delay_blocks"].as_u64(),
    ) {
        if delay < floor {
            return Err("ORIGIN_STATUS_INCOMPLETE");
        }
    }
    Ok(())
}

pub fn actor(
    i: &Value,
    pin: &Value,
    oid: Option<&str>,
    at: Option<u64>,
    forbid_ward: bool,
) -> Result<(), Outcome> {
    status::actor(i, pin, oid, at, forbid_ward).map_err(Error::outcome)
}

pub fn run(name: &str, i: &Value) -> Option<Outcome> {
    if !matches!(
        name,
        "origin_status"
            | "assent"
            | "contract_assents"
            | "termination"
            | "verdict"
            | "historical_rereg"
    ) {
        return None;
    }
    let result = (|| -> R<Outcome> {
        ledger::observe(i)?;
        ledger::confirmed_blocks(&i["chain"])?;
        match name {
            "origin_status" => status::run(i),
            "assent" => contracts::assent(i, &i["assent"]).map(|_| Outcome::Admit),
            "contract_assents" => contracts::assents(i).map(|_| Outcome::Admit),
            "termination" => contracts::termination(i).map(|_| Outcome::Admit),
            "verdict" => contracts::verdict(i).map(|_| Outcome::Admit),
            _ => Ok(historical_registration(i)),
        }
    })();
    Some(result.unwrap_or_else(Error::outcome))
}

/// Authenticate guardian approvals against a fully resolved origin and the
/// event class derived from the signed object itself (SPEC-04 §3.1 and §3.3).
pub fn guardian_approvals(
    i: &Value,
    pin: &Value,
    env: &Value,
    at: Option<u64>,
) -> Result<(), Outcome> {
    (|| -> R<()> {
        let p = &env["payload"];
        let kind = p["type"].as_str().ok_or("WIRE_TYPE")?;
        object(i, env, kind)?;
        let class = match kind {
            "seallink-assent/1" if p["target_type"] == "seallink-migration/1" => "custody_change",
            "seallink-assent/1" if p["target_type"] == "seallink-contract/1" => "contract_assent",
            "seallink-termination/1" => "contract_assent",
            "seallink-statement/1" if p["statement_kind"] == "identity-link" => "contract_assent",
            "seallink-grant/1" => {
                let classes = [
                    "routine_read",
                    "effect_grant",
                    "contract_assent",
                    "custody_change",
                ];
                let mut level = if p.get("delegate").is_some() {
                    3
                } else if p.get("contract_id").is_some() {
                    2
                } else if p["revocation"]["kind"] == "single_use" {
                    1
                } else {
                    0
                };
                for cap in array(&p["capabilities"]) {
                    if cap.get("quotas").is_some() {
                        level = level.max(1)
                    }
                    let rank = crate::schema::action(&cap["action"])
                        .and_then(|v| v["guardian_event_class"].as_str())
                        .and_then(|s| classes.iter().position(|v| *v == s))
                        .unwrap_or(2);
                    level = level.max(rank);
                }
                classes[level]
            }
            _ => return Err("WIRE_TYPE".into()),
        };
        let oid = p["guardian_context"]["origin_id"].as_str();
        let b = status::bundle(i, oid).ok_or("ORIGIN_UNVERIFIED")?;
        let s = status::verify(i, b, at)?;
        if !same_reg(pin, &s.pin)
            || ledger::compile(&pin["owner_policy"])?.0
                != ledger::compile(&s.pin["owner_policy"])?.0
        {
            return Err("ORIGIN_BINDING_INVALID".into());
        }
        slots::approvals(i, env, &s, b, at, class)
    })()
    .map_err(Error::outcome)
}

/// Check the origin-bound holder of a migration assent, including the
/// ward's custody-change quorum when the holder is under guardianship.
pub fn actor_approvals(
    i: &Value,
    pin: &Value,
    oid: &str,
    env: &Value,
    class: &str,
) -> Result<bool, Outcome> {
    (|| -> R<bool> {
        if env["payload"]["type"] != "seallink-assent/1"
            || env["payload"]["target_type"] != "seallink-migration/1"
            || class != "custody_change"
        {
            return Err("CONTRACT_ASSENT_INVALID".into());
        }
        object(i, env, "seallink-assent/1")?;
        let b = status::bundle(i, Some(oid)).ok_or("ORIGIN_UNVERIFIED")?;
        let s = status::verify(i, b, None)?;
        if s.oid != oid
            || !same_reg(pin, &s.pin)
            || ledger::compile(&pin["owner_policy"])?.0
                != ledger::compile(&s.pin["owner_policy"])?.0
        {
            return Err("ORIGIN_BINDING_INVALID".into());
        }
        if s.ward {
            slots::approvals(i, env, &s, b, None, class)?;
        } else if env.get("guardian_approvals").is_some() {
            return Err("GUARDIAN_QUORUM_UNMET".into());
        }
        Ok(s.ward)
    })()
    .map_err(Error::outcome)
}

fn historical_registration(i: &Value) -> Outcome {
    let mut inputs = i.clone();
    for (what, reg, policy, want) in [
        (
            "new holder",
            "new_registration",
            "new_owner_policy",
            Outcome::Admit,
        ),
        (
            "old holder",
            "old_registration",
            "old_owner_policy",
            Outcome::Refuse("NAME_OWNER_MISMATCH".into()),
        ),
    ] {
        inputs["expected_registration"] = i[reg].clone();
        inputs["expected_owner_policy"] = i[policy].clone();
        let actual = identity::run("name_resolve", &inputs);
        if actual.as_ref() != Some(&want) {
            return Outcome::Value(json!({"step":what,"actual":actual}));
        }
    }
    for (key, anchor, want) in [
        ("old_credential", "old_anchor_txid", Outcome::Admit),
        (
            "post_expiry_credential",
            "post_expiry_anchor_txid",
            Outcome::Refuse("NAME_EXPIRED".into()),
        ),
    ] {
        inputs["credential"] = i[key].clone();
        inputs["anchor_txid"] = i[anchor].clone();
        let actual = crate::artifacts::run("credential", &inputs);
        if actual.as_ref() != Some(&want) {
            return Outcome::Value(json!({"step":key,"actual":actual}));
        }
    }
    Outcome::Admit
}

/// Observations for the sequential trace runner, produced by the same status
/// verifier used by domain operations.
pub fn trace_projection(i: &Value) -> Result<Value, Outcome> {
    fn snapshot(i: &Value) -> R<Value> {
        ledger::observe(i)?;
        let bundle = &i["origin_bundle"];
        let state = status::verify(i, bundle, i["at_height"].as_u64())?;
        let slots: serde_json::Map<String, Value> = state
            .slots
            .iter()
            .map(|(n, slot)| (n.to_string(), json!(slot.label())))
            .collect();
        let mut result = json!({
            "binding_id": state.binding_id, "name": state.pin["name"], "pin": state.pin,
            "slots": slots, "revision": bundle["origin"]["payload"]["guardian_policy"]["revision"],
        });
        if let Some(seal) = state.recovery_seal.as_ref() {
            result["recovery_seal"] = status::outpoint(seal);
        }
        Ok(result)
    }
    snapshot(i).map_err(Error::outcome)
}

/// Verify all parties at the height and block time of a grant anchor already
/// authenticated by the calling verifier. Raw runner inputs cannot set this
/// internal capability by adding height/time fields.
pub(crate) fn grant_contract_assents(
    i: &Value,
    contract: &Value,
    assents: &Value,
    anchor_height: u64,
    anchor_time: u64,
) -> Result<(), Outcome> {
    let mut inputs = i.clone();
    inputs["contract"] = contract.clone();
    inputs["assents"] = assents.clone();
    inputs["anchor_height"] = json!(anchor_height);
    inputs["anchor_time"] = json!(anchor_time);
    contracts::assents_at(&inputs, Some((anchor_height, anchor_time))).map_err(Error::outcome)
}

/// Check the exact witness shape for the identified institutional outpoint.
/// Profile W validates every signature byte string and the prevout program.
fn institutional_spend(tx: &Value, seal: &Value) -> Result<(), &'static str> {
    let p = &seal["script_policy"];
    let wit = &array(&tx["inputs"])
        .iter()
        .find(|v| v["prev_txid"] == seal["txid"] && v["prev_vout"] == seal["vout"])
        .ok_or("CHAIN_TX_CONSTRUCTION")?["witness"];
    let (last, stack) = array(wit).split_last().ok_or("CHAIN_TX_CONSTRUCTION")?;
    let (_, script) = ledger::compile(p)?;
    if p["template"] != "both_of_2" || *last != wire::hex(&script) {
        return Err("CHAIN_TX_CONSTRUCTION");
    }
    let keys = &p["keys"];
    let mut signature = Vec::new();
    if keys["a"].is_string() && keys["b"].is_string() {
        signature.extend([false, true, true]);
    } else {
        for key in [&keys["b"], &keys["a"]] {
            if key.is_string() {
                signature.push(true)
            } else {
                let m = key["m"]
                    .as_u64()
                    .filter(|n| (1..=5).contains(n))
                    .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                signature.push(false);
                signature.extend(std::iter::repeat_n(true, m as usize));
            }
        }
    }
    let fits = stack.len() == signature.len()
        && stack.iter().zip(signature).all(|(item, sig)| {
            if sig {
                item.as_str()
                    .is_some_and(|hex| hex.starts_with("30") && hex.ends_with("01"))
            } else {
                item == ""
            }
        });
    if !fits {
        return Err("CHAIN_TX_CONSTRUCTION");
    }
    Ok(())
}
