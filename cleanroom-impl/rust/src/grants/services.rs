use super::admission::{action, origin_gate, pin_chain, resolved, validate_grant_life};
use super::*;
use crate::{identity, ledger, schema};
mod contract;
mod federation;
mod migration;
pub(crate) use contract::verify as contract;
pub(crate) use federation::verify as federation_step;
const FED: &str = "FEDERATION_POLICY_DENIED";

fn signed(i: &Value, env: &Value, typ: &str) -> R<()> {
    check(wire::validate(env, Some(typ), i))?;
    pin_chain(&env["payload"], i)
}
fn bearer(i: &Value) -> R<()> {
    let token = st(&i["token"]);
    if token.len() != 64
        || wire::unhex(token).is_none()
        || !i["executor_cfg"].is_object()
        || !i["arguments"].is_object()
        || !i["action"].is_string()
        || !i["target"].is_string()
    {
        return Err(refusal("SESSION_INVALID"));
    }
    let mut opts = i.clone();
    opts["risk_class"] = action(i, st(&i["action"]))
        .and_then(|a| a.get("risk_class"))
        .cloned()
        .unwrap_or(json!(1));
    check(ledger::observe(&opts))?;
    let j = journal(i)?;
    check(j.continuity())?;
    let digest = wire::hex(&wire::sha(token.as_bytes()));
    let now = i["chain"]["rebracket_tip"]["now"]
        .as_u64()
        .unwrap_or(nums(&i["chain"]["now"]));
    use k256::elliptic_curve::subtle::ConstantTimeEq;
    let session = j.state["sessions"]
        .as_object()
        .and_then(|m| {
            m.iter()
                .find(|(key, s)| {
                    let stored = s["token_sha256"].as_str().unwrap_or(key);
                    bool::from(stored.as_bytes().ct_eq(digest.as_bytes()))
                })
                .map(|(_, s)| s)
        })
        .ok_or_else(|| refusal("SESSION_INVALID"))?;
    if session["closed"] == true
        || session["slot_binding"] != i["slot_binding"]
        || now >= nums(&session["exp"])
    {
        return Err(refusal("SESSION_INVALID"));
    }
    let grant = &i["grant_env"];
    if oid(&grant["payload"]) != st(&session["grant_id"])
        || !j.state["closures"][st(&session["grant_id"])].is_null()
    {
        return Err(refusal("SESSION_INVALID"));
    }
    Err(pending(
        "bearer session live backing-grant authorization and debit",
    ))
}
pub(super) fn run(name: &str, i: &Value) -> R<()> {
    let module = match name {
        "migration" => "service-migration",
        "federation" => "federated-screening",
        _ => "bearer-sessions",
    };
    if name != "session_lifecycle" && !enabled(i, module) {
        return Err(refusal("ACTION_UNSUPPORTED"));
    }
    match name {
        "migration" => migration::verify(i),
        "federation" => {
            if !i["journal"].is_object() || !i["chain"].is_object() {
                return Err(refusal(FED));
            }
            let mut j = journal(i)?;
            federation_step(i, &mut j)
        }
        "bearer_session" => bearer(i),
        _ => Err(pending(
            "session lifecycle admission, token issuance and replay",
        )),
    }
}
