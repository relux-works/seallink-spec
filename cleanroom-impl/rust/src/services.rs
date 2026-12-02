//! Optional service modules in SPEC-07 §§2–3.
use crate::{
    constraints, ledger, name,
    trace::{self, Journal, Witness},
    wire, Decision,
};
use serde_json::{json, Value};
mod bearer;
mod contract;
mod federation;
mod migration;
type R<T> = Result<T, String>;
const MIG: &str = "SERVICE_MIGRATION_INVALID";
use std::sync::LazyLock;

static ACTIONS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("../../../registry/actions.json")).unwrap());

const FED: &str = "FEDERATION_POLICY_DENIED";
fn sha(v: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(v)))
}
fn id(v: &Value) -> String {
    sha(v)
}
fn str_field<'a>(v: &'a Value, k: &str, code: &str) -> R<&'a str> {
    v[k].as_str().ok_or_else(|| code.into())
}
fn pin(ch: &Value, p: &Value) -> R<Value> {
    name::resolve(
        ch,
        str_field(p, "name", "NAME_NOT_FOUND")?,
        &p["registration"],
        &p["owner_policy"],
        None,
        true,
    )
}
fn accounting_time(c: &Value, j: &Value) -> R<u64> {
    Ok(c["now"]
        .as_u64()
        .ok_or("CHAIN_CLOCK_ERROR")?
        .max(c["clock_watermark"].as_u64().unwrap_or(0))
        .max(j["clock_watermark"].as_u64().unwrap_or(0)))
}
fn gate_origin(
    i: &Value,
    head: &Value,
    pin: &Value,
    forbid_ward: bool,
    mods: &[&str],
) -> R<Option<crate::origin::Status>> {
    let Some(oid) = head["historical_origin"]
        .as_str()
        .or(head["value"]["link"]["origin"].as_str())
    else {
        return Ok(None);
    };
    let b = i["origin_bundles_by_oid"]
        .get(oid)
        .or(i["peer_ctx"]["origin_bundles_by_oid"].get(oid))
        .or(i["bundle"]["origin_bundles_by_oid"].get(oid))
        .or(i.get("origin_bundle"))
        .or(i["peer_ctx"].get("origin_bundle"))
        .or(i["bundle"].get("origin_bundle"))
        .ok_or("ORIGIN_UNVERIFIED")?;
    if id(&b["origin"]["payload"]) != oid {
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    let mut context = i.clone();
    context["origin_bundle"] = b.clone();
    let status = crate::origin::verify(&context, mods).map_err(|e| {
        if e.starts_with("unimplemented ") {
            format!("incomplete: {e}")
        } else {
            e
        }
    })?;
    if status.oid != oid
        || ["name", "registration", "owner_policy"]
            .iter()
            .any(|k| status.binding.get(k) != pin.get(k))
    {
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    if status.ward && forbid_ward {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
    }
    Ok(Some(status))
}
fn authorize_ward(
    i: &Value,
    env: &Value,
    status: &crate::origin::Status,
    class: &str,
    mods: &[&str],
) -> R<()> {
    let mut ctx = i.clone();
    ctx["origin_bundle"] = i["origin_bundles_by_oid"]
        .get(&status.oid)
        .or(i["peer_ctx"]["origin_bundles_by_oid"].get(&status.oid))
        .or(i["bundle"]["origin_bundles_by_oid"].get(&status.oid))
        .or(i.get("origin_bundle"))
        .or(i["peer_ctx"].get("origin_bundle"))
        .or(i["bundle"].get("origin_bundle"))
        .cloned()
        .ok_or("ORIGIN_UNVERIFIED")?;
    ledger::ward_approvals(
        &ctx,
        env,
        status,
        class,
        None,
        accounting_time(&i["chain"], &i["journal"])?,
        mods,
    )
}
pub fn run_with_journal(
    runner: &str,
    i: &Value,
    m: &[&str],
    j: &mut Journal,
    w: &mut Witness,
) -> Option<Decision> {
    let result = match runner {
        "migration" if m.contains(&"service-migration") => migration::verify(i, m, j, w),
        "federation" if m.contains(&"federated-screening") => federation::verify(i, m, j, w),
        "migration" | "federation" => Err("ACTION_UNSUPPORTED".into()),
        _ => return None,
    };
    Some(name::decision(result))
}
pub fn run(runner: &str, i: &Value, m: &[&str]) -> Option<Decision> {
    if let Some(d) = bearer::run(runner, i, m) {
        return Some(d);
    }
    let tag = match runner {
        "migration" => "service-migration",
        "federation" => "federated-screening",
        _ => return None,
    };
    if !m.contains(&tag) {
        return Some(Decision::refuse("ACTION_UNSUPPORTED"));
    }
    if runner == "migration" {
        if let Err(e) = migration::precheck(i, m) {
            return Some(name::decision(Err(e)));
        }
    } else if i["chain"].is_object()
        && (i["grant"]["payload"]["network"] != i["chain"]["network"]
            || i["grant"]["payload"]["genesis"] != i["chain"]["genesis"])
    {
        if let Err(e) = wire::validate(&i["grant"], m) {
            return Some(name::decision(Err(e)));
        }
        return Some(Decision::refuse("CHAIN_MISMATCH"));
    } else if !i["journal"].is_object() || !i["chain"].is_object() {
        return Some(Decision::refuse(FED));
    }
    let ch = &i["chain"];
    if let Err(e) = ledger::observe(i) {
        return Some(Decision::refuse(e));
    }
    match Journal::from_seed(
        &i["journal"],
        ch["network"].as_str().unwrap_or(""),
        ch["genesis"].as_str().unwrap_or(""),
    ) {
        Ok((mut j, mut w)) => run_with_journal(runner, i, m, &mut j, &mut w),
        Err(e) => Some(Decision::refuse(e)),
    }
}

fn authorize_ward_grant(
    i: &Value,
    env: &Value,
    status: &crate::origin::Status,
    mods: &[&str],
) -> R<()> {
    let p = &env["payload"];
    let mut class = if p.get("delegate").is_some() {
        3
    } else if p.get("contract_id").is_some() {
        2
    } else {
        0
    };
    if p["revocation"]["kind"] == "single_use" {
        class = class.max(1);
    }
    for cap in p["capabilities"].as_array().ok_or("WIRE_MEMBER")? {
        let registration = ACTIONS["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["action"] == cap["action"]);
        let class_index = match registration.and_then(|a| a["guardian_event_class"].as_str()) {
            Some("routine_read") => 0,
            Some("effect_grant") => 1,
            Some("contract_assent") => 2,
            Some("custody_change") => 3,
            _ => 2,
        };
        class = class.max(class_index);
        if cap["quotas"].as_array().is_some_and(|q| !q.is_empty()) {
            class = class.max(1);
        }
    }

    authorize_ward(
        i,
        env,
        status,
        [
            "routine_read",
            "effect_grant",
            "contract_assent",
            "custody_change",
        ][class],
        mods,
    )
}
