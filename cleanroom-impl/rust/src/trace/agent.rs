use super::{digest, str_at};
use crate::{constraints, wire};
use serde_json::{json, Value};
fn same_pin(a: &Value, b: &Value) -> bool {
    a["name"].is_string()
        && a["registration"].is_object()
        && a["owner_policy"].is_object()
        && a["name"] == b["name"]
        && a["registration"] == b["registration"]
        && a["owner_policy"] == b["owner_policy"]
}

pub fn agent_action(i: &Value, leaf_env: &Value, cap: &Value) -> Result<(), String> {
    let p = &i["invocation"]["payload"];
    let leaf = &leaf_env["payload"];
    let args = &p["arguments"];
    let target = str_at(p, "target")?;
    let cfg = &i["executor_cfg"];
    let action = str_at(p, "action")?;
    let schema = match action {
        "agent/brief" => "AgentBriefArgs",
        "agent/tool" => "AgentToolArgs",
        "agent/session" => "AgentSessionArgs",
        "agent/guardian-message" => "AgentGuardianMessageArgs",
        _ => return Err("INVOKE_ACTION_DENIED".into()),
    };
    if !constraints::validate_schema(
        &format!("schemas/profile-agent.schema.json#/$defs/{schema}"),
        args,
    )? {
        return Err("WIRE_MEMBER".into());
    }
    if leaf.get("terms_text").is_some() {
        return Err("GRANT_TEXT_FORBIDDEN".into());
    }
    if p["target"] != cap["target"] || p["action"] != cap["action"] {
        return Err("INVOKE_ACTION_DENIED".into());
    }
    if action == "agent/guardian-message" {
        let gc = &leaf["guardian_context"];
        if !gc.is_object()
            || leaf_env["guardian_approvals"]
                .as_array()
                .is_none_or(Vec::is_empty)
        {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
        }
        let oid = cfg["pinned_ward_origin_id"]
            .as_str()
            .ok_or("ORIGIN_UNVERIFIED")?;
        if target != format!("ward:{oid}") || gc["origin_id"] != oid {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        if gc["event_class"] != "effect_grant" {
            return Err("GUARDIAN_QUORUM_UNMET".into());
        }
        if args["origin_id"] != oid
            || args["subject_ward_name"] != gc["ward_name"]
            || args["revision"] != gc["revision"]
        {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        }
        let raw = if let Some(h) = i["raw_message_hex"].as_str() {
            wire::decode(h).map_err(|_| "INVOKE_CONSTRAINT_FAILED")?
        } else if let Some(text) = i["raw_message_utf8"].as_str() {
            text.as_bytes().to_vec()
        } else {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        };
        if args["message_sha256"] != wire::hex(&wire::sha(&raw)) {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        }
        if args["delivery_mode"] == "untrusted_fallback" && cfg["allow_untrusted_fallback"] != true
        {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        }
    } else {
        let name = cfg["name"].as_str().ok_or("GRANT_TARGET_UNAUTHORIZED")?;
        if !target
            .strip_prefix(&format!("station:{name}:"))
            .is_some_and(|s| !s.is_empty())
        {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let root_id = p["proof_path"][0]["grant_id"]
            .as_str()
            .ok_or("WIRE_MEMBER")?;
        let grants = &i["bundle"]["grants"];
        let root = grants
            .as_array()
            .into_iter()
            .flatten()
            .chain(grants.as_object().into_iter().flat_map(|o| o.values()))
            .find(|g| digest(&g["payload"]) == root_id)
            .ok_or("GRANT_NOT_PRESENTED")?;
        let issuer = &root["payload"]["issuer"];
        let allowed = cfg["station_slot_bindings"][target]
            .as_array()
            .into_iter()
            .flatten()
            .any(|pin| same_pin(issuer, pin));
        if !allowed && !same_pin(&cfg["pin"], issuer) {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
    }
    for (field, predicate) in cap["where"].as_object().into_iter().flatten() {
        if !constraints::predicates::matches(predicate, &args[field]) {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        }
    }
    Ok(())
}

pub(super) fn frame(i: &Value, grant: &Value) -> Result<Value, String> {
    let payload = &i["invocation"]["payload"];
    let args = &payload["arguments"];
    let verified = grant["guardian_approvals"]
        .as_array()
        .ok_or("GUARDIAN_QUORUM_UNMET")?;
    let slots: Vec<_> = verified.iter().map(|a| a["slot"].clone()).collect();
    let guardians: Vec<_> = verified
        .iter()
        .map(|a| a["guardian_name"].clone())
        .collect();
    let frame = json!({"origin_id":args["origin_id"],"subject_ward_name":args["subject_ward_name"],"revision":args["revision"],"grant_id":digest(&grant["payload"]),"invocation_id":digest(payload),"channel":args["channel"],"message_sha256":args["message_sha256"],"verified_slots":slots,"verified_guardians":guardians,"recorded_at":i["chain"]["now"]});
    if !constraints::validate_schema(
        "schemas/profile-agent.schema.json#/$defs/AuthorityFrame",
        &frame,
    )? {
        return Err("invalid AuthorityFrame".into());
    }
    Ok(
        json!({"delivered":true,"frame_sha256":digest(&frame),"message_sha256":args["message_sha256"],"verified_slots":slots,"verified_guardians":guardians,"recorded_at":i["chain"]["now"]}),
    )
}
