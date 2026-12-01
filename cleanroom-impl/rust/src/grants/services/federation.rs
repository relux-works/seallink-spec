//! Both phases authorize the issuer, concrete executor, chain-bound issuance,
//! and live revocation seal before trusting the transport-adapter peer binding.
use super::*;
use crate::grants::admission;
use crate::{artifacts, origin};
fn peer_policy(r: &Value) -> Value {
    if r["mode"] == "group" {
        return r["threshold"].clone();
    }
    let mut p = json!({"m":1,"pks":[r["key"]]});
    for k in ["alg", "rp_id"] {
        if let Some(v) = r.get(k) {
            p[k] = v.clone()
        }
    }
    p
}
fn screening(i: &Value, p: &Value, peer: &Value) -> R<()> {
    let policy = &i["policy"];
    let id = &peer["peer_id"];
    let r = &p["recipient"];
    if !id.is_string() || !list(&policy["trusted_peers"]).contains(id) {
        return Err(refusal(FED));
    }
    if policy["peer_min_tier"]
        .as_u64()
        .is_some_and(|min| peer["peer_tier"].as_u64().is_none_or(|tier| tier < min))
    {
        return Err(refusal(FED));
    }
    match r["mode"].as_str() {
        Some("name") if r["name"] == *id => {}
        Some("key" | "group") if policy["trusted_peer_keys"][st(id)] == peer_policy(r) => {}
        _ => return Err(refusal(FED)),
    }
    if list(&p["capabilities"]).is_empty()
        || list(&p["capabilities"]).iter().any(|cap| {
            action(i, st(&cap["action"])).is_none_or(|a| a["external_mutation"] != false)
                || list(&cap["quotas"]).is_empty()
        })
    {
        return Err(refusal(FED));
    }
    if let Some(cred) = peer.get("credential") {
        let mut opts = i.clone();
        opts["credential"] = cred.clone();
        for k in ["anchor_txid", "origin_bundle", "manifests", "log_ctx"] {
            if let Some(v) = peer.get(k) {
                opts[k] = v.clone()
            }
        }
        match artifacts::run("credential", &opts) {
            Some(Outcome::Admit) => (),
            Some(e) => return Err(e),
            None => return Err(pending("federated credential verification")),
        }
        if cred["payload"]["subject"]["name"] != *id {
            return Err(refusal(FED));
        }
    }
    Ok(())
}

pub(crate) fn verify(i: &Value, j: &mut Journal) -> R<()> {
    if !enabled(i, "federated-screening") {
        return Err(refusal("ACTION_UNSUPPORTED"));
    }
    let env = &i["grant"];
    let p = &env["payload"];
    let peer = &i["peer_ctx"];
    let policy = &i["policy"];
    signed(i, env, "seallink-grant/1")?;
    check(ledger::observe(i))?;
    check(j.continuity())?;
    let dest = &p["executor"];
    let r = &p["recipient"];
    let pin = &p["issuer"];
    if !dest.is_object() || !pin.is_object() {
        return Err(refusal(FED));
    }
    let phase = st(&peer["phase"]);
    if !matches!(phase, "screening" | "pii_disclosure") {
        return Err(refusal(FED));
    }
    for bound in [
        policy.get("local_executor_name"),
        policy["local_executor"].get("name"),
        peer.get("local_executor_name"),
    ] {
        if bound.is_some_and(|name| *name != dest["name"]) {
            return Err(refusal("GRANT_EXECUTOR_MISMATCH"));
        }
    }
    if policy["local_executor"]
        .get("key")
        .is_some_and(|key| *key != dest["key"])
    {
        return Err(refusal("GRANT_EXECUTOR_MISMATCH"));
    }
    if p["revocation"]["mode"] != "seal" || p["revocation"]["kind"] == "single_use" {
        return Err(refusal(FED));
    }
    let gid = oid(p);
    if j.state["closures"]
        .get(&gid)
        .or_else(|| j.state["closures"].get(format!("grant:{gid}")))
        .is_some()
    {
        return Err(refusal("GRANT_CLOSED"));
    }
    let mut opts = i.clone();
    opts["journal"] = j.seed();
    for k in [
        "origin_bundle",
        "origin_bundles_by_oid",
        "manifests",
        "device_proof",
    ] {
        if let Some(v) = peer.get(k) {
            opts[k] = v.clone()
        }
    }
    let tip = nums(&i["chain"]["tip_height"]);
    admission::stored_closures(&opts, j, &[env], std::slice::from_ref(peer))?;
    let issuer = resolved(&opts, pin)?;
    if phase == "pii_disclosure" && env.get("guardian_approvals").is_some() {
        return Err(refusal("WARD_AUTONOMOUS_FORBIDDEN"));
    }
    if issuer.origin.is_none() && opts.get("origin_bundle").is_some_and(|b| !b.is_null()) {
        return Err(refusal("ORIGIN_BINDING_INVALID"));
    }
    if let Some(pol) = env.get("signatures").and_then(|s| s.get("policy")) {
        check(identity::compromise(&opts, &issuer, "grant", pol, tip))?;
    }
    let recent = i["chain"]["blocks"][st(&p["recent_block"])]
        .as_u64()
        .ok_or_else(|| refusal("CHAIN_RECENCY_INVALID"))?;
    opts["recent_block_height"] = json!(recent);
    if let Some(policy) = pin.get("role_policy") {
        if policy != &env["signatures"]["policy"] && env.get("guardian_approvals").is_none() {
            return Err(refusal("WIRE_SIGNATURE"));
        }
    }
    let _issuer = admission::issuer(&opts, env)?;
    if recent > nums(&p["not_before_height"]) {
        return Err(refusal("GRANT_WINDOW_CLOSED"));
    }
    if p.get("contract_id").is_some() {
        contract(&opts, j, env, peer, peer, true)?
    }
    if peer["issuance_txid"]
        .as_str()
        .is_none_or(|id| !i["chain"]["txs"][id].is_object())
    {
        return Err(refusal("CHAIN_FRAME_INVALID"));
    }
    validate_grant_life(&opts, env, peer, None)?;
    let decision_now = i["chain"]["rebracket_tip"]["now"]
        .as_u64()
        .unwrap_or(nums(&i["chain"]["now"]));
    if p["not_after_unix"]
        .as_u64()
        .is_some_and(|end| decision_now >= end)
    {
        return Err(refusal("GRANT_WINDOW_CLOSED"));
    }
    if r["mode"] == "name" {
        let recipient = resolved(&opts, r)?;
        if let Some(oid) = recipient.origin.as_deref() {
            origin::actor(&opts, r, Some(oid), None, true)?
        }
    }
    if phase == "screening" {
        return screening(&opts, p, peer);
    }
    let cmd = &peer["approval_command"];
    let cp = &cmd["payload"];
    let a = &cp["arguments"];
    let hops = list(&peer["route_hops"]);
    if r["mode"] != "name"
        || hops.len() != 1
        || hops[0]["role"] != "counterparty"
        || hops[0]["actor"] != r["name"]
        || cp["command"] != "approve-pii-disclosure"
        || cp["level"] != 2
        || a["route_mode"] != "direct"
        || a["grant_id"] != oid(p)
        || a["recipient_name"] != r["name"]
        || !peer["fields_sha256"].is_string()
        || a["fields_sha256"] != peer["fields_sha256"]
        || peer.get("route_mode").is_some_and(|v| v != "direct")
        || policy["peer_policies"][st(&r["name"])]["allow_pii"] == false
    {
        return Err(refusal(FED));
    }
    if policy
        .get("expected_target_executor")
        .is_some_and(|v| v != &dest["name"])
    {
        return Err(refusal("GRANT_EXECUTOR_MISMATCH"));
    }
    opts["command"] = cmd.clone();
    opts["expected_target_executor"] = dest["name"].clone();
    opts["trust_root_pin"] = pin.clone();
    opts["is_foreign_service"] = json!(false);
    let mut seed = j.seed();
    let manifest = check(identity::manifest(&opts, &issuer, &Value::Null, &mut seed))?;
    opts["owner_manifest"] = manifest;
    if opts["owner_manifest"]["sets"]["devices"].is_null() || !peer["device_proof"].is_object() {
        return Err(refusal("DEVICE_UNAUTHORIZED"));
    }
    check(identity::verify_authority(
        "owner_command",
        &opts,
        &mut seed,
    ))?;
    let (net, gen) = chain(i);
    *j = check(Journal::from_seed(&seed, net, gen))?;
    Ok(())
}
