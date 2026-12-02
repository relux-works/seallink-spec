use super::*;
use std::collections::{BTreeMap, HashSet};

fn mapped(e: String) -> String {
    match e.as_str() {
        "LOG_COMPROMISED"
        | "CRED_ISSUER_CLOSED"
        | "JOURNAL_LOST"
        | "JOURNAL_FENCED"
        | "CHAIN_MISMATCH"
        | "CHAIN_OBSERVATION_VOID"
        | "CHAIN_UNHEALTHY"
        | "CHAIN_NODE_DISAGREEMENT"
        | "CHAIN_CLOCK_ERROR"
        | "CHAIN_TIP_STALE" => e,
        "LOG_ENTRY_REVOKED" | "CRED_REVOKED_FOR_CAUSE" | "SEAL_SPENT" | "CRED_WINDOW_CLOSED" => {
            DENY.into()
        }
        s if s.starts_with("incomplete:") || s.starts_with("unimplemented") => e,
        _ => PROOF.into(),
    }
}
fn key(pin: &Value) -> String {
    addr(&json!({"name":pin["name"],"registration":pin["registration"]}))
}
fn text<'a>(v: &'a Value, k: &str) -> R<&'a str> {
    v[k].as_str().ok_or(PROOF.into())
}
fn list<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v[k].as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn context(i: &Value, entry: &Value, pol: &Value, pin: &Value, prefix: &str) -> Value {
    let mut args = child(i);
    let mut ctx = json!({});
    let keys = [
        "checkpoint",
        "checkpoint_txid",
        "head_checkpoint",
        "head_checkpoint_txid",
        "batch_proof",
        "checkpoints_proof",
        "smt_proof",
        "state_inclusion",
        "state_record",
        "predecessor_chain",
    ];
    for k in keys {
        let name =
            if prefix == "act_" && !matches!(k, "smt_proof" | "state_inclusion" | "state_record") {
                k.to_owned()
            } else {
                format!("{prefix}{k}")
            };
        if let Some(v) = entry.get(name.as_str()) {
            let key = if k == "state_inclusion" {
                "state_record_inclusion"
            } else {
                k
            };
            ctx[key] = v.clone();
        }
    }
    if let Some(h) = ctx.get("predecessor_chain") {
        args["predecessor_chain"] = h.clone();
    }
    args["log_ctx"] = ctx;
    let anchor = if prefix == "release_" {
        "release_anchor_txid"
    } else {
        "anchor_txid"
    };
    if let Some(id) = entry.get(anchor) {
        args["anchor_txid"] = id.clone();
    }
    if let Some(log) = pin.get("log_id") {
        args["expected_log_id"] = log.clone();
    }
    for k in ["allow_reinstatement", "heartbeat_max_blocks"] {
        if let Some(value) = pin.get(k).or_else(|| pol.get(k)) {
            args[k] = value.clone();
        }
    }
    args
}
fn provisional(i: &Value, mods: &[&str], t: &Value, pol: &Value) -> R<()> {
    let target = text(t, "target_sha256")?;
    let c = &i["chain"];
    let tip = c["tip_height"].as_u64().ok_or(PROOF)?;
    for rev in list(i, "provisional_revocations") {
        let p = &rev["payload"];
        let role = p["role"].as_str().unwrap_or("");
        if p["type"] != "seallink-log-revocation/1"
            || wire::validate(rev, mods).is_err()
            || chain(c, p).is_err()
        {
            continue;
        }
        let who = &p["issuer"];
        let trusted = match role {
            "notary" => list(pol, "trusted_notaries")
                .iter()
                .find(|n| actor(&n["notary_pin"], who)),
            "release" => list(pol, "trusted_release_issuers")
                .iter()
                .find(|r| actor(&r["issuer_pin"], who)),
            _ => None,
        };
        if trusted.is_none() {
            continue;
        }
        let k = &p["denial_key"];
        let matches = k == &format!("target:{target}|*")
            || (role == "notary"
                && list(t, "notarizations").iter().any(|n| {
                    actor(who, &n["notary_act"]["payload"]["notary"])
                        && *k == format!("act:{}|*", id(&n["notary_act"]))
                }))
            || (role == "release"
                && t.get("release").is_some_and(|r| {
                    actor(who, &r["payload"]["issuer"]) && *k == format!("rel:{}|*", id(r))
                }));
        if matches {
            let mut args = child(i);
            args["issuer_pin"] = who.clone();
            if name::issuer(&args, rev, role, tip, mods).is_ok() {
                return Err(DENY.into());
            }
        }
    }
    Ok(())
}
fn check_release(
    i: &Value,
    mods: &[&str],
    t: &Value,
    pol: &Value,
    state: &mut Option<ProofState>,
) -> R<()> {
    let Some(release) = t.get("release") else {
        return check(pol["require_release"] != true, DENY);
    };
    let p = &release["payload"];
    check(p["target_sha256"] == t["target_sha256"], PROOF)?;
    let trusted = list(pol, "trusted_release_issuers")
        .iter()
        .find(|r| actor(&r["issuer_pin"], &p["issuer"]))
        .ok_or(DENY)?;
    let product = text(p, "product_id")?;
    check(
        list(trusted, "allowed_product_prefixes")
            .iter()
            .filter_map(Value::as_str)
            .any(|prefix| prefix.ends_with('/') && product.starts_with(prefix)),
        DENY,
    )?;
    if p["lifecycle"] == "log_tracked" {
        check(trusted.get("log_id").is_some(), DENY)?;
    }
    if let Some(floor) = pol["release_floor"].get(product) {
        check(
            p["release_seq"]
                .as_u64()
                .is_some_and(|n| floor.as_u64().is_some_and(|lo| n >= lo)),
            DENY,
        )?;
    }
    verify_session(
        &context(i, t, pol, trusted, "release_"),
        release,
        "release",
        mods,
        state,
    )
    .map_err(mapped)
}
fn head<'a>(entry: &'a Value) -> R<(&'a Value, &'a str)> {
    let env = entry
        .get("head_checkpoint")
        .or_else(|| entry.get("checkpoint"))
        .ok_or(PROOF)?;
    let id = entry
        .get("head_checkpoint_txid")
        .or_else(|| entry.get("checkpoint_txid"))
        .and_then(Value::as_str)
        .ok_or(PROOF)?;
    Ok((env, id))
}
fn target_veto(
    i: &Value,
    entry: &Value,
    pin: &Value,
    target: &Value,
    mods: &[&str],
    state: &mut Option<ProofState>,
) -> R<()> {
    let (env, txid) = head(entry)?;
    let cp = &env["payload"];
    check(
        cp["role"] == "notary" && actor(&cp["issuer"], &pin["notary_pin"]),
        PROOF,
    )?;
    let key = json!(format!("target:{}|*", target.as_str().ok_or(PROOF)?));
    let s = state.as_mut().ok_or("JOURNAL_LOST")?;
    state::check_denial_with_journal(
        i,
        env,
        txid,
        &entry["target_smt_proof"],
        &key,
        &entry["target_state_record"],
        &entry["target_state_inclusion"],
        mods,
        &mut s.journal,
        &mut s.witness,
    )
    .map_err(mapped)
}
pub(super) fn ticket(i: &Value, mods: &[&str]) -> R<()> {
    check(
        mods.contains(&"artifact-notarization"),
        "ACTION_UNSUPPORTED",
    )?;
    let mut state = Some(ProofState::from_input(i)?);
    ledger::observe(i)?;
    let t = &i["ticket"];
    let pol = &i["policy"];
    check(
        constraints::validate_schema(
            "schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy",
            pol,
        )?,
        "WIRE_MEMBER",
    )?;
    if let Some(limit) = pol["bootstrap_expires_at"].as_u64() {
        check(pol["mode"] != "hardened", "WIRE_MEMBER")?;
        check(i["chain"]["now"].as_u64().is_some_and(|n| n < limit), DENY)?;
    }
    let trusted = list(pol, "trusted_notaries");
    let mut policies = BTreeMap::new();
    let mut log_ids = HashSet::new();
    for notary in trusted {
        check(
            policies
                .insert(key(&notary["notary_pin"]), notary)
                .is_none(),
            DENY,
        )?;
        if let Some(log) = notary["log_id"].as_str() {
            check(log_ids.insert(log), DENY)?;
        }
    }
    check(t["type"] == "seallink-ticket/1", "WIRE_TYPE")?;
    wire::validate(t, mods)?;
    chain(&i["chain"], t)?;
    check(t["target_sha256"] == target(&t["artifact_identity"]), PROOF)?;
    provisional(i, mods, t, pol)?;
    let mut absent_actors = HashSet::new();
    let mut absent_logs = HashSet::new();
    for proof in list(t, "absent_notary_proofs") {
        let (head, _) = head(proof)?;
        let cp = &head["payload"];
        let who = key(&cp["issuer"]);
        let Some(trusted) = policies.get(&who) else {
            return Err(PROOF.into());
        };
        check(
            cp["role"] == "notary"
                && trusted["log_id"].is_string()
                && (proof["log_id"] == trusted["log_id"] || proof["log_id"] == cp["log_id"])
                && absent_actors.insert(who.clone())
                && absent_logs.insert(text(proof, "log_id")?)
                && !list(t, "notarizations")
                    .iter()
                    .any(|n| key(&n["notary_act"]["payload"]["notary"]) == who),
            PROOF,
        )?;
    }
    check_release(i, mods, t, pol, &mut state)?;
    let mut seen = HashSet::new();
    let mut discharged = HashSet::new();
    let mut counts = BTreeMap::new();
    let mut voters = 0u64;
    let mut error = None;
    for entry in list(t, "notarizations") {
        let env = &entry["notary_act"];
        let p = &env["payload"];
        let who = key(&p["notary"]);
        let Some(trusted) = policies.get(&who) else {
            continue;
        };
        if !seen.insert(who.clone()) {
            error.get_or_insert(PROOF.into());
            continue;
        }
        let mut validate = || -> R<()> {
            chain(&i["chain"], p)?;
            check(
                p["act_kind"] == "artifact-notarization"
                    && p["target_sha256"] == t["target_sha256"]
                    && target(&p["details"]["artifact_identity"]) == t["target_sha256"],
                PROOF,
            )?;
            let ctx = context(i, entry, pol, trusted, "act_");
            verify_session(&ctx, env, "notary", mods, &mut state).map_err(mapped)?;
            if p["lifecycle"] == "log_tracked" {
                target_veto(&ctx, entry, trusted, &t["target_sha256"], mods, &mut state)?;
            }
            Ok(())
        };
        match validate() {
            Err(e) if e == DENY => return Err(e),
            Err(e) => {
                error.get_or_insert(e);
                continue;
            }
            Ok(()) => (),
        }
        if p["lifecycle"] == "log_tracked" {
            discharged.insert(who);
        }
        let mut passed = HashSet::new();
        for claim in list(&p["details"], "claims") {
            match claim["verdict"].as_str() {
                Some("fail") => return Err(DENY.into()),
                Some("pass") => {
                    passed.insert(text(claim, "claim_id")?);
                }
                Some("inconclusive") => (),
                _ => return Err(PROOF.into()),
            }
        }
        if !passed.is_empty() {
            voters += 1;
        }
        for claim in passed {
            *counts.entry(claim).or_insert(0u64) += 1;
        }
    }
    for entry in list(t, "absent_notary_proofs") {
        let (env, _) = head(entry)?;
        let cp = &env["payload"];
        let who = key(&cp["issuer"]);
        let trusted = policies.get(&who).ok_or(PROOF)?;
        check(
            cp["role"] == "notary"
                && trusted["log_id"].is_string()
                && (entry["log_id"] == trusted["log_id"] || entry["log_id"] == cp["log_id"]),
            PROOF,
        )?;
        check(seen.insert(who.clone()), PROOF)?;
        let ctx = context(i, entry, pol, trusted, "");
        target_veto(&ctx, entry, trusted, &t["target_sha256"], mods, &mut state)?;
        discharged.insert(who);
    }
    if let Some(e) = error {
        return Err(e);
    }
    if pol["mode"] == "hardened" {
        check(
            policies
                .iter()
                .all(|(k, p)| p.get("log_id").is_none() || discharged.contains(k)),
            PROOF,
        )?;
    }
    let quorum = pol["quorum_m"].as_u64().ok_or(DENY)?;
    let required = list(pol, "required_claims");
    if required.is_empty() {
        check(voters >= quorum, DENY)
    } else {
        check(
            required.iter().all(|s| {
                s.as_str()
                    .is_some_and(|s| counts.get(s).copied().unwrap_or(0) >= quorum)
            }),
            DENY,
        )
    }
}
