use super::{
    checkpoint::{self, ensure, R},
    documents::{self, check_denial, digest, same_actor},
    primitives::*,
};
use crate::{identity, ledger, schema, wire};
use serde_json::{json, Value as V};
use std::collections::{BTreeMap, BTreeSet};
const POLICY: &str = "ARTIFACT_POLICY_DENIED";
const PROOF: &str = "TICKET_PROOF_INVALID";
fn map(e: &'static str) -> &'static str {
    match e {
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
            POLICY
        }
        e if e.starts_with("unsupported ") => e,
        _ => PROOF,
    }
}
fn actor_id(pin: &V) -> String {
    digest(&json!([pin["name"], pin["registration"]]))
}
fn iter(v: &V) -> impl Iterator<Item = &V> {
    v.as_array().into_iter().flatten()
}
fn ctx(source: &V, prefix: &str) -> V {
    let mut out = json!({});
    for (k, v) in source.as_object().into_iter().flatten() {
        if let Some(k) = k.strip_prefix(prefix) {
            out[k] = v.clone();
        }
    }
    out
}
fn target_denial(i: &V, target: &str, bundle: &V, head: &V, head_id: &V) -> R<()> {
    let h = checkpoint::height(
        &i["chain"],
        checkpoint::tx(&i["chain"], head_id).map_err(map)?,
    )
    .map_err(map)?;
    check_denial(
        i,
        &bundle["target_smt_proof"],
        target,
        &bundle["target_state_record"],
        &bundle["target_state_inclusion"],
        head,
        h,
    )
    .map_err(map)
}
fn audit_present(
    i: &V,
    notary: &V,
    bundle: &V,
    target_id: &str,
    scope: &str,
) -> R<Vec<(String, String)>> {
    let obj = &bundle["notary_act"];
    let p = &obj["payload"];
    checkpoint::chain_match(i, p)?;
    ensure(
        p["act_kind"] == "artifact-notarization"
            && p["target_sha256"] == target_id
            && target(&p["details"]["artifact_identity"])
                .map(|v| wire::hex(&v))
                .as_deref()
                == Some(target_id),
        PROOF,
    )?;
    let mut sub = i.clone();
    sub["notary"] = obj.clone();
    sub["anchor_txid"] = bundle["anchor_txid"].clone();
    let mut context = bundle.clone();
    context["smt_proof"] = bundle["act_smt_proof"].clone();
    context["state_record"] = bundle["act_state_record"].clone();
    context["state_record_inclusion"] = bundle["act_state_inclusion"].clone();
    sub["log_ctx"] = context;
    if let Some(v) = notary.get("heartbeat_max_blocks") {
        sub["heartbeat_max_blocks"] = v.clone()
    }
    if p["lifecycle"] == "log_tracked" {
        ensure(notary["log_id"].is_string(), POLICY)?;
        sub["expected_log_id"] = notary["log_id"].clone();
    }
    documents::verify("notary_act", &sub).map_err(map)?;
    if p["lifecycle"] == "log_tracked" {
        let head = bundle
            .get("head_checkpoint")
            .unwrap_or(&bundle["checkpoint"]);
        target_denial(
            &sub,
            scope,
            bundle,
            head,
            bundle
                .get("head_checkpoint_txid")
                .unwrap_or(&bundle["checkpoint_txid"]),
        )?;
    }
    let mut verdicts = vec![];
    for claim in iter(&p["details"]["claims"]) {
        verdicts.push((
            claim["claim_id"].as_str().ok_or(PROOF)?.into(),
            claim["verdict"].as_str().ok_or(PROOF)?.into(),
        ))
    }
    Ok(verdicts)
}
pub fn verify(i: &V) -> R<()> {
    let t = &i["ticket"];
    let policy = &i["policy"];
    let chain = &i["chain"];
    documents::option_journal(i)?;
    ledger::observe(i)?;
    ledger::confirmed_blocks(chain)?;
    wire::validate(t, Some("seallink-ticket/1"), i)?;
    ensure(
        schema::valid_def("profile-artifact.schema.json", "GatekeeperPolicy", policy),
        "WIRE_MEMBER",
    )?;
    checkpoint::chain_match(i, t)?;
    ensure(
        target(&t["artifact_identity"]) == hash(&t["target_sha256"]),
        PROOF,
    )?;
    let target_id = t["target_sha256"].as_str().ok_or(PROOF)?;
    let scope = format!("target:{target_id}|*");
    let mut sub = i.clone();
    sub["allow_reinstatement"] = policy["allow_reinstatement"].clone();
    let now = chain["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?;
    if let Some(end) = policy["bootstrap_expires_at"].as_u64() {
        ensure(policy["mode"] != "hardened", "WIRE_MEMBER")?;
        ensure(now < end, POLICY)?;
    }
    let mut trusted = BTreeMap::new();
    for n in iter(&policy["trusted_notaries"]) {
        ensure(
            trusted.insert(actor_id(&n["notary_pin"]), n).is_none(),
            POLICY,
        )?;
    }
    for rev in iter(&i["provisional_revocations"]) {
        let p = &rev["payload"];
        let pin = &p["issuer"];
        let trusted_issuer = match p["role"].as_str() {
            Some("notary") => trusted.contains_key(&actor_id(pin)),
            Some("release") => {
                iter(&policy["trusted_release_issuers"]).any(|r| same_actor(pin, &r["issuer_pin"]))
            }
            _ => false,
        };
        if !trusted_issuer {
            continue;
        }
        let rkey = &p["denial_key"];
        let relevant = rkey == &scope
            || t.get("release")
                .is_some_and(|rel| rkey == &format!("rel:{}|*", digest(&rel["payload"])))
            || iter(&t["notarizations"]).any(|n| {
                trusted.contains_key(&actor_id(&n["notary_act"]["payload"]["notary"]))
                    && rkey == &format!("act:{}|*", digest(&n["notary_act"]["payload"]))
            });
        if relevant
            && wire::validate(rev, Some("seallink-log-revocation/1"), i).is_ok()
            && checkpoint::chain_match(i, p).is_ok()
        {
            if identity::issuer(
                i,
                pin,
                rev,
                p["role"].as_str().ok_or(PROOF)?,
                chain["tip_height"].as_u64().ok_or(PROOF)?,
            )
            .is_ok()
            {
                return Err(POLICY);
            }
        }
    }
    if let Some(rel) = t.get("release") {
        let p = &rel["payload"];
        ensure(p["target_sha256"] == target_id, PROOF)?;
        let r = iter(&policy["trusted_release_issuers"])
            .find(|r| same_actor(&r["issuer_pin"], &p["issuer"]))
            .ok_or(POLICY)?;
        let product = p["product_id"].as_str().ok_or(PROOF)?;
        ensure(
            iter(&r["allowed_product_prefixes"]).any(|v| {
                v.as_str()
                    .is_some_and(|s| s.ends_with('/') && product.starts_with(s))
            }),
            POLICY,
        )?;
        if let Some(floor) = policy["release_floor"][product].as_u64() {
            ensure(
                p["release_seq"].as_u64().is_some_and(|n| n >= floor),
                POLICY,
            )?
        }
        sub["release"] = rel.clone();
        sub["anchor_txid"] = t["release_anchor_txid"].clone();
        sub["log_ctx"] = ctx(t, "release_");
        if p["lifecycle"] == "log_tracked" {
            ensure(r["log_id"].is_string(), POLICY)?;
            sub["expected_log_id"] = r["log_id"].clone();
        }
        documents::verify("release", &sub).map_err(map)?;
        sub.as_object_mut().ok_or(PROOF)?.remove("expected_log_id");
    } else {
        ensure(policy["require_release"] != true, POLICY)?;
    }
    let mut seen = BTreeSet::new();
    let mut discharged = BTreeSet::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut qualified = 0usize;
    let mut first_error = None;
    for n in iter(&t["notarizations"]) {
        let p = &n["notary_act"]["payload"];
        let actor = actor_id(&p["notary"]);
        let Some(pin) = trusted.get(&actor) else {
            continue;
        };
        if !seen.insert(actor.clone()) {
            first_error.get_or_insert(PROOF);
            continue;
        }
        let results = match audit_present(&sub, pin, n, target_id, &scope) {
            Ok(v) => v,
            Err(e) => {
                first_error.get_or_insert(e);
                continue;
            }
        };
        if p["lifecycle"] == "log_tracked" {
            discharged.insert(actor);
        }
        if results.iter().any(|(_, v)| v == "fail") {
            return Err(POLICY);
        }
        let passes: BTreeSet<_> = results
            .into_iter()
            .filter(|(_, v)| v == "pass")
            .map(|(k, _)| k)
            .collect();
        if !passes.is_empty() {
            qualified += 1;
        }
        for k in passes {
            *counts.entry(k).or_default() += 1;
        }
    }
    if let Some(err) = first_error {
        return Err(err);
    }
    for b in iter(&t["absent_notary_proofs"]) {
        let head = &b["head_checkpoint"];
        let hp = &head["payload"];
        let id = actor_id(&hp["issuer"]);
        let n = trusted.get(&id).ok_or(PROOF)?;
        ensure(
            hp["role"] == "notary"
                && same_actor(&hp["issuer"], &n["notary_pin"])
                && n["log_id"].is_string()
                && (b["log_id"] == hp["log_id"] || b["log_id"] == n["log_id"]),
            PROOF,
        )?;
        ensure(!seen.contains(&id) && discharged.insert(id), PROOF)?;
        let mut opts = sub.clone();
        opts["checkpoint"] = head.clone();
        opts["checkpoint_txid"] = b["head_checkpoint_txid"].clone();
        opts["expected_log_id"] = n["log_id"].clone();
        if let Some(pred) = b.get("predecessor_chain") {
            opts["predecessor_chain"] = pred.clone()
        }
        checkpoint::verify(&opts).map_err(map)?;
        let h = checkpoint::height(
            chain,
            checkpoint::tx(chain, &b["head_checkpoint_txid"]).map_err(map)?,
        )
        .map_err(map)?;
        if let Some(max) = n["heartbeat_max_blocks"].as_u64() {
            ensure(
                hp["terminal"] == true && hp.get("handover_next_policy").is_none()
                    || chain["tip_height"].as_u64().ok_or(PROOF)? - h <= max,
                POLICY,
            )?;
        }
        target_denial(&opts, &scope, b, head, &b["head_checkpoint_txid"])?;
    }
    if policy["mode"] == "hardened" {
        ensure(
            trusted
                .iter()
                .all(|(id, n)| n["log_id"].is_null() || discharged.contains(id)),
            PROOF,
        )?
    }
    let m = policy["quorum_m"].as_u64().ok_or(POLICY)? as usize;
    let required = policy["required_claims"].as_array().ok_or(POLICY)?;
    if required.is_empty() {
        ensure(qualified >= m, POLICY)
    } else {
        ensure(
            required.iter().all(|k| {
                k.as_str()
                    .is_some_and(|k| counts.get(k).copied().unwrap_or(0) >= m)
            }),
            POLICY,
        )
    }
}
