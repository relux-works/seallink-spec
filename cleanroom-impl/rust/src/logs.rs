//! Verification of anchored credentials, artifact records, transparency logs and Tier-2 pages.
mod checkpoint;
mod fraud;
mod gatekeeper;
mod headers;
mod tier2;
use crate::{journal, ledger, primitives as crypto, wire, Outcome};
use serde_json::{json, Value};
use std::collections::HashSet;
const FRAME: &str = "CHAIN_FRAME_INVALID";
fn require(ok: bool, code: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(code.into())
    }
}
fn incomplete(reason: &str) -> Outcome {
    Err(crate::unsupported(reason))
}
fn ingress(i: &Value, obj: &Value, typ: &str) -> Result<(), String> {
    wire::verify(
        &crypto::jcs(obj),
        &json!({"expected_type":typ,"enabled_modules":i["enabled_modules"]}),
    )
    .map(drop)
}
fn chain(i: &Value, p: &Value) -> Result<(), String> {
    require(
        p["network"] == i["pinned_network"].as_str().unwrap_or("main")
            && p["genesis"] == i["pinned_genesis"].as_str().unwrap_or(crate::MAIN_GENESIS),
        "CHAIN_MISMATCH",
    )?;
    ledger::observation(i)?;
    if !i["journal"].is_null() {
        journal::continuity(&i["journal"], i)?;
    }
    Ok(())
}
fn confirmed(i: &Value, id: &Value, code: &str) -> Result<u64, String> {
    let c = &i["chain"];
    let tx = &c["txs"][id.as_str().ok_or(code)?];
    let h = tx["confirmed_height"].as_u64().ok_or(code)?;
    let tip = c["tip_height"].as_u64().ok_or(code)?;
    require(
        c["blocks"][tx["block_hash"].as_str().ok_or(code)?] == h && h <= tip,
        code,
    )?;
    require(
        tip - h + 1
            >= i["required_depth"]
                .as_u64()
                .unwrap_or(1)
                .max(i["operator_min_depth"].as_u64().unwrap_or(1)),
        "CHAIN_DEPTH_INSUFFICIENT",
    )?;
    Ok(h)
}
fn anchor(i: &Value, env: &Value, id: &Value, act: &str, code: &str) -> Result<u64, String> {
    let h = confirmed(i, id, code)?;
    let c = &i["chain"];
    let tx = &c["txs"][id.as_str().ok_or(code)?];
    let indexed = tx["outputs"]
        .as_object()
        .map(|m| m.values().collect::<Vec<_>>())
        .or_else(|| {
            tx["outputs"]
                .as_array()
                .map(|a| a.iter().collect::<Vec<_>>())
        })
        .ok_or(code)?;
    require(
        indexed.iter().any(|out| {
            out["value_sat"] == 0
                && out["script_pubkey_hex"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("6a05534c4e4b"))
        }),
        code,
    )?;
    let f = ledger::frame_from_tx(tx).map_err(|_| code)?;
    require(
        f["action"] == act && f["commitment"] == crypto::object_id(env),
        code,
    )?;
    ledger::witness_profile(c, tx)?;
    ledger::funding_heights(c, tx, h, &[])?;
    Ok(h)
}
fn issuer(i: &Value, env: &Value, pin: &Value, role: &str, height: u64) -> Result<(), String> {
    let mut a = i.clone();
    a["envelope"] = env.clone();
    a["issuer_pin"] = pin.clone();
    a["role"] = json!(role);
    a["anchor_height"] = json!(height);
    crate::origin::run("issuer_role", &a).map(drop)
}
fn closure<'a>(i: &'a Value, kind: &str, id: &str) -> Option<&'a str> {
    let seed = &i["journal"];
    seed["initial_entries"]
        .as_array()
        .into_iter()
        .flatten()
        .rev()
        .filter(|e| e["kind"] == "closure")
        .map(|e| &e["body"])
        .find(|b| {
            b["subject"]["subject_kind"] == kind
                && (b["subject"]["subject_id"] == id || b["subject"]["log_id"] == id)
        })
        .or_else(|| seed["closures"].get(format!("{kind}:{id}")))
        .and_then(|b| b["cause"].as_str())
}
fn batch_kind(proof: &Value, env: &Value, cp: &Value, kind: u8) -> Result<(), String> {
    let mut data = vec![kind];
    data.extend_from_slice(&crypto::sha(&crypto::jcs(env)));
    let digest = crypto::tagged("seallink-log-entry/1", &data);
    require(proof["leaf_digest"] == hex::encode(digest), FRAME)?;
    let mut cur = crypto::tagged("seallink-merkle-leaf/1", &digest);
    for step in proof["steps"].as_array().ok_or(FRAME)? {
        let sibling = hex::decode(step["hash"].as_str().ok_or(FRAME)?).map_err(|_| FRAME)?;
        require(sibling.len() == 32, FRAME)?;
        let mut pre = Vec::with_capacity(64);
        match step["side"].as_str() {
            Some("L") => {
                pre.extend(sibling);
                pre.extend(cur);
            }
            Some("R") => {
                pre.extend(cur);
                pre.extend(sibling);
            }
            _ => return Err(FRAME.into()),
        }
        cur = crypto::tagged("seallink-merkle-node/1", &pre);
    }
    require(
        proof["root"] == hex::encode(cur) && proof["root"] == cp["batch_root"],
        FRAME,
    )
}
fn item(runner: &str, i: &Value) -> Outcome {
    let (obj_key, typ, role, pin_key, act) = match runner {
        "notary_act" => (
            if i.get("notary").is_some() {
                "notary"
            } else {
                "notary_act"
            },
            "seallink-notary/1",
            "notary",
            "notary",
            "0x04",
        ),
        "release" => ("release", "seallink-release/1", "release", "issuer", "0x09"),
        _ => (
            "credential",
            "seallink-credential/1",
            "cred",
            "issuer",
            "0x09",
        ),
    };
    let env = &i[obj_key];
    let p = &env["payload"];
    ingress(i, env, typ)?;
    if let Some(kinds) = i["supported_kinds"].as_array() {
        require(kinds.contains(&p["credential_kind"]), "WIRE_TYPE")?;
    }
    if role == "release" || (role == "notary" && p["act_kind"] == "artifact-notarization") {
        let a = if role == "release" {
            &p["artifact_identity"]
        } else {
            &p["details"]["artifact_identity"]
        };
        let id = crypto::tagged(
            "seallink-artifact-id/1",
            &crypto::jcs(&json!({"scheme":a["scheme"],"digest":a["digest"]})),
        );
        require(p["target_sha256"] == hex::encode(id), "WIRE_MEMBER")?;
    }
    if let Some(c) = i.get("contract_obj") {
        ingress(i, c, "seallink-contract/1")?;
        require(
            c["network"] == p["network"] && c["genesis"] == p["genesis"],
            "CHAIN_MISMATCH",
        )?;
    }
    chain(i, p)?;
    let pin = &p[pin_key];
    let h = if p["lifecycle"] == "log_tracked" {
        if closure(i, "log", p["log_id"].as_str().unwrap_or("")) == Some("LOG_COMPROMISED") {
            return Err("LOG_COMPROMISED".into());
        }
        let ctx = &i["log_ctx"];
        let cp = &ctx["checkpoint"]["payload"];
        let head = ctx
            .get("head_checkpoint")
            .map(|v| &v["payload"])
            .unwrap_or(cp);
        for k in ["checkpoint", "checkpoint_txid", "batch_proof", "smt_proof"] {
            require(!ctx[k].is_null(), FRAME)?;
        }
        require(
            cp["log_id"] == p["log_id"]
                && cp["role"] == role
                && cp["issuer"]["name"] == pin["name"]
                && cp["issuer"]["registration"] == pin["registration"],
            FRAME,
        )?;
        require(
            head["role"] == role
                && head["issuer"]["name"] == pin["name"]
                && head["issuer"]["registration"] == pin["registration"],
            FRAME,
        )?;
        if ctx["predecessor_chain"].is_null() && head["predecessor_log_id"].is_null() {
            require(head["log_id"] == cp["log_id"], FRAME)?;
        }
        batch_kind(&ctx["batch_proof"], env, cp, 1)?;
        require(
            env["signatures"]["policy"] == pin["role_policy"]
                && crypto::check_set(&env["signatures"], &crypto::signing_digest(p), i),
            "WIRE_SIGNATURE",
        )?;
        let nonhead = ctx.get("head_checkpoint").is_some();
        let head_id = if nonhead {
            ctx.get("head_checkpoint_txid").ok_or(FRAME)?
        } else {
            &ctx["checkpoint_txid"]
        };
        for (cp_env, ref_id, is_head) in [
            (
                ctx.get("head_checkpoint").unwrap_or(&ctx["checkpoint"]),
                head_id,
                true,
            ),
            (&ctx["checkpoint"], &ctx["checkpoint_txid"], false),
        ] {
            if !is_head && !nonhead {
                continue;
            }
            let mut arg = i.clone();
            for field in [
                "predecessor_chain",
                "trusted_epoch_anchor",
                "genesis_seal",
                "predecessor_terminal_checkpoint",
            ] {
                if let Some(v) = ctx.get(field) {
                    arg[field] = v.clone();
                }
            }
            arg["checkpoint"] = cp_env.clone();
            arg["checkpoint_txid"] = ref_id.clone();
            arg["is_head"] = json!(is_head);
            checkpoint::verify(&arg)?;
        }
        let h = confirmed(i, &ctx["checkpoint_txid"], FRAME)?;
        if nonhead {
            let hs = head["seq"].as_u64().ok_or(FRAME)?;
            let ss = cp["seq"].as_u64().ok_or(FRAME)?;
            if head["log_id"] == cp["log_id"] {
                require(
                    hs >= ss
                        && (hs != ss
                            || crypto::object_id(&ctx["checkpoint"])
                                == crypto::object_id(&ctx["head_checkpoint"])),
                    FRAME,
                )?;
            }
            return incomplete("tracked historical-issue ancestry inclusion");
        }
        let prefix = match role {
            "notary" => "act",
            "release" => "rel",
            _ => "cred",
        };
        let key = format!("{prefix}:{}|*", crypto::object_id(p));
        let state = fraud::smt(&ctx["smt_proof"], &key, &head["denials_root"])?;
        if i["heartbeat_max_blocks"].is_u64() {
            if head["terminal"] != true || !head["handover_next_policy"].is_null() {
                return incomplete("heartbeat exemption on log-seal freeze");
            }
        }
        if state.is_some() {
            return incomplete("verify state record at its historical inclusion height");
        }
        h
    } else {
        anchor(i, env, &i["anchor_txid"], act, "CRED_ANCHOR_MISSING")?
    };
    let tip = i["chain"]["tip_height"]
        .as_u64()
        .ok_or("CHAIN_OBSERVATION_VOID")?;
    let verify_h = if p["lifecycle"] == "revocable" {
        tip
    } else {
        h
    };
    if role == "cred" {
        match p["subject"]["mode"].as_str() {
            Some("origin") => {
                let b = &i["origin_bundle"];
                require(
                    !b.is_null()
                        && crypto::object_id(&b["origin"]["payload"]) == p["subject"]["origin_id"],
                    "ORIGIN_UNVERIFIED",
                )?;
                let mut a = i.clone();
                a["at_height"] = json!(verify_h);
                a["historical_existence_only"] = json!(p["lifecycle"] != "revocable");
                crate::origin::run("origin_status", &a)?;
            }
            Some("name") => {
                let s = &p["subject"]["name_pin"];
                let mut a = i.clone();
                a["name"] = s["name"].clone();
                a["expected_registration"] = s["registration"].clone();
                a["expected_owner_policy"] = s["owner_policy"].clone();
                a["at_height"] = json!(verify_h);
                crate::origin::resolve(&a)?;
            }
            Some("key") => {}
            _ => return Err("WIRE_MEMBER".into()),
        }
    }
    let mut role_input = i.clone();
    if role == "cred" {
        role_input["origin_bundle"] = i["issuer_origin_bundle"].clone();
    }
    issuer(&role_input, env, pin, role, verify_h)?;
    if p["lifecycle"] == "revocable" && h != verify_h {
        // The role is live, but compromise cutoff is applied to the object's anchor.
        return incomplete("revocable item dual-time role authorization and compromise cutoff");
    }
    if role == "cred" {
        require(
            p["not_before_height"].as_u64().unwrap_or(0) <= tip
                && p["not_after_height"].as_u64().is_none_or(|n| tip < n)
                && p["not_after_unix"]
                    .as_u64()
                    .is_none_or(|n| i["chain"]["now"].as_u64().is_some_and(|now| now < n)),
            "CRED_WINDOW_CLOSED",
        )?;
    }
    if let Some(code) = closure(i, "credential", &crypto::object_id(p)) {
        return Err(code.to_owned());
    }
    if p["lifecycle"] == "revocable" {
        return incomplete("authenticated withdrawal spend and durable cause");
    }
    if role == "notary" {
        require(
            i.get("expected_notary_name")
                .is_none_or(|v| v == &pin["name"]),
            "NOTARY_REQUIRED",
        )?;
        if let Some(pins) = i["allowed_notaries"].as_array() {
            require(
                pins.iter().any(|n| {
                    ["name", "registration", "owner_policy"]
                        .iter()
                        .all(|k| n[k] == pin[k])
                }),
                "NOTARY_REQUIRED",
            )?;
        }
        if let Some(child) = i.get("expected_child_binding") {
            require(
                p["act_kind"] == "child-within-parent"
                    && ["parent_grant_id", "child_grant_id", "ordinal"]
                        .iter()
                        .all(|k| p["details"][k] == child[k]),
                "NOTARY_REQUIRED",
            )?;
        }
        if p["act_kind"] == "contract-ruling" {
            if let Some(c) = i.get("contract_obj") {
                ingress(i, c, "seallink-contract/1")?;
                require(
                    crypto::object_id(c) == p["details"]["contract_id"],
                    "CONTRACT_ID_MISMATCH",
                )?;
                let len = c["clause_commitments"].as_array().map_or(0, Vec::len) as u64;
                require(
                    p["details"]["disclosed_clause_indices"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .all(|n| n.as_u64().is_some_and(|j| j < len)),
                    "CONTRACT_TERMS_MISMATCH",
                )?;
            }
        }
    }
    Ok("ADMIT")
}
fn ticket(i: &Value) -> Outcome {
    if !i["journal"].is_null() {
        journal::continuity(&i["journal"], i)?;
    }
    ledger::observation(i)?;
    let policy = &i["policy"];
    wire::schema(
        "schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy",
        policy,
    )?;
    if let Some(exp) = policy["bootstrap_expires_at"].as_u64() {
        require(
            i["chain"]["now"].as_u64().is_some_and(|now| now < exp),
            "ARTIFACT_POLICY_DENIED",
        )?;
    }
    let mut seen = HashSet::new();
    for n in policy["trusted_notaries"].as_array().into_iter().flatten() {
        let p = &n["notary_pin"];
        require(
            seen.insert(crypto::jcs(&json!([p["name"], p["registration"]]))),
            "ARTIFACT_POLICY_DENIED",
        )?;
    }
    ingress(i, &i["ticket"], "seallink-ticket/1")?;
    gatekeeper::verify(i)
}
pub fn run(runner: &str, i: &Value) -> Outcome {
    if matches!(runner, "tier2_name_history" | "artifact_ticket")
        && !i["enabled_modules"]
            .as_array()
            .is_some_and(|list| list.iter().any(|m| m == "artifact-notarization"))
    {
        return Err("ACTION_UNSUPPORTED".into());
    }
    match runner {
        "tier2_name_history" => {
            ingress(i, &i["page"], "seallink-tier2-name-history/1")?;
            tier2::run(i)
        }
        "artifact_ticket" => ticket(i),
        "credential" | "notary_act" | "release" => item(runner, i),
        "log_checkpoint" => checkpoint::verify(i),
        "log_fraud" => fraud::verify(i),
        _ => incomplete(runner),
    }
}
