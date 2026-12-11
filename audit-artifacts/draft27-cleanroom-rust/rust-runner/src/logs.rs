//! Verification of anchored credentials, artifact records, transparency logs and Tier-2 pages.
pub(crate) mod checkpoint;
mod fraud;
mod gatekeeper;
mod headers;
mod history;
pub(crate) use headers::verify_aux_fixture;
mod tier2;
use crate::{journal, ledger, primitives as crypto, wire, Outcome};
use serde_json::{json, Value};
use std::collections::HashSet;
pub use tier2::{verify_tier2_name_history_page, Tier2HistoricalQuery};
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
fn network_binding(i: &Value, p: &Value) -> Result<(), String> {
    require(
        p["network"] == i["pinned_network"].as_str().unwrap_or("main")
            && p["genesis"] == i["pinned_genesis"].as_str().unwrap_or(crate::MAIN_GENESIS),
        "CHAIN_MISMATCH",
    )
}
fn chain(i: &Value, p: &Value) -> Result<(), String> {
    network_binding(i, p)?;
    ledger::observation(i)?;
    if !i["journal"].is_null() {
        journal::continuity(&i["journal"], i)?;
    }
    Ok(())
}
fn active_height(i: &Value, id: &Value, code: &str) -> Result<u64, String> {
    let c = &i["chain"];
    let tx = &c["txs"][id.as_str().ok_or(code)?];
    let h = tx["confirmed_height"].as_u64().ok_or(code)?;
    let tip = c["tip_height"].as_u64().ok_or(code)?;
    require(
        c["blocks"][tx["block_hash"].as_str().ok_or(code)?] == h && h <= tip,
        code,
    )?;
    Ok(h)
}
fn check_depth(i: &Value, h: u64) -> Result<(), String> {
    let tip = i["chain"]["tip_height"].as_u64().ok_or(FRAME)?;
    require(
        tip - h + 1
            >= i["required_depth"]
                .as_u64()
                .unwrap_or(1)
                .max(i["operator_min_depth"].as_u64().unwrap_or(1)),
        "CHAIN_DEPTH_INSUFFICIENT",
    )
}
fn confirmed(i: &Value, id: &Value, code: &str) -> Result<u64, String> {
    let h = active_height(i, id, code)?;
    check_depth(i, h)?;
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
    batch_kind_hash(proof, &crypto::sha(&crypto::jcs(env)), cp, kind)
}
fn batch_kind_hash(proof: &Value, hash: &[u8; 32], cp: &Value, kind: u8) -> Result<(), String> {
    let count = cp["batch_count"].as_u64().ok_or(FRAME)?;
    let steps = proof["steps"].as_array().ok_or(FRAME)?;
    require((1..=65536).contains(&count) && steps.len() <= 16, FRAME)?;
    let mut subtree = count;
    for step in steps.iter().rev() {
        require(subtree > 1, FRAME)?;
        let left = subtree.next_power_of_two() / 2;
        subtree = match step["side"].as_str() {
            Some("L") => subtree - left,
            Some("R") => left,
            _ => return Err(FRAME.into()),
        };
    }
    require(subtree == 1, FRAME)?;
    let mut data = vec![kind];
    data.extend_from_slice(hash);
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
// The SMT authenticates the current bytes; this independently binds the record to
// its introduction checkpoint, which fixes the historical signature policy.
fn record_height(
    i: &Value,
    head: &Value,
    head_txid: &Value,
    rec: &Value,
    inc: &Value,
    ctx: &Value,
    evidence: &checkpoint::ProofEvidence,
    budget: &mut u64,
) -> Result<u64, String> {
    let hp = &head["payload"];
    let p = &rec["payload"];
    let hh = confirmed(i, head_txid, FRAME)?;
    if inc.is_null() {
        require(
            evidence.lineage.iter().any(|lid| p["log_id"] == *lid),
            FRAME,
        )?;
        return Ok(hh);
    }
    let cp = &inc["checkpoint"];
    let q = &cp["payload"];
    let tid = &inc["checkpoint_txid"];
    require(
        q["log_id"] == p["log_id"]
            && q["role"] == hp["role"]
            && q["issuer"]["name"] == hp["issuer"]["name"]
            && q["issuer"]["registration"] == hp["issuer"]["registration"],
        FRAME,
    )?;
    let hh_intro = confirmed(i, tid, FRAME)?;
    require(hh_intro <= hh, FRAME)?;
    let kind = match p["type"].as_str() {
        Some("seallink-log-revocation/1") => 2,
        Some("seallink-log-reinstatement/1") => 3,
        _ => return Err(FRAME.into()),
    };
    batch_kind(&inc["batch_proof"], rec, q, kind)?;
    verify_ancestor(
        i,
        head,
        head_txid,
        cp,
        tid,
        &inc["checkpoints_proof"],
        inc.get("predecessor_terminal_denials_root"),
        ctx,
        evidence,
        budget,
    )?;
    Ok(hh_intro)
}
fn verify_ancestor(
    i: &Value,
    head: &Value,
    ht: &Value,
    cp: &Value,
    t: &Value,
    proof: &Value,
    opening: Option<&Value>,
    ctx: &Value,
    evidence: &checkpoint::ProofEvidence,
    budget: &mut u64,
) -> Result<(), String> {
    let h = &head["payload"];
    let q = &cp["payload"];
    let hh = confirmed(i, ht, FRAME)?;
    let hi = confirmed(i, t, FRAME)?;
    require(
        hi <= hh
            && q["role"] == h["role"]
            && q["network"] == h["network"]
            && q["genesis"] == h["genesis"]
            && q["issuer"]["name"] == h["issuer"]["name"]
            && q["issuer"]["registration"] == h["issuer"]["registration"]
            && evidence.lineage.iter().any(|lid| q["log_id"] == *lid),
        FRAME,
    )?;
    let tea = &i["trusted_epoch_anchor"];
    let item_seq = q["seq"].as_u64().ok_or(FRAME)?;
    if !tea.is_null() && tea["log_id"] == q["log_id"] && tea["seq"] == item_seq {
        require(
            tea["checkpoint_txid"] == *t && tea["checkpoint_state_id"] == checkpoint::sid(q),
            FRAME,
        )?;
    }
    let earlier_epoch = pre_anchor_epoch(tea, &q["log_id"]);
    let needs_opening = earlier_epoch && q.get("predecessor_log_id").is_some() && item_seq >= 2;
    require(needs_opening == opening.is_some(), FRAME)?;
    if earlier_epoch {
        history::bind(i, ctx, evidence, cp, t, proof, opening, budget)?;
    } else if !tea.is_null()
        && tea["log_id"] == q["log_id"]
        && tea["seq"].as_u64().is_some_and(|n| item_seq <= n)
    {
        let at = active_height(i, &tea["checkpoint_txid"], FRAME)?;
        require(hi <= at && at <= hh, FRAME)?;
        let inherited = q
            .get("predecessor_log_id")
            .and_then(|_| tea.get("predecessor_terminal_denials_root"));
        checkpoint::verify_historical_spine(i, cp, t, inherited, budget, &[])?;
    }
    let mut lid = &h["log_id"];
    let mut seq = h["seq"].as_u64().ok_or(FRAME)?;
    let mut txid = ht.clone();
    let mut state = json!(checkpoint::sid(h));
    let mut root = h["checkpoints_root"].clone();
    let mut next = &h["predecessor_log_id"];
    let mut visited = HashSet::new();
    while !earlier_epoch && lid != &q["log_id"] {
        let n = next.as_str().ok_or(FRAME)?;
        require(visited.insert(n), FRAME)?;
        if let Some(hop) = ctx["predecessor_chain"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|hop| hop["checkpoint"]["payload"]["log_id"] == n)
        {
            let p = &hop["checkpoint"]["payload"];
            txid = hop["checkpoint_txid"].clone();
            state = json!(checkpoint::sid(p));
            seq = p["seq"].as_u64().ok_or(FRAME)?;
            root = p["checkpoints_root"].clone();
            lid = &p["log_id"];
            next = &p["predecessor_log_id"];
        } else {
            let tea = &i["trusted_epoch_anchor"];
            let b = i["journal"]["initial_entries"]
                .as_array()
                .into_iter()
                .flatten()
                .rev()
                .filter(|e| e["kind"] == "log-head")
                .map(|e| &e["body"])
                .find(|b| b["log_id"] == n)
                .or_else(|| i["journal"]["log_heads"].get(n))
                .or_else(|| (tea["log_id"] == n).then_some(tea))
                .ok_or(FRAME)?;
            require(
                b["terminal"] == true
                    && b["issuer_registration"] == q["issuer"]["registration"]
                    && b["issuer_name"] == q["issuer"]["name"],
                FRAME,
            )?;
            txid = b["checkpoint_txid"].clone();
            state = b["checkpoint_state_id"].clone();
            seq = b
                .get("max_seq")
                .unwrap_or(&b["seq"])
                .as_u64()
                .ok_or(FRAME)?;
            root = b["checkpoints_root"].clone();
            lid = &b["log_id"];
            next = &b["predecessor_log_id"];
        }
    }
    if !earlier_epoch {
        if t == &txid {
            require(state == checkpoint::sid(q) && q["seq"] == seq, FRAME)?;
        } else {
            checkpoint::inclusion(
                proof,
                item_seq,
                &checkpoint::sid(q),
                seq.checked_sub(1).ok_or(FRAME)?,
                &root,
            )?;
        }
    }
    ingress(i, cp, "seallink-log-checkpoint/1")?;
    checkpoint::verify_layout(&i["chain"], cp, t)?;
    let tx = &i["chain"]["txs"][t.as_str().ok_or(FRAME)?];
    ledger::witness_profile(&i["chain"], tx)?;

    checkpoint::lookup_scoped_freeze(i, cp, hi, evidence)?;
    Ok(())
}
fn pre_anchor_epoch(tea: &Value, lid: &Value) -> bool {
    !tea.is_null()
        && tea["log_id"] != *lid
        && (tea["root_log_id"] == *lid
            || tea["predecessor_log_id"] == *lid
            || tea["ancestor_log_ids"]
                .as_array()
                .is_some_and(|ids| ids.contains(lid)))
}
fn item(runner: &str, i: &Value) -> Outcome {
    let mut j = if i["journal"].is_null() {
        None
    } else {
        Some(journal::Journal::from_seed(&i["journal"], i)?)
    };
    item_journal(runner, i, &mut j, &mut walk_budget(i))
}
fn walk_budget(i: &Value) -> u64 {
    i["max_total_0x14_steps"]
        .as_u64()
        .unwrap_or(16384)
        .min(16384)
}
// A failed request can persist authenticated closures, while intermediate heads stay private.
fn finish_journal<T>(
    journal: &mut Option<journal::Journal>,
    staged: Option<journal::Journal>,
    result: &Result<T, String>,
) -> Result<(), String> {
    if result.is_ok() {
        *journal = staged;
    } else if result.as_ref().is_err_and(|e| {
        matches!(
            e.as_str(),
            "CRED_ISSUER_CLOSED" | "LOG_COMPROMISED" | "CRED_REVOKED_FOR_CAUSE" | "SEAL_SPENT"
        )
    }) {
        if let (Some(j), Some(staged)) = (journal, staged) {
            let before = j.pos;
            for entry in staged.domain_seed()["initial_entries"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if entry["kind"] == "closure"
                    && entry["pos"].as_u64().is_some_and(|pos| pos > before)
                {
                    j.record_closure(&entry["body"])?;
                }
            }
        }
    }
    Ok(())
}
fn item_journal(
    runner: &str,
    i: &Value,
    journal: &mut Option<journal::Journal>,
    budget: &mut u64,
) -> Outcome {
    admitted_item_head(runner, i, journal, budget).map(|_| "ADMIT")
}
fn admitted_item_head(
    runner: &str,
    i: &Value,
    journal: &mut Option<journal::Journal>,
    budget: &mut u64,
) -> Result<Option<checkpoint::ProofEvidence>, String> {
    let mut staged = journal.clone();
    let result = item_inner(runner, i, &mut staged, budget);
    finish_journal(journal, staged, &result)?;
    result
}
fn item_inner(
    runner: &str,
    i: &Value,
    journal: &mut Option<journal::Journal>,
    budget: &mut u64,
) -> Result<Option<checkpoint::ProofEvidence>, String> {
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
    let mut admitted_head = None;
    let h = if p["lifecycle"] == "log_tracked" {
        if closure(i, "log", p["log_id"].as_str().unwrap_or("")) == Some("LOG_COMPROMISED") {
            return Err("LOG_COMPROMISED".into());
        }
        let ctx = &i["log_ctx"];
        require(ctx.get("trusted_epoch_anchor").is_none(), FRAME)?;
        let cp = &ctx["checkpoint"]["payload"];
        let head = ctx
            .get("head_checkpoint")
            .map(|v| &v["payload"])
            .unwrap_or(cp);
        for k in ["checkpoint", "checkpoint_txid", "batch_proof", "smt_proof"] {
            require(!ctx[k].is_null(), FRAME)?;
        }
        require(
            cp["genesis"] == p["genesis"]
                && cp["network"] == p["network"]
                && head["genesis"] == p["genesis"]
                && head["network"] == p["network"],
            "CHAIN_MISMATCH",
        )?;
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
        let head_env = ctx.get("head_checkpoint").unwrap_or(&ctx["checkpoint"]);
        if !nonhead {
            require(
                ctx.get("predecessor_terminal_denials_root").is_none(),
                FRAME,
            )?;
        }
        let mut arg = i.clone();
        for field in [
            "predecessor_chain",
            "head_inclusion_proof",
            "head_consistency_proof",
            "reorg_prev_consistency_proof",
            "reorg_prev_checkpoint",
            "reorg_prev_checkpoint_txid",
            "reorg_prev_checkpoints_proof",
            "genesis_seal",
            "predecessor_terminal_checkpoint",
        ] {
            if let Some(v) = ctx.get(field) {
                arg[field] = v.clone();
            }
        }
        arg["checkpoint"] = head_env.clone();
        arg["checkpoint_txid"] = head_id.clone();
        arg["is_head"] = json!(true);
        history::prepare_head(&mut arg, ctx)?;
        let evidence = checkpoint::verify_journal_evidence(&arg, budget, journal)?;
        let h = confirmed(i, &ctx["checkpoint_txid"], FRAME)?;
        if nonhead {
            let tea = &i["trusted_epoch_anchor"];
            let historical = tea["log_id"] == cp["log_id"]
                && tea["seq"]
                    .as_u64()
                    .is_some_and(|s| cp["seq"].as_u64().is_some_and(|n| n <= s))
                || pre_anchor_epoch(tea, &cp["log_id"]);
            if !historical {
                // The presenter supplied catch-up evidence for the head, not the item.
                arg.as_object_mut().unwrap().retain(|key, _| {
                    !key.starts_with("reorg_prev_")
                        && !matches!(
                            key.as_str(),
                            "head_inclusion_proof" | "head_consistency_proof"
                        )
                });
                arg["checkpoint"] = ctx["checkpoint"].clone();
                arg["checkpoint_txid"] = ctx["checkpoint_txid"].clone();
                arg["is_head"] = json!(false);
                if head["log_id"] != cp["log_id"] {
                    if let Some(hops) = ctx["predecessor_chain"].as_array() {
                        if let Some(pos) = hops
                            .iter()
                            .position(|hop| hop["checkpoint"]["payload"]["log_id"] == cp["log_id"])
                        {
                            arg["predecessor_chain"] = json!(&hops[pos + 1..]);
                        }
                    }
                }
                checkpoint::verify_proof(&arg, budget)?;
            }
            verify_ancestor(
                i,
                head_env,
                head_id,
                &ctx["checkpoint"],
                &ctx["checkpoint_txid"],
                &ctx["checkpoints_proof"],
                ctx.get("predecessor_terminal_denials_root"),
                ctx,
                &evidence,
                budget,
            )?;
        }
        let prefix = match role {
            "notary" => "act",
            "release" => "rel",
            _ => "cred",
        };
        let key = format!("{prefix}:{}|*", crypto::object_id(p));
        let state = fraud::smt(&ctx["smt_proof"], &key, &head["denials_root"])?;
        if let Some(max) = i["heartbeat_max_blocks"].as_u64() {
            if (head["terminal"] != true || !head["handover_next_policy"].is_null())
                && i["chain"]["tip_height"]
                    .as_u64()
                    .ok_or(FRAME)?
                    .saturating_sub(confirmed(i, head_id, FRAME)?)
                    > max
            {
                let head_env = ctx.get("head_checkpoint").unwrap_or(&ctx["checkpoint"]);
                require(
                    checkpoint::lookup_scoped_freeze(
                        i,
                        head_env,
                        confirmed(i, head_id, FRAME)?,
                        &evidence,
                    )?
                    .is_some(),
                    "CRED_WINDOW_CLOSED",
                )?;
            }
        }
        if let Some(hash) = state {
            let rec = &ctx["state_record"];
            let r = &rec["payload"];
            require(
                crypto::sha(&crypto::jcs(rec)) == hash
                    && r["role"] == role
                    && r["denial_key"] == key
                    && r["issuer"]["name"] == pin["name"]
                    && r["issuer"]["registration"] == pin["registration"]
                    && r["genesis"] == head["genesis"]
                    && r["network"] == head["network"],
                FRAME,
            )?;
            let typ = r["type"].as_str().ok_or(FRAME)?;
            require(
                matches!(
                    typ,
                    "seallink-log-revocation/1" | "seallink-log-reinstatement/1"
                ),
                FRAME,
            )?;
            ingress(i, rec, typ)?;
            let ih = record_height(
                i,
                ctx.get("head_checkpoint").unwrap_or(&ctx["checkpoint"]),
                head_id,
                rec,
                &ctx["state_record_inclusion"],
                ctx,
                &evidence,
                budget,
            )?;
            issuer(i, rec, &r["issuer"], role, ih)?;
            require(
                typ == "seallink-log-reinstatement/1" && i["allow_reinstatement"] != false,
                "LOG_ENTRY_REVOKED",
            )?;
        }
        admitted_head = Some(evidence);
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
                let mut a = crate::origin::scope_bundle(i, &s["name"], &s["registration"]);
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
    let mut role_input = crate::origin::scope_bundle(i, &pin["name"], &pin["registration"]);
    if let Some(bundle) = i.get("issuer_origin_bundle") {
        role_input["origin_bundle"] = bundle.clone();
    }
    let issuer_status = crate::origin::issuer_at(
        &role_input,
        env,
        pin,
        role,
        verify_h,
        i["require_custody_chain"] != false,
        h,
    );
    if issuer_status
        .as_ref()
        .is_err_and(|e| e == "CRED_ISSUER_CLOSED")
    {
        if let Some(j) = journal.as_mut() {
            role_input["name"] = pin["name"].clone();
            role_input["expected_registration"] = pin["registration"].clone();
            role_input["expected_owner_policy"] = pin["owner_policy"].clone();
            role_input["at_height"] = json!(verify_h);
            let breaks = crate::origin::checkpoint_breaks(&role_input, env, role, pin)?;
            if let Some(cut) = crate::origin::compromise_cutoff(&role_input, pin, role, &breaks)?
                .filter(|&cut| h >= cut)
            {
                let subject = json!({"subject_kind":"role","name":pin["name"],"registration":pin["registration"],
                    "role":role,"policy_sha256":crypto::object_id(&pin["role_policy"]),"cutoff_height":cut});
                j.record_closure(&json!({"subject":subject,"cause":"CRED_ISSUER_CLOSED",
                    "observed_at":i["chain"]["now"],"observed_height":tip}))?;
            }
        }
    }
    issuer_status?;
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
        verify_revocable(i, p, role, journal)?;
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
    Ok(admitted_head)
}
fn verify_revocable(
    i: &Value,
    p: &Value,
    role: &str,
    journal: &mut Option<journal::Journal>,
) -> Result<(), String> {
    let c = &i["chain"];
    let seal = &p[if role == "notary" {
        "notary_seal"
    } else {
        "revocation_seal"
    }];
    let mut args = i.clone();
    args["seal"] = seal.clone();
    match ledger::run("seal", &args) {
        Ok(_) => return Ok(()),
        Err(e) if e == "SEAL_SPENT" => {}
        Err(e) if e == "SEAL_UNAVAILABLE" => {
            // An indexed spender with no valid inputs cannot pass Profile W.
            let st = seal["txid"]
                .as_str()
                .and_then(|id| ledger::output(&c["txs"][id], seal["vout"].as_u64()?))
                .and_then(|out| out["spent_by_txid"].as_str())
                .and_then(|id| c["txs"].get(id));
            if let Some(t) = st {
                ledger::witness_profile(c, t)?;
            }
            return Err(e);
        }
        Err(e) if e == "CHAIN_SCRIPT_UNSUPPORTED" => return Err("SEAL_UNAVAILABLE".into()),
        Err(e) => return Err(e),
    }
    let spender = c["txs"].as_object().into_iter().flatten().find(|(_, tx)| {
        tx["inputs"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|k| k["prev_txid"] == seal["txid"] && k["prev_vout"] == seal["vout"])
            && (tx["confirmed_height"].is_u64() || tx["in_mempool"] == true)
    });
    let (id, tx) = spender.ok_or("SEAL_SPENT")?;
    let act = if role == "notary" { "0x05" } else { "0x0a" };
    let f = ledger::frame_from_tx(tx).map_err(|_| "SEAL_SPENT")?;
    if f["action"] != act {
        return Err("SEAL_SPENT".into());
    }
    confirmed(i, &json!(id), "SEAL_SPENT")?;
    ledger::witness_profile(c, tx)?;
    if let Some(doc) = i.get("withdrawal_doc") {
        wire::schema(
            "schemas/credential.schema.json#/$defs/CredentialWithdrawal",
            doc,
        )
        .map_err(|_| FRAME)?;
        require(
            doc["credential_id"] == crypto::object_id(p)
                && doc["genesis"] == p["genesis"]
                && hex::encode(crypto::signing_digest(doc)) == f["commitment"],
            FRAME,
        )?;
    }
    if let Some(j) = journal.as_mut() {
        j.record_closure(&json!({"subject":{"subject_kind":"credential","subject_id":crypto::object_id(p)},"cause":"CRED_REVOKED_FOR_CAUSE","observed_at":c["now"],"observed_height":c["tip_height"],"spend_txid":id}))?;
    }
    Err("CRED_REVOKED_FOR_CAUSE".into())
}
fn ticket(i: &Value, journal: &mut Option<journal::Journal>, budget: &mut u64) -> Outcome {
    let mut scoped = i.clone();
    scoped["risk_class"] = json!(if i["policy"]["mode"] == "hardened" {
        1
    } else {
        2
    });
    let i = &scoped;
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
    let has_dot_segment = |path: &str| path.split('/').any(|part| matches!(part, "." | ".."));
    if let Some(floor) = policy["release_floor"].as_object() {
        require(
            !floor.keys().any(|path| has_dot_segment(path)),
            "ARTIFACT_POLICY_DENIED",
        )?;
    }
    let mut prefixes = HashSet::new();
    for trust in policy["trusted_release_issuers"]
        .as_array()
        .into_iter()
        .flatten()
    {
        for prefix in trust["allowed_product_prefixes"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let path = prefix.as_str().ok_or("ARTIFACT_POLICY_DENIED")?;
            require(
                !has_dot_segment(path)
                    && prefixes.insert((crypto::jcs(&trust["issuer_pin"]), path)),
                "ARTIFACT_POLICY_DENIED",
            )?;
        }
    }
    ingress(i, &i["ticket"], "seallink-ticket/1")?;
    let mut staged = journal.clone();
    let result = gatekeeper::verify(i, &mut staged, budget);
    if result.is_ok() {
        *journal = staged;
    }
    result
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
        "artifact_ticket" => {
            let mut journal = if i["journal"].is_null() {
                None
            } else {
                Some(journal::Journal::from_seed(&i["journal"], i)?)
            };
            ticket(i, &mut journal, &mut walk_budget(i))
        }
        "credential" | "notary_act" | "release" => item(runner, i),
        "log_checkpoint" => checkpoint::verify(i),
        "log_fraud" => fraud::verify(i),
        _ => incomplete(runner),
    }
}

pub(crate) fn run_in_journal(runner: &str, i: &Value, journal: &mut journal::Journal) -> Outcome {
    let mut args = i.clone();
    args["journal"] = journal.domain_seed();
    let mut state = Some(journal.clone());
    let mut budget = i["max_total_0x14_steps"]
        .as_u64()
        .unwrap_or(16384)
        .min(16384);
    let status = match runner {
        "credential" | "notary_act" | "release" => {
            item_journal(runner, &args, &mut state, &mut budget)
        }
        "artifact_ticket" => ticket(&args, &mut state, &mut budget),
        "log_checkpoint" => checkpoint::verify_journal(&args, &mut budget, &mut state),
        _ => return incomplete(runner),
    };
    if let Some(state) = state {
        *journal = state;
    }
    status
}

#[cfg(test)]
mod batch_proof_tests {
    use super::*;

    #[test]
    fn promoted_last_leaf_uses_the_committed_tree_shape() {
        // Five leaves promote leaf 4 twice. Its proof contains only the left
        // sibling of the root. The same path is truncated in a six-leaf tree.
        let content = [17u8; 32];
        let mut entry = vec![1];
        entry.extend_from_slice(&content);
        let digest = crypto::tagged("seallink-log-entry/1", &entry);
        let leaf = crypto::tagged("seallink-merkle-leaf/1", &digest);
        let sibling = [42u8; 32];
        let mut root_bytes = sibling.to_vec();
        root_bytes.extend_from_slice(&leaf);
        let root = hex::encode(crypto::tagged("seallink-merkle-node/1", &root_bytes));
        let proof = json!({"root":root,"leaf_digest":hex::encode(digest),
            "steps":[{"side":"L","hash":hex::encode(sibling)}]});
        let mut cp = json!({"batch_count":5,"batch_root":root});
        assert!(batch_kind_hash(&proof, &content, &cp, 1).is_ok());
        cp["batch_count"] = json!(6);
        assert_eq!(batch_kind_hash(&proof, &content, &cp, 1), Err(FRAME.into()));
    }
}
