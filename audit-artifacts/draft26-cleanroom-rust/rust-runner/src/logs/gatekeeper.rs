//! PROFILE-artifact §2. Read-only proof evaluation precedes any authorization.
use super::*;
use std::collections::BTreeMap;
type Check = Result<(), String>;
const DENY: &str = "ARTIFACT_POLICY_DENIED";
const PROOF: &str = "TICKET_PROOF_INVALID";
fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn pin(a: &Value, b: &Value) -> bool {
    a["name"] == b["name"] && a["registration"] == b["registration"]
}
fn mapped(e: String) -> String {
    match e.as_str() {
        "LOG_ENTRY_REVOKED" | "CRED_REVOKED_FOR_CAUSE" | "SEAL_SPENT" | "CRED_WINDOW_CLOSED" => {
            DENY.into()
        }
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
        _ if e.starts_with("UNIMPLEMENTED") => e,
        _ => PROOF.into(),
    }
}
fn artifact(a: &Value) -> String {
    hex::encode(crypto::tagged(
        "seallink-artifact-id/1",
        &crypto::jcs(&json!({"digest":a["digest"],"scheme":a["scheme"]})),
    ))
}
fn copy_fields(dest: &mut Value, src: &Value, fields: &[&str]) {
    for key in fields {
        if let Some(v) = src.get(*key) {
            dest[*key] = v.clone();
        }
    }
}
fn release_context(t: &Value) -> Value {
    let mut ctx = json!({});
    for (key, val) in t.as_object().into_iter().flatten() {
        if let Some(name) = key.strip_prefix("release_") {
            ctx[name] = val.clone();
        }
    }
    ctx
}
struct VerifiedHead {
    cfg: Value,
    evidence: checkpoint::ProofEvidence,
}

fn verified_head(
    i: &Value,
    trust: &Value,
    ctx: &Value,
    role: &str,
    journal: &mut Option<journal::Journal>,
    budget: &mut u64,
) -> Result<VerifiedHead, String> {
    let env = ctx
        .get("head_checkpoint")
        .or_else(|| ctx.get("checkpoint"))
        .ok_or(PROOF)?;
    let id = ctx
        .get("head_checkpoint_txid")
        .or_else(|| ctx.get("checkpoint_txid"))
        .ok_or(PROOF)?;
    let h = &env["payload"];
    let signer = if role == "notary" {
        &trust["notary_pin"]
    } else {
        &trust["issuer_pin"]
    };
    require(h["role"] == role && pin(&h["issuer"], signer), PROOF)?;
    let mut cfg = i.clone();
    cfg["checkpoint"] = env.clone();
    cfg["checkpoint_txid"] = id.clone();
    cfg["is_head"] = json!(true);
    cfg["expected_log_id"] = trust["log_id"].clone();
    copy_fields(&mut cfg, trust, &["trusted_epoch_anchor"]);
    copy_fields(
        &mut cfg,
        ctx,
        &[
            "predecessor_chain",
            "head_inclusion_proof",
            "head_consistency_proof",
            "reorg_prev_consistency_proof",
            "reorg_prev_checkpoint",
            "reorg_prev_checkpoint_txid",
            "reorg_prev_checkpoints_proof",
        ],
    );
    if let Some(j) = journal.as_ref() {
        cfg["journal"] = j.domain_seed();
    }
    history::prepare_head(&mut cfg, ctx).map_err(mapped)?;
    let evidence = checkpoint::verify_journal_evidence(&cfg, budget, journal).map_err(mapped)?;
    let height = confirmed(i, id, PROOF)?;
    if let Some(limit) = trust["heartbeat_max_blocks"].as_u64() {
        let tip = i["chain"]["tip_height"].as_u64().ok_or(PROOF)?;
        if tip - height > limit && (h["terminal"] != true || !h["handover_next_policy"].is_null()) {
            require(
                checkpoint::lookup_scoped_freeze(&cfg, env, height, &evidence)
                    .map_err(mapped)?
                    .is_some(),
                DENY,
            )?;
        }
    }
    Ok(VerifiedHead { cfg, evidence })
}

fn state_of_head(
    head: &VerifiedHead,
    ctx: &Value,
    proof_name: &str,
    record_name: &str,
    key: &str,
    role: &str,
    budget: &mut u64,
) -> Result<Option<(u64, bool)>, String> {
    let cfg = &head.cfg;
    let evidence = &head.evidence;
    let env = &cfg["checkpoint"];
    let h = &env["payload"];
    let id = &cfg["checkpoint_txid"];
    let included = fraud::smt(&ctx[proof_name], key, &h["denials_root"]).map_err(mapped)?;
    let Some(hash) = included else {
        return Ok(None);
    };
    let record = &ctx[record_name];
    let p = &record["payload"];
    require(
        crypto::sha(&crypto::jcs(record)) == hash
            && p["role"] == role
            && p["denial_key"] == key
            && pin(&p["issuer"], &h["issuer"])
            && p["network"] == h["network"]
            && p["genesis"] == h["genesis"],
        PROOF,
    )?;
    let inc = &ctx[record_name.replace("record", "inclusion")];
    let height = record_height(cfg, env, id, record, inc, ctx, evidence, budget).map_err(mapped)?;
    require(
        p["log_id"]
            .as_str()
            .is_some_and(|lid| evidence.lineage.iter().any(|s| s == lid)),
        PROOF,
    )?;
    let kind = p["type"].as_str().ok_or(PROOF)?;
    require(
        matches!(
            kind,
            "seallink-log-revocation/1" | "seallink-log-reinstatement/1"
        ),
        PROOF,
    )?;
    ingress(cfg, record, kind).map_err(mapped)?;
    issuer(cfg, record, &p["issuer"], role, height).map_err(mapped)?;
    Ok(Some((
        p["state_seq"].as_u64().ok_or(PROOF)?,
        kind == "seallink-log-revocation/1",
    )))
}
fn state(
    i: &Value,
    trust: &Value,
    ctx: &Value,
    proof_name: &str,
    record_name: &str,
    key: &str,
    role: &str,
    journal: &mut Option<journal::Journal>,
    budget: &mut u64,
) -> Result<Option<(u64, bool)>, String> {
    let head = verified_head(i, trust, ctx, role, journal, budget)?;
    state_of_head(&head, ctx, proof_name, record_name, key, role, budget)
}

fn handover_successor(head: &Value, txid: &Value, actor: &Value, record: &Value) -> Option<String> {
    if head["terminal"] != true
        || head["handover_next_vout"] != 1
        || head["handover_next_policy"].is_null()
    {
        return None;
    }
    Some(checkpoint::id(
        &json!({"network":record["network"],"genesis":record["genesis"],"role":record["role"],
        "issuer":actor,"genesis_seal_outpoint":{"txid":txid,"vout":1},"predecessor_log_id":head["log_id"],
        "predecessor_terminal_denials_root":head["denials_root"]}),
    ))
}

fn gossip(i: &Value, t: &Value, journal: &Option<journal::Journal>, budget: &mut u64) -> Check {
    let policy = &i["policy"];
    let target_key = format!("target:{}|*", t["target_sha256"].as_str().ok_or(PROOF)?);
    for env in list(&i["provisional_revocations"]) {
        let p = &env["payload"];
        let actor = &p["issuer"];
        let role = p["role"].as_str().unwrap_or("");
        let key = p["denial_key"].as_str().unwrap_or("");
        if p["network"] != t["network"] || p["genesis"] != t["genesis"] {
            continue;
        }
        if let Err(e) = ingress(i, env, "seallink-log-revocation/1") {
            if e.starts_with("UNIMPLEMENTED") {
                return Err(e);
            }
            continue;
        }
        let mut candidates: Vec<(Value, &str, &str)> = Vec::new();
        let trust = if role == "notary" {
            let Some(trust) = list(&policy["trusted_notaries"])
                .iter()
                .find(|n| pin(&n["notary_pin"], actor))
            else {
                continue;
            };
            let mut applicable = key == target_key;
            for entry in list(&t["notarizations"]) {
                let act = &entry["notary_act"]["payload"];
                if !pin(&act["notary"], actor) {
                    continue;
                }
                if key == format!("act:{}|*", crypto::object_id(act)) {
                    applicable = true;
                    candidates.push((entry.clone(), "act_smt_proof", "act_state_record"));
                } else if key == target_key {
                    candidates.push((entry.clone(), "target_smt_proof", "target_state_record"));
                }
            }
            if !applicable {
                continue;
            }
            if key == target_key {
                for e in list(&t["absent_notary_proofs"]) {
                    if pin(&e["head_checkpoint"]["payload"]["issuer"], actor) {
                        candidates.push((e.clone(), "target_smt_proof", "target_state_record"));
                    }
                }
            }
            trust
        } else if role == "release" {
            let release = &t["release"]["payload"];
            if !pin(&release["issuer"], actor)
                || key != format!("rel:{}|*", crypto::object_id(release))
            {
                continue;
            }
            let Some(product) = release["product_id"].as_str() else {
                continue;
            };
            let Ok(trust) = release_authority(&policy["trusted_release_issuers"], product, actor)
            else {
                continue;
            };
            candidates.push((release_context(t), "smt_proof", "state_record"));
            trust
        } else {
            continue;
        };
        let tip = i["chain"]["tip_height"].as_u64().ok_or(PROOF)?;
        if let Err(e) = issuer(i, env, actor, role, tip) {
            if matches!(
                e.as_str(),
                "WIRE_SIGNATURE"
                    | "NAME_OWNER_MISMATCH"
                    | "NAME_ROLE_CHANGED"
                    | "CRED_ISSUER_CLOSED"
            ) {
                continue;
            }
            return Err(mapped(e));
        }
        let seq = p["state_seq"].as_u64().ok_or(PROOF)?;
        let lid = p["log_id"].as_str().ok_or(PROOF)?;
        let tea = &trust["trusted_epoch_anchor"];
        let anchor_lineage = |id: &Value| {
            !id.is_null()
                && (id == &tea["log_id"]
                    || id == &tea["root_log_id"]
                    || id == &tea["predecessor_log_id"]
                    || list(&tea["ancestor_log_ids"]).contains(id))
        };
        let tea_in_scope = tea["issuer_name"] == actor["name"]
            && tea["issuer_registration"] == actor["registration"]
            && anchor_lineage(&trust["log_id"]);
        let mut applies = role == "notary"
            || trust["log_id"].is_null()
            || trust["log_id"] == lid
            || (tea_in_scope
                && (anchor_lineage(&p["log_id"])
                    || handover_successor(tea, &tea["checkpoint_txid"], actor, p).as_deref()
                        == Some(lid)));
        let mut superseded = false;
        for (ctx, proof, record) in candidates {
            let potential_newer = ctx[record]["payload"]["state_seq"]
                .as_u64()
                .is_some_and(|n| n > seq);
            if applies && !potential_newer {
                continue;
            }
            let head = match verified_head(i, trust, &ctx, role, &mut journal.clone(), budget) {
                Ok(head) => head,
                Err(e) if e.starts_with("UNIMPLEMENTED") => return Err(e),
                Err(_) => continue,
            };
            let in_lineage = head.evidence.lineage.iter().any(|id| id == lid);
            applies |= in_lineage
                || handover_successor(
                    &head.cfg["checkpoint"]["payload"],
                    &head.cfg["checkpoint_txid"],
                    actor,
                    p,
                )
                .as_deref()
                    == Some(lid);
            if in_lineage && potential_newer && policy["allow_reinstatement"] == true {
                match state_of_head(&head, &ctx, proof, record, key, role, budget) {
                    Ok(Some((newer, false))) if newer > seq => {
                        superseded = true;
                        break;
                    }
                    Err(e) if e.starts_with("UNIMPLEMENTED") => return Err(e),
                    _ => {}
                }
            }
        }
        require(!applies || superseded, DENY)?;
    }
    Ok(())
}
// Only the most specific namespace grant can authorize the presented issuer.
fn release_authority<'a>(
    entries: &'a Value,
    product: &str,
    issuer: &Value,
) -> Result<&'a Value, String> {
    let matching = list(entries).iter().filter_map(|entry| {
        let length = list(&entry["allowed_product_prefixes"])
            .iter()
            .filter_map(Value::as_str)
            .filter(|prefix| product.starts_with(prefix))
            .map(str::len)
            .max()?;
        Some((length, entry))
    });
    let best = matching
        .clone()
        .map(|(length, _)| length)
        .max()
        .ok_or(DENY)?;
    let mut winners = matching
        .filter(|(length, _)| *length == best)
        .map(|(_, entry)| entry);
    let first = winners.next().ok_or(DENY)?;
    require(
        pin(&first["issuer_pin"], issuer) && winners.all(|e| pin(&e["issuer_pin"], issuer)),
        DENY,
    )?;
    Ok(first)
}
fn release(
    i: &Value,
    t: &Value,
    journal: &mut Option<journal::Journal>,
    budget: &mut u64,
) -> Check {
    let p = &i["policy"];
    let env = &t["release"];
    if env.is_null() {
        return require(p["require_release"] != true, DENY);
    }
    let r = &env["payload"];
    require(r["target_sha256"] == t["target_sha256"], PROOF)?;
    let product = r["product_id"].as_str().ok_or(PROOF)?;
    let trust = release_authority(&p["trusted_release_issuers"], product, &r["issuer"])?;
    require(
        trust["log_id"].is_null() || r["lifecycle"] == "log_tracked",
        DENY,
    )?;
    require(
        r["release_seq"].as_u64().ok_or(PROOF)?
            >= p["release_floor"][product].as_u64().unwrap_or(0),
        DENY,
    )?;
    let mut arg = i.clone();
    arg["release"] = env.clone();
    arg["require_custody_chain"] = json!(true);
    arg["anchor_txid"] = t["release_anchor_txid"].clone();
    if r["lifecycle"] == "log_tracked" {
        require(!trust["log_id"].is_null(), DENY)?;
        arg["expected_log_id"] = trust["log_id"].clone();
        arg["log_ctx"] = release_context(t);
    }
    copy_fields(
        &mut arg,
        trust,
        &["trusted_epoch_anchor", "heartbeat_max_blocks"],
    );
    arg["allow_reinstatement"] = p["allow_reinstatement"].clone();
    item_journal("release", &arg, journal, budget)
        .map(drop)
        .map_err(|e| {
            if e == "NAME_WRITER_UNVERIFIED" {
                DENY.into()
            } else {
                mapped(e)
            }
        })
}
fn notary(
    i: &Value,
    t: &Value,
    trust: &Value,
    entry: &Value,
    journal: &mut Option<journal::Journal>,
    budget: &mut u64,
) -> Result<Vec<String>, String> {
    let env = &entry["notary_act"];
    let p = &env["payload"];
    require(
        trust["log_id"].is_null() || p["lifecycle"] == "log_tracked",
        DENY,
    )?;
    require(
        p["network"] == t["network"] && p["genesis"] == t["genesis"],
        "CHAIN_MISMATCH",
    )?;
    require(
        p["act_kind"] == "artifact-notarization"
            && p["target_sha256"] == t["target_sha256"]
            && artifact(&p["details"]["artifact_identity"]) == t["target_sha256"],
        PROOF,
    )?;
    if closure(i, "credential", &crypto::object_id(p)).is_some() {
        return Err(DENY.into());
    }
    let mut a = i.clone();
    a["notary"] = env.clone();
    a["anchor_txid"] = entry["anchor_txid"].clone();
    a["allow_reinstatement"] = i["policy"]["allow_reinstatement"].clone();
    if p["lifecycle"] == "log_tracked" {
        require(!trust["log_id"].is_null(), PROOF)?;
        let mut ctx = entry.clone();
        ctx["smt_proof"] = entry["act_smt_proof"].clone();
        for (a, b) in [
            ("act_state_record", "state_record"),
            ("act_state_inclusion", "state_record_inclusion"),
        ] {
            if let Some(v) = entry.get(a) {
                ctx[b] = v.clone();
            }
        }
        a["log_ctx"] = ctx;
        a["expected_log_id"] = trust["log_id"].clone();
        copy_fields(
            &mut a,
            trust,
            &["trusted_epoch_anchor", "heartbeat_max_blocks"],
        );
    }
    let admitted_head = admitted_item_head("notary_act", &a, journal, budget).map_err(mapped)?;
    if let Some(evidence) = admitted_head {
        // Both SMT leaves refer to the same authenticated head. Its catch-up proofs
        // were already checked against the journal as observed before admission.
        a["checkpoint"] = entry
            .get("head_checkpoint")
            .unwrap_or(&entry["checkpoint"])
            .clone();
        a["checkpoint_txid"] = entry
            .get("head_checkpoint_txid")
            .unwrap_or(&entry["checkpoint_txid"])
            .clone();
        let head = VerifiedHead { cfg: a, evidence };
        let key = format!("target:{}|*", t["target_sha256"].as_str().ok_or(PROOF)?);
        if let Some((_, revoked)) = state_of_head(
            &head,
            entry,
            "target_smt_proof",
            "target_state_record",
            &key,
            "notary",
            budget,
        )? {
            require(!revoked && i["policy"]["allow_reinstatement"] == true, DENY)?;
        }
    }
    let mut votes = Vec::new();
    for claim in list(&p["details"]["claims"]) {
        match claim["verdict"].as_str() {
            Some("fail") => return Err(DENY.into()),
            Some("pass") => {
                let id = claim["claim_id"].as_str().ok_or(PROOF)?.to_owned();
                if !votes.contains(&id) {
                    votes.push(id);
                }
            }
            Some("inconclusive") => {}
            _ => return Err(PROOF.into()),
        }
    }
    Ok(votes)
}
pub(super) fn verify(
    i: &Value,
    journal: &mut Option<journal::Journal>,
    budget: &mut u64,
) -> Outcome {
    let t = &i["ticket"];
    let p = &i["policy"];
    require(
        t["network"] == i["chain"]["network"] && t["genesis"] == i["chain"]["genesis"],
        "CHAIN_MISMATCH",
    )?;
    require(
        t["target_sha256"] == artifact(&t["artifact_identity"]),
        PROOF,
    )?;
    for entry in list(&t["notarizations"]) {
        let signed = &entry["notary_act"];
        let actor = &signed["payload"]["notary"];
        if list(&p["trusted_notaries"])
            .iter()
            .any(|n| !n["log_id"].is_null() && pin(&n["notary_pin"], actor))
        {
            require(signed["payload"]["lifecycle"] == "log_tracked", DENY)?;
        }
    }
    gossip(i, t, journal, budget)?;
    release(i, t, journal, budget)?;
    let trusted = list(&p["trusted_notaries"]);
    let mut seen = HashSet::new();
    let mut discharged = HashSet::new();
    let mut positives = 0u64;
    let mut per_claim = BTreeMap::<String, u64>::new();
    let mut error = None;
    for entry in list(&t["notarizations"]) {
        let obj = &entry["notary_act"]["payload"];
        let Some((idx, trust)) = trusted
            .iter()
            .enumerate()
            .find(|(_, n)| pin(&n["notary_pin"], &obj["notary"]))
        else {
            continue;
        };
        if !seen.insert(idx) {
            error.get_or_insert(PROOF.to_owned());
            continue;
        }
        match notary(i, t, trust, entry, journal, budget) {
            Ok(votes) => {
                if obj["lifecycle"] == "log_tracked" {
                    discharged.insert(idx);
                }
                if !votes.is_empty() {
                    positives += 1;
                }
                for v in votes {
                    *per_claim.entry(v).or_default() += 1;
                }
            }
            Err(e)
                if e == DENY
                    || matches!(
                        e.as_str(),
                        "LOG_COMPROMISED"
                            | "CRED_ISSUER_CLOSED"
                            | "JOURNAL_LOST"
                            | "JOURNAL_FENCED"
                            | "CHAIN_MISMATCH"
                            | "CHAIN_OBSERVATION_VOID"
                            | "CHAIN_UNHEALTHY"
                            | "CHAIN_NODE_DISAGREEMENT"
                            | "CHAIN_CLOCK_ERROR"
                            | "CHAIN_TIP_STALE"
                    ) =>
            {
                return Err(e)
            }
            Err(e) => {
                error.get_or_insert(e);
            }
        }
    }
    let target = format!("target:{}|*", t["target_sha256"].as_str().ok_or(PROOF)?);
    let mut absent = HashSet::new();
    let mut logs = HashSet::new();
    for entry in list(&t["absent_notary_proofs"]) {
        let h = &entry["head_checkpoint"]["payload"];
        let Some((idx, trust)) = trusted
            .iter()
            .enumerate()
            .find(|(_, n)| pin(&n["notary_pin"], &h["issuer"]))
        else {
            error.get_or_insert(PROOF.to_owned());
            continue;
        };
        if trust["log_id"].is_null()
            || !absent.insert(idx)
            || !logs.insert(entry["log_id"].as_str().ok_or(PROOF)?)
            || discharged.contains(&idx)
            || h["role"] != "notary"
            || (entry["log_id"] != trust["log_id"] && entry["log_id"] != h["log_id"])
        {
            error.get_or_insert(PROOF.to_owned());
            continue;
        }
        match state(
            i,
            trust,
            entry,
            "target_smt_proof",
            "target_state_record",
            &target,
            "notary",
            journal,
            budget,
        ) {
            Ok(Some((_, revoked))) if revoked || p["allow_reinstatement"] != true => {
                return Err(DENY.into())
            }
            Ok(_) => {
                discharged.insert(idx);
            }
            Err(e)
                if e == DENY
                    || matches!(
                        e.as_str(),
                        "LOG_COMPROMISED"
                            | "CRED_ISSUER_CLOSED"
                            | "JOURNAL_LOST"
                            | "JOURNAL_FENCED"
                            | "CHAIN_MISMATCH"
                            | "CHAIN_OBSERVATION_VOID"
                            | "CHAIN_UNHEALTHY"
                            | "CHAIN_NODE_DISAGREEMENT"
                            | "CHAIN_CLOCK_ERROR"
                            | "CHAIN_TIP_STALE"
                    ) =>
            {
                return Err(e)
            }
            Err(e) => {
                error.get_or_insert(e);
            }
        }
    }
    if let Some(e) = error {
        return Err(e);
    }
    if p["mode"] == "hardened" {
        require(
            trusted
                .iter()
                .enumerate()
                .all(|(idx, n)| n["log_id"].is_null() || discharged.contains(&idx)),
            PROOF,
        )?;
    }
    let m = p["quorum_m"].as_u64().ok_or(PROOF)?;
    let claims = list(&p["required_claims"]);
    if claims.is_empty() {
        require(positives >= m, DENY)?;
    } else {
        require(
            claims.iter().all(|c| {
                c.as_str()
                    .is_some_and(|k| per_claim.get(k).copied().unwrap_or(0) >= m)
            }),
            DENY,
        )?;
    }
    Ok("ADMIT")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_namespace_uses_the_unique_longest_issuer_pin_in_any_order() {
        let a = json!({"name":"id/vendor","registration":{"txid":"01".repeat(32),"vout":0}});
        let b = json!({"name":"id/editor","registration":{"txid":"02".repeat(32),"vout":1}});
        let parent = json!({"issuer_pin":a,"allowed_product_prefixes":["apps/"]});
        let child = json!({"issuer_pin":b,"allowed_product_prefixes":["apps/editor/"]});
        let rival = json!({"issuer_pin":a,"allowed_product_prefixes":["apps/editor/"]});
        for entries in [json!([parent, child]), json!([child, parent])] {
            assert!(release_authority(&entries, "apps/editor/stable", &b).is_ok());
            assert!(release_authority(&entries, "apps/editor/stable", &a).is_err());
            assert!(release_authority(&entries, "apps/editorial/stable", &a).is_ok());
        }
        for entries in [json!([rival, child]), json!([child, rival])] {
            assert!(release_authority(&entries, "apps/editor/stable", &a).is_err());
            assert!(release_authority(&entries, "apps/editor/stable", &b).is_err());
        }
    }

    #[test]
    fn immediate_handover_gossip_scope_uses_terminal_seal() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-cases.json");
        let fixtures = std::fs::read_to_string(path).unwrap();
        let line = fixtures
            .lines()
            .find(|line| line.contains("\"id\":\"d24-fix04-mode4-ho-keyholder-replay-refuse\""))
            .unwrap();
        let case: Value = serde_json::from_str(line.trim().trim_end_matches(',')).unwrap();
        let proof = &case["inputs"]["fraud"];
        let p = &proof["cp_prev"]["payload"];
        assert_eq!(
            handover_successor(p, &proof["cp_prev_txid"], &p["issuer"], p).unwrap(),
            proof["cp_next"]["payload"]["log_id"].as_str().unwrap()
        );
        let mut permanent = p.clone();
        permanent
            .as_object_mut()
            .unwrap()
            .remove("handover_next_policy");
        assert!(handover_successor(&permanent, &proof["cp_prev_txid"], &p["issuer"], p).is_none());
    }
}
