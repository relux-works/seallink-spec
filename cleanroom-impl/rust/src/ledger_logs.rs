//! Checkpoint, fraud and Gatekeeper evidence checks. An audit diagnostic is
//! deliberately distinct from every registered refusal so the harness cannot
//! count an unverified path as an expected outcome.
use super::*;
type R<T> = std::result::Result<T, String>;
const INVALID: &str = "CHAIN_FRAME_INVALID";
const GAP: &str = "UNVERIFIED: SPEC-GAP Ledger 5: SLNK output lacks explicit value or output index";
const DENY: &str = "ARTIFACT_POLICY_DENIED";
fn need(ok: bool, code: &str) -> R<()> {
    if ok { Ok(()) } else { Err(code.into()) }
}
fn addr(v: &V) -> String {
    hex::encode(sha2::Sha256::digest(wire::canonical(v)))
}
fn typed(tag: &str, v: &V) -> String {
    hex::encode(wire::tagged(tag, &wire::canonical(v)))
}
fn lists(v: &V) -> &[V] {
    v.as_array().map(|a| a.as_slice()).unwrap_or_default()
}
fn same_pin(a: &V, b: &V) -> bool {
    a["name"].is_string()
        && a["name"] == b["name"]
        && a["registration"].is_object()
        && a["registration"] == b["registration"]
}
fn prefix(root: &Path, i: &V, cfg: &V) -> R<()> {
    if let Some(j) = i.get("journal") {
        crate::journal::continuity(j)?
    }
    crate::verifier::observation(&i["chain"], i, cfg, false)?;
    let _ = root;
    Ok(())
}
fn author(root: &Path, i: &V, cfg: &V, cp: &V, role: &V, h: u64, live: bool) -> R<()> {
    let mut ctx = i.clone();
    ctx["issuer_pin"] = cp["payload"]["issuer"].clone();
    ctx["role"] = role.clone();
    ctx["envelope"] = cp.clone();
    ctx["anchor_height"] = h.into();
    ctx["resolve_at_tip"] = live.into();
    crate::verifier::run("issuer_role", &ctx, cfg, root)
        .ok_or("UNVERIFIED: issuer role runner unavailable")??;
    Ok(())
}
fn closed(j: &V, id: &V) -> bool {
    let Some(s) = id.as_str() else { return false };
    let q = &j["closures"][format!("log:{s}")];
    q["cause"] == "LOG_COMPROMISED" && q["subject"]["log_id"] == *id
}
fn strict_anchor(tx: &V, action: &str, commit: &str, at0: bool, missing: &str) -> R<()> {
    let indexed = tx.get("opreturns").and_then(V::as_array);
    let mut entries = vec![];
    if let Some(a) = indexed {
        for op in a {
            let script = op["script_pubkey_hex"].as_str().ok_or(INVALID)?;
            if script.starts_with("6a05534c4e4b") {
                entries.push((script, op["vout"].as_u64(), op["value_sat"].as_u64()))
            }
        }
    } else if let Some(outs) = tx["outputs"].as_object() {
        for (k, op) in outs {
            if let Some(s) = op["script_pubkey_hex"]
                .as_str()
                .filter(|s| s.starts_with("6a05534c4e4b"))
            {
                entries.push((s, k.parse().ok(), op["value_sat"].as_u64()))
            }
        }
    }
    if let Some(raw) = tx["opreturn_hex"].as_str() {
        if entries.is_empty() && indexed.is_none() {
            entries.push((raw, None, None))
        } else {
            need(entries.iter().any(|x| x.0 == raw), INVALID)?
        }
    }
    need(!entries.is_empty(), missing)?;
    need(entries.len() == 1, INVALID)?;
    let (script, index, amount) = entries[0];
    let f = decode_frame(&hex::decode(script).map_err(|_| INVALID)?).map_err(|_| INVALID)?;
    need(f["action"] == action && f["commitment"] == commit, missing)?;
    if (at0 && index.is_some_and(|n| n != 0)) || amount.is_some_and(|n| n != 0) {
        return Err(INVALID.into());
    }
    need(amount.is_some() && (!at0 || index.is_some()), GAP)?;
    if let Some(index) = index {
        if let Some(out) = tx["outputs"].get(index.to_string()) {
            need(
                out["script_pubkey_hex"] == script
                    && out["value_sat"].as_u64().is_none_or(|n| n == 0),
                INVALID,
            )?;
        }
    }
    Ok(())
}
fn log_id(p: &V, pred_root: Option<&V>) -> R<String> {
    let mut obj = json!({"network":p["network"],"genesis":p["genesis"],"genesis_seal_outpoint":p["genesis_seal_outpoint"],"issuer_name":p["issuer"]["name"],"issuer_registration":p["issuer"]["registration"],"role":p["role"]});
    if let Some(id) = p.get("predecessor_log_id") {
        obj["predecessor_log_id"] = id.clone();
        obj["predecessor_terminal_denials_root"] = pred_root
            .ok_or("UNVERIFIED: authenticated terminal denial root required")?
            .clone();
    }
    Ok(typed("seallink-log-id/1", &obj))
}
fn cp_prefix(root: &Path, i: &V, cfg: &V, cp: &V, txid: &V) -> R<()> {
    wire::verify(root, &wire::canonical(cp), cfg)?;
    let p = &cp["payload"];
    let chain = &i["chain"];
    need(
        p["network"] == chain["network"] && p["genesis"] == chain["genesis"],
        "CHAIN_MISMATCH",
    )?;
    if closed(&i["journal"], &p["log_id"]) {
        return Err("LOG_COMPROMISED".into());
    }
    let pred = p.get("predecessor_log_id");
    let mut tail = None;
    let seq = p["seq"].as_u64().ok_or(INVALID)?;
    if pred.is_none() {
        need(lists(&i["predecessor_chain"]).is_empty(), INVALID)?;
    } else {
        let mut next = pred;
        let mut link = &p["genesis_seal_outpoint"];
        let chain = lists(&i["predecessor_chain"]);
        let mut used = 0;
        for hop in chain {
            let z = &hop["checkpoint"]["payload"];
            need(
                next == Some(&z["log_id"])
                    && z["terminal"] == true
                    && z["handover_next_vout"] == 1
                    && same_pin(&p["issuer"], &z["issuer"])
                    && z["role"] == p["role"]
                    && link["txid"] == hop["checkpoint_txid"]
                    && link["vout"] == 1,
                INVALID,
            )?;
            if used == 0 {
                tail = Some(&z["denials_root"])
            }
            used += 1;
            if closed(&i["journal"], &z["log_id"]) {
                return Err("LOG_COMPROMISED".into());
            }
            link = &z["genesis_seal_outpoint"];
            next = z.get("predecessor_log_id");
        }
        if next.is_some() && used == 0 {
            if let Some(t) = i.get("predecessor_terminal_checkpoint") {
                let z = &t["checkpoint"]["payload"];
                if !z.is_null() {
                    tail = Some(&z["denials_root"]);
                }
            }
        }
        if seq == 1 {
            if let Some(r) = tail {
                need(
                    p["denials_root"] == *r && p["predecessor_terminal_denials_root"] == *r,
                    INVALID,
                )?
            }
            tail = p.get("predecessor_terminal_denials_root");
        }
    }
    need(p["log_id"] == log_id(p, tail)?, INVALID)?;
    let tx = &chain["txs"][txid.as_str().ok_or("CRED_ANCHOR_MISSING")?];
    let depth = i["required_depth"]
        .as_u64()
        .unwrap_or(1)
        .max(cfg["operator_min_depth"].as_u64().unwrap_or(1));
    let h = crate::verifier::confirmed(chain, tx, depth, "CRED_ANCHOR_MISSING")?;
    author(root, i, cfg, cp, &p["role"], h, false)?;
    let prior = &p["prev_log_outpoint"];
    need(
        lists(&tx["inputs"])
            .iter()
            .any(|v| v["prev_txid"] == prior["txid"] && v["prev_vout"] == prior["vout"]),
        INVALID,
    )?;
    if seq == 1 {
        need(
            prior == &p["genesis_seal_outpoint"]
                && p["cumulative_entries_count"] == p["batch_count"]
                && p["checkpoints_root"]
                    == hex::encode(wire::tagged("seallink-log-ckpt-empty/1", &[])),
            INVALID,
        )?
    }
    let next = if p["terminal"] == false {
        p.get("next_log_policy")
    } else {
        p.get("handover_next_policy")
    };
    if let Some(pol) = next {
        let spk = hex::encode(compile(pol).map_err(|e| e.to_string())?.0);
        need(tx["outputs"]["1"]["script_pubkey_hex"] == spk, INVALID)?;
    } else if tx["outputs"].get("1").is_some() {
        need(
            tx["outputs"]["1"]["script_pubkey_hex"] == "51024e73",
            INVALID,
        )?
    }
    strict_anchor(tx, "0x14", &addr(cp), true, "CRED_ANCHOR_MISSING")?;
    Err(
        "UNVERIFIED: full checkpoint ancestry, head freshness and journal transition not completed"
            .into(),
    )
}
fn gatekeeper(root: &Path, i: &V, cfg: &V) -> R<String> {
    need(
        lists(&cfg["enabled_modules"]).contains(&json!("artifact-notarization")),
        "ACTION_UNSUPPORTED",
    )?;
    prefix(root, i, cfg)?;
    let t = &i["ticket"];
    let policy = &i["policy"];
    wire::verify(root, &wire::canonical(t), cfg)?;
    need(
        wire::schema_valid(
            root,
            "schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy",
            policy,
        )?,
        "WIRE_MEMBER",
    )?;
    let chain = &i["chain"];
    need(
        t["network"] == chain["network"] && t["genesis"] == chain["genesis"],
        "CHAIN_MISMATCH",
    )?;
    if let Some(exp) = policy["bootstrap_expires_at"].as_u64() {
        need(chain["now"].as_u64().is_some_and(|n| n < exp), DENY)?
    }
    let trusts = lists(&policy["trusted_notaries"]);
    let mut seen = vec![];
    for v in trusts {
        let pin = &v["notary_pin"];
        need(!seen.iter().any(|q| same_pin(q, pin)), DENY)?;
        seen.push(pin.clone());
    }
    let art = &t["artifact_identity"];
    let target = typed(
        "seallink-artifact-id/1",
        &json!({"digest":art["digest"],"scheme":art["scheme"]}),
    );
    need(t["target_sha256"] == target, BAD)?;
    let release = t.get("release");
    let rp = &t["release"]["payload"];
    let issuers = lists(&policy["trusted_release_issuers"]);
    let mut denies = std::collections::BTreeSet::from([format!("target:{target}|*")]);
    if release.is_some() {
        denies.insert(format!("rel:{}|*", addr(rp)));
    }
    for item in lists(&t["notarizations"]) {
        let p = &item["notary_act"]["payload"];
        if trusts
            .iter()
            .any(|x| same_pin(&x["notary_pin"], &p["notary"]))
        {
            denies.insert(format!("act:{}|*", addr(p)));
        }
    }
    for rev in lists(&i["provisional_revocations"]) {
        let p = &rev["payload"];
        if !p["denial_key"].as_str().is_some_and(|s| denies.contains(s)) {
            continue;
        }
        let allowed = match p["role"].as_str() {
            Some("notary") => trusts
                .iter()
                .any(|x| same_pin(&x["notary_pin"], &p["issuer"])),
            Some("release") => issuers
                .iter()
                .any(|x| same_pin(&x["issuer_pin"], &p["issuer"])),
            _ => false,
        };
        if allowed
            && p["type"] == "seallink-log-revocation/1"
            && author(
                root,
                i,
                cfg,
                rev,
                &p["role"],
                chain["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?,
                true,
            )
            .is_ok()
        {
            return Err(DENY.into());
        }
    }
    if release.is_none() {
        need(policy["require_release"] != true, DENY)?
    } else {
        need(rp["target_sha256"] == target, BAD)?;
        let issuer = issuers
            .iter()
            .find(|x| same_pin(&x["issuer_pin"], &rp["issuer"]))
            .ok_or(DENY)?;
        let product = rp["product_id"].as_str().ok_or(DENY)?;
        need(
            lists(&issuer["allowed_product_prefixes"]).iter().any(|v| {
                v.as_str()
                    .is_some_and(|s| s.ends_with('/') && product.starts_with(s))
            }),
            DENY,
        )?;
        if let Some(floor) = policy["release_floor"].get(product) {
            need(rp["release_seq"].as_u64() >= floor.as_u64(), DENY)?
        }
        if rp["lifecycle"] == "log_tracked" {
            need(issuer["log_id"].is_string(), DENY)?;
            if closed(&i["journal"], &rp["log_id"]) {
                return Err("LOG_COMPROMISED".into());
            }
            cp_prefix(
                root,
                i,
                cfg,
                &t["release_checkpoint"],
                &t["release_checkpoint_txid"],
            )?;
        } else {
            let mut ri = i.clone();
            ri["release"] = t["release"].clone();
            ri["anchor_txid"] = t["release_anchor_txid"].clone();
            crate::verifier::run("release", &ri, cfg, root)
                .ok_or("UNVERIFIED: release authority")??;
            let tx = &chain["txs"][t["release_anchor_txid"]
                .as_str()
                .ok_or("CRED_ANCHOR_MISSING")?];
            strict_anchor(
                tx,
                "0x09",
                &addr(&t["release"]),
                false,
                "CRED_ANCHOR_MISSING",
            )?;
        }
    }
    let mut presented = std::collections::BTreeSet::new();
    let mut votes = std::collections::BTreeMap::new();
    let mut pass = 0;
    for entry in lists(&t["notarizations"]) {
        let env = &entry["notary_act"];
        let p = &env["payload"];
        let Some(trust) = trusts
            .iter()
            .find(|v| same_pin(&p["notary"], &v["notary_pin"]))
        else {
            continue;
        };
        need(presented.insert(addr(&trust["notary_pin"])), BAD)?;
        need(
            p["network"] == chain["network"] && p["genesis"] == chain["genesis"],
            "CHAIN_MISMATCH",
        )?;
        let identity = &p["details"]["artifact_identity"];
        need(
            p["act_kind"] == "artifact-notarization"
                && p["target_sha256"] == target
                && typed(
                    "seallink-artifact-id/1",
                    &json!({"scheme":identity["scheme"],"digest":identity["digest"]}),
                ) == target,
            BAD,
        )?;
        if p["lifecycle"] == "log_tracked" {
            cp_prefix(
                root,
                i,
                cfg,
                &entry["checkpoint"],
                &entry["checkpoint_txid"],
            )?;
            return Err("UNVERIFIED: log-tracked notary state proof".into());
        }
        let mut ni = i.clone();
        ni["notary"] = env.clone();
        ni["anchor_txid"] = entry["anchor_txid"].clone();
        crate::verifier::run("notary_act", &ni, cfg, root)
            .ok_or("UNVERIFIED: notary authority")??;
        let tx = &chain["txs"][ni["anchor_txid"].as_str().ok_or("CRED_ANCHOR_MISSING")?];
        strict_anchor(tx, "0x04", &addr(env), false, "CRED_ANCHOR_MISSING")?;
        let mut claims = std::collections::BTreeSet::new();
        for claim in lists(&p["details"]["claims"]) {
            match claim["verdict"].as_str() {
                Some("fail") => return Err(DENY.into()),
                Some("pass") => {
                    claims.insert(claim["claim_id"].to_string());
                }
                _ => (),
            }
        }
        if !claims.is_empty() {
            pass += 1;
        }
        for id in claims {
            *votes.entry(id).or_insert(0u64) += 1;
        }
    }
    for entry in lists(&t["absent_notary_proofs"]) {
        let Some(trust) = trusts.iter().find(|v| v["log_id"] == entry["log_id"]) else {
            continue;
        };
        need(presented.insert(addr(&trust["notary_pin"])), BAD)?;
        cp_prefix(
            root,
            i,
            cfg,
            &entry["head_checkpoint"],
            &entry["head_checkpoint_txid"],
        )?;
        return Err("UNVERIFIED: absence proof".into());
    }
    if policy["mode"] == "hardened" {
        for t in trusts {
            if t["log_id"].is_string() {
                need(presented.contains(&addr(&t["notary_pin"])), BAD)?
            }
        }
    }
    let quorum = policy["quorum_m"].as_u64().ok_or(DENY)?;
    let required = lists(&policy["required_claims"]);
    need(
        if required.is_empty() {
            pass >= quorum
        } else {
            required
                .iter()
                .all(|v| votes.get(&v.to_string()).copied().unwrap_or(0) >= quorum)
        },
        DENY,
    )?;
    Ok("ADMIT".into())
}
pub(super) fn run(root: &Path, runner: &str, i: &V, cfg: &V) -> Option<R<String>> {
    match runner {
        "artifact_ticket" => Some(gatekeeper(root, i, cfg)),
        "log_checkpoint" => Some(
            prefix(root, i, cfg)
                .and_then(|()| cp_prefix(root, i, cfg, &i["checkpoint"], &i["checkpoint_txid"]))
                .map(|()| "ADMIT".into()),
        ),
        "log_fraud" => Some((|| {
            prefix(root, i, cfg)?;
            let f = &i["fraud"];
            wire::verify(root, &wire::canonical(f), cfg)?;
            for k in ["cp_a", "cp_b", "cp_prev", "cp_next"] {
                if let Some(cp) = f.get(k) {
                    let tx = &i["chain"]["txs"][f[format!("{k}_txid")]
                        .as_str()
                        .ok_or("CRED_ANCHOR_MISSING")?];
                    crate::verifier::confirmed(
                        &i["chain"],
                        tx,
                        cfg["operator_min_depth"].as_u64().unwrap_or(1),
                        "CRED_ANCHOR_MISSING",
                    )?;
                    strict_anchor(tx, "0x14", &addr(cp), true, "CRED_ANCHOR_MISSING")?;
                }
            }
            Err("UNVERIFIED: authenticated fraud-mode transition and durable journal closure required".into())
        })()),
        _ => None,
    }
}
