//! SPEC-07 cooperative cut-over and federated screening runners.
use crate::{
    identity::{chain_binding, check_object, resolve_pin},
    journal::Journal,
    ledger, origin,
    primitives::{jcs, object_id, signing_digest, tagged},
    unsupported, wire, Outcome,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::LazyLock};
const MIG: &str = "SERVICE_MIGRATION_INVALID";
const FED: &str = "FEDERATION_POLICY_DENIED";
type Check<T = ()> = Result<T, String>;
fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn pin(v: &Value) -> Value {
    json!({"name":v["name"],"registration":v["registration"],"owner_policy":v["owner_policy"]})
}
fn natural(v: &Value, code: &str) -> Check<u64> {
    v.as_u64().ok_or_else(|| code.into())
}
fn migration_error(s: String) -> String {
    if s.starts_with("UNIMPLEMENTED")
        || [
            "CHAIN_",
            "NAME_",
            "MANIFEST_",
            "ORIGIN_",
            "JOURNAL_",
            "GUARDIAN_",
            "WARD_",
            "SUBJECT_",
            "CRED_",
        ]
        .iter()
        .any(|p| s.starts_with(p))
    {
        s
    } else {
        MIG.into()
    }
}
fn portable(item: &Value) -> bool {
    let forbidden_media = [
        "application/x-pem-file",
        "application/pkcs8",
        "application/pkcs8-encrypted",
        "application/x-pkcs12",
        "application/x-x509-key",
        "application/vnd.seallink.secret",
    ];
    use unicode_general_category::{get_general_category, GeneralCategory::*};
    let raw_media = item["media_type"].as_str().unwrap_or("");
    let media = raw_media
        .split(';')
        .next()
        .unwrap_or("")
        .trim_matches([' ', '\t'])
        .to_ascii_lowercase();
    let path = item["path"].as_str().unwrap_or("");
    if path.is_empty()
        || path.contains(':')
        || path.chars().chain(raw_media.chars()).any(|c| {
            c != ' '
                && matches!(
                    get_general_category(c),
                    Control | Format | LineSeparator | ParagraphSeparator | SpaceSeparator
                )
        })
        || forbidden_media.contains(&media.as_str())
        || item["size_bytes"]
            .as_str()
            .is_none_or(|v| v.parse::<u64>().is_err())
    {
        return false;
    }
    let path = path.trim_matches([' ', '\t']).replace('\\', "/");
    let mut segments = vec![];
    for part in path.split('/') {
        match part.trim_matches([' ', '\t']) {
            "" | "." => continue,
            ".." => return false,
            _ => {
                let segment = part
                    .trim_matches([' ', '\t'])
                    .trim_end_matches(['.', ' ', '\t'])
                    .to_ascii_lowercase();
                if segment.is_empty() {
                    return false;
                }
                segments.push(segment);
            }
        }
    }
    let Some(filename) = segments.last() else {
        return false;
    };
    !segments.iter().any(|seg| {
        [
            ".seallink",
            "seallink-secrets",
            "secrets",
            "keys",
            ".ssh",
            ".gnupg",
            ".env",
        ]
        .contains(&seg.as_str())
            || seg.starts_with(".env.")
    }) && !["wallet.dat", "id_rsa", "id_ed25519", "id_ecdsa"].contains(&filename.as_str())
        && !filename.ends_with("_sk")
        && ![
            ".pk8",
            ".ppk",
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            ".jks",
            ".keystore",
            ".seed",
            ".mnemonic",
            ".env",
        ]
        .iter()
        .any(|ext| filename.ends_with(ext))
}
fn receipt_policy(man: &Value) -> Check<Value> {
    let key = man["service"]["receipt_key"].as_str().ok_or(MIG)?;
    Ok(json!({"m":1,"pks":[key]}))
}
fn migration_subcheck_error(s: String) -> String {
    if s.starts_with("JOURNAL_")
        || s.starts_with("CHAIN_")
        || s.starts_with("UNIMPLEMENTED")
        || matches!(
            s.as_str(),
            "MANIFEST_ROLLBACK" | "CRED_ISSUER_CLOSED" | "SUBJECT_ENDED"
        )
    {
        s
    } else {
        MIG.into()
    }
}
fn statement(
    mut context: Value,
    env: &Value,
    kind: &str,
    migration: &Value,
    issuer: &Value,
    journal: &mut Journal,
) -> Check {
    let payload = &env["payload"];
    let subject = &payload["subject"];
    if payload["statement_kind"] != kind
        || &payload["issuer"] != issuer
        || ["migration_id", "holder", "inventory_sha256"]
            .iter()
            .any(|k| subject[k] != migration[k])
    {
        return Err(MIG.into());
    }
    // Malformed nested script policies make the submitted migration fence invalid.
    check_object(env, "seallink-statement/1", &context).map_err(|e| {
        if e == "CHAIN_SCRIPT_UNSUPPORTED" {
            MIG.into()
        } else {
            migration_subcheck_error(e)
        }
    })?;
    context["statement"] = env.clone();
    context["journal"] = journal.domain_seed();
    crate::identity::durable("statement", &context, journal)
        .map(|_| ())
        .map_err(migration_subcheck_error)
}
fn confirmed_height(c: &Value, tx: &Value) -> Option<u64> {
    let h = tx["confirmed_height"].as_u64()?;
    let b = tx["block_hash"].as_str()?;
    (c["blocks"][b].as_u64() == Some(h) && h <= c["tip_height"].as_u64()?).then_some(h)
}
fn closed_predecessor(
    c: &Value,
    s: &Value,
    d: u64,
    hints: &Value,
    exported_hints: &Value,
) -> Check {
    let txid = s["txid"].as_str().ok_or(MIG)?;
    let tx = &c["txs"][txid];
    let v = natural(&s["vout"], MIG)?;
    let out = ledger::output(tx, v).ok_or(MIG)?;
    let script = ledger::compile(&s["script_policy"]).map_err(|_| MIG)?;
    let created = confirmed_height(c, tx).ok_or(MIG)?;
    if ledger::witness_profile(c, tx).is_err() || out["script_pubkey_hex"] != hex::encode(script.0)
    {
        return Err(MIG.into());
    }
    let tip = natural(&c["tip_height"], MIG)?;
    if out["absent_from_utxo"] == true && tip - created >= d {
        return Ok(());
    }
    let key = format!("{txid}:{v}");
    let spent = [&out["spent_by_txid"], &hints[&key], &exported_hints[&key]]
        .into_iter()
        .filter_map(Value::as_str)
        .map(|id| &c["txs"][id])
        .any(|t| {
            confirmed_height(c, t).is_some_and(|height| {
                height >= created
                    && tip - height + 1 >= d
                    && ledger::witness_profile(c, t).is_ok()
                    && array(&t["inputs"])
                        .iter()
                        .any(|input| input["prev_txid"] == txid && input["prev_vout"] == v)
            })
        });
    if !spent {
        return Err(MIG.into());
    }
    Ok(())
}
fn migration(i: &Value, shared: Option<&mut Journal>) -> Outcome {
    let env = &i["migration"];
    let p = &env["payload"];
    check_object(env, "seallink-migration/1", i)?;
    let stage = match i["mode"].as_str().unwrap_or("activate") {
        "stage" => true,
        "activate" => false,
        _ => return Err(MIG.into()),
    };
    let dest = &p["dest_executor"];
    let source = &p["source_executor"];
    let holder = &p["holder"];
    if (!stage || !i["local_executor_pin"].is_null()) && &i["local_executor_pin"] != dest {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    let c = &i["chain"];
    if c.is_null() {
        return Err(MIG.into());
    }
    chain_binding(p, i)?;
    ledger::observation(i)?;
    let mut local = None;
    let journal = crate::identity::live_journal(i, shared, &mut local)?;
    let b = &i["export_bundle"];
    wire::schema(
        "schemas/invocation.schema.json#/$defs/MigrationExportBundle",
        b,
    )
    .map_err(|_| MIG)?;
    let src = origin::scope_bundle(i, &source["name"], &source["registration"]);
    let dst = origin::scope_bundle(i, &dest["name"], &dest["registration"]);
    let mut holder_ctx = origin::scope_bundle(i, &holder["name"], &holder["registration"]);
    if !i["origin_bundle"].is_null()
        && src["origin_bundle"].is_null()
        && dst["origin_bundle"].is_null()
        && holder_ctx["origin_bundle"].is_null()
    {
        // An explicitly presented bundle unrelated to all three pins is not evidence.
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    let source_res = resolve_pin(&src, &source["name"], source, &Value::Null, true)?;
    let source_policy = receipt_policy(&source_res.manifest.ok_or("MANIFEST_UNAVAILABLE")?)?;
    if env["signatures"]["policy"] != source_policy {
        return Err("WIRE_SIGNATURE".into());
    }
    resolve_pin(&dst, &dest["name"], dest, &Value::Null, false)?;
    let inv = &b["inventory"];
    if inv["holder_name"] != holder["name"]
        || ["migration_id", "service_type", "label"]
            .iter()
            .any(|k| inv[k] != p[k])
        || inv["items"]
            .as_array()
            .is_none_or(|a| !a.iter().all(portable))
        || object_id(inv) != p["inventory_sha256"].as_str().unwrap_or("")
        || b["source_journal_pos"] != p["journal_pos"]
        || b["source_journal_commitment"] != p["journal_commitment"]
    {
        return Err(MIG.into());
    }
    if stage {
        return Ok("ADMIT");
    }
    let f = &b["fencing_statement"];
    let mut staged = journal.plan();
    statement(src, f, "migration-fence", p, source, &mut staged)?;
    let fs = &f["payload"]["subject"];
    if fs["dest_executor"] != *dest
        || ["source_journal_pos", "source_journal_commitment"]
            .iter()
            .any(|k| fs[k] != b[k])
    {
        return Err(MIG.into());
    }
    for s in fs["predecessor_grant_seals"].as_array().ok_or(MIG)? {
        closed_predecessor(
            c,
            s,
            i["operator_min_depth"].as_u64().unwrap_or(1),
            &i["predecessor_seal_spend_hints"],
            &b["predecessor_seal_spend_hints"],
        )?
    }
    let accept = i
        .get("dest_accept_stmt")
        .filter(|v| !v.is_null())
        .unwrap_or(&b["dest_accept_stmt"]);
    let verify_accept = |overlay: &mut Journal| -> Check {
        statement(dst.clone(), accept, "migration-accept", p, dest, overlay)?;
        if &accept["payload"]["subject"]["source_executor"] != source
            || accept["payload"]["subject"]["fencing_statement_id"] != object_id(&f["payload"])
        {
            return Err(MIG.into());
        }
        Ok(())
    };
    let h = i
        .get("holder_assent")
        .filter(|v| !v.is_null())
        .unwrap_or(&b["holder_assent"]);
    check_object(h, "seallink-assent/1", i).map_err(migration_error)?;
    let hp = &h["payload"];
    let now = natural(&c["now"], MIG)?;
    let issued = natural(&hp["issued_at"], MIG)?;
    let expires = natural(&hp["expires_at"], MIG)?;
    chain_binding(hp, i)?;
    if hp["target_type"] != "seallink-migration/1"
        || hp["target_id"] != object_id(p)
        || hp["party_name"] != holder["name"]
        || issued > now
        || expires <= now
        || expires - issued > 259200
    {
        return Err(MIG.into());
    }
    holder_ctx["expected_owner_policy"] = holder["owner_policy"].clone();
    holder_ctx["expected_registration"] = holder["registration"].clone();
    holder_ctx["name"] = holder["name"].clone();
    holder_ctx["check_manifest"] = json!(false);
    let status = origin::resolve(&holder_ctx)?;
    let height = natural(&c["tip_height"], MIG)?;
    if status.origin_capacity == Some("ward") {
        origin::verify_ward(&holder_ctx, h, holder, "custody_change", height, now)
            .map_err(migration_error)?;
    } else {
        if h.get("guardian_approvals").is_some() {
            return Err(MIG.into());
        }
        let mut signer = holder.clone();
        signer["role_policy"] = h["signatures"]["policy"].clone();
        let authority = origin::issuer(&holder_ctx, h, &signer, "grant", height, false);
        if matches!(&authority, Err(code) if code == "CRED_ISSUER_CLOSED")
            && verify_accept(&mut staged.plan()).is_ok()
        {
            // Only the authenticated closure is published on refusal. Successful
            // fence/accept statement-head proposals belong to activation.
            let breaks = origin::checkpoint_breaks(&holder_ctx, h, "grant", &signer)?;
            if let Some(cutoff) = origin::compromise_cutoff(&holder_ctx, &signer, "grant", &breaks)?
            {
                let subject = json!({"subject_kind":"role","role":"grant","name":holder["name"],
                    "registration":holder["registration"],"policy_sha256":object_id(&signer["role_policy"]),"cutoff_height":cutoff});
                let mut closures = journal.plan();
                closures.record_closure(&json!({"subject":subject,"cause":"CRED_ISSUER_CLOSED",
                    "observed_height":height,"observed_at":now}))?;
                journal.commit_plan(&closures)?;
            }
        }
        authority.map_err(migration_error)?;
    }
    holder_ctx["check_manifest"] = json!(true);
    holder_ctx["record_head"] = json!(false);
    let hres = origin::resolve(&holder_ctx)?;
    if !hres.manifest.as_ref().is_some_and(|m| {
        array(&m["providers"]).iter().any(|pr| {
            pr["label"] == p["label"]
                && pr["service_type"] == p["service_type"]
                && &pr["provider"] == dest
        })
    }) {
        return Err("SERVICE_PROVIDER_UNBOUND".into());
    }
    holder_ctx["journal"] = staged.domain_seed();
    if let Some(body) = crate::identity::manifest_body(
        &holder_ctx,
        &hres,
        hres.manifest.as_ref().ok_or("MANIFEST_UNAVAILABLE")?,
        &hres.anchoring_txid,
    )? {
        staged.append("manifest-head", &body)?;
    }
    verify_accept(&mut staged)?;
    let applied = json!({
        "migration_id":p["migration_id"], "holder_name":holder["name"], "holder_registration":holder["registration"], "source_registration":source["registration"],
        "service_type":p["service_type"], "label":p["label"], "source_name":source["name"],
        "source_journal_pos":b["source_journal_pos"],
        "inventory_sha256":p["inventory_sha256"], "recorded_at":now
    });
    if array(&i["journal"]["migrations_applied"])
        .iter()
        .any(|old| {
            old == &p["migration_id"]
                || !migration_fresh(&[json!({"kind":"migration-applied","body":old})], &applied)
        })
        || !migration_fresh(journal.entries(), &applied)
    {
        return Err(MIG.into());
    }
    staged.append("migration-applied", &applied)?;
    journal.commit_plan(&staged)?;
    Ok("ADMIT")
}

/// SPEC-07 §2: IDs are global; a watermark is scoped to the particular service label.
pub(crate) fn migration_fresh(entries: &[Value], body: &Value) -> bool {
    let Some(pos) = body["source_journal_pos"].as_u64() else {
        return false;
    };
    entries
        .iter()
        .filter(|e| e["kind"] == "migration-applied")
        .all(|e| {
            let old = &e["body"];
            old["migration_id"] != body["migration_id"]
                && ([
                    "holder_name",
                    "holder_registration",
                    "service_type",
                    "label",
                    "source_name",
                    "source_registration",
                ]
                .iter()
                .any(|k| old[*k] != body[*k])
                    || old["source_journal_pos"].as_u64().is_some_and(|p| pos > p))
        })
}
pub(crate) fn cap_narrows(child: &Value, parent: &Value, cfg: &Value) -> bool {
    if child["target"] != parent["target"] || child["action"] != parent["action"] {
        return false;
    }
    if parent["where"].as_object().is_some_and(|map| {
        let profile = wire::action_profile(&child["action"], cfg);
        map.iter().any(|(k, p)| {
            let arg_type = profile.as_ref().and_then(|p| p["arg_types"][k].as_str());
            child["where"]
                .get(k)
                .is_none_or(|c| !crate::constraints::narrows(c, p, arg_type))
        })
    }) {
        return false;
    }
    array(&parent["quotas"]).iter().all(|pq| {
        array(&child["quotas"]).iter().any(|cq| {
            ["kind", "resource", "unit", "window"]
                .iter()
                .all(|k| cq[k] == pq[k])
                && cq["max"]
                    .as_str()
                    .and_then(|v| v.parse::<u64>().ok())
                    .zip(pq["max"].as_str().and_then(|v| v.parse::<u64>().ok()))
                    .is_some_and(|(a, b)| a <= b)
        })
    })
}
fn nested_window(inner: &Value, outer: &Value) -> bool {
    inner["not_before_height"].as_u64() >= outer["not_before_height"].as_u64()
        && outer["not_after_height"]
            .as_u64()
            .is_none_or(|end| inner["not_after_height"].as_u64().is_some_and(|h| h <= end))
}
fn participant(c: &Value, actor: &Value, policy: &Value) -> Option<usize> {
    array(&c["parties"]).iter().position(|p| {
        if let Some(v) = p.get("name_pin") {
            *v == pin(actor)
        } else {
            !policy.is_null() && &p["signing_policy"] == policy
        }
    })
}
fn contract(i: &Value, p: &Value, ctx: &Value, j: &Journal) -> Check {
    const TERMS: &str = "CONTRACT_TERMS_MISMATCH";
    let Some(id) = p.get("contract_id") else {
        return Ok(());
    };
    let mut target = id;
    let mut layers = vec![];
    for label in ["contract", "framework_contract"] {
        if j.closures.values().any(|b| {
            b["subject"]["subject_kind"] == "contract" && &b["subject"]["subject_id"] == target
        }) {
            return Err("SEAL_SPENT".into());
        }
        let c = ctx.get(label).ok_or("CONTRACT_NOT_PRESENTED")?;
        check_object(c, "seallink-contract/1", i)?;
        chain_binding(c, i)?;
        if target != &object_id(c) {
            return Err("CONTRACT_ID_MISMATCH".into());
        }
        if c["window"]["not_after_unix"]
            .as_u64()
            .is_some_and(|t| i["chain"]["now"].as_u64().is_some_and(|now| now >= t))
        {
            return Err("GRANT_WINDOW_CLOSED".into());
        }
        if label == "framework_contract" && c["config_sha256"] != ctx["contract"]["config_sha256"] {
            return Err("CONTRACT_CONFIG_MISMATCH".into());
        }
        layers.push((label, c));
        if let Some(fw) = c.get("framework_id") {
            if label == "framework_contract" {
                return Err(TERMS.into());
            }
            target = fw
        } else {
            break;
        }
    }
    for (label, c) in layers {
        let mut q = i.clone();
        q["contract"] = c.clone();
        q["assents"] = ctx[if label == "contract" {
            "contract_assents"
        } else {
            "framework_assents"
        }]
        .clone();
        origin::run("contract_assents", &q)?;
        let seal = c.get("seal").ok_or("CONTRACT_SEAL_MISSING")?;
        let txid = seal["txid"].as_str().ok_or("CONTRACT_SEAL_MISSING")?;
        let tx = &i["chain"]["txs"][txid];
        let output = ledger::output(tx, natural(&seal["vout"], "CONTRACT_SEAL_MISSING")?)
            .ok_or("CONTRACT_SEAL_MISSING")?;
        let spk = ledger::compile(&seal["script_policy"])
            .map_err(|_| "CONTRACT_SEAL_MISSING")?
            .0;
        if output["script_pubkey_hex"] != hex::encode(spk) {
            return Err("CONTRACT_SEAL_MISSING".into());
        }
        q["seal"] = seal.clone();
        ledger::run("seal", &q)?;
        let inner = if label == "contract" {
            p
        } else {
            &ctx["contract"]["window"]
        };
        if !nested_window(inner, &c["window"]) {
            return Err(TERMS.into());
        }
        let r = &p["recipient"];
        let rpol = if r["mode"] == "key" {
            json!({"m":1,"pks":[r["key"]]})
        } else {
            r["policy"].clone()
        };
        let issuer = participant(c, &p["issuer"], &p["issuer"]["role_policy"]);
        let recipient = participant(c, r, &rpol);
        if issuer.is_none() || recipient.is_none() || issuer == recipient {
            return Err(TERMS.into());
        }
        let mut caps = vec![];
        let disclosures = &ctx[if label == "contract" {
            "disclosed_clauses"
        } else {
            "framework_disclosed_clauses"
        }];
        for idx in array(&c["machine_clause_indices"]) {
            let n = natural(idx, TERMS)? as usize;
            let d = &disclosures[n.to_string()];
            let clause = &d["clause"];
            let salt = hex::decode(d["salt_hex"].as_str().ok_or(TERMS)?).map_err(|_| TERMS)?;
            if salt.len() != 32
                || c["clause_commitments"][n]
                    != hex::encode(tagged("seallink-clause/1", &[salt, jcs(clause)].concat()))
                || wire::schema("schemas/contract.schema.json#/$defs/ClauseObject", clause).is_err()
            {
                return Err(TERMS.into());
            }
            let mt = clause.get("machine_terms").ok_or(TERMS)?;
            if !nested_window(p, mt) {
                return Err(TERMS.into());
            }
            if mt
                .get("config_sha256")
                .is_some_and(|h| h != &c["config_sha256"])
            {
                return Err("CONTRACT_CONFIG_MISMATCH".into());
            }
            caps.extend(array(&mt["capabilities"]));
        }
        if !array(&c["machine_clause_indices"]).is_empty()
            && !array(&p["capabilities"]).iter().all(|cap| {
                caps.iter()
                    .any(|pc| cap_narrows(cap, pc, &i["executor_cfg"]))
            })
        {
            return Err(TERMS.into());
        }
        if c.get("config_sha256")
            .is_some_and(|hash| hash != &ctx["runtime_config_sha256"])
        {
            return Err("CONTRACT_CONFIG_MISMATCH".into());
        }
    }
    Ok(())
}
fn screening(p: &Value, pol: &Value, peer: &Value) -> Check {
    let id = peer["peer_id"].as_str().ok_or(FED)?;
    if !array(&pol["trusted_peers"]).contains(&json!(id)) {
        return Err(FED.into());
    }
    let r = &p["recipient"];
    match r["mode"].as_str() {
        Some("name") if r["name"] == id => {}
        Some("key" | "group") => {
            let policy = if r["mode"] == "key" {
                let mut v = json!({"m":1,"pks":[r["key"]]});
                for k in ["alg", "rp_id"] {
                    if let Some(a) = r.get(k) {
                        v[k] = a.clone()
                    }
                }
                v
            } else {
                r["policy"].clone()
            };
            if pol["trusted_peer_keys"][id] != policy {
                return Err(FED.into());
            }
        }
        _ => return Err(FED.into()),
    }
    Ok(())
}
fn federation_capabilities(p: &Value, pol: &Value, screening: bool) -> Check {
    if p.get("delegate").is_some() {
        return Err(FED.into());
    }
    static ACTIONS: LazyLock<Value> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../contract/registry/actions.json"))
            .expect("actions registry")
    });
    for cap in p["capabilities"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or(FED)?
    {
        let action = array(&ACTIONS["actions"])
            .iter()
            .find(|a| a["action"] == cap["action"])
            .ok_or(FED)?;
        if action["mechanical"] == true && p.get("terms_text").is_some() {
            return Err("GRANT_TEXT_FORBIDDEN".into());
        }
        if action["external_mutation"] != false
            || (screening
                && (array(&cap["quotas"]).is_empty()
                    || array(&cap["quotas"]).iter().any(|q| {
                        q["max"]
                            .as_str()
                            .and_then(|s| s.parse::<u64>().ok())
                            .is_none_or(|max| {
                                max == 0
                                    || pol["max_screening_cap"]
                                        .as_u64()
                                        .is_some_and(|limit| max > limit)
                            })
                    })))
        {
            return Err(FED.into());
        }
    }
    Ok(())
}
fn pii(i: &Value, p: &Value, pol: &Value, peer: &Value, j: &mut Journal) -> Outcome {
    let r = &p["recipient"]["name"];
    let fields = pol.get("disclosure_fields").ok_or(FED)?;
    let valid_fields = fields.as_object().is_some_and(|m| {
        !m.is_empty()
            && m.iter().all(|(k, v)| {
                !k.is_empty()
                    && !k.chars().any(|c| {
                        c.is_control()
                            || matches!((c as u32) & 0xffff, 0xfffe | 0xffff)
                            || (0xfdd0..=0xfdef).contains(&(c as u32))
                    })
                    && wire::schema("schemas/common.schema.json#/$defs/Hex64", v).is_ok()
            })
    });
    if pol
        .get("trusted_peers")
        .is_some_and(|peers| !array(peers).contains(&peer["peer_id"]))
    {
        return Err(FED.into());
    }
    if !valid_fields
        || p["recipient"]["mode"] != "name"
        || peer["peer_id"] != *r
        || peer
            .get("disclosure_fields")
            .is_some_and(|requested| requested != fields)
        || peer.get("manifests").is_some_and(|v| !v.is_object())
    {
        return Err(FED.into());
    }
    let cmd = peer
        .get("approval_command")
        .filter(|v| !v.is_null())
        .ok_or(FED)?;
    check_object(cmd, "seallink-owner-command/1", i)?;
    let cp = &cmd["payload"];
    let a = &cp["arguments"];
    let hops = array(&peer["route_hops"]);
    let body = json!({"fields":fields,"holder":pol["trust_root_pin"]["name"],"recipient":r,"vault":pol["local_executor_name"]});
    if cp["command"] != "approve-pii-disclosure"
        || cp["level"] != 2
        || cp["target_executor"] != pol["local_executor_name"]
        || a["grant_id"] != object_id(p)
        || a["recipient_name"] != *r
        || a["route_mode"] != "direct"
        || a["fields_sha256"] != hex::encode(tagged("seallink-pii-disclosure/1", &jcs(&body)))
        || peer
            .get("fields_sha256")
            .is_some_and(|f| f != &a["fields_sha256"])
        || hops.len() != 1
        || hops[0]["actor"] != *r
        || !matches!(
            hops[0]["role"].as_str(),
            Some("counterparty" | "recipient" | "direct_recipient")
        )
    {
        return Err(FED.into());
    }
    let mut q = i.clone();
    for k in ["manifests", "device_proof"] {
        if let Some(v) = peer.get(k) {
            q[k] = v.clone()
        }
    }
    let holder = &pol["trust_root_pin"];
    let resolved = resolve_pin(&q, &holder["name"], holder, &Value::Null, true)?;
    q["owner_manifest"] = resolved.manifest.ok_or("MANIFEST_UNAVAILABLE")?;
    q["command"] = cmd.clone();
    q["trust_root_pin"] = pol["trust_root_pin"].clone();
    q["expected_target_executor"] = pol["local_executor_name"].clone();
    for field in ["expected_rp_id", "expected_hosts", "allowed_fido2_origins"] {
        if let Some(value) = pol.get(field) {
            q[field] = value.clone();
        }
    }
    q["is_foreign_service"] = json!(false);
    crate::identity::durable("owner_command", &q, j)
}
/// Authenticate the counterpart independently of an observed revocation.
fn peer_authenticated(q: &Value, p: &Value, pol: &Value, peer: &Value, journal: &Journal) -> bool {
    if peer["phase"] == "screening" {
        screening(p, pol, peer).is_ok()
    } else {
        pii(q, p, pol, peer, &mut journal.plan()).is_ok()
    }
}

fn reserve_screening(c: &Value, p: &Value, peer: &Value, journal: &mut Journal) -> Check {
    let gid = object_id(p);
    let now = natural(&c["now"], FED)?;
    let tip = natural(&c["tip_height"], FED)?;
    let anchor = natural(&p["not_before_height"], FED)?;
    let scope = format!("own:{gid}");
    let mut reservations = BTreeMap::new();
    let mut exhausted = false;
    for cap in array(&p["capabilities"]) {
        for q in array(&cap["quotas"]) {
            let key = object_id(&json!([q["kind"], q["resource"], q["unit"], q["window"]]));
            let max = q["max"]
                .as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(FED)?;
            let window = q["window"].as_str().ok_or(FED)?;
            let bucket = if window == "term" {
                "term".to_owned()
            } else {
                let (unit, width) = window.split_once(':').ok_or(FED)?;
                let width = width.parse::<u64>().ok().filter(|n| *n > 0).ok_or(FED)?;
                match unit {
                    "seconds" => {
                        if journal.watermarks.get(&key).is_some_and(|w| *w > now) {
                            return Err("QUOTA_CLOCK_REGRESSION".into());
                        }
                        format!("sec:{}", now / width * width)
                    }
                    "blocks" => format!("blk:{}", anchor + (tip - anchor) / width * width),
                    _ => return Err(FED.into()),
                }
            };
            let used = journal
                .balances
                .get(&(scope.clone(), key.clone(), bucket.clone()))
                .copied()
                .unwrap_or(0);
            exhausted |= used >= max;
            reservations.entry(key).or_insert_with(|| json!({"account":"own","grant_id":gid,"quota_kind":q["kind"],"resource":q["resource"],"unit":q["unit"],"window":window,"bucket_id":bucket,"amount":"1"}));
        }
    }
    if exhausted || reservations.len() > 64 {
        return Err("QUOTA_EXCEEDED".into());
    }
    let lines = reservations.into_values().collect::<Vec<_>>();
    // Separate successive calls against the same grant and bind them to the witnessed head.
    let nonce = object_id(&json!([gid, peer["peer_id"], journal.head]));
    let invocation = object_id(&json!([gid, nonce]));
    journal.append("reservation",&json!({"grant_id":gid,"invocation_id":invocation,"nonce":nonce,
        "action":p["capabilities"][0]["action"],"recorded_at":now,"expires_at":now,"reservations":lines}))
}

fn federation(i: &Value, shared: Option<&mut Journal>) -> Outcome {
    let pol = &i["policy"];
    let peer = &i["peer_ctx"];
    let grant = &i["grant"];
    let p = &grant["payload"];
    let c = &i["chain"];
    let phase = peer["phase"].as_str().ok_or(FED)?;
    // SPEC-07 §3 requires the presented grant's issuer to match the local pin.
    // A delegated child has only a parent reference (grant.schema.json), not an issuer.
    if !["pii_disclosure", "screening"].contains(&phase)
        || !p["issuer"].is_object()
        || pol["trust_root_pin"] != pin(&p["issuer"])
    {
        return Err(FED.into());
    }
    check_object(grant, "seallink-grant/1", i)?;
    chain_binding(p, i)?;
    ledger::observation(i)?;
    let mut local = None;
    let journal = crate::identity::live_journal(i, shared, &mut local)?;
    if p["executor"].is_null() {
        return Err(FED.into());
    }
    let rev = &p["revocation"];
    let s = &rev["seal"];
    if rev["mode"] != "seal" || rev["kind"] != "revocable" {
        return Err(FED.into());
    }
    let tip = natural(&c["tip_height"], "CHAIN_UNHEALTHY")?;
    let recent = c["blocks"]
        .get(p["recent_block"].as_str().ok_or("CHAIN_RECENCY_INVALID")?)
        .and_then(Value::as_u64)
        .ok_or("CHAIN_RECENCY_INVALID")?;
    let gid = object_id(p);
    let issuer = &p["issuer"];
    let seal_pin = json!({"txid":s["txid"],"vout":s["vout"]});
    for b in journal.closures.values() {
        let sub = &b["subject"];
        match sub["subject_kind"].as_str() {
            Some("grant") if sub["subject_id"] == gid => return Err("GRANT_CLOSED".into()),
            Some("seal") if sub["outpoint"] == seal_pin => return Err("SEAL_SPENT".into()),
            Some("role")
                if sub["name"] == issuer["name"]
                    && sub["registration"] == issuer["registration"]
                    && sub["role"] == "grant"
                    && sub["policy_sha256"] == object_id(&issuer["role_policy"]) =>
            {
                if b["cause"] == "NAME_ROLE_CHANGED"
                    && sub["retired_before_height"]
                        .as_u64()
                        .is_some_and(|h| recent < h)
                {
                    return Err("NAME_ROLE_CHANGED".into());
                }
                if b["cause"] == "CRED_ISSUER_CLOSED"
                    && sub["cutoff_height"].as_u64().is_some_and(|h| h <= tip)
                {
                    return Err("CRED_ISSUER_CLOSED".into());
                }
            }
            _ => {}
        }
    }
    if tip < natural(&p["not_before_height"], "GRANT_WINDOW_CLOSED")?
        || tip >= natural(&p["not_after_height"], "GRANT_WINDOW_CLOSED")?
        || recent > natural(&p["not_before_height"], "GRANT_WINDOW_CLOSED")?
        || p["not_after_unix"]
            .as_u64()
            .is_some_and(|t| c["now"].as_u64().is_none_or(|now| now >= t))
    {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    // Each configured alias independently binds the concrete grant executor.
    let mut effective_pol = pol.clone();
    for (field, local) in [
        ("name", "local_executor_name"),
        ("key", "local_executor_key"),
    ] {
        let values = [
            pol.get(local),
            pol["local_executor"].get(field),
            pol["executor_cfg"].get(field),
        ];
        let mut configured = values.into_iter().flatten();
        let first = configured
            .next()
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or(FED)?;
        if &p["executor"][field] != first || configured.any(|v| v != first) {
            return Err("GRANT_EXECUTOR_MISMATCH".into());
        }
        effective_pol[local] = first.into();
    }
    let pol = &effective_pol;
    let mut q = i.clone();
    for k in ["origin_bundle", "origin_bundles_by_oid", "manifests"] {
        if let Some(v) = peer.get(k) {
            q[k] = v.clone()
        }
    }
    if let Some(b) = peer.get("issuer_origin_bundle") {
        q["origin_bundle"] = b.clone();
    }
    let ward = !grant["guardian_approvals"].is_null();
    if ward {
        if phase == "pii_disclosure" {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
        }
        q = origin::scope_bundle(&q, &issuer["name"], &issuer["registration"]);
        let mut holder = q.clone();
        holder["name"] = issuer["name"].clone();
        holder["expected_registration"] = issuer["registration"].clone();
        holder["expected_owner_policy"] = issuer["owner_policy"].clone();
        match origin::resolve(&holder)?.origin_capacity {
            Some("ward") => {}
            Some("autonomous") => return Err("GUARDIAN_QUORUM_UNMET".into()),
            _ => return Err("ORIGIN_UNVERIFIED".into()),
        }
        crate::journal::ward_approval(&q, grant)?;
    } else {
        // Wire validation authenticated the envelope against its embedded policy.
        // Bind that signer to the claimed issuer before acting on origin status.
        if grant["signatures"]["policy"] != issuer["role_policy"] {
            return Err("WIRE_SIGNATURE".into());
        }
        q["check_role"] = json!("grant");
        q["presented_role_policy"] = issuer["role_policy"].clone();
        q["recent_block_height"] = json!(recent);
        let mut staged = journal.plan();
        if let Err(cause) = crate::journal::live_grant_role(&q, grant, recent, &mut staged) {
            if peer_authenticated(&q, p, pol, peer, journal) {
                journal.commit_plan(&staged)?;
            }
            return Err(cause);
        }
    }
    let required = i["operator_min_depth"]
        .as_u64()
        .unwrap_or(1)
        .max(p["min_depth"].as_u64().unwrap_or(1));
    q["required_depth"] = json!(required);
    let mut staged = journal.plan();
    let seal_result = crate::identity::live_seal(&q, s, Some(&mut staged));
    if matches!(&seal_result, Err(e) if e == "SEAL_SPENT") {
        if peer_authenticated(&q, p, pol, peer, journal) {
            journal.commit_plan(&staged)?;
        }
        return Err("SEAL_SPENT".into());
    }
    let txid = peer["issuance_txid"]
        .as_str()
        .ok_or("CHAIN_FRAME_INVALID")?;
    q.as_object_mut().unwrap().remove("check_role");
    if p["recipient"]["mode"] == "name" {
        let r = &p["recipient"];
        let mut rc = q.clone();
        if let Some(b) = peer.get("recipient_origin_bundle") {
            rc["origin_bundle"] = b.clone();
        } else {
            rc.as_object_mut().unwrap().remove("origin_bundle");
        }
        resolve_pin(&rc, &r["name"], r, &Value::Null, false)?;
    }
    let tx = &c["txs"][txid];
    let h = confirmed_height(c, tx).ok_or("CHAIN_FRAME_INVALID")?;
    let mut prep = json!({"type":"seallink-issuance/1","grant_id":gid,"grant_content_addr":object_id(grant),"genesis":p["genesis"]});
    if let Some(id) = p.get("contract_id") {
        prep["contract_id"] = id.clone()
    }
    let frame = ledger::frame_from_tx(tx)?;
    let digest = hex::encode(signing_digest(&prep));
    let anchored = match frame["action"].as_str() {
        Some("0x01") => frame["commitment"] == digest,
        Some("0x02") if p.get("parent").is_none() => {
            let proof = &peer["batch_proof"];
            proof["leaf_digest"] == digest
                && frame["commitment"]
                    .as_str()
                    .is_some_and(|r| ledger::batch_verify(proof, r))
        }
        _ => false,
    };
    if !anchored {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    if h <= recent || h - recent > 432 {
        return Err("CHAIN_RECENCY_INVALID".into());
    }
    if tip - h + 1 < required {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    let vout = natural(&s["vout"], "CHAIN_TX_CONSTRUCTION")?
        .checked_add(1)
        .ok_or("CHAIN_TX_CONSTRUCTION")?;
    if !array(&tx["inputs"])
        .iter()
        .any(|x| x["prev_txid"] == s["txid"] && x["prev_vout"] == vout)
    {
        return Err("CHAIN_TX_CONSTRUCTION".into());
    }
    ledger::witness_profile(c, tx)?;
    let seal_txid = s["txid"].as_str().ok_or("CHAIN_TX_CONSTRUCTION")?;
    ledger::funding_heights(c, tx, h, &[(seal_txid, vout)])?;
    let seal_tx = &c["txs"][seal_txid];
    ledger::witness_profile(c, seal_tx)?;
    ledger::funding_heights(
        c,
        seal_tx,
        confirmed_height(c, seal_tx).ok_or("CHAIN_TX_CONSTRUCTION")?,
        &[],
    )?;
    let mut historical = q.clone();
    historical["at_height"] = json!(h);
    historical["name"] = issuer["name"].clone();
    historical["expected_registration"] = issuer["registration"].clone();
    historical["expected_owner_policy"] = issuer["owner_policy"].clone();
    let r = if ward {
        origin::resolve(&historical)
    } else {
        origin::resolve_party(&historical)
    }?;
    let expiry = if c["network"] == "regtest" { 30 } else { 36000 };
    if p["not_after_height"]
        .as_u64()
        .is_none_or(|end| end > r.height.saturating_add(expiry))
    {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    seal_result?;
    contract(i, p, peer, journal)?;
    federation_capabilities(p, pol, phase == "screening")?;
    if phase == "screening" {
        screening(p, pol, peer)?;
        reserve_screening(c, p, peer, &mut staged)?;
        journal.commit_plan(&staged)?;
        return Ok("ADMIT");
    }
    pii(&q, p, pol, peer, &mut staged)?;
    journal.commit_plan(&staged)?;
    Ok("ADMIT")
}
pub fn run(runner: &str, i: &Value) -> Outcome {
    if i["expect_zero_writes"] == true {
        // Observe a real journal through the domain call. If its seed is invalid,
        // the verifier determines its normal refusal precedence.
        if let Ok(mut journal) = Journal::from_seed(&i["journal"], i) {
            let before = (journal.pos, journal.head.clone());
            let result = with_journal(runner, i, Some(&mut journal));
            if before != (journal.pos, journal.head) {
                return Err(crate::journal::step_diagnostic(
                    crate::observed(result),
                    "zero writes required".into(),
                ));
            }
            return result;
        }
    }
    with_journal(runner, i, None)
}
pub(crate) fn with_journal(runner: &str, i: &Value, j: Option<&mut Journal>) -> Outcome {
    let module = match runner {
        "migration" => "service-migration",
        "federation" => "federated-screening",
        _ => return Err(unsupported(runner)),
    };
    if !array(&i["enabled_modules"]).contains(&json!(module)) {
        return Err("ACTION_UNSUPPORTED".into());
    }
    if runner == "migration" {
        migration(i, j)
    } else {
        federation(i, j)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_rejects_invisible_and_filesystem_aliases() {
        let allowed =
            |path, media| portable(&json!({"path":path,"media_type":media,"size_bytes":"1"}));
        for path in [
            "notes:secret",
            "mail/ .. /ok.txt",
            "profile/doc\u{200b}.txt",
            "key.ppk",
            "ID_ED25519_SK",
            "key.pk8",
            "entry\u{00a0}.md",
        ] {
            assert!(!allowed(path, "text/plain"), "{path}");
        }
        assert!(!allowed("notes", "text/plain; charset=x\u{85}"));
        assert!(!allowed("notes", "APPLICATION/PKCS8-ENCRYPTED; x=1"));
        assert!(allowed("public notes/notice.md", "text/markdown"));
    }

    #[test]
    fn migration_checks_normalized_filename_and_base_media_type() {
        let accepts = |path: &str, media_type: &str| {
            portable(&json!({
                "path":path, "media_type":media_type, "size_bytes":"5"
            }))
        };
        for name in ["wallet.dat", "id_rsa", "id_ed25519", "id_ecdsa"] {
            assert!(!accepts(
                &format!("mail/{} .", name.to_uppercase()),
                "text/plain"
            ));
        }
        assert!(!accepts("notes/entry", " Application/PKCS8 ; x=1"));
        assert!(accepts("notes/keys_summary.txt", "text/plain; name=id_rsa"));
    }
}
