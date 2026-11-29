//! Trace ingestion and evidence checks. Never treat a supplied future journal or receipt
//! as a state transition observed by this implementation.
use crate::{harness::Checks, wire};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

fn artifacts(v: &Value, path: &str, count: &mut usize, errors: &mut Vec<String>) {
    if let (Some(obj), Some(jcs)) = (
        v.get("object"),
        v.get("canonical_jcs").and_then(Value::as_str),
    ) {
        *count += 1;
        let bytes = wire::canonical(obj);
        if bytes != jcs.as_bytes() {
            errors.push(format!("{path}: canonical bytes"))
        }
        let pred = |field: &str, data: Vec<u8>, errors: &mut Vec<String>| {
            if let Some(expected) = v.get(field) {
                if expected.as_str() != Some(hex::encode(data).as_str()) {
                    errors.push(format!("{path}: {field}"))
                }
            }
        };
        let payload = obj.get("payload").unwrap_or(obj);
        let body = wire::canonical(payload);
        pred("content_addr", Sha256::digest(&bytes).to_vec(), errors);
        pred("object_id", Sha256::digest(&body).to_vec(), errors);
        if v.get("signing_digest").is_some() {
            if let Some(t) = payload["type"].as_str() {
                pred("signing_digest", wire::tagged(t, &body), errors)
            } else {
                errors.push(format!("{path}: missing signing domain"))
            }
        }
        return;
    }
    if let Some(a) = v.as_array() {
        for (i, sub) in a.iter().enumerate() {
            artifacts(sub, &format!("{path}/{i}"), count, errors)
        }
    }
    if let Some(o) = v.as_object() {
        for (k, sub) in o {
            artifacts(sub, &format!("{path}/{k}"), count, errors)
        }
    }
}

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
type V = Value;
type R = Result<(), String>;
fn list(v: &V) -> &[V] {
    v.as_array().map(|x| x.as_slice()).unwrap_or_default()
}
fn must(ok: bool, msg: &str) -> R {
    if ok { Ok(()) } else { Err(msg.into()) }
}
fn obs(r: Option<Result<String, String>>) -> Result<String, String> {
    r.unwrap_or_else(|| {
        Err("UNIMPLEMENTED: verifier reached a stage with no state transition".into())
    })
}
fn verdict(got: Result<String, String>, want: &V, refusal: &V) -> R {
    match got {
        Ok(s) if want == &s && refusal.is_null() => Ok(()),
        Err(s) if want == "REFUSE" && refusal == &s => Ok(()),
        other => Err(format!("expected {want}/{refusal}; observed {other:?}")),
    }
}
fn address(v: &V) -> String {
    hex::encode(Sha256::digest(wire::canonical(v)))
}
fn patch(dst: &mut V, delta: &V) {
    if let Some(fields) = delta.as_object() {
        if !dst.is_object() {
            *dst = json!({})
        };
        for (k, v) in fields {
            patch(&mut dst[k], v)
        }
    } else {
        *dst = delta.clone()
    }
}
fn wrap(v: &V) -> &V {
    v.get("object").unwrap_or(v)
}
fn push(c: &mut Checks, id: &str, r: R) {
    c.push((id.into(), r))
}
fn vrun(root: &Path, r: &str, i: &V) -> Result<String, String> {
    let cfg = crate::harness::config("core", i);
    obs(crate::verifier::run(r, i, &cfg, root))
}
fn txcheck(chain: &V, id: &V, act: &str, commit: &str) -> R {
    let tx = &chain["txs"][id.as_str().ok_or("missing transaction identifier")?];
    if tx.is_null() {
        return Err("anchor transaction absent".into());
    }
    let dec = crate::ledger::decode_frame(
        &hex::decode(tx["opreturn_hex"].as_str().ok_or("missing frame")?)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    must(
        dec["action"] == act && dec["commitment"] == commit,
        "anchor frame mismatch",
    )?;
    crate::verifier::confirmed(chain, tx, 1, "CRED_ANCHOR_MISSING")?;
    must(
        tx.get("opreturns")
            .and_then(V::as_array)
            .is_some_and(|items| {
                let frames: Vec<_> = items
                    .iter()
                    .filter(|f| {
                        f["script_pubkey_hex"]
                            .as_str()
                            .is_some_and(|h| h.starts_with("6a05534c4e4b"))
                    })
                    .collect();
                frames.len() == 1
                    && frames[0]["script_pubkey_hex"] == tx["opreturn_hex"]
                    && frames[0]["value_sat"] == 0
            })
            || tx["outputs"].as_object().is_some_and(|o| {
                o.values()
                    .any(|v| v["script_pubkey_hex"] == tx["opreturn_hex"] && v["value_sat"] == 0)
            }),
        "missing SLNK output amount",
    )
}
// Find the anchored object by its actual frame contents; a lookup miss is not a timestamp.
fn frame_tx(chain: &V, act: &str, id: &str) -> Option<String> {
    chain["txs"].as_object()?.iter().find_map(|(txid, t)| {
        let raw = t["opreturn_hex"].as_str()?;
        let d = crate::ledger::decode_frame(&hex::decode(raw).ok()?).ok()?;
        (d["action"] == act && d["commitment"] == id).then(|| txid.clone())
    })
}
fn bundle02(d: &V) -> V {
    let mut b = json!({"origin":wrap(&d["origin"]),"origin_anchor_txid":d["origin_anchor_txid"],"name_binding":wrap(&d["name_binding"]),"name_binding_txid":d["name_binding_txid"]});
    for k in ["guardian_records", "guardian_assents"] {
        if let Some(a) = d[k].as_array() {
            b[k] = json!(a.iter().map(wrap).collect::<Vec<_>>())
        }
    }
    if d.get("stage_0_initial_activation").is_some() {
        let a = &d["stage_0_initial_activation"];
        let s = &d["stage_1_appointment"];
        b["guardian_records"] = json!([wrap(&a["guardian_record"]), wrap(&s["guardian_record"])]);
        b["guardian_assents"] = json!([wrap(&a["guardian_assent"]), wrap(&s["guardian_assent"])]);
        b["roster_records"] = json!([wrap(&d["roster_transition"]["roster_record"])]);
        b["opened_majority_unix"] =
            d["majority_disclosure"]["majority_obj"]["majority_unix"].clone();
        b["majority_salt_hex"] = d["majority_disclosure"]["salt_hex"].clone();
        b["initial_guardian_disclosures"] =
            json!({"1":{"salt_hex":d["initial_guardian_1_disclosure"]["salt_hex"]}});
    }
    if let Some(v) = d.get("initial_guardian_disclosures") {
        b["initial_guardian_disclosures"] = v.clone()
    }
    b
}
fn trace02(root: &Path, d: &V, c: &mut Checks) {
    let chain = &d["chain_state"];
    let origin = wrap(&d["origin"]);
    let b = bundle02(d);
    let shared = json!({"chain":chain,"origin_bundle":b,"trusted_origin_issuer_pins":d["trusted_origin_issuer_pins"]});
    for (label, tx, act, id) in [
        (
            "issue origin",
            &d["origin_anchor_txid"],
            "0x09",
            address(origin),
        ),
        (
            "bind name",
            &d["name_binding_txid"],
            "0x0c",
            address(wrap(&d["name_binding"])),
        ),
        (
            "initial guardian activates",
            &d["stage_0_initial_activation"]["activation_txid"],
            "0x12",
            address(wrap(&d["stage_0_initial_activation"]["guardian_record"])),
        ),
        (
            "appoint successor",
            &d["stage_1_appointment"]["anchor_txid"],
            "0x0d",
            address(wrap(&d["stage_1_appointment"]["guardian_record"])),
        ),
        (
            "activate successor",
            &d["stage_2_activation"]["activation_txid"],
            "0x0e",
            address(&wrap(&d["stage_1_appointment"]["guardian_record"])["payload"]),
        ),
        (
            "transition roster",
            &d["roster_transition"]["anchor_txid"],
            "0x0f",
            address(wrap(&d["roster_transition"]["roster_record"])),
        ),
    ] {
        push(c, label, txcheck(chain, tx, act, &id))
    }
    for (label, dis, key, want) in [
        (
            "majority",
            &d["majority_disclosure"],
            "majority_obj",
            &origin["payload"]["claims"]["majority_commitment"],
        ),
        (
            "initial guardian",
            &d["initial_guardian_1_disclosure"],
            "name_pin",
            &origin["payload"]["guardian_policy"]["slots"][0]["initial_guardian_commitment"],
        ),
        (
            "disclosed clause",
            &d["machine_clause_0_disclosure"],
            "clause",
            &wrap(&d["contract"])["clause_commitments"][0],
        ),
    ] {
        let result = (|| {
            let mut bytes = hex::decode(dis["salt_hex"].as_str().ok_or("missing salt")?)
                .map_err(|e| e.to_string())?;
            bytes.extend(wire::canonical(&dis[key]));
            let actual = hex::encode(wire::tagged("seallink-clause/1", &bytes));
            must(
                dis["commitment_hex"] == actual && want == &actual,
                "disclosure is not bound to its source commitment",
            )
        })();
        push(c, label, result)
    }
    push(
        c,
        "ward status",
        verdict(
            vrun(root, "origin_status", &shared),
            &json!("ADMIT_WARD"),
            &V::Null,
        ),
    );
    let contract = wrap(&d["contract"]);
    for v in list(&d["assent_verdicts"]) {
        let mut i = shared.clone();
        i["contract"] = contract.clone();
        i["assent"] = wrap(&v["assent"]).clone();
        if let Some(t) = frame_tx(chain, "0x07", &address(contract)) {
            i["contract_anchor_txid"] = t.into()
        }
        let r = verdict(
            vrun(root, "assent", &i),
            &v["expected_verdict"],
            &v["expected_refusal"],
        );
        push(c, v["id"].as_str().unwrap_or("assent"), r)
    }
    let co = &d["co_tenant_same_role_contract"];
    let mut i = shared.clone();
    i["contract"] = wrap(&co["contract"]).clone();
    i["assents"] = json!(list(&co["assents"]).iter().map(wrap).collect::<Vec<_>>());
    if let Some(t) = frame_tx(chain, "0x07", &address(&i["contract"])) {
        i["contract_anchor_txid"] = t.into()
    }
    let co_result = verdict(
        vrun(root, "contract_assents", &i),
        &co["expected_verdict"],
        &V::Null,
    )
    .and_then(|()| {
        let signed: BTreeSet<_> = list(&i["assents"])
            .iter()
            .filter_map(|env| env["payload"]["party_id"].as_str())
            .collect();
        let declared: BTreeSet<_> = list(&i["contract"]["parties"])
            .iter()
            .filter_map(|party| party["party_id"].as_str())
            .collect();
        let published: BTreeSet<_> = list(&co["expected_covered_party_ids"])
            .iter()
            .filter_map(V::as_str)
            .collect();
        must(
            signed == declared && signed == published,
            "party ID coverage differs",
        )
    });
    push(c, "cotenant assents and party coverage", co_result);
    let rec = &d["name_recovery_positive_traces"];
    for (key, both) in [
        ("branch_a_timely_0x10_cancel_restores_b1", false),
        ("branch_b_post_delay_recovery_promotes_b3", true),
    ] {
        let mut i = shared.clone();
        i["chain"] = rec[key]["chain_state"].clone();
        let mut cand = vec![wrap(&rec["candidate_b2"])];
        if both {
            cand.push(wrap(&rec["candidate_b3"]))
        }
        i["origin_bundle"]["recovery_bindings"] = json!(cand);
        let result=vrun(root,"origin_status",&i).and_then(|s|{if s!="ADMIT_WARD"{return Err(format!("unexpected status {s}"))}Err("verified binding/outpoint, cancellation or supersession were not returned by the origin resolver".into())});
        push(c, key, result)
    }
}
fn quantity(v: &V) -> Result<u64, String> {
    v.as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or("GRANT_CHILD_WIDER".into())
}
fn qkey(q: &V) -> Result<String, String> {
    ["kind", "resource", "unit", "window"]
        .iter()
        .map(|k| q[k].as_str().ok_or_else(|| "GRANT_CHILD_WIDER".to_owned()))
        .collect::<Result<Vec<_>, _>>()
        .map(|p| p.join("|"))
}
fn pool(parent: &V) -> Result<V, String> {
    let p = &wrap(parent)["payload"];
    let de = &p["delegate"];
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut ceiling = BTreeMap::new();
    for q in list(&de["pools"]) {
        ceiling.insert(qkey(q)?, quantity(&q["max"])?);
    }
    let mut rootcaps: BTreeMap<String, u64> = BTreeMap::new();
    for cap in list(&p["capabilities"]) {
        for q in list(&cap["quotas"]) {
            let v = rootcaps.entry(qkey(q)?).or_default();
            *v = v
                .checked_add(quantity(&q["max"])?)
                .ok_or("GRANT_CHILD_WIDER")?
        }
    }
    for g in list(&de["groups"]) {
        let rows = list(&g["ranges"])
            .iter()
            .try_fold(0u64, |a, r| a.checked_add(r["count"].as_u64()?))
            .ok_or("GRANT_CHILD_WIDER")?;
        for cap in list(&g["template"]["capabilities"]) {
            for q in list(&cap["quotas"]) {
                let v = totals.entry(qkey(q)?).or_default();
                *v = v
                    .checked_add(
                        rows.checked_mul(quantity(&q["max"])?)
                            .ok_or("GRANT_CHILD_WIDER")?,
                    )
                    .ok_or("GRANT_CHILD_WIDER")?
            }
        }
    }
    for (k, a) in &totals {
        let max = ceiling.get(k).ok_or("GRANT_CHILD_WIDER")?;
        must(
            a <= max && rootcaps.get(k).is_none_or(|r| max <= r),
            "GRANT_CHILD_WIDER",
        )?
    }
    Ok(json!(totals))
}
fn disjoint(parent: &V) -> R {
    let p = &wrap(parent)["payload"];
    let seal = &p["revocation"]["seal"];
    let mut ranges: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
    if let (Some(id), Some(v)) = (seal["txid"].as_str(), seal["vout"].as_u64()) {
        ranges.entry(id).or_default().push((v, v + 2))
    }
    for g in list(&p["delegate"]["groups"]) {
        for r in list(&g["ranges"]) {
            let n = r["count"].as_u64().ok_or("GRANT_ROW_INVALID")?;
            for (id, first) in [("txid", "first"), ("stop_txid", "stop_first")] {
                if let Some(tx) = r[id].as_str() {
                    let start = r[first].as_u64().ok_or("GRANT_ROW_INVALID")?;
                    let end = start.checked_add(n).ok_or("GRANT_ROW_INVALID")?;
                    must(end <= 1u64 << 32, "GRANT_ROW_INVALID")?;
                    ranges.entry(tx).or_default().push((start, end));
                }
            }
        }
    }
    for spans in ranges.values_mut() {
        spans.sort();
        must(
            spans.windows(2).all(|w| w[0].1 <= w[1].0),
            "GRANT_ROW_INVALID",
        )?
    }
    Ok(())
}
fn invoke(
    root: &Path,
    chain: &V,
    cfg: &V,
    j: &mut V,
    g: &[&V],
    inv: &V,
    extra: &V,
) -> Result<String, String> {
    let mut i = json!({"chain":chain,"executor_cfg":cfg,"journal":j,"invocation":wrap(inv),"bundle":{"grants":g,"manifests":chain["manifests"]}});
    patch(&mut i, extra);
    obs(crate::verifier::invoke_with_journal(
        &i,
        &crate::harness::config("core", &i),
        root,
        j,
    ))
}
fn trace03(root: &Path, d: &V, c: &mut Checks) {
    let p = &d["parent_grant"];
    let ct = &d["child_1_trace"];
    let v = &ct["invocation"];
    let chain = &d["initial_chain_state"];
    let ca = &d["station_a_config"];
    let mut j = json!({"journal_id":d["station_a_journal_id"]});
    let mut cj = json!({"journal_id":d["station_a_crash_journal_id"]});
    let grants = [wrap(p), wrap(&d["child_1_single_use"])];
    let g = &grants[1]["payload"];
    let use_id = &ct["use_txid_wrapper"];
    let opts = json!({"use_txid":use_id,"actual_quota_usage":ct["actual_quota_usage"]});
    push(
        c,
        "R8.5 allocation",
        pool(p).and_then(|t| {
            must(
                t == d["r85_aggregate_budget"]["computed_totals"],
                "aggregate mismatch",
            )
        }),
    );
    push(c, "R8.6 ranges", disjoint(p));
    for (k, act) in [
        ("r85_negative_parent", true),
        ("r86_negative_parent", false),
    ] {
        let v = &d[k];
        let result = if act {
            pool(&v["object"]).map(|_| ())
        } else {
            disjoint(&v["object"])
        };
        push(
            c,
            k,
            verdict(
                result.map(|()| "ADMIT".into()),
                &json!("REFUSE"),
                &v["expected_refusal"],
            ),
        )
    }
    for (k, (entry, grant)) in list(&wrap(v)["payload"]["proof_path"])
        .iter()
        .zip(grants.iter())
        .enumerate()
    {
        let payload = &grant["payload"];
        let mut obj = json!({"type":"seallink-issuance/1","genesis":payload["genesis"],"grant_id":address(payload),"grant_content_addr":address(grant)});
        if let Some(contract) = payload.get("contract_id") {
            obj["contract_id"] = contract.clone();
        }
        let target = hex::encode(wire::tagged("seallink-issuance/1", &wire::canonical(&obj)));
        push(
            c,
            &format!("proof path {k}: validate individual issuance"),
            txcheck(chain, &entry["issuance_txid"], "0x01", &target),
        );
    }
    for (id, jr) in [("station A witness", &j), ("crash station witness", &cj)] {
        push(c, id, crate::journal::continuity(jr));
    }
    let invoke1 = |ch: &V, jr: &mut V, inv: &V| invoke(root, ch, ca, jr, &grants, inv, &opts);
    let m = &ct["step_a_mempool_unconfirmed"];
    push(
        c,
        "A: mempool admission",
        verdict(
            invoke1(chain, &mut j, v),
            &m["expected_verdict"],
            &m["expected_refusal"],
        ),
    );
    let mut confirmed = chain.clone();
    patch(&mut confirmed, &d["confirm_use_tx_patch"]);
    let cast = |ch: &V| {
        crate::verifier::seal(
            ch,
            &g["revocation"]["seal"],
            g["min_depth"].as_u64().unwrap_or(1),
            Some((use_id, &json!(address(wrap(v))))),
        )
    };
    push(
        c,
        "A: mempool standalone seal",
        verdict(
            cast(chain).map(|()| "ADMIT".into()),
            &m["expected_verdict"],
            &m["expected_refusal"],
        ),
    );
    push(c, "C: confirmed standalone seal", cast(&confirmed));
    let crash_admit = invoke1(&confirmed, &mut cj, v);
    let crash_result = crash_admit.and_then(|s|{
        must(s=="ADMIT" && list(&cj["entries"]).iter().any(|e|e["kind"]=="reservation"),"no observed Phase-1 reservation")?;
        let cfg=crate::harness::config("core",&V::Null);
        let mut frozen=serde_json::from_slice::<V>(&serde_json::to_vec(&cj).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        let persisted=json!({"journal_id":frozen["journal_id"],"entries":frozen["entries"],"witness_pos":frozen["witness_pos"],"witness_commitment":frozen["witness_commitment"],"write_token_active":true});
        crate::journal::dispatch(root,"replay_journal_tamper",&persisted,&cfg).ok_or("missing replay operation")??;
        let before=frozen["pos"].clone();let after=invoke1(&confirmed,&mut frozen,v);
        verdict(after,&ct["step_b_crash_in_effect_window"]["expected_verdict_after_restart"],&V::Null)?;
        must(before==frozen["pos"],"crash retry produced an extra effect")
    });
    push(c, "B: crash/restart", crash_result);
    let settled = invoke1(&confirmed, &mut j, v).and_then(|s| {
        must(
            s == "ADMIT"
                && list(&j["entries"])
                    .iter()
                    .any(|e| e["kind"] == "reservation"),
            "no observed Phase-1 reservation",
        )?;
        Err("Phase-1 reservation observed but Phase-2 receipt/settlement not completed".into())
    });
    push(c, "C: admission/settlement", settled);
    let bad = &ct["step_d_unauthenticated_replay_rejected"];
    push(
        c,
        "D: unauthenticated replay",
        verdict(
            invoke1(&confirmed, &mut j, &bad["invocation"]),
            &bad["expected_verdict"],
            &bad["expected_refusal"],
        ),
    );
    let cache_before = j.clone();
    let cached = invoke1(&confirmed, &mut j, v).and_then(|s| {
        must(
            s == "ADMIT" && j == cache_before,
            "retry failed or wrote journal state",
        )?;
        let ca =
            ct["step_e_authenticated_replay_same_invocation_id"]["cached_receipt_content_addr"]
                .as_str()
                .ok_or("receipt assertion absent")?;
        must(
            j["receipt_store"]
                .get(ca)
                .is_some_and(|blob| address(blob) == ca),
            "no actual settled receipt at expected address",
        )
    });
    push(c, "E: cached authenticated replay", cached);
    let fresh = &ct["step_f_new_nonce_replay"];
    let mut later = confirmed.clone();
    patch(&mut later, &fresh["chain_patch"]);
    push(
        c,
        "F: different nonce",
        verdict(
            invoke1(&later, &mut j, &fresh["invocation"]),
            &fresh["expected_verdict"],
            &fresh["expected_refusal"],
        ),
    );
    let rollback = &d["atomic_quota_rollback"];
    let opts = json!({});
    let rg = [wrap(p), wrap(&rollback["grant"])];
    let mut journal = json!({"journal_id":d["station_a_rollback_journal_id"]});
    let before = journal.clone();
    let r = invoke(
        root,
        &confirmed,
        ca,
        &mut journal,
        &rg,
        &rollback["invocation"],
        &opts,
    );
    push(
        c,
        "atomic quota rollback",
        verdict(
            r,
            &rollback["expected_verdict"],
            &rollback["expected_refusal"],
        )
        .and_then(|()| must(journal == before, "failed rollback mutated the journal")),
    );
    let mut station_b = json!({"journal_id":d["station_b_journal_id"]});
    let b = &d["child_2_issuer_revocation"];
    for (field, exp) in [
        ("first_invocation", "first_observation_refusal"),
        ("subsequent_invocation", "subsequent_request_refusal"),
    ] {
        let r = invoke(
            root,
            &confirmed,
            &d["station_b_config"],
            &mut station_b,
            &[wrap(p), wrap(&b["grant"])],
            &b[field],
            &json!({"use_txid":b["issuer_branch_1_spend_txid"]}),
        );
        push(c, field, verdict(r, &json!("REFUSE"), &b[exp]))
    }
}
fn linear(root: &Path, d: &V, ward: bool, c: &mut Checks) {
    let mut chain = d["initial_chain_state"].clone();
    let mut j = d["initial_journal_state"].clone();
    push(c, "initial journal", crate::journal::continuity(&j));
    let exec = &d["executor_config"];
    for step in list(&d["steps"]) {
        let label = step["name"].as_str().unwrap_or("unnamed event");
        if let Some(delta) = step.get("chain_patch") {
            patch(&mut chain, delta)
        }
        let grant = wrap(if ward {
            &d[step["grant_ref"].as_str().unwrap_or("")]
        } else {
            &d["grant"]
        });
        let p = &grant["payload"];
        if step.get("expected_seal_refusal").is_some() {
            let cfg = crate::harness::config("core", &V::Null);
            let r = (|| {
                crate::verifier::observation(&chain, &V::Null, &cfg, false)?;
                let observed = crate::verifier::seal(&chain, &p["revocation"]["seal"], 1, None);
                if observed.as_ref().is_err_and(|e| e == "SEAL_SPENT") {
                    let q = &p["revocation"]["seal"];
                    let out = &chain["txs"][q["txid"].as_str().ok_or("seal id")?]["outputs"]
                        [q["vout"].to_string()];
                    let body = json!({"cause":"SEAL_SPENT","observed_at":chain["now"],"observed_height":chain["tip_height"],"spend_txid":out["spent_by_txid"],"subject":{"subject_kind":"grant","subject_id":address(p)}});
                    crate::journal::record_closure(root, &mut j, &body, &cfg)?;
                    let actual = list(&j["entries"])
                        .last()
                        .ok_or("closure did not append an entry")?;
                    must(
                        actual == wrap(&step["journal_write"]["entry"])
                            && j["commitment"] == step["journal_write"]["c_after"],
                        "observed closure differs from trace journal at this position",
                    )?;
                }
                verdict(
                    observed.map(|()| "ADMIT".into()),
                    &json!("REFUSE"),
                    &step["expected_seal_refusal"],
                )
            })();
            push(c, label, r);
            continue;
        }
        let inv = wrap(&step["invocation"]);
        let cfg = crate::harness::config("core", &V::Null);
        let valid = wire::schema_valid(
            root,
            step["profile_args_schema"].as_str().unwrap_or(""),
            &inv["payload"]["arguments"],
        )
        .and_then(|ok| must(ok, "invalid profile arguments"));
        push(c, &format!("{label}/closed profile args"), valid);
        let mut extras = json!({});
        if ward {
            extras["bundle"]["origin_bundle"] = bundle02(d);
            extras["trusted_origin_issuer_pins"] = d["trusted_origin_issuer_pins"].clone();
            extras["raw_message_hex"] =
                hex::encode(d["raw_message_utf8"].as_str().unwrap_or("").as_bytes()).into();
        } else {
            extras["bundle"]["recipient_auth_proof"] =
                d["ledger_state"]["recipient_auth_proof"].clone();
            extras["raw_message_hex"] = d["ledger_state"]["mime_bytes_hex"].clone();
        }
        if let Some(meta) = step.get("actual_message_meta") {
            extras["actual_message_meta"] = meta.clone()
        }
        let before = j.clone();
        let actual = invoke(root, &chain, exec, &mut j, &[grant], inv, &extras);
        let admitted = actual.as_ref().is_ok_and(|s| s == "ADMIT");
        let mut r = verdict(actual, &step["expected_verdict"], &step["expected_refusal"]);
        if admitted && r.is_ok() {
            let writes = step["journal_write"]["entry"].get("object");
            if writes.is_some() && j == before {
                r=Err("invocation returned without an observed reservation; no settlement, authority-frame delivery or receipt replay asserted".into())
            }
        }
        if admitted && r.is_ok() {
            if let Some(expected) = step.get("journal_write") {
                let pos = before["pos"].as_u64().unwrap_or(0) as usize;
                if list(&j["entries"]).get(pos) != Some(wrap(&expected["entry"])) {
                    r = Err("emitted reservation differs from published journal assertion".into());
                }
            }
            if r.is_ok() && step.get("settlement_journal_write").is_some() {
                r = Err("Phase-2 receipt/settlement not observed".into());
            }
        }
        if let Some(rc) = step.get("receipt") {
            push(
                c,
                &format!("{label}/receipt wire"),
                wire::verify(root, &wire::canonical(wrap(rc)), &cfg),
            );
        }
        push(c, label, r);
    }
}
pub fn events(root: &Path, name: &str, doc: &V) -> Checks {
    let mut checks = vec![];
    let mut errors = vec![];
    let mut count = 0;
    artifacts(doc, "", &mut count, &mut errors);
    push(
        &mut checks,
        "canonical artifact integrity",
        if count > 0 && errors.is_empty() {
            Ok(())
        } else {
            Err(format!("{count} artifacts; {}", errors.join("; ")))
        },
    );
    match name.split('-').nth(1) {
        Some("01") => linear(root, doc, false, &mut checks),
        Some("02") => trace02(root, doc, &mut checks),
        Some("03") => trace03(root, doc, &mut checks),
        Some("04") => linear(root, doc, true, &mut checks),
        _ => checks.push((name.into(), Err("unknown trace".into()))),
    }
    checks
}
pub fn suite(root: &Path, name: &str, doc: &Value) -> Checks {
    // One trace is one scenario. Successful independent checks remain visible in
    // the report without inflating the count of passing end-to-end scenarios.
    let all = events(root, name, doc);
    let passed = all.iter().filter(|(_, r)| r.is_ok()).count();
    let err = all
        .iter()
        .filter_map(|(n, r)| r.as_ref().err().map(|e| format!("{n}: {e}")))
        .collect::<Vec<_>>();
    vec![(
        name.into(),
        if err.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{passed}/{} replay checks passed; {}",
                all.len(),
                err.join("; ")
            ))
        },
    )]
}
