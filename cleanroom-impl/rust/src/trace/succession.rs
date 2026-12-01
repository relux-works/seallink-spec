//! RUNNERS §6.2. Each scenario is evaluated against its own supplied snapshot.
use super::{eq, execute, hash, origin_bundle, rows, verdict, wrap};
use crate::{ledger, origin, wire, Outcome};
use serde_json::{json, Value};

fn disclosure(row: &Value, item: &Value, expected: &Value) -> Result<(), String> {
    let mut bytes = wire::unhex(row["salt_hex"].as_str().ok_or("missing salt")?)
        .filter(|b| b.len() == 32)
        .ok_or("invalid salt")?;
    bytes.extend(wire::jcs(item));
    let h = json!(wire::hex(&wire::tagged("seallink-clause/1", &bytes)));
    eq("disclosed commitment", &h, &row["commitment_hex"])?;
    eq("signed commitment", &h, expected)
}
fn disclosures(d: &Value) -> Result<(), String> {
    let o = &wrap(&d["origin"])["payload"];
    let m = &d["majority_disclosure"];
    disclosure(m, &m["majority_obj"], &o["claims"]["majority_commitment"])?;
    let g = &d["initial_guardian_1_disclosure"];
    let slot = rows(&o["guardian_policy"]["slots"])
        .find(|x| x["slot"] == 1)
        .ok_or("missing guardian slot 1")?;
    disclosure(g, &g["name_pin"], &slot["initial_guardian_commitment"])?;
    let clause = &d["machine_clause_0_disclosure"];
    let index = clause["index"].as_u64().ok_or("missing clause index")? as usize;
    let contract = wrap(&d["contract"]);
    if !rows(&contract["machine_clause_indices"]).any(|v| v.as_u64() == Some(index as u64)) {
        return Err("undesignated machine clause".into());
    }
    disclosure(
        clause,
        &clause["clause"],
        &contract["clause_commitments"][index],
    )
}

fn anchor(
    d: &Value,
    txid: &Value,
    script: &Value,
    action: &str,
    commit: String,
) -> Result<(), String> {
    let chain = &d["chain_state"];
    let tx = &chain["txs"][txid.as_str().ok_or("missing anchor txid")?];
    let frame = ledger::frame_in(tx)?.ok_or("missing commitment frame")?;
    eq("announced frame", &tx["opreturn_hex"], script)?;
    eq("action", frame["action"].as_str(), Some(action))?;
    eq(
        "anchored commitment",
        frame["commitment"].as_str(),
        Some(commit.as_str()),
    )?;
    ledger::profile_w(chain, tx).map_err(|err| format!("{action} transaction {}: {err}", txid))
}
fn ordinary_stages(d: &Value) -> Vec<(String, Result<(), String>)> {
    let a = &d["stage_0_initial_activation"];
    let b = &d["stage_1_appointment"];
    let c = &d["stage_2_activation"];
    let r = &d["roster_transition"];
    let pa = &wrap(&a["guardian_record"])["payload"];
    let pb = &wrap(&b["guardian_record"])["payload"];
    let p0 = &d["origin"]["object"]["payload"]["guardian_policy"];
    let mut reports = Vec::new();
    for (label, name, id, script, committed) in [
        (
            "origin",
            "0x09",
            &d["origin_anchor_txid"],
            &d["origin_opreturn_hex"],
            wrap(&d["origin"]),
        ),
        (
            "name binding",
            "0x0c",
            &d["name_binding_txid"],
            &d["name_binding_opreturn_hex"],
            wrap(&d["name_binding"]),
        ),
        (
            "initial activation",
            "0x12",
            &a["activation_txid"],
            &a["opreturn_hex"],
            wrap(&a["guardian_record"]),
        ),
        (
            "appointment",
            "0x0d",
            &b["anchor_txid"],
            &b["opreturn_hex"],
            wrap(&b["guardian_record"]),
        ),
        (
            "CSV activation",
            "0x0e",
            &c["activation_txid"],
            &c["opreturn_hex"],
            pb,
        ),
        (
            "roster",
            "0x0f",
            &r["anchor_txid"],
            &r["opreturn_hex"],
            wrap(&r["roster_record"]),
        ),
    ] {
        reports.push((label.into(), anchor(d, id, script, name, hash(committed))));
    }
    let outputs = (|| {
        let chain = &d["chain_state"];
        for (id, vout, policy, want) in [
            (
                &a["activation_txid"],
                &pa["active_vout"],
                &pa["active_policy"],
                &a["derived_active_outpoint"],
            ),
            (
                &b["anchor_txid"],
                &pb["pending_vout"],
                &pb["pending_policy"],
                &b["derived_pending_outpoint"],
            ),
            (
                &c["activation_txid"],
                &json!(0),
                &pb["active_policy"],
                &c["derived_active_outpoint"],
            ),
        ] {
            let idx = vout.as_u64().ok_or("missing vout")?;
            let outpoint = json!({"txid":id,"vout":idx});
            eq("derived guardian outpoint", &outpoint, want)?;
            let output = &chain["txs"][id.as_str().ok_or("missing anchor txid")?]["outputs"]
                [idx.to_string()];
            eq(
                "guardian script",
                output["script_pubkey_hex"].as_str(),
                Some(wire::hex(&ledger::compile(policy)?.0).as_str()),
            )?;
        }
        let h = a["halt_txid"].as_str().ok_or("missing halt txid")?;
        let mut keys = vec![p0["disposer_pk"].clone(), p0["arbiter_pk"].clone()];
        keys.sort_by_cached_key(wire::jcs);
        let vacant =
            json!({"kind":"branch","template":"both_of_2","keys":{"a":keys[0],"b":keys[1]}});
        eq(
            "halted slot script",
            &chain["txs"][h]["outputs"]["0"]["script_pubkey_hex"],
            &json!(wire::hex(&ledger::compile(&vacant)?.0)),
        )?;
        eq(
            "halted slot outpoint",
            &json!({"txid":h,"vout":0}),
            &a["vacant_after_halt"],
        )?;
        eq(
            "active script",
            Some(wire::hex(&ledger::compile(&pb["active_policy"])?.0).as_str()),
            c["active_script_pubkey_hex"].as_str(),
        )?;
        Ok(())
    })();
    reports.push(("guardian outputs".into(), outputs));
    reports
}
fn attestations(d: &Value, i: &Value) -> Vec<(String, Result<(), String>)> {
    let mut reports = Vec::new();
    for step in rows(&d["assent_verdicts"]) {
        let mut request = i.clone();
        let a = wrap(&step["assent"]);
        request["assent"] = a.clone();
        let actual = execute("assent", &request);
        let result = (|| {
            eq("assent verdict", actual.clone(), verdict(step))?;
            if actual == Outcome::Admit {
                // The successful verifier authenticated the complete approval set.
                let approvals = a["guardian_approvals"]
                    .as_array()
                    .ok_or("missing guardian approval set")?;
                eq(
                    "guardian slots",
                    json!(approvals.iter().map(|v| &v["slot"]).collect::<Vec<_>>()),
                    step["verified_slots"].clone(),
                )?;
                eq(
                    "guardian names",
                    json!(approvals
                        .iter()
                        .map(|v| &v["guardian_name"])
                        .collect::<Vec<_>>()),
                    step["verified_guardians"].clone(),
                )?;
                let verified = origin::trace_projection(&request)
                    .map_err(|e| format!("origin projection: {e:?}"))?;
                eq(
                    "effective roster revision",
                    &verified["revision"],
                    &step["verified_revision"],
                )?;
                eq(
                    "guardian event class",
                    "contract_assent",
                    step["derived_event_class"].as_str().unwrap_or(""),
                )?;
            }
            Ok(())
        })();
        reports.push((step["id"].as_str().unwrap_or("ward assent").into(), result));
    }
    let co = &d["co_tenant_same_role_contract"];
    let mut request = i.clone();
    request["contract"] = wrap(&co["contract"]).clone();
    request["assents"] = rows(&co["assents"]).map(wrap).cloned().collect();
    let result = (|| {
        eq(
            "co-tenant contract",
            execute("contract_assents", &request),
            verdict(co),
        )?;
        let mut ids = rows(&request["assents"])
            .map(|a| a["payload"]["party_id"].clone())
            .collect::<Vec<_>>();
        ids.sort_by_cached_key(wire::jcs);
        eq(
            "covered party IDs",
            json!(ids),
            co["expected_covered_party_ids"].clone(),
        )
    })();
    reports.push(("co-tenant coverage".into(), result));
    reports
}
fn recovery(
    request: &Value,
    branches: &Value,
    initial: &Value,
    key: &str,
    cancel: bool,
) -> Result<(), String> {
    let branch = &branches[key];
    let mut i = request.clone();
    i["chain"] = branch["chain_state"].clone();
    let b2 = wrap(&branches["candidate_b2"]);
    let b3 = wrap(&branches["candidate_b3"]);
    i["origin_bundle"]["recovery_bindings"] = if cancel { json!([b2]) } else { json!([b2, b3]) };
    let s = origin::trace_projection(&i).map_err(|e| format!("resolve active binding: {e:?}"))?;
    eq(
        "active binding",
        &s["binding_id"],
        &branch["expected_active_binding_id"],
    )?;
    eq(
        "active name",
        &s["name"],
        if cancel {
            &initial["name"]
        } else {
            &b3["name"]
        },
    )?;
    eq(
        "active recovery seal",
        &s["recovery_seal"],
        &branch["expected_active_recovery_seal"],
    )?;
    let (rejected, k) = if cancel {
        (b2, "expected_cancelled_b2_refusal")
    } else {
        (initial, "expected_superseded_b1_refusal")
    };
    i["assert_binding_id"] = json!(hash(rejected));
    eq(
        "inactive binding",
        execute("origin_status", &i),
        Outcome::Refuse(
            branch[k]
                .as_str()
                .ok_or("missing inactive binding verdict")?
                .to_owned(),
        ),
    )
}
pub(super) fn run(d: &Value) -> Result<(), String> {
    let i = json!({"chain":d["chain_state"],"origin_bundle":origin_bundle(d),"trusted_origin_issuer_pins":d["trusted_origin_issuer_pins"],
        "contract":wrap(&d["contract"]),"enabled_modules":["core"]});
    let mut checks = vec![
        ("salted disclosures".into(), disclosures(d)),
        (
            "original ward".into(),
            eq(
                "origin_status",
                execute("origin_status", &i),
                Outcome::Value(json!("ADMIT_WARD")),
            ),
        ),
    ];
    checks.extend(ordinary_stages(d));
    checks.extend(attestations(d, &i));
    let branches = &d["name_recovery_positive_traces"];
    for (key, cancel) in [
        ("branch_a_timely_0x10_cancel_restores_b1", true),
        ("branch_b_post_delay_recovery_promotes_b3", false),
    ] {
        checks.push((
            key.to_owned(),
            recovery(&i, branches, wrap(&d["name_binding"]), key, cancel),
        ));
    }
    let errors = checks
        .into_iter()
        .filter_map(|(name, r)| r.err().map(|s| format!("{name}: {s}")))
        .collect::<Vec<_>>();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(" | "))
    }
}
