//! Sequential trace driver. Primitive checks remain visible when a higher-level
//! verifier has not yet supplied the transition or persistent state required.
use crate::{
    dispatch, ledger, observed,
    primitives::{check_set, jcs, object_id, sha, signing_digest, tagged},
    Row,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

struct Checks {
    n: usize,
    errors: Vec<String>,
    pending: BTreeSet<String>,
}
impl Checks {
    fn eq(&mut self, path: &str, got: Value, want: &Value) {
        self.n += 1;
        if &got != want {
            self.errors
                .push(format!("{path}: got {got}, expected {want}"));
        }
    }
    fn step(&mut self, runner: &str, i: &Value, want: &Value, label: &str) {
        let actual = observed(dispatch(runner, i));
        if let Some(err) = actual["error"].as_str() {
            self.pending.insert(format!("{label}: {err}"));
        } else {
            self.eq(label, actual, want);
        }
    }
    fn independent_fields(&mut self, path: &str, v: &Value) {
        if let Some(children) = v.as_array() {
            for (idx, x) in children.iter().enumerate() {
                self.independent_fields(&format!("{path}/{idx}"), x);
            }
            return;
        }
        let Some(map) = v.as_object() else { return };
        if let (Some(obj), Some(can)) = (map.get("object"), map.get("canonical_jcs")) {
            let bytes = jcs(obj);
            self.eq(
                &format!("{path}/canonical_jcs"),
                json!(String::from_utf8(bytes.clone()).unwrap()),
                can,
            );
            let payload = obj.get("payload").unwrap_or(obj);
            if let Some(expected) = map.get("content_addr") {
                self.eq(
                    &format!("{path}/content_addr"),
                    json!(hex::encode(sha(&bytes))),
                    expected,
                );
            }
            if let Some(expected) = map.get("object_id") {
                self.eq(
                    &format!("{path}/object_id"),
                    json!(object_id(payload)),
                    expected,
                );
            }
            if let Some(expected) = map.get("signing_digest") {
                self.eq(
                    &format!("{path}/signing_digest"),
                    json!(hex::encode(signing_digest(payload))),
                    expected,
                );
            }
            if payload["type"] == "seallink-receipt/1" {
                self.eq(
                    &format!("{path}/receipt-signature"),
                    json!(check_set(
                        &obj["signatures"],
                        &signing_digest(payload),
                        &Value::Null
                    )),
                    &json!(true),
                );
            }
        }
        if let (Some(before), Some(after), Some(entry)) = (
            v["c_before"].as_str(),
            map.get("c_after"),
            v.pointer("/entry/object"),
        ) {
            self.eq(
                &format!("{path}/prev_commitment"),
                entry["prev_commitment"].clone(),
                &json!(before),
            );
            let got = hex::decode(before)
                .ok()
                .filter(|x| x.len() == 32)
                .map(|mut b| {
                    b.extend(jcs(entry));
                    hex::encode(tagged("seallink-journal-step/1", &b))
                });
            self.eq(&format!("{path}/c_after"), json!(got), after);
        }
        if let Some(d) = v["commitment_hex"].as_str() {
            if let Some(open) = ["clause", "majority_obj", "name_pin"]
                .iter()
                .find_map(|k| v.get(*k))
            {
                let got = v["salt_hex"]
                    .as_str()
                    .and_then(|s| hex::decode(s).ok())
                    .filter(|s| s.len() == 32)
                    .map(|mut b| {
                        b.extend(jcs(open));
                        hex::encode(tagged("seallink-clause/1", &b))
                    });
                self.eq(&format!("{path}/commitment_hex"), json!(got), &json!(d));
            }
        }
        if let (Some(receipt), Some(result)) = (
            v.pointer("/receipt/object/payload/result_sha256"),
            v.pointer("/result_object/object"),
        ) {
            self.eq(
                &format!("{path}/result_sha256"),
                json!(object_id(result)),
                receipt,
            );
        }
        if let Some(items) = map.get("journal_chain").and_then(Value::as_array) {
            for pair in items.windows(2) {
                self.eq(
                    &format!("{path}/journal-chain"),
                    pair[0]["c_after"].clone(),
                    &pair[1]["c_before"],
                );
            }
        }
        for (key, child) in map {
            if child.is_object() || child.is_array() {
                self.independent_fields(&format!("{path}/{key}"), child);
            }
        }
    }
}
fn merge(target: &mut Value, patch: &Value) {
    let Some(map) = patch.as_object() else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    let m = target.as_object_mut().unwrap();
    for (k, v) in map {
        if v.is_null() {
            m.remove(k);
        } else {
            merge(m.entry(k).or_insert(Value::Null), v);
        }
    }
}
fn want(step: &Value) -> Value {
    json!({"verdict":step["expected_verdict"],"refusal":step["expected_refusal"]})
}
fn bundle(v: &Value) -> Value {
    let mut b = json!({"origin":v["origin"]["object"],"origin_anchor_txid":v["origin_anchor_txid"],"name_binding":v["name_binding"]["object"],"name_binding_txid":v["name_binding_txid"]});
    if v.get("stage_0_initial_activation").is_some() {
        b["guardian_records"] = json!([
            v["stage_0_initial_activation"]["guardian_record"]["object"],
            v["stage_1_appointment"]["guardian_record"]["object"]
        ]);
        b["guardian_assents"] = json!([
            v["stage_0_initial_activation"]["guardian_assent"]["object"],
            v["stage_1_appointment"]["guardian_assent"]["object"]
        ]);
        b["roster_records"] = json!([v["roster_transition"]["roster_record"]["object"]]);
        b["opened_majority_unix"] =
            v["majority_disclosure"]["majority_obj"]["majority_unix"].clone();
        b["majority_salt_hex"] = v["majority_disclosure"]["salt_hex"].clone();
        b["initial_guardian_disclosures"] = json!({"1":{"name_pin":v["initial_guardian_1_disclosure"]["name_pin"],"salt_hex":v["initial_guardian_1_disclosure"]["salt_hex"]}});
    } else {
        for key in ["guardian_records", "guardian_assents"] {
            b[key] = json!(v[key]
                .as_array()
                .into_iter()
                .flatten()
                .map(|g| &g["object"])
                .collect::<Vec<_>>());
        }
        let mut ds = json!({});
        for (k, d) in v["initial_guardian_disclosures"]
            .as_object()
            .into_iter()
            .flatten()
        {
            ds[k] = json!({"name_pin":d["name_pin"],"salt_hex":d["salt_hex"]});
        }
        b["initial_guardian_disclosures"] = ds;
    }
    b
}
fn admissions(c: &mut Checks, v: &Value, agent: bool) {
    let mut chain = v["initial_chain_state"].clone();
    let mut journal_ready = true;
    let mut journal = match crate::journal::Journal::from_seed(
        &v["initial_journal_state"],
        &json!({"chain":chain}),
    ) {
        Ok(j) => j,
        Err(e) => {
            c.errors.push(e);
            return;
        }
    };
    fn check_write(c: &mut Checks, w: &Value, j: &crate::journal::Journal) {
        c.eq(
            "derived journal entry",
            j.entries().last().cloned().unwrap_or(Value::Null),
            &w["entry"]["object"],
        );
        c.eq("derived journal head", json!(j.head), &w["c_after"]);
    }
    let steps = v["steps"].as_array();
    if steps.is_none_or(|s| s.is_empty()) {
        c.errors.push("missing steps".into());
        return;
    }
    let mut last_commitment: Option<Value> = None;
    for (idx, s) in steps.into_iter().flatten().enumerate() {
        let prefix = format!("steps/{idx}");
        if let Some(receipt) = s.pointer("/receipt/object") {
            c.eq(
                "receipt signer policy",
                receipt["signatures"]["policy"].clone(),
                &json!({"m":1,"pks":[v["executor_config"]["key"]]}),
            );
            c.eq(
                "receipt invocation",
                receipt["payload"]["invocation_id"].clone(),
                &s["invocation"]["object_id"],
            );
        }
        if let Some(p) = s.get("chain_patch") {
            merge(&mut chain, p);
        }
        if let Some(expected) = s.get("expected_seal_refusal") {
            let i =
                json!({"chain":chain,"seal":v["grant"]["object"]["payload"]["revocation"]["seal"]});
            let actual = ledger::run("seal", &i);
            c.eq(
                &prefix,
                observed(actual.clone()),
                &json!({"verdict":"REFUSE","refusal":expected}),
            );
            if actual.as_ref().is_err_and(|e| e == "SEAL_SPENT") && journal_ready {
                let seal = &i["seal"];
                let sid = seal["txid"].as_str().unwrap_or("");
                let spend = chain["txs"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .find(|(_, tx)| {
                        tx["inputs"].as_array().into_iter().flatten().any(|input| {
                            input["prev_txid"] == sid && input["prev_vout"] == seal["vout"]
                        })
                    })
                    .map(|(id, _)| id);
                c.eq("observed spend", json!(spend), &s["spend_txid"]);
                let body = json!({"cause":"SEAL_SPENT","observed_at":chain["now"],"observed_height":chain["tip_height"],"subject":{"subject_kind":"grant","subject_id":object_id(&v["grant"]["object"]["payload"])},"spend_txid":spend});
                if let Err(e) = journal.append("closure", &body) {
                    c.errors.push(format!("closure: {e}"));
                }
                check_write(c, &s["journal_write"], &journal);
            }
        } else {
            let g = if agent {
                &v[s["grant_ref"].as_str().unwrap_or("")]
            } else {
                &v["grant"]
            };
            let mut b = json!({"grants":[g["object"]]});
            if let Some(manifests) = chain.get("manifests") {
                b["manifests"] = manifests.clone();
            }
            if agent {
                b["origin_bundle"] = bundle(v);
            } else {
                b["recipient_manifest"] = v["ledger_state"]["recipient_manifest"]["object"].clone();
                b["recipient_auth_proof"] = v["ledger_state"]["recipient_auth_proof"].clone();
            }
            let mut i = json!({"chain":chain,"bundle":b,"invocation":s["invocation"]["object"],"journal":journal.domain_seed(),"executor_cfg":v["executor_config"],"enabled_modules":["core"],"trusted_origin_issuer_pins":v.get("trusted_origin_issuer_pins").cloned().unwrap_or(json!([]))});
            if let Some(meta) = s.get("actual_message_meta") {
                i["actual_message_meta"] = meta.clone();
            }
            i["raw_message_hex"] = if agent {
                json!(hex::encode(
                    v["raw_message_utf8"].as_str().unwrap_or("").as_bytes()
                ))
            } else {
                v["ledger_state"]["mime_bytes_hex"].clone()
            };
            if journal_ready {
                let prior = journal.clone();
                let actual = crate::journal::admit_trace(&i, &mut journal);
                if let Err(e) = &actual {
                    if e.starts_with("UNIMPLEMENTED") {
                        c.pending.insert(format!("{prefix}: {e}"));
                        journal = prior;
                        if s.get("journal_write").is_some() {
                            journal_ready = false;
                        }
                    } else {
                        c.eq(&prefix, observed(actual.clone()), &want(s));
                    }
                } else {
                    c.eq(&prefix, observed(actual.clone()), &want(s));
                }
                if actual == Ok("ADMIT") {
                    if let Some(write) = s.get("journal_write") {
                        check_write(c, write, &journal);
                    }
                    if let Some(receipt) = s.pointer("/receipt/object") {
                        let outcome = crate::journal::commit_trace(&i, &mut journal, receipt);
                        c.eq(
                            "phase 2",
                            observed(outcome),
                            &json!({"verdict":"ADMIT","refusal":null}),
                        );
                        if let Some(write) = s.get("settlement_journal_write") {
                            check_write(c, write, &journal);
                        }
                    }
                }
            } else {
                c.pending
                    .insert(format!("{prefix}: requires preceding journal writes"));
            }
            if let Some(receipt) = s.pointer("/receipt/object/payload") {
                c.eq(
                    "receipt grant",
                    json!(object_id(&g["object"]["payload"])),
                    &receipt["grant_id"],
                );
                c.eq(
                    "receipt action",
                    s["invocation"]["object"]["payload"]["action"].clone(),
                    &receipt["action"],
                );
                c.eq(
                    "receipt executor",
                    v["executor_config"]["name"].clone(),
                    &receipt["executor_name"],
                );
                c.eq(
                    "receipt outcome",
                    json!(if s["expected_verdict"] == "ADMIT" {
                        "executed"
                    } else {
                        "refused"
                    }),
                    &receipt["outcome"],
                );
                c.eq(
                    "receipt refusal",
                    s["expected_refusal"].clone(),
                    &receipt["refusal_code"],
                );
                c.eq(
                    "receipt observation",
                    json!([chain["tip_hash"], chain["tip_height"]]),
                    &json!([receipt["tip_hash"], receipt["tip_height"]]),
                );
            }
            if let Some(result) = s.pointer("/result_object/object") {
                let payload = &s["invocation"]["object"]["payload"];
                if agent {
                    let a = &payload["arguments"];
                    let raw = v["raw_message_utf8"].as_str().unwrap_or("");
                    let msg = json!(hex::encode(sha(raw.as_bytes())));
                    c.eq("message digest", msg.clone(), &a["message_sha256"]);
                    c.eq("delivered message digest", msg, &result["message_sha256"]);
                    let frame = json!({"origin_id":a["origin_id"],"subject_ward_name":a["subject_ward_name"],"revision":a["revision"],"channel":a["channel"],"grant_id":g["object_id"],"invocation_id":s["invocation"]["object_id"],"message_sha256":a["message_sha256"],"verified_slots":s["verified_slots"],"verified_guardians":s["verified_guardians"],"recorded_at":result["recorded_at"]});
                    c.eq(
                        "frame_sha256",
                        json!(object_id(&frame)),
                        &result["frame_sha256"],
                    );
                } else if let Some(raw) = v["ledger_state"]["mime_bytes_hex"]
                    .as_str()
                    .and_then(|s| hex::decode(s).ok())
                {
                    c.eq(
                        "returned message id",
                        payload["arguments"]["message_id"].clone(),
                        &result["message_id"],
                    );
                    c.eq(
                        "returned folder",
                        s["actual_message_meta"]["folder"].clone(),
                        &result["folder"],
                    );
                    c.eq(
                        "returned sender",
                        s["actual_message_meta"]["sender_domain"].clone(),
                        &result["sender_domain"],
                    );
                    c.eq(
                        "mime_sha256",
                        json!(hex::encode(sha(&raw))),
                        &result["mime_sha256"],
                    );
                    c.eq(
                        "mime length",
                        json!(raw.len().to_string()),
                        &result["size_bytes"],
                    );
                }
            }
        }
        for k in ["journal_write", "settlement_journal_write"] {
            if let Some(w) = s.get(k) {
                if let Some(prev) = &last_commitment {
                    c.eq("journal commitment continuity", w["c_before"].clone(), prev);
                }
                last_commitment = Some(w["c_after"].clone());
            }
        }
    }
    if agent {
        c.pending.insert("authenticated guardian roster details for the authority frame and strict_drop delivery".into());
    }
}
fn guardians(c: &mut Checks, v: &Value) {
    let chain = &v["chain_state"];
    let ob = bundle(v);
    let mut verify_anchor = |txid: &Value, want_action: &str, commitment: &Value| {
        let tx = &chain["txs"][txid.as_str().unwrap_or("")];
        let frame = ledger::frame_from_tx(tx);
        c.eq(
            &format!("{want_action}/observed frame"),
            json!(frame
                .as_ref()
                .map(|f| json!([f["action"], f["commitment"]]))
                .ok()),
            &json!([want_action, commitment]),
        );
        c.eq(
            &format!("{want_action}/profile-W"),
            json!(ledger::witness_profile(chain, tx).is_ok()),
            &json!(true),
        );
    };
    verify_anchor(
        &v["origin_anchor_txid"],
        "0x09",
        &v["origin"]["content_addr"],
    );
    verify_anchor(
        &v["name_binding_txid"],
        "0x0c",
        &v["name_binding"]["object_id"],
    );
    let first = &v["stage_0_initial_activation"];
    let appointment = &v["stage_1_appointment"];
    let activation = &v["stage_2_activation"];
    let roster = &v["roster_transition"];
    verify_anchor(
        &first["activation_txid"],
        "0x12",
        &first["guardian_record"]["content_addr"],
    );
    verify_anchor(
        &appointment["anchor_txid"],
        "0x0d",
        &appointment["guardian_record"]["content_addr"],
    );
    verify_anchor(
        &activation["activation_txid"],
        "0x0e",
        &appointment["guardian_record"]["object_id"],
    );
    verify_anchor(
        &roster["anchor_txid"],
        "0x0f",
        &roster["roster_record"]["content_addr"],
    );
    let p0 = &first["guardian_record"]["object"]["payload"];
    let p1 = &appointment["guardian_record"]["object"]["payload"];
    let r = &roster["roster_record"]["object"]["payload"];
    let mut check_edge =
        |prev: &Value, txid: &Value, index: &Value, policy: &Value, label: &str| {
            let tx = &chain["txs"][txid.as_str().unwrap_or("")];
            let spent = tx["inputs"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|i| i["prev_txid"] == prev["txid"] && i["prev_vout"] == prev["vout"]);
            c.eq(
                &format!("{label}/spends predecessor"),
                json!(spent),
                &json!(true),
            );
            let compiled = ledger::compile(policy)
                .ok()
                .map(|(spk, _)| hex::encode(spk));
            let observed_output = index.as_u64().and_then(|vout| ledger::output(tx, vout));
            c.eq(
                &format!("{label}/output script"),
                json!(compiled),
                &observed_output
                    .map(|o| o["script_pubkey_hex"].clone())
                    .unwrap_or(Value::Null),
            );
        };
    check_edge(
        &p0["prev_outpoint"],
        &first["activation_txid"],
        &p0["active_vout"],
        &p0["active_policy"],
        "initial activation",
    );
    check_edge(
        &p1["prev_outpoint"],
        &appointment["anchor_txid"],
        &p1["pending_vout"],
        &p1["pending_policy"],
        "appointment",
    );
    check_edge(
        &appointment["derived_pending_outpoint"],
        &activation["activation_txid"],
        &json!(0),
        &p1["active_policy"],
        "activation",
    );
    check_edge(
        &r["prev_roster_outpoint"],
        &roster["anchor_txid"],
        &r["next_roster_vout"],
        &r["next_roster_policy"],
        "roster",
    );
    for (stage, outpoint, id_key, index) in [
        (
            first,
            "derived_active_outpoint",
            "activation_txid",
            &p0["active_vout"],
        ),
        (
            appointment,
            "derived_pending_outpoint",
            "anchor_txid",
            &p1["pending_vout"],
        ),
        (
            activation,
            "derived_active_outpoint",
            "activation_txid",
            &json!(0),
        ),
    ] {
        c.eq(
            outpoint,
            json!({"txid":stage[id_key],"vout":index}),
            &stage[outpoint],
        );
    }
    let mut i = json!({"origin_bundle":ob,"chain":chain,"trusted_origin_issuer_pins":v["trusted_origin_issuer_pins"]});
    c.step(
        "origin_status",
        &i,
        &json!({"verdict":"ADMIT_WARD","refusal":null}),
        "origin status",
    );
    for s in v["assent_verdicts"].as_array().into_iter().flatten() {
        i["contract"] = v["contract"]["object"].clone();
        i["assent"] = s["assent"]["object"].clone();
        c.step("assent", &i, &want(s), s["id"].as_str().unwrap_or("assent"));
    }
    let co = &v["co_tenant_same_role_contract"];
    i["contract"] = co["contract"]["object"].clone();
    i["assents"] = json!(co["assents"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| &a["object"])
        .collect::<Vec<_>>());
    c.step(
        "contract_assents",
        &i,
        &want(co),
        "co-tenant party coverage",
    );
    let recover = &v["name_recovery_positive_traces"];
    for (k, id) in [
        ("branch_a_timely_0x10_cancel_restores_b1", "candidate_b2"),
        ("branch_b_post_delay_recovery_promotes_b3", "candidate_b3"),
    ] {
        let r = &recover[k];
        let mut b = ob.clone();
        b["recovery_bindings"] = json!([recover[id]["object"]]);
        let inputs = json!({"chain":r["chain_state"],"origin_bundle":b,"assert_binding_id":r["expected_active_binding_id"],"trusted_origin_issuer_pins":v["trusted_origin_issuer_pins"]});
        c.step(
            "origin_status",
            &inputs,
            &json!({"verdict":"ADMIT_WARD","refusal":null}),
            k,
        );
    }
    for (stage, txkey, action) in [
        ("stage_0_initial_activation", "activation_txid", "0x12"),
        ("stage_1_appointment", "anchor_txid", "0x0d"),
        ("stage_2_activation", "activation_txid", "0x0e"),
        ("roster_transition", "anchor_txid", "0x0f"),
    ] {
        let s = &v[stage];
        let tx = &chain["txs"][s[txkey].as_str().unwrap_or("")];
        let fixture_frame = s["opreturn_hex"]
            .as_str()
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| ledger::decode_frame(&b).ok());
        let on_chain = ledger::frame_from_tx(tx);
        c.eq(
            &format!("{stage}/action"),
            on_chain.clone().ok().unwrap_or_default()["action"].clone(),
            &json!(action),
        );
        c.eq(
            &format!("{stage}/anchor"),
            json!(on_chain.ok()),
            &json!(fixture_frame),
        );
    }
    c.pending.insert("guardian slot walk, recovered seal and superseded binding, and verified party output assertions".into());
}
fn trace_outcome(c: &mut Checks, label: &str, actual: crate::Outcome, expected: &Value) -> bool {
    if let Err(e) = &actual {
        if e.starts_with("UNIMPLEMENTED") {
            c.pending.insert(format!("{label}: {e}"));
            return false;
        }
    }
    let got = observed(actual);
    let same = &got == expected;
    c.eq(label, got, expected);
    same
}
fn journal_write(c: &mut Checks, label: &str, j: &crate::journal::Journal, w: &Value) {
    c.eq(
        &format!("{label}/entry"),
        j.entries().last().cloned().unwrap_or(Value::Null),
        &w["entry"]["object"],
    );
    c.eq(&format!("{label}/commitment"), json!(j.head), &w["c_after"]);
}
fn case_inputs(
    v: &Value,
    chain: &Value,
    grant: &Value,
    invocation: &Value,
    station: &str,
) -> Value {
    json!({"executor_cfg":v[format!("station_{station}_config")],"chain":chain,"bundle":{"grants":[v["parent_grant"]["object"],grant]},"invocation":invocation,"enabled_modules":["core"]})
}
fn new_journal(v: &Value, key: &str, i: &Value) -> Result<crate::journal::Journal, String> {
    crate::journal::Journal::from_seed(&json!({"journal_id":v[key]}), i)
}
fn balance_assertions(c: &mut Checks, j: &crate::journal::Journal, expected: &Value, label: &str) {
    let Some(rows) = expected.as_array() else {
        c.errors.push(format!("{label}: missing balances"));
        return;
    };
    let mut expected_map = std::collections::BTreeMap::new();
    for row in rows {
        let key = (
            row["account"].as_str().unwrap_or("").to_owned(),
            object_id(&row["quota_key"]),
            row["bucket_id"].as_str().unwrap_or("").to_owned(),
        );
        if expected_map
            .insert(key, row["used"].as_u64().unwrap_or(u64::MAX))
            .is_some()
        {
            c.errors.push(format!("{label}: duplicate quota key"));
        }
    }
    c.eq(label, json!(j.balances == expected_map), &json!(true));
}
fn delegation_flow(c: &mut Checks, v: &Value) -> Result<(), String> {
    let child = &v["child_1_trace"];
    let grant = &v["child_1_single_use"]["object"];
    let request = &child["invocation"]["object"];
    let mut chain = v["initial_chain_state"].clone();
    let mut i = case_inputs(v, &chain, grant, request, "a");
    i["use_txid"] = child["use_txid_wrapper"].clone();
    i["actual_quota_usage"] = child["actual_quota_usage"].clone();
    let mut station = new_journal(v, "station_a_journal_id", &i)?;
    let pre = station.head.clone();
    trace_outcome(
        c,
        "pending single-use admission",
        crate::journal::admit_trace(&i, &mut station),
        &want(&child["step_a_mempool_unconfirmed"]),
    );
    c.eq(
        "pending use cannot reserve",
        json!(station.head),
        &json!(pre),
    );
    merge(&mut chain, &v["confirm_use_tx_patch"]);
    i["chain"] = chain.clone();

    let crash_step = &child["step_b_crash_in_effect_window"];
    let mut crash = new_journal(v, "station_a_crash_journal_id", &i)?;
    if trace_outcome(
        c,
        "crash admission",
        crate::journal::admit_trace(&i, &mut crash),
        &json!({"verdict":"ADMIT","refusal":null}),
    ) {
        let writes = crash_step["crash_journal_writes"]
            .as_array()
            .ok_or("missing crash writes")?;
        c.eq(
            "crash write count",
            json!(crash.entries().len()),
            &json!(writes.len()),
        );
        if let Some(w) = writes.last() {
            journal_write(c, "crash reservation", &crash, w);
        }
        let mut recovered = crate::journal::reopen_trace(&crash, &i)?;
        let before = recovered.head.clone();
        let retry = crate::journal::admit_trace(&i, &mut recovered);
        trace_outcome(
            c,
            "unsettled retry",
            retry.clone(),
            &json!({"verdict":crash_step["expected_verdict_after_restart"],"refusal":null}),
        );
        c.eq(
            "unsettled outcome",
            json!(retry.ok().map(str::to_lowercase)),
            &crash_step["expected_outcome"],
        );
        c.eq(
            "no second reservation",
            json!(before == recovered.head),
            &crash_step["zero_second_effect"],
        );
        c.eq(
            "reservation retained",
            json!(
                recovered.entries() == crash.entries()
                    && recovered
                        .entries()
                        .last()
                        .is_some_and(|e| e["kind"] == "reservation")
            ),
            &crash_step["reservation_retained"],
        );
        let count = recovered
            .entries()
            .iter()
            .filter(|e| e["kind"] == "reservation")
            .filter_map(|e| e["body"]["reservations"].as_array())
            .map(Vec::len)
            .sum::<usize>();
        c.eq(
            "unsettled reservation count",
            json!(count),
            &crash_step["expected_unsettled_count"],
        );
    }

    let execute = &child["step_c_confirmed_execute"];
    if trace_outcome(
        c,
        "confirmed admission",
        crate::journal::admit_trace(&i, &mut station),
        &want(execute),
    ) {
        let writes = execute["journal_chain"]
            .as_array()
            .filter(|w| w.len() == 2)
            .ok_or("expected two-phase trace")?;
        journal_write(c, "confirmed reservation", &station, &writes[0]);
        let receipt = &execute["receipt"]["object"];
        if trace_outcome(
            c,
            "settlement",
            crate::journal::commit_trace(&i, &mut station, receipt),
            &want(execute),
        ) {
            journal_write(c, "confirmed settlement", &station, &writes[1]);
            balance_assertions(
                c,
                &station,
                &execute["expected_settled_balances"],
                "live balances",
            );
            let mut restarted = crate::journal::reopen_trace(&station, &i)?;
            balance_assertions(
                c,
                &restarted,
                &execute["expected_settled_balances"],
                "replayed balances",
            );
            let head = restarted.head.clone();
            let bad = &child["step_d_unauthenticated_replay_rejected"];
            i["invocation"] = bad["invocation"]["object"].clone();
            trace_outcome(
                c,
                "unauthenticated retry",
                crate::journal::admit_trace(&i, &mut restarted),
                &want(bad),
            );
            let replay = &child["step_e_authenticated_replay_same_invocation_id"];
            i["invocation"] = request.clone();
            let outcome = crate::journal::admit_trace(&i, &mut restarted);
            let cached = restarted.cached_receipt(&object_id(&request["payload"]));
            c.eq(
                "authenticated cached receipt",
                json!(cached.map(object_id)),
                &replay["cached_receipt_content_addr"],
            );
            let behavior =
                if outcome == Ok("ADMIT") && cached == Some(receipt) && head == restarted.head {
                    "RETURN_CACHED_RECEIPT_ZERO_SECOND_EFFECT"
                } else {
                    "no matching cached receipt"
                };
            c.eq(
                "authenticated retry behavior",
                json!(behavior),
                &replay["expected_behavior"],
            );
            trace_outcome(c, "authenticated retry", outcome, &want(replay));
            let fresh = &child["step_f_new_nonce_replay"];
            merge(&mut i["chain"], &fresh["chain_patch"]);
            i["invocation"] = fresh["invocation"]["object"].clone();
            trace_outcome(
                c,
                "new nonce",
                crate::journal::admit_trace(&i, &mut restarted),
                &want(fresh),
            );
            c.eq(
                "settled retries do not change state",
                json!(restarted.head),
                &json!(head),
            );
        }
    }

    let rollback = &v["atomic_quota_rollback"];
    let ri = case_inputs(
        v,
        &chain,
        &rollback["grant"]["object"],
        &rollback["invocation"]["object"],
        "a",
    );
    let mut rj = new_journal(v, "station_a_rollback_journal_id", &ri)?;
    let balances = rj.balances.clone();
    let pos = rj.pos;
    trace_outcome(
        c,
        "atomic quota rollback",
        crate::journal::admit_trace(&ri, &mut rj),
        &want(rollback),
    );
    c.eq(
        "atomic writes",
        json!(rj.pos.saturating_sub(pos)),
        &rollback["expected_journal_writes"],
    );
    c.eq(
        "atomic balances",
        json!(balances == rj.balances),
        &rollback["expected_balances_unchanged"],
    );
    let rj = crate::journal::reopen_trace(&rj, &ri)?;
    c.eq(
        "replayed rollback",
        json!(rj.balances == balances),
        &rollback["expected_balances_unchanged"],
    );

    let rev = &v["child_2_issuer_revocation"];
    let mut ri = case_inputs(
        v,
        &chain,
        &rev["grant"]["object"],
        &rev["first_invocation"]["object"],
        "b",
    );
    ri["use_txid"] = rev["issuer_branch_1_spend_txid"].clone();
    let mut rj = new_journal(v, "station_b_journal_id", &ri)?;
    if trace_outcome(
        c,
        "child issuer revocation",
        crate::journal::admit_trace(&ri, &mut rj),
        &json!({"verdict":"REFUSE","refusal":rev["first_observation_refusal"]}),
    ) {
        journal_write(c, "issuer closure", &rj, &rev["closure_journal_write"]);
        let mut rj = crate::journal::reopen_trace(&rj, &ri)?;
        let before = rj.head.clone();
        ri["invocation"] = rev["subsequent_invocation"]["object"].clone();
        trace_outcome(
            c,
            "closed child retry",
            crate::journal::admit_trace(&ri, &mut rj),
            &json!({"verdict":"REFUSE","refusal":rev["subsequent_request_refusal"]}),
        );
        c.eq(
            "closure retry does not write",
            json!(rj.head),
            &json!(before),
        );
    }
    Ok(())
}
fn delegation(c: &mut Checks, v: &Value) {
    let child = &v["child_1_trace"];
    let mut chain = v["initial_chain_state"].clone();
    let inv = &child["invocation"]["object"];
    let id = object_id(inv);
    let mut inputs = json!({"chain":chain,"seal":v["child_1_single_use"]["object"]["payload"]["revocation"]["seal"],"invocation_content_addr":id,"use_txid":child["use_txid_wrapper"]});
    c.step(
        "single_use_seal",
        &inputs,
        &want(&child["step_a_mempool_unconfirmed"]),
        "pending use",
    );
    merge(&mut chain, &v["confirm_use_tx_patch"]);
    inputs["chain"] = chain.clone();
    c.step(
        "single_use_seal",
        &inputs,
        &json!({"verdict":"ADMIT","refusal":null}),
        "confirmed use",
    );
    let revoke = &v["child_2_issuer_revocation"];
    let revocation_request = &revoke["first_invocation"]["object"];
    let rev_inputs = json!({"chain":chain,"seal":revoke["grant"]["object"]["payload"]["revocation"]["seal"],"invocation_content_addr":object_id(revocation_request),"use_txid":revoke["issuer_branch_1_spend_txid"]});
    c.step(
        "single_use_seal",
        &rev_inputs,
        &json!({"verdict":"REFUSE","refusal":revoke["first_observation_refusal"]}),
        "issuer-branch evidence",
    );
    let budget = ledger::delegation::allocations(&v["parent_grant"]["object"]["payload"]);
    match budget {
        Ok(totals) => {
            let got: serde_json::Map<_, _> = totals
                .iter()
                .map(|(key, n)| (key.join("|"), json!(n)))
                .collect();
            c.eq(
                "allocation by quota",
                Value::Object(got),
                &v["r85_aggregate_budget"]["computed_totals"],
            );
            c.eq(
                "budget accepted",
                json!(true),
                &v["r85_aggregate_budget"]["passed"],
            );
            for (label, kind) in [
                ("pool_max_bytes", "seallink/bytes"),
                ("pool_max_calls", "seallink/count"),
            ] {
                let total = totals
                    .iter()
                    .filter(|(k, _)| k[0] == kind)
                    .try_fold(0u64, |a, (_, n)| a.checked_add(*n));
                c.eq(label, json!(total), &v["r85_aggregate_budget"][label]);
            }
        }
        Err(e) => c.errors.push(format!("aggregate allocation: {e}")),
    }
    for key in ["r85_negative_parent", "r86_negative_parent"] {
        let g = &v[key];
        c.eq(
            key,
            json!(ledger::delegation::allocations(&g["object"]["payload"]).err()),
            &g["expected_refusal"],
        );
    }
    if let Err(e) = delegation_flow(c, v) {
        if e.starts_with("UNIMPLEMENTED") {
            c.pending.insert(e);
        } else {
            c.errors.push(format!("delegation trace: {e}"));
        }
    }
}
pub fn run(suite: &str, v: &Value) -> Row {
    let mut c = Checks {
        n: 0,
        errors: vec![],
        pending: BTreeSet::new(),
    };
    c.independent_fields("", v);
    match suite {
        "trace-01-mail-offline-revoke" => admissions(&mut c, v, false),
        "trace-02-guardian-succession-assent" => guardians(&mut c, v),
        "trace-03-delegation-pool-single-use" => delegation(&mut c, v),
        "trace-04-agent-guardian-intake" => admissions(&mut c, v, true),
        _ => return Row::unknown(suite, "unrecognized trace"),
    }
    if !c.errors.is_empty() {
        return Row::check(
            suite,
            json!({"mismatches":c.errors,"checked":c.n,"pending":c.pending}),
            json!("all steps and postconditions verified"),
        );
    }
    if !c.pending.is_empty() {
        return Row::unknown(
            suite,
            format!(
                "{} checks passed; pending: {}",
                c.n,
                c.pending.into_iter().collect::<Vec<_>>().join(", ")
            ),
        );
    }
    Row::check(suite, json!("ADMIT"), json!("ADMIT"))
}
