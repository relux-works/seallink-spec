//! Sequential trace driver. Primitive checks remain visible when a higher-level
//! verifier has not yet supplied the transition or persistent state required.
use crate::{
    dispatch, ledger, observed,
    primitives::{check_set, jcs, object_id, sha, signing_digest, tagged},
    Row,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

#[derive(Default)]
struct Checks {
    trace: String,
    rows: Vec<Row>,
    actual: Option<Value>,
    expected: Option<Value>,
    deferred: std::collections::BTreeMap<usize, Vec<String>>,
    error_mark: usize,
    pending_mark: usize,
    n: usize,
    errors: Vec<String>,
    pending: BTreeSet<String>,
}
impl Checks {
    fn observe(&mut self, result: crate::Outcome, expected: Value) {
        self.actual = Some(observed(result));
        self.expected = Some(expected);
    }
    fn finish(&mut self, label: &str) {
        let id = format!("{}#step-{}", self.trace, self.rows.len() + 1);
        if let Some(errors) = self.deferred.remove(&(self.rows.len() + 1)) {
            self.errors.extend(errors);
        }
        let mut row =
            if let (Some(actual), Some(expected)) = (self.actual.take(), self.expected.take()) {
                Row::check(id, actual, expected)
            } else {
                Row::unknown(id, format!("{label}: missing operational outcome"))
            };
        if row.actual.get("error").is_some() || self.pending.len() > self.pending_mark {
            row.status = "unimplemented";
        } else if self.errors.len() > self.error_mark {
            row.status = "fail";
        }
        // Keep observed protocol fields distinct from assertion diagnostics.
        if self.errors.len() > self.error_mark {
            row.actual["mismatches"] = json!(&self.errors[self.error_mark..]);
        }
        row.runner = Some(label.to_owned());
        self.rows.push(row);
        self.error_mark = self.errors.len();
        self.pending_mark = self.pending.len();
    }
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
        c.independent_fields(&format!("/{prefix}"), s);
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
        // The operation is selected by its inputs, never by an expected outcome.
        if s.get("invocation").is_none() && s.get("spend_txid").is_some() {
            let expected = &s["expected_seal_refusal"];
            let i =
                json!({"chain":chain,"seal":v["grant"]["object"]["payload"]["revocation"]["seal"]});
            let actual = ledger::run("seal", &i);
            c.observe(
                actual.clone(),
                json!({"verdict":"REFUSE","refusal":expected}),
            );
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
                c.observe(actual.clone(), want(s));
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
                if !agent || actual == Ok("ADMIT") {
                    c.eq(
                        "signed receipt provided",
                        json!(s.pointer("/receipt/object").is_some()),
                        &json!(true),
                    );
                }
                if actual == Ok("ADMIT") {
                    c.eq(
                        "admission evidence present",
                        json!(
                            s.get("journal_write").is_some()
                                && s.get("settlement_journal_write").is_some()
                                && s.get("result_object").is_some()
                        ),
                        &json!(true),
                    );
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
                    json!(
                        if c.actual.as_ref().is_some_and(|v| v["verdict"] == "ADMIT") {
                            "executed"
                        } else {
                            "refused"
                        }
                    ),
                    &receipt["outcome"],
                );
                c.eq(
                    "receipt refusal",
                    c.actual
                        .as_ref()
                        .map(|v| v["refusal"].clone())
                        .unwrap_or_default(),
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
                    if c.actual.as_ref().is_some_and(|v| v["verdict"] == "ADMIT") {
                        match crate::journal::ward_approval(&i, &g["object"]) {
                            Ok((slots, names)) => {
                                c.eq("verified slots", json!(slots), &s["verified_slots"]);
                                c.eq("verified guardians", json!(names), &s["verified_guardians"]);
                                c.eq(
                                    "derived event class",
                                    json!("effect_grant"),
                                    &s["derived_event_class"],
                                );
                                let now = &chain["now"];
                                let message = &a["message_sha256"];
                                let frame = json!({"origin_id":a["origin_id"],"subject_ward_name":a["subject_ward_name"],"revision":a["revision"],"channel":a["channel"],"grant_id":object_id(&g["object"]["payload"]),"invocation_id":object_id(payload),"message_sha256":message,"verified_slots":slots,"verified_guardians":names,"recorded_at":now});
                                let provided = json!({"delivered":true,"frame_sha256":object_id(&frame),"message_sha256":message,"recorded_at":now,"verified_guardians":names,"verified_slots":slots});
                                c.eq("agent result", provided.clone(), result);
                                c.eq(
                                    "agent result digest",
                                    json!(object_id(&provided)),
                                    &s["receipt"]["object"]["payload"]["result_sha256"],
                                );
                            }
                            Err(e) => c.errors.push(format!("authority frame: {e}")),
                        }
                    }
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
        if let Some(expected) = s.get("dropped_before_model_context") {
            let admitted = c.actual.as_ref().and_then(|v| v["verdict"].as_str());
            c.eq(
                "strict drop",
                json!(
                    admitted == Some("REFUSE")
                        && s["invocation"]["object"]["payload"]["arguments"]["delivery_mode"]
                            == "strict_drop"
                ),
                expected,
            );
        }
        for k in ["journal_write", "settlement_journal_write"] {
            if let Some(w) = s.get(k) {
                if let Some(prev) = &last_commitment {
                    c.eq("journal commitment continuity", w["c_before"].clone(), prev);
                }
                last_commitment = Some(w["c_after"].clone());
            }
        }
        c.finish(s["name"].as_str().unwrap_or(&prefix));
    }
}
fn guardians(c: &mut Checks, v: &Value) {
    let chain = &v["chain_state"];
    let ob = bundle(v);
    let first = &v["stage_0_initial_activation"];
    let apt = &v["stage_1_appointment"];
    let act = &v["stage_2_activation"];
    let roster = &v["roster_transition"];
    let p0 = &first["guardian_record"]["object"]["payload"];
    let p1 = &apt["guardian_record"]["object"]["payload"];
    let r = &roster["roster_record"]["object"]["payload"];
    // RUNNERS §6.2 names these six chain transitions; the fixture has no steps array.
    let stages = [
        (
            "origin",
            &v["origin_anchor_txid"],
            "0x09",
            &v["origin"]["object"],
            &v["origin_opreturn_hex"],
            None,
        ),
        (
            "name binding",
            &v["name_binding_txid"],
            "0x0c",
            &v["name_binding"]["object"],
            &v["name_binding_opreturn_hex"],
            None,
        ),
        (
            "initial activation",
            &first["activation_txid"],
            "0x12",
            &first["guardian_record"]["object"],
            &first["opreturn_hex"],
            Some((
                &p0["prev_outpoint"],
                &p0["active_vout"],
                &p0["active_policy"],
                &first["derived_active_outpoint"],
            )),
        ),
        (
            "appointment",
            &apt["anchor_txid"],
            "0x0d",
            &apt["guardian_record"]["object"],
            &apt["opreturn_hex"],
            Some((
                &p1["prev_outpoint"],
                &p1["pending_vout"],
                &p1["pending_policy"],
                &apt["derived_pending_outpoint"],
            )),
        ),
        (
            "successor activation",
            &act["activation_txid"],
            "0x0e",
            &apt["guardian_record"]["object"]["payload"],
            &act["opreturn_hex"],
            Some((
                &apt["derived_pending_outpoint"],
                &Value::Null,
                &p1["active_policy"],
                &act["derived_active_outpoint"],
            )),
        ),
        (
            "roster transition",
            &roster["anchor_txid"],
            "0x0f",
            &roster["roster_record"]["object"],
            &roster["opreturn_hex"],
            Some((
                &r["prev_roster_outpoint"],
                &r["next_roster_vout"],
                &r["next_roster_policy"],
                &Value::Null,
            )),
        ),
    ];
    let i = json!({"origin_bundle":ob,"chain":chain,"trusted_origin_issuer_pins":v["trusted_origin_issuer_pins"]});
    for (label, id, action, obj, golden, edge) in stages {
        let op = (|| -> crate::Outcome {
            let tx = &chain["txs"][id.as_str().ok_or("CHAIN_FRAME_INVALID")?];
            let h = tx["confirmed_height"]
                .as_u64()
                .ok_or("CHAIN_FRAME_INVALID")?;
            if !tx["block_hash"]
                .as_str()
                .is_some_and(|b| chain["blocks"][b] == h)
                || chain["tip_height"].as_u64().is_none_or(|t| t < h)
            {
                return Err("CHAIN_FRAME_INVALID".into());
            }
            ledger::witness_profile(chain, tx)?;
            let frame = ledger::frame_from_tx(tx)?;
            let decoded = golden
                .as_str()
                .and_then(|s| hex::decode(s).ok())
                .and_then(|b| ledger::decode_frame(&b).ok());
            c.eq(
                "on-chain and supplied frame",
                frame.clone(),
                &json!(decoded),
            );
            if frame["action"] != action || frame["commitment"] != object_id(obj) {
                return Err("CHAIN_FRAME_INVALID".into());
            }
            if action == "0x0c"
                && (frame["reg_txid"] != obj["registration"]["txid"]
                    || frame["reg_vout"] != obj["registration"]["vout"])
            {
                return Err("CHAIN_FRAME_INVALID".into());
            }
            if let Some((prev, index, policy, outpoint)) = edge {
                if !tx["inputs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|a| a["prev_txid"] == prev["txid"] && a["prev_vout"] == prev["vout"])
                {
                    return Err("CHAIN_FRAME_INVALID".into());
                }
                let index = index.as_u64().unwrap_or(0);
                let spk = hex::encode(ledger::compile(policy)?.0);
                if ledger::output(tx, index).is_none_or(|o| o["script_pubkey_hex"] != spk) {
                    return Err("CHAIN_FRAME_INVALID".into());
                }
                if !outpoint.is_null() {
                    c.eq(
                        "derived outpoint",
                        json!({"txid":id,"vout":index}),
                        outpoint,
                    );
                }
                if action == "0x0e" {
                    c.eq(
                        "successor script",
                        json!(spk),
                        &act["active_script_pubkey_hex"],
                    );
                }
            }
            // Validate the historical origin at this transition, rather than treating frame integrity as authority.
            let mut context = i.clone();
            context["at_height"] = json!(h);
            if action == "0x09" {
                // Capacity is derived once the 0x0c binding exists; this step only verifies the origin anchor.
                crate::wire::run(&json!({"object":obj,"expected_type":"seallink-origin/1"}))?;
                return Ok("ADMIT");
            }
            let status = dispatch("origin_status", &context)?;
            let snapshot = crate::origin::guardian_snapshot(&context, h)?;
            match action {
                "0x12" | "0x0d" | "0x0e" => {
                    let src = if action == "0x12" { p0 } else { p1 };
                    let slot = &snapshot["slots"][src["slot"].to_string()];
                    c.eq(
                        "authenticated tenure",
                        slot["state"].clone(),
                        &json!(if action == "0x0d" {
                            "pending_delay"
                        } else {
                            "active"
                        }),
                    );
                    c.eq(
                        "authenticated guardian",
                        slot["guardian"].clone(),
                        &src["guardian"],
                    );
                    if action == "0x12" {
                        let halt_id = first["halt_txid"]
                            .as_str()
                            .ok_or("ORIGIN_STATUS_INCOMPLETE")?;
                        let h = chain["txs"][halt_id]["confirmed_height"]
                            .as_u64()
                            .ok_or("ORIGIN_STATUS_INCOMPLETE")?;
                        let after = crate::origin::guardian_snapshot(&context, h)?;
                        let closed = &after["slots"][src["slot"].to_string()];
                        c.eq("post-halt state", closed["state"].clone(), &json!("vacant"));
                        c.eq(
                            "post-halt outpoint",
                            closed["outpoint"].clone(),
                            &first["vacant_after_halt"],
                        );
                    }
                }
                "0x0f" => {
                    let effective = h
                        .checked_add(
                            r["effective_delay_blocks"]
                                .as_u64()
                                .ok_or("ORIGIN_STATUS_INCOMPLETE")?,
                        )
                        .ok_or("ORIGIN_STATUS_INCOMPLETE")?;
                    let after = crate::origin::guardian_snapshot(&context, effective)?;
                    c.eq(
                        "effective roster revision",
                        after["revision"].clone(),
                        &r["revision"],
                    );
                    for slot in r["slots"].as_array().into_iter().flatten() {
                        if slot["action"] == "retain_active" {
                            let current = &after["slots"][slot["slot"].to_string()];
                            c.eq(
                                "retained active",
                                current["state"].clone(),
                                &json!("active"),
                            );
                            c.eq(
                                "retained outpoint",
                                current["outpoint"].clone(),
                                &slot["active_outpoint"],
                            );
                            c.eq(
                                "retained tenure",
                                current["guardian_id"].clone(),
                                &slot["guardian_id"],
                            );
                        }
                    }
                }
                _ => {}
            }
            Ok(status)
        })();
        let original = if action == "0x09" {
            "ADMIT"
        } else {
            "ADMIT_WARD"
        };
        c.observe(op, json!({"verdict":original,"refusal":null}));
        c.finish(label);
    }
    let mut i = i;
    for s in v["assent_verdicts"].as_array().into_iter().flatten() {
        i["contract"] = v["contract"]["object"].clone();
        i["assent"] = s["assent"]["object"].clone();
        let op = dispatch("assent", &i);
        if op.is_ok() && s.get("verified_guardians").is_some() {
            let a = &i["assent"];
            let pin = i["contract"]["parties"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|p| p["party_id"] == a["payload"]["party_id"])
                .map(|p| &p["name_pin"])
                .unwrap_or(&Value::Null);
            match crate::origin::verify_ward(
                &i,
                a,
                pin,
                "contract_assent",
                chain["tip_height"].as_u64().unwrap_or(0),
                chain["now"].as_u64().unwrap_or(0),
            ) {
                Ok((slots, guardians)) => {
                    c.eq("verified slots", json!(slots), &s["verified_slots"]);
                    c.eq(
                        "verified guardians",
                        json!(guardians),
                        &s["verified_guardians"],
                    );
                    c.eq(
                        "derived event class",
                        json!("contract_assent"),
                        &s["derived_event_class"],
                    );
                    c.eq(
                        "authenticated revision",
                        a["payload"]["guardian_context"]["revision"].clone(),
                        &s["verified_revision"],
                    );
                }
                Err(e) => c.errors.push(format!("assent quorum: {e}")),
            }
        }
        c.observe(op, want(s));
        c.finish(s["id"].as_str().unwrap_or("ward assent"));
    }
    let co = &v["co_tenant_same_role_contract"];
    i["contract"] = co["contract"]["object"].clone();
    i["assents"] = Value::Array(
        co["assents"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|a| a["object"].clone())
            .collect(),
    );
    let outcome = dispatch("contract_assents", &i);
    if outcome.is_ok() {
        let ids: BTreeSet<_> = i["assents"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a["payload"]["party_id"].as_str())
            .collect();
        c.eq(
            "covered parties",
            json!(ids),
            &co["expected_covered_party_ids"],
        );
    }
    c.observe(outcome, want(co));
    c.finish("co-tenant coverage");
    let rec = &v["name_recovery_positive_traces"];
    for (key, candidate, retired, bad) in [
        (
            "branch_a_timely_0x10_cancel_restores_b1",
            "candidate_b2",
            &rec["candidate_b2"]["object"],
            "expected_cancelled_b2_refusal",
        ),
        (
            "branch_b_post_delay_recovery_promotes_b3",
            "candidate_b3",
            &v["name_binding"]["object"],
            "expected_superseded_b1_refusal",
        ),
    ] {
        let r = &rec[key];
        let mut b = ob.clone();
        b["recovery_bindings"] = json!([rec[candidate]["object"]]);
        let mut i = json!({"chain":r["chain_state"],"origin_bundle":b,"assert_binding_id":r["expected_active_binding_id"],"trusted_origin_issuer_pins":v["trusted_origin_issuer_pins"]});
        i["expect_active_recovery_seal"] = r["expected_active_recovery_seal"].clone();
        let op = dispatch("origin_status", &i);
        i["assert_binding_id"] = json!(object_id(retired));
        c.step(
            "origin_status",
            &i,
            &json!({"verdict":"REFUSE","refusal":r[bad]}),
            "retired binding",
        );
        c.observe(op, json!({"verdict":"ADMIT_WARD","refusal":null}));
        c.finish(key);
    }
}
fn trace_outcome(c: &mut Checks, label: &str, actual: crate::Outcome, expected: &Value) -> bool {
    if let Err(e) = &actual {
        if e.starts_with("UNIMPLEMENTED") {
            c.pending.insert(format!("{label}: {e}"));
            c.observe(actual.clone(), expected.clone());
            return false;
        }
    }
    let got = observed(actual);
    let accepted = got["verdict"] == "ADMIT";
    c.actual = Some(got.clone());
    c.expected = Some(expected.clone());
    c.eq(label, got, expected);
    accepted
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
    for key in ["raw_input_hex", "executed_resource_path"] {
        if let Some(value) = child.get(key) {
            i[key] = value.clone();
        }
    }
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
    c.finish("mempool single-use");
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

    c.finish("crash and witness-verified restart");
    let execute = &child["step_c_confirmed_execute"];
    let receipt = &execute["receipt"]["object"];
    let mut settled = false;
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
            settled = true;
        }
    }
    // A failed predecessor is not a license to import a fixture's ideal journal.
    // Reopen the journal really obtained and attempt all three retries, scoring their prerequisites too.
    let mut restarted = crate::journal::reopen_trace(&station, &i)?;
    balance_assertions(
        c,
        &restarted,
        &execute["expected_settled_balances"],
        "replayed balances",
    );
    let head = restarted.head.clone();
    c.finish("confirmed execution, settlement and replayed balances");
    c.eq("settled predecessor", json!(settled), &json!(true));
    let bad = &child["step_d_unauthenticated_replay_rejected"];
    i["invocation"] = bad["invocation"]["object"].clone();
    trace_outcome(
        c,
        "unauthenticated retry",
        crate::journal::admit_trace(&i, &mut restarted),
        &want(bad),
    );
    c.finish("unauthenticated retry");
    c.eq("settled predecessor", json!(settled), &json!(true));
    let replay = &child["step_e_authenticated_replay_same_invocation_id"];
    i["invocation"] = request.clone();
    let outcome = crate::journal::admit_trace(&i, &mut restarted);
    let cached = restarted.cached_receipt(&object_id(&request["payload"]));
    c.eq(
        "authenticated cached receipt",
        json!(cached.map(object_id)),
        &replay["cached_receipt_content_addr"],
    );
    let behavior = if outcome == Ok("ADMIT") && cached == Some(receipt) && head == restarted.head {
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
    c.finish("authenticated idempotent retry");
    c.eq("settled predecessor", json!(settled), &json!(true));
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
    c.finish("new nonce");
    let rollback = &v["atomic_quota_rollback"];
    let mut ri = case_inputs(
        v,
        &chain,
        &rollback["grant"]["object"],
        &rollback["invocation"]["object"],
        "a",
    );
    for key in ["raw_input_hex", "executed_resource_path"] {
        if let Some(value) = rollback.get(key) {
            ri[key] = value.clone();
        }
    }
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

    c.finish("atomic quota rollback");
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
    trace_outcome(
        c,
        "child issuer revocation",
        crate::journal::admit_trace(&ri, &mut rj),
        &json!({"verdict":"REFUSE","refusal":rev["first_observation_refusal"]}),
    );
    {
        journal_write(c, "issuer closure", &rj, &rev["closure_journal_write"]);
        c.finish("first observation of issuer revocation");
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
    c.finish("closed child retry");
    Ok(())
}
fn delegation(c: &mut Checks, v: &Value) {
    let budget = ledger::delegation::allocations(&v["parent_grant"]["object"]["payload"]);
    c.observe(
        budget.as_ref().map(|_| "ADMIT").map_err(Clone::clone),
        json!({"verdict":"ADMIT","refusal":null}),
    );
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
    c.finish("aggregate budget");
    for key in ["r85_negative_parent", "r86_negative_parent"] {
        let g = &v[key];
        let op = ledger::delegation::allocations(&g["object"]["payload"]).map(|_| "ADMIT");
        c.observe(
            op,
            json!({"verdict":"REFUSE","refusal":g["expected_refusal"]}),
        );
        c.finish(key);
    }
    if let Err(e) = delegation_flow(c, v) {
        if e.starts_with("UNIMPLEMENTED") {
            c.pending.insert(e);
        } else {
            c.errors.push(format!("delegation trace: {e}"));
        }
    }
}
fn execute(suite: &str, v: &Value) -> Result<Checks, String> {
    let prefix = suite.get(..8).ok_or("invalid trace id")?;
    let mut c = Checks {
        trace: prefix.into(),
        ..Default::default()
    };
    let mut defer = |step: usize, path: &str, val: &Value| {
        let mut check = Checks::default();
        check.independent_fields(path, val);
        c.n += check.n;
        c.deferred.entry(step).or_default().extend(check.errors);
    };
    for (k, o) in v.as_object().ok_or("trace object required")? {
        if k == "steps" {
            continue;
        } // The explicit step arrays are checked at execution.
        if prefix == "trace-02" && k == "assent_verdicts" {
            for (ix, e) in o.as_array().into_iter().flatten().enumerate() {
                defer(7 + ix, &format!("/{k}/{ix}"), e);
            }
        } else if prefix == "trace-02" && k == "name_recovery_positive_traces" {
            for (name, e) in o.as_object().into_iter().flatten() {
                defer(
                    if name.contains("branch_b") || name == "candidate_b3" {
                        12
                    } else {
                        11
                    },
                    &format!("/{k}/{name}"),
                    e,
                );
            }
        } else if prefix == "trace-03" && k == "child_1_trace" {
            for (name, e) in o.as_object().into_iter().flatten() {
                let ix = match name.as_bytes().get(5).filter(|_| name.starts_with("step_")) {
                    Some(letter @ b'a'..=b'f') => 4 + usize::from(letter - b'a'),
                    _ => 4,
                };
                defer(ix, &format!("/{k}/{name}"), e);
            }
        } else {
            let ix = match k.as_str() {
                "name_binding" => 2,
                "stage_0_initial_activation" => 3,
                "stage_1_appointment" => 4,
                "stage_2_activation" => 5,
                "roster_transition" => 6,
                "contract" => 7,
                "co_tenant_same_role_contract" => 10,
                "r85_negative_parent" => 2,
                "r86_negative_parent" => 3,
                "child_1_single_use" => 4,
                "atomic_quota_rollback" => 10,
                "child_2_issuer_revocation" => 11,
                _ => 1,
            };
            defer(ix, &format!("/{k}"), o);
        }
    }
    match suite {
        "trace-01-mail-offline-revoke" => admissions(&mut c, v, false),
        "trace-02-guardian-succession-assent" => guardians(&mut c, v),
        "trace-03-delegation-pool-single-use" => delegation(&mut c, v),
        "trace-04-agent-guardian-intake" => admissions(&mut c, v, true),
        _ => return Err(format!("unknown trace {suite}")),
    }
    let required = if matches!(prefix, "trace-01" | "trace-04") {
        4
    } else {
        12
    };
    if c.rows.len() != required
        || c.error_mark != c.errors.len()
        || c.pending_mark != c.pending.len()
        || c.deferred.values().any(|errors| !errors.is_empty())
    {
        return Err(format!(
            "{suite}: incomplete trace ({}/{required} steps); pending: {:?}; errors: {:?}",
            c.rows.len(),
            c.pending,
            c.errors
        ));
    }
    Ok(c)
}
pub fn steps(suite: &str, v: &Value) -> Result<Vec<Row>, String> {
    Ok(execute(suite, v)?.rows)
}
