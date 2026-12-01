//! Stateful adapters for the four RFC 8448-style trace documents.
use crate::execute;
use crate::{
    grants::{self, Journal},
    ledger, schema, wire, Case, Outcome,
};
use serde_json::{json, Value};
mod delegation;
mod succession;

fn patch(target: &mut Value, p: &Value) {
    if let Some(fields) = p.as_object() {
        if !target.is_object() {
            *target = json!({})
        }
        let dst = target.as_object_mut().unwrap();
        for (k, v) in fields {
            if v.is_null() {
                dst.remove(k);
            } else {
                patch(dst.entry(k).or_insert(Value::Null), v);
            }
        }
    } else {
        *target = p.clone()
    }
}
fn hash(v: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(v)))
}
fn rows(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn wrap(v: &Value) -> &Value {
    &v["object"]
}
fn eq<T: std::fmt::Debug + PartialEq>(name: &str, got: T, want: T) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{name}: got {got:?}, expected {want:?}"))
    }
}
fn verdict(s: &Value) -> Outcome {
    match s["expected_verdict"].as_str() {
        Some("ADMIT") => Outcome::Admit,
        Some("REFUSE") => Outcome::Refuse(s["expected_refusal"].as_str().unwrap_or("").into()),
        _ => Outcome::Unsupported("trace verdict missing".into()),
    }
}
fn origin_bundle(d: &Value) -> Value {
    let mut b = json!({"origin":wrap(&d["origin"]),"origin_anchor_txid":d["origin_anchor_txid"],"name_binding":wrap(&d["name_binding"]),"name_binding_txid":d["name_binding_txid"]});
    for field in ["guardian_records", "guardian_assents"] {
        if let Some(a) = d[field].as_array() {
            b[field] = a.iter().map(wrap).cloned().collect()
        }
    }
    if let Some(v) = d.get("initial_guardian_disclosures") {
        b["initial_guardian_disclosures"] = v.clone()
    }
    if let Some(v) = d.get("stage_0_initial_activation") {
        let a = &d["stage_1_appointment"];
        b["guardian_records"] = json!([wrap(&v["guardian_record"]), wrap(&a["guardian_record"])]);
        b["guardian_assents"] = json!([wrap(&v["guardian_assent"]), wrap(&a["guardian_assent"])]);
        b["roster_records"] = json!([wrap(&d["roster_transition"]["roster_record"])]);
        b["initial_guardian_disclosures"] = json!({"1":d["initial_guardian_1_disclosure"]});
        b["opened_majority_unix"] =
            d["majority_disclosure"]["majority_obj"]["majority_unix"].clone();
        b["majority_salt_hex"] = d["majority_disclosure"]["salt_hex"].clone();
    }
    b
}
fn journal_line(j: &Journal, line: &Value) -> Result<(), String> {
    let entry = j.entries.last().ok_or("no journal entry")?;
    eq("journal entry", entry, wrap(&line["entry"]))?;
    eq(
        "journal c_before",
        &entry["prev_commitment"],
        &line["c_before"],
    )?;
    eq(
        "journal c_after",
        Some(j.commitment.as_str()),
        line["c_after"].as_str(),
    )
}
fn check_result(d: &Value, s: &Value, grant: &Value, ward: bool) -> Result<(), String> {
    let value = wrap(&s["result_object"]);
    let invocation = wrap(&s["invocation"]);
    let p = &invocation["payload"];
    let receipt = wrap(&s["receipt"]);
    wire::validate(receipt, Some("seallink-receipt/1"), &Value::Null)?;
    eq(
        "receipt policy",
        &receipt["signatures"]["policy"],
        &json!({"m":1,"pks":[d["executor_config"]["key"]]}),
    )?;
    eq(
        "result_sha256",
        &receipt["payload"]["result_sha256"],
        &json!(hash(value)),
    )?;
    if ward {
        let args = &p["arguments"];
        let approvals = &grant["guardian_approvals"];
        let slots: Vec<_> = rows(approvals).map(|a| &a["slot"]).collect();
        let names: Vec<_> = rows(approvals).map(|a| &a["guardian_name"]).collect();
        let frame = json!({"origin_id":args["origin_id"],"subject_ward_name":args["subject_ward_name"],"revision":args["revision"],
            "grant_id":hash(&grant["payload"]),"invocation_id":hash(p),"channel":args["channel"],"message_sha256":args["message_sha256"],
            "verified_slots":slots,"verified_guardians":names,"recorded_at":receipt["payload"]["recorded_at"]});
        if !schema::valid_def("profile-agent.schema.json", "AuthorityFrame", &frame)
            || !schema::valid_def(
                "profile-agent.schema.json",
                "AgentGuardianMessageResult",
                value,
            )
        {
            return Err("invalid guardian message result".into());
        }
        eq("frame hash", &value["frame_sha256"], &json!(hash(&frame)))?;
        eq(
            "message hash",
            &value["message_sha256"],
            &json!(wire::hex(&wire::sha(
                d["raw_message_utf8"]
                    .as_str()
                    .ok_or("missing raw message")?
                    .as_bytes()
            ))),
        )?;
        eq("verified slots", &s["verified_slots"], &json!(slots))?;
        eq(
            "verified guardians",
            &s["verified_guardians"],
            &json!(names),
        )
    } else {
        if !schema::valid_def("profile-mail.schema.json", "MailReadResult", value) {
            return Err("invalid mail result".into());
        }
        let mime = wire::unhex(
            d["ledger_state"]["mime_bytes_hex"]
                .as_str()
                .ok_or("missing MIME bytes")?,
        )
        .ok_or("invalid MIME encoding")?;
        eq(
            "MIME length",
            &value["size_bytes"],
            &json!(mime.len().to_string()),
        )?;
        eq(
            "MIME digest",
            &value["mime_sha256"],
            &json!(wire::hex(&wire::sha(&mime))),
        )
    }
}

fn invocations(d: &Value, ward: bool) -> Result<(), String> {
    let mut c = d["initial_chain_state"].clone();
    let mut j = Journal::from_seed(
        &d["initial_journal_state"],
        c["network"].as_str().ok_or("network")?,
        c["genesis"].as_str().ok_or("genesis")?,
    )?;
    let mut errors = Vec::new();
    let steps = d["steps"]
        .as_array()
        .filter(|steps| !steps.is_empty())
        .ok_or("missing trace steps")?;
    for step in steps {
        if let Err(error) = invocation_step(d, ward, &mut c, &mut j, step) {
            errors.push(format!(
                "{}: {error}",
                step["name"].as_str().unwrap_or("unnamed step")
            ));
        }
    }
    if let Err(error) = j
        .restarted()
        .map_err(str::to_owned)
        .and_then(|replayed| eq("replay commitment", replayed.commitment, j.commitment))
    {
        errors.push(error);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(" | "))
    }
}

fn invocation_step(
    d: &Value,
    ward: bool,
    c: &mut Value,
    j: &mut Journal,
    s: &Value,
) -> Result<(), String> {
    let ls = &d["ledger_state"];
    if let Some(delta) = s.get("chain_patch") {
        patch(c, delta)
    }
    let grant = if ward {
        wrap(
            d.get(s["grant_ref"].as_str().ok_or("missing grant_ref")?)
                .ok_or("unknown grant_ref")?,
        )
    } else {
        wrap(&d["grant"])
    };
    let mut bundle = json!({"grants":[grant]});
    if ward {
        bundle["origin_bundle"] = origin_bundle(d)
    } else {
        bundle["recipient_auth_proof"] = ls["recipient_auth_proof"].clone();
        bundle["recipient_manifest"] = wrap(&ls["recipient_manifest"]).clone();
        bundle["manifests"] = c["manifests"].clone();
    }
    if s.get("invocation").is_none() {
        ledger::observe(&json!({"chain":c}))?;
        let seal = &grant["payload"]["revocation"]["seal"];
        let outcome = Outcome::from_check(ledger::seal(c, seal, 1));
        if outcome == Outcome::Refuse("SEAL_SPENT".into()) {
            let output = &c["txs"][seal["txid"].as_str().ok_or("seal txid")?]["outputs"]
                [seal["vout"].to_string()];
            let (spend, _, _) =
                ledger::observed_spend(c, seal, output)?.ok_or("spending tx missing")?;
            j.record_closure(&json!({"cause":"SEAL_SPENT","observed_at":c["now"],"observed_height":c["tip_height"],"spend_txid":spend,
                    "subject":{"subject_kind":"grant","subject_id":hash(&grant["payload"])}}))?;
            eq("observed spending txid", &s["spend_txid"], &json!(spend))?;
            journal_line(j, &s["journal_write"])?;
        }
        return eq(
            "spend observation",
            outcome,
            Outcome::Refuse(
                s["expected_seal_refusal"]
                    .as_str()
                    .ok_or("missing seal assertion")?
                    .into(),
            ),
        );
    }
    let mut i = json!({"chain":c,"executor_cfg":d["executor_config"],"journal_id":d["initial_journal_state"]["journal_id"],"invocation":wrap(&s["invocation"]),
            "bundle":bundle,"receipt_env":wrap(&s["receipt"]),"enabled_modules":["core"]});
    for (k, src) in [
        ("actual_message_meta", s),
        ("trusted_origin_issuer_pins", d),
    ] {
        if let Some(v) = src.get(k) {
            i[k] = v.clone()
        }
    }
    let result = grants::invoke_step(&i, j);
    let mut checks = vec![eq("decision", &result, &verdict(s))];
    if result == Outcome::Admit {
        checks.push(journal_line(j, &s["journal_write"]));
        checks.push(check_result(d, s, grant, ward));
        let settlement = grants::commit_step(&i, j);
        checks.push(eq("settlement", &settlement, &Outcome::Admit));
        if settlement == Outcome::Admit {
            checks.push(journal_line(j, &s["settlement_journal_write"]));
        }
    } else if let Some(rc) = s.get("receipt") {
        let receipt = wrap(rc);
        checks.push(wire::validate(receipt, Some("seallink-receipt/1"), &i).map_err(str::to_owned));
        if let Outcome::Refuse(code) = result {
            checks.push(eq(
                "refusal receipt code",
                receipt["payload"]["refusal_code"].as_str(),
                Some(code.as_str()),
            ));
        }
    }
    let errors: Vec<_> = checks.into_iter().filter_map(Result::err).collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(", "))
    }
}

pub fn direct(name: &str, d: &Value) -> Vec<Case> {
    let result = match name {
        "trace-01-mail-offline-revoke" => invocations(d, false),
        "trace-02-guardian-succession-assent" => succession::run(d),
        "trace-03-delegation-pool-single-use" => delegation::run(d),
        "trace-04-agent-guardian-intake" => invocations(d, true),
        _ => Err("unknown trace".into()),
    };
    vec![Case::check(
        name,
        result.map_or_else(|e| Outcome::Value(json!({"failure":e})), |_| Outcome::Valid),
        Outcome::Valid,
    )]
}
