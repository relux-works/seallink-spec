use super::{agent, commit_result, digest, patch, str_at, Journal};
use crate::{ledger, origin, protocol, wire, Decision};
use serde_json::{json, Value};
type R<T> = Result<T, String>;
fn check(v: bool, msg: &str) -> R<()> {
    if v {
        Ok(())
    } else {
        Err(msg.into())
    }
}
fn list<'a>(v: &'a Value, k: &str) -> R<&'a Vec<Value>> {
    v[k].as_array().ok_or_else(|| format!("missing {k}"))
}
fn objects(v: &Value, k: &str) -> R<Vec<Value>> {
    Ok(list(v, k)?.iter().map(|x| x["object"].clone()).collect())
}
fn status(r: R<()>) -> (String, Value) {
    match r {
        Ok(()) => ("ADMIT".into(), Value::Null),
        Err(e) if e == "outcome: UNCERTAIN" || e == "UNCERTAIN" => {
            ("UNCERTAIN".into(), Value::Null)
        }
        Err(e) => ("REFUSE".into(), json!(e)),
    }
}
fn oracle(result: R<()>, step: &Value) -> R<()> {
    let (v, code) = status(result);
    check(
        step["expected_verdict"] == v && step["expected_refusal"] == code,
        &format!("{} observed {v} {code}", step["name"]),
    )
}
fn check_decision(r: Decision, s: &Value) -> R<()> {
    match r {
        Decision::Verdict(v, c) => check(
            s["expected_verdict"] == v && s["expected_refusal"].as_str() == c.as_deref(),
            &format!("{} observed {v} {c:?}", s["id"]),
        ),
        Decision::Incomplete(e) => Err(e),
    }
}
fn entry(j: &Journal, g: &Value) -> R<()> {
    let n = g["entry"]["object"]["pos"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or("missing entry pos")?;
    let actual = j
        .entries
        .get(n as usize - 1)
        .ok_or("missing resulting journal entry")?;
    let mut b = wire::decode(str_at(actual, "prev_commitment")?)?;
    b.extend(wire::jcs(actual));
    check(
        g["entry"]["object"] == *actual
            && g["c_before"] == actual["prev_commitment"]
            && g["c_after"] == wire::hex(&wire::h_tag("seallink-journal-step/1", &b)),
        "journal entry/commitment mismatch",
    )
}
fn bundle(d: &Value) -> R<Value> {
    let mut b = json!({"origin":d["origin"]["object"],"origin_anchor_txid":d["origin_anchor_txid"],"name_binding":d["name_binding"]["object"],"name_binding_txid":d["name_binding_txid"]});
    if d.get("guardian_records").is_some() {
        b["guardian_records"] = json!(objects(d, "guardian_records")?);
        b["guardian_assents"] = json!(objects(d, "guardian_assents")?);
        b["initial_guardian_disclosures"] = d["initial_guardian_disclosures"].clone();
    } else {
        let a = &d["stage_0_initial_activation"];
        let p = &d["stage_1_appointment"];
        b["guardian_records"] = json!([
            a["guardian_record"]["object"],
            p["guardian_record"]["object"]
        ]);
        b["guardian_assents"] = json!([
            a["guardian_assent"]["object"],
            p["guardian_assent"]["object"]
        ]);
        b["roster_records"] = json!([d["roster_transition"]["roster_record"]["object"]]);
        b["initial_guardian_disclosures"] = json!({"1":d["initial_guardian_1_disclosure"]});
        b["opened_majority_unix"] =
            d["majority_disclosure"]["majority_obj"]["majority_unix"].clone();
        b["majority_salt_hex"] = d["majority_disclosure"]["salt_hex"].clone();
    }
    Ok(b)
}
pub(super) fn succession(d: &Value) -> R<()> {
    let c = &d["chain_state"];
    let b = bundle(d)?;
    let i = json!({"chain":c,"origin_bundle":b,"contract":d["contract"]["object"],"trusted_origin_issuer_pins":d["trusted_origin_issuer_pins"]});
    origin::verify(&i, &[])?;
    for s in list(d, "assent_verdicts")? {
        let mut t = i.clone();
        t["assent"] = s["assent"]["object"].clone();
        let verdict = protocol::run("assent", &t, &[]).ok_or("assent unavailable")?;
        check_decision(verdict, s)?;
        if s["expected_verdict"] == "ADMIT" {
            let a = &t["assent"]["guardian_approvals"];
            let xs = a.as_array().ok_or("guardian approvals missing")?;
            let slots: Vec<_> = xs.iter().map(|v| &v["slot"]).collect();
            let guardians: Vec<_> = xs.iter().map(|v| &v["guardian_name"]).collect();
            check(
                s["verified_slots"] == json!(slots)
                    && s["verified_guardians"] == json!(guardians)
                    && s["verified_revision"]
                        == t["assent"]["payload"]["guardian_context"]["revision"]
                    && s["derived_event_class"] == "contract_assent",
                "guardian attestations differ",
            )?;
        }
    }
    let co = &d["co_tenant_same_role_contract"];
    let mut x = i.clone();
    x["contract"] = co["contract"]["object"].clone();
    x["assents"] = json!(objects(co, "assents")?);
    check_decision(
        protocol::run("contract_assents", &x, &[]).ok_or("co-tenant verifier unavailable")?,
        co,
    )?;
    let mut ids = list(&x, "assents")?
        .iter()
        .map(|a| str_at(&a["payload"], "party_id"))
        .collect::<R<Vec<_>>>()?;
    ids.sort_unstable();
    check(
        json!(ids) == co["expected_covered_party_ids"],
        "co-tenant party coverage differs",
    )?;
    let recovery = &d["name_recovery_positive_traces"];
    for (key, candidate, disposition) in [
        (
            "branch_a_timely_0x10_cancel_restores_b1",
            "candidate_b2",
            "cancelled_restored",
        ),
        (
            "branch_b_post_delay_recovery_promotes_b3",
            "candidate_b3",
            "promoted",
        ),
    ] {
        let branch = &recovery[key];
        let mut r = i.clone();
        r["chain"] = branch["chain_state"].clone();
        r["origin_bundle"]["recovery_bindings"] = json!([recovery[candidate]["object"]]);
        let state = origin::verify(&r, &[])?;
        let seal = &state.active_recovery_seal;
        check(
            state.recovery == disposition
                && digest(&state.binding) == branch["expected_active_binding_id"]
                && json!({"txid":seal["txid"],"vout":seal["vout"]})
                    == branch["expected_active_recovery_seal"],
            "recovery binding/seal resolution differs",
        )?;
    }
    Ok(())
}

pub(super) fn guardian(d: &Value) -> R<()> {
    let mut c = d["initial_chain_state"].clone();
    let b = bundle(d)?;
    let (mut j, mut w) = Journal::from_seed(
        &d["initial_journal_state"],
        str_at(&c, "network")?,
        str_at(&c, "genesis")?,
    )?;
    for s in list(d, "steps")? {
        if let Some(p) = s.get("chain_patch") {
            patch(&mut c, p);
        }
        let grant = &d[str_at(s, "grant_ref")?]["object"];
        let x = json!({"chain":c,"executor_cfg":d["executor_config"],"journal":d["initial_journal_state"],"trusted_origin_issuer_pins":d["trusted_origin_issuer_pins"],"origin_bundle":b,"bundle":{"origin_bundle":b,"grants":[grant]},"raw_message_utf8":d["raw_message_utf8"],"invocation":s["invocation"]["object"]});
        let outcome = protocol::admit_with_journal(&x, &[], &mut j, &mut w);
        let admitted = outcome.is_ok();
        oracle(outcome, s)?;
        if !admitted {
            if let Some(drop) = s.get("dropped_before_model_context") {
                check(*drop == true, "strict_drop disposition differs")?
            };
            continue;
        }
        let result = agent::frame(&x, grant)?;
        check(
            digest(&result) == s["receipt"]["object"]["payload"]["result_sha256"]
                && result == s["result_object"]["object"]
                && s["verified_slots"] == result["verified_slots"]
                && s["verified_guardians"] == result["verified_guardians"]
                && s["derived_event_class"] == "effect_grant",
            "AuthorityFrame or result differs",
        )?;
        entry(&j, &s["journal_write"])?;
        commit_result(&x, &s["receipt"]["object"], &mut j, &mut w)?;
        entry(&j, &s["settlement_journal_write"])?;
    }
    Ok(())
}
pub(super) fn budget(d: &Value) -> R<()> {
    let parent = &d["parent_grant"]["object"]["payload"];
    ledger::delegation_budget(parent)?;
    ledger::delegation_ranges(parent)?;
    check(
        ledger::delegation_budget(&d["r85_negative_parent"]["object"]["payload"])
            .err()
            .as_deref()
            == d["r85_negative_parent"]["expected_refusal"].as_str(),
        "R8.5 invalid allocation outcome",
    )?;
    check(
        ledger::delegation_ranges(&d["r86_negative_parent"]["object"]["payload"])
            .err()
            .as_deref()
            == d["r86_negative_parent"]["expected_refusal"].as_str(),
        "R8.6 overlapping row outcome",
    )?;
    Ok(())
}
pub(super) fn delegation(d: &Value) -> R<()> {
    let t = &d["child_1_trace"];
    let chain = &d["initial_chain_state"];
    let id = str_at(d, "station_a_journal_id")?;
    let make = |key: &str| {
        Journal::new(
            key,
            chain["network"].as_str().unwrap_or(""),
            chain["genesis"].as_str().unwrap_or(""),
        )
    };
    let parent = &d["parent_grant"]["object"];
    let child = &d["child_1_single_use"]["object"];
    let mut x = json!({"chain":chain,"executor_cfg":d["station_a_config"],"invocation":t["invocation"]["object"],"use_txid":t["use_txid_wrapper"],"actual_quota_usage":t["actual_quota_usage"],"journal":{"journal_id":id},"bundle":{"grants":[parent,child]}});
    let mut j = make(id)?;
    let mut w = j.witness.clone();
    oracle(
        protocol::admit_with_journal(&x, &[], &mut j, &mut w),
        &t["step_a_mempool_unconfirmed"],
    )?;
    patch(&mut x["chain"], &d["confirm_use_tx_patch"]);
    let crash_id = str_at(d, "station_a_crash_journal_id")?;
    let mut crash = make(crash_id)?;
    let mut ext = crash.witness.clone();
    let mut c = x.clone();
    c["journal"]["journal_id"] = json!(crash_id);
    protocol::admit_with_journal(&c, &[], &mut crash, &mut ext)?;
    let suspended = &t["step_b_crash_in_effect_window"];
    for g in list(suspended, "crash_journal_writes")? {
        entry(&crash, g)?;
    }
    let n = ext.pos;
    crash = crash.restart(&ext)?;
    let outcome = status(protocol::admit_with_journal(&c, &[], &mut crash, &mut ext)).0;
    check(
        suspended["expected_verdict_after_restart"] == outcome
            && suspended["reservation_retained"]
                == crash.pending(&digest(&c["invocation"]["payload"]))
            && suspended["zero_second_effect"] == (n == ext.pos),
        "restart did not retain the uncertain reservation",
    )?;
    let executed = &t["step_c_confirmed_execute"];
    let receipt = &executed["receipt"]["object"];
    protocol::admit_with_journal(&x, &[], &mut j, &mut w)?;
    check(
        digest(&executed["result_object"]["object"]) == receipt["payload"]["result_sha256"],
        "agent result hash differs",
    )?;
    commit_result(&x, receipt, &mut j, &mut w)?;
    for g in list(executed, "journal_chain")? {
        entry(&j, g)?
    }
    j = j.restart(&w)?;
    let before = w.pos;
    let s = &t["step_d_unauthenticated_replay_rejected"];
    let mut retry = x.clone();
    retry["invocation"] = s["invocation"]["object"].clone();
    oracle(protocol::admit_with_journal(&retry, &[], &mut j, &mut w), s)?;
    let s = &t["step_e_authenticated_replay_same_invocation_id"];
    oracle(protocol::admit_with_journal(&x, &[], &mut j, &mut w), s)?;
    let cached = j
        .cached(&digest(&x["invocation"]["payload"]))?
        .ok_or("cached receipt missing")?;
    check(
        w.pos == before && digest(cached) == s["cached_receipt_content_addr"],
        "retry executed again or recovered wrong receipt",
    )?;
    let s = &t["step_f_new_nonce_replay"];
    retry["invocation"] = s["invocation"]["object"].clone();
    patch(&mut retry["chain"], &s["chain_patch"]);
    oracle(protocol::admit_with_journal(&retry, &[], &mut j, &mut w), s)?;
    let rollback = &d["atomic_quota_rollback"];
    let rid = str_at(d, "station_a_rollback_journal_id")?;
    let mut r = make(rid)?;
    let mut ext = r.witness.clone();
    let mut i = x.clone();
    i["journal"]["journal_id"] = json!(rid);
    i["invocation"] = rollback["invocation"]["object"].clone();
    i["bundle"]["grants"] = json!([parent, rollback["grant"]["object"]]);
    oracle(
        protocol::admit_with_journal(&i, &[], &mut r, &mut ext),
        rollback,
    )?;
    check(
        ext.pos == 0 && r.entries.is_empty() && r.restart(&ext)?.entries.is_empty(),
        "failed quota reservation changed journal",
    )?;
    let rev = &d["child_2_issuer_revocation"];
    let sid = str_at(d, "station_b_journal_id")?;
    let mut j = make(sid)?;
    let mut w = j.witness.clone();
    let mut z = json!({"chain":chain,"executor_cfg":d["station_b_config"],"journal":{"journal_id":sid},"bundle":{"grants":[parent,rev["grant"]["object"]]}});
    for (key, code) in [
        ("first_invocation", "first_observation_refusal"),
        ("subsequent_invocation", "subsequent_request_refusal"),
    ] {
        z["invocation"] = rev[key]["object"].clone();
        check(
            status(protocol::admit_with_journal(&z, &[], &mut j, &mut w)).1 == rev[code],
            "child issuer revocation differs",
        )?;
    }
    entry(&j, &rev["closure_journal_write"])?;
    Ok(())
}
