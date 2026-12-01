//! Stateful replay for RUNNERS §6.3.
use super::{eq, hash, patch, verdict, wrap};
use crate::{
    grants::{self, Journal},
    schema, Outcome,
};
use serde_json::{json, Value};

fn fresh(chain: &Value, id: &Value) -> Result<Journal, String> {
    Journal::from_seed(
        &json!({"journal_id":id}),
        chain["network"].as_str().ok_or("missing network")?,
        chain["genesis"].as_str().ok_or("missing genesis")?,
    )
    .map_err(str::to_string)
}
fn balances(j: &Journal) -> Result<Value, String> {
    let mut b = json!({});
    for v in j.state["quotas_used"]
        .as_array()
        .ok_or("missing quota balance array")?
    {
        let key = v["quota_tuple"]
            .as_array()
            .ok_or("missing quota tuple")?
            .iter()
            .map(|k| k.as_str().ok_or("quota tuple field"))
            .collect::<Result<Vec<_>, _>>()?;
        let display = format!(
            "{}|{}",
            v["scope"].as_str().ok_or("missing quota account")?,
            key.join("|")
        );
        if b.get(&display).is_some() {
            return Err("duplicate exported balance".into());
        }
        b[display] = v["used"].clone();
    }
    Ok(b)
}
fn read_expected(s: &Value, k: &str) -> Result<Outcome, String> {
    Ok(match s[k].as_str().ok_or_else(|| format!("missing {k}"))? {
        "ADMIT" => Outcome::Admit,
        "UNCERTAIN" => Outcome::Value(json!("UNCERTAIN")),
        refusal => Outcome::Refuse(refusal.into()),
    })
}
fn assert_no_writes(label: &str, i: &Value, j: &mut Journal, want: Outcome) -> Result<(), String> {
    let before = (j.entries.len(), j.commitment.clone(), j.state.clone());
    eq(label, grants::invoke_step(i, j), want)?;
    eq(
        label,
        before,
        (j.entries.len(), j.commitment.clone(), j.state.clone()),
    )
}
fn budget(d: &Value) -> Result<(), String> {
    let p = &d["parent_grant"]["object"]["payload"];
    let totals =
        grants::delegation::allocation(p).map_err(|e| format!("parent allocation: {e:?}"))?;
    let report = &d["r85_aggregate_budget"];
    eq(
        "aggregate budget totals",
        &totals,
        &report["computed_totals"],
    )?;
    let mut count = 0u64;
    let mut bytes = 0u64;
    for q in p["delegate"]["pools"].as_array().ok_or("missing pools")? {
        let n = q["max"]
            .as_str()
            .ok_or("quota maximum")?
            .parse::<u64>()
            .map_err(|_| "quota maximum")?;
        match q["kind"].as_str() {
            Some("seallink/bytes") => bytes = bytes.checked_add(n).ok_or("pool overflow")?,
            Some("seallink/count") => count = count.checked_add(n).ok_or("pool overflow")?,
            _ => {}
        }
    }
    eq(
        "aggregate call pool",
        Some(count),
        report["pool_max_calls"].as_u64(),
    )?;
    eq(
        "aggregate byte pool",
        Some(bytes),
        report["pool_max_bytes"].as_u64(),
    )?;
    eq(
        "parent budget comparison",
        Some(true),
        report["passed"].as_bool(),
    )?;
    for key in ["r85_negative_parent", "r86_negative_parent"] {
        let actual = grants::delegation::allocation(&d[key]["object"]["payload"]);
        eq(
            key,
            actual,
            Err(read_expected(&d[key], "expected_refusal")?),
        )?;
    }
    Ok(())
}

fn check_line(issues: &mut Vec<String>, label: &str, j: &Journal, line: &Value) {
    let wanted = wrap(&line["entry"]);
    let Some(entry) = j.entries.last() else {
        issues.push(format!("{label}: missing journal write"));
        return;
    };
    for key in [
        "body",
        "journal_id",
        "kind",
        "pos",
        "prev_commitment",
        "type",
    ] {
        if entry[key] != wanted[key] {
            issues.push(format!(
                "{label}: journal entry {key} differs (actual {}, expected {})",
                hash(&entry[key]),
                hash(&wanted[key])
            ));
        }
    }
    if entry.as_object().map(|m| m.keys().collect::<Vec<_>>())
        != wanted.as_object().map(|m| m.keys().collect::<Vec<_>>())
    {
        issues.push(format!("{label}: journal member names differ"));
    }
    for (which, actual) in [
        ("c_before", entry["prev_commitment"].as_str()),
        ("c_after", Some(j.commitment.as_str())),
    ] {
        if actual != line[which].as_str() {
            issues.push(format!(
                "{label} {which}: actual {}, expected {}",
                actual.unwrap_or("<missing>"),
                line[which]
            ));
        }
    }
}

pub(super) fn run(d: &Value) -> Result<(), String> {
    let mut issues = Vec::new();
    for (label, r) in [
        ("aggregate", budget(d)),
        ("child 1", child_1(d, &mut issues)),
        ("atomic rollback", rollback(d)),
        ("child 2 revocation", revoke(d, &mut issues)),
    ] {
        if let Err(e) = r {
            issues.push(format!("{label}: {e}"));
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues.join(" | "))
    }
}

fn child_1(d: &Value, issues: &mut Vec<String>) -> Result<(), String> {
    let c = &d["initial_chain_state"];
    let root = wrap(&d["parent_grant"]);
    let child = &d["child_1_trace"];
    let use_id = child["use_txid_wrapper"]
        .as_str()
        .ok_or("missing use transaction")?;
    eq(
        "single-use annex",
        &c["txs"][use_id]["opreturn_hex"],
        &child["use_opreturn_0x11_hex"],
    )?;
    let inv = wrap(&child["invocation"]);
    let iid = hash(&inv["payload"]);
    let mut i = json!({"chain":c,"invocation":inv,"bundle":{"grants":[root,wrap(&d["child_1_single_use"])]},
        "executor_cfg":d["station_a_config"],"use_txid":use_id,"enabled_modules":["core"],"actual_quota_usage":child["actual_quota_usage"]});
    let mut station = fresh(c, &d["station_a_journal_id"])?;
    assert_no_writes(
        "mempool use",
        &i,
        &mut station,
        verdict(&child["step_a_mempool_unconfirmed"]),
    )?;

    patch(&mut i["chain"], &d["confirm_use_tx_patch"]);
    let b = &child["step_b_crash_in_effect_window"];
    let mut crash = fresh(c, &d["station_a_crash_journal_id"])?;
    eq(
        "pre-crash reservation",
        grants::invoke_step(&i, &mut crash),
        Outcome::Admit,
    )?;
    let crash_lines = b["crash_journal_writes"]
        .as_array()
        .ok_or("missing crash records")?;
    eq("crash writes", crash.entries.len(), crash_lines.len())?;
    check_line(
        issues,
        "crash reservation",
        &crash,
        crash_lines.first().ok_or("missing crash reservation")?,
    );
    let old_head = crash.commitment.clone();
    let mut crash = crash.restarted().map_err(str::to_string)?;
    assert_no_writes(
        "crash replay",
        &i,
        &mut crash,
        read_expected(b, "expected_verdict_after_restart")?,
    )?;
    eq(
        "crash outcome",
        Some("uncertain"),
        b["expected_outcome"].as_str(),
    )?;
    eq(
        "retained reservation",
        Some(crash.state["reservations"].get(&iid).is_some()),
        b["reservation_retained"].as_bool(),
    )?;
    eq(
        "zero repeat effect",
        Some(crash.commitment == old_head),
        b["zero_second_effect"].as_bool(),
    )?;
    eq(
        "unsettled debits",
        crash.state["reservations"][&iid]["reservations"]
            .as_array()
            .map(|a| a.len() as u64),
        b["expected_unsettled_count"].as_u64(),
    )?;

    let done = &child["step_c_confirmed_execute"];
    let lines = done["journal_chain"]
        .as_array()
        .filter(|a| a.len() == 2)
        .ok_or("expected reservation and settlement records")?;
    eq(
        "confirmed reservation",
        grants::invoke_step(&i, &mut station),
        verdict(done),
    )?;
    check_line(issues, "live reservation", &station, &lines[0]);
    let result = wrap(&done["result_object"]);
    if !schema::valid_def("profile-agent.schema.json", "AgentToolResult", result) {
        return Err("tool result schema".into());
    }
    let receipt = wrap(&done["receipt"]);
    eq(
        "signed result digest",
        &receipt["payload"]["result_sha256"],
        &json!(hash(result)),
    )?;
    i["receipt_env"] = receipt.clone();
    eq(
        "commit result",
        grants::commit_step(&i, &mut station),
        Outcome::Admit,
    )?;
    check_line(issues, "settlement", &station, &lines[1]);
    eq(
        "settled account balances",
        balances(&station)?,
        done["expected_settled_balances"].clone(),
    )?;
    let mut station = station.restarted().map_err(str::to_string)?;
    eq(
        "replayed balances",
        balances(&station)?,
        done["expected_settled_balances"].clone(),
    )?;
    let bad = &child["step_d_unauthenticated_replay_rejected"];
    i["invocation"] = wrap(&bad["invocation"]).clone();
    assert_no_writes("unauthenticated replay", &i, &mut station, verdict(bad))?;
    i["invocation"] = inv.clone();
    let cached = &child["step_e_authenticated_replay_same_invocation_id"];
    assert_no_writes("authenticated retry", &i, &mut station, verdict(cached))?;
    let returned = station.state["cached_receipts"]
        .get(&iid)
        .ok_or("missing cached receipt")?;
    eq(
        "cached receipt address",
        Some(hash(returned).as_str()),
        cached["cached_receipt_content_addr"].as_str(),
    )?;
    let replay = &child["step_f_new_nonce_replay"];
    patch(&mut i["chain"], &replay["chain_patch"]);
    i["invocation"] = wrap(&replay["invocation"]).clone();
    assert_no_writes("new nonce", &i, &mut station, verdict(replay))?;

    Ok(())
}
fn base(d: &Value, grant: &Value, env: &Value, cfg: &Value) -> Value {
    json!({"chain":d["initial_chain_state"],"executor_cfg":cfg,"bundle":{"grants":[wrap(&d["parent_grant"]),wrap(grant)]},"invocation":wrap(env),"enabled_modules":["core"]})
}
fn rollback(d: &Value) -> Result<(), String> {
    let c = &d["initial_chain_state"];
    let rollback = &d["atomic_quota_rollback"];
    let mut j = fresh(c, &d["station_a_rollback_journal_id"])?;
    let r = base(
        d,
        &rollback["grant"],
        &rollback["invocation"],
        &d["station_a_config"],
    );
    let initial = balances(&j)?;
    assert_no_writes("atomic quota rollback", &r, &mut j, verdict(rollback))?;
    eq(
        "rollback writes",
        Some(j.entries.len() as u64),
        rollback["expected_journal_writes"].as_u64(),
    )?;
    let j = j.restarted().map_err(str::to_string)?;
    eq(
        "rollback balances",
        Some(balances(&j)? == initial),
        rollback["expected_balances_unchanged"].as_bool(),
    )?;

    Ok(())
}
fn revoke(d: &Value, issues: &mut Vec<String>) -> Result<(), String> {
    let c = &d["initial_chain_state"];
    let revoke = &d["child_2_issuer_revocation"];
    let mut j = fresh(c, &d["station_b_journal_id"])?;
    let mut r = base(
        d,
        &revoke["grant"],
        &revoke["first_invocation"],
        &d["station_b_config"],
    );
    r["use_txid"] = revoke["issuer_branch_1_spend_txid"].clone();
    eq(
        "issuer revoke",
        grants::invoke_step(&r, &mut j),
        read_expected(revoke, "first_observation_refusal")?,
    )?;
    check_line(issues, "revocation", &j, &revoke["closure_journal_write"]);
    r["invocation"] = wrap(&revoke["subsequent_invocation"]).clone();
    assert_no_writes(
        "durable closure",
        &r,
        &mut j,
        read_expected(revoke, "subsequent_request_refusal")?,
    )
}
