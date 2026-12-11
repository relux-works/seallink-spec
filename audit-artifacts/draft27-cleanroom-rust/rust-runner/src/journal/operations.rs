use super::*;
use crate::{primitives, wire};
fn unsupported(reason: &str) -> String {
    format!("UNIMPLEMENTED: {reason}")
}
fn assert_eq(a: &Value, b: &Value, what: &str) -> Check {
    if a != b {
        Err(format!("ASSERTION: {what}"))
    } else {
        Ok(())
    }
}
fn module(i: &Value, name: &str) -> Check {
    if !arr(&i["enabled_modules"]).iter().any(|m| m == name) {
        return Err("ACTION_UNSUPPORTED".into());
    }
    Ok(())
}
fn snapshot(j: &Journal) -> Value {
    json!({"journal_id":j.id,"network":j.network,"genesis":j.genesis,"entries":j.entries,"witness_pos":j.witness.pos,"witness_commitment":j.witness.head,"receipt_store":j.receipt_store,"write_token":j.token})
}
pub(super) fn reopen(j: &Journal, i: &Value) -> Check<Journal> {
    let mut replayed = Journal::load(&snapshot(j), i, true)?;
    replayed.check(false)?;
    if replayed.head != j.head
        || replayed.pos != j.pos
        || replayed.token != j.token
        || replayed.pending != j.pending
        || replayed.closures != j.closures
        || replayed.closed_sessions != j.closed_sessions
        || replayed.nonces != j.nonces
        || replayed.zero_debit_halt_counts != j.zero_debit_halt_counts
        || replayed.balances != j.balances
        || replayed.watermarks != j.watermarks
        || replayed.receipts != j.receipts
        || replayed.consumed != j.consumed
        || replayed.burned != j.burned
        || replayed.sessions != j.sessions
        || replayed.seen_tokens != j.seen_tokens
        || replayed.recovery_boundary_cleared != j.recovery_boundary_cleared
        || replayed.boundary != j.boundary
    {
        return Err(LOST.into());
    }
    Ok(replayed)
}
fn mkey(l: &Value) -> Value {
    json!([
        l["account"],
        l["row_ordinal"],
        l.get("quota_kind").unwrap_or(&l["kind"]),
        l["resource"],
        l["unit"],
        l["window"]
    ])
}
fn amt(l: &Value, k: &str) -> Check<u64> {
    l[k].as_str()
        .ok_or("WIRE_MEMBER")?
        .parse()
        .map_err(|_| "WIRE_MEMBER".into())
}
// A valid witness commitment authenticates bytes, not their accounting semantics.
pub(super) fn check_settlement_lines(
    reservation: &Value,
    settlement: &Value,
    receipt: Option<&Value>,
) -> Check {
    if reservation["grant_id"] != settlement["grant_id"] {
        return Err(LOST.into());
    }
    let mut reserved = BTreeMap::new();
    for line in arr(&reservation["reservations"]) {
        if reserved.insert(jcs(&mkey(line)), line).is_some() {
            return Err(LOST.into());
        }
    }
    let lines = arr(&settlement["settlements"]);
    if let Some(receipt) = receipt {
        let payload = &receipt["payload"];
        if ["invocation_id", "grant_id", "outcome", "recorded_at"]
            .iter()
            .any(|field| payload[*field] != settlement[*field])
            || payload["action"] != reservation["action"]
            || arr(&payload["settlements"]).len() != lines.len()
        {
            return Err(LOST.into());
        }
    }
    for (index, line) in lines.iter().enumerate() {
        let original = reserved.remove(&jcs(&mkey(line))).ok_or(LOST)?;
        if let Some(receipt) = receipt {
            let signed = &receipt["payload"]["settlements"][index];
            if mkey(line) != mkey(signed)
                || signed["reserved"] != original["amount"]
                || signed["settled"] != line["settled"]
                || signed["released"] != line["released"]
            {
                return Err(LOST.into());
            }
        }
        if original["grant_id"] != line["grant_id"]
            || original["bucket_id"] != line["bucket_id"]
            || amt(line, "settled")?.checked_add(amt(line, "released")?)
                != Some(amt(original, "amount")?)
        {
            return Err(LOST.into());
        }
    }
    if !reserved.is_empty() {
        return Err(LOST.into());
    }
    Ok(())
}
pub(super) fn settle(j: &mut Journal, env: &Value, i: &Value) -> Outcome {
    let p = &env["payload"];
    let id = need(&p["invocation_id"])?;
    if let Some(old) = j.receipts.get(id) {
        if old == env {
            return Ok("ADMIT");
        }
        if old["payload"]["outcome"] != "uncertain" || p["outcome"] == "uncertain" {
            return Err("INVOKE_REPLAY".into());
        }
    }
    if j.burned.contains(id) {
        return Err("INVOKE_REPLAY".into());
    }
    let r = j.pending.get(id).ok_or("INVOKE_REPLAY")?;
    wire::run(
        &json!({"object":env,"expected_type":"seallink-receipt/1","enabled_modules":i["enabled_modules"]}),
    )?;
    let cfg = &i["executor_cfg"];
    if env["signatures"]["policy"] != json!({"m":1,"pks":[cfg["key"]]})
        || !primitives::check_set(&env["signatures"], &primitives::signing_digest(p), i)
    {
        return Err("WIRE_SIGNATURE".into());
    }
    if p["network"] != j.network || p["genesis"] != j.genesis {
        return Err("CHAIN_MISMATCH".into());
    }
    if p["executor_name"] != cfg["name"] {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    if p["grant_id"] != r["grant_id"]
        || p["action"] != r["action"]
        || p["executor_name"] != cfg["name"]
        || p["network"] != j.network
        || p["genesis"] != j.genesis
    {
        return Err("WIRE_MEMBER".into());
    }
    let mut pending = BTreeMap::new();
    for l in arr(&r["reservations"]) {
        if pending.insert(object_id(&mkey(l)), l).is_some() {
            return Err("WIRE_MEMBER".into());
        }
    }
    let mut matched = vec![];
    let mut usages = BTreeSet::new();
    for l in arr(&p["settlements"]) {
        let Some(expected) = pending.remove(&object_id(&mkey(l))) else {
            return Err("WIRE_MEMBER".into());
        };
        let usage = ["kind", "resource", "unit", "window"]
            .map(|k| l[k].as_str().unwrap_or(""))
            .join("|");
        if let Some(prev) = matched.iter().find_map(
            |(a, _, u): &(&Value, &Value, String)| if u == &usage { Some(*a) } else { None },
        ) {
            if ["quota_kind", "resource", "unit", "window"]
                .iter()
                .any(|k| prev[*k] != expected[*k])
            {
                return Err("WIRE_MEMBER".into());
            }
        }
        usages.insert(usage.clone());
        matched.push((expected, l, usage));
    }
    let usage = &i["actual_quota_usage"];
    if !pending.is_empty()
        || usage
            .as_object()
            .is_some_and(|u| u.keys().any(|k| !usages.contains(k)))
    {
        return Err("WIRE_MEMBER".into());
    }
    for (a, b, u) in &matched {
        let max = amt(a, "amount")?;
        if amt(b, "settled")? > max
            || usage
                .get(u)
                .is_some_and(|v| v.as_u64().is_none_or(|n| n > max))
        {
            return Err("QUOTA_EXCEEDED".into());
        }
    }
    let mut settled = vec![];
    let mut parity = BTreeMap::new();
    for (a, l, u) in matched {
        let value = amt(l, "settled")?;
        let release = amt(l, "released")?;
        if amt(l, "reserved")? != amt(a, "amount")?
            || value.checked_add(release) != Some(amt(l, "reserved")?)
            || p["outcome"] == "uncertain" && release != 0
            || usage.get(&u).is_some_and(|v| v.as_u64() != Some(value))
            || parity.insert(u, value).is_some_and(|v| v != value)
        {
            return Err("WIRE_MEMBER".into());
        }
        let mut b = a.clone();
        b.as_object_mut().ok_or("WIRE_MEMBER")?.remove("amount");
        b["released"] = l["released"].clone();
        b["settled"] = l["settled"].clone();
        settled.push(b);
    }
    let hash = object_id(env);
    let mut body = json!({"receipt_sha256":hash,"invocation_id":id,"grant_id":r["grant_id"],"outcome":p["outcome"],"recorded_at":p["recorded_at"],"settlements":settled});
    if r["single_use"] == true && !j.consumed.contains(need(&r["grant_id"])?) {
        body["closes_grant_id"] = r["grant_id"].clone();
        body["single_use_consumed"] = true.into();
        body["use_txid"] = r["use_txid"].clone()
    }
    j.receipt_store[&hash] = env.clone();
    j.append("settlement", &body)?;
    Ok("ADMIT")
}
fn phases(runner: &str, i: &Value, j: &mut Journal) -> Outcome {
    if i["skip_phase1"] != true {
        let v = admission::invocation(i, j)?;
        if v != "ADMIT" {
            return Ok(v);
        }
        if i["retry_before_commit"] == true {
            let pos = j.pos;
            if admission::invocation(i, j)? != "UNCERTAIN" || pos != j.pos {
                return Err("ASSERTION: uncertain replay".into());
            }
        }
    }
    if i["receipt_env"].is_null() && i["retry_before_commit"] == true {
        return Ok("UNCERTAIN");
    }
    if let Some(id) = i.get("override_grant_id") {
        if i["receipt_env"]["payload"]["grant_id"] != *id {
            return Err("WIRE_MEMBER".into());
        }
    }
    settle(j, &i["receipt_env"], i)?;
    if let Some(second) = i.get("second_receipt_env") {
        settle(j, second, i)?;
    }
    for (key, actual) in [
        ("expect_head_commitment", json!(j.head)),
        ("expect_total_entries", json!(j.pos)),
        (
            "expect_settlement_recorded_at",
            j.entries
                .last()
                .map(|e| e["body"]["recorded_at"].clone())
                .unwrap_or(Value::Null),
        ),
    ] {
        if let Some(w) = i.get(key) {
            assert_eq(w, &actual, key)?
        }
    }
    if let Some(w) = i.get("expect_single_use_closure_count") {
        let n = j
            .entries
            .iter()
            .filter(|e| e["kind"] == "settlement" && e["body"]["single_use_consumed"] == true)
            .count();
        assert_eq(w, &json!(n), "single-use settlement count")?;
    }
    if let Some(w) = i.get("expect_settlement_order") {
        let list = j
            .entries
            .iter()
            .rev()
            .find(|e| e["kind"] == "settlement")
            .ok_or(LOST)?;
        let mut keys = Vec::new();
        for l in arr(&list["body"]["settlements"]) {
            keys.push(format!(
                "{}:{}:{}:{}",
                need(&l["account"])?,
                l["row_ordinal"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                need(&l["quota_kind"])?,
                need(&l["unit"])?
            ));
        }
        assert_eq(w, &json!(keys), "settlement order")?;
    }
    for extra in arr(&i["extra_commits"]) {
        if extra["restart_before"] == true {
            *j = reopen(j, i)?;
        }
        let r = settle(j, extra.get("receipt_env").unwrap_or(extra), i);
        if extra.get("want_verdict").is_some() {
            let got = crate::observed(r);
            assert_eq(
                &extra["want_verdict"],
                &got["verdict"],
                "extra commit verdict",
            )?;
            assert_eq(
                &extra["want_refusal"],
                &got["refusal"],
                "extra commit refusal",
            )?;
        } else {
            r?;
        }
    }
    if let Some(new) = i.get("post_restart_new_invocation") {
        *j = reopen(j, i)?;
        let mut ctx = i.clone();
        ctx["invocation"] = new.clone();
        return admission::invocation(&ctx, j);
    }
    if runner == "two_phase_commit" || i["self_contained_restart"] == true {
        *j = reopen(j, i)?;
        if i["drop_receipt_blob_on_restart"] == true {
            j.receipt_store[object_id(&i["receipt_env"])] = Value::Null;
        }
    }
    if runner == "two_phase_commit" || i["admit_replay_after_p2"] == true {
        let pos = j.pos;
        let out = admission::invocation(i, j)?;
        if pos != j.pos {
            return Err("ASSERTION: repeated invocation wrote journal".into());
        }
        if let Some(expected) = i.get("expect_cached_receipt_ca") {
            let id = object_id(&i["invocation"]["payload"]);
            let blob = j.receipts.get(&id).ok_or("INVOKE_REPLAY")?;
            assert_eq(expected, &json!(object_id(blob)), "cached receipt")?;
        }
        return Ok(out);
    }
    Ok("ADMIT")
}
fn attended_recovery(j: &mut Journal, step: &Value) -> Outcome {
    j.check_continuity(true)?;
    let previous = j.token;
    let token = step["new_write_token"].as_u64().ok_or("WIRE_MEMBER")?;
    if token <= previous {
        return Err(FENCED.into());
    }
    let body = json!({"prev_write_token":previous,"new_write_token":token,"fenced_at":step["fenced_at"],
        "boundary_height":step["boundary_height"],"boundary_header_time":step["boundary_header_time"]});
    let mut next = j.clone();
    next.token = token;
    next.witness.token = token;
    next.append("recovery", &body)?;
    *j = next;
    Ok("ADMIT")
}

fn sequence(runner: &str, i: &Value, j: &mut Journal) -> Outcome {
    if runner == "session_lifecycle" {
        module(i, "bearer-sessions")?;
    }
    let step_lists = if runner == "restart_recovery" {
        vec!["pre_restart_steps", "post_restart_steps"]
    } else {
        vec!["steps"]
    };
    for key in step_lists {
        if key == "post_restart_steps" {
            *j = reopen(j, i)?
        }
        for step in arr(&i[key]) {
            let mut ctx = i.clone();
            for (k, v) in step.as_object().ok_or("WIRE_MEMBER")? {
                ctx[k] = v.clone()
            }
            j.observe_chain(&ctx["chain"]);
            let before = j.pos;
            let closures = j.closures.len();
            ctx["journal"] = j.domain_seed();
            let result = match step["kind"].as_str().unwrap_or("invocation") {
                "invocation" => admission::invocation(&ctx, j),
                "record_closure" => {
                    let mut body = json!({});
                    for k in [
                        "subject",
                        "cause",
                        "observed_at",
                        "observed_height",
                        "spend_txid",
                    ] {
                        if let Some(v) = step.get(k) {
                            body[k] = v.clone();
                        }
                    }
                    j.record_closure(&body).map(|_| "ADMIT")
                }
                "bearer_session" => {
                    module(&ctx, "bearer-sessions")?;
                    super::sessions::bearer(&ctx, j)
                }
                op @ ("auth_upgrade" | "owner_command" | "auth_challenge" | "statement") => {
                    crate::identity::durable(op, &ctx, j)
                }
                "origin_status" => crate::origin::durable_status(&ctx, j),
                op @ ("log_checkpoint" | "credential" | "notary_act" | "release") => {
                    crate::logs::run_in_journal(op, &ctx, j)
                }
                op @ ("federation" | "migration") => {
                    crate::services::with_journal(op, &ctx, Some(j))
                }
                "manifest" => {
                    ctx["record_head"] = false.into();
                    ctx["check_manifest"] = true.into();
                    crate::origin::resolve(&ctx).and_then(|r| {
                        if let Some(body) = crate::identity::manifest_body(
                            &ctx,
                            &r,
                            r.manifest.as_ref().ok_or("MANIFEST_UNAVAILABLE")?,
                            &r.anchoring_txid,
                        )? {
                            if step["record_head"] != false {
                                j.append("manifest-head", &body)?;
                            }
                        }
                        Ok("ADMIT")
                    })
                }
                "recovery" => attended_recovery(j, step),

                "replay_restart" => {
                    *j = reopen(j, &ctx)?;
                    Ok("ADMIT")
                }
                "session_open" => {
                    module(&ctx, "bearer-sessions")?;
                    super::sessions::open(&ctx, j).map(|_| "ADMIT")
                }
                op => return Err(unsupported(&format!("durable step {op}"))),
            };
            if let Err(e) = &result {
                if e.starts_with("UNIMPLEMENTED") {
                    return Err(e.clone());
                }
            }
            let observed =
                crate::observed(result.and_then(|v| j.confirmed_records.clone().map(|_| v)));
            let postcheck = (|| -> Check {
                assert_eq(
                    step.get("want_verdict").unwrap_or(&json!("ADMIT")),
                    &observed["verdict"],
                    "step verdict",
                )?;
                assert_eq(&step["want_refusal"], &observed["refusal"], "step refusal")?;
                if observed["verdict"] == "ADMIT" && step.get("receipt_env").is_some() {
                    settle(j, &step["receipt_env"], &ctx)?;
                }
                for (k, v) in [
                    ("expect_entries_delta", json!(j.pos - before)),
                    ("expect_closures_delta", json!(j.closures.len() - closures)),
                ] {
                    if let Some(w) = step.get(k) {
                        assert_eq(w, &v, k)?
                    }
                }
                if step["expect_zero_writes"] == true && j.pos != before {
                    return Err("ASSERTION: zero writes".into());
                }
                if let Some(w) = step.get("expect_cached_receipt_ca") {
                    let id = object_id(&step["invocation"]["payload"]);
                    let got = j.receipts.get(&id).map(object_id);
                    assert_eq(&json!(got), w, "cached receipt address")?;
                }
                Ok(())
            })();
            if let Err(e) = postcheck {
                if e.starts_with("ASSERTION:") {
                    return Err(super::step_diagnostic(observed, e));
                }
                return Err(e);
            }
            if step.as_object().unwrap().keys().any(|k| {
                k.starts_with("expect_")
                    && ![
                        "expect_slot_states",
                        "expect_cached_receipt_ca",
                        "expect_zero_writes",
                        "expect_entries_delta",
                        "expect_closures_delta",
                    ]
                    .contains(&k.as_str())
                    && !(step["kind"] == "log_checkpoint"
                        && matches!(
                            k.as_str(),
                            "expect_peaks_len"
                                | "expect_cumulative_entries_count"
                                | "expect_root_log_id"
                        ))
            }) {
                return Err(unsupported("additional journal step postcondition"));
            }
        }
    }
    if let Some(balances) = i.get("check_balances") {
        let reopened = reopen(j, i)?;
        for b in arr(balances) {
            let key = (
                need(&b["scope"])?.to_owned(),
                object_id(&b["qkey"]),
                need(&b["bucket_id"])?.to_owned(),
            );
            for view in [&*j, &reopened] {
                assert_eq(
                    &b["expected"],
                    &json!(view.balances.get(&key).copied().unwrap_or(0)),
                    "live and replayed quota balance",
                )?;
            }
        }
    }
    if let Some(w) = i.get("expect_head_commitment") {
        assert_eq(w, &json!(j.head), "head commitment")?
    }
    Ok("ADMIT")
}
pub(super) fn run(runner: &str, i: &Value) -> Outcome {
    let mut seed = i
        .get("journal")
        .cloned()
        .unwrap_or_else(|| json!({"journal_id":i["journal_id"]}));
    for k in ["write_token", "external_witness", "write_race"] {
        if let Some(v) = i.get(k) {
            seed[k] = v.clone()
        }
    }
    // Building the state does not check witness fencing before the ordered ingress and chain checks.
    if runner == "bearer_session" || runner == "session_lifecycle" {
        module(i, "bearer-sessions")?
    }
    let mut j = Journal::load(&seed, i, false)?;
    if seed.get("chain_scope").is_none()
        && seed.get("network").is_none()
        && (j.witness.network != j.network || j.witness.genesis != j.genesis)
    {
        return Err("CHAIN_MISMATCH".into());
    }
    let before = j.pos;
    let closures = j.closures.len();
    let outcome = match runner {
        "invocation" => admission::invocation(i, &mut j),
        "two_phase_commit" | "commit_edge" => phases(runner, i, &mut j),
        "single_use_anti_dos" => {
            let mut a = i.clone();
            a["invocation"] = i["foreign_invocation"].clone();
            a["use_txid"] = i["foreign_use_txid"].clone();
            match admission::invocation(&a, &mut j) {
                Err(s) if s == "SEAL_SPENT" => {}
                other => {
                    other?;
                    return Err("ASSERTION: foreign spend".into());
                }
            }
            if j.pos != before {
                return Err("ASSERTION: foreign spend wrote journal".into());
            }
            a["invocation"] = i["good_invocation"].clone();
            a["use_txid"] = i["good_use_txid"].clone();
            admission::invocation(&a, &mut j)
        }
        _ => sequence(runner, i, &mut j),
    };
    if i["expect_zero_writes"] == true && j.pos != before
        || i["expect_zero_closures"] == true && j.closures.len() != closures
    {
        return Err("ASSERTION: forbidden durable mutation".into());
    }
    outcome
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn recovery_completes_the_pending_witness_before_waiting_for_the_boundary() {
        let block = "53".repeat(32);
        let chain = json!({"network":"main","genesis":MAIN_GENESIS,"blocks":{&block:81},"block_times":{"81":7301},"tip_height":81,"tip_hash":block});
        let mut j = Journal::from_seed(
            &json!({"journal_id":"42".repeat(32)}),
            &json!({"chain":chain}),
        )
        .unwrap();
        let old_head = j.head.clone();
        let recovery = json!({"new_write_token":2,"fenced_at":100,"boundary_height":80,"boundary_header_time":7300});
        assert_eq!(attended_recovery(&mut j, &recovery), Ok("ADMIT"));
        j.witness.pos = 0;
        j.witness.head = old_head;
        assert_eq!(j.check(false), Err(FENCED.into()));
        assert_eq!((j.witness.pos, &j.witness.head), (j.pos, &j.head));
        let mut boundary =
            json!({"header_time":7301,"block_height":81,"block_hash":"53".repeat(32)});
        j.append("boundary", &boundary).unwrap();
        j.check(false).unwrap();
        boundary["header_time"] = 7299.into();
        boundary["block_height"] = 79.into();
        j.append("boundary", &boundary).unwrap();
        assert_eq!(j.boundary, Some((100, 81, 7301)));
    }

    #[test]
    fn attended_recovery_fences_old_writers_and_survives_restart() {
        let tip = "51".repeat(32);
        let chain = json!({"network":"main","genesis":MAIN_GENESIS,"blocks":{&tip:80},"block_times":{"80":7301},"tip_height":80,"tip_hash":tip});
        let ctx = json!({"chain": chain, "journal":{"journal_id": "42".repeat(32)}, "steps": [
            {"kind":"recovery","fenced_at":100,"new_write_token":2,"boundary_height":80,"boundary_header_time":7301,"expect_entries_delta":1},
            {"kind":"recovery","fenced_at":101,"new_write_token":2,"boundary_height":81,"boundary_header_time":7302,"want_verdict":"REFUSE","want_refusal":"JOURNAL_FENCED","expect_entries_delta":0},
            {"kind":"replay_restart","expect_entries_delta":0}
        ]});
        assert_eq!(run("multi_step_journal", &ctx), Ok("ADMIT"));
    }
}
