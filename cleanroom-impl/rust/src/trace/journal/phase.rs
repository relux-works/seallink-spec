use super::*;
use crate::auth;
use std::sync::LazyLock;

static ACTIONS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../../registry/actions.json")).unwrap()
});
fn qkey(v: &Value) -> R<QuotaKey> {
    Ok(QuotaKey {
        kind: field(v, "kind")?.into(),
        resource: field(v, "resource")?.into(),
        unit: field(v, "unit")?.into(),
        window: field(v, "window")?.into(),
    })
}
fn matches_quota(k: &QuotaKey, v: &Value) -> bool {
    v["kind"] == k.kind
        && v["resource"] == k.resource
        && v["unit"] == k.unit
        && v["window"] == k.window
}
fn decimal(v: &Value) -> R<u128> {
    v.as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| v.as_u64().map(u128::from))
        .ok_or("QUOTA_EXCEEDED")
}
fn debit(i: &Value, k: &QuotaKey) -> R<u128> {
    let p = &i["invocation"]["payload"];
    let a = &p["arguments"];
    let amount = match k.kind.as_str() {
        "seallink/count" => {
            return Ok(
                if p["action"] == "agent/session"
                    && k.unit == "starts"
                    && matches!(a["op"].as_str(), Some("checkpoint" | "halt"))
                {
                    0
                } else {
                    1
                },
            )
        }
        "seallink/bytes" => ["size_bytes", "max_output_bytes", "max_bytes"]
            .iter()
            .find_map(|key| a.get(*key)),
        "seallink/duration" => a.get("max_duration_sec").or(a.get("max_wall_sec")),
        "seallink/tokens" => a.get("max_tokens"),
        "seallink/cost" => a.get("max_cost"),
        "seallink/coins" => a.get("amount"),
        _ => None,
    }
    .ok_or("QUOTA_EXCEEDED")?;
    let n = decimal(amount)?;
    if k.kind == "seallink/bytes"
        && i["actual_message_meta"]
            .get("size_bytes")
            .is_some_and(|v| decimal(v).map_or(true, |actual| actual > n))
    {
        return Err("QUOTA_EXCEEDED");
    }
    Ok(n)
}
pub fn bucket_for(window: &str, start: u64, tip: u64, now: u64) -> R<String> {
    if window == "term" {
        return Ok("term".into());
    }
    let (typ, num) = window.split_once(':').ok_or("QUOTA_EXCEEDED")?;
    let span = num
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or("QUOTA_EXCEEDED")?;
    match typ {
        "seconds" => Ok(format!("sec:{}", now - now % span)),
        "blocks" => {
            let offset = tip.checked_sub(start).ok_or("GRANT_WINDOW_CLOSED")?;
            Ok(format!("blk:{}", tip - offset % span))
        }
        _ => Err("QUOTA_EXCEEDED"),
    }
}
fn row_cap<'a>(p: &'a Value, ordinal: u64, action: &Value, target: &Value) -> R<&'a Value> {
    let mut index = 1u64;
    for group in p["delegate"]["groups"]
        .as_array()
        .ok_or("GRANT_ROW_INVALID")?
    {
        for range in group["ranges"].as_array().ok_or("GRANT_ROW_INVALID")? {
            let next = index
                .checked_add(range["count"].as_u64().ok_or("GRANT_ROW_INVALID")?)
                .ok_or("GRANT_ROW_INVALID")?;
            if (index..next).contains(&ordinal) {
                return group["template"]["capabilities"]
                    .as_array()
                    .and_then(|xs| {
                        xs.iter()
                            .find(|a| a["action"] == *action && a["target"] == *target)
                    })
                    .ok_or("GRANT_CHILD_WIDER");
            }
            index = next;
        }
    }
    Err("GRANT_ROW_INVALID")
}
fn necessary(action: &Value, target: &Value, cap: &Value) -> R<()> {
    let reg = ACTIONS["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["action"] == *action)
        .ok_or("INVOKE_ACTION_DENIED")?;
    for required in reg["required_quotas"].as_array().into_iter().flatten() {
        let resource = if required["resource"] == "{target}" {
            target
        } else {
            &required["resource"]
        };
        if !cap["quotas"].as_array().into_iter().flatten().any(|q| {
            q["kind"] == required["kind"]
                && q["unit"] == required["unit"]
                && q["resource"] == *resource
        }) {
            return Err("QUOTA_EXCEEDED");
        }
    }
    Ok(())
}
/// Caller has authenticated the invocation, entire grant chain and the matched capability.
pub fn reserve(i: &Value, cap: &Value, j: &mut Journal, w: &mut Witness) -> Result<(), String> {
    let p = &i["invocation"]["payload"];
    let collection = &i["bundle"]["grants"];
    let path = p["proof_path"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or("WIRE_MEMBER")?;
    let lookup = |id: &Value| {
        collection
            .as_array()
            .into_iter()
            .flatten()
            .chain(collection.as_object().into_iter().flat_map(|o| o.values()))
            .find(|g| digest_hex(&g["payload"]) == *id)
            .map(|g| &g["payload"])
            .ok_or("GRANT_NOT_PRESENTED")
    };
    let root = lookup(&path[0]["grant_id"])?;
    let g = lookup(&path.last().unwrap()["grant_id"])?;
    let grant = digest_hex(g);
    let id = digest_hex(p);
    let tip = i["chain"]["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
    let now = i["chain"]["rebracket_tip"]["now"]
        .as_u64()
        .or(i["chain"]["now"].as_u64())
        .ok_or("CHAIN_CLOCK_ERROR")?;
    let row = g["parent"]["ordinal"].as_u64();
    let parent_id = digest_hex(root);
    let parent_cap = row
        .map(|n| row_cap(root, n, &p["action"], &p["target"]))
        .transpose()?;
    necessary(&p["action"], &p["target"], cap)?;
    if let Some(v) = parent_cap {
        necessary(&p["action"], &p["target"], v)?;
    }
    let quotas = cap["quotas"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    for q in quotas {
        let key = qkey(q)?;
        if key.window.starts_with("seconds:")
            && j.indexes.watermarks.get(&key).is_some_and(|t| *t > now)
        {
            return Err("QUOTA_CLOCK_REGRESSION".into());
        }
    }
    let mut lines = Vec::new();
    for q in quotas {
        let k = qkey(q)?;
        let amount = debit(i, &k)?;
        let mut max = decimal(&q["max"])?;
        if row.is_none() {
            if let Some(pool) = g["delegate"]["pools"]
                .as_array()
                .and_then(|a| a.iter().find(|x| matches_quota(&k, x)))
            {
                max = max.saturating_sub(decimal(&pool["max"])?);
            }
        }
        let mut accounts = vec![("own", &grant, g, max)];
        if let Some(parent) = parent_cap {
            let quota = parent["quotas"]
                .as_array()
                .and_then(|xs| xs.iter().find(|q| matches_quota(&k, q)))
                .ok_or("QUOTA_EXCEEDED")?;
            accounts.push(("row", &parent_id, root, decimal(&quota["max"])?));
        }
        for (account, id, source, limit) in accounts {
            let b = bucket_for(
                &k.window,
                source["not_before_height"]
                    .as_u64()
                    .ok_or("GRANT_WINDOW_CLOSED")?,
                tip,
                now,
            )?;
            let mut line = json!({"account":account,"grant_id":id,"quota_kind":k.kind,"resource":k.resource,"unit":k.unit,"window":k.window,"bucket_id":b,"amount":amount.to_string()});
            if account == "row" {
                line["row_ordinal"] = json!(row)
            }
            let key = BalanceKey::read(&line)?;
            if j.indexes
                .balances
                .get(&key)
                .copied()
                .unwrap_or(0)
                .checked_add(amount)
                .is_none_or(|n| n > limit)
            {
                return Err("QUOTA_EXCEEDED".into());
            }
            lines.push(line);
        }
    }
    let mut body = json!({"invocation_id":id,"grant_id":grant,"action":p["action"],"nonce":p["nonce"],"expires_at":p["exp"],"recorded_at":now,"reservations":lines});
    if g["revocation"]["kind"] == "single_use" {
        body["single_use"] = json!(true);
        body["use_txid"] = i
            .get("use_txid")
            .or(i["bundle"].get("use_txid"))
            .cloned()
            .ok_or("SEAL_UNAVAILABLE")?;
    }
    if i["write_race"] == true {
        let mut rival = w.clone();
        rival.token = rival.token.checked_add(1).ok_or("JOURNAL_FENCED")?;
        j.append(&mut rival, "reservation", body)?;
    } else {
        j.append(w, "reservation", body)?;
    }
    Ok(())
}

fn line_id(v: &Value, kind: &str) -> R<(String, Option<u64>, QuotaKey)> {
    let mut q = v.clone();
    q["kind"] = v[kind].clone();
    Ok((
        field(v, "account")?.into(),
        v["row_ordinal"].as_u64(),
        qkey(&q)?,
    ))
}

/// Convert the legacy fixture meter map into signed structured keys by matching the complete signed set.
/// A text key that designates multiple authenticated tuples is ambiguous and must refuse.
fn usage_map(v: &Value, known: &BTreeSet<QuotaKey>) -> R<BTreeMap<QuotaKey, u128>> {
    let mut result = BTreeMap::new();
    if v.is_null() {
        return Ok(result);
    }
    for (s, n) in v.as_object().ok_or("WIRE_MEMBER")? {
        let mut keys = known
            .iter()
            .filter(|k| s == &format!("{}|{}|{}|{}", k.kind, k.resource, k.unit, k.window));
        let only = keys.next().ok_or("WIRE_MEMBER")?;
        if keys.next().is_some() {
            return Err("WIRE_MEMBER");
        }
        result.insert(only.clone(), decimal(n)?);
    }
    Ok(result)
}

pub fn commit_result(
    i: &Value,
    receipt: &Value,
    j: &mut Journal,
    w: &mut Witness,
) -> Result<(), String> {
    let p = &receipt["payload"];
    let id = field(p, "invocation_id")?;
    let reserved = j.indexes.reservations.get(id).ok_or("INVOKE_REPLAY")?;
    let ca = digest_hex(receipt);
    if let Some(prior) = j.indexes.settled.get(id) {
        if prior["receipt_sha256"] == ca {
            return Ok(());
        }
        if prior["outcome"] != "uncertain" || p["outcome"] == "uncertain" {
            return Err("INVOKE_REPLAY".into());
        }
    }
    crate::wire::validate(receipt, &[])?;
    let cfg = &i["executor_cfg"];
    if p["network"] != w.network || p["genesis"] != w.genesis {
        return Err("CHAIN_MISMATCH".into());
    }
    if p["executor_name"] != cfg["name"] {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    if receipt["signatures"]["policy"] != json!({"m":1,"pks":[cfg["key"]]}) {
        return Err("WIRE_SIGNATURE".into());
    }
    auth::signature_set(receipt)?;
    if p["action"] != reserved["action"]
        || p["grant_id"] != reserved["grant_id"]
        || i.get("override_grant_id")
            .is_some_and(|v| *v != reserved["grant_id"])
    {
        return Err("WIRE_MEMBER".into());
    }
    let mut lookup = BTreeMap::new();
    for r in reserved["reservations"].as_array().ok_or("WIRE_MEMBER")? {
        if lookup.insert(line_id(r, "quota_kind")?, r).is_some() {
            return Err("WIRE_MEMBER".into());
        }
    }
    let lines = p["settlements"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if lines.len() != lookup.len() {
        return Err("WIRE_MEMBER".into());
    }
    let mut seen = BTreeSet::new();
    let actual = usage_map(
        &i["actual_quota_usage"],
        &lookup.keys().map(|(_, _, k)| k.clone()).collect(),
    )?;
    let mut matched = Vec::new();
    for l in lines {
        let key = line_id(l, "kind")?;
        let r = lookup.get(&key).ok_or("WIRE_MEMBER")?;
        if !seen.insert(key.clone()) {
            return Err("WIRE_MEMBER".into());
        }
        matched.push((l, *r, key.2));
    }
    for (l, r, k) in &matched {
        let max = number(r, "amount")?;
        if number(l, "settled")? > max || actual.get(k).is_some_and(|n| *n > max) {
            return Err("QUOTA_EXCEEDED".into());
        }
    }
    let mut paired = BTreeMap::new();
    let mut settlements = Vec::new();
    for (l, r, k) in matched {
        let n = number(l, "settled")?;
        let reserved = number(l, "reserved")?;
        let release = number(l, "released")?;
        if reserved != number(r, "amount")?
            || n.checked_add(release) != Some(reserved)
            || (p["outcome"] == "uncertain" && release != 0)
            || actual.get(&k).is_some_and(|v| *v != n)
            || paired.insert(k, n).is_some_and(|v| v != n)
        {
            return Err("WIRE_MEMBER".into());
        }
        let mut out = r.clone();
        out.as_object_mut().unwrap().remove("amount");
        out["settled"] = l["settled"].clone();
        out["released"] = l["released"].clone();
        settlements.push(out);
    }
    let mut body = json!({"grant_id":reserved["grant_id"],"invocation_id":id,"outcome":p["outcome"],"receipt_sha256":ca,"recorded_at":p["recorded_at"],"settlements":settlements});
    if reserved["single_use"] == true && !j.indexes.settled.contains_key(id) {
        body["single_use_consumed"] = json!(true);
        body["use_txid"] = reserved["use_txid"].clone();
        body["closes_grant_id"] = reserved["grant_id"].clone();
    }
    j.persist_receipt(receipt);
    j.append(w, "settlement", body)?;
    Ok(())
}

fn evaluate(result: Result<(), String>) -> crate::Decision {
    match result {
        Err(e) if matches!(e.as_str(), "outcome: UNCERTAIN" | "UNCERTAIN") => {
            crate::Decision::verdict("UNCERTAIN")
        }
        other => crate::name::decision(other),
    }
}
fn balances(j: &Journal, v: &Value) -> Result<(), String> {
    for check in v.as_array().into_iter().flatten() {
        let label = field(check, "scope")?;
        let mut parts = label.split(':');
        let account = parts.next().ok_or("WIRE_MEMBER")?;
        let grant = parts.next().ok_or("WIRE_MEMBER")?;
        let row = parts.next().and_then(|s| s.parse::<u64>().ok());
        if parts.next().is_some() {
            return Err("incomplete: malformed balance scope".into());
        }
        let shorthand = &check["qkey"];
        let possible: Vec<_> = j
            .indexes
            .balances
            .iter()
            .filter(|(k, _)| {
                let q = &k.quota;
                let expected = if shorthand.is_array() {
                    json!([q.kind, q.resource, q.unit, q.window])
                } else {
                    json!(format!("{}|{}|{}|{}", q.kind, q.resource, q.unit, q.window))
                };
                k.account == account
                    && k.grant == grant
                    && k.row == row
                    && check["bucket_id"] == k.bucket
                    && *shorthand == expected
            })
            .collect();
        let used = match possible.as_slice() {
            [] => 0,
            [(_, n)] => **n,
            _ => return Err("incomplete: ambiguous expected balance key".into()),
        };
        if u128::from(check["expected"].as_u64().ok_or("WIRE_MEMBER")?) != used {
            return Err("incomplete: live/replayed quota balance differs".into());
        }
    }
    Ok(())
}
fn step_matches(s: &Value, r: Result<(), String>) -> Result<(), String> {
    let d = evaluate(r);
    if let crate::Decision::Verdict(v, c) = d {
        if s["want_verdict"].as_str() == Some(v.as_str())
            && s["want_refusal"].as_str() == c.as_deref()
        {
            return Ok(());
        }
    }
    Err(format!(
        "incomplete: nested step {:?} verdict diverged",
        s["label"]
    ))
}
fn replay_steps(
    i: &Value,
    modules: &[&str],
    j: &mut Journal,
    w: &mut Witness,
    key: &str,
) -> Result<(), String> {
    for step in i[key].as_array().ok_or("WIRE_MEMBER")? {
        let mut x = i.clone();
        for (k, v) in step.as_object().ok_or("WIRE_MEMBER")? {
            x[k] = v.clone();
        }
        let old = w.pos;
        let effect = (|| {
            crate::protocol::admit_with_journal(&x, modules, j, w)?;
            if let Some(r) = step.get("receipt_env") {
                commit_result(&x, r, j, w)?
            }
            if let Some(addr) = step.get("expect_cached_receipt_ca") {
                let p = &x["invocation"]["payload"];
                let cached = j.cached(&digest_hex(p))?.ok_or("INVOKE_REPLAY")?;
                if digest_hex(cached) != *addr {
                    return Err("incomplete: cached-receipt content address differs".into());
                }
            }
            Ok(())
        })();
        step_matches(step, effect)?;
        if step["expect_zero_writes"] == true && w.pos != old {
            return Err("incomplete: nested step wrote to journal".into());
        }
    }
    Ok(())
}
pub(in crate::trace) fn runner(
    runner: &str,
    input: &Value,
    modules: &[&str],
) -> Option<crate::Decision> {
    if !matches!(
        runner,
        "two_phase_commit"
            | "commit_edge"
            | "restart_recovery"
            | "sibling_rows_replay"
            | "single_use_anti_dos"
    ) {
        return None;
    }
    let effect = (|| -> Result<(), String> {
        let mut i = input.clone();
        if i["journal"].is_null() {
            i["journal"] = json!({"journal_id":i["journal_id"]});
        }
        let (mut j, mut w) = Journal::from_seed(
            &i["journal"],
            i["chain"]["network"].as_str().unwrap_or("main"),
            i["chain"]["genesis"].as_str().unwrap_or(MAIN),
        )?;
        if runner == "single_use_anti_dos" {
            i["invocation"] = input["foreign_invocation"].clone();
            i["use_txid"] = input["foreign_use_txid"].clone();
            let initial = w.clone();
            let refused = crate::protocol::admit_with_journal(&i, modules, &mut j, &mut w);
            if refused.as_ref().err().map(String::as_str) != Some("SEAL_SPENT")
                || w != initial
                || !j.entries.is_empty()
            {
                return Err(format!("incomplete: foreign single-use request returned {refused:?}, {} journal writes",w.pos-initial.pos));
            }
            i["invocation"] = input["good_invocation"].clone();
            i["use_txid"] = input["good_use_txid"].clone();
            crate::protocol::admit_with_journal(&i, modules, &mut j, &mut w)?;
            let good = digest_hex(&i["invocation"]["payload"]);
            let reservations = j
                .entries
                .iter()
                .filter(|e| {
                    e["kind"] == "reservation"
                        && e["body"]["invocation_id"] == good
                        && e["body"]["single_use"] == true
                        && e["body"]["use_txid"] == i["use_txid"]
                })
                .count();
            if reservations != 1 || !j.pending(&good) {
                return Err(
                    "incomplete: legitimate single-use request has no unique open reservation"
                        .into(),
                );
            }
            return Ok(());
        }
        if matches!(runner, "restart_recovery" | "sibling_rows_replay") {
            replay_steps(
                &i,
                modules,
                &mut j,
                &mut w,
                if runner == "restart_recovery" {
                    "pre_restart_steps"
                } else {
                    "steps"
                },
            )?;
            balances(&j, &i["check_balances"])?;
            j = j.restart(&w)?;
            balances(&j, &i["check_balances"])?;
            if runner == "restart_recovery" {
                replay_steps(&i, modules, &mut j, &mut w, "post_restart_steps")?;
            }
            return Ok(());
        }
        if i["skip_phase1"] != true {
            crate::protocol::admit_with_journal(&i, modules, &mut j, &mut w)?;
        }
        if i["retry_before_commit"] == true {
            let pos = w.pos;
            let outcome = crate::protocol::admit_with_journal(&i, modules, &mut j, &mut w);
            if pos != w.pos {
                return Err("incomplete: unsettled retry changed the journal".into());
            }
            if !matches!(
                outcome.as_ref().err().map(String::as_str),
                Some("UNCERTAIN" | "outcome: UNCERTAIN")
            ) {
                return Err("incomplete: retry did not return UNCERTAIN".into());
            }
            if i.get("receipt_env").is_none() {
                return outcome;
            }
        }
        if i["self_contained_restart"] == true {
            j = j.restart(&w)?
        }
        commit_result(&i, &i["receipt_env"], &mut j, &mut w)?;
        if let Some(oracle) = i.get("admit_replay_after_p2") {
            let before = w.pos;
            step_matches(
                oracle,
                crate::protocol::admit_with_journal(&i, modules, &mut j, &mut w),
            )?;
            if before != w.pos {
                return Err("incomplete: post-commit replay changed the journal".into());
            }
        }
        if let Some(other) = i.get("second_receipt_env") {
            commit_result(&i, other, &mut j, &mut w)?
        }
        for extra in i["extra_commits"].as_array().into_iter().flatten() {
            let old = w.pos;
            step_matches(
                extra,
                commit_result(&i, &extra["receipt_env"], &mut j, &mut w),
            )?;
            if extra["expect_zero_writes"] == true && old != w.pos
                || extra["expect_pos"].as_u64().is_some_and(|p| p != w.pos)
            {
                return Err("incomplete: unexpected receipt commit position".into());
            }
            balances(&j, &extra["check_balances"])?;
        }
        if i["expect_total_entries"]
            .as_u64()
            .is_some_and(|n| n != w.pos)
            || i.get("expect_head_commitment")
                .is_some_and(|v| *v != w.head)
        {
            return Err("incomplete: computed journal position/commitment differs".into());
        }
        let settled = j
            .entries
            .iter()
            .rev()
            .find(|e| e["kind"] == "settlement")
            .map(|e| &e["body"]);
        if let Some(v) = i.get("expect_settlement_recorded_at") {
            if !settled.is_some_and(|b| b["recorded_at"] == *v) {
                return Err("incomplete: settlement time differs".into());
            }
        }
        if let Some(v) = i.get("expect_settlement_order") {
            let rows = settled
                .and_then(|b| b["settlements"].as_array())
                .ok_or("WIRE_MEMBER")?;
            let order = rows
                .iter()
                .map(|l| {
                    format!(
                        "{}:{}:{}:{}",
                        l["account"].as_str().unwrap_or(""),
                        l["row_ordinal"]
                            .as_u64()
                            .map(|n| n.to_string())
                            .unwrap_or_default(),
                        l["quota_kind"].as_str().unwrap_or(""),
                        l["unit"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>();
            if *v != json!(order) {
                return Err("incomplete: settlement order differs".into());
            }
        }
        if i["expect_single_use_closure_count"]
            .as_u64()
            .is_some_and(|v| {
                v != j
                    .entries
                    .iter()
                    .filter(|e| e["body"]["single_use_consumed"] == true)
                    .count() as u64
            })
        {
            return Err("incomplete: incorrect number of single-use closures".into());
        }
        if i["drop_receipt_blob_on_restart"] == true {
            j.indexes.receipts.clear();
        }
        j = j.restart(&w)?;
        if let Some(new) = i.get("post_restart_new_invocation") {
            let mut next = i.clone();
            next["invocation"] = new.clone();
            return crate::protocol::admit_with_journal(&next, modules, &mut j, &mut w);
        }
        if runner == "two_phase_commit" {
            let pos = w.pos;
            crate::protocol::admit_with_journal(&i, modules, &mut j, &mut w)?;
            if pos != w.pos {
                return Err("incomplete: restarted retry wrote to journal".into());
            }
            let receipt = j
                .cached(&digest_hex(&i["invocation"]["payload"]))?
                .ok_or("INVOKE_REPLAY")?;
            if i.get("expect_cached_receipt_ca")
                .is_some_and(|v| *v != digest_hex(receipt))
            {
                return Err("incomplete: recovered receipt differs".into());
            }
        }
        Ok(())
    })();
    Some(evaluate(effect))
}

pub fn debit_for(i: &Value, quota: &Value) -> R<u128> {
    debit(i, &qkey(quota)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn atomic_child_accounts_match_the_journal_golden_before_and_after_restart() {
        let d: Value = serde_json::from_str(include_str!(
            "../../../../../vectors/trace-03-delegation-pool-single-use.json"
        ))
        .unwrap();
        let t = &d["child_1_trace"];
        let golden = &t["step_c_confirmed_execute"];
        let envelope = &d["child_1_single_use"]["object"];
        let i = json!({"invocation":t["invocation"]["object"],"bundle":{"grants":[d["parent_grant"]["object"],envelope]},"chain":d["initial_chain_state"],"use_txid":t["use_txid_wrapper"],"executor_cfg":d["station_a_config"],"actual_quota_usage":t["actual_quota_usage"]});
        let mut j =
            Journal::new(d["station_a_journal_id"].as_str().unwrap(), "main", MAIN).unwrap();
        let mut w = j.witness.clone();
        reserve(&i, &envelope["payload"]["capabilities"][0], &mut j, &mut w).unwrap();
        assert_eq!(j.entries[0], golden["journal_chain"][0]["entry"]["object"]);
        assert_eq!(w.head, golden["journal_chain"][0]["c_after"]);
        let receipt = &golden["receipt"]["object"];
        let mut overrun = i.clone();
        *overrun["actual_quota_usage"]
            .as_object_mut()
            .unwrap()
            .values_mut()
            .next()
            .unwrap() = json!(65537);
        let old = w.clone();
        assert_eq!(
            commit_result(&overrun, receipt, &mut j, &mut w),
            Err("QUOTA_EXCEEDED".into())
        );
        assert_eq!(w, old);
        commit_result(&i, receipt, &mut j, &mut w).unwrap();
        assert_eq!(j.entries[1], golden["journal_chain"][1]["entry"]["object"]);
        assert_eq!(w.head, golden["journal_chain"][1]["c_after"]);
        let mut replayed = j.restart(&w).unwrap();
        assert_eq!(replayed.indexes.balances, j.indexes.balances);
        assert_eq!(
            replayed
                .cached(&digest_hex(&i["invocation"]["payload"]))
                .unwrap(),
            Some(receipt)
        );
        let old = w.clone();
        commit_result(&i, receipt, &mut replayed, &mut w).unwrap();
        assert_eq!(old, w);
    }
}
