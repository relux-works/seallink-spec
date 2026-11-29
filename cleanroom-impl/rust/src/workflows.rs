//! Composition of domain operations specified by RUNNERS §§4.4–4.6.
//! Failed prerequisites are reported with their stage, not relabelled as a later expected refusal.
use serde_json::{Value, json};
use std::path::Path;

type Decision = Result<String, String>;
fn require(actual: Option<Decision>, want: Decision, stage: &str) -> Result<(), String> {
    let actual = actual.ok_or_else(|| format!("operation unavailable at {stage}"))?;
    if actual == want {
        Ok(())
    } else {
        Err(format!("{stage}: expected {want:?}, observed {actual:?}"))
    }
}
pub fn stateful(r: &str, i: &Value, cfg: &Value, root: &Path, j: &mut Value) -> Option<Decision> {
    if r == "invocation" {
        crate::verifier::invoke_with_journal(i, cfg, root, j)
    } else {
        crate::verifier::auth_with_journal(r, i, cfg, root, j)
    }
}

pub fn run(root: &Path, r: &str, i: &Value, cfg: &Value) -> Option<Decision> {
    match r {
        "historical_rereg" => Some((|| {
            for (label, holder, want) in [
                ("new holder", "new", Ok("ADMIT".into())),
                (
                    "prior holder live",
                    "old",
                    Err("NAME_OWNER_MISMATCH".into()),
                ),
            ] {
                let req = json!({"name":i["name"],"chain":i["chain"],"expected_owner_policy":i[format!("{holder}_owner_policy")],"expected_registration":i[format!("{holder}_registration")]});
                require(
                    crate::verifier::run("name_resolve", &req, cfg, root),
                    want,
                    label,
                )?;
            }
            for (label, prefix, want) in [
                ("historical credential", "old", Ok("ADMIT".into())),
                (
                    "post-expiry credential",
                    "post_expiry",
                    Err("NAME_EXPIRED".into()),
                ),
            ] {
                let req = json!({"credential":i[format!("{prefix}_credential")],"anchor_txid":i[format!("{prefix}_anchor_txid")],"chain":i["chain"]});
                require(
                    crate::verifier::run("credential", &req, cfg, root),
                    want,
                    label,
                )?;
            }
            Ok("ADMIT".into())
        })()),
        "commit_edge" | "two_phase_commit" => Some(commit_sequence(root, r, i, cfg)),
        "restart_recovery" | "sibling_rows_replay" => Some(replay_sequence(root, r, i, cfg)),
        "single_use_anti_dos" => Some((|| {
            let mut journal = json!({"journal_id":i["journal_id"]});
            for (prefix, want) in [
                ("foreign", Err("SEAL_SPENT".into())),
                ("good", Ok("ADMIT".into())),
            ] {
                let mut a = i.clone();
                a["invocation"] = i[format!("{prefix}_invocation")].clone();
                a["use_txid"] = i[format!("{prefix}_use_txid")].clone();
                let before = journal.clone();
                require(
                    stateful("invocation", &a, cfg, root, &mut journal),
                    want,
                    prefix,
                )?;
                if prefix == "foreign" && before != journal {
                    return Err("foreign-use refusal changed journal".into());
                }
            }
            Ok("ADMIT".into())
        })()),
        _ => None,
    }
}

fn pos(j: &Value) -> u64 {
    j["pos"].as_u64().unwrap_or(0)
}
fn actual(r: Option<Decision>, stage: &str) -> Decision {
    r.unwrap_or_else(|| Err(format!("operation unavailable at {stage}")))
}
fn expected_step(step: &Value) -> Decision {
    if step["want_verdict"] == "REFUSE" {
        Err(step["want_refusal"]
            .as_str()
            .unwrap_or("missing expected refusal")
            .to_string())
    } else {
        Ok(step["want_verdict"].as_str().unwrap_or("ADMIT").to_string())
    }
}
fn verify_balances(j: &Value, wants: &Value) -> Result<(), String> {
    for w in wants.as_array().into_iter().flatten() {
        let mut sum: u64 = 0;
        for e in j["entries"].as_array().into_iter().flatten() {
            let (rows, amount, release) = match e["kind"].as_str() {
                Some("reservation") => ("reservations", "amount", false),
                Some("session-use") => ("debits", "amount", false),
                Some("settlement") => ("settlements", "released", true),
                _ => continue,
            };
            for row in e["body"][rows].as_array().into_iter().flatten() {
                let val = |k: &str| row[k].as_str().unwrap_or("");
                let scope = match val("account") {
                    "own" => format!("own:{}", val("grant_id")),
                    "row" => format!("row:{}:{}", val("grant_id"), row["row_ordinal"]),
                    "session" => {
                        format!("session:{}", e["body"]["session_id"].as_str().unwrap_or(""))
                    }
                    _ => continue,
                };
                let key = format!(
                    "{}|{}|{}|{}",
                    val("quota_kind"),
                    val("resource"),
                    val("unit"),
                    val("window")
                );
                if w["scope"] == scope && w["qkey"] == key && row["bucket_id"] == w["bucket_id"] {
                    let n = val(amount)
                        .parse::<u64>()
                        .map_err(|_| "invalid journal amount")?;
                    sum = (if release {
                        sum.checked_sub(n)
                    } else {
                        sum.checked_add(n)
                    })
                    .ok_or("invalid quota balance")?;
                }
            }
        }
        if w["expected"].as_u64() != Some(sum) {
            return Err(format!("quota balance assertion: observed {sum}"));
        }
    }
    Ok(())
}
fn replay_sequence(root: &Path, runner: &str, i: &Value, cfg: &Value) -> Decision {
    let mut j = i
        .get("journal")
        .cloned()
        .unwrap_or_else(|| json!({"journal_id":i["journal_id"]}));
    let stages: &[&str] = if runner == "restart_recovery" {
        &["pre_restart_steps", "post_restart_steps"]
    } else {
        &["steps"]
    };
    for group in stages {
        if *group == "post_restart_steps" {
            crate::journal::restart(root, &mut j, cfg)?
        }
        for (ix, step) in i[group]
            .as_array()
            .ok_or("missing workflow steps")?
            .iter()
            .enumerate()
        {
            let mut arg = step.clone();
            for k in ["executor_cfg", "chain", "trusted_origin_issuer_pins"] {
                if arg.get(k).is_none() {
                    if let Some(v) = i.get(k) {
                        arg[k] = v.clone()
                    }
                }
            }
            let before = pos(&j);
            let mut got = actual(
                stateful("invocation", &arg, cfg, root, &mut j),
                "stateful invocation",
            );
            if got.as_deref() == Ok("ADMIT") {
                if let Some(rec) = arg.get("receipt_env") {
                    got = actual(
                        crate::verifier::commit_with_journal(&arg, cfg, root, &mut j, rec),
                        "settlement",
                    );
                }
            }
            require(Some(got), expected_step(step), &format!("{group}[{ix}]"))?;
            if step["expect_zero_writes"] == true && before != pos(&j) {
                return Err("replayed step changed journal".into());
            }
            if let Some(ca) = step["expect_cached_receipt_ca"].as_str() {
                if j["receipt_store"].get(ca).is_none() {
                    return Err("cached receipt missing".into());
                }
            }
        }
    }
    verify_balances(&j, &i["check_balances"])?;
    if runner == "sibling_rows_replay" {
        crate::journal::restart(root, &mut j, cfg)?;
        verify_balances(&j, &i["check_balances"])?
    }
    Ok("ADMIT".into())
}
fn commit_sequence(root: &Path, runner: &str, i: &Value, cfg: &Value) -> Decision {
    let mut j = json!({"journal_id":i["journal_id"]});
    if i["skip_phase1"] != true {
        require(
            stateful("invocation", i, cfg, root, &mut j),
            Ok("ADMIT".into()),
            "phase-1 admission and reservation",
        )?;
        if i["retry_before_commit"] == true {
            let before = pos(&j);
            let res = actual(
                stateful("invocation", i, cfg, root, &mut j),
                "retry after reservation",
            );
            if before != pos(&j) {
                return Err("retry wrote a second reservation".into());
            }
            return res;
        }
        if i["self_contained_restart"] == true {
            crate::journal::restart(root, &mut j, cfg)?
        }
    }
    let mut got = actual(
        crate::verifier::commit_with_journal(i, cfg, root, &mut j, &i["receipt_env"]),
        "settlement",
    );
    if got.is_err() {
        return got;
    }
    if let Some(second) = i.get("second_receipt_env") {
        got = actual(
            crate::verifier::commit_with_journal(i, cfg, root, &mut j, second),
            "second settlement",
        )
    }
    for s in i["extra_commits"].as_array().into_iter().flatten() {
        let old = pos(&j);
        let r = crate::verifier::commit_with_journal(i, cfg, root, &mut j, &s["receipt_env"]);
        require(r, expected_step(s), "extra commit")?;
        if s["expect_zero_writes"] == true && pos(&j) != old
            || s["expect_pos"].as_u64().is_some_and(|n| pos(&j) != n)
        {
            return Err("extra commit journal position mismatch".into());
        }
        verify_balances(&j, &s["check_balances"])?;
    }
    if got.is_err() {
        return got;
    }
    if i["expect_total_entries"]
        .as_u64()
        .is_some_and(|n| n != pos(&j))
        || i.get("expect_head_commitment")
            .is_some_and(|v| v != &j["commitment"])
    {
        return Err("journal commitment/position mismatch".into());
    }
    let settlements = j["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["kind"] == "settlement")
        .collect::<Vec<_>>();
    let last = settlements
        .last()
        .map(|v| &v["body"])
        .unwrap_or(&Value::Null);
    if i.get("expect_settlement_recorded_at")
        .is_some_and(|v| v != &last["recorded_at"])
    {
        return Err("settlement timestamp mismatch".into());
    }
    if let Some(want) = i.get("expect_settlement_order") {
        let order = last["settlements"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|l| {
                format!(
                    "{}:{}:{}:{}",
                    l["account"].as_str().unwrap_or(""),
                    l["row_ordinal"]
                        .as_u64()
                        .map(|x| x.to_string())
                        .unwrap_or_default(),
                    l["quota_kind"].as_str().unwrap_or(""),
                    l["unit"].as_str().unwrap_or("")
                )
            })
            .collect::<Vec<_>>();
        if *want != json!(order) {
            return Err("settlement ordering mismatch".into());
        }
    }
    if let Some(n) = i["expect_single_use_closure_count"].as_u64() {
        if settlements
            .iter()
            .filter(|e| e["body"]["single_use_consumed"] == true)
            .count() as u64
            != n
        {
            return Err("single-use terminal event count mismatch".into());
        }
    }
    if runner == "two_phase_commit"
        || i.get("post_restart_new_invocation").is_some()
        || i["admit_replay_after_p2"] == true
    {
        if i["drop_receipt_blob_on_restart"] == true {
            j["receipt_store"] = json!({})
        }
        crate::journal::restart(root, &mut j, cfg)?;
        let mut args = i.clone();
        if let Some(inv) = i.get("post_restart_new_invocation") {
            args["invocation"] = inv.clone()
        }
        let old = pos(&j);
        got = actual(
            stateful("invocation", &args, cfg, root, &mut j),
            "post-restart invocation",
        );
        if i.get("post_restart_new_invocation").is_none() && old != pos(&j) {
            return Err("receipt retry wrote after restart".into());
        }
    }
    if let Some(ca) = i["expect_cached_receipt_ca"].as_str() {
        if j["receipt_store"].get(ca).is_none() {
            return Err("expected replay cache content address absent".into());
        }
    }
    got
}
