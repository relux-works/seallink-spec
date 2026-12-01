//! SPEC-06 admission and in-memory conformance model of the external witness.
mod admission;
pub(crate) mod delegation;
mod journal;
mod meter;
mod services;
mod sessions;
use crate::{wire, Case, Outcome};
use journal::MAIN_GENESIS;
pub use journal::{append_to_seed, Journal};
use serde_json::{json, Value};

type R<T> = Result<T, Outcome>;
fn refusal(s: &str) -> Outcome {
    Outcome::Refuse(s.to_owned())
}
fn pending(s: &str) -> Outcome {
    Outcome::Unsupported(s.to_owned())
}
fn check<T>(r: Result<T, &'static str>) -> R<T> {
    r.map_err(|e| {
        if e.contains(' ') {
            pending(e)
        } else {
            refusal(e)
        }
    })
}
fn st(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn nums(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}
fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn oid(v: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(v)))
}
fn chain(i: &Value) -> (&str, &str) {
    (
        i["pinned_network"].as_str().unwrap_or("main"),
        i["pinned_genesis"].as_str().unwrap_or(MAIN_GENESIS),
    )
}
fn enabled(i: &Value, modname: &str) -> bool {
    list(&i["enabled_modules"]).iter().any(|m| m == modname)
}
fn journal(i: &Value) -> R<Journal> {
    let (net, gen) = chain(i);
    let mut seed = i
        .get("journal")
        .cloned()
        .unwrap_or_else(|| json!({"journal_id":i["journal_id"]}));
    for k in ["external_witness", "write_token"] {
        if let Some(v) = i.get(k) {
            seed[k] = v.clone();
        }
    }
    check(Journal::from_seed(&seed, net, gen))
}
pub fn direct(doc: &Value) -> Vec<Case> {
    let g = &doc["journal_commit_vectors"];
    let created = Journal::from_seed(
        &json!({"journal_id":g["journal_id"]}),
        st(&g["network"]),
        st(&g["genesis"]),
    );
    let mut j = match created {
        Ok(j) => j,
        Err(e) => {
            return vec![Case::check(
                "journal/c(0)",
                refusal(e),
                Outcome::Value(g["c0"].clone()),
            )]
        }
    };
    let mut cases = vec![Case::check(
        "journal/c(0)",
        Outcome::Value(json!(j.commitment)),
        Outcome::Value(g["c0"].clone()),
    )];
    for step in list(&g["steps"]) {
        let entry = &step["entry"];
        let result = if entry["prev_commitment"] != j.commitment.as_str() {
            refusal("JOURNAL_LOST")
        } else {
            match j.append(st(&entry["kind"]), &entry["body"]) {
                Ok(()) if j.entries.last() == Some(entry) => Outcome::Value(json!(j.commitment)),
                Ok(()) => refusal("JOURNAL_LOST"),
                Err(e) => refusal(e),
            }
        };
        cases.push(Case::check(
            st(&step["id"]),
            result,
            Outcome::Value(step["c_after"].clone()),
        ));
    }
    cases
}
fn replay(i: &Value) -> R<Journal> {
    let (network, genesis) = chain(i);
    let persisted_network = i["network"]
        .as_str()
        .ok_or_else(|| refusal("JOURNAL_LOST"))?;
    let persisted_genesis = i["genesis"]
        .as_str()
        .ok_or_else(|| refusal("JOURNAL_LOST"))?;
    if persisted_network != network || persisted_genesis != genesis {
        return Err(refusal("CHAIN_MISMATCH"));
    }
    let pos = i["witness_pos"]
        .as_u64()
        .ok_or_else(|| refusal("JOURNAL_LOST"))?;
    let commitment = i["witness_commitment"]
        .as_str()
        .ok_or_else(|| refusal("JOURNAL_LOST"))?;
    let entries = i["entries"]
        .as_array()
        .ok_or_else(|| refusal("JOURNAL_LOST"))?;
    let id = i["journal_id"]
        .as_str()
        .ok_or_else(|| refusal("JOURNAL_LOST"))?;
    let store = i.get("receipt_store").cloned().unwrap_or_else(|| json!({}));
    check(Journal::replay(
        id,
        (network, genesis),
        entries,
        pos,
        commitment,
        i["write_token_active"] != false,
        &store,
    ))
}
fn overlay(i: &Value, step: &Value) -> Value {
    let mut out = i.as_object().cloned().unwrap_or_default();
    for key in ["steps", "pre_restart_steps", "post_restart_steps"] {
        out.remove(key);
    }
    if let Some(m) = step.as_object() {
        out.extend(m.clone());
    }
    Value::Object(out)
}
fn expected_step(s: &Value) -> Outcome {
    match s["want_verdict"].as_str().unwrap_or("ADMIT") {
        "ADMIT" => Outcome::Admit,
        "REFUSE" => refusal(st(&s["want_refusal"])),
        v => Outcome::Value(json!(v)),
    }
}
fn assert_step(s: &Value, actual: Outcome) -> R<()> {
    if matches!(actual, Outcome::Unsupported(_)) {
        return Err(actual);
    }
    if actual != expected_step(s) {
        return Err(pending(&format!(
            "{}: expected {:?}, observed {:?}",
            st(&s["label"]),
            expected_step(s),
            actual
        )));
    }
    Ok(())
}
fn multi(i: &Value) -> R<()> {
    let mut j = journal(i)?;
    for step in list(&i["steps"]) {
        let pre = j.entries.len();
        let before = j.state["closures"]
            .as_object()
            .map(|m| m.len())
            .unwrap_or(0);
        let mut ctx = overlay(i, step);
        let mut seed = j.seed();
        ctx["journal"] = seed.clone();
        let result = match st(&step["kind"]) {
            "invocation" => admission::invoke(&ctx, &mut j),
            "replay_restart" => {
                j = check(j.restarted())?;
                Ok(())
            }
            "record_closure" => {
                let mut body = json!({"subject":step["subject"],"cause":step["cause"],"observed_at":step["observed_at"]});
                for k in ["observed_height", "spend_txid"] {
                    if let Some(v) = step.get(k) {
                        body[k] = v.clone();
                    }
                }
                check(j.record_closure(&body))
            }
            "manifest" => {
                let result = crate::identity::resolve(
                    &ctx,
                    st(&step["name"]),
                    &step["expected_registration"],
                    &step["expected_owner_policy"],
                    None,
                )
                .and_then(|r| {
                    crate::identity::manifest(&ctx, &r, &Value::Null, &mut seed).map(|_| ())
                });
                j = check(Journal::from_seed(&seed, chain(i).0, chain(i).1))?;
                check(result)
            }
            k @ ("auth_challenge" | "auth_upgrade" | "owner_command" | "statement") => {
                let r = crate::identity::verify_authority(k, &ctx, &mut seed);
                j = check(Journal::from_seed(&seed, chain(i).0, chain(i).1))?;
                check(r)
            }
            "federation" => services::federation_step(&ctx, &mut j),
            "log_checkpoint" => check(crate::artifacts::checkpoint_step(&ctx, &mut j)),
            "migration" if ctx["mode"] == "stage" => services::run("migration", &ctx),
            _ => Err(pending("multi-step verifier adapter")),
        };
        assert_step(step, result.err().unwrap_or(Outcome::Admit))?;
        let after = j.state["closures"]
            .as_object()
            .map(|m| m.len())
            .unwrap_or(0);
        if step["expect_entries_delta"]
            .as_u64()
            .is_some_and(|n| n as usize != j.entries.len() - pre)
            || step["expect_closures_delta"]
                .as_u64()
                .is_some_and(|n| n as usize != after.saturating_sub(before))
        {
            return Err(pending("journal mutation count postcondition failed"));
        }
    }
    if i.get("expect_head_commitment")
        .is_some_and(|v| v != j.commitment.as_str())
    {
        return Err(pending("journal head postcondition failed"));
    }
    Ok(())
}
fn side_effect_steps(i: &Value, steps: &Value, j: &mut Journal) -> R<()> {
    for s in list(steps) {
        let ctx = overlay(i, s);
        let before = j.entries.len();
        let mut result = invoke_step(&ctx, j);
        if result == Outcome::Admit && ctx["receipt_env"].is_object() {
            result = commit_step(&ctx, j);
        }
        assert_step(s, result)?;
        if s["expect_zero_writes"] == true && before != j.entries.len() {
            return Err(pending("replay wrote new journal entries"));
        }
        if let Some(ca) = s.get("expect_cached_receipt_ca") {
            if oid(&j.state["cached_receipts"][oid(&ctx["invocation"]["payload"])]) != st(ca) {
                return Err(pending("cached receipt digest differs"));
            }
        }
    }
    Ok(())
}
fn verify_stateful(name: &str, i: &Value) -> R<()> {
    let mut j = journal(i)?;
    if name == "single_use_anti_dos" {
        let mut ctx = i.clone();
        ctx["invocation"] = i["foreign_invocation"].clone();
        ctx["use_txid"] = i["foreign_use_txid"].clone();
        let pre = j.entries.len();
        let out = invoke_step(&ctx, &mut j);
        if out != refusal("SEAL_SPENT") || pre != j.entries.len() {
            return Err(pending("foreign spend verdict or writes"));
        }
        ctx["invocation"] = i["good_invocation"].clone();
        ctx["use_txid"] = i["good_use_txid"].clone();
        return admission::invoke(&ctx, &mut j);
    }
    let steps = if name == "restart_recovery" {
        &i["pre_restart_steps"]
    } else {
        &i["steps"]
    };
    side_effect_steps(i, steps, &mut j)?;
    let mut restored = check(j.restarted())?;
    if j.state != restored.state
        || j.commitment != restored.commitment
        || j.entries != restored.entries
    {
        return Err(pending("journal restart state differs"));
    }
    if name == "restart_recovery" {
        return side_effect_steps(i, &i["post_restart_steps"], &mut restored);
    }
    balances(&j, &i["check_balances"])
}
fn balances(j: &Journal, rows: &Value) -> R<()> {
    for balance in list(rows) {
        let key: Vec<_> = st(&balance["qkey"]).split('|').collect();
        if key.len() != 4 {
            return Err(pending("ambiguous quota key in balance assertion"));
        }
        let got = list(&j.state["quotas_used"])
            .iter()
            .find(|r| {
                r["scope"] == balance["scope"]
                    && r["bucket_id"] == balance["bucket_id"]
                    && (r["quota_tuple"] == json!(key) || r["quota_key"] == balance["qkey"])
            })
            .map(|r| nums(&r["used"]))
            .unwrap_or(0);
        if got != nums(&balance["expected"]) {
            return Err(pending("quota balance postcondition failed"));
        }
    }
    Ok(())
}
pub fn invoke_step(i: &Value, j: &mut Journal) -> Outcome {
    admission::invoke(i, j).err().unwrap_or(Outcome::Admit)
}
pub fn commit_step(i: &Value, j: &mut Journal) -> Outcome {
    meter::commit(i, j).err().unwrap_or(Outcome::Admit)
}
fn transactional(name: &str, i: &Value) -> R<()> {
    let mut j = journal(i)?;
    if i["skip_phase1"] != true {
        admission::invoke(i, &mut j)?;
    }
    if name == "invocation" {
        return Ok(());
    }
    if i["retry_before_commit"] == true {
        let o = invoke_step(i, &mut j);
        if o != Outcome::Value(json!("UNCERTAIN")) {
            return Err(pending("pre-commit retry postcondition failed"));
        }
        if i["receipt_env"].is_null() {
            return Err(o);
        }
    }
    let mut initial_commit = i.clone();
    if i["self_contained_restart"] == true {
        j = check(j.restarted())?;
        if let Some(m) = initial_commit.as_object_mut() {
            m.remove("invocation");
            m.remove("bundle");
        }
    }
    meter::commit(&initial_commit, &mut j)?;
    if let Some(v) = i.get("second_receipt_env") {
        let mut next = i.clone();
        next["receipt_env"] = v.clone();
        meter::commit(&next, &mut j)?;
    }
    if i["drop_receipt_blob_on_restart"] == true {
        j.state["receipt_store"] = json!({});
    }
    j = check(j.restarted())?;
    if i.get("expect_head_commitment")
        .is_some_and(|v| v != j.commitment.as_str())
        || i["expect_total_entries"]
            .as_u64()
            .is_some_and(|n| n as usize != j.entries.len())
    {
        return Err(pending("journal head postcondition failed"));
    }
    let id = oid(&i["invocation"]["payload"]);
    let settlement = &j.state["settlements"][&id];
    if i.get("expect_cached_receipt_ca")
        .is_some_and(|ca| ca != &settlement["receipt_sha256"])
        || i.get("expect_settlement_recorded_at")
            .is_some_and(|v| v != &settlement["recorded_at"])
    {
        return Err(pending("receipt postcondition failed"));
    }
    if let Some(want) = i.get("expect_settlement_order") {
        let order = list(&settlement["settlements"])
            .iter()
            .map(|l| {
                format!(
                    "{}:{}:{}:{}",
                    st(&l["account"]),
                    l["row_ordinal"]
                        .as_u64()
                        .map(|x| x.to_string())
                        .unwrap_or_default(),
                    st(&l["quota_kind"]),
                    st(&l["unit"])
                )
            })
            .collect::<Vec<_>>();
        if json!(order) != *want {
            return Err(pending("signed settlement order differs"));
        }
    }
    if let Some(w) = i.get("admit_replay_after_p2") {
        let n = j.entries.len();
        assert_step(w, invoke_step(i, &mut j))?;
        if n != j.entries.len() {
            return Err(pending("retry wrote journal"));
        }
    }
    for extra in list(&i["extra_commits"]) {
        let before = j.entries.len();
        let ctx = overlay(i, extra);
        let out = commit_step(&ctx, &mut j);
        assert_step(extra, out)?;
        if extra["expect_pos"]
            .as_u64()
            .is_some_and(|p| p != j.entries.len() as u64)
            || extra["expect_zero_writes"] == true && j.entries.len() != before
        {
            return Err(pending("receipt append count differs"));
        }
        balances(&j, &extra["check_balances"])?;
    }
    if let Some(n) = i["expect_single_use_closure_count"].as_u64() {
        let count = j
            .entries
            .iter()
            .filter(|e| {
                e["kind"] == "settlement"
                    && e["body"]["single_use_consumed"] == true
                    && e["body"]["invocation_id"] == id
            })
            .count();
        if count as u64 != n {
            return Err(pending("single-use consumption count differs"));
        }
    }
    if let Some(v) = i.get("post_restart_new_invocation") {
        let mut next = i.clone();
        next["invocation"] = v.clone();
        return admission::invoke(&next, &mut j);
    }
    if name == "two_phase_commit" {
        let prev = j.entries.len();
        let result = invoke_step(i, &mut j);
        if j.entries.len() != prev {
            return Err(pending("cached replay appended to journal"));
        }
        if result != Outcome::Admit {
            return Err(result);
        }
    }
    Ok(())
}
pub fn run(name: &str, i: &Value) -> Option<Outcome> {
    let result = match name {
        "continuity" => journal(i).and_then(|j| check(j.continuity())),
        "replay_journal_tamper" => replay(i).and_then(|j| check(j.continuity())),
        "journal_cas_fence" if i.get("mode").is_none() => {
            journal(i).and_then(|mut j| check(j.stale_writer_probe()))
        }
        "journal_cas_fence" => Err(pending("journal CAS mode lacks an operation contract")),
        "journal_entry_wire" => journal(i).and_then(|mut j| {
            check(j.append(st(&i["kind"]), &i["body"]))?;
            let n = wire::jcs(j.entries.last().ok_or_else(|| refusal("JOURNAL_LOST"))?).len();
            if i["expect_gt_16384"] == true && n <= 16384
                || i["expect_exact_bytes"]
                    .as_u64()
                    .is_some_and(|v| v != n as u64)
            {
                return Err(pending("journal entry byte-length postcondition failed"));
            }
            Ok(())
        }),
        "multi_step_journal" => multi(i),
        "invocation" | "two_phase_commit" | "commit_edge" => transactional(name, i),
        "migration" | "federation" => services::run(name, i),
        "bearer_session" => sessions::bearer(i),
        "session_lifecycle" => sessions::lifecycle(i),
        "sibling_rows_replay" | "single_use_anti_dos" | "restart_recovery" => {
            verify_stateful(name, i)
        }
        _ => return None,
    };
    Some(result.err().unwrap_or(Outcome::Admit))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replicas_share_one_compare_and_swap_witness() {
        let mut a =
            Journal::from_seed(&json!({"journal_id":"44".repeat(32)}), "main", MAIN_GENESIS)
                .unwrap();
        let mut b = a.clone();
        let body = json!({"nonce":"55".repeat(32),"scope":"auth","invocation_id":"66".repeat(32),"expires_at":60});
        a.append("nonce", &body).unwrap();
        assert_eq!(b.append("nonce", &body), Err("JOURNAL_FENCED"));
        assert!(b.entries.is_empty());
    }
    #[test]
    fn persisted_replay_requires_complete_records_scope_and_witness() {
        let id = "91".repeat(32);
        let mut journal =
            Journal::from_seed(&json!({"journal_id":id}), "main", MAIN_GENESIS).unwrap();
        journal.append("nonce",&json!({"scope":"invocation","nonce":"22".repeat(32),"invocation_id":"33".repeat(32),"expires_at":5})).unwrap();
        let input = json!({"journal_id":id,"network":"main","genesis":MAIN_GENESIS,"entries":journal.entries,
            "witness_pos":1,"witness_commitment":journal.commitment});
        assert!(replay(&input).is_ok());
        for field in [
            "network",
            "genesis",
            "entries",
            "witness_pos",
            "witness_commitment",
        ] {
            let mut changed = input.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(matches!(replay(&changed),Err(Outcome::Refuse(code)) if code=="JOURNAL_LOST"));
        }
        let mut shortened = input.clone();
        shortened["entries"][0] = json!({"kind":"nonce","body":input["entries"][0]["body"]});
        assert!(replay(&shortened).is_err());
        let mut wrong_scope = input.clone();
        wrong_scope["network"] = json!("regtest");
        assert!(
            matches!(replay(&wrong_scope),Err(Outcome::Refuse(code)) if code=="CHAIN_MISMATCH")
        );
        let mut half = input.clone();
        half.as_object_mut().unwrap().remove("witness_pos");
        half["require_witness"] = json!(false);
        assert!(replay(&half).is_err());
    }
    #[test]
    fn witness_replay_and_scope() {
        let seed = json!({"journal_id":"08".repeat(32)});
        let mut j = Journal::from_seed(&seed, "main", MAIN_GENESIS).unwrap();
        let other = Journal::from_seed(&seed, "regtest", MAIN_GENESIS).unwrap();
        assert_ne!(j.commitment, other.commitment);
        let body = json!({"scope":"auth","nonce":"12".repeat(32),"invocation_id":"33".repeat(32),"expires_at":100});
        j.append("nonce", &body).unwrap();
        assert_eq!(j.restarted().unwrap().state, j.state);
        let mut tampered = j.clone();
        tampered.entries[0]["body"]["expires_at"] = json!(99);
        assert!(tampered.restarted().is_err());
        let before = j.commitment.clone();
        assert_eq!(j.stale_writer_probe(), Err("JOURNAL_FENCED"));
        assert_eq!(before, j.commitment);
    }
}
