//! SPEC-06 §5. Session tokens authorize only the capabilities checked against
//! current backing grants. Session mutations share the journal's atomic append.
use super::{admission as a, *};
use crate::ledger;
use k256::elliptic_curve::{
    rand_core::{OsRng, RngCore},
    subtle::ConstantTimeEq,
};

const INVALID: &str = "SESSION_INVALID";
fn invalid() -> Outcome {
    refusal(INVALID)
}
fn now(i: &Value) -> u64 {
    i["chain"]["rebracket_tip"]["now"]
        .as_u64()
        .unwrap_or_else(|| nums(&i["chain"]["now"]))
}
fn executor(i: &Value) -> Value {
    json!({"name":i["executor_cfg"]["name"],"key":i["executor_cfg"]["key"]})
}
fn qkey(q: &Value, kind: &str) -> Value {
    json!([q[kind], q["resource"], q["unit"], q["window"]])
}
fn amount(v: &Value) -> R<u64> {
    v.as_u64()
        .or_else(|| v.as_str()?.parse().ok())
        .ok_or_else(invalid)
}
fn check_module(i: &Value) -> R<()> {
    if enabled(i, "bearer-sessions") {
        Ok(())
    } else {
        Err(refusal("ACTION_UNSUPPORTED"))
    }
}
fn token_shape(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn random_token() -> R<String> {
    let mut b = [0; 32];
    OsRng
        .try_fill_bytes(&mut b)
        .map_err(|_| pending("bearer token entropy source unavailable"))?;
    Ok(wire::hex(&b))
}
fn token_lookup<'a>(j: &'a Journal, token: &str) -> R<&'a Value> {
    if !token_shape(token) {
        return Err(invalid());
    }
    let digest = wire::sha(token.as_bytes());
    j.state["sessions"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.iter())
        .find_map(|(key, session)| {
            let stored = wire::unhex(session["token_sha256"].as_str().unwrap_or(key))?;
            bool::from(stored.as_slice().ct_eq(&digest)).then_some(session)
        })
        .ok_or_else(invalid)
}
fn quota_subset(new: &Value, old: &[&Value]) -> R<()> {
    for q in list(new) {
        let key = qkey(q, "kind");
        let cap = old
            .iter()
            .filter(|x| qkey(x, "kind") == key)
            .map(|x| amount(&x["max"]))
            .collect::<R<Vec<_>>>()?;
        if cap
            .into_iter()
            .min()
            .is_none_or(|ceiling| amount(&q["max"]).map_or(true, |n| n > ceiling))
        {
            return Err(invalid());
        }
    }
    Ok(())
}
fn extend_limits(new: &Value, old: &Value) -> R<()> {
    // A new mirror may tighten a grant. Every existing mirror must remain
    // present at an equal or lower ceiling.
    for prior in list(old) {
        let updated = list(new)
            .iter()
            .find(|q| qkey(q, "kind") == qkey(prior, "kind"))
            .ok_or_else(invalid)?;
        if amount(&updated["max"])? > amount(&prior["max"])? {
            return Err(invalid());
        }
    }
    Ok(())
}
fn required(cap: &Value, session: &Value, policy: &Value) -> R<()> {
    for req in list(&policy["required_quotas"]) {
        for qs in [&cap["quotas"], session] {
            if !list(qs).iter().any(|q| {
                q["resource"] == cap["target"]
                    && q["kind"] == req["kind"]
                    && q["unit"] == req["unit"]
            }) {
                return Err(refusal("QUOTA_EXCEEDED"));
            }
        }
    }
    Ok(())
}
fn grant_life(i: &Value, g: &Value, path: Option<&Value>) -> R<()> {
    let p = &g["payload"];
    if p["revocation"]["mode"] != "seal" || p["revocation"]["kind"] == "single_use" {
        return Err(invalid());
    }
    if let Some(path) = path {
        return a::validate_grant_life(i, g, path, None);
    }
    let chain = &i["chain"];
    let h = nums(&chain["tip_height"]);
    let recent = chain["blocks"][st(&p["recent_block"])]
        .as_u64()
        .ok_or_else(invalid)?;
    let start = nums(&p["not_before_height"]);
    let end = nums(&p["not_after_height"]);
    if recent > start
        || !(start..end).contains(&h)
        || p["not_after_unix"].as_u64().is_some_and(|t| t <= now(i))
    {
        return Err(invalid());
    }
    let depth = nums(&i["operator_min_depth"])
        .max(nums(&p["min_depth"]))
        .max(1);
    check(ledger::seal(chain, &p["revocation"]["seal"], depth))
}
fn verify_backing(
    i: &Value,
    j: &mut Journal,
    gs: &[&Value],
    paths: &[Value],
    opening: bool,
    seed: &mut Value,
) -> R<crate::identity::Resolved> {
    let root = *gs.first().ok_or_else(invalid)?;
    let r = &root["payload"];
    if !r["parent"].is_null() {
        return Err(refusal("GRANT_NOT_DELEGABLE"));
    }
    a::stored_closures(i, j, gs, paths)?;
    for g in gs {
        check(wire::validate(g, Some("seallink-grant/1"), i))?;
        a::pin_chain(&g["payload"], i)?;
        if j.state["closures"].get(oid(&g["payload"])).is_some() {
            return Err(refusal("GRANT_CLOSED"));
        }
        if let Some(unix) = g["payload"]["not_after_unix"].as_u64() {
            if unix <= now(i) {
                return Err(refusal("GRANT_WINDOW_CLOSED"));
            }
        }
    }
    let anchor_height = paths.first().and_then(|path| {
        i["chain"]["txs"][st(&path["issuance_txid"])]["confirmed_height"].as_u64()
    });
    let issuer = a::issuer_at(i, root, anchor_height, Some(j))?;
    if r["delegate"].is_object() {
        super::delegation::allocation(r)?;
    }
    if gs.len() == 2 {
        if gs[1]["payload"]["parent"]["grant_id"] != oid(r) {
            return Err(invalid());
        }
        let child = &gs[1]["payload"];
        let group =
            super::delegation::group(r, nums(&child["parent"]["ordinal"])).ok_or_else(invalid)?;
        for cap in list(&child["capabilities"]) {
            if !opening && (cap["action"] != i["action"] || cap["target"] != i["target"]) {
                continue;
            }
            let row = list(&group["template"]["capabilities"])
                .iter()
                .find(|c| c["action"] == cap["action"] && c["target"] == cap["target"])
                .ok_or_else(invalid)?;
            if let Some(policy) = a::action(i, st(&cap["action"])) {
                required(cap, &row["quotas"], policy)?;
            }
        }
        super::delegation::verify(i, root, gs[1], paths.get(1).ok_or_else(invalid)?, seed)?;
    }
    for (n, g) in gs.iter().enumerate() {
        if !g["payload"]["contract_id"].is_null() {
            let ct = &i["bundle"]["contract"];
            if ct.is_null() {
                return Err(refusal("CONTRACT_NOT_PRESENTED"));
            }
            super::services::contract(
                i,
                j,
                g,
                paths.get(n).unwrap_or(&Value::Null),
                &i["bundle"],
                opening,
            )?;
        }
        grant_life(i, g, paths.get(n))?;
    }
    Ok(issuer)
}
fn collapse(error: Outcome) -> Outcome {
    match &error {
        Outcome::Refuse(c)
            if matches!(
                c.as_str(),
                "CHAIN_TIP_STALE"
                    | "CHAIN_OBSERVATION_VOID"
                    | "CHAIN_UNHEALTHY"
                    | "CHAIN_NODE_DISAGREEMENT"
                    | "CHAIN_CLOCK_ERROR"
                    | "CHAIN_MISMATCH"
                    | "JOURNAL_LOST"
                    | "JOURNAL_FENCED"
                    | "GRANT_EXECUTOR_MISMATCH"
                    | "GRANT_TARGET_UNAUTHORIZED"
                    | "SERVICE_PROVIDER_UNBOUND"
                    | "MANIFEST_UNAVAILABLE"
                    | "MANIFEST_MISMATCH"
                    | "CONTRACT_CONFIG_MISMATCH"
                    | "CONTRACT_TERMS_MISMATCH"
                    | "WIRE_MEMBER"
                    | "INVOKE_CONSTRAINT_FAILED"
                    | "QUOTA_CLOCK_REGRESSION"
                    | "QUOTA_EXCEEDED"
                    | "GRANT_TEXT_FORBIDDEN"
            ) =>
        {
            error
        }
        Outcome::Refuse(_) => invalid(),
        _ => error,
    }
}
fn open(i: &Value, j: &mut Journal) -> R<Option<String>> {
    check_module(i)?;
    let env = &i["session_open"];
    let p = &env["payload"];
    let op = st(&p["op"]);
    check(wire::validate(env, Some("seallink-session-open/1"), i))?;
    a::pin_chain(p, i)?;
    check(ledger::observe(i))?;
    check(j.continuity())?;
    if !j.state["scoped_nonces"]["session-open"][st(&p["nonce"])].is_null() {
        return Err(refusal("INVOKE_REPLAY"));
    }
    let time = now(i);
    let expiry = nums(&p["exp"]);
    if nums(&p["iat"]) > time || expiry <= time || expiry > time.saturating_add(3600) {
        return Err(invalid());
    }
    if p["executor"] != executor(i) {
        return Err(refusal("GRANT_EXECUTOR_MISMATCH"));
    }
    let supplied = &i["bundle"]["grants"];
    for g in supplied
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .chain(list(supplied))
    {
        check(wire::validate(g, Some("seallink-grant/1"), i))?;
        a::pin_chain(&g["payload"], i)?;
    }
    for path in list(&p["proof_path"]) {
        let exists = supplied
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .chain(list(supplied))
            .any(|g| path["grant_id"] == oid(&g["payload"]));
        if !exists {
            return Err(invalid());
        }
    }
    let grants = a::presented(i, p)?;
    let leaf = *grants.last().ok_or_else(invalid)?;
    let lp = &leaf["payload"];
    let root = *grants.first().ok_or_else(invalid)?;
    let rp = &root["payload"];
    let paths = list(&p["proof_path"]);
    let mut seed = j.seed();
    let who = verify_backing(i, j, &grants, paths, true, &mut seed)?;
    let sid = if op == "open" {
        oid(p)
    } else {
        st(&p["session_id"]).to_owned()
    };
    let old = j.state["sessions"]
        .as_object()
        .into_iter()
        .flat_map(|x| x.values())
        .find(|s| s["session_id"] == sid);
    if op != "open" {
        let existing = old.ok_or_else(invalid)?;
        if existing["closed"] == true
            || existing["slot_binding"] != p["slot_binding"]
            || existing["grant_id"] != oid(lp)
            || (op == "extend" && time >= nums(&existing["exp"]))
        {
            return Err(invalid());
        }
    } else if old.is_some() {
        return Err(refusal("INVOKE_REPLAY"));
    }
    let issuer_signed = op == "close"
        && env["signatures"]["policy"] == root["signatures"]["policy"]
        && root["guardian_approvals"].is_null();
    if !issuer_signed {
        a::recipient(i, &lp["recipient"], env, &mut seed)?;
    }
    let mut body = json!({"session_id":sid,"grant_id":oid(lp),"slot_binding":p["slot_binding"],"op":op,"expires_at":expiry,"recorded_at":time,"nonce":p["nonce"]});
    let mut token = None;
    if op != "close" {
        let mut caps = Vec::new();
        for cap in list(&lp["capabilities"]) {
            let act =
                a::action(i, st(&cap["action"])).ok_or_else(|| refusal("INVOKE_ACTION_DENIED"))?;
            if i["executor_cfg"]["actions"]
                .as_array()
                .is_some_and(|acts| !acts.contains(&cap["action"]))
            {
                return Err(refusal("INVOKE_ACTION_DENIED"));
            }
            if act["allows_bearer_session"] != true {
                return Err(invalid());
            }
            if act["mechanical"] == true
                && grants.iter().any(|g| !g["payload"]["terms_text"].is_null())
            {
                return Err(refusal("GRANT_TEXT_FORBIDDEN"));
            }
            if act["requires_contract"] == true && lp["contract_id"].is_null() {
                return Err(refusal("GRANT_CONTRACT_REQUIRED"));
            }
            required(cap, &p["quotas"], act)?;
            let request =
                json!({"executor":p["executor"],"action":cap["action"],"target":cap["target"]});
            a::target_binding(i, &grants, &who, &request, &mut seed)?;
            caps.extend(list(&cap["quotas"]));
        }
        quota_subset(&p["quotas"], &caps)?;
        if op == "extend" {
            extend_limits(&p["quotas"], &old.ok_or_else(invalid)?["quotas"])?;
        }
        if grants.iter().any(|g| {
            g["payload"]["not_after_unix"]
                .as_u64()
                .is_some_and(|until| expiry > until)
        }) || ["contract", "framework_contract"].iter().any(|key| {
            i["bundle"][*key]["window"]["not_after_unix"]
                .as_u64()
                .is_some_and(|until| expiry > until)
        }) {
            return Err(invalid());
        }
        body["quotas"] = p["quotas"].clone();
        body["proof_path"] = p["proof_path"].clone();
        body["root_recent_height"] = i["chain"]["blocks"][st(&rp["recent_block"])].clone();
        if op == "open" {
            let raw = if let Some(t) = i.get("bearer_token") {
                t.as_str()
                    .filter(|s| token_shape(s))
                    .ok_or_else(invalid)?
                    .to_owned()
            } else {
                random_token()?
            };
            body["token_sha256"] = json!(wire::hex(&wire::sha(raw.as_bytes())));
            token = Some(raw);
        }
    }
    check(j.apply_new_entries(&seed))?;
    check(j.append("session-state", &body))?;
    Ok(token)
}

fn use_token(i: &Value, j: &mut Journal) -> R<()> {
    check_module(i)?;
    let action = a::action(i, st(&i["action"]));
    let mut opts = i.clone();
    if let Some(act) = action {
        opts["risk_class"] = act["risk_class"].clone();
    }
    check(ledger::observe(&opts))?;
    check(j.continuity())?;
    let s = token_lookup(j, st(&i["token"]))?.clone();
    if s["closed"] == true || s["slot_binding"] != i["slot_binding"] || nums(&s["exp"]) <= now(i) {
        return Err(invalid());
    }
    if !i["executor_cfg"].is_object()
        || !i["action"].is_string()
        || !i["target"].is_string()
        || !i["arguments"].is_object()
    {
        return Err(invalid());
    }
    let act = action.ok_or_else(invalid)?;
    a::argument_schema(act, &i["arguments"])?;
    let g = &i["grant_env"];
    let p = &g["payload"];
    let gid = oid(p);
    if !g.is_object() || s["grant_id"] != gid {
        return Err(invalid());
    }
    for (k, field) in [
        ("contract", "contract_env"),
        ("framework_contract", "framework_contract_env"),
        ("manifests", "manifests"),
        ("disclosed_clauses", "disclosed_clauses"),
        ("runtime_config_sha256", "runtime_config_sha256"),
    ] {
        if let Some(o) = i.get(field) {
            opts["bundle"][k] = o.clone();
        }
    }
    let paths = list(&s["proof_path"]);
    let mut gs = vec![];
    if p["parent"].is_object() {
        if !i["parent_grant_env"].is_object() {
            return Err(invalid());
        }
        gs.push(&i["parent_grant_env"]);
    }
    gs.push(g);
    if !paths.is_empty()
        && (paths.len() != gs.len()
            || !paths
                .iter()
                .zip(&gs)
                .all(|(path, g)| path["grant_id"] == oid(&g["payload"])))
    {
        return Err(invalid());
    }
    if s["root_recent_height"].is_u64()
        && s["root_recent_height"] != i["chain"]["blocks"][st(&gs[0]["payload"]["recent_block"])]
    {
        return Err(invalid());
    }
    if act["allows_bearer_session"] != true {
        return Err(invalid());
    }
    let mut seed = j.seed();
    let who = verify_backing(&opts, j, &gs, paths, false, &mut seed).map_err(collapse)?;
    let ip = json!({"action":i["action"],"target":i["target"],"arguments":i["arguments"],"executor":executor(i)});
    let cap = a::target(&opts, &gs, &who, &ip, &mut seed).map_err(collapse)?;
    required(cap, &s["quotas"], act)?;
    opts["invocation"]["payload"] = ip;
    let own = super::meter::reserve(&opts, j, &gs, cap, now(i))?;
    let mut debits = Vec::new();
    for row in own {
        if row["account"] == "own" {
            let key = qkey(&row, "quota_kind");
            if let Some(q) = list(&s["quotas"]).iter().find(|q| qkey(q, "kind") == key) {
                let scope = format!("session:{}", st(&s["session_id"]));
                let legacy = list(&key).iter().map(st).collect::<Vec<_>>().join("|");
                let used = list(&j.state["quotas_used"])
                    .iter()
                    .find(|b| {
                        b["scope"] == scope
                            && b["bucket_id"] == row["bucket_id"]
                            && (b["quota_tuple"] == key || b["quota_key"] == legacy)
                    })
                    .map(|b| amount(&b["used"]))
                    .transpose()?
                    .unwrap_or(0);
                let max = amount(&q["max"])?;
                if used
                    .checked_add(amount(&row["amount"])?)
                    .is_none_or(|n| n > max)
                {
                    return Err(refusal("QUOTA_EXCEEDED"));
                }
                let mut mirrored = row.clone();
                mirrored["account"] = json!("session");
                debits.push(mirrored);
            }
        }
        debits.push(row);
    }
    check(j.apply_new_entries(&seed))?;
    check(j.append("session-use",&json!({"session_id":s["session_id"],"grant_id":gid,"action":i["action"],"recorded_at":now(i),"debits":debits})))?;
    Ok(())
}

pub(super) fn bearer(i: &Value) -> R<()> {
    check_module(i)?;
    let mut j = journal(i)?;
    let n = j.entries.len();
    let result = use_token(i, &mut j);
    if i["expect_zero_writes"] == true && j.entries.len() != n {
        return Err(pending("session refusal wrote journal"));
    }
    result
}
pub(super) fn lifecycle(i: &Value) -> R<()> {
    let mut seed = i["journal"].clone();
    if seed.is_null() {
        seed = json!({"journal_id":wire::hex(&wire::sha(b"seallink standalone session harness"))})
    }
    let (net, gen) = chain(i);
    let mut j = check(Journal::from_seed(&seed, net, gen))?;
    let mut last = None;
    for step in list(&i["steps"]) {
        if step["kind"] == "replay_restart" {
            let rebuilt = check(j.restarted())?;
            if rebuilt.state != j.state {
                return Err(pending("session restart differs"));
            }
            j = rebuilt;
            continue;
        }
        let mut input = i.clone();
        input.as_object_mut().ok_or_else(invalid)?.remove("steps");
        for (k, v) in step.as_object().ok_or_else(invalid)? {
            input[k] = v.clone();
        }
        input["journal"] = j.seed();
        if input["token"] == "__FROM_OPEN__" {
            input["token"] = last.clone().map(Value::String).unwrap_or(Value::Null);
        }
        let n = j.entries.len();
        let result = match step["kind"].as_str() {
            Some("session_open") => open(&input, &mut j).map(|tok| {
                if let Some(t) = tok {
                    last = Some(t)
                }
            }),
            Some("bearer_session") => use_token(&input, &mut j),
            _ => return Err(pending("unknown session operation")),
        };
        let observed = match result {
            Ok(()) => Outcome::Admit,
            Err(e) => e,
        };
        let want = if step["want_verdict"] == "REFUSE" {
            refusal(st(&step["want_refusal"]))
        } else {
            Outcome::Admit
        };
        if observed != want {
            return Err(pending(&format!(
                "session {}: expected {want:?}, observed {observed:?}",
                st(&step["label"])
            )));
        }
        if step["expect_bearer_token"] == true && last.is_none() {
            return Err(pending("missing bearer token"));
        }
        if step["expect_zero_writes"] == true && n != j.entries.len() {
            return Err(pending("session refusal wrote journal"));
        }
        if let Some(count) = step["expect_debit_count"].as_u64() {
            if j.entries
                .last()
                .map(|e| list(&e["body"]["debits"]).len() as u64)
                != Some(count)
            {
                return Err(pending("incorrect session debit count"));
            }
        }
        for b in list(&step["check_balances"]) {
            let tuple = st(&b["qkey"]).split('|').collect::<Vec<_>>();
            let used = list(&j.state["quotas_used"])
                .iter()
                .find(|row| {
                    row["scope"] == b["scope"]
                        && row["bucket_id"] == b["bucket_id"]
                        && (row["quota_key"] == b["qkey"] || row["quota_tuple"] == json!(tuple))
                })
                .map(|row| amount(&row["used"]))
                .transpose()?
                .unwrap_or(0);
            if used != nums(&b["expected"]) {
                return Err(pending("incorrect session balance"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extending_cannot_remove_a_binding_limit() {
        let q = json!({"kind":"seallink/count","resource":"mailbox:id/alice:work","unit":"reads","window":"term","max":"2"});
        let old = json!([q]);
        assert_eq!(extend_limits(&json!([]), &old), Err(invalid()));
        let mut smaller = old.clone();
        smaller[0]["max"] = json!("1");
        assert!(extend_limits(&smaller, &old).is_ok());
    }
}
