use super::*;
use crate::primitives::{object_id, sha};
use crate::{constraints, identity, ledger, origin, wire};
use k256::elliptic_curve::subtle::ConstantTimeEq;

fn bad<T>() -> Check<T> {
    Err("SESSION_INVALID".into())
}
fn incomplete<T>(label: &str) -> Check<T> {
    Err(crate::unsupported(label))
}
fn now(i: &Value) -> Check<u64> {
    i["chain"]["rebracket_tip"]["now"]
        .as_u64()
        .or_else(|| i["chain"]["now"].as_u64())
        .ok_or("CHAIN_CLOCK_ERROR".into())
}
fn profile<'a>(a: &Value, cfg: &'a Value) -> Check<&'a Value> {
    if let Some(local) = a.as_str().and_then(|k| cfg["action_profiles"].get(k)) {
        return Ok(local);
    }
    arr(&wire::ACTIONS["actions"])
        .iter()
        .find(|r| r["action"] == *a)
        .ok_or("INVOKE_ACTION_DENIED".into())
}
fn quota_key(q: &Value) -> Value {
    json!([q["kind"], q["resource"], q["unit"], q["window"]])
}
fn maxq(q: &Value) -> Check<u64> {
    need(&q["max"])?.parse().map_err(|_| "WIRE_INTEGER".into())
}
fn required(a: &Value, cap: &Value, quotas: &Value) -> Check {
    for r in arr(&a["required_quotas"]) {
        if !arr(quotas).iter().any(|q| {
            q["kind"] == r["kind"]
                && q["unit"] == r["unit"]
                && q["resource"]
                    == if r["resource"] == "{target}" {
                        &cap["target"]
                    } else {
                        &r["resource"]
                    }
                    .clone()
        }) {
            return Err("QUOTA_EXCEEDED".into());
        }
    }
    Ok(())
}
fn pool_check(p: &Value) -> Check {
    if p.get("delegate").is_none() {
        return Ok(());
    }
    let d = &p["delegate"];
    let mut planned = BTreeMap::<String, u128>::new();
    for group in arr(&d["groups"]) {
        let rows: u128 = arr(&group["ranges"])
            .iter()
            .map(|r| r["count"].as_u64().unwrap_or(0) as u128)
            .sum();
        for q in arr(&group["template"]["capabilities"])
            .iter()
            .flat_map(|c| arr(&c["quotas"]))
        {
            let key = object_id(&quota_key(q));
            let sum = planned.entry(key).or_default();
            *sum = sum
                .checked_add(rows.checked_mul(maxq(q)? as u128).ok_or("WIRE_INTEGER")?)
                .ok_or("WIRE_INTEGER")?;
        }
    }
    for pool in arr(&d["pools"]) {
        let key = quota_key(pool);
        let mut root = None;
        for q in arr(&p["capabilities"])
            .iter()
            .flat_map(|c| arr(&c["quotas"]))
            .filter(|q| quota_key(q) == key)
        {
            root = Some(root.unwrap_or(0u128) + maxq(q)? as u128);
        }
        let max = maxq(pool)? as u128;
        if root.is_some_and(|n| n < max) || planned.remove(&object_id(&key)).unwrap_or(0) > max {
            return Err("GRANT_CHILD_WIDER".into());
        }
    }
    if !planned.is_empty() {
        return Err("GRANT_CHILD_WIDER".into());
    }
    Ok(())
}
fn get_state<'a>(j: &'a Journal, sid: &Value) -> Option<&'a Value> {
    j.sessions
        .get(sid.as_str()?)
        .or_else(|| j.sessions.values().find(|v| v["session_id"] == *sid))
}
fn is_closed(j: &Journal, v: &Value, legacy: &str) -> bool {
    j.closures.contains_key(legacy) || j.closures.contains_key(&object_id(v))
}
fn seal(i: &Value, j: &mut Journal, u: &Value, depth: u64, opener: bool) -> Check {
    let point = json!({"txid":u["txid"],"vout":u["vout"]});
    let subject = json!({"subject_kind":"seal","outpoint":point});
    let legacy = format!("{}:{}", need(&u["txid"])?, number(&u["vout"])?);
    let spent = is_closed(j, &subject, &legacy);
    let status = if spent {
        Err("SEAL_SPENT".into())
    } else {
        let mut q = i.clone();
        q["seal"] = u.clone();
        q["required_depth"] = depth.into();
        ledger::run("seal", &q)
    };
    match status {
        Err(e) if e == "SEAL_SPENT" && opener => {
            j.record_closure(&json!({"cause":"SEAL_SPENT","subject":subject,"observed_height":i["chain"]["tip_height"],"observed_at":now(i)?}))?;
            bad()
        }
        other => other.map(|_| ()),
    }
}
fn executor(i: &Value, grant: &Value) -> Check {
    let cfg = &i["executor_cfg"];
    let issuer = &grant["issuer"];
    if let Some(er) = grant.get("executor_ref") {
        if er["provider_of"] != issuer["name"] {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let m = identity::resolve_pin(i, &issuer["name"], issuer, &Value::Null, true)?
            .manifest
            .ok_or("MANIFEST_UNAVAILABLE")?;
        let provider = arr(&m["providers"])
            .iter()
            .find(|x| x["service_type"] == er["service_type"] && x["label"] == er["label"])
            .ok_or("SERVICE_PROVIDER_UNBOUND")?;
        let pin = &provider["provider"];
        let manifest = identity::resolve_pin(i, &pin["name"], pin, &Value::Null, true)?
            .manifest
            .ok_or("MANIFEST_UNAVAILABLE")?;
        if pin["name"] != cfg["name"] || manifest["service"]["receipt_key"] != cfg["key"] {
            return Err("GRANT_EXECUTOR_MISMATCH".into());
        }
    } else if grant["executor"]["name"] != cfg["name"] || grant["executor"]["key"] != cfg["key"] {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    Ok(())
}
fn window(i: &Value, p: &Value) -> Check {
    let tip = number(&i["chain"]["tip_height"])?;
    let w = p.get("window").unwrap_or(p);
    let at = now(i)?;
    if w["not_before_height"].as_u64().is_some_and(|v| tip < v)
        || w["not_after_height"].as_u64().is_some_and(|v| tip >= v)
        || w["not_after_unix"].as_u64().is_some_and(|v| at >= v)
        || p["not_after_unix"].as_u64().is_some_and(|v| at >= v)
    {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    Ok(())
}
fn backing(
    i: &Value,
    j: &mut Journal,
    path: &[&Value],
    proof: &Value,
    quotas: &Value,
    open: bool,
) -> Check<u64> {
    let mut scoped = i.clone();
    for field in [
        "origin_bundle",
        "origin_bundles_by_oid",
        "trusted_origin_issuer_pins",
        "manifests",
    ] {
        if let Some(value) = i["bundle"].get(field) {
            scoped[field] = value.clone();
        }
    }
    let i = &scoped;
    let root = path.first().ok_or("SESSION_INVALID")?;
    let leaf = path.last().ok_or("SESSION_INVALID")?;
    let rp = &root["payload"];
    let lp = &leaf["payload"];
    let c = &i["chain"];
    let issuer = &rp["issuer"];
    let cfg = &i["executor_cfg"];
    if !issuer.is_object() {
        return Err("GRANT_NOT_DELEGABLE".into());
    }
    for env in path {
        let p = &env["payload"];
        let gid = object_id(p);
        if is_closed(j, &json!({"subject_kind":"grant","subject_id":gid}), &gid) {
            return Err("GRANT_CLOSED".into());
        }
        if p["network"] != c["network"] || p["genesis"] != c["genesis"] {
            return Err("CHAIN_MISMATCH".into());
        }
        window(i, p)?;
        if p["revocation"]["kind"] == "single_use" || p["revocation"]["mode"] == "window_only" {
            return bad();
        }
    }
    let recent = c["blocks"][need(&rp["recent_block"])?]
        .as_u64()
        .ok_or("CHAIN_RECENCY_INVALID")?;
    if recent > number(&rp["not_before_height"])? {
        return Err("CHAIN_RECENCY_INVALID".into());
    }
    if root.get("guardian_approvals").is_some() {
        admission::ward_approval(i, root)?;
    } else {
        let rs = identity::resolve_pin(i, &issuer["name"], issuer, &Value::Null, false)?;
        if rs.origin_capacity == Some("ward") {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
        }
        origin::issuer(i, root, issuer, "grant", recent, false)?;
        let mut tipq = i.clone();
        tipq["journal"]["initial_entries"] = json!(j.entries);
        tipq["check_role"] = "grant".into();
        tipq["name"] = issuer["name"].clone();
        tipq["expected_registration"] = issuer["registration"].clone();
        tipq["expected_owner_policy"] = issuer["owner_policy"].clone();
        tipq["presented_role_policy"] = issuer["role_policy"].clone();
        tipq["recent_block_height"] = recent.into();
        origin::resolve(&tipq)?;
        let policy_hash = object_id(&issuer["role_policy"]);
        for row in j.closures.values() {
            let sub = &row["subject"];
            if sub["subject_kind"] == "role"
                && sub["role"] == "grant"
                && sub["name"] == issuer["name"]
                && sub["registration"] == issuer["registration"]
                && sub["policy_sha256"] == policy_hash
            {
                if row["cause"] == "CRED_ISSUER_CLOSED"
                    && sub["cutoff_height"]
                        .as_u64()
                        .is_some_and(|h| c["tip_height"].as_u64().is_some_and(|tip| tip >= h))
                {
                    return Err("CRED_ISSUER_CLOSED".into());
                }
                if row["cause"] == "NAME_ROLE_CHANGED"
                    && sub["retired_before_height"]
                        .as_u64()
                        .is_some_and(|h| recent < h)
                {
                    return Err("NAME_ROLE_CHANGED".into());
                }
            }
        }
        for (update, f) in origin::breaks(&tipq)? {
            let hc = number(&f["h_c"])?;
            if c["tip_height"].as_u64().is_none_or(|tip| tip < hc) {
                continue;
            }
            let u = &update["prev_input"];
            let pre = json!({"type":"seallink-credential-break/1","genesis":c["genesis"],"issuer":{"name":issuer["name"],"registration":issuer["registration"]},"role":"grant","compromised_policy":issuer["role_policy"],"name_input":{"txid":u["txid"],"vout":u["vout"]},"h_c":hc});
            if f["commitment"] == hex::encode(crate::primitives::signing_digest(&pre)) {
                let sub = json!({"subject_kind":"role","role":"grant","name":issuer["name"],"registration":issuer["registration"],"policy_sha256":policy_hash,"cutoff_height":hc});
                j.record_closure(&json!({"cause":"CRED_ISSUER_CLOSED","subject":sub,"observed_height":c["tip_height"],"observed_at":now(i)?}))?;
                return Err("CRED_ISSUER_CLOSED".into());
            }
        }
    }
    executor(i, lp)?;
    for cap in arr(&lp["capabilities"]) {
        let a = profile(&cap["action"], cfg)?;
        if !arr(&cfg["actions"]).contains(&cap["action"]) {
            return Err("INVOKE_ACTION_DENIED".into());
        }
        if a["allows_bearer_session"] != true {
            return bad();
        }
        if a["mechanical"] == true
            && path
                .iter()
                .any(|g| g["payload"].get("terms_text").is_some())
        {
            return Err("GRANT_TEXT_FORBIDDEN".into());
        }
        if a["requires_contract"] == true && rp.get("contract_id").is_none() {
            return Err("GRANT_CONTRACT_REQUIRED".into());
        }
        if cap["action"] == "agent/session" && cfg["runtime_config_sha256"].is_null() {
            return Err("CONTRACT_CONFIG_MISMATCH".into());
        }
        if open || cap["action"] == i["action"] && cap["target"] == i["target"] {
            required(a, cap, &cap["quotas"])?;
            required(a, cap, quotas)?;
            if path.len() == 2 {
                let row = delegated::row(root, leaf)?;
                let template = arr(&row.template["capabilities"])
                    .iter()
                    .find(|p| crate::services::cap_narrows(cap, p))
                    .ok_or("GRANT_CHILD_WIDER")?;
                required(a, cap, &template["quotas"])?;
            }
        }
    }
    pool_check(rp)?;
    for env in path {
        let p = &env["payload"];
        if let Some(cid) = p.get("contract_id") {
            let contract = i
                .get("contract_env")
                .or_else(|| i["bundle"].get("contract"))
                .ok_or("CONTRACT_NOT_PRESENTED")?;
            admission::ingress(contract, "seallink-contract/1", i)?;
            let cp = contract.get("payload").unwrap_or(contract);
            if object_id(cp) != *cid {
                return Err("CONTRACT_ID_MISMATCH".into());
            }
            if cp["network"] != c["network"] || cp["genesis"] != c["genesis"] {
                return bad();
            }
            window(i, cp)?;
            if cp["config_sha256"].is_string()
                && cp["config_sha256"] != cfg["runtime_config_sha256"]
            {
                return Err("CONTRACT_CONFIG_MISMATCH".into());
            }
            if cp.get("framework_id").is_some() {
                let f = i
                    .get("framework_contract_env")
                    .or_else(|| i["bundle"].get("framework_contract"))
                    .ok_or("CONTRACT_NOT_PRESENTED")?;
                window(i, f.get("payload").unwrap_or(f))?
            }
            if cp.get("framework_id").is_some() {
                return incomplete("session framework admission");
            }
            if open {
                let mut ctx = i.clone();
                ctx["contract"] = cp.clone();
                ctx["assents"] = i["bundle"]["contract_assents"].clone();
                origin::run("contract_assents", &ctx)?;
            }
            seal(
                i,
                j,
                &cp["seal"],
                lp["min_depth"].as_u64().unwrap_or(1),
                false,
            )?;
            let disclosed = i
                .get("disclosed_clauses")
                .unwrap_or(&i["bundle"]["disclosed_clauses"]);
            for idx in arr(&cp["machine_clause_indices"]) {
                let n = number(idx)?;
                let item = &disclosed[n.to_string()];
                if !item.is_object() {
                    return Err("CONTRACT_TERMS_MISMATCH".into());
                }
                let mut bytes =
                    hex::decode(need(&item["salt_hex"])?).map_err(|_| "CONTRACT_TERMS_MISMATCH")?;
                if bytes.len() != 32 {
                    return Err("CONTRACT_TERMS_MISMATCH".into());
                }
                bytes.extend(crate::primitives::jcs(&item["clause"]));
                if hex::encode(crate::primitives::tagged("seallink-clause/1", &bytes))
                    != cp["clause_commitments"][n as usize]
                {
                    return Err("CONTRACT_TERMS_MISMATCH".into());
                }
                for cap in arr(&lp["capabilities"]) {
                    if !arr(&item["clause"]["machine_terms"]["capabilities"])
                        .iter()
                        .any(|parent| crate::services::cap_narrows(cap, parent))
                    {
                        return Err("CONTRACT_TERMS_MISMATCH".into());
                    }
                }
            }
        }
    }
    let mut row_ctx = i.clone();
    if path.len() == 2 {
        row_ctx["invocation"]["payload"]["proof_path"] = proof.clone();
        row_ctx["invocation"]["payload"]["action"] = i["action"].clone();
        if !arr(proof).is_empty() {
            delegated::check(&row_ctx, root, leaf, j)?;
        } else {
            delegated::session_row(&row_ctx, root, leaf, j)?;
        }
    }
    if let Some(pr) = arr(proof).first() {
        admission::root_anchor(i, root, pr, j)?;
        if path.len() == 2 {
            admission::child_anchor(&row_ctx, root, leaf, &proof[1], j)?;
        }
    } else {
        let depth = rp["min_depth"]
            .as_u64()
            .unwrap_or(1)
            .max(i["operator_min_depth"].as_u64().unwrap_or(1));
        seal(i, j, &rp["revocation"]["seal"], depth, false)?;
        if path.len() == 2 {
            seal(
                i,
                j,
                &leaf["payload"]["revocation"]["seal"],
                depth.max(lp["min_depth"].as_u64().unwrap_or(1)),
                false,
            )?;
        }
    }
    Ok(recent)
}
pub(super) fn open(i: &Value, j: &mut Journal) -> Check<Option<String>> {
    let msg = &i["session_open"];
    let p = &msg["payload"];
    admission::ingress(msg, "seallink-session-open/1", i)?;
    let c = &i["chain"];
    if p["network"] != c["network"] || p["genesis"] != c["genesis"] {
        return Err("CHAIN_MISMATCH".into());
    }
    let mut obs = i.clone();
    obs["risk_class"] = 2.into();
    ledger::observation(&obs)?;
    j.check(false)?;
    if j.boundary
        .is_some_and(|(_, _, t)| p["iat"].as_u64().is_some_and(|iat| iat < t))
    {
        return Err("INVOKE_REPLAY".into());
    }
    let at = now(i)?;
    let exp = number(&p["exp"])?;
    let proof = &p["proof_path"];
    let grants = &i["bundle"]["grants"];
    let list: Vec<_> = if let Some(m) = grants.as_object() {
        m.values().collect()
    } else {
        arr(grants).iter().collect()
    };
    for g in &list {
        admission::ingress(g, "seallink-grant/1", i)?;
        if g["payload"]["genesis"] != c["genesis"] || g["payload"]["network"] != c["network"] {
            return Err("CHAIN_MISMATCH".into());
        }
    }
    let mut path = Vec::new();
    for item in arr(proof) {
        let env = list
            .iter()
            .find(|env| object_id(&env["payload"]) == item["grant_id"])
            .ok_or("SESSION_INVALID")?;
        admission::ingress(env, "seallink-grant/1", i)?;
        path.push(*env)
    }
    let leaf = path.last().ok_or("SESSION_INVALID")?;
    let gid = object_id(&leaf["payload"]);
    let nonce = need(&p["nonce"])?;
    if j.nonce(&gid, nonce).is_some() {
        return Err("INVOKE_REPLAY".into());
    }
    if number(&p["iat"])? > at || at >= exp || p["op"] != "close" && exp > at.saturating_add(3600) {
        return bad();
    }
    if p["executor"]["name"] != i["executor_cfg"]["name"]
        || p["executor"]["key"] != i["executor_cfg"]["key"]
    {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    let req = object_id(p);
    let op = need(&p["op"])?;
    let sid = if op == "open" {
        req.clone().into()
    } else {
        p["session_id"].clone()
    };
    let existing = get_state(j, &sid).cloned();
    let issuer = &path[0]["payload"]["issuer"];
    let rec = &leaf["payload"]["recipient"];
    let issuer_close =
        op == "close" && msg["signatures"]["policy"] == issuer["role_policy"] && issuer.is_object();
    if issuer_close {
        if path[0].get("guardian_approvals").is_some()
            || path[0]["payload"].get("guardian_context").is_some()
        {
            return Err("WIRE_SIGNATURE".into());
        }
        identity::resolve_pin(i, &issuer["name"], issuer, &Value::Null, false)?;
        origin::issuer(i, msg, issuer, "grant", number(&c["tip_height"])?, false)?;
    } else if rec["mode"] == "name" {
        let pr = &i["bundle"]["recipient_auth_proof"];
        let mut ctx = i.clone();
        ctx["owner_name"] = rec["name"].clone();
        ctx["entry_proof"] = pr.clone();
        ctx["set_kind"] = "auth".into();
        ctx["expected_owner_policy"] = rec["owner_policy"].clone();
        ctx["expected_registration"] = rec["registration"].clone();
        ctx["owner_manifest"] = i["bundle"]["recipient_manifest"].clone();
        crate::identity::run("set_entry", &ctx)?;
        let mut r = pr["entry"].clone();
        r["mode"] = "key".into();
        admission::step_recipient(msg, &r, i)?;
    } else {
        admission::step_recipient(msg, rec, i)?
    }
    if op != "open" {
        let old = existing.as_ref().ok_or("SESSION_INVALID")?;
        if old["grant_id"] != gid
            || old["slot_binding"] != p["slot_binding"]
            || old["closed"] == true
            || old["state"] == "closed"
        {
            return bad();
        }
        if op == "extend"
            && old["expires_at"]
                .as_u64()
                .or_else(|| old["exp"].as_u64())
                .is_none_or(|e| at >= e)
        {
            return bad();
        }
    }
    let mut body = json!({"session_id":sid,"grant_id":gid,"slot_binding":p["slot_binding"],"op":op,"request_id":req,"nonce":nonce,"expires_at":exp,"recorded_at":at});
    let mut token = None;
    if op != "close" {
        if op == "extend" {
            if let Some(old) = existing.as_ref() {
                if let Some(s) = old.get("opener_auth_seal") {
                    seal(i, j, s, 1, true)?;
                }
                if let Some(s) = old.get("member_entry_seal") {
                    seal(i, j, s, 1, true)?;
                    body["member_entry_seal"] = s.clone();
                }
            }
        }
        let h = backing(i, j, &path, proof, &p["quotas"], true)?;
        if path.iter().any(|g| {
            g["payload"]["not_after_unix"]
                .as_u64()
                .is_some_and(|n| exp > n)
        }) {
            return bad();
        }
        for q in arr(&p["quotas"]) {
            let n = maxq(q)?;
            let ceilings = arr(&leaf["payload"]["capabilities"])
                .iter()
                .flat_map(|c| arr(&c["quotas"]))
                .filter(|v| quota_key(v) == quota_key(q))
                .map(maxq)
                .collect::<Check<Vec<_>>>()?;
            if ceilings.is_empty() || ceilings.iter().all(|&max| n > max) {
                return bad();
            }
            if op == "extend"
                && existing.as_ref().is_none_or(|s| {
                    !arr(&s["quotas"])
                        .iter()
                        .any(|v| quota_key(v) == quota_key(q) && maxq(v).is_ok_and(|m| n <= m))
                })
            {
                return bad();
            }
        }
        if op == "extend"
            && existing.as_ref().is_some_and(|s| {
                arr(&s["quotas"]).iter().any(|v| {
                    !arr(&p["quotas"])
                        .iter()
                        .any(|q| quota_key(q) == quota_key(v))
                })
            })
        {
            return bad();
        }
        body["quotas"] = p["quotas"].clone();
        body["proof_path"] = proof.clone();
        body["root_recent_height"] = h.into();
        if let Some(seal) = existing
            .as_ref()
            .and_then(|s| s.get("opener_auth_seal"))
            .or_else(|| {
                (rec["mode"] == "name")
                    .then(|| &i["bundle"]["recipient_auth_proof"]["entry"]["seal"])
            })
        {
            body["opener_auth_seal"] = seal.clone()
        }
        if op == "open" || i.get("bearer_token").is_some() {
            let t = if let Some(given) = i["bearer_token"].as_str() {
                given.to_owned()
            } else {
                use k256::elliptic_curve::rand_core::{OsRng, RngCore};
                let mut bytes = [0u8; 32];
                OsRng
                    .try_fill_bytes(&mut bytes)
                    .map_err(|_| "SESSION_INVALID")?;
                hex::encode(bytes)
            };
            if !valid_token(&t) {
                return bad();
            }
            let hash = hex::encode(sha(t.as_bytes()));
            if j.seen_tokens.contains(&hash) || j.sessions.contains_key(&hash) {
                return bad();
            }
            body["token_sha256"] = hash.into();
            token = Some(t);
        }
    }
    j.append("session-state", &body)?;
    Ok(token)
}
fn valid_token(t: &str) -> bool {
    t.len() == 64
        && t.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn meter(i: &Value, j: &mut Journal, state: &Value, path: &[&Value], cap: &Value) -> Check {
    let lp = &path.last().ok_or("SESSION_INVALID")?["payload"];
    let parent = &path[0]["payload"];
    let row = if path.len() == 2 {
        Some(delegated::row(path[0], path[1])?)
    } else {
        None
    };
    let gid = &state["grant_id"];
    let sid = &state["session_id"];
    let at = now(i)?;
    let tip = number(&i["chain"]["tip_height"])?;
    let mut lines = Vec::new();
    for q in arr(&cap["quotas"]) {
        let key = quota_key(q);
        let hash = object_id(&key);
        let window = need(&q["window"])?;
        let amount = match need(&q["kind"])? {
            "seallink/count" => 1,
            "seallink/bytes" => ["size_bytes", "max_output_bytes", "max_bytes"]
                .into_iter()
                .find_map(|k| {
                    i["arguments"][k]
                        .as_u64()
                        .or_else(|| i["arguments"][k].as_str()?.parse().ok())
                })
                .ok_or("QUOTA_EXCEEDED")?,
            _ => return incomplete("session profile-specific quota metering"),
        };
        let mirror = arr(&state["quotas"]).iter().find(|v| quota_key(v) == key);
        let mut accounts = Vec::new();
        if let Some(m) = mirror {
            accounts.push((
                "session",
                maxq(m)?,
                format!("session:{}", need(sid)?),
                gid.clone(),
                lp,
            ));
        }
        let pool = arr(&lp["delegate"]["pools"])
            .iter()
            .find(|v| quota_key(v) == key)
            .map(maxq)
            .transpose()?
            .unwrap_or(0);
        accounts.push((
            "own",
            maxq(q)?.checked_sub(pool).ok_or("GRANT_CHILD_WIDER")?,
            format!("own:{}", need(gid)?),
            gid.clone(),
            lp,
        ));
        if let Some(r) = &row {
            let max = arr(&r.template["capabilities"])
                .iter()
                .filter(|v| crate::services::cap_narrows(cap, v))
                .flat_map(|c| arr(&c["quotas"]))
                .find(|q| quota_key(q) == key)
                .ok_or("QUOTA_EXCEEDED")?;
            let id = &lp["parent"]["grant_id"];
            let ordinal = number(&lp["parent"]["ordinal"])?;
            accounts.push((
                "row",
                maxq(max)?,
                format!("row:{}:{ordinal}", need(id)?),
                id.clone(),
                parent,
            ));
        }
        for (account, limit, scope, grant, anchor) in accounts {
            let bucket = if window == "term" {
                "term".into()
            } else {
                let (k, n) = window.split_once(':').ok_or("WIRE_MEMBER")?;
                let n = n
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("WIRE_MEMBER")?;
                if k == "seconds" {
                    if j.watermarks
                        .get(&(scope.clone(), hash.clone()))
                        .is_some_and(|t| at < *t)
                    {
                        return Err("QUOTA_CLOCK_REGRESSION".into());
                    }
                    format!("sec:{}", at / n * n)
                } else if k == "blocks" {
                    let h = number(&anchor["not_before_height"])?;
                    format!("blk:{}", h + (tip - h) / n * n)
                } else {
                    return Err("WIRE_MEMBER".into());
                }
            };
            let used = j
                .balances
                .get(&(scope, hash.clone(), bucket.clone()))
                .copied()
                .unwrap_or(0);
            if used.checked_add(amount).is_none_or(|new| new > limit) {
                return Err("QUOTA_EXCEEDED".into());
            }
            let mut line = json!({"account":account,"grant_id":grant,"quota_kind":q["kind"],"resource":q["resource"],"unit":q["unit"],"window":window,"bucket_id":bucket,"amount":amount.to_string()});
            if account == "row" {
                line["row_ordinal"] = lp["parent"]["ordinal"].clone();
            }
            lines.push(line);
        }
    }
    j.append("session-use",&json!({"session_id":sid,"grant_id":gid,"action":i["action"],"recorded_at":at,"debits":lines}))
}
pub(super) fn bearer(i: &Value, j: &mut Journal) -> Outcome {
    let a = if i["action"].is_string() {
        Some(profile(&i["action"], &i["executor_cfg"])?)
    } else {
        None
    };
    let mut obs = i.clone();
    if let Some(a) = a {
        obs["risk_class"] = a["risk_class"].clone()
    }
    ledger::observation(&obs)?;
    j.check(false)?;
    let t = i["token"].as_str().ok_or("SESSION_INVALID")?;
    if !valid_token(t)
        || !i["executor_cfg"].is_object()
        || a.is_none()
        || !i["target"].is_string()
        || !i["arguments"].is_object()
    {
        return bad();
    }
    let a = a.unwrap();
    if !arr(&i["executor_cfg"]["actions"]).contains(&i["action"]) {
        return Err("INVOKE_ACTION_DENIED".into());
    }
    let h = hex::encode(sha(t.as_bytes()));
    let state = j
        .sessions
        .iter()
        .find(|(key, s)| {
            let wanted = s["token_sha256"].as_str().unwrap_or(key);
            bool::from(wanted.as_bytes().ct_eq(h.as_bytes()))
        })
        .map(|(_, v)| v.clone())
        .ok_or("SESSION_INVALID")?;
    if state["closed"] == true
        || state["state"] == "closed"
        || state["slot_binding"] != i["slot_binding"]
        || state["expires_at"]
            .as_u64()
            .or_else(|| state["exp"].as_u64())
            .is_none_or(|exp| now(i).is_ok_and(|at| at >= exp))
    {
        return bad();
    }
    if let Some(u) = state.get("opener_auth_seal") {
        seal(i, j, u, 1, true)?;
    }
    if let Some(u) = state.get("member_entry_seal") {
        seal(i, j, u, 1, true)?;
    }
    let env = &i["grant_env"];
    if !env.is_object() {
        return bad();
    }
    let lp = &env["payload"];
    if object_id(lp) != state["grant_id"] {
        return bad();
    }
    let mut path = Vec::new();
    if lp.get("parent").is_some() {
        let parent = i.get("parent_grant_env").ok_or("SESSION_INVALID")?;
        if object_id(&parent["payload"]) != lp["parent"]["grant_id"] {
            return bad();
        }
        path.push(parent);
    }
    path.push(env);
    let root_recent = &path[0]["payload"]["recent_block"];
    if state.get("root_recent_height").is_some()
        && root_recent
            .as_str()
            .and_then(|s| i["chain"]["blocks"].get(s))
            != state.get("root_recent_height")
    {
        return bad();
    }
    let mut ctx = i.clone();
    ctx["risk_class"] = a["risk_class"].clone();
    let live = (|| {
        for g in &path {
            admission::ingress(g, "seallink-grant/1", i)?;
            if g["payload"]["genesis"] != i["chain"]["genesis"]
                || g["payload"]["network"] != i["chain"]["network"]
            {
                return bad();
            }
        }
        backing(
            &ctx,
            j,
            &path,
            &state["proof_path"],
            &state["quotas"],
            false,
        )
    })();
    live.map_err(|e| match e.as_str() {
        "WARD_AUTONOMOUS_FORBIDDEN"
        | "SUBJECT_ENDED"
        | "GRANT_TEXT_FORBIDDEN"
        | "GRANT_EXECUTOR_MISMATCH"
        | "SERVICE_PROVIDER_UNBOUND"
        | "GRANT_TARGET_UNAUTHORIZED"
        | "CONTRACT_CONFIG_MISMATCH"
        | "WIRE_MEMBER"
        | "INVOKE_ACTION_DENIED"
        | "INVOKE_CONSTRAINT_FAILED"
        | "QUOTA_CLOCK_REGRESSION"
        | "QUOTA_EXCEEDED"
        | "GRANT_CHILD_WIDER"
        | "NAME_NOT_FOUND"
        | "MANIFEST_UNAVAILABLE" => e,
        _ if e.starts_with("UNIMPLEMENTED:") || e.starts_with("JOURNAL_") => e,
        _ => "SESSION_INVALID".into(),
    })?;
    let i = &ctx;
    wire::schema(need(&a["args_schema"])?, &i["arguments"])?;
    let mut matched = None;
    for cap in arr(&lp["capabilities"])
        .iter()
        .filter(|c| c["action"] == i["action"] && c["target"] == i["target"])
    {
        if cap["where"]
            .as_object()
            .into_iter()
            .flatten()
            .all(|(k, p)| {
                let args = &i["arguments"];
                let meta = &i["actual_message_meta"];
                if i["action"] == "mail/read"
                    && matches!(k.as_str(), "folder" | "sender_domain" | "max_bytes")
                {
                    let val = &meta[if k == "max_bytes" { "size_bytes" } else { k }];
                    constraints::matches(p, val)
                        && args.get(k).is_none_or(|v| constraints::matches(p, v))
                } else {
                    constraints::matches(p, &args[k])
                }
            })
        {
            matched = Some(cap);
            break;
        }
    }
    let (raw, digest) = match i["action"].as_str() {
        Some("mail/send") => ("raw_body_hex", "body_sha256"),
        Some("agent/brief") => ("raw_brief_hex", "brief_sha256"),
        Some("agent/tool") => ("raw_input_hex", "input_sha256"),
        Some("agent/guardian-message") => ("raw_message_hex", "message_sha256"),
        _ => ("", ""),
    };
    if !raw.is_empty() {
        let bytes = i
            .get(raw)
            .or_else(|| i.get("raw_payload_hex"))
            .and_then(Value::as_str)
            .and_then(|v| hex::decode(v).ok())
            .or_else(|| {
                i["raw_payload_bytes"]
                    .as_str()
                    .map(|s| s.as_bytes().to_vec())
            })
            .ok_or("INVOKE_CONSTRAINT_FAILED")?;
        if i["arguments"][digest] != hex::encode(sha(&bytes))
            || (raw == "raw_body_hex" && i["arguments"]["size_bytes"] != bytes.len().to_string())
            || (raw == "raw_input_hex"
                && i["executed_resource_path"] != i["arguments"]["resource_path"])
        {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        }
    }
    let cap = matched.ok_or("INVOKE_CONSTRAINT_FAILED")?;
    let target = need(&cap["target"])?;
    if let Some(m) = target.strip_prefix("mailbox:") {
        let (owner, label) = m.rsplit_once(':').ok_or("GRANT_TARGET_UNAUTHORIZED")?;
        let issuer = &path[0]["payload"]["issuer"];
        if owner != issuer["name"] {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let cfg = &i["executor_cfg"];
        let binding = cfg["mailbox_bindings"].get(target).unwrap_or(&cfg["pin"]);
        if ["name", "registration", "owner_policy"]
            .iter()
            .any(|k| issuer[*k] != binding[*k])
        {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let m = identity::resolve_pin(i, &issuer["name"], issuer, &Value::Null, true)?
            .manifest
            .ok_or("MANIFEST_UNAVAILABLE")?;
        if !arr(&m["providers"]).iter().any(|p| {
            p["service_type"] == "mail" && p["label"] == label && p["provider"] == cfg["pin"]
        }) {
            return Err("SERVICE_PROVIDER_UNBOUND".into());
        }
    } else {
        if let Some(station) = target.strip_prefix("station:") {
            let (host, _) = station
                .rsplit_once(':')
                .ok_or("GRANT_TARGET_UNAUTHORIZED")?;
            let cfg = &i["executor_cfg"];
            let issuer = &path[0]["payload"]["issuer"];
            let matches = |pin: &Value| {
                ["name", "registration", "owner_policy"]
                    .iter()
                    .all(|k| pin[*k] == issuer[*k])
            };
            let entitled = if cfg.get("station_slot_bindings").is_some() {
                arr(&cfg["station_slot_bindings"][target])
                    .iter()
                    .any(matches)
            } else {
                matches(&cfg["pin"])
            };
            if host != cfg["name"] || !entitled {
                return Err("GRANT_TARGET_UNAUTHORIZED".into());
            }
        } else {
            return incomplete("ward session target verification");
        }
    }
    meter(i, j, &state, &path, cap)?;
    Ok("ADMIT")
}
pub(super) fn run(runner: &str, i: &Value) -> Outcome {
    if !arr(&i["enabled_modules"])
        .iter()
        .any(|m| m == "bearer-sessions")
    {
        if runner == "bearer_session" {
            return Err("ACTION_UNSUPPORTED".into());
        }
    }
    let fresh = json!({"journal_id":hex::encode(sha(b"sl-j"))});
    let mut journal = Journal::from_seed(
        i.get("journal").unwrap_or(if runner == "bearer_session" {
            &Value::Null
        } else {
            &fresh
        }),
        i,
    )?;
    if runner == "bearer_session" {
        return bearer(i, &mut journal);
    }
    let mut token = None;
    for step in arr(&i["steps"]) {
        let mut q = i.clone();
        q.as_object_mut().ok_or("WIRE_MEMBER")?.remove("steps");
        for (k, v) in step.as_object().ok_or("WIRE_MEMBER")? {
            q[k] = v.clone()
        }
        if let Some(m) = q["bundle"].get("manifests") {
            q["manifests"] = m.clone()
        }
        let pos = journal.pos;
        let mut minted = None;
        let outcome = match need(&q["kind"])? {
            "session_open" => open(&q, &mut journal).map(|t| {
                minted = t;
                "ADMIT"
            }),
            "bearer_session" => {
                if q["token"] == "__FROM_OPEN__" {
                    q["token"] = token.clone().unwrap_or(Value::Null)
                }
                if !arr(&q["enabled_modules"])
                    .iter()
                    .any(|m| m == "bearer-sessions")
                {
                    Err("ACTION_UNSUPPORTED".into())
                } else {
                    bearer(&q, &mut journal)
                }
            }
            "replay_restart" => {
                journal = operations::reopen(&journal, &q)?;
                continue;
            }
            _ => return incomplete("unrecognized session lifecycle operation"),
        };
        if outcome
            .as_ref()
            .is_err_and(|e| e.starts_with("UNIMPLEMENTED:"))
        {
            return outcome;
        }
        if outcome.as_ref().copied().unwrap_or("REFUSE")
            != step["want_verdict"].as_str().unwrap_or("ADMIT")
            || outcome.as_ref().err().map(String::as_str) != step["want_refusal"].as_str()
        {
            return Err(step_diagnostic(
                crate::observed(outcome.clone()),
                format!("session step '{}': actual {:?}", step["label"], outcome),
            ));
        }
        if step["expect_zero_writes"] == true && pos != journal.pos {
            return Err(step_diagnostic(
                crate::observed(outcome.clone()),
                "session writes".into(),
            ));
        }
        if step["expect_bearer_token"] == true && minted.is_none() {
            return Err(step_diagnostic(
                crate::observed(outcome.clone()),
                "bearer token".into(),
            ));
        }
        if let Some(t) = minted {
            token = Some(t.into())
        }
        if let Some(n) = step["expect_debit_count"].as_u64() {
            if journal
                .entries
                .last()
                .and_then(|v| v["body"]["debits"].as_array())
                .map(Vec::len)
                != Some(n as usize)
            {
                return Err("HARNESS_ASSERTION: session debit count".into());
            }
        }
        for c in arr(&step["check_balances"]) {
            let k = (
                need(&c["scope"])?.into(),
                object_id(&c["qkey"]),
                need(&c["bucket_id"])?.into(),
            );
            if journal.balances.get(&k).copied().unwrap_or(0) != number(&c["expected"])? {
                return Err("HARNESS_ASSERTION: session balance".into());
            }
        }
    }
    Ok("ADMIT")
}
