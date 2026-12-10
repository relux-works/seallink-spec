use super::*;
use crate::primitives::{object_id, sha};
use crate::{identity, ledger, origin, wire};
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
fn quota_window_narrows(child: &Value, parent: &Value) -> bool {
    if ["kind", "resource", "unit"]
        .iter()
        .any(|k| child[*k] != parent[*k])
    {
        return false;
    }
    if child["window"] == parent["window"] || parent["window"] == "term" {
        return true;
    }
    let parse = |window: &Value| {
        let (kind, n) = window.as_str()?.split_once(':')?;
        Some((kind == "seconds", n.parse::<u64>().ok()?))
    };
    parse(&child["window"])
        .zip(parse(&parent["window"]))
        .is_some_and(|((k, n), (pk, pn))| k == pk && n <= pn)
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
fn get_state<'a>(j: &'a Journal, sid: &Value) -> Option<&'a Value> {
    j.sessions
        .get(sid.as_str()?)
        .or_else(|| j.sessions.values().find(|v| v["session_id"] == *sid))
}
fn is_closed(j: &Journal, v: &Value, legacy: &str) -> bool {
    j.closures.contains_key(legacy) || j.closures.contains_key(&object_id(v))
}
fn seal(i: &Value, j: &mut Journal, u: &Value, depth: u64, opener: bool) -> Check {
    let point = json!({"txid":need(&u["txid"])?,"vout":number(&u["vout"])?});
    let subject = json!({"subject_kind":"seal","outpoint":point});
    let spent = j.seal_closed(u);
    let status = if spent {
        Err("SEAL_SPENT".into())
    } else {
        let mut q = i.clone();
        q["seal"] = u.clone();
        q["required_depth"] = depth.into();
        ledger::run("seal", &q)
    };
    match status {
        Err(e) if e == "SEAL_SPENT" => {
            if !spent {
                j.record_closure(&json!({"cause":"SEAL_SPENT","subject":subject,"observed_height":i["chain"]["tip_height"],"observed_at":now(i)?}))?;
            }
            if opener {
                bad()
            } else {
                Err(e)
            }
        }
        other => other.map(|_| ()),
    }
}
pub(super) fn executor(i: &Value, grant: &Value) -> Check {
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
        if cfg["pin"] != *pin
            || pin["name"] != cfg["name"]
            || manifest["service"]["receipt_key"] != cfg["key"]
        {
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
) -> Check<(u64, Option<Value>)> {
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
        if p["revocation"]["kind"] == "revocable" && j.seal_closed(&p["revocation"]["seal"]) {
            return Err("SEAL_SPENT".into());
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
        admission::ward_approval_in_journal(i, root, Some(j))?;
    } else {
        let rs = identity::resolve_pin(i, &issuer["name"], issuer, &Value::Null, false)?;
        if rs.origin_capacity == Some("ward") {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
        }
        admission::live_grant_role(i, root, recent, j)?;
    }
    if path.len() == 2 {
        delegated::authenticate(root, leaf)?;
    }
    executor(i, lp)?;
    for cap in arr(&lp["capabilities"]) {
        let a = profile(&cap["action"], cfg)?;
        if !arr(&cfg["actions"]).contains(&cap["action"]) {
            return Err("INVOKE_ACTION_DENIED".into());
        }
        if a["allows_bearer_session"] != true
            || arr(&wire::ACTIONS["actions"]).iter().any(|registered| {
                registered["action"] == cap["action"]
                    && registered["allows_bearer_session"] == false
            })
        {
            return bad();
        }
        if a["mechanical"] == true
            && path
                .iter()
                .any(|g| g["payload"].get("terms_text").is_some())
        {
            return Err("GRANT_TEXT_FORBIDDEN".into());
        }
        if (a["requires_contract"] == true || cap["action"] == "agent/session")
            && rp.get("contract_id").is_none()
        {
            return Err("GRANT_CONTRACT_REQUIRED".into());
        }
        if cap["action"] == "agent/session" && cfg["runtime_config_sha256"].is_null() {
            return Err("CONTRACT_CONFIG_MISMATCH".into());
        }
        if open {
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
    if rp.get("delegate").is_some() {
        ledger::delegation::allocations(rp)?;
    }
    if rp.get("contract_id").is_some() {
        let mut context = i.clone();
        context["invocation"]["payload"]["proof_path"] = proof.clone();
        for (input, key) in [
            ("contract_env", "contract"),
            ("framework_contract_env", "framework_contract"),
            ("disclosed_clauses", "disclosed_clauses"),
            ("framework_disclosed_clauses", "framework_disclosed_clauses"),
        ] {
            if let Some(value) = i.get(input) {
                context["bundle"][key] = value.clone();
            }
        }
        let contract = context["bundle"]
            .get("contract")
            .ok_or("CONTRACT_NOT_PRESENTED")?;
        let framework = if contract.get("framework_id").is_some() {
            Some(
                context["bundle"]
                    .get("framework_contract")
                    .ok_or("CONTRACT_NOT_PRESENTED")?,
            )
        } else {
            None
        };
        for document in std::iter::once(contract).chain(framework) {
            admission::ingress(document, "seallink-contract/1", i)?;
            if document["network"] != c["network"] || document["genesis"] != c["genesis"] {
                return bad();
            }
            window(i, document)?;
            if open
                && document["window"]["not_after_unix"]
                    .as_u64()
                    .zip(i["session_open"]["payload"]["exp"].as_u64())
                    .is_some_and(|(end, exp)| exp > end)
            {
                return bad();
            }
        }
        if framework.is_some_and(|f| f["config_sha256"] != contract["config_sha256"]) {
            return Err("CONTRACT_CONFIG_MISMATCH".into());
        }
        super::contracts::check_backing(&context, j, rp, open)?;
    }
    let mut row_ctx = i.clone();
    let member_seal = if path.len() == 2 {
        row_ctx["invocation"]["payload"]["proof_path"] = proof.clone();
        row_ctx["invocation"]["payload"]["action"] = i["action"].clone();
        delegated::session_row(&row_ctx, root, leaf, j, !arr(proof).is_empty(), !open)?
    } else {
        None
    };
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
    Ok((recent, member_seal))
}
pub(super) fn open(i: &Value, live: &mut Journal) -> Check<Option<String>> {
    let mut view = live.plan();
    let mut authenticated = false;
    let result = evaluate_open(i, &mut view, &mut authenticated);
    if result.is_ok()
        || authenticated
            && view.entries[live.entries.len()..]
                .iter()
                .all(|e| e["kind"] == "closure")
    {
        live.commit_plan(&view)?;
    }
    result
}
fn evaluate_open(i: &Value, j: &mut Journal, authenticated: &mut bool) -> Check<Option<String>> {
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
    let i = &obs;
    j.check(false)?;
    if p["op"] != "close"
        && i.get("bearer_token")
            .is_some_and(|t| t.as_str().is_none_or(|t| !valid_token(t)))
    {
        return bad();
    }
    if j.boundary
        .is_some_and(|(_, _, t)| p["iat"].as_u64().is_some_and(|iat| iat < t))
    {
        return Err("INVOKE_REPLAY".into());
    }
    let at = now(i)?;
    let exp = number(&p["exp"])?;
    if number(&p["iat"])? > at || at >= exp || p["op"] != "close" && exp > at.saturating_add(3600) {
        return bad();
    }
    if !i["executor_cfg"].is_object() {
        return bad();
    }
    if p["executor"]["name"] != i["executor_cfg"]["name"]
        || p["executor"]["key"] != i["executor_cfg"]["key"]
    {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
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
    let mut pending_manifest = None;
    if issuer_close {
        if path[0].get("guardian_approvals").is_some()
            || path[0]["payload"].get("guardian_context").is_some()
        {
            return Err("WIRE_SIGNATURE".into());
        }
        identity::resolve_pin(i, &issuer["name"], issuer, &Value::Null, false)?;
        origin::issuer(i, msg, issuer, "grant", number(&c["tip_height"])?, false)?;
    } else if rec["mode"] == "name" {
        let mut ctx = i.clone();
        ctx["journal"] = j.domain_seed();
        let head = admission::named_recipient(msg, rec, &ctx, Some(j));
        if head.as_ref().is_err_and(|e| e == "SEAL_SPENT") {
            *authenticated =
                admission::authenticate_backing(i, path[0], leaf, path.len(), j).is_ok();
        }
        pending_manifest = head?;
    } else {
        admission::step_recipient(msg, rec, i)?
    }
    *authenticated = admission::authenticate_backing(i, path[0], leaf, path.len(), j).is_ok();
    if op == "open" && existing.is_some() {
        return bad();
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
        let (h, member_seal) = backing(i, j, &path, proof, &p["quotas"], true)?;
        if op == "open" {
            if let Some(seal) = member_seal {
                body["member_entry_seal"] = seal;
            }
        }
        if path.iter().any(|g| {
            g["payload"]["not_after_unix"]
                .as_u64()
                .is_some_and(|n| exp > n)
        }) {
            return bad();
        }
        for q in arr(&p["quotas"]) {
            let n = maxq(q)?;
            let mut bounded = false;
            for parent in arr(&leaf["payload"]["capabilities"])
                .iter()
                .flat_map(|c| arr(&c["quotas"]))
                .filter(|v| quota_window_narrows(q, v))
            {
                let allocated = arr(&leaf["payload"]["delegate"]["pools"])
                    .iter()
                    .find(|v| quota_key(v) == quota_key(parent))
                    .map(maxq)
                    .transpose()?
                    .unwrap_or(0);
                bounded |= maxq(parent)?.checked_sub(allocated).is_some_and(|m| n <= m);
            }
            if !bounded {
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
                (op == "open" && rec["mode"] == "name")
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
            if j.seen_tokens.contains(&hash)
                && existing
                    .as_ref()
                    .is_none_or(|s| op != "extend" || s["token_sha256"] != hash)
            {
                return bad();
            }
            body["token_sha256"] = hash.into();
            token = Some(t);
        }
    }
    // Bind the observed recipient head only after authentication, backing checks,
    // and token uniqueness. Publish both entries together.
    if let Some(head) = pending_manifest {
        let mut staged = j.clone();
        staged.append("manifest-head", &head)?;
        staged.append("session-state", &body)?;
        *j = staged;
    } else {
        j.append("session-state", &body)?;
    }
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
    let mut exceeds_ceiling = false;
    let cap_quotas = arr(&cap["quotas"]);
    let row_cap = row
        .as_ref()
        .map(|r| {
            arr(&r.template["capabilities"])
                .iter()
                .find(|candidate| crate::services::cap_narrows(cap, candidate))
                .ok_or("GRANT_CHILD_WIDER")
        })
        .transpose()?;
    if let Some(parent_cap) = row_cap {
        required(
            profile(&i["action"], &i["executor_cfg"])?,
            cap,
            &parent_cap["quotas"],
        )?;
    }
    let session_only = arr(&state["quotas"]).iter().filter(|q| {
        let key = quota_key(q);
        if cap_quotas.iter().any(|v| quota_key(v) == key) {
            return false;
        }
        let same_resource = |other: &Value| {
            ["kind", "resource", "unit"]
                .iter()
                .all(|k| other[k] == q[k])
        };
        let declares = |c: &Value| arr(&c["quotas"]).iter().any(same_resource);
        let grant_caps = arr(&lp["capabilities"]);
        if q["kind"] == "seallink/count"
            && grant_caps
                .iter()
                .any(|c| c["action"] != i["action"] && declares(c))
            && !grant_caps
                .iter()
                .any(|c| c["action"] == i["action"] && declares(c))
        {
            return false;
        }
        let scoped = q["resource"].as_str().is_some_and(|resource| {
            ["mailbox:", "station:", "ward:"]
                .iter()
                .any(|prefix| resource.starts_with(prefix))
        });
        cap_quotas.iter().any(same_resource)
            || q["resource"] == i["target"]
            || scoped
                && q["resource"]
                    .as_str()
                    .zip(i["target"].as_str())
                    .is_some_and(|(r, t)| t.strip_prefix(r).is_some_and(|s| s.starts_with(':')))
            || !scoped
                && q["kind"] == "seallink/count"
                && grant_caps
                    .iter()
                    .any(|c| c["action"] == i["action"] && declares(c))
            || (!scoped
                && matches!(
                    q["kind"].as_str(),
                    Some(
                        "seallink/cost"
                            | "seallink/tokens"
                            | "seallink/bytes"
                            | "seallink/duration"
                            | "seallink/coins"
                    )
                ))
    });
    for (q, session_only) in cap_quotas
        .iter()
        .map(|q| (q, false))
        .chain(session_only.map(|q| (q, true)))
    {
        let key = quota_key(q);
        let hash = object_id(&key);
        let window = need(&q["window"])?;
        let amount =
            admission::quota_amount(q, &i["action"], &i["arguments"], &i["actual_message_meta"])?;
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
        if !session_only {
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
            if let Some(max) = row_cap.and_then(|c| {
                arr(&c["quotas"])
                    .iter()
                    .find(|row_quota| quota_key(row_quota) == key)
            }) {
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
                    if j.watermarks.get(&hash).is_some_and(|t| at < *t) {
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
            exceeds_ceiling |= used.checked_add(amount).is_none_or(|n| n > limit);
            let mut line = json!({"account":account,"grant_id":grant,"quota_kind":q["kind"],"resource":q["resource"],"unit":q["unit"],"window":window,"bucket_id":bucket,"amount":amount.to_string()});
            if account == "row" {
                line["row_ordinal"] = lp["parent"]["ordinal"].clone();
            }
            if amount == 0 && i["action"] == "agent/session" && i["arguments"]["op"] == "halt" {
                let quotas = match account {
                    "session" => &state["quotas"],
                    "row" => &row_cap.unwrap()["quotas"],
                    _ => &cap["quotas"],
                };
                let mut starts = arr(quotas)
                    .iter()
                    .find(|s| {
                        s["kind"] == "seallink/count"
                            && s["unit"] == "starts"
                            && s["resource"] == q["resource"]
                            && s["window"] == q["window"]
                    })
                    .map(maxq)
                    .transpose()?
                    .unwrap_or(0);
                if account == "own" {
                    let pool = arr(&lp["delegate"]["pools"])
                        .iter()
                        .find(|s| {
                            s["kind"] == "seallink/count"
                                && s["unit"] == "starts"
                                && s["resource"] == q["resource"]
                                && s["window"] == q["window"]
                        })
                        .map(maxq)
                        .transpose()?
                        .unwrap_or(0);
                    starts = starts.saturating_sub(pool);
                }
                exceeds_ceiling |= j.halt_count(&line) >= starts.max(1);
            }
            lines.push(line);
        }
    }
    if exceeds_ceiling {
        return Err("QUOTA_EXCEEDED".into());
    }
    if lines.is_empty() {
        return Ok(());
    }
    let mut body = json!({"session_id":sid,"grant_id":gid,"action":i["action"],"recorded_at":at,"debits":lines});
    if i["action"] == "agent/session" && i["arguments"]["op"] == "halt" {
        body["op"] = json!("halt");
    }
    j.append("session-use", &body)
}
pub(super) fn bearer(i: &Value, live: &mut Journal) -> Outcome {
    let mut view = live.plan();
    let mut authenticated = false;
    let result = evaluate_bearer(i, &mut view, &mut authenticated);
    if result.is_ok() || authenticated {
        live.commit_plan(&view)?;
    }
    result
}

fn bearer_path<'a>(i: &'a Value, state: &Value) -> Check<Vec<&'a Value>> {
    let env = i.get("grant_env").ok_or("SESSION_INVALID")?;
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
    let recent = &path[0]["payload"]["recent_block"];
    if state.get("root_recent_height").is_some()
        && recent.as_str().and_then(|s| i["chain"]["blocks"].get(s))
            != state.get("root_recent_height")
    {
        return bad();
    }
    Ok(path)
}

fn evaluate_bearer(i: &Value, j: &mut Journal, authenticated: &mut bool) -> Outcome {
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
    let path = bearer_path(i, &state);
    if let Ok(path) = &path {
        *authenticated =
            admission::authenticate_backing(&obs, path[0], path.last().unwrap(), path.len(), j)
                .is_ok();
    }
    if let Some(u) = state.get("opener_auth_seal") {
        seal(i, j, u, 1, true)?;
    }
    if let Some(u) = state.get("member_entry_seal") {
        seal(i, j, u, 1, true)?;
    }
    let path = path?;
    let lp = &path.last().unwrap()["payload"];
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
        | "GRANT_CONTRACT_REQUIRED"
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
        _ if e.starts_with("notary:") => e[7..].to_owned(),
        _ if e.starts_with("UNIMPLEMENTED:") || e.starts_with("JOURNAL_") => e,
        _ => "SESSION_INVALID".into(),
    })?;
    let i = &ctx;
    wire::schema(need(&a["args_schema"])?, &i["arguments"])?;
    let matched = admission::matched_capabilities(
        arr(&lp["capabilities"]),
        &i["action"],
        &i["target"],
        &i["arguments"],
        &i["actual_message_meta"],
    )?;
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
            .and_then(Value::as_str)
            .and_then(|v| hex::decode(v).ok())
            .ok_or("INVOKE_CONSTRAINT_FAILED")?;
        if i["arguments"][digest] != hex::encode(sha(&bytes))
            || (raw == "raw_body_hex" && i["arguments"]["size_bytes"] != bytes.len().to_string())
            || (raw == "raw_input_hex"
                && i["arguments"].get("resource_path").is_some()
                && i["executed_resource_path"] != i["arguments"]["resource_path"])
        {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        }
    }
    let target = need(&i["target"])?;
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
        if !(cfg["self_hosted"] == true
            && ["name", "registration", "owner_policy"]
                .iter()
                .all(|k| issuer[*k] == cfg["pin"][*k]))
        {
            let m = identity::resolve_pin(i, &issuer["name"], issuer, &Value::Null, true)?
                .manifest
                .ok_or("MANIFEST_UNAVAILABLE")?;
            if !arr(&m["providers"]).iter().any(|p| {
                p["service_type"] == "mail" && p["label"] == label && p["provider"] == cfg["pin"]
            }) {
                return Err("SERVICE_PROVIDER_UNBOUND".into());
            }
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
        } else if let Some(oid) = target.strip_prefix("ward:") {
            admission::ward_target(&i["executor_cfg"], oid, path[0], i)?;
        } else {
            admission::unscoped_target(a, &i["target"])?;
        }
    }
    admission::with_available_quota(&matched, |cap| {
        required(a, cap, &cap["quotas"])?;
        required(a, cap, &state["quotas"])?;
        meter(i, j, &state, &path, cap)
    })?;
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
    let mut journal = Journal::load(
        i.get("journal").unwrap_or(if runner == "bearer_session" {
            &Value::Null
        } else {
            &fresh
        }),
        i,
        false,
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
        if q["bearer_token"] == "__FROM_OPEN__" {
            q["bearer_token"] = token.clone().unwrap_or(Value::Null);
        }
        journal.observe_chain(&q["chain"]);
        let writes_before = super::APPENDS.get().0;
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
                Ok("ADMIT")
            }
            _ => return incomplete("unrecognized session lifecycle operation"),
        };
        let outcome = outcome.and_then(|v| journal.confirmed_records.clone().map(|_| v));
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
        if step["expect_zero_writes"] == true && super::APPENDS.get().0 != writes_before {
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
            let actual = journal
                .entries
                .last()
                .and_then(|v| v["body"]["debits"].as_array())
                .map(Vec::len);
            if actual != Some(n as usize) {
                return Err(step_diagnostic(
                    crate::observed(outcome.clone()),
                    format!("session debit count: observed {actual:?}, expected {n}"),
                ));
            }
        }
        for c in arr(&step["check_balances"]) {
            let k = (
                need(&c["scope"])?.into(),
                object_id(&c["qkey"]),
                need(&c["bucket_id"])?.into(),
            );
            let actual = journal.balances.get(&k).copied().unwrap_or(0);
            let expected = number(&c["expected"])?;
            if actual != expected {
                return Err(step_diagnostic(
                    crate::observed(outcome.clone()),
                    format!("session balance for {k:?}: observed {actual}, expected {expected}"),
                ));
            }
        }
    }
    Ok("ADMIT")
}

#[cfg(test)]
mod quota_tests {
    use super::*;

    #[test]
    fn additional_unassigned_quota_debits_only_the_session_and_blocks_overrun() {
        let target = "mailbox:id/alice:work";
        let cap = json!({"action":"mail/read","target":target,"quotas":[]});
        let grant = json!({"payload":{"capabilities":[cap],"not_before_height":1}});
        let quota = json!({"kind":"seallink/count","resource":target,"unit":"reads","window":"term","max":"1"});
        let state =
            json!({"session_id":"42".repeat(32),"grant_id":"33".repeat(32),"quotas":[quota]});
        let request = json!({"enabled_modules":["core","bearer-sessions"],"action":"mail/read","target":target,"arguments":{},"chain":{"now":10,"tip_height":5}});
        let mut journal =
            Journal::from_seed(&json!({"journal_id":"81".repeat(32)}), &request).unwrap();
        meter(&request, &mut journal, &state, &[&grant], &cap).unwrap();
        let lines = arr(&journal.entries[0]["body"]["debits"]);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["account"], "session");
        assert_eq!(
            meter(&request, &mut journal, &state, &[&grant], &cap),
            Err("QUOTA_EXCEEDED".into())
        );
        assert_eq!(journal.pos, 1);
    }
}
