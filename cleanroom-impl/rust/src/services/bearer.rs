//! Revocable bearer sessions and their executable multi-step runner (SPEC-06 §5).
use super::*;
const BAD: &str = "SESSION_INVALID";
const QUOTA: &str = "QUOTA_EXCEEDED";
fn action<'a>(cfg: &'a Value, a: &Value) -> R<&'a Value> {
    let registered = ACTIONS["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["action"] == *a);
    registered
        .or_else(|| cfg["action_profiles"].get(a.as_str()?))
        .ok_or(BAD.into())
}
fn getnum(q: &Value, k: &str) -> R<u128> {
    q[k].as_str()
        .and_then(|s| s.parse().ok())
        .ok_or(QUOTA.into())
}
fn same(a: &Value, b: &Value) -> bool {
    ["kind", "resource", "unit", "window"]
        .iter()
        .all(|k| a[k] == b[k])
}
fn quotas(v: &Value) -> impl Iterator<Item = &Value> {
    v["quotas"].as_array().into_iter().flatten()
}
fn bound(request: &Value, cap: &Value) -> bool {
    same(request, cap)
        && getnum(request, "max")
            .ok()
            .zip(getnum(cap, "max").ok())
            .is_some_and(|(x, y)| x <= y)
}
fn required(a: &Value, cap: &Value, rows: &[&Value]) -> R<()> {
    for req in a["required_quotas"].as_array().into_iter().flatten() {
        for row in rows {
            if !quotas(row).any(|q| {
                q["resource"] == cap["target"]
                    && q["kind"] == req["kind"]
                    && q["unit"] == req["unit"]
            }) {
                return Err(QUOTA.into());
            }
        }
    }
    Ok(())
}
fn now(c: &Value) -> R<u64> {
    c["rebracket_tip"]["now"]
        .as_u64()
        .or(c["now"].as_u64())
        .ok_or("CHAIN_CLOCK_ERROR".into())
}
fn known_token(t: &str) -> bool {
    t.len() == 64
        && t.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn token_hash(t: &str) -> String {
    wire::hex(&wire::sha(t.as_bytes()))
}
fn module_error(code: String) -> String {
    if code.starts_with("incomplete:")
        || code.starts_with("JOURNAL_")
        || code.starts_with("QUOTA_")
        || matches!(
            code.as_str(),
            "WIRE_MEMBER"
                | "CHAIN_TIP_STALE"
                | "CHAIN_OBSERVATION_VOID"
                | "CHAIN_UNHEALTHY"
                | "CHAIN_NODE_DISAGREEMENT"
                | "CHAIN_CLOCK_ERROR"
                | "CHAIN_MISMATCH"
                | "GRANT_EXECUTOR_MISMATCH"
                | "GRANT_TARGET_UNAUTHORIZED"
                | "SERVICE_PROVIDER_UNBOUND"
                | "CONTRACT_CONFIG_MISMATCH"
                | "INVOKE_CONSTRAINT_FAILED"
        )
    {
        code
    } else {
        BAD.into()
    }
}

struct Backing {
    issuer_origin: Option<String>,
    roots: Vec<Value>,
    row: Option<Value>,
}
impl Backing {
    fn root(&self) -> &Value {
        &self.roots[0]["payload"]
    }
    fn leaf(&self) -> &Value {
        &self.roots.last().unwrap()["payload"]
    }
}
fn backing(
    i: &Value,
    path: &Value,
    j: &mut Journal,
    w: &mut Witness,
    m: &[&str],
    exp: Option<u64>,
) -> R<Backing> {
    let ch = &i["chain"];
    let cfg = &i["executor_cfg"];
    let b = &i["bundle"];
    let steps = path
        .as_array()
        .filter(|a| (1..=2).contains(&a.len()))
        .ok_or(BAD)?;
    let candidates: Vec<&Value> = b["grants"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(b["grants"].as_object().into_iter().flat_map(|o| o.values()))
        .chain(i.get("grant_env"))
        .chain(i.get("parent_grant_env"))
        .collect();
    for env in &candidates {
        wire::validate(env, m)?;
        if env["payload"]["network"] != ch["network"] || env["payload"]["genesis"] != ch["genesis"]
        {
            return Err("CHAIN_MISMATCH".into());
        }
    }
    let mut roots = Vec::new();

    for step in steps {
        let gid = str_field(step, "grant_id", BAD)?;
        let env = candidates
            .iter()
            .find(|e| id(&e["payload"]) == gid)
            .copied()
            .ok_or(BAD)?;
        wire::validate(env, m)?;
        let g = &env["payload"];
        if g["type"] != "seallink-grant/1"
            || g["network"] != ch["network"]
            || g["genesis"] != ch["genesis"]
        {
            return Err("CHAIN_MISMATCH".into());
        }
        if j.is_closed(&json!({"subject_kind":"grant","subject_id":gid})) {
            return Err("GRANT_CLOSED".into());
        }
        if g["not_after_unix"]
            .as_u64()
            .is_some_and(|lim| now(ch).is_ok_and(|t| t >= lim))
        {
            return Err("GRANT_WINDOW_CLOSED".into());
        }
        if g["revocation"]["mode"] != "seal"
            || g["revocation"]["kind"] != "revocable"
            || exp.is_some_and(|e| g["not_after_unix"].as_u64().is_some_and(|limit| e > limit))
        {
            return Err(BAD.into());
        }
        let s = &g["revocation"]["seal"];
        if j.is_closed(
            &json!({"subject_kind":"seal","outpoint":{"txid":s["txid"],"vout":s["vout"]}}),
        ) {
            return Err(BAD.into());
        }
        roots.push(env.clone());
    }
    let root = &roots[0]["payload"];
    if root.get("parent").is_some() {
        return Err("GRANT_NOT_DELEGABLE".into());
    }
    let issuer = &root["issuer"];
    let n = str_field(issuer, "name", BAD)?;
    let head = pin(ch, issuer)?;
    let status = gate_origin(i, &head, issuer, false, m)?;
    let r = ch["blocks"]
        .get(str_field(root, "recent_block", BAD)?)
        .and_then(Value::as_u64)
        .ok_or(BAD)?;
    if i.get("session_root_recent_height")
        .is_some_and(|v| v.as_u64() != Some(r))
    {
        return Err(BAD.into());
    }
    let h = ch["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
    if let Some(ward) = status.as_ref().filter(|v| v.ward) {
        authorize_ward_grant(i, &roots[0], ward, m)?;
    } else {
        let sig = &roots[0]["signatures"]["policy"];
        if sig.is_null() {
            return Err("WIRE_SIGNATURE".into());
        }
        if j.role_closure(n, &issuer["registration"], "grant", &sha(sig), h, r)
            .is_some()
        {
            return Err(BAD.into());
        }
        let mut opts = i.clone();
        opts["name"] = json!(n);
        opts["expected_registration"] = issuer["registration"].clone();
        opts["expected_owner_policy"] = issuer["owner_policy"].clone();
        opts["check_role"] = json!("grant");
        opts["recent_block_height"] = json!(r);
        opts["presented_role_policy"] = sig.clone();
        name::run_name(&opts, m)?;
        if issuer.get("role_policy").is_some_and(|s| s != sig) {
            return Err("WIRE_SIGNATURE".into());
        }
        // A break survives reorganization. Find the first authenticated effective cutoff.
        let mut cuts: Vec<u64> = head["breaks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f["h_c"].as_u64())
            .filter(|cut| *cut <= h)
            .collect();
        cuts.sort_unstable();
        cuts.dedup();
        for cutoff in cuts {
            match name::check_break(&head, &ch["genesis"], "grant", sig, cutoff) {
                Err(code) if code == "CRED_ISSUER_CLOSED" => {
                    j.close(
                        w,
                        json!({"cause":code,"observed_at":now(ch)?,"subject":{
                    "subject_kind":"role","name":n,"registration":issuer["registration"],
                    "role":"grant","policy_sha256":sha(sig),"cutoff_height":cutoff}}),
                    )?;
                    return Err(code);
                }
                other => other?,
            }
        }
    }
    let mut row = None;
    for (idx, env) in roots.iter().enumerate() {
        let g = &env["payload"];
        let mut coin = None;
        if idx == 1 {
            let info = ledger::delegated_row(i, &roots[0], env, &steps[idx], m)?;
            row = Some(info.2);
            coin = Some((info.0, info.1));
        }
        ledger::grant_anchor(
            i,
            env,
            issuer,
            &steps[idx],
            coin.as_ref().map(|(tx, v)| (tx.as_str(), *v)),
        )?;
        contract::check(i, g, b, j, m, exp.is_some(), exp)?;
    }
    let g = &roots.last().unwrap()["payload"];
    if let Some(e) = g.get("executor") {
        if e["name"] != cfg["name"] || e["key"] != cfg["key"] {
            return Err("GRANT_EXECUTOR_MISMATCH".into());
        }
    } else {
        let er = &g["executor_ref"];
        let map = i
            .get("manifests")
            .or(b.get("manifests"))
            .unwrap_or(&Value::Null);
        let (manifest, _, _) = trace::manifest_body(ch, issuer, map)?;
        let providers = manifest["providers"]
            .as_array()
            .ok_or("SERVICE_PROVIDER_UNBOUND")?;
        if er["provider_of"] != n
            || !providers.iter().any(|p| {
                p["provider"] == cfg["pin"]
                    && er["label"] == p["label"]
                    && er["service_type"] == p["service_type"]
            })
        {
            return Err("SERVICE_PROVIDER_UNBOUND".into());
        }
    }
    Ok(Backing {
        roots,
        row,
        issuer_origin: status.map(|s| s.oid),
    })
}

fn signed(i: &Value, g: &Value, p: &Value, env: &Value, m: &[&str], j: &Journal) -> R<()> {
    let r = &g["recipient"];
    let sig = &env["signatures"]["policy"];
    let allowed = match r["mode"].as_str() {
        Some("key") => {
            sig["m"] == 1
                && sig["pks"] == json!([r["key"]])
                && sig.get("alg") == r.get("alg")
                && sig.get("rp_id") == r.get("rp_id")
        }
        Some("group") => sig == &r["policy"],
        Some("name") => {
            let proof = &i["bundle"]["recipient_auth_proof"];
            let mut s = i.clone();
            s["owner_name"] = r["name"].clone();
            s["expected_owner_policy"] = r["owner_policy"].clone();
            s["expected_registration"] = r["registration"].clone();
            s["owner_manifest"] = i["bundle"]["recipient_manifest"].clone();
            s["entry_proof"] = proof.clone();
            s["set_kind"] = json!("auth");
            if s["owner_manifest"].is_null() {
                return Err("MANIFEST_UNAVAILABLE".into());
            }
            if let Some(d) = crate::auth::run("set_entry", &s, m) {
                match d {
                    Decision::Verdict(v, None) if v == "ADMIT" => {}
                    Decision::Verdict(_, Some(c)) => return Err(c),
                    _ => return Err("incomplete: session authorization set".into()),
                }
            } else {
                return Err("incomplete: session authorization set".into());
            }
            let e = &proof["entry"];
            let seal = &e["seal"];
            if j.is_closed(&json!({"subject_kind":"seal","outpoint":{"txid":seal["txid"],"vout":seal["vout"]}})){return Err("SEAL_SPENT".into())}
            sig["m"] == 1
                && sig["pks"] == json!([e["key"]])
                && sig.get("alg") == e.get("alg")
                && sig.get("rp_id") == e.get("rp_id")
        }
        _ => false,
    };
    if !allowed {
        return Err("WIRE_SIGNATURE".into());
    }
    if let Some(rp) = sig.get("rp_id") {
        if *rp != i["executor_cfg"]["expected_rp_id"] {
            return Err("WIRE_SIGNATURE".into());
        }
        let hosts = i["executor_cfg"]["expected_hosts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        crate::auth::signature_set_with(env, &[], &hosts, r["min_presence"] == "uv")?;
    }
    if p["executor"]["name"] != i["executor_cfg"]["name"]
        || p["executor"]["key"] != i["executor_cfg"]["key"]
    {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    Ok(())
}

fn open(i: &Value, m: &[&str], j: &mut Journal, w: &mut Witness) -> R<Option<String>> {
    let e = &i["session_open"];
    wire::validate(e, m)?;
    let p = &e["payload"];
    let c = &i["chain"];
    if p["type"] != "seallink-session-open/1" {
        return Err("WIRE_TYPE".into());
    }
    if p["genesis"] != c["genesis"] || p["network"] != c["network"] {
        return Err("CHAIN_MISMATCH".into());
    }
    ledger::observe(i)?;
    let t = now(c)?;
    let exp = p["exp"].as_u64().ok_or(BAD)?;
    let op = str_field(p, "op", BAD)?;
    let nonce = str_field(p, "nonce", BAD)?;
    if j.seen_nonce("session-open", nonce) {
        return Err("INVOKE_REPLAY".into());
    }
    if !p["iat"]
        .as_u64()
        .is_some_and(|a| a <= t && t < exp && exp - t <= 3600)
    {
        return Err(BAD.into());
    }
    let pp = &p["proof_path"];
    let b = backing(i, pp, j, w, m, Some(exp))?;
    if p["executor"]["name"] != i["executor_cfg"]["name"]
        || p["executor"]["key"] != i["executor_cfg"]["key"]
    {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    let leaf = b.leaf();
    let gid = id(leaf);
    let sid = if op == "open" {
        id(p)
    } else {
        str_field(p, "session_id", BAD)?.to_owned()
    };
    let prior = j.session(&sid);
    if op != "open"
        && prior.is_none_or(|row| {
            row["closed"] == true
                || row["slot_binding"] != p["slot_binding"]
                || row["grant_id"] != gid
                || (op == "extend" && row["expires_at"].as_u64().is_none_or(|x| t >= x))
        })
    {
        return Err(BAD.into());
    }
    if op != "close" || e["signatures"]["policy"] != b.roots[0]["signatures"]["policy"] {
        signed(i, leaf, p, e, m, j)?
    }
    let mut body = json!({"session_id":sid,"grant_id":gid,"slot_binding":p["slot_binding"],"op":op,"expires_at":exp,"recorded_at":t,"nonce":nonce});
    let mut token = None;
    let mut heads = Vec::new();
    if op != "close" {
        let caps = leaf["capabilities"].as_array().ok_or(BAD)?;
        for cap in caps {
            let profile = action(&i["executor_cfg"], &cap["action"])?;
            if i["executor_cfg"]["actions"]
                .as_array()
                .is_some_and(|allowed| !allowed.contains(&cap["action"]))
            {
                return Err("INVOKE_ACTION_DENIED".into());
            }
            if b.roots
                .iter()
                .any(|g| g["payload"].get("terms_text").is_some())
                && profile["mechanical"] == true
            {
                return Err("GRANT_TEXT_FORBIDDEN".into());
            }
            if profile["requires_contract"] == true && leaf.get("contract_id").is_none() {
                return Err("GRANT_CONTRACT_REQUIRED".into());
            }

            if profile["allows_bearer_session"] != true {
                return Err(BAD.into());
            }
            let mut input = i.clone();
            input["target"] = cap["target"].clone();
            input["action"] = cap["action"].clone();
            if input.get("manifests").is_none() {
                input["manifests"] = i["bundle"]["manifests"].clone();
            }
            heads.extend(permitted_target(&input, &b, profile, m)?);
            required(profile, cap, &[cap, p])?;
            if let Some(row) = &b.row {
                let rc = row
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|r| r["action"] == cap["action"] && r["target"] == cap["target"])
                    .ok_or(QUOTA)?;
                required(profile, cap, &[rc])?;
            }
        }
        for q in quotas(p) {
            if !caps.iter().any(|cap| quotas(cap).any(|x| bound(q, x)))
                || prior.is_some_and(|old| !quotas(old).any(|x| bound(q, x)))
            {
                return Err(BAD.into());
            }
        }
        if op == "extend"
            && prior.is_some_and(|old| quotas(old).any(|q| !quotas(p).any(|n| same(n, q))))
        {
            return Err(BAD.into());
        }
        body["quotas"] = p["quotas"].clone();
        body["proof_path"] = pp.clone();
        body["root_recent_height"] = c["blocks"][str_field(b.root(), "recent_block", BAD)?].clone();
        if op == "open" {
            let raw = if let Some(s) = i.get("bearer_token") {
                s.as_str().filter(|t| known_token(t)).ok_or(BAD)?.to_owned()
            } else {
                let mut bytes = [0u8; 32];
                getrandom::fill(&mut bytes).map_err(|_| BAD.to_owned())?;
                wire::hex(&bytes)
            };
            body["token_sha256"] = json!(token_hash(&raw));
            token = Some(raw);
        }
    }
    let mut next = j.clone();
    let mut witness = w.clone();
    for body in heads {
        trace::record_manifest(&mut next, &mut witness, c, body)?;
    }
    next.append(&mut witness, "session-state", body)?;
    *j = next;
    *w = witness;
    Ok(token)
}

fn permitted_target(i: &Value, b: &Backing, a: &Value, mods: &[&str]) -> R<Vec<Value>> {
    let ch = &i["chain"];
    let cfg = &i["executor_cfg"];
    let issuer = &b.root()["issuer"];
    let target = str_field(i, "target", BAD)?;
    let pin = |x: &Value| json!({"name":x["name"],"registration":x["registration"],"owner_policy":x["owner_policy"]});
    if a["target_authority"] == "mailbox_owner" {
        let (owner, label) = target
            .strip_prefix("mailbox:")
            .and_then(|s| s.rsplit_once(':'))
            .ok_or("GRANT_TARGET_UNAUTHORIZED")?;
        if owner != issuer["name"] || label.is_empty() {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let local = if let Some(maps) = cfg.get("mailbox_bindings") {
            maps.get(target).is_some_and(|map| {
                if let Some(oid) = map.get("origin_id") {
                    oid.as_str()
                        .is_some_and(|s| Some(s) == b.issuer_origin.as_deref())
                } else {
                    map["name"] == issuer["name"] && map["registration"] == issuer["registration"]
                }
            })
        } else {
            pin(issuer) == cfg["pin"]
        };
        if !local
            || b.leaf()["executor_ref"]
                .get("label")
                .is_some_and(|v| v != label)
        {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let (m, body, _) = trace::manifest_body(ch, issuer, &i["manifests"])?;
        if !m["providers"].as_array().into_iter().flatten().any(|p| {
            p["service_type"] == "mail" && p["label"] == label && p["provider"] == cfg["pin"]
        }) {
            return Err("SERVICE_PROVIDER_UNBOUND".into());
        }
        let (host, hostbody, update) = trace::manifest_body(ch, &cfg["pin"], &i["manifests"])?;
        gate_origin(i, &update, &cfg["pin"], true, mods)?;
        if host["service"]["receipt_key"] != cfg["key"]
            || host["service"]["service_type"] != "mail"
            || !host["service"]["actions"]
                .as_array()
                .is_some_and(|xs| xs.contains(&i["action"]))
        {
            return Err("GRANT_EXECUTOR_MISMATCH".into());
        }
        return Ok(vec![body, hostbody]);
    }
    if a["target_authority"] != "station_host" {
        return Err("GRANT_TARGET_UNAUTHORIZED".into());
    }
    let (host, slot) = target
        .strip_prefix("station:")
        .and_then(|s| s.rsplit_once(':'))
        .ok_or("GRANT_TARGET_UNAUTHORIZED")?;
    if slot.is_empty()
        || cfg["name"] != host
        || (cfg["pin"] != pin(issuer)
            && !cfg["station_slot_bindings"][target]
                .as_array()
                .is_some_and(|a| a.contains(&pin(issuer))))
    {
        return Err("GRANT_TARGET_UNAUTHORIZED".into());
    }
    Ok(vec![])
}

fn use_token(i: &Value, m: &[&str], j: &mut Journal, w: &mut Witness) -> R<()> {
    let token = str_field(i, "token", BAD)?;
    if !known_token(token)
        || !i["executor_cfg"].is_object()
        || !i["arguments"].is_object()
        || !i["target"].is_string()
    {
        return Err(BAD.into());
    }
    let act = action(&i["executor_cfg"], &i["action"])?;
    let mut input = i.clone();
    input["risk_class"] = act["risk_class"].clone();
    ledger::observe(&input)?;
    let c = &i["chain"];
    let t = now(c)?;
    let s = j.session_token(&token_hash(token)).ok_or(BAD)?.clone();
    let sid = str_field(&s, "session_id", BAD)?;
    if s["closed"] == true
        || s["slot_binding"] != i["slot_binding"]
        || !s["expires_at"]
            .as_u64()
            .or(s["exp"].as_u64())
            .is_some_and(|v| t < v)
    {
        return Err(BAD.into());
    }
    if act["allows_bearer_session"] != true {
        return Err(BAD.into());
    }
    if let Some(a) = i["executor_cfg"]["actions"].as_array() {
        if !a.contains(&i["action"]) {
            return Err(BAD.into());
        }
    }
    let args = &i["arguments"];
    if !constraints::validate_schema(str_field(act, "args_schema", "WIRE_MEMBER")?, args)? {
        return Err("WIRE_MEMBER".into());
    }
    input["session_root_recent_height"] = s["root_recent_height"].clone();
    let b = backing(&input, &s["proof_path"], j, w, m, None).map_err(module_error)?;
    let leaf = b.leaf();
    let root = b.root();
    let gid = id(leaf);
    if s["grant_id"] != gid {
        return Err(BAD.into());
    }
    let heads = permitted_target(i, &b, act, m).map_err(module_error)?;
    let profile_match = |cap: &&Value| {
        cap["action"] == i["action"]
            && cap["target"] == i["target"]
            && cap["where"]
                .as_object()
                .into_iter()
                .flatten()
                .all(|(k, p)| {
                    let v = if i["action"] == "mail/read"
                        && matches!(k.as_str(), "folder" | "sender_domain" | "max_bytes")
                    {
                        i["actual_message_meta"].get(if k == "max_bytes" {
                            "size_bytes"
                        } else {
                            k
                        })
                    } else {
                        args.get(k)
                    };
                    v.is_some_and(|v| constraints::predicates::matches(p, v))
                        && (i["action"] != "mail/read"
                            || k != "folder"
                            || args
                                .get(k)
                                .is_some_and(|v| constraints::predicates::matches(p, v)))
                })
    };
    let cap = leaf["capabilities"]
        .as_array()
        .ok_or(BAD)?
        .iter()
        .find(profile_match)
        .ok_or("INVOKE_CONSTRAINT_FAILED")?;
    if b.roots
        .iter()
        .any(|g| g["payload"].get("terms_text").is_some())
        && act["mechanical"] == true
    {
        return Err("GRANT_TEXT_FORBIDDEN".into());
    }
    let rc = b
        .row
        .as_ref()
        .map(|tpl| {
            tpl.as_array()
                .and_then(|a| {
                    a.iter()
                        .find(|v| v["action"] == i["action"] && v["target"] == i["target"])
                })
                .ok_or(QUOTA)
        })
        .transpose()?;
    required(act, cap, &[cap, &s])?;
    if let Some(r) = rc {
        required(act, cap, &[r])?;
    }
    let ti = c["tip_height"].as_u64().ok_or(BAD)?;
    let root_id = id(root);
    input["invocation"] = json!({"payload":{"arguments":args,"action":i["action"]}});
    let mut lines = vec![];
    for q in quotas(cap) {
        if q["window"]
            .as_str()
            .is_some_and(|s| s.starts_with("seconds:"))
            && j.watermark(q)?.is_some_and(|t0| t < t0)
        {
            return Err("QUOTA_CLOCK_REGRESSION".into());
        }
    }
    for q in quotas(cap) {
        let amount = trace::debit_for(&input, q)?;
        let leafmax = getnum(q, "max")?;
        let own_limit = if b.roots.len() == 1 {
            if let Some(pool) = root["delegate"]["pools"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|r| same(r, q))
            {
                leafmax.checked_sub(getnum(pool, "max")?).ok_or(QUOTA)?
            } else {
                leafmax
            }
        } else {
            leafmax
        };
        let mut scopes = vec![];
        if let Some(mirror) = quotas(&s).find(|r| same(r, q)) {
            scopes.push(("session", &gid, leaf, getnum(mirror, "max")?));
        }
        scopes.push(("own", &gid, leaf, own_limit));
        if let Some(cap) = rc {
            let row = quotas(cap).find(|r| same(r, q)).ok_or(QUOTA)?;
            scopes.push(("row", &root_id, root, getnum(row, "max")?));
        }
        for (acct, grant, who, limit) in scopes {
            let bucket = trace::bucket_for(
                str_field(q, "window", QUOTA)?,
                who["not_before_height"].as_u64().ok_or(BAD)?,
                ti,
                t,
            )?;
            let mut line = json!({"account":acct,"grant_id":grant,"quota_kind":q["kind"],"resource":q["resource"],"unit":q["unit"],"window":q["window"],"bucket_id":bucket,"amount":amount.to_string()});
            if acct == "row" {
                line["row_ordinal"] = leaf["parent"]["ordinal"].clone()
            }
            let mut key = line.clone();
            if acct == "session" {
                key["grant_id"] = json!(sid)
            }
            if j.balance(&key)?
                .checked_add(amount)
                .is_none_or(|n| n > limit)
            {
                return Err(QUOTA.into());
            }
            lines.push(line);
        }
    }
    let mut next = j.clone();
    let mut witness = w.clone();
    for body in heads {
        trace::record_manifest(&mut next, &mut witness, c, body)?;
    }
    next.append(&mut witness,"session-use",json!({"session_id":sid,"grant_id":gid,"action":i["action"],"recorded_at":t,"debits":lines}))?;
    *j = next;
    *w = witness;
    Ok(())
}

fn assert_balance(j: &Journal, check: &Value) -> R<bool> {
    let components = str_field(check, "qkey", BAD)?
        .split('|')
        .collect::<Vec<_>>();
    let scope = str_field(check, "scope", BAD)?
        .split(':')
        .collect::<Vec<_>>();
    if components.len() != 4 || scope.len() < 2 {
        return Err("incomplete: malformed balance assertion".into());
    }
    let mut key = json!({"account":scope[0],"grant_id":scope[1],"quota_kind":components[0],"resource":components[1],"unit":components[2],"window":components[3],"bucket_id":check["bucket_id"]});
    if scope[0] == "row" {
        key["row_ordinal"] = json!(scope
            .get(2)
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(BAD)?)
    }
    Ok(u128::from(check["expected"].as_u64().ok_or(BAD)?) == j.balance(&key)?)
}

fn lifecycle(i: &Value, m: &[&str]) -> R<()> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| "incomplete: OS entropy unavailable")?;
    let fresh = json!({"journal_id":wire::hex(&bytes)});
    let seed = i.get("journal").unwrap_or(&fresh);
    let (mut j, mut w) = Journal::from_seed(seed, "main", MAIN)?;
    let mut token = None;
    for (index, step) in i["steps"].as_array().ok_or(BAD)?.iter().enumerate() {
        let mut a = step.clone();
        for k in [
            "executor_cfg",
            "manifests",
            "pinned_network",
            "pinned_genesis",
            "trusted_origin_issuer_pins",
        ] {
            if !a.as_object().ok_or(BAD)?.contains_key(k) {
                if let Some(v) = i.get(k) {
                    a[k] = v.clone()
                }
            }
        }
        if a["token"] == "__FROM_OPEN__" {
            a["token"] = json!(token)
        }
        let before = w.pos;
        let mut minted = None;
        let result = if !m.contains(&"bearer-sessions") {
            Err("ACTION_UNSUPPORTED".into())
        } else {
            match str_field(step, "kind", BAD)? {
                "session_open" => open(&a, m, &mut j, &mut w).map(|s| {
                    minted = s;
                }),
                "bearer_session" => use_token(&a, m, &mut j, &mut w),
                "replay_restart" => j.restart(&w).map(|r| j = r).map_err(str::to_owned),
                _ => Err("incomplete: unknown lifecycle step".into()),
            }
        };
        if result
            .as_ref()
            .err()
            .is_some_and(|e| e.starts_with("incomplete:"))
        {
            return result;
        }
        let verdict = if result.is_ok() { "ADMIT" } else { "REFUSE" };
        if step["want_verdict"].as_str().unwrap_or("ADMIT") != verdict
            || step["want_refusal"].as_str() != result.as_ref().err().map(String::as_str)
            || (step["expect_zero_writes"] == true && w.pos != before)
            || step["expect_bearer_token"]
                .as_bool()
                .is_some_and(|want| want != minted.is_some())
        {
            return Err(format!(
                "incomplete: session step {} ({}) returned {} {:?}",
                index + 1,
                step["label"],
                verdict,
                result.err()
            ));
        }
        if let Some(expected) = step["expect_debit_count"].as_u64() {
            let actual = j
                .entries
                .iter()
                .skip(before as usize)
                .filter(|e| e["kind"] == "session-use")
                .filter_map(|e| e["body"]["debits"].as_array())
                .map(Vec::len)
                .sum::<usize>();
            if actual as u64 != expected {
                return Err(format!("incomplete: debit count {actual}"));
            }
        }
        for check in step["check_balances"].as_array().into_iter().flatten() {
            if !assert_balance(&j, check)? {
                return Err("incomplete: session balance mismatch".into());
            }
        }
        if minted.is_some() {
            token = minted;
        }
    }
    Ok(())
}

pub(super) fn run(r: &str, i: &Value, m: &[&str]) -> Option<Decision> {
    if !matches!(r, "bearer_session" | "session_lifecycle") {
        return None;
    }
    if r != "session_lifecycle" && !m.contains(&"bearer-sessions") {
        return Some(Decision::refuse("ACTION_UNSUPPORTED"));
    }
    let result = if r == "session_lifecycle" {
        lifecycle(i, m)
    } else {
        (|| {
            if !i["executor_cfg"].is_object() || !i["token"].as_str().is_some_and(known_token) {
                return Err(BAD.into());
            }
            let (mut j, mut w) = Journal::from_seed(&i["journal"], "main", MAIN)?;
            use_token(i, m, &mut j, &mut w)
        })()
    };
    Some(name::decision(result))
}
const MAIN: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
