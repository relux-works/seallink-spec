use super::*;
use crate::{constraints, ledger, origin, primitives, wire};
use std::sync::LazyLock;

static REGISTRY: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../contract/registry/actions.json"))
        .expect("normative action registry")
});
pub(super) fn profile(action: &Value) -> Option<&'static Value> {
    arr(&REGISTRY["actions"])
        .iter()
        .find(|p| p["action"] == *action)
}
fn unsigned(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| {
        let text = v.as_str()?;
        if text != "0" && text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    })
}
fn decision(i: &Value) -> Check<u64> {
    i["chain"]["rebracket_tip"]
        .get("now")
        .unwrap_or(&i["chain"]["now"])
        .as_u64()
        .ok_or_else(|| "CHAIN_CLOCK_ERROR".into())
}
pub(super) fn ingress(e: &Value, t: &str, i: &Value) -> Check {
    let mut opts = json!({"object":e,"expected_type":t});
    for key in [
        "enabled_modules",
        "expected_rp_id",
        "expected_hosts",
        "allowed_fido2_origins",
        "allow_localhost_fido2",
    ] {
        if let Some(v) = i.get(key).or_else(|| i["executor_cfg"].get(key)) {
            opts[key] = v.clone();
        }
    }
    wire::run(&opts)?;
    Ok(())
}
fn pins(v: &Value, i: &Value) -> Check {
    if v["network"] != i["pinned_network"].as_str().unwrap_or("main")
        || (v["type"] != "seallink-manifest/1"
            && v["genesis"] != i["pinned_genesis"].as_str().unwrap_or(MAIN_GENESIS))
    {
        return Err("CHAIN_MISMATCH".into());
    }
    Ok(())
}
fn observation(i: &Value, action: &Value, recheck: bool) -> Outcome {
    let mut ctx = json!({"chain":i["chain"],"risk_class":profile(action).map(|p|&p["risk_class"]).unwrap_or(&Value::Null),"rebracket":recheck});
    for k in [
        "pinned_network",
        "pinned_genesis",
        "require_observation_bracket",
    ] {
        if let Some(v) = i.get(k) {
            ctx[k] = v.clone()
        }
    }
    ledger::observation(&ctx)
}
pub(super) fn sig(e: &Value, i: &Value, presence: &Value) -> Check {
    let mut ctx = i["executor_cfg"].clone();
    if !ctx.is_object() {
        ctx = json!({});
    }
    for key in [
        "expected_rp_id",
        "expected_hosts",
        "allowed_fido2_origins",
        "allow_localhost_fido2",
    ] {
        if let Some(value) = i.get(key) {
            ctx[key] = value.clone();
        }
    }
    if ctx.get("expected_hosts").is_none() && ctx["expected_rp_id"].is_string() {
        ctx["expected_hosts"] = json!([ctx["expected_rp_id"]]);
    }
    if !presence.is_null() {
        ctx["presence"] = presence.clone();
    }
    if !primitives::check_set(
        &e["signatures"],
        &primitives::signing_digest(&e["payload"]),
        &ctx,
    ) {
        return Err("WIRE_SIGNATURE".into());
    }
    Ok(())
}
pub(super) fn step_recipient(e: &Value, r: &Value, i: &Value) -> Check {
    let policy = &e["signatures"]["policy"];
    let expected = match r["mode"].as_str() {
        Some("key") => {
            let mut p = json!({"m":1,"pks":[r["key"]]});
            for k in ["alg", "rp_id"] {
                if let Some(v) = r.get(k) {
                    p[k] = v.clone();
                }
            }
            p
        }
        Some("group") => r["threshold"].clone(),
        Some("name") => {
            named_recipient(e, r, i, None)?;
            return Ok(());
        }
        _ => return Err("WIRE_MEMBER".into()),
    };
    if *policy != expected {
        return Err("WIRE_SIGNATURE".into());
    }
    sig(e, i, &r["presence"])
}

pub(super) fn named_recipient(
    e: &Value,
    r: &Value,
    i: &Value,
    journal: Option<&mut Journal>,
) -> Check<Option<Value>> {
    let policy = &e["signatures"]["policy"];
    if policy["m"] != 1 || arr(&policy["pks"]).len() != 1 {
        return Err("WIRE_SIGNATURE".into());
    }
    let mut ctx = i.clone();
    for k in ["origin_bundle", "origin_bundles_by_oid", "manifests"] {
        if let Some(v) = i["bundle"].get(k) {
            ctx[k] = v.clone()
        }
    }
    let b = &i["bundle"];
    let proof = &b["recipient_auth_proof"];
    let resolved = crate::identity::credential_membership(
        &ctx,
        "auth",
        &r["name"],
        r,
        &b["recipient_manifest"],
        proof,
    )?;
    let entry = &proof["entry"];
    let mut expected = json!({"m":1,"pks":[entry["key"]]});
    for k in ["alg", "rp_id"] {
        if let Some(v) = entry.get(k) {
            expected[k] = v.clone()
        }
    }
    if *policy != expected
        || r["min_presence"] == "uv" && entry["presence"] != "uv"
        || r["min_presence"] == "up" && !matches!(entry["presence"].as_str(), Some("up" | "uv"))
    {
        return Err("WIRE_SIGNATURE".into());
    }
    sig(e, i, &entry["presence"])?;
    crate::identity::live_seal(&ctx, &entry["seal"], journal)?;
    crate::identity::manifest_body(
        &ctx,
        &resolved,
        resolved.manifest.as_ref().ok_or("MANIFEST_UNAVAILABLE")?,
        &resolved.anchoring_txid,
    )
}
// SPEC-04 §3.1: maximum structural and registered action class, independent of the signer.
fn grant_class(p: &Value) -> &'static str {
    let order = [
        "routine_read",
        "effect_grant",
        "contract_assent",
        "custody_change",
    ];
    let mut rank = if p.get("delegate").is_some() {
        3
    } else if p.get("contract_id").is_some() {
        2
    } else if p["revocation"]["kind"] == "single_use" {
        1
    } else {
        0
    };
    for cap in arr(&p["capabilities"]) {
        if !arr(&cap["quotas"]).is_empty() {
            rank = rank.max(1);
        }
        let from_registry =
            profile(&cap["action"]).and_then(|a| a["guardian_event_class"].as_str());
        rank = rank.max(
            order
                .iter()
                .position(|k| Some(*k) == from_registry)
                .unwrap_or(2),
        );
    }
    order[rank]
}
pub(super) fn ward_target(cfg: &Value, oid: &str, root: &Value, p: &Value) -> Check {
    let rp = &root["payload"];
    let issuer = &rp["issuer"];
    let represented = root.get("guardian_approvals").is_some();
    let pinned = cfg["pinned_ward_origin_id"]
        .as_str()
        .ok_or("ORIGIN_UNVERIFIED")?;
    if oid != pinned
        || rp["guardian_context"]["origin_id"]
            .as_str()
            .is_some_and(|o| o != pinned)
    {
        return Err("GRANT_TARGET_UNAUTHORIZED".into());
    }
    if p["action"] != "agent/guardian-message" || !represented {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
    }
    if rp["guardian_context"]["origin_id"] != pinned
        || p["arguments"]["subject_ward_name"] != issuer["name"]
    {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    if p["arguments"]["origin_id"] != pinned {
        return Err("INVOKE_CONSTRAINT_FAILED".into());
    }
    if p["arguments"]["revision"] != rp["guardian_context"]["revision"] {
        return Err("GUARDIAN_QUORUM_UNMET".into());
    }
    Ok(())
}

pub(super) fn unscoped_target(profile: &Value, target: &Value) -> Check {
    if profile["target_authority"] != "none"
        || profile.get("target_regex").is_some_and(|regex| {
            !jsonschema::is_valid(&json!({"type":"string","pattern":regex}), target)
        })
    {
        return Err("GRANT_TARGET_UNAUTHORIZED".into());
    }
    Ok(())
}

pub(crate) fn ward_approval(i: &Value, root: &Value) -> Result<(Vec<u64>, Vec<String>), String> {
    ward_approval_in_journal(i, root, None)
}
pub(crate) fn ward_approval_in_journal(
    i: &Value,
    root: &Value,
    journal: Option<&mut Journal>,
) -> Result<(Vec<u64>, Vec<String>), String> {
    let p = &root["payload"];
    let b = &i["bundle"];
    let c = &i["chain"];
    let mut ctx = i.clone();
    if let Some(bundles) = b.get("origin_bundles_by_oid") {
        ctx["origin_bundles_by_oid"] = bundles.clone();
    }
    let oid = need(&p["guardian_context"]["origin_id"])?;
    if let Some(cert) = b
        .get("origin_bundle")
        .or_else(|| ctx["origin_bundles_by_oid"].get(oid))
    {
        ctx["origin_bundle"] = cert.clone();
    }
    if let Some(h) = p["recent_block"]
        .as_str()
        .and_then(|s| c["blocks"][s].as_u64())
    {
        ctx["recent_block_height"] = h.into();
    }
    let issuer = &p["issuer"];
    if p["guardian_context"]["ward_name"] != issuer["name"] {
        let mut q = origin::scope_bundle(i, &issuer["name"], &issuer["registration"]);
        q.as_object_mut().unwrap().remove("origin_bundle");
        q["name"] = issuer["name"].clone();
        q["expected_registration"] = issuer["registration"].clone();
        q["expected_owner_policy"] = issuer["owner_policy"].clone();
        if origin::resolve(&q).is_ok_and(|resolved| resolved.value["link"]["origin"].is_null()) {
            return Err("WIRE_SIGNATURE".into());
        }
    }
    origin::verify_ward_with_journal(
        &ctx,
        root,
        &p["issuer"],
        grant_class(p),
        number(&c["tip_height"])?,
        number(&c["now"])?,
        journal,
    )
}
fn cached_role(j: &Journal, issuer: &Value, recent: Option<u64>, tip: u64) -> Check {
    let ph = object_id(&issuer["role_policy"]);
    for cause in ["CRED_ISSUER_CLOSED", "NAME_ROLE_CHANGED"] {
        if j.closures.values().any(|record| {
            let sub = &record["subject"];
            record["cause"] == cause
                && sub["subject_kind"] == "role"
                && sub["role"] == "grant"
                && sub["policy_sha256"] == ph
                && sub["name"] == issuer["name"]
                && sub["registration"] == issuer["registration"]
                && if cause == "CRED_ISSUER_CLOSED" {
                    sub["cutoff_height"].as_u64().is_none_or(|h| tip >= h)
                } else {
                    sub["retired_before_height"]
                        .as_u64()
                        .is_none_or(|h| recent.is_some_and(|r| r < h))
                }
        }) {
            return Err(cause.into());
        }
    }
    Ok(())
}

pub(crate) fn live_grant_role(q: &Value, root: &Value, recent: u64, j: &mut Journal) -> Check {
    let issuer = &root["payload"]["issuer"];
    let mut historical = q.clone();
    historical["name"] = issuer["name"].clone();
    historical["expected_owner_policy"] = issuer["owner_policy"].clone();
    historical["expected_registration"] = issuer["registration"].clone();
    let mut current = historical.clone();
    current["check_role"] = "grant".into();
    current["recent_block_height"] = recent.into();
    current["presented_role_policy"] = issuer["role_policy"].clone();
    historical.as_object_mut().unwrap().remove("check_role");
    historical["at_height"] = recent.into();
    historical["require_writer"] = false.into();
    let tip = number(&q["chain"]["tip_height"])?;
    cached_role(j, issuer, Some(recent), tip)?;
    let mut subject = json!({"subject_kind":"role","role":"grant","name":issuer["name"],"registration":issuer["registration"],"policy_sha256":object_id(&issuer["role_policy"])});
    let mut persist = |cause: &str, field: &str, height: u64| -> Check {
        subject[field] = json!(height);
        j.record_closure(&json!({"subject":subject,"cause":cause,"observed_at":q["chain"]["now"],"observed_height":tip}))?;
        Err(cause.into())
    };
    if root["signatures"]["policy"] != issuer["role_policy"] {
        return Err("WIRE_SIGNATURE".into());
    }
    sig(root, q, &Value::Null)?;
    let resolved = origin::resolve_party(&historical)?;
    let history = origin::breaks(&historical)?;
    let mut earliest = None;
    for observation in history {
        let (update, frame) = (&observation.update, &observation.frame);
        let hc = number(&frame["h_c"])?;
        let input = &update["prev_input"];
        let preimage = json!({"type":"seallink-credential-break/1","genesis":q["chain"]["genesis"],"issuer":{"name":issuer["name"],"registration":issuer["registration"]},"role":"grant","compromised_policy":issuer["role_policy"],"name_input":{"txid":input["txid"],"vout":input["vout"]},"h_c":hc});
        if tip >= hc && frame["commitment"] == hex::encode(primitives::signing_digest(&preimage)) {
            earliest = Some(earliest.map_or(hc, |old: u64| old.min(hc)));
        }
    }
    if let Some(hc) = earliest {
        return persist("CRED_ISSUER_CLOSED", "cutoff_height", hc);
    }
    let historical_role = &resolved.value["link"]["grant"];
    if historical_role.is_null() {
        // The firstupdate may still be registrar-authored at tip. A later
        // authenticated renewal establishes a writer, but cannot backdate
        // authority across the grant's recent-block boundary.
        let mut writer = historical.clone();
        writer.as_object_mut().unwrap().remove("at_height");
        writer["require_writer"] = true.into();
        origin::resolve_party(&writer)?;
        return Err("NAME_ROLE_CHANGED".into());
    }
    let hash = historical_role
        .as_str()
        .map(|k| object_id(&json!({"m":1,"pks":[k]})))
        .or_else(|| historical_role["p"].as_str().map(str::to_owned));
    if hash != Some(object_id(&issuer["role_policy"])) {
        return Err("WIRE_SIGNATURE".into());
    }
    if let Some(retired) = origin::grant_retired_before(&historical, issuer)? {
        if recent < retired {
            return persist("NAME_ROLE_CHANGED", "retired_before_height", retired);
        }
    }
    let resolved = origin::resolve_party(&current)?;
    if resolved.origin_capacity == Some("ward") {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
    }
    Ok(())
}

pub(super) fn matched_capabilities<'a>(
    caps: &'a [Value],
    action: &Value,
    target: &Value,
    args: &Value,
    meta: &Value,
) -> Check<Vec<&'a Value>> {
    if action == "mail/read" {
        if meta
            .get("folder")
            .is_none_or(|folder| folder != &args["folder"])
            || args
                .get("sender_domain")
                .is_some_and(|sender| Some(sender) != meta.get("sender_domain"))
            || args.get("max_bytes").is_some_and(|max| {
                unsigned(max)
                    .zip(unsigned(&meta["size_bytes"]))
                    .is_none_or(|(limit, size)| size > limit)
            })
        {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        }
    }
    let fits = |c: &&Value| {
        if &c["action"] != action || &c["target"] != target {
            return false;
        }
        c["where"].as_object().into_iter().flatten().all(|(k, p)| {
            if action == "mail/read"
                && matches!(k.as_str(), "folder" | "max_bytes" | "sender_domain")
            {
                let actual = &meta[if k == "max_bytes" { "size_bytes" } else { k }];
                if !constraints::matches(p, actual) {
                    return false;
                }
                if k == "max_bytes"
                    && args.get(k).is_some()
                    && unsigned(&args[k]) < unsigned(actual)
                {
                    return false;
                }
                if k != "folder" && args.get(k).is_none() {
                    return true;
                }
            }
            args.get(k).is_some_and(|v| constraints::matches(p, v))
                && meta.get(k).is_none_or(|v| constraints::matches(p, v))
        })
    };
    let matched: Vec<_> = caps.iter().filter(fits).collect();
    if matched.is_empty() {
        return Err("INVOKE_CONSTRAINT_FAILED".into());
    }
    Ok(matched)
}

pub(super) fn with_available_quota<T>(
    caps: &[&Value],
    mut reserve: impl FnMut(&Value) -> Check<T>,
) -> Check<T> {
    for cap in caps {
        match reserve(cap) {
            Err(e) if e == "QUOTA_EXCEEDED" => continue,
            result => return result,
        }
    }
    Err("QUOTA_EXCEEDED".into())
}

pub(super) fn authenticate_backing(
    i: &Value,
    root: &Value,
    leaf: &Value,
    depth: usize,
    j: &Journal,
) -> Check {
    let rp = &root["payload"];
    let lp = &leaf["payload"];
    let mut scoped = i.clone();
    for k in ["manifests", "origin_bundle", "origin_bundles_by_oid"] {
        if let Some(v) = i["bundle"].get(k) {
            scoped[k] = v.clone();
        }
    }
    if root.get("guardian_approvals").is_some() {
        let mut view = j.plan();
        let before = view.pos;
        if let Err(e) = ward_approval_in_journal(&scoped, root, Some(&mut view)) {
            // The ward verifier stages a revocation closure only after authenticating guardian signatures.
            if view.pos == before {
                return Err(e);
            }
        }
    } else {
        if root["signatures"]["policy"] != rp["issuer"]["role_policy"] {
            return Err("WIRE_SIGNATURE".into());
        }
        sig(root, i, &Value::Null)?;
        let issuer = &rp["issuer"];
        let mut historical = scoped.clone();
        historical["name"] = issuer["name"].clone();
        historical["expected_registration"] = issuer["registration"].clone();
        historical["expected_owner_policy"] = issuer["owner_policy"].clone();
        let recent = rp["recent_block"].as_str().ok_or("CHAIN_RECENCY_INVALID")?;
        historical["at_height"] = scoped["chain"]["blocks"]
            .get(recent)
            .ok_or("CHAIN_RECENCY_INVALID")?
            .clone();
        let resolved = origin::resolve_before_origin(&historical)?;
        let role = &resolved.value["link"]["grant"];
        let enrolled = role
            .as_str()
            .map(|k| object_id(&json!({"m":1,"pks":[k]})))
            .or_else(|| role["p"].as_str().map(str::to_owned));
        if enrolled != Some(object_id(&issuer["role_policy"])) {
            return Err("WIRE_SIGNATURE".into());
        }
    }
    match depth {
        1 if lp.get("parent").is_none() => (),
        2 => super::delegated::authenticate(root, leaf)?,
        _ => return Err("GRANT_NOT_DELEGABLE".into()),
    }
    super::sessions::executor(&scoped, lp)
}

pub(super) fn invocation(i: &Value, live: &mut Journal) -> Outcome {
    let mut view = live.plan();
    let mut authenticated = false;
    let result = evaluate_invocation(i, &mut view, &mut authenticated);
    if result.is_ok() || authenticated {
        live.commit_plan(&view)?;
    }
    result
}

fn evaluate_invocation(i: &Value, j: &mut Journal, authenticated: &mut bool) -> Outcome {
    let env = &i["invocation"];
    let p = &env["payload"];
    let cfg = &i["executor_cfg"];
    let b = &i["bundle"];
    let c = &i["chain"];
    ingress(env, "seallink-invocation/1", i)?;
    if let Some(local) = p["action"]
        .as_str()
        .and_then(|a| cfg["action_profiles"].get(a))
    {
        if !jsonschema::is_valid(&local["args_schema"], &p["arguments"]) {
            return Err("WIRE_MEMBER".into());
        }
    } else if let Some(action) = profile(&p["action"]) {
        wire::schema(need(&action["args_schema"])?, &p["arguments"])?;
    }
    let now = number(&c["now"])?;
    if !(number(&p["iat"])?..number(&p["exp"])?).contains(&now) {
        return Err("INVOKE_TIME_INVALID".into());
    }
    if p["executor"]["name"] != cfg["name"] || p["executor"]["key"] != cfg["key"] {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    pins(p, i)?;
    let grants: Vec<&Value> = match &b["grants"] {
        Value::Array(a) => a.iter().collect(),
        Value::Object(m) => m.values().collect(),
        _ => return Err("WIRE_MEMBER".into()),
    };
    let mut indexed = BTreeMap::new();
    for g in grants {
        ingress(g, "seallink-grant/1", i)?;
        pins(&g["payload"], i)?;
        indexed.insert(object_id(&g["payload"]), g);
    }
    for key in ["contract", "framework_contract", "recipient_manifest"] {
        if let Some(v) = b.get(key) {
            let t = if key == "recipient_manifest" {
                "seallink-manifest/1"
            } else {
                "seallink-contract/1"
            };
            ingress(v, t, i)?;
            pins(v.get("payload").unwrap_or(v), i)?;
        }
    }
    if b.get("manifests").is_some_and(|v| !v.is_object()) {
        return Err("WIRE_JSON".into());
    }
    if let Some(ms) = b["manifests"].as_object() {
        for v in ms.values() {
            ingress(v, "seallink-manifest/1", i)?;
            pins(v, i)?;
        }
    }
    let proof = arr(&p["proof_path"]);
    let mut path = Vec::new();
    for item in proof {
        let id = need(&item["grant_id"])?;
        path.push(*indexed.get(id).ok_or("WIRE_MEMBER")?);
    }
    let root = *path.first().ok_or("WIRE_MEMBER")?;
    let leaf = *path.last().unwrap();
    let rp = &root["payload"];
    let lp = &leaf["payload"];
    if !rp["issuer"].is_object() {
        return Err("GRANT_NOT_DELEGABLE".into());
    }
    observation(i, &p["action"], false)?;
    j.check(false)?;
    if lp["recipient"]["mode"] == "name" {
        let mut ctx = i.clone();
        ctx["journal"] = j.domain_seed();
        let head = named_recipient(env, &lp["recipient"], &ctx, Some(j));
        if head.is_ok() || head.as_ref().is_err_and(|e| e == "SEAL_SPENT") {
            *authenticated = authenticate_backing(i, root, leaf, path.len(), j).is_ok();
        }
        if let Some(body) = head? {
            j.append("manifest-head", &body)?;
        }
    } else {
        step_recipient(env, &lp["recipient"], i)?;
        *authenticated = authenticate_backing(i, root, leaf, path.len(), j).is_ok();
    }
    let id = object_id(p);
    let gid = object_id(lp);
    if j.burned.contains(&id) {
        return Err("INVOKE_REPLAY".into());
    }
    if let Some(receipt) = j.receipts.get(&id) {
        if receipt.is_null()
            || j.receipt_store
                .get(object_id(receipt))
                .is_none_or(|v| v != receipt)
        {
            return Err("INVOKE_REPLAY".into());
        }
        return Ok(if receipt["payload"]["outcome"] == "uncertain" {
            "UNCERTAIN"
        } else {
            "ADMIT"
        });
    }
    if j.pending.contains_key(&id) {
        return Ok("UNCERTAIN");
    }
    if path.iter().map(|g| &g["payload"]).any(|g| {
        g["revocation"]["kind"] == "single_use"
            && j.pending.values().any(|b| b["grant_id"] == object_id(g))
    }) {
        return Err("INVOKE_REPLAY".into());
    }
    if j.boundary
        .is_some_and(|(_, _, t)| p["iat"].as_u64().is_some_and(|v| v < t))
    {
        return Err("INVOKE_REPLAY".into());
    }
    let nonce = need(&p["nonce"])?;
    if j.nonce(&gid, nonce).is_some() {
        return Err("INVOKE_REPLAY".into());
    }
    for env in &path {
        let grant = &env["payload"];
        let g = object_id(grant);
        let subj = json!({"subject_kind":"grant","subject_id":g});
        if let Some(cl) = j
            .closures
            .get(&g)
            .or_else(|| j.closures.get(&object_id(&subj)))
        {
            return Err(if cl["cause"] == "SINGLE_USE_CONSUMED" {
                "INVOKE_REPLAY"
            } else {
                "GRANT_CLOSED"
            }
            .into());
        }
        if j.consumed.contains(&g) {
            return Err("INVOKE_REPLAY".into());
        }
    }
    if let Some(ord) = lp["parent"]["ordinal"].as_u64() {
        if j.closures.contains_key(&format!("{}:{ord}", object_id(rp))) {
            return Err("GRANT_ROW_STOPPED".into());
        }
    }
    let issuer = &rp["issuer"];
    let recent = c["blocks"]
        .get(need(&rp["recent_block"])?)
        .and_then(Value::as_u64);
    cached_role(j, issuer, recent, number(&c["tip_height"])?)?;
    for g in &path {
        let r = &g["payload"]["revocation"];
        let s = &r["seal"];
        if r["kind"] == "revocable" && j.seal_closed(s) {
            return Err("SEAL_SPENT".into());
        }
    }
    let represented = root.get("guardian_approvals").is_some();
    if represented {
        let mut ctx = i.clone();
        ctx["journal"] = j.domain_seed();
        ward_approval_in_journal(&ctx, root, Some(j))?;
    } else {
        if root["signatures"]["policy"] != issuer["role_policy"] {
            return Err("WIRE_SIGNATURE".into());
        }
        sig(root, i, &Value::Null)?;
    }
    let recent = c["blocks"]
        .get(need(&rp["recent_block"])?)
        .and_then(Value::as_u64);
    let mut q = json!({"chain":c,"name":issuer["name"],"expected_registration":issuer["registration"],"expected_owner_policy":issuer["owner_policy"],"check_role":"grant","presented_role_policy":issuer["role_policy"],"risk_class":profile(&p["action"]).map(|v|&v["risk_class"])});
    if let Some(r) = recent {
        q["recent_block_height"] = json!(r)
    }
    for k in [
        "pinned_network",
        "pinned_genesis",
        "trusted_origin_issuer_pins",
    ] {
        if let Some(v) = i.get(k) {
            q[k] = v.clone()
        }
    }
    for k in ["origin_bundle", "origin_bundles_by_oid"] {
        if let Some(v) = b.get(k) {
            q[k] = v.clone()
        }
    }
    if represented {
        q.as_object_mut().unwrap().remove("check_role");
        q.as_object_mut().unwrap().remove("presented_role_policy");
        if let Some(trust) = i.get("trusted_origin_issuer_pins") {
            q["trusted_origin_issuer_pins"] = trust.clone();
        }
    } else {
        if let Some(h) = recent {
            if c["names"][need(&issuer["name"])?]["updates"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|u| u["confirmed_height"].as_u64())
                .is_some_and(|first| h < first)
            {
                return Err("NAME_OWNER_MISMATCH".into());
            }
            live_grant_role(&q, root, h, j)?;
        } else {
            origin::resolve_party(&q)?;
        }
    }
    if path.len() == 2 {
        super::delegated::authenticate(root, leaf)?;
    }
    let action = p["action"]
        .as_str()
        .and_then(|a| cfg["action_profiles"].get(a))
        .or_else(|| profile(&p["action"]));
    if action.is_some_and(|a| a["requires_contract"] == true) && rp["contract_id"].is_null() {
        return Err("GRANT_CONTRACT_REQUIRED".into());
    }
    if rp.get("contract_id").is_some() {
        super::contracts::check(i, j, rp)?;
    }
    if path.len() > 1 && rp.get("delegate").is_none() {
        return Err("GRANT_NOT_DELEGABLE".into());
    }
    if lp.get("executor").is_some() && lp["executor"] != p["executor"] {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    if rp.get("delegate").is_some() {
        ledger::delegation::allocations(rp)?;
    }
    let child = path.len() == 2;
    let selected = if child {
        super::delegated::check(i, root, leaf, j)?;
        Some(super::delegated::row(root, leaf)?)
    } else {
        None
    };
    let tip = number(&c["tip_height"])?;
    let single = lp["revocation"]["kind"] == "single_use";
    if lp["revocation"]["mode"] == "seal"
        && lp.get("executor").is_some()
        && lp["executor"] != p["executor"]
    {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    root_anchor(i, root, &proof[0], j)?;
    if child {
        child_anchor(i, root, leaf, &proof[1], j)?;
    }
    if let Some(er) = rp.get("executor_ref") {
        if p["target"]
            .as_str()
            .and_then(|s| s.strip_prefix("mailbox:"))
            .and_then(|s| s.rsplit_once(':'))
            .is_some_and(|(_, label)| er["label"] != label)
        {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        if single
            || rp.get("delegate").is_some()
            || arr(&rp["capabilities"]).iter().any(|cap| {
                !arr(&cap["quotas"]).is_empty()
                    || profile(&cap["action"]).is_none_or(|a| {
                        a["allows_executor_ref"] != true || a["external_mutation"] == true
                    })
            })
        {
            return Err("GRANT_EXECUTOR_REF_FORBIDDEN".into());
        }
        if er["provider_of"] != issuer["name"] {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let mut holder = q.clone();
        holder["journal"] = j.domain_seed();
        holder["manifests"] = b["manifests"].clone();
        holder["check_manifest"] = true.into();
        holder["record_head"] = false.into();
        holder["enabled_modules"] = i["enabled_modules"].clone();
        let resolved = origin::resolve(&holder)?;
        let m = resolved.manifest.as_ref().ok_or("MANIFEST_UNAVAILABLE")?;
        let provider = arr(&m["providers"])
            .iter()
            .find(|v| v["label"] == er["label"] && v["service_type"] == er["service_type"])
            .ok_or("SERVICE_PROVIDER_UNBOUND")?;
        let pin = &provider["provider"];
        let mut dest = holder.clone();
        dest.as_object_mut().unwrap().remove("check_role");
        dest.as_object_mut()
            .unwrap()
            .remove("presented_role_policy");
        dest.as_object_mut().unwrap().remove("recent_block_height");
        dest["name"] = pin["name"].clone();
        dest["expected_registration"] = pin["registration"].clone();
        dest["expected_owner_policy"] = pin["owner_policy"].clone();
        let dr = origin::resolve_party(&dest)?;
        let dm = dr.manifest.as_ref().ok_or("MANIFEST_UNAVAILABLE")?;
        if cfg["pin"] != *pin
            || p["executor"]["name"] != pin["name"]
            || p["executor"]["key"] != dm["service"]["receipt_key"]
        {
            return Err("GRANT_EXECUTOR_MISMATCH".into());
        }
        for (mut ctx, state, manifest) in [(holder, &resolved, m), (dest, &dr, dm)] {
            ctx["journal"] = j.domain_seed();
            if let Some(body) =
                crate::identity::manifest_body(&ctx, state, manifest, &state.anchoring_txid)?
            {
                j.append("manifest-head", &body)?
            }
        }
    } else if lp["executor"] != p["executor"] {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    let action = action.ok_or("INVOKE_ACTION_DENIED")?;
    if cfg["actions"]
        .as_array()
        .is_some_and(|a| !a.contains(&p["action"]))
    {
        return Err("INVOKE_ACTION_DENIED".into());
    }
    let caps = arr(&lp["capabilities"]);
    if !caps.iter().any(|cap| cap["action"] == p["action"]) {
        return Err("INVOKE_ACTION_DENIED".into());
    }
    if action["mechanical"] == true
        && path
            .iter()
            .any(|g| g["payload"].get("terms_text").is_some())
    {
        return Err("GRANT_TEXT_FORBIDDEN".into());
    }
    let target = need(&p["target"])?;
    if let Some(mailbox) = target.strip_prefix("mailbox:") {
        let (owner, label) = mailbox
            .rsplit_once(':')
            .ok_or("GRANT_TARGET_UNAUTHORIZED")?;
        if rp["executor_ref"].get("label").is_some_and(|v| v != label) {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        if issuer["name"] != owner {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        if let Some(bindings) = cfg.get("mailbox_bindings") {
            let binding = &bindings[target];
            if binding["name"] != issuer["name"]
                || binding["registration"] != issuer["registration"]
            {
                return Err("GRANT_TARGET_UNAUTHORIZED".into());
            }
        } else if ["name", "registration", "owner_policy"]
            .iter()
            .any(|k| issuer[*k] != cfg["pin"][*k])
        {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let self_hosted = cfg["self_hosted"] == true
            && ["name", "registration", "owner_policy"]
                .iter()
                .all(|k| issuer[*k] == cfg["pin"][*k]);
        if !self_hosted {
            let mut mq = q.clone();
            mq["manifests"] = b["manifests"].clone();
            mq["check_manifest"] = true.into();
            mq["enabled_modules"] = i["enabled_modules"].clone();
            mq["journal"] = j.domain_seed();
            mq["record_head"] = false.into();
            let resolved = origin::resolve(&mq).map_err(|e| {
                if e == "MANIFEST_UNAVAILABLE" {
                    "SERVICE_PROVIDER_UNBOUND".to_string()
                } else {
                    e
                }
            })?;
            let manifest = resolved
                .manifest
                .as_ref()
                .ok_or("SERVICE_PROVIDER_UNBOUND")?;
            if !arr(&manifest["providers"]).iter().any(|v| {
                v["service_type"] == "mail" && v["label"] == label && v["provider"] == cfg["pin"]
            }) {
                return Err("SERVICE_PROVIDER_UNBOUND".into());
            }
            if let Some(body) =
                crate::identity::manifest_body(&mq, &resolved, manifest, &resolved.anchoring_txid)?
            {
                j.append("manifest-head", &body)?;
            }
        }
    } else if let Some(station) = target.strip_prefix("station:") {
        let (host, slot) = station
            .rsplit_once(':')
            .ok_or("GRANT_TARGET_UNAUTHORIZED")?;
        if cfg["name"] != host {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let eq = |a: &Value, b: &Value| {
            ["name", "registration", "owner_policy"]
                .iter()
                .all(|k| a[*k] == b[*k] && !b[*k].is_null())
        };
        let local_pin = cfg.get("pin").unwrap_or(cfg);
        if !(if cfg.get("station_slot_bindings").is_some() {
            arr(&cfg["station_slot_bindings"][target])
                .iter()
                .any(|pin| eq(pin, issuer))
        } else {
            eq(local_pin, issuer)
        }) {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        if p["action"] == "agent/session" {
            if p["arguments"]["session_slot"] != slot {
                return Err("INVOKE_CONSTRAINT_FAILED".into());
            }
            if b["contract"]["config_sha256"].is_null()
                || p["arguments"]["config_sha256"] != b["contract"]["config_sha256"]
                || p["arguments"]["config_sha256"] != cfg["runtime_config_sha256"]
            {
                return Err("CONTRACT_CONFIG_MISMATCH".into());
            }
        }
    } else if let Some(oid) = target.strip_prefix("ward:") {
        ward_target(cfg, oid, root, p)?;
        let bytes = i["raw_message_hex"]
            .as_str()
            .and_then(|v| hex::decode(v).ok())
            .ok_or("INVOKE_CONSTRAINT_FAILED")?;
        if p["arguments"]["message_sha256"] != hex::encode(primitives::sha(&bytes)) {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        }
    } else {
        unscoped_target(action, &p["target"])?;
    }
    let matched = matched_capabilities(
        caps,
        &p["action"],
        &p["target"],
        &p["arguments"],
        &i["actual_message_meta"],
    )?;
    observation(i, &p["action"], true)?;
    let decision = decision(i)?;
    if ["contract", "framework_contract"].iter().any(|k| {
        b[*k]["window"]["not_after_unix"]
            .as_u64()
            .is_some_and(|t| decision >= t)
    }) {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    if decision >= number(&p["exp"])? {
        return Err("INVOKE_TIME_INVALID".into());
    }
    if path.iter().any(|g| {
        g["payload"]["not_after_unix"]
            .as_u64()
            .is_some_and(|v| decision >= v)
    }) {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    if c.get("rebracket_tip").is_some_and(|r| {
        r.as_object().is_some_and(|m| {
            m.keys().any(|k| {
                ![
                    "now",
                    "hash",
                    "height",
                    "first_sight",
                    "header_time",
                    "clock_watermark",
                ]
                .contains(&k.as_str())
            })
        })
    }) {
        return Err("CHAIN_OBSERVATION_VOID".into());
    }
    // Actual bytes come from the host, never from the signed declaration.
    let payload_spec = match p["action"].as_str() {
        Some("mail/send") => Some(("raw_body_hex", "body_sha256")),
        Some("agent/brief") => Some(("raw_brief_hex", "brief_sha256")),
        Some("agent/tool") => Some(("raw_input_hex", "input_sha256")),
        _ => None,
    };
    if let Some((raw, digest)) = payload_spec {
        let bytes = i[raw]
            .as_str()
            .and_then(|s| hex::decode(s).ok())
            .ok_or("INVOKE_CONSTRAINT_FAILED")?;
        if p["arguments"][digest] != hex::encode(primitives::sha(&bytes))
            || (p["action"] == "mail/send"
                && p["arguments"]["size_bytes"] != bytes.len().to_string())
            || (p["action"] == "agent/tool"
                && p["arguments"].get("resource_path").is_some()
                && i["executed_resource_path"] != p["arguments"]["resource_path"])
        {
            return Err("INVOKE_CONSTRAINT_FAILED".into());
        }
    }
    let lines = with_available_quota(&matched, |cap| {
        let row_cap = selected.as_ref().and_then(|r| {
            arr(&r.template["capabilities"])
                .iter()
                .find(|rc| crate::services::cap_narrows(cap, rc))
        });
        if child && row_cap.is_none() {
            return Err("GRANT_CHILD_WIDER".into());
        }
        reserve_lines(i, j, p, action, cap, root, leaf, row_cap, tip, decision)
    })?;
    let mut body = json!({"invocation_id":id,"grant_id":gid,"action":p["action"],"nonce":p["nonce"],"expires_at":p["exp"],"recorded_at":decision,"reservations":lines});
    if p["action"] == "agent/session" && p["arguments"]["op"] == "halt" {
        body["op"] = json!("halt");
    }
    if single {
        body["single_use"] = true.into();
        body["use_txid"] = json!(use_txid(i, &lp["revocation"]["seal"]))
    }
    j.append("reservation", &body)?;
    Ok("ADMIT")
}

fn use_txid(i: &Value, seal: &Value) -> Option<String> {
    if let Some(id) = i["use_txid"].as_str() {
        return Some(id.into());
    }
    i["chain"]["txs"]
        .as_object()?
        .iter()
        .find(|(_, tx)| {
            (tx["in_mempool"] == true || tx["mempool"] == true || tx["confirmed_height"].is_u64())
                && arr(&tx["inputs"]).iter().any(|input| {
                    input["prev_txid"] == seal["txid"] && input["prev_vout"] == seal["vout"]
                })
        })
        .map(|(txid, _)| txid.clone())
}
pub(super) fn child_anchor(
    i: &Value,
    parent: &Value,
    child: &Value,
    proof: &Value,
    j: &mut Journal,
) -> Check {
    let row = super::delegated::row(parent, child)?;
    anchor(
        i,
        child,
        &parent["payload"]["issuer"],
        proof,
        j,
        Some((row.txid, row.vout)),
    )
}
pub(super) fn root_anchor(i: &Value, root: &Value, proof: &Value, j: &mut Journal) -> Check {
    anchor(i, root, &root["payload"]["issuer"], proof, j, None)
}
fn anchor(
    i: &Value,
    root: &Value,
    issuer: &Value,
    proof: &Value,
    j: &mut Journal,
    row: Option<(&str, u64)>,
) -> Check {
    let c = &i["chain"];
    let cfg = &i["executor_cfg"];
    let rp = &root["payload"];
    let gid = object_id(rp);

    let now = decision(i)?;
    let recent = c["blocks"]
        .get(need(&rp["recent_block"])?)
        .and_then(Value::as_u64);
    let mut q = json!({"chain":c,"name":issuer["name"],"expected_registration":issuer["registration"],"expected_owner_policy":issuer["owner_policy"],"risk_class":profile(i["invocation"]["payload"].get("action").unwrap_or(&i["action"])).map(|a|&a["risk_class"])});
    for k in [
        "risk_class",
        "enabled_modules",
        "pinned_network",
        "pinned_genesis",
        "origin_bundle",
        "origin_bundles_by_oid",
        "trusted_origin_issuer_pins",
    ] {
        if let Some(v) = i.get(k).or_else(|| i["bundle"].get(k)) {
            q[k] = v.clone()
        }
    }
    let tip = number(&c["tip_height"])?;
    let lower = number(&rp["not_before_height"])?;
    let upper = number(&rp["not_after_height"])?;
    let r = recent.ok_or("CHAIN_RECENCY_INVALID")?;
    if r > lower {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    if !(lower..upper).contains(&tip) || rp["not_after_unix"].as_u64().is_some_and(|u| now >= u) {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    let rev = &rp["revocation"];
    let seal = &rev["seal"];
    let req = rp["min_depth"].as_u64().unwrap_or(1).max(
        i["operator_min_depth"]
            .as_u64()
            .unwrap_or_else(|| cfg["operator_min_depth"].as_u64().unwrap_or(1)),
    );
    if rev["mode"] == "window_only" {
        if proof.get("issuance_txid").is_some() {
            return Err("WIRE_MEMBER".into());
        }
        if row.is_some()
            || rp.get("delegate").is_some()
            || upper.saturating_sub(lower) > 12
            || arr(&rp["capabilities"])
                .iter()
                .any(|cap| profile(&cap["action"]).is_none_or(|a| a["require_seal"] == true))
        {
            return Err("GRANT_SEAL_REQUIRED".into());
        }
        if !flag(
            i,
            "allow_window_only",
            flag(cfg, "allow_window_only", false),
        ) {
            return Err("GRANT_SEAL_REQUIRED".into());
        }
        if lower - r > 432 {
            return Err("CHAIN_RECENCY_INVALID".into());
        }
        let issuer_tip = origin::resolve(&q)?;
        let ttl = if c["network"] == "regtest" { 30 } else { 36000 };
        if upper > issuer_tip.height.saturating_add(ttl) {
            return Err("GRANT_WINDOW_CLOSED".into());
        }
        return Ok(());
    }
    let anchor = proof["issuance_txid"]
        .as_str()
        .and_then(|s| c["txs"].get(s))
        .ok_or("CHAIN_FRAME_INVALID")?;
    let frame = ledger::frame_from_tx(anchor)?;
    let mut prep = json!({"type":"seallink-issuance/1","genesis":rp["genesis"],"grant_id":gid,"grant_content_addr":object_id(root)});
    if let Some(cid) = rp.get("contract_id") {
        prep["contract_id"] = cid.clone();
    }
    let digest = hex::encode(primitives::signing_digest(&prep));
    match frame["action"].as_str() {
        Some("0x01") if frame["commitment"] == digest => {}
        Some("0x02")
            if row.is_none()
                && proof["batch_proof"]["leaf_digest"] == digest
                && ledger::batch_verify(
                    &proof["batch_proof"],
                    frame["commitment"].as_str().unwrap_or(""),
                ) => {}
        _ => return Err("CHAIN_FRAME_INVALID".into()),
    }
    if rp.get("contract_id").is_some() && !anchor["block_time"].is_u64() {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    let ah = anchor["confirmed_height"]
        .as_u64()
        .ok_or("CHAIN_DEPTH_INSUFFICIENT")?;
    if r >= ah || ah - r > 432 {
        return Err("CHAIN_RECENCY_INVALID".into());
    }
    let seal_h = c["txs"][need(&seal["txid"])?]["confirmed_height"]
        .as_u64()
        .ok_or("CHAIN_TX_CONSTRUCTION")?;
    if seal_h > ah {
        return Err("CHAIN_TX_CONSTRUCTION".into());
    }
    let mut at = q.clone();
    at["at_height"] = json!(ah);
    if let Some(name) = issuer["name"].as_str() {
        let line = &c["names"][name];
        if line["registration"] == issuer["registration"]
            && arr(&line["updates"])
                .first()
                .and_then(|u| u["confirmed_height"].as_u64())
                .is_some_and(|h| ah < h)
        {
            return Err("GRANT_WINDOW_CLOSED".into());
        }
    }
    let at_registration = origin::resolve(&at)?;
    let expiry = at_registration
        .height
        .saturating_add(if c["network"] == "regtest" { 30 } else { 36000 });
    if upper > expiry {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    let seal_tx = &c["txs"][need(&seal["txid"])?];
    ledger::witness_profile(c, seal_tx)?;
    ledger::funding_heights(c, seal_tx, seal_h, &[])?;
    ledger::witness_profile(c, anchor)?;
    let link_out = number(&seal["vout"])?
        .checked_add(1)
        .ok_or("CHAIN_TX_CONSTRUCTION")?;
    if !arr(&anchor["inputs"])
        .iter()
        .any(|input| input["prev_txid"] == seal["txid"] && input["prev_vout"] == link_out)
    {
        return Err("CHAIN_TX_CONSTRUCTION".into());
    }
    let mut exceptions = vec![(need(&seal["txid"])?, link_out)];
    if let Some(row) = row {
        exceptions.push(row)
    }
    ledger::funding_heights(c, anchor, ah, &exceptions)?;
    if anchor["block_hash"]
        .as_str()
        .and_then(|h| c["blocks"][h].as_u64())
        != Some(ah)
        || tip < ah
        || tip - ah + 1 < req
    {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    let mut sctx = q.clone();
    sctx["seal"] = seal.clone();
    sctx["required_depth"] = req.into();
    let single = rev["kind"] == "single_use";
    if single {
        sctx["use_txid"] = json!(use_txid(i, seal));
        sctx["invocation_content_addr"] = object_id(&i["invocation"]).into();
    }
    if single {
        if let (Some((_, cutoff, _)), Some(utx)) = (
            j.boundary,
            sctx["use_txid"].as_str().and_then(|t| c["txs"].get(t)),
        ) {
            if utx["confirmed_height"]
                .as_u64()
                .is_some_and(|h| h <= cutoff)
            {
                return Err("SEAL_SPENT".into());
            }
        }
    }
    let verdict = ledger::run(if single { "single_use_seal" } else { "seal" }, &sctx);
    if matches!(&verdict,Err(e) if e=="SEAL_SPENT") {
        // Attribute the closure to the actual observed spender, never a supplied transaction ID.
        let spending = c["txs"]
            .as_object()
            .into_iter()
            .flatten()
            .find_map(|(txid, tx)| {
                if tx["in_mempool"] != true
                    && tx["mempool"] != true
                    && !tx["confirmed_height"].is_u64()
                {
                    return None;
                }
                arr(&tx["inputs"])
                    .iter()
                    .find(|input| {
                        input["prev_txid"] == seal["txid"] && input["prev_vout"] == seal["vout"]
                    })
                    .map(|input| (txid, tx, input))
            });
        let foreign = single
            && spending.is_some_and(|(id, tx, input)| {
                input["witness"]
                    .as_array()
                    .is_some_and(|w| w.len() == 3 && w[1] == "")
                    && ledger::witness_profile(c, tx).is_ok()
                    && ledger::frame_from_tx(tx).is_ok_and(|f| {
                        f["action"] == "0x11"
                            && (f["commitment"] != sctx["invocation_content_addr"]
                                || id != sctx["use_txid"].as_str().unwrap_or(""))
                    })
            });
        if !foreign {
            let subject = if rev["kind"] == "single_use" {
                json!({"subject_kind":"grant","subject_id":gid})
            } else {
                json!({"subject_kind":"seal","outpoint":{"txid":seal["txid"],"vout":seal["vout"]}})
            };
            let mut body = json!({"subject":subject,"cause":"SEAL_SPENT","observed_at":c["now"],"observed_height":c["tip_height"]});
            if let Some((id, _, _)) = spending {
                body["spend_txid"] = id.clone().into()
            }
            j.record_closure(&body)?;
        }
    }
    verdict?;
    Ok(())
}

pub(super) fn quota_amount(q: &Value, action: &Value, args: &Value, meta: &Value) -> Check<u64> {
    if action == "agent/session"
        && args["op"] == "halt"
        && (q["kind"] == "seallink/duration"
            || q["kind"] == "seallink/count" && q["unit"] == "starts")
    {
        return Ok(0);
    }
    let keys: &[&str] = match q["kind"].as_str() {
        Some("seallink/count") => &[],
        Some("seallink/bytes") => &["size_bytes", "max_output_bytes", "max_bytes"],
        Some("seallink/duration") => &["max_duration_sec", "max_wall_sec"],
        Some("seallink/tokens") => &["max_tokens"],
        Some("seallink/cost") => &["max_cost"],
        Some("seallink/coins") => &["amount"],
        _ => return Err("QUOTA_EXCEEDED".into()),
    };
    Ok(if keys.is_empty() {
        1
    } else {
        let n = keys
            .iter()
            .find_map(|k| args.get(k))
            .and_then(unsigned)
            .ok_or("QUOTA_EXCEEDED")?;
        if q["kind"] == "seallink/bytes"
            && meta
                .get("size_bytes")
                .is_some_and(|actual| unsigned(actual).is_none_or(|size| size > n))
        {
            return Err("QUOTA_EXCEEDED".into());
        }
        n
    })
}

#[allow(clippy::too_many_arguments)]
fn reserve_lines(
    i: &Value,
    j: &Journal,
    p: &Value,
    action: &Value,
    cap: &Value,
    root: &Value,
    leaf: &Value,
    row_cap: Option<&Value>,
    tip: u64,
    now: u64,
) -> Check<Vec<Value>> {
    let quotas = arr(&cap["quotas"]);
    let rp = &root["payload"];
    let lp = &leaf["payload"];
    let matches = |q: &Value, other: &Value| {
        ["kind", "resource", "unit", "window"]
            .iter()
            .all(|k| q[*k] == other[*k])
    };
    for req in arr(&action["required_quotas"]) {
        let wanted = if req["resource"] == "{target}" {
            &p["target"]
        } else {
            &req["resource"]
        };
        let present = |q: &Value| {
            q["kind"] == req["kind"] && q["unit"] == req["unit"] && &q["resource"] == wanted
        };
        if !quotas.iter().any(present)
            || row_cap.is_some_and(|rc| !arr(&rc["quotas"]).iter().any(present))
        {
            return Err("QUOTA_EXCEEDED".into());
        }
    }
    let mut lines = vec![];
    let mut checks = vec![];
    for q in quotas {
        let key = object_id(&json!([q["kind"], q["resource"], q["unit"], q["window"]]));
        let n = quota_amount(q, &p["action"], &p["arguments"], &i["actual_message_meta"])?;
        let max = unsigned(&q["max"]).ok_or("WIRE_MEMBER")?;
        let pool = if row_cap.is_none() {
            arr(&rp["delegate"]["pools"])
                .iter()
                .find(|v| matches(q, v))
                .and_then(|v| unsigned(&v["max"]))
                .unwrap_or(0)
        } else {
            0
        };
        let mut accounts = vec![("own", lp, max.saturating_sub(pool))];
        if let Some(rc) = row_cap {
            if let Some(rq) = arr(&rc["quotas"]).iter().find(|v| matches(q, v)) {
                accounts.push(("row", rp, unsigned(&rq["max"]).ok_or("WIRE_MEMBER")?));
            }
        }
        for (account, owner, max) in accounts {
            let gid = object_id(owner);
            let is_row = account == "row";
            let scope = if is_row {
                format!("row:{gid}:{}", number(&lp["parent"]["ordinal"])?)
            } else {
                format!("own:{gid}")
            };
            let window = need(&q["window"])?;
            let anchor = number(&owner["not_before_height"])?;
            let bucket = if window == "term" {
                "term".to_owned()
            } else {
                let (unit, num) = window.split_once(':').ok_or("WIRE_MEMBER")?;
                let width = num
                    .parse::<u64>()
                    .ok()
                    .filter(|v| *v > 0)
                    .ok_or("WIRE_MEMBER")?;
                match unit {
                    "blocks" => format!(
                        "blk:{}",
                        anchor
                            + tip.checked_sub(anchor).ok_or("GRANT_WINDOW_CLOSED")? / width * width
                    ),
                    "seconds" => {
                        if j.watermarks.get(&key).is_some_and(|t| now < *t) {
                            return Err("QUOTA_CLOCK_REGRESSION".into());
                        }
                        format!("sec:{}", now / width * width)
                    }
                    _ => return Err("WIRE_MEMBER".into()),
                }
            };
            let used = j
                .balances
                .get(&(scope, key.clone(), bucket.clone()))
                .copied()
                .unwrap_or(0);
            checks.push((used, n, max));
            let mut line = json!({"account":account,"grant_id":gid,"quota_kind":q["kind"],"resource":q["resource"],"unit":q["unit"],"window":window,"bucket_id":bucket,"amount":n.to_string()});
            if is_row {
                line["row_ordinal"] = lp["parent"]["ordinal"].clone();
            }
            if n == 0 && p["action"] == "agent/session" && p["arguments"]["op"] == "halt" {
                let limit_cap = if is_row { row_cap.unwrap() } else { cap };
                let start_ceiling = arr(&limit_cap["quotas"])
                    .iter()
                    .find(|start| {
                        start["kind"] == "seallink/count"
                            && start["unit"] == "starts"
                            && start["resource"] == q["resource"]
                            && start["window"] == q["window"]
                    })
                    .and_then(|start| {
                        let allocated = if !is_row && row_cap.is_none() {
                            arr(&rp["delegate"]["pools"])
                                .iter()
                                .find(|pool| matches(start, pool))
                                .and_then(|pool| unsigned(&pool["max"]))
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        unsigned(&start["max"]).map(|max| max.saturating_sub(allocated))
                    })
                    .unwrap_or(0)
                    .max(1);
                let previous = j.halt_count(&line);
                checks.push((previous, 1, start_ceiling));
            }
            lines.push(line);
        }
    }
    if checks
        .iter()
        .any(|(used, n, max)| used.checked_add(*n).is_none_or(|v| v > *max))
    {
        return Err("QUOTA_EXCEEDED".into());
    }
    Ok(lines)
}

#[cfg(test)]
mod window_tests {
    use super::*;
    #[test]
    fn duration_only_halt_has_one_reservation_per_bucket() {
        let cap = json!({"action":"agent/session","target":"station:id/example:1","quotas":[{
            "kind":"seallink/duration","resource":"station:id/example:1","unit":"seconds","window":"seconds:60","max":"86400"}]});
        let grant = json!({"payload":{"capabilities":[cap],"not_before_height":1}});
        let payload =
            json!({"action":"agent/session","target":cap["target"],"arguments":{"op":"halt"}});
        let mut journal =
            Journal::from_seed(&json!({"journal_id":"77".repeat(32)}), &json!({})).unwrap();
        let lines = |j: &Journal, at| {
            reserve_lines(
                &Value::Null,
                j,
                &payload,
                &Value::Null,
                &cap,
                &grant,
                &grant,
                None,
                80,
                at,
            )
        };
        let first = lines(&journal, 120).unwrap();
        assert_eq!(first[0]["amount"], "0");
        let body = json!({"invocation_id":"22".repeat(32),"grant_id":object_id(&grant["payload"]),"action":"agent/session","op":"halt",
            "nonce":"33".repeat(32),"expires_at":500,"recorded_at":120,"reservations":first});
        journal.append("reservation", &body).unwrap();
        assert_eq!(lines(&journal, 179).unwrap_err(), "QUOTA_EXCEEDED");
        assert!(lines(&journal, 180).is_ok());
    }

    #[test]
    fn select_capability_by_signed_predicates_and_host_metadata() {
        let cap = |folder: &str| json!({"action":"mail/read","target":"m","where":{"folder":{"eq":folder}}});
        let candidates = [cap("inbox"), cap("archive")];
        let folder = json!({"folder":"archive"});
        let action = json!("mail/read");
        let target = json!("m");
        assert_eq!(
            matched_capabilities(&candidates, &action, &target, &folder, &folder),
            Ok(vec![&candidates[1]])
        );
        assert_eq!(
            matched_capabilities(
                &candidates,
                &action,
                &target,
                &folder,
                &json!({"folder":"inbox"})
            ),
            Err("INVOKE_CONSTRAINT_FAILED".into())
        );
    }

    #[test]
    fn profile_quota_amounts_use_exact_integer_bindings() {
        let count = json!({"kind":"seallink/count","unit":"starts"});
        assert_eq!(
            quota_amount(
                &count,
                &json!("agent/session"),
                &json!({"op":"checkpoint"}),
                &Value::Null
            ),
            Ok(1)
        );
        let bytes = json!({"kind":"seallink/bytes"});
        for invalid in [
            json!("03"),
            json!("+3"),
            json!(-3),
            json!("18446744073709551616"),
        ] {
            assert_eq!(
                quota_amount(
                    &bytes,
                    &json!("mail/read"),
                    &json!({"max_bytes":"4"}),
                    &json!({"size_bytes":invalid})
                ),
                Err("QUOTA_EXCEEDED".into())
            );
        }
        let cost = json!({"kind":"seallink/cost"});
        assert_eq!(
            quota_amount(
                &cost,
                &json!("agent/tool"),
                &json!({"max_cost":"12000000000000000000"}),
                &Value::Null
            ),
            Ok(12000000000000000000)
        );
        assert_eq!(
            quota_amount(
                &cost,
                &json!("agent/tool"),
                &json!({"max_cost":"1.5"}),
                &Value::Null
            ),
            Err("QUOTA_EXCEEDED".into())
        );
    }
    // At §4 step 10b the same valid, signed ephemeral grant is allowed under local policy.
    // Adding an issuance locator at this stage is rejected even when the policy opts in.
    #[test]
    fn window_only_rejects_an_issuance_locator() {
        let doc: Value =
            serde_json::from_str(include_str!("../../tests/data/security-cases.json")).unwrap();
        let i = &doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "d20-fix20-window-only-positive-admit")
            .unwrap()["inputs"];
        let proof = &i["invocation"]["payload"]["proof_path"][0];
        let grants = &i["bundle"]["grants"];
        let g = if let Some(a) = grants.as_array() {
            &a[0]
        } else {
            &grants[proof["grant_id"].as_str().unwrap()]
        };
        assert_eq!(g["payload"]["revocation"]["mode"], "window_only");
        let mut j = Journal::from_seed(&i["journal"], i).unwrap();
        assert_eq!(root_anchor(i, g, proof, &mut j), Ok(()));
        let mut wrong = proof.clone();
        wrong["issuance_txid"] = json!("ab".repeat(32));
        assert_eq!(root_anchor(i, g, &wrong, &mut j), Err("WIRE_MEMBER".into()));
        let mut disabled = i.clone();
        disabled["allow_window_only"] = false.into();
        assert_eq!(
            root_anchor(&disabled, g, proof, &mut j),
            Err("GRANT_SEAL_REQUIRED".into())
        );
    }
}
