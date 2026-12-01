use super::*;
use crate::{identity, ledger, origin, schema};
use std::sync::LazyLock;

static ACTIONS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../registry/actions.json")).unwrap()
});
pub(super) fn action<'a>(i: &'a Value, name: &str) -> Option<&'a Value> {
    i["executor_cfg"]["action_profiles"].get(name).or_else(|| {
        list(&ACTIONS["actions"])
            .iter()
            .find(|a| a["action"] == name)
    })
}
pub(super) fn pin_chain(p: &Value, i: &Value) -> R<()> {
    let (n, g) = chain(i);
    if p["network"] != n || p.get("genesis").is_some_and(|v| v != g) {
        return Err(refusal("CHAIN_MISMATCH"));
    }
    Ok(())
}
fn one(k: &Value, alg: &Value) -> Value {
    let mut p = json!({"m":1,"pks":[k]});
    if !alg.is_null() && alg != "bip340" {
        p["alg"] = alg.clone();
    }
    p
}
pub(super) fn resolved(i: &Value, pin: &Value) -> R<identity::Resolved> {
    check(identity::resolve(
        i,
        st(&pin["name"]),
        &pin["registration"],
        &pin["owner_policy"],
        None,
    ))
}
pub(super) fn origin_gate(i: &Value, r: &identity::Resolved, pin: &Value) -> R<()> {
    if let Some(oid) = r.origin.as_deref() {
        origin::actor(i, pin, Some(oid), None, true)?;
    }
    Ok(())
}
fn checked_time(p: &Value, now: u64) -> R<()> {
    if nums(&p["iat"]) > now || now >= nums(&p["exp"]) {
        return Err(refusal("INVOKE_TIME_INVALID"));
    }
    Ok(())
}
pub(super) fn recipient(i: &Value, r: &Value, env: &Value, seed: &mut Value) -> R<()> {
    let policy = &env["signatures"]["policy"];
    let mode = st(&r["mode"]);
    let proof = &i["bundle"]["recipient_auth_proof"];
    let entry = match mode {
        "key" | "group" => r,
        "name" => {
            if policy["m"] != 1 || list(&policy["pks"]).len() != 1 {
                return Err(refusal("WIRE_SIGNATURE"));
            }
            let who = resolved(i, r)?;
            origin_gate(i, &who, r)?;
            let manifest = check(identity::manifest(
                i,
                &who,
                &i["bundle"]["recipient_manifest"],
                seed,
            ))?;
            check(identity::set(i, "auth", proof, &who, &manifest))?;
            &proof["entry"]
        }
        _ => return Err(refusal("WIRE_MEMBER")),
    };
    let mut expected = if mode == "group" {
        r["threshold"].clone()
    } else {
        one(&entry["key"], &entry["alg"])
    };
    if let Some(v) = entry.get("rp_id") {
        expected["rp_id"] = v.clone();
    }
    let mut actual = policy.clone();
    if expected.get("alg").is_none() && actual["alg"] == "bip340" {
        actual.as_object_mut().unwrap().remove("alg");
    }
    if actual != expected {
        return Err(refusal("WIRE_SIGNATURE"));
    }
    let pres = entry["presence"].as_str();
    let level = match pres {
        Some("uv") => 3,
        Some("up") => 2,
        Some("declared") => 1,
        _ => 0,
    };
    if nums(&r["min_presence"]) > level {
        return Err(refusal("AUTH_KEY_UNPINNED"));
    }
    let cfg = &i["executor_cfg"];
    let hosts = list(
        cfg.get("expected_hosts")
            .unwrap_or(&i["bundle"]["expected_hosts"]),
    )
    .iter()
    .filter_map(Value::as_str)
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let origins = list(&i["allowed_fido2_origins"])
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    check(wire::verify_envelope_hosts(
        env,
        cfg["expected_rp_id"].as_str(),
        &hosts,
        &origins,
        pres,
    ))
}
pub(super) fn anchor(i: &Value, env: &Value, path: &Value, required: u64) -> R<u64> {
    let c = &i["chain"];
    let p = &env["payload"];
    let tx = &c["txs"][st(&path["issuance_txid"])];
    let h = tx["confirmed_height"]
        .as_u64()
        .ok_or_else(|| refusal("CHAIN_DEPTH_INSUFFICIENT"))?;
    let frame = check(ledger::frame_in(tx))?.ok_or_else(|| refusal("CHAIN_FRAME_INVALID"))?;
    let mut prep = json!({"type":"seallink-issuance/1","genesis":p["genesis"],"grant_id":oid(p),"grant_content_addr":oid(env)});
    if let Some(cid) = p.get("contract_id") {
        prep["contract_id"] = cid.clone();
    }
    let hash = wire::hex(&wire::tagged("seallink-issuance/1", &wire::jcs(&prep)));
    match st(&frame["action"]) {
        "0x01" if frame["commitment"] == hash.as_str() => {}
        "0x02" if p["parent"].is_null() => check(ledger::batch_proof(
            &path["batch_proof"],
            &hash,
            st(&frame["commitment"]),
        ))?,
        _ => return Err(refusal("CHAIN_FRAME_INVALID")),
    }
    let recent = c["blocks"][st(&p["recent_block"])]
        .as_u64()
        .ok_or_else(|| refusal("CHAIN_RECENCY_INVALID"))?;
    if h <= recent || h - recent > 432 {
        return Err(refusal("CHAIN_RECENCY_INVALID"));
    }
    if p["revocation"]["construction"] != "W" {
        return Err(refusal("CHAIN_TX_CONSTRUCTION"));
    }
    let seal = &p["revocation"]["seal"];
    let txid = st(&seal["txid"]);
    let funding = &c["txs"][txid];
    let fh = funding["confirmed_height"]
        .as_u64()
        .ok_or_else(|| refusal("CHAIN_TX_CONSTRUCTION"))?;
    if fh > h {
        return Err(refusal("CHAIN_TX_CONSTRUCTION"));
    }
    check(ledger::profile_w(c, funding))?;
    check(ledger::profile_w(c, tx))?;
    let vout = nums(&seal["vout"]);
    let link = &funding["outputs"][(vout + 1).to_string()]["script_pubkey_hex"];
    let program = link
        .as_str()
        .and_then(wire::unhex)
        .ok_or_else(|| refusal("CHAIN_TX_CONSTRUCTION"))?;
    if !((program.len() == 22 && program[..2] == [0, 20])
        || (program.len() == 34 && program[..2] == [0, 32]))
    {
        return Err(refusal("CHAIN_TX_CONSTRUCTION"));
    }
    if list(&tx["inputs"])
        .iter()
        .any(|v| v["prev_txid"] == txid && v["prev_vout"].as_u64() == Some(vout))
    {
        return Err(refusal("CHAIN_TX_CONSTRUCTION"));
    }
    let mut linked = false;
    for input in list(&tx["inputs"]) {
        if input["prev_txid"] == txid && input["prev_vout"].as_u64() == Some(vout + 1) {
            linked = true;
        } else if !c["txs"][st(&input["prev_txid"])]["confirmed_height"]
            .as_u64()
            .is_some_and(|f| f < h)
        {
            return Err(refusal("CHAIN_TX_CONSTRUCTION"));
        }
    }
    if !linked {
        return Err(refusal("CHAIN_TX_CONSTRUCTION"));
    }
    if nums(&c["tip_height"]).saturating_add(1).saturating_sub(h) < required {
        return Err(refusal("CHAIN_DEPTH_INSUFFICIENT"));
    }
    Ok(h)
}
pub(super) fn validate_grant_life(
    i: &Value,
    g: &Value,
    path: &Value,
    inv: Option<&Value>,
) -> R<()> {
    let p = &g["payload"];
    let c = &i["chain"];
    let tip = nums(&c["tip_height"]);
    let now = nums(&c["now"]);
    let recent = c["blocks"][st(&p["recent_block"])]
        .as_u64()
        .ok_or_else(|| refusal("CHAIN_RECENCY_INVALID"))?;
    let first = nums(&p["not_before_height"]);
    let last = nums(&p["not_after_height"]);
    if recent > first {
        return Err(refusal("CHAIN_RECENCY_INVALID"));
    }
    if !(first..last).contains(&tip) || p["not_after_unix"].as_u64().is_some_and(|d| d <= now) {
        return Err(refusal("GRANT_WINDOW_CLOSED"));
    }
    if p["revocation"]["mode"] == "window_only" {
        if i["allow_window_only"] != true {
            return Err(refusal("GRANT_SEAL_REQUIRED"));
        }
        if tip.saturating_sub(recent) > 432 {
            return Err(refusal("CHAIN_RECENCY_INVALID"));
        }
        return Ok(());
    }
    let depth = 1
        .max(nums(&i["operator_min_depth"]))
        .max(nums(&p["min_depth"]));
    let h = anchor(i, g, path, depth)?;
    if p["issuer"].is_object() {
        let issuer = &p["issuer"];
        let at = check(identity::resolve(
            i,
            st(&issuer["name"]),
            &issuer["registration"],
            &issuer["owner_policy"],
            Some(h),
        ))?;
        if last > nums(&at.update["confirmed_height"]) + 36000 {
            return Err(refusal("GRANT_WINDOW_CLOSED"));
        }
    }
    if p["revocation"]["kind"] == "single_use" {
        let event = inv.ok_or_else(|| refusal("SESSION_INVALID"))?;
        let opts = json!({"seal":p["revocation"]["seal"],"use_txid":i["use_txid"],"invocation_content_addr":oid(event)});
        check(ledger::single_use(c, &opts, depth))
    } else {
        check(ledger::seal(c, &p["revocation"]["seal"], depth))
    }
}
fn op_key(op: &Value) -> String {
    format!("{}:{}", st(&op["txid"]), nums(&op["vout"]))
}
pub(super) fn stored_closures(
    i: &Value,
    j: &Journal,
    grants: &[&Value],
    _paths: &[Value],
) -> R<()> {
    let cls = &j.state["closures"];
    let root = &grants[0]["payload"];
    let role = &root["issuer"];
    for g in grants {
        let p = &g["payload"];
        if p["parent"].is_object() {
            let key = format!(
                "{}:{}",
                st(&p["parent"]["grant_id"]),
                nums(&p["parent"]["ordinal"])
            );
            if cls
                .get(&key)
                .or_else(|| cls.get(format!("row:{key}")))
                .is_some()
            {
                return Err(refusal("GRANT_ROW_STOPPED"));
            }
        }
    }
    let c = &i["chain"];
    let rbh = c["blocks"][st(&root["recent_block"])].as_u64();
    let live_height = c["tip_height"].as_u64();
    let ph = oid(&grants[0]["signatures"]["policy"]);
    for code in ["CRED_ISSUER_CLOSED", "NAME_ROLE_CHANGED"] {
        if let Some(m) = cls.as_object() {
            for (key, v) in m {
                let sub = &v["subject"];
                let same = sub["subject_kind"] == "role"
                    && sub["name"] == role["name"]
                    && sub["registration"] == role["registration"]
                    && sub["role"] == "grant"
                    && sub["policy_sha256"] == ph;
                if v["cause"] != code
                    || (!same
                        && key
                            != &format!(
                                "role:{code}:{}:{}:grant:{ph}",
                                st(&role["name"]),
                                op_key(&role["registration"])
                            ))
                {
                    continue;
                }
                let closed = if code == "CRED_ISSUER_CLOSED" {
                    sub["cutoff_height"]
                        .as_u64()
                        .is_none_or(|ch| live_height.is_none_or(|h| h >= ch))
                } else {
                    sub["retired_before_height"]
                        .as_u64()
                        .is_none_or(|r| rbh.is_none_or(|h| h < r))
                };
                if closed {
                    return Err(refusal(code));
                }
            }
        }
    }
    for g in grants {
        let p = &g["payload"];
        if p["revocation"]["mode"] != "seal" || p["revocation"]["kind"] == "single_use" {
            continue;
        }
        let key = op_key(&p["revocation"]["seal"]);
        if cls
            .get(&key)
            .or_else(|| cls.get(format!("seal:{key}")))
            .is_some()
        {
            return Err(refusal("SEAL_SPENT"));
        }
    }
    Ok(())
}
pub(super) fn issuer(i: &Value, env: &Value) -> R<identity::Resolved> {
    let paths = i["invocation"]["payload"]
        .get("proof_path")
        .or_else(|| i["session_open"]["payload"].get("proof_path"));
    let via = paths
        .and_then(|v| v.get(0))
        .and_then(|v| v["issuance_txid"].as_str())
        .or_else(|| i["peer_ctx"]["issuance_txid"].as_str());
    issuer_at(
        i,
        env,
        via.and_then(|id| i["chain"]["txs"][id]["confirmed_height"].as_u64()),
        None,
    )
}
pub(super) fn issuer_at(
    i: &Value,
    env: &Value,
    _anchored: Option<u64>,
    mut j: Option<&mut Journal>,
) -> R<identity::Resolved> {
    let p = &env["payload"];
    let pin = &p["issuer"];
    let mut opts = i.clone();
    for k in ["origin_bundle", "origin_bundles_by_oid", "manifests"] {
        if let Some(v) = i["bundle"].get(k) {
            opts[k] = v.clone();
        }
    }
    let who = resolved(&opts, pin)?;
    let h = i["chain"]["blocks"][st(&p["recent_block"])]
        .as_u64()
        .ok_or_else(|| refusal("CHAIN_RECENCY_INVALID"))?;
    opts["recent_block_height"] = json!(h);
    if p["guardian_context"].is_object() || env["guardian_approvals"].is_array() {
        if who.origin.as_deref() != p["guardian_context"]["origin_id"].as_str() {
            return Err(refusal("ORIGIN_UNVERIFIED"));
        }
        origin::guardian_approvals(&opts, pin, env, None)?;
        return Ok(who);
    }
    origin_gate(&opts, &who, pin)?;
    // Authenticate the historic issuer key before accepting either compromise or rotation evidence.
    let initial = check(identity::resolve(
        &opts,
        st(&pin["name"]),
        &pin["registration"],
        &pin["owner_policy"],
        Some(h),
    ))?;
    let policy = &env["signatures"]["policy"];
    check(identity::role(&opts, &initial, "grant", policy))?;
    check(wire::verify_envelope(env, None, &[], None))?;
    let eval = nums(&i["chain"]["tip_height"]);
    let ph = oid(policy);
    let updates = list(&i["chain"]["names"][st(&pin["name"])]["updates"]);
    let mut first_change = None;
    let mut cutoff = None;
    let mut prev = None;
    let first = updates
        .first()
        .and_then(|u| u["confirmed_height"].as_u64())
        .ok_or_else(|| refusal("NAME_HISTORY_UNAVAILABLE"))?;
    for u in updates {
        let at = nums(&u["confirmed_height"]);
        let entry = check(identity::parse_update(
            st(&pin["name"]),
            u,
            prev.as_ref(),
            first,
            true,
        ))?;
        if !entry.authored && at >= h {
            return Err(refusal("NAME_WRITER_UNVERIFIED"));
        }
        let role = &entry.value["link"]["grant"];
        let active = if let Some(pk) = role.as_str() {
            oid(&json!({"m":1,"pks":[pk]}))
        } else {
            st(&role["p"]).to_string()
        };
        if at > h && first_change.is_none() && active != ph {
            first_change = Some(at);
        }
        if let Some(frame) = &entry.frame {
            if frame["action"] == "0x0b" && frame["h_c"].as_u64().is_some_and(|n| eval >= n) {
                let prior = &u["prev_input"];
                let event = json!({"type":"seallink-credential-break/1","genesis":p["genesis"],
                    "issuer":{"name":pin["name"],"registration":pin["registration"]},"role":"grant","compromised_policy":policy,
                    "name_input":{"txid":prior["txid"],"vout":prior["vout"]},"h_c":frame["h_c"]});
                if wire::hex(&wire::tagged(
                    "seallink-credential-break/1",
                    &wire::jcs(&event),
                )) == st(&frame["commitment"])
                {
                    cutoff = Some(
                        cutoff.map_or(nums(&frame["h_c"]), |v: u64| v.min(nums(&frame["h_c"]))),
                    );
                }
            }
        }
        prev = Some(entry);
    }
    if let Some((code, field, value)) = cutoff
        .map(|v| ("CRED_ISSUER_CLOSED", "cutoff_height", v))
        .or_else(|| first_change.map(|v| ("NAME_ROLE_CHANGED", "retired_before_height", v)))
    {
        if let Some(j) = j.as_mut() {
            let mut subject = json!({"subject_kind":"role","name":pin["name"],"registration":pin["registration"],"role":"grant","policy_sha256":ph});
            subject[field] = json!(value);
            check(j.record_closure(&json!({"subject":subject,"cause":code,"observed_height":i["chain"]["tip_height"],"observed_at":i["chain"]["now"]})))?;
        }
        return Err(refusal(code));
    }
    check(identity::compromise(&opts, &who, "grant", policy, eval))?;
    check(identity::role(&opts, &who, "grant", policy))?;
    Ok(who)
}
pub(super) fn argument_schema(a: &Value, args: &Value) -> R<()> {
    if let Some(path) = a["args_schema"]
        .as_str()
        .and_then(|s| s.strip_prefix("schemas/"))
    {
        if let Some((file, def)) = path.split_once("#/$defs/") {
            if !schema::valid_def(file, def, args) {
                return Err(refusal("WIRE_MEMBER"));
            }
        }
    }
    Ok(())
}
fn nonces(j: &Journal, gid: &str, env: &Value) -> R<()> {
    let id = oid(&env["payload"]);
    let nonce = st(&env["payload"]["nonce"]);
    if let Some(settled) = j.state["settlements"].get(&id) {
        if settled["outcome"] == "uncertain" {
            return Err(Outcome::Value(json!("UNCERTAIN")));
        }
        if j.state["cached_receipts"].get(&id).is_none() {
            return Err(refusal("INVOKE_REPLAY"));
        }
        return Err(Outcome::Admit);
    }
    if j.state["reservations"].get(&id).is_some() {
        return Err(Outcome::Value(json!("UNCERTAIN")));
    }
    if j.state["grant_nonces"][gid]
        .get(nonce)
        .is_some_and(|v| v != id.as_str())
        || j.state["nonces"]
            .get(nonce)
            .is_some_and(|v| v != id.as_str())
    {
        return Err(refusal("INVOKE_REPLAY"));
    }
    Ok(())
}
pub(super) fn presented<'a>(i: &'a Value, ip: &Value) -> R<Vec<&'a Value>> {
    let mut map = std::collections::BTreeMap::new();
    let bundle = &i["bundle"];
    let grants = match &bundle["grants"] {
        Value::Array(a) => a.iter().collect::<Vec<_>>(),
        Value::Object(m) => m.values().collect(),
        _ => return Err(refusal("WIRE_MEMBER")),
    };
    for g in grants {
        check(wire::validate(g, Some("seallink-grant/1"), i))?;
        pin_chain(&g["payload"], i)?;
        map.insert(oid(&g["payload"]), g);
    }
    for field in ["contract", "framework_contract", "recipient_manifest"] {
        if let Some(obj) = bundle.get(field) {
            let typ = if field == "recipient_manifest" {
                "seallink-manifest/1"
            } else {
                "seallink-contract/1"
            };
            check(wire::validate(obj, Some(typ), i))?;
            pin_chain(obj.get("payload").unwrap_or(obj), i)?;
        }
    }
    if let Some(m) = bundle["manifests"].as_object() {
        for obj in m.values() {
            check(wire::validate(obj, Some("seallink-manifest/1"), i))?;
            pin_chain(obj, i)?;
        }
    }
    let mut ordered = vec![];
    for path in list(&ip["proof_path"]) {
        let grant = map
            .get(st(&path["grant_id"]))
            .ok_or_else(|| refusal("WIRE_MEMBER"))?;
        if ordered.is_empty() && !grant["payload"]["issuer"].is_object() {
            return Err(refusal("GRANT_NOT_DELEGABLE"));
        }
        ordered.push(*grant);
    }
    if ordered.is_empty() {
        return Err(refusal("WIRE_MEMBER"));
    }
    Ok(ordered)
}
pub(super) fn invoke(i: &Value, j: &mut Journal) -> R<()> {
    let c = &i["chain"];
    let cfg = &i["executor_cfg"];
    let env = &i["invocation"];
    let ip = &env["payload"];
    check(wire::validate(env, Some("seallink-invocation/1"), i))?;
    let a = action(i, st(&ip["action"])).unwrap_or(&Value::Null);
    argument_schema(a, &ip["arguments"])?;
    checked_time(ip, nums(&c["now"]))?;
    if ip["executor"]["name"] != cfg["name"] || ip["executor"]["key"] != cfg["key"] {
        return Err(refusal("GRANT_EXECUTOR_MISMATCH"));
    }
    pin_chain(ip, i)?;
    let grants = presented(i, ip)?;
    let mut opts = i.clone();
    opts["risk_class"] = a["risk_class"].clone();
    check(ledger::observe(&opts))?;
    check(j.continuity())?;
    let mut seed = j.seed();
    let leaf = *grants.last().ok_or_else(|| refusal("WIRE_MEMBER"))?;
    let p = &leaf["payload"];
    recipient(i, &p["recipient"], env, &mut seed)?;
    nonces(j, &oid(p), env)?;
    for g in &grants {
        if let Some(cl) = j.state["closures"].get(oid(&g["payload"])) {
            return Err(refusal(if cl["cause"] == "SINGLE_USE_CONSUMED" {
                "INVOKE_REPLAY"
            } else {
                "GRANT_CLOSED"
            }));
        }
    }
    stored_closures(i, j, &grants, list(&ip["proof_path"]))?;
    let root = grants[0];
    let rp = &root["payload"];
    if rp["issuer"]
        .get("role_policy")
        .is_some_and(|policy| policy != &root["signatures"]["policy"])
    {
        return Err(refusal("WIRE_SIGNATURE"));
    }
    let anchor_height =
        c["txs"][st(&ip["proof_path"][0]["issuance_txid"])]["confirmed_height"].as_u64();
    let issuer_res = issuer_at(i, root, anchor_height, Some(j))?;
    if rp["delegate"].is_object() {
        super::delegation::allocation(rp)?;
    }

    if p["contract_id"].is_string() {
        super::services::contract(i, j, root, &ip["proof_path"][0], &i["bundle"], true)?;
    } else if a["requires_contract"] == true {
        return Err(refusal("GRANT_CONTRACT_REQUIRED"));
    }
    if grants.len() > 1 {
        if rp["delegate"].is_null()
            || p["delegate"].is_object()
            || p["revocation"]["mode"] != "seal"
        {
            return Err(refusal("GRANT_NOT_DELEGABLE"));
        }
        super::delegation::verify(i, root, leaf, &ip["proof_path"][1], &mut seed)?;
    }
    for (g, path) in grants.iter().zip(list(&ip["proof_path"])) {
        if let Err(o) = validate_grant_life(i, g, path, Some(env)) {
            if o == refusal("SEAL_SPENT") {
                let rev = &g["payload"]["revocation"];
                let seal = &rev["seal"];
                let output =
                    &c["txs"][st(&seal["txid"])]["outputs"][nums(&seal["vout"]).to_string()];
                let observed = check(ledger::observed_spend(c, seal, output))?;
                let foreign = rev["kind"] == "single_use"
                    && observed.is_some_and(|(_, tx, input)| {
                        input["witness"][1] == ""
                            && ledger::frame_in(tx)
                                .ok()
                                .flatten()
                                .is_some_and(|f| f["action"] == "0x11")
                    });
                if !foreign {
                    let mut closure = json!({"subject":{"subject_kind":"grant","subject_id":oid(&g["payload"])},"cause":"SEAL_SPENT","observed_at":c["now"],"observed_height":c["tip_height"]});
                    if let Some((id, _, _)) = observed {
                        closure["spend_txid"] = json!(id);
                    }
                    check(j.record_closure(&closure))?;
                }
            }
            return Err(o);
        }
    }
    let cap = target(i, &grants, &issuer_res, ip, &mut seed)?;
    let target = st(&ip["target"]);
    opts["rebracket"] = json!(true);
    check(ledger::observe(&opts))?;
    let decision = c["rebracket_tip"]["now"]
        .as_u64()
        .unwrap_or(nums(&c["now"]));
    checked_time(ip, decision)?;
    if p["not_after_unix"].as_u64().is_some_and(|t| t <= decision) {
        return Err(refusal("GRANT_WINDOW_CLOSED"));
    }
    if grants.iter().any(|g| {
        g["payload"]["not_after_unix"]
            .as_u64()
            .is_some_and(|v| v <= decision)
    }) || ["contract", "framework_contract"].iter().any(|k| {
        i["bundle"][k]["window"]["not_after_unix"]
            .as_u64()
            .is_some_and(|v| v <= decision)
    }) {
        return Err(refusal("GRANT_WINDOW_CLOSED"));
    }
    let quotas = list(&cap["quotas"]);
    for q in list(&a["required_quotas"]) {
        if !quotas
            .iter()
            .any(|x| x["kind"] == q["kind"] && x["unit"] == q["unit"] && x["resource"] == target)
        {
            return Err(refusal("QUOTA_EXCEEDED"));
        }
    }

    check(j.apply_new_entries(&seed))?;
    let reserve_lines = super::meter::reserve(i, j, &grants, cap, decision)?;
    let mut reserve = json!({"invocation_id":oid(ip),"grant_id":oid(p),"action":ip["action"],"nonce":ip["nonce"],"expires_at":ip["exp"],"recorded_at":decision,"reservations":reserve_lines});
    if p["revocation"]["kind"] == "single_use" {
        reserve["single_use"] = json!(true);
        reserve["use_txid"] = i["use_txid"].clone();
    }
    if let Some(r) = i["write_race"].as_str() {
        match r {
            "fence" => return check(j.stale_writer_probe()),
            "drift" => return Err(refusal("JOURNAL_LOST")),
            "oversized_entry" | "value_err" => {
                reserve["oversized"] = json!("x".repeat(65536));
            }
            _ => return Err(pending("unknown journal write fault")),
        }
    }
    check(j.append("reservation", &reserve))
}

pub(super) fn target_binding<'a>(
    i: &Value,
    grants: &[&'a Value],
    issuer_res: &identity::Resolved,
    ip: &Value,
    seed: &mut Value,
) -> R<&'a Value> {
    let cfg = &i["executor_cfg"];
    let a = action(i, st(&ip["action"])).unwrap_or(&Value::Null);
    let rp = &grants.first().ok_or_else(|| refusal("WIRE_MEMBER"))?["payload"];
    let p = &grants.last().ok_or_else(|| refusal("WIRE_MEMBER"))?["payload"];
    let dynamic = &p["executor_ref"];
    if !dynamic.is_null() {
        if !p["delegate"].is_null()
            || p["revocation"]["kind"] == "single_use"
            || list(&p["capabilities"]).iter().any(|cap| {
                let profile = action(i, st(&cap["action"]));
                !list(&cap["quotas"]).is_empty()
                    || profile.is_none_or(|ap| {
                        ap["allows_executor_ref"] != true || ap["external_mutation"] == true
                    })
            })
        {
            return Err(refusal("GRANT_EXECUTOR_REF_FORBIDDEN"));
        }
        if dynamic["provider_of"] != p["issuer"]["name"] {
            return Err(refusal("GRANT_TARGET_UNAUTHORIZED"));
        }
    } else if p["executor"] != ip["executor"] {
        return Err(refusal("GRANT_EXECUTOR_MISMATCH"));
    }
    if a.is_null()
        || cfg["actions"]
            .as_array()
            .is_some_and(|x| !x.contains(&ip["action"]))
    {
        return Err(refusal("INVOKE_ACTION_DENIED"));
    }
    if a["mechanical"] == true
        && grants
            .iter()
            .any(|g| g["payload"].get("terms_text").is_some())
    {
        return Err(refusal("GRANT_TEXT_FORBIDDEN"));
    }
    if !list(&p["capabilities"])
        .iter()
        .any(|cap| cap["action"] == ip["action"])
    {
        return Err(refusal("INVOKE_ACTION_DENIED"));
    }
    let target = st(&ip["target"]);
    if target.starts_with("station:") {
        let parts = target.split(':').collect::<Vec<_>>();
        let allowed = |who: &Value| {
            who["name"] == rp["issuer"]["name"]
                && who["registration"] == rp["issuer"]["registration"]
                && who["owner_policy"] == rp["issuer"]["owner_policy"]
        };
        if parts.len() != 3
            || parts[1] != st(&cfg["name"])
            || !allowed(&cfg["pin"])
                && !list(&cfg["station_slot_bindings"][target])
                    .iter()
                    .any(allowed)
        {
            return Err(refusal("GRANT_TARGET_UNAUTHORIZED"));
        }
        if !dynamic.is_null() {
            return Err(pending("station provider resolution"));
        }
    } else if target.starts_with("mailbox:") {
        let parts = target.split(':').collect::<Vec<_>>();
        if parts.len() != 3
            || parts[1] != rp["issuer"]["name"].as_str().unwrap_or("")
            || (!dynamic.is_null() && dynamic["label"] != parts[2])
        {
            return Err(refusal("GRANT_TARGET_UNAUTHORIZED"));
        }
        let mut ctx = i.clone();
        ctx["manifests"] = i["bundle"]["manifests"].clone();
        if parts[1] != st(&cfg["name"]) || !dynamic.is_null() {
            let m = check(identity::manifest(&ctx, issuer_res, &Value::Null, seed))?;
            let provider = list(&m["providers"])
                .iter()
                .find(|x| x["label"] == parts[2] && x["service_type"] == "mail")
                .ok_or_else(|| refusal("SERVICE_PROVIDER_UNBOUND"))?;
            if cfg["pin"] != provider["provider"] {
                return Err(refusal("SERVICE_PROVIDER_UNBOUND"));
            }
            let pr = resolved(i, &provider["provider"])?;
            origin_gate(i, &pr, &provider["provider"])?;
            if !dynamic.is_null() {
                let m = check(identity::manifest(&ctx, &pr, &Value::Null, seed))?;
                if m["service"]["receipt_key"] != cfg["key"] || pr.name != st(&cfg["name"]) {
                    return Err(refusal("GRANT_EXECUTOR_MISMATCH"));
                }
            }
            let binding = &cfg["mailbox_bindings"][target];
            if binding["name"] != rp["issuer"]["name"]
                || binding["registration"] != rp["issuer"]["registration"]
            {
                return Err(refusal("GRANT_TARGET_UNAUTHORIZED"));
            }
        }
    } else if target.starts_with("ward:") && ip["action"] == "agent/guardian-message" {
        let pin = cfg["pinned_ward_origin_id"]
            .as_str()
            .ok_or_else(|| refusal("ORIGIN_UNVERIFIED"))?;
        if !rp["guardian_context"].is_object() {
            return Err(refusal("WARD_AUTONOMOUS_FORBIDDEN"));
        }
        if target != format!("ward:{pin}") || rp["guardian_context"]["origin_id"] != pin {
            return Err(refusal("GRANT_TARGET_UNAUTHORIZED"));
        }
        let args = &ip["arguments"];
        if args["revision"] != rp["guardian_context"]["revision"] {
            return Err(refusal("GUARDIAN_QUORUM_UNMET"));
        }
        if args["origin_id"] != pin
            || args["subject_ward_name"] != rp["guardian_context"]["ward_name"]
            || i["raw_message_hex"]
                .as_str()
                .and_then(wire::unhex)
                .map(|b| wire::hex(&wire::sha(&b)))
                .as_deref()
                != args["message_sha256"].as_str()
        {
            return Err(refusal("INVOKE_CONSTRAINT_FAILED"));
        }
    } else {
        return Err(refusal("GRANT_TARGET_UNAUTHORIZED"));
    }
    let cap = list(&p["capabilities"])
        .iter()
        .find(|cap| cap["action"] == ip["action"] && cap["target"] == target)
        .ok_or_else(|| refusal("INVOKE_CONSTRAINT_FAILED"))?;
    Ok(cap)
}
pub(super) fn target<'a>(
    i: &Value,
    grants: &[&'a Value],
    issuer_res: &identity::Resolved,
    ip: &Value,
    seed: &mut Value,
) -> R<&'a Value> {
    let cap = target_binding(i, grants, issuer_res, ip, seed)?;
    if let Some(w) = cap["where"].as_object() {
        for (k, pred) in w {
            let args = &ip["arguments"];
            let meta = &i["actual_message_meta"];
            if matches!(ip["action"].as_str(), Some("mail/read" | "mail/list"))
                && matches!(k.as_str(), "folder" | "max_bytes" | "sender_domain")
            {
                let mkey = if k == "max_bytes" { "size_bytes" } else { k };
                if ip["action"] == "mail/read" || meta.get(mkey).is_some() {
                    let sv = meta
                        .get(mkey)
                        .ok_or_else(|| refusal("INVOKE_CONSTRAINT_FAILED"))?;
                    if !crate::constraints::matches(pred, sv) {
                        return Err(refusal("INVOKE_CONSTRAINT_FAILED"));
                    }
                    if k == "max_bytes"
                        && args.get(k).is_some_and(|a| {
                            a.as_str()
                                .and_then(|a| a.parse::<u64>().ok())
                                .is_none_or(|a| {
                                    sv.as_u64()
                                        .or_else(|| sv.as_str()?.parse().ok())
                                        .is_none_or(|b| a < b)
                                })
                        })
                    {
                        return Err(refusal("INVOKE_CONSTRAINT_FAILED"));
                    }
                    if ip["action"] == "mail/read" && k != "folder" && args.get(k).is_none() {
                        continue;
                    }
                }
            }
            if !args
                .get(k)
                .is_some_and(|v| crate::constraints::matches(pred, v))
            {
                return Err(refusal("INVOKE_CONSTRAINT_FAILED"));
            }
        }
    }
    Ok(cap)
}
