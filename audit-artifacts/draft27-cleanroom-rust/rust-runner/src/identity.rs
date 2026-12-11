use crate::{
    journal::Journal,
    ledger, origin,
    primitives::{check_set, jcs, object_id, signing_digest, tagged},
    unsupported, wire, Outcome, MAIN_GENESIS,
};
use serde_json::{json, Value};

pub(crate) fn check_object(v: &Value, ty: &str, i: &Value) -> Result<(), String> {
    wire::run(&json!({"object":v,"expected_type":ty,"enabled_modules":i["enabled_modules"],
        "allowed_fido2_origins":i["allowed_fido2_origins"],"allow_localhost_fido2": i["allow_localhost_fido2"] == true})).map(|_| ())
}
pub(crate) fn chain_binding(p: &Value, i: &Value) -> Result<(), String> {
    let chain = &i["chain"];
    if chain.is_null() {
        return Err("CHAIN_UNHEALTHY".into());
    }
    let network = i["pinned_network"].as_str().unwrap_or("main");
    let genesis = i["pinned_genesis"].as_str().unwrap_or(MAIN_GENESIS);
    if p["network"] != network
        || chain["network"] != network
        || p["genesis"] != genesis
        || chain["genesis"] != genesis
    {
        return Err("CHAIN_MISMATCH".into());
    }
    Ok(())
}
fn check_key_separation(resolved: &origin::Resolved, key: &Value) -> Result<(), String> {
    let value = &resolved.value;
    let one = object_id(&json!({"m":1,"pks":[key]}));
    let mut owner_keys = Vec::new();
    origin::keys(&resolved.owner_policy, &mut owner_keys);
    if key.as_str().is_some_and(|k| owner_keys.contains(&k))
        || key
            .as_str()
            .is_some_and(|k| origin::nostr_keys(value).contains(k))
        || resolved
            .manifest
            .as_ref()
            .is_some_and(|m| &m["service"]["receipt_key"] == key)
    {
        return Err("NAME_VALUE_INVALID".into());
    }
    for role in ["cred", "grant", "notary", "release"] {
        let pin = &value["link"][role];
        if pin == key || pin["p"] == one {
            return Err("NAME_VALUE_INVALID".into());
        }
        if let Some(manifest) = &resolved.manifest {
            let policy = &manifest["role_policies"][role];
            if pin["p"] == object_id(policy)
                && policy["pks"]
                    .as_array()
                    .is_some_and(|keys| keys.contains(key))
            {
                return Err("NAME_VALUE_INVALID".into());
            }
        }
    }
    Ok(())
}
pub(crate) fn resolve_pin(
    i: &Value,
    name: &Value,
    pin: &Value,
    manifest: &Value,
    want_manifest: bool,
) -> Result<origin::Resolved, String> {
    resolve_capacity(i, name, pin, manifest, want_manifest, true)
}
fn resolve_capacity(
    i: &Value,
    name: &Value,
    pin: &Value,
    manifest: &Value,
    want_manifest: bool,
    forbid_ward: bool,
) -> Result<origin::Resolved, String> {
    let mut q = i.clone();
    q["name"] = name.clone();
    q["check_manifest"] = json!(want_manifest);
    q["record_head"] = json!(false);
    if !pin.is_null() {
        q["expected_owner_policy"] = pin["owner_policy"].clone();
        q["expected_registration"] = pin["registration"].clone();
    }
    if !manifest.is_null() {
        q["manifests"][name.as_str().ok_or("NAME_NOT_FOUND")?] = manifest.clone();
    }
    if forbid_ward {
        origin::resolve_party(&q)
    } else {
        origin::resolve(&q)
    }
}
pub(crate) fn credential_membership(
    i: &Value,
    kind: &str,
    name: &Value,
    pin: &Value,
    manifest: &Value,
    proof: &Value,
) -> Result<origin::Resolved, String> {
    membership_proof(i, kind, name, pin, manifest, proof, ProofUse::Credential)
}
pub(crate) fn live_seal(
    i: &Value,
    seal: &Value,
    journal: Option<&mut Journal>,
) -> Result<(), String> {
    let point = json!({"txid":seal["txid"],"vout":seal["vout"]});
    let subject = json!({"subject_kind":"seal","outpoint":point});
    let key = format!(
        "seal:{}:{}",
        seal["txid"].as_str().ok_or("WIRE_MEMBER")?,
        seal["vout"].as_u64().ok_or("WIRE_MEMBER")?
    );
    if i["journal"]["closures"][&key]["cause"] == "SEAL_SPENT"
        || i["journal"]["initial_entries"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|entry| {
                entry["kind"] == "closure"
                    && entry["body"]["cause"] == "SEAL_SPENT"
                    && entry["body"]["subject"] == subject
            })
        || journal
            .as_ref()
            .is_some_and(|j| j.closures.contains_key(&object_id(&subject)))
    {
        return Err("SEAL_SPENT".into());
    }
    let mut q = i.clone();
    q["seal"] = seal.clone();
    let result = ledger::run("seal", &q);
    if result.as_ref().is_err_and(|e| e == "SEAL_SPENT") {
        if let Some(j) = journal {
            j.record_closure(&json!({"subject":subject,"cause":"SEAL_SPENT","observed_height":i["chain"]["tip_height"],"observed_at":i["chain"]["now"]}))?;
        }
    }
    result.map(|_| ())
}
#[derive(Clone, Copy)]
enum ProofUse {
    Standalone,
    Authentication,
    OwnerCommand,
    Credential,
}

fn membership_proof(
    i: &Value,
    kind: &str,
    name: &Value,
    pin: &Value,
    manifest: &Value,
    proof: &Value,
    usage: ProofUse,
) -> Result<origin::Resolved, String> {
    let (stem, depth, code) = match kind {
        "auth" => ("auth", 16, "AUTH_KEY_UNPINNED"),
        "devices" => ("device", 16, "DEVICE_UNAUTHORIZED"),
        "certs" => ("cert", 20, "MANIFEST_MISMATCH"),
        "members" => ("member", 34, "MANIFEST_MISMATCH"),
        _ => return Err("WIRE_MEMBER".into()),
    };
    let code = if matches!(usage, ProofUse::Standalone) {
        "MANIFEST_MISMATCH"
    } else {
        code
    };
    let r = if matches!(usage, ProofUse::Authentication | ProofUse::OwnerCommand) {
        let mut q = i.clone();
        q["name"] = name.clone();
        q["check_manifest"] = true.into();
        q["record_head"] = false.into();
        if !pin.is_null() {
            q["expected_registration"] = pin["registration"].clone();
            q["expected_owner_policy"] = pin["owner_policy"].clone();
        }
        if !manifest.is_null() {
            q["manifests"][name.as_str().ok_or("NAME_NOT_FOUND")?] = manifest.clone();
        }
        origin::resolve_before_origin(&q)?
    } else {
        resolve_capacity(i, name, pin, manifest, true, kind != "certs")?
    };
    let m = r.manifest.as_ref().ok_or("MANIFEST_UNAVAILABLE")?;
    if proof.is_null() {
        return Err(code.into());
    }
    if !proof.as_object().is_some_and(|p| {
        p.len() == 3
            && ["entry", "head", "proof"]
                .iter()
                .all(|k| p.contains_key(*k))
    }) {
        return Err("WIRE_MEMBER".into());
    }
    let head = &proof["head"];
    let entry = &proof["entry"];
    let path = &proof["proof"];
    check_object(head, "seallink-set-head/1", i)?;
    check_object(entry, &format!("seallink-{stem}-entry/1"), i)?;
    wire::schema(
        "schemas/common.schema.json#/$defs/SetEntryMerkleProof",
        path,
    )?;
    let set = &m["sets"][kind];
    if set.is_null() {
        return Err(code.into());
    }
    let mismatch = if matches!(usage, ProofUse::Authentication) {
        "AUTH_KEY_UNPINNED"
    } else {
        "MANIFEST_MISMATCH"
    };
    if head["network"] != m["network"]
        || head["owner"] != m["owner"]
        || head["set_kind"] != kind
        || object_id(head) != set["sha256"].as_str().unwrap_or("")
        || set["seq"] != head["seq"]
        || entry["network"] != m["network"]
        || &entry["owner"] != name
        || path["steps"].as_array().map(Vec::len) != Some(depth)
    {
        return Err(mismatch.into());
    }
    let leaf = tagged(entry["type"].as_str().ok_or("WIRE_TYPE")?, &jcs(entry));
    if path["leaf_digest"] != hex::encode(leaf) || path["root"] != head["merkle_root"] {
        return Err(mismatch.into());
    }
    let mut hash = tagged("seallink-merkle-leaf/1", &leaf);
    for step in path["steps"].as_array().ok_or("WIRE_MEMBER")? {
        let sibling =
            hex::decode(step["hash"].as_str().ok_or("WIRE_MEMBER")?).map_err(|_| "WIRE_MEMBER")?;
        let pair = if step["side"] == "L" {
            [sibling.as_slice(), &hash].concat()
        } else {
            [hash.as_slice(), &sibling].concat()
        };
        hash = tagged("seallink-merkle-node/1", &pair);
    }
    if head["merkle_root"] != hex::encode(hash) {
        return Err(mismatch.into());
    }
    if !matches!(usage, ProofUse::Authentication)
        && matches!(kind, "auth" | "devices")
        && entry["alg"].as_str().unwrap_or("bip340") == "bip340"
    {
        check_key_separation(&r, &entry["key"])?
    }
    Ok(r)
}
fn bound_policy(policy: &Value, key: &Value, alg: &str, rp: &Value) -> bool {
    policy["pks"] == json!([key])
        && policy["m"] == 1
        && policy["alg"].as_str().unwrap_or("bip340") == alg
        && &policy["rp_id"] == rp
}
fn time(i: &Value) -> u64 {
    i["chain"]["now"].as_u64().unwrap_or(0)
}
fn require_journal(i: &Value) -> Result<Journal, String> {
    if i["journal"].is_null() {
        return Err("JOURNAL_LOST".into());
    }
    Journal::from_seed(&i["journal"], i)
}
pub(crate) fn live_journal<'a>(
    i: &Value,
    shared: Option<&'a mut Journal>,
    local: &'a mut Option<Journal>,
) -> Result<&'a mut Journal, String> {
    if let Some(j) = shared {
        j.check(false)?;
        Ok(j)
    } else {
        Ok(local.insert(require_journal(i)?))
    }
}
pub(crate) fn durable(runner: &str, i: &Value, j: &mut Journal) -> Outcome {
    match runner {
        "set_entry" => standalone_entry(i, Some(j)),
        "owner_command" => owner(i, Some(j)),
        "statement" => statement(i, Some(j)),
        "auth_upgrade" | "auth_challenge" => auth(runner, i, Some(j)),
        _ => Err(unsupported(runner)),
    }
}
fn verify_sig(env: &Value, ctx: &Value) -> Result<(), String> {
    let mut local = ctx.clone();
    for field in ["expected_rp_id", "expected_hosts", "allowed_fido2_origins"] {
        if local[field].is_null() {
            if let Some(value) = ctx["executor_cfg"].get(field) {
                local[field] = value.clone();
            }
        }
    }
    if local["expected_hosts"].is_null()
        && local["expected_origin_hosts"].is_null()
        && !local["expected_rp_id"].is_null()
    {
        local["expected_hosts"] = json!([local["expected_rp_id"]]);
    }
    if !check_set(&env["signatures"], &signing_digest(&env["payload"]), &local) {
        return Err("WIRE_SIGNATURE".into());
    }
    Ok(())
}
fn service_authority(service: &str, allow_http_localhost: bool) -> Option<(&str, &str, u16)> {
    if service.contains(['?', '#', '@', '\\'])
        || !service.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return None;
    }
    let (scheme, authority) = match service.split_once("://") {
        Some((scheme @ ("https" | "http"), rest)) => (scheme, rest.split('/').next()?),
        Some(_) => return None,
        None => ("https", service),
    };
    let (host, port) = match authority.split_once(':') {
        None => (authority, if scheme == "http" { 80 } else { 443 }),
        Some((h, p)) => {
            if p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (h, p.parse::<u16>().ok()?)
        }
    };
    (crate::primitives::valid_rp(host)
        && port > 0
        && (scheme == "https" || allow_http_localhost && host == "localhost"))
        .then_some((scheme, host, port))
}
fn auth(runner: &str, i: &Value, shared: Option<&mut Journal>) -> Outcome {
    let upgrade = runner == "auth_upgrade";
    let env = &i[if upgrade { "upgrade" } else { "challenge" }];
    let p = &env["payload"];
    let purpose = if upgrade {
        "auth-upgrade"
    } else {
        "auth-challenge"
    };
    check_object(env, &format!("seallink-{purpose}/1"), i)?;
    chain_binding(p, i)?;
    let c = &i["chain"];
    let now = c["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?;
    ledger::observation_clock(i)?;
    let mut local = None;
    let journal = live_journal(i, shared, &mut local)?;
    let nonce = p["nonce"].as_str().ok_or("WIRE_MEMBER")?;
    let record = &i["journal"]["auth_nonces"][nonce];
    let service = &i[if upgrade {
        "expected_service_id"
    } else {
        "service_id"
    }];
    let start = p["issued_at"].as_u64().ok_or("WIRE_MEMBER")?;
    let end = p["expires_at"].as_u64().ok_or("WIRE_MEMBER")?;
    if record["purpose"] != purpose
        || record["used"] == true
        || journal.nonce("auth", nonce).is_some()
        || service != &p["service_id"]
        || end <= start
        || [
            "issued_at",
            "expires_at",
            "service_id",
            "audience",
            "channel_binding",
        ]
        .iter()
        .any(|k| record[k] != p[k])
        || ["audience", "channel_binding"]
            .iter()
            .any(|k| i.get(format!("expected_{k}")).is_some_and(|v| v != &p[k]))
    {
        return Err("AUTH_CHALLENGE_INVALID".into());
    }
    if !upgrade && i["account_upgraded"] == true && p.get("name").is_none() {
        return Err("AUTH_CHALLENGE_INVALID".into());
    }
    let alg = p["auth_alg"].as_str().ok_or("WIRE_MEMBER")?;
    if upgrade {
        if i.get("expected_account_id") != Some(&p["account_id"]) {
            return Err("AUTH_CHALLENGE_INVALID".into());
        }
        if i["expected_provisional_auth_pubkey"] != p["auth_pubkey"]
            || i["expected_provisional_auth_alg"]
                .as_str()
                .unwrap_or("bip340")
                != alg
            || (alg.starts_with("fido2-")
                && i.get("expected_provisional_rp_id")
                    .is_some_and(|rp| rp != &p["rp_id"]))
        {
            return Err("AUTH_KEY_UNPINNED".into());
        }
    }
    let decision_now = c["rebracket_tip"]["now"].as_u64().unwrap_or(now);
    if end - start > 120 || decision_now < start || decision_now >= end {
        return Err("AUTH_CHALLENGE_EXPIRED".into());
    }
    let mut ctx = i.clone();
    if alg.starts_with("fido2-") {
        let svc = service.as_str().ok_or("AUTH_CHALLENGE_INVALID")?;
        let service_host = service_authority(svc, i["allow_localhost_fido2"] == true);
        let rp = i["expected_rp_id"]
            .as_str()
            .or(i["executor_cfg"]["expected_rp_id"].as_str())
            .or(service_host.map(|t| t.1))
            .ok_or("AUTH_CHALLENGE_INVALID")?;
        if p["rp_id"] != rp {
            return Err("AUTH_CHALLENGE_INVALID".into());
        }
        ctx["expected_rp_id"] = json!(rp);
        if ctx["expected_origin_hosts"].is_null()
            && ctx["expected_hosts"].is_null()
            && i["executor_cfg"]["expected_hosts"].is_null()
        {
            let (scheme, host, port) = service_host
                .filter(|(_, host, _)| {
                    *host == rp
                        || (rp != "localhost"
                            && host
                                .strip_suffix(rp)
                                .is_some_and(|prefix| prefix.ends_with('.')))
                })
                .or_else(|| {
                    if service_host.is_some() {
                        return None;
                    }
                    let (ns, label) = svc.split_once('/')?;
                    (matches!(ns, "id" | "d" | "p")
                        && (1..=252).contains(&label.len())
                        && label.as_bytes()[0].is_ascii_alphanumeric()
                        && label.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || matches!(b, b'.' | b'_' | b'-')
                        }))
                    .then_some(("https", rp, 443))
                })
                .ok_or("AUTH_CHALLENGE_INVALID")?;
            ctx["expected_origin_hosts"] = json!([format!("{scheme}://{host}:{port}")]);
        }
    }
    if !bound_policy(
        &env["signatures"]["policy"],
        &p["auth_pubkey"],
        alg,
        &p["rp_id"],
    ) {
        return Err("WIRE_SIGNATURE".into());
    }
    verify_sig(env, &ctx)?;
    let mut named = None;
    if !p["name"].is_null() {
        ledger::observation(i)?;
        let proof = &i["auth_proof"];
        if upgrade {
            let mut q = i.clone();
            q["name"] = p["name"].clone();
            q["check_manifest"] = json!(false);
            let resolved = origin::resolve_before_origin(&q)?;
            if p["firstupdate_txid"] != resolved.registration["txid"] {
                return Err("NAME_OWNER_MISMATCH".into());
            }
            let name = p["name"].as_str().ok_or("WIRE_MEMBER")?;
            let h = c["names"][name]["updates"][0]["confirmed_height"]
                .as_u64()
                .ok_or("CHAIN_DEPTH_INSUFFICIENT")?;
            let depth = c["tip_height"]
                .as_u64()
                .and_then(|tip| tip.checked_sub(h))
                .map(|d| d + 1)
                .unwrap_or(0);
            if depth < i["operator_min_depth"].as_u64().unwrap_or(1) {
                return Err("CHAIN_DEPTH_INSUFFICIENT".into());
            }
        }
        let r = membership_proof(
            i,
            "auth",
            &p["name"],
            &Value::Null,
            &Value::Null,
            proof,
            ProofUse::Authentication,
        )?;
        let e = &proof["entry"];
        if e["key"] != p["auth_pubkey"]
            || e["alg"].as_str().unwrap_or("bip340") != alg
            || e["rp_id"] != p["rp_id"]
        {
            return Err("AUTH_KEY_UNPINNED".into());
        }
        if upgrade && alg == "bip340" {
            check_key_separation(&r, &e["key"])?;
        }
        ctx["presence"] = e["presence"].clone();
        verify_sig(env, &ctx)?;
        resolve_capacity(i, &p["name"], &Value::Null, &Value::Null, false, true)?;
        if !upgrade && alg == "bip340" {
            check_key_separation(&r, &e["key"])?;
        }
        named = Some(r);
    }
    if let Some(r) = named {
        live_seal(i, &i["auth_proof"]["entry"]["seal"], Some(journal))?;
        record_manifest(journal, i, &r)?;
    }
    journal.append(
        "nonce",
        &json!({"scope":"auth","nonce":nonce,"invocation_id":object_id(p),"expires_at":end}),
    )?;
    Ok("ADMIT")
}
fn owner(i: &Value, shared: Option<&mut Journal>) -> Outcome {
    let env = &i["command"];
    let p = &env["payload"];
    check_object(env, "seallink-owner-command/1", i)?;
    if i["is_foreign_service"] == true {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    chain_binding(p, i)?;
    if p["target_executor"] != i["expected_target_executor"] {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    ledger::observation(i)?;
    let mut local = None;
    let journal = live_journal(i, shared, &mut local)?;
    if journal
        .nonce("owner-command", p["nonce"].as_str().unwrap_or(""))
        .is_some()
        || i["journal"]["initial_entries"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| {
                e["kind"] == "recovery"
                    && p["iat"].as_u64() < e["body"]["boundary_header_time"].as_u64()
            })
    {
        return Err("INVOKE_REPLAY".into());
    }
    if !(p["iat"].as_u64().ok_or("WIRE_INTEGER")?..p["exp"].as_u64().ok_or("WIRE_INTEGER")?)
        .contains(&time(i))
    {
        return Err("INVOKE_TIME_INVALID".into());
    }
    if i["trust_root_pin"]["name"] != p["owner"] {
        return Err("NAME_OWNER_MISMATCH".into());
    }
    if env["signatures"]["policy"]["m"] != 1
        || env["signatures"]["policy"]["pks"]
            .as_array()
            .is_none_or(|k| k.len() != 1)
    {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    let proof = &i["device_proof"];
    let r = membership_proof(
        i,
        "devices",
        &p["owner"],
        &i["trust_root_pin"],
        &i["owner_manifest"],
        proof,
        ProofUse::OwnerCommand,
    )?;
    let e = &proof["entry"];
    let alg = e["alg"].as_str().unwrap_or("bip340");
    if !bound_policy(&env["signatures"]["policy"], &e["key"], alg, &e["rp_id"])
        || e["ceiling"].as_u64() < p["level"].as_u64()
    {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    let mut ctx = i.clone();
    ctx["presence"] = e["presence"].clone();
    verify_sig(env, &ctx)?;
    resolve_capacity(
        i,
        &p["owner"],
        &i["trust_root_pin"],
        &i["owner_manifest"],
        false,
        true,
    )?;
    live_seal(i, &e["seal"], Some(journal))?;
    let mut staged = journal.clone();
    if p["command"] == "policy-apply" {
        let config = i.get("paired_statement").ok_or("MANIFEST_UNAVAILABLE")?;
        let cp = &config["payload"];
        if cp["issuer"] != i["trust_root_pin"] {
            return Err("NAME_OWNER_MISMATCH".into());
        }
        // Only a config-section has a config host. Reject another subject kind
        // before interpreting its fields as a config-section subject.
        if cp["statement_kind"] != "config-section" {
            return Err("MANIFEST_MISMATCH".into());
        }
        if cp["subject"]["host_id"] != p["target_executor"] {
            return Err("DEVICE_UNAUTHORIZED".into());
        }
        if object_id(cp) != p["arguments"]["statement_id"]
            || cp["body_sha256"] != p["arguments"]["config_sha256"]
            || i["expected_config_bytes"].as_str().is_some_and(|s| {
                hex::encode(crate::primitives::sha(s.as_bytes())) != p["arguments"]["config_sha256"]
            })
        {
            return Err("MANIFEST_MISMATCH".into());
        }
        let mut follow = i.clone();
        follow["statement"] = config.clone();
        follow["local_host_id"] = i["expected_target_executor"].clone();
        if config["signatures"]["policy"] != env["signatures"]["policy"] {
            follow.as_object_mut().unwrap().remove("device_proof");
        }
        if let Some(proof) = i.get("paired_statement_device_proof") {
            follow["device_proof"] = proof.clone();
        }
        statement(&follow, Some(&mut staged))?;
    }
    if p["command"] == "session-terminate" {
        let sid = p["arguments"]["session_id"].as_str().ok_or("WIRE_MEMBER")?;
        let old = staged
            .sessions
            .get(sid)
            .or_else(|| {
                staged
                    .sessions
                    .values()
                    .find(|row| row["session_id"] == sid)
            })
            .ok_or_else(|| {
                unsupported(
                    "cannot construct a durable session close without the grant and slot binding",
                )
            })?;
        let body = json!({"op":"close","session_id":sid,"slot_binding":old["slot_binding"],"grant_id":old["grant_id"],"nonce":p["nonce"],"request_id":object_id(p),"expires_at":p["exp"],"recorded_at":time(i)});
        staged.append("session-state", &body)?;
    }
    record_manifest(&mut staged, i, &r)?;
    staged.append("nonce",&json!({"scope":"owner-command","nonce":p["nonce"],"invocation_id":object_id(p),"expires_at":p["exp"]}))?;
    *journal = staged;
    Ok("ADMIT")
}
fn standalone_entry(i: &Value, shared: Option<&mut Journal>) -> Outcome {
    let kind = i["set_kind"].as_str().ok_or("WIRE_MEMBER")?;
    ledger::observation(i)?;
    let proof = &i["entry_proof"];
    let resolved = membership_proof(
        i,
        kind,
        &i["owner_name"],
        &Value::Null,
        &i["owner_manifest"],
        proof,
        ProofUse::Standalone,
    )?;
    let mut local = None;
    let mut journal = match (shared, i["journal"].is_null()) {
        (Some(j), _) => Some(j),
        (None, false) => Some(local.insert(require_journal(i)?)),
        (None, true) => None,
    };
    if kind != "certs" {
        live_seal(i, &proof["entry"]["seal"], journal.as_deref_mut())?;
    }
    if let Some(j) = journal {
        record_manifest(j, i, &resolved)?;
    }
    Ok("ADMIT")
}

pub fn run(runner: &str, i: &Value) -> Outcome {
    match runner {
        "auth_upgrade" if i.get("journal").is_none() => {
            let mut ctx = i.clone();
            ctx["journal"] = json!({"journal_id":hex::encode(crate::primitives::sha(b"au-j"))});
            auth(runner, &ctx, None)
        }
        "auth_challenge" | "auth_upgrade" => auth(runner, i, None),
        "owner_command" => owner(i, None),
        "statement" => statement(i, None),
        "set_entry" => standalone_entry(i, None),
        "cert_entry_proof" | "member_entry_proof" => {
            let (kind, name, manifest, proof) = match runner {
                "cert_entry_proof" => (
                    "certs",
                    &i["statement"]["payload"]["issuer"]["name"],
                    &i["owner_manifest"],
                    &i["cert_proof"],
                ),
                _ => (
                    "members",
                    &i["operator_name"],
                    &i["operator_manifest"],
                    &i["member_proof"],
                ),
            };
            if runner == "cert_entry_proof" {
                check_object(&i["statement"], "seallink-statement/1", i)?;
            }
            ledger::observation(i)?;
            let r = membership_proof(
                i,
                kind,
                name,
                &Value::Null,
                manifest,
                proof,
                ProofUse::Standalone,
            )?;
            if runner == "member_entry_proof"
                && ["name", "registration", "owner_policy"]
                    .iter()
                    .any(|k| proof["entry"][k] != i["member_pin"][k])
            {
                return Err("MANIFEST_MISMATCH".into());
            }
            if runner == "cert_entry_proof" {
                let e = &proof["entry"];
                let env = &i["statement"];
                let p = &env["payload"];
                if p["network"] != e["network"]
                    || p["issuer"]["name"] != e["owner"]
                    || p["statement_kind"] != e["statement_kind"]
                    || p["seq"] != e["seq"]
                    || e["statement_id"] != object_id(p)
                    || e["statement_content_addr"] != object_id(env)
                {
                    return Err("MANIFEST_MISMATCH".into());
                }
                return statement(i, None);
            }
            let mut journal = if i["journal"].is_null() {
                None
            } else {
                Some(require_journal(i)?)
            };
            live_seal(i, &proof["entry"]["seal"], journal.as_mut())?;
            if let Some(j) = journal.as_mut() {
                record_manifest(j, i, &r)?;
            }
            Ok("ADMIT")
        }
        _ => Err(unsupported(runner)),
    }
}
// Scope hashing operates on a wire-validated endpoint. Preserve the path and query
// bytes while normalizing only the scheme, authority, and empty root path.
fn canonical_endpoint(input: &str) -> String {
    let (scheme, rest) = input.split_once("://").map_or((None, input), |(s, rest)| {
        (Some(s.to_ascii_lowercase()), rest)
    });
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(split);
    let path = if path == "/" { "" } else { path };
    let (host, port) = if authority.starts_with('[') {
        let Some((inside, suffix)) = authority[1..].split_once(']') else {
            return input.to_owned();
        };
        let Ok(addr) = inside.parse::<std::net::Ipv6Addr>() else {
            return input.to_owned();
        };
        (format!("[{addr}]"), suffix.strip_prefix(':'))
    } else if let Some((host, port)) = authority.split_once(':') {
        if scheme.is_none() && (port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit())) {
            return format!("{}:{}", host.to_ascii_lowercase(), &rest[host.len() + 1..]);
        }
        (host.to_ascii_lowercase(), Some(port))
    } else if let Some((local, domain)) = authority.rsplit_once('@') {
        (format!("{local}@{}", domain.to_ascii_lowercase()), None)
    } else {
        (authority.to_ascii_lowercase(), None)
    };
    let default_port = match scheme.as_deref() {
        Some("https" | "wss" | "blossom") => Some(443),
        Some("ssh" | "sftp") => Some(22),
        _ => None,
    };
    let mut out = scheme.map_or_else(String::new, |s| format!("{s}://"));
    out.push_str(&host);
    if let Some(port) =
        port.filter(|p| p.parse::<u16>().ok() != default_port || default_port.is_none())
    {
        out.push(':');
        out.push_str(port);
    }
    out.push_str(path);
    out
}

fn statement(i: &Value, shared: Option<&mut Journal>) -> Outcome {
    let env = &i["statement"];
    let p = &env["payload"];
    check_object(env, "seallink-statement/1", i)?;
    chain_binding(p, i)?;
    ledger::observation(i)?;
    let mut local = None;
    let mut shared = match shared {
        Some(j) => {
            j.check(false)?;
            Some(j)
        }
        None if !i["journal"].is_null() => Some(local.insert(require_journal(i)?)),
        None => None,
    };
    if !(p["not_before"].as_u64().ok_or("WIRE_INTEGER")?
        ..p["not_after"].as_u64().ok_or("WIRE_INTEGER")?)
        .contains(&time(i))
    {
        return Err("INVOKE_TIME_INVALID".into());
    }
    let kind = p["statement_kind"].as_str().ok_or("WIRE_MEMBER")?;
    let device = i.get("device_proof").is_some();
    if matches!(kind, "config-section" | "root-cancel" | "root-rotate") {
        let host = i
            .get("local_host_id")
            .or(i.get("expected_host_id"))
            .or(i["executor_cfg"].get("host_id"));
        if i["is_foreign_service"] == true || host.is_none() || host != p["subject"].get("host_id")
        {
            return Err("DEVICE_UNAUTHORIZED".into());
        }
    }
    if i.get("device_proof").is_some() && i.get("expected_policy").is_some() {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    // A caller-pinned FIDO2 policy also requires an independently configured RP.
    if i["expected_policy"]["alg"]
        .as_str()
        .is_some_and(|alg| alg.starts_with("fido2-"))
    {
        let rp = i
            .get("expected_rp_id")
            .or_else(|| i["executor_cfg"].get("expected_rp_id"));
        if rp.is_none() || rp != i["expected_policy"].get("rp_id") {
            return Err("WIRE_SIGNATURE".into());
        }
    }
    if env["guardian_approvals"].is_array() && device {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    if device && (i["trust_root_pin"].is_null() || i["device_proof"].is_null()) {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    if matches!(kind, "root-cancel" | "root-rotate")
        && i.get("local_host_id") != p["subject"].get("host_id")
    {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    if (i["is_foreign_service"] == true
        && (device || matches!(kind, "config-section" | "root-rotate" | "root-cancel")))
        || device
            && matches!(
                kind,
                "root-rotate" | "root-cancel" | "migration-fence" | "migration-accept"
            )
    {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    let pin = &p["issuer"];
    if !i["trust_root_pin"].is_null() && i["trust_root_pin"] != *pin {
        return Err("NAME_OWNER_MISMATCH".into());
    }
    let approvals = env["guardian_approvals"].is_array();
    let pinned = i.get("expected_policy");
    let presented = &env["signatures"]["policy"];
    if !device && pinned.is_none() && presented["alg"].as_str().is_some_and(|a| a != "bip340") {
        return Err("DEVICE_UNAUTHORIZED".into());
    }
    let mut matches_pin = false;
    if let Some(policy) = pinned {
        matches_pin = if policy["alg"].as_str().unwrap_or("bip340") == "bip340"
            && presented["alg"].as_str().unwrap_or("bip340") == "bip340"
        {
            policy["pks"] == presented["pks"] && policy["m"] == presented["m"]
        } else {
            presented == policy
        };
        let can_rotate = matches!(kind, "root-cancel" | "root-rotate")
            && policy["alg"].as_str().unwrap_or("bip340") == "bip340"
            && presented["alg"].as_str().unwrap_or("bip340") == "bip340";
        if approvals || (!matches_pin && !can_rotate) {
            return Err("WIRE_SIGNATURE".into());
        }
        verify_sig(env, i)?;
    }
    if approvals {
        if p["guardian_context"]["ward_name"] != pin["name"] {
            return Err("ORIGIN_UNVERIFIED".into());
        }
    }
    let r = resolve_capacity(
        i,
        &pin["name"],
        pin,
        &i["owner_manifest"],
        kind.starts_with("migration-") || device,
        !approvals,
    )
    .map_err(|err| {
        // A valid live ward bundle coupled to a superseded issuer NamePin
        // cannot authenticate the ward named in this statement.
        if approvals
            && err == "ORIGIN_BINDING_INVALID"
            && origin::run("origin_status", i) == Ok("ADMIT_WARD")
        {
            "ORIGIN_UNVERIFIED".into()
        } else {
            err
        }
    })?;
    if approvals {
        if p["guardian_context"]["ward_name"] != pin["name"] {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        if r.origin_capacity != Some("ward") || kind != "identity-link" {
            return Err("GUARDIAN_QUORUM_UNMET".into());
        }
        let mut ctx = i.clone();
        if let Some(b) = p["guardian_context"]["origin_id"]
            .as_str()
            .and_then(|id| i["origin_bundles_by_oid"].get(id))
        {
            ctx["origin_bundle"] = b.clone();
        }
        origin::verify_ward(
            &ctx,
            env,
            pin,
            "contract_assent",
            i["chain"]["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?,
            time(i),
        )?;
    } else if device {
        if i["trust_root_pin"] != *pin {
            return Err("NAME_OWNER_MISMATCH".into());
        }
        let proof = &i["device_proof"];
        membership_proof(
            i,
            "devices",
            &pin["name"],
            pin,
            &i["owner_manifest"],
            proof,
            ProofUse::Credential,
        )?;
        let e = &proof["entry"];
        if !bound_policy(
            &env["signatures"]["policy"],
            &e["key"],
            e["alg"].as_str().unwrap_or("bip340"),
            &e["rp_id"],
        ) || e["ceiling"].as_u64().unwrap_or(0) < if kind == "config-section" { 2 } else { 1 }
        {
            return Err("DEVICE_UNAUTHORIZED".into());
        }
        let mut ctx = i.clone();
        ctx["presence"] = e["presence"].clone();
        verify_sig(env, &ctx)?;
        live_seal(i, &e["seal"], shared.as_deref_mut())?;
    } else {
        let h = i["chain"]["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
        let mut lookup = i.clone();
        lookup["name"] = pin["name"].clone();
        lookup["expected_registration"] = pin["registration"].clone();
        lookup["expected_owner_policy"] = pin["owner_policy"].clone();
        let mut use_live = pinned.is_none();
        let mut witnessed = None;
        let mut closed_pin = None;
        if let Some(policy) = pinned {
            if policy["alg"].as_str().unwrap_or("bip340") == "bip340" {
                let mut signer = pin.clone();
                let mut bare = policy.clone();
                bare.as_object_mut().ok_or("WIRE_SIGNATURE")?.remove("alg");
                signer["role_policy"] = bare;
                let breaks = origin::breaks(&lookup)?;
                let live = &r.value["link"]["grant"];
                if live["p"] == object_id(&signer["role_policy"])
                    || (live.is_string() && signer["role_policy"] == json!({"m":1,"pks":[live]}))
                {
                    origin::check_disjoint(
                        &r.value,
                        &r.owner_policy,
                        r.manifest.as_ref().unwrap_or(&Value::Null),
                        Some(("grant", &signer["role_policy"])),
                    )?;
                }
                let closed = match origin::role_closure(i, &signer, "grant", h, &breaks) {
                    Ok(()) => false,
                    Err(code) if code == "CRED_ISSUER_CLOSED" => true,
                    Err(code) => return Err(code),
                };
                use_live = closed && !matches_pin && matches!(kind, "root-rotate" | "root-cancel");
                if closed {
                    closed_pin = Some(signer);
                }
                witnessed = Some(breaks);
            }
            if !use_live && !matches_pin {
                return Err("WIRE_SIGNATURE".into());
            }
        }
        if pinned.is_none() {
            verify_sig(env, i)?;
        }
        if kind.starts_with("migration-") {
            let key =
                &r.manifest.as_ref().ok_or("SERVICE_MIGRATION_INVALID")?["service"]["receipt_key"];
            if !key.is_string() {
                return Err("SERVICE_MIGRATION_INVALID".into());
            }
            if presented != &json!({"m":1,"pks":[key]}) {
                return Err("WIRE_SIGNATURE".into());
            }
        } else if use_live {
            let mut signer = pin.clone();
            signer["role_policy"] = presented.clone();
            if let Err(err) = origin::issuer(i, env, &signer, "grant", h, false) {
                if err != "CRED_ISSUER_CLOSED" {
                    return Err(err);
                }
                witnessed = Some(origin::checkpoint_breaks(&lookup, env, "grant", &signer)?);
                closed_pin = Some(signer);
                use_live = false;
            }
        }
        if let Some(signer) = closed_pin {
            if let (Some(j), Some(breaks)) = (shared.as_deref_mut(), witnessed.as_deref()) {
                if let Some(cutoff) =
                    origin::compromise_cutoff(i, &signer, "grant", breaks)?.filter(|hc| *hc <= h)
                {
                    let subject = json!({"subject_kind":"role","name":pin["name"],"registration":pin["registration"],"role":"grant","policy_sha256":object_id(&signer["role_policy"]),"cutoff_height":cutoff});
                    j.record_closure(&json!({"subject":subject,"cause":"CRED_ISSUER_CLOSED","observed_height":h,"observed_at":time(i)}))?;
                }
            }
            if !use_live {
                return Err("CRED_ISSUER_CLOSED".into());
            }
        }
    }
    if kind == "root-cancel" {
        let pending = &i["pending_override"];
        let subject = &p["subject"];
        let eff = pending["started_height"]
            .as_u64()
            .and_then(|v| v.checked_add(1008))
            .ok_or("MANIFEST_MISMATCH")?;
        if pending.get("state").is_some_and(|state| state != "pending")
            || pending["started_height"].as_u64() > i["chain"]["tip_height"].as_u64()
            || pending["host_id"] != subject["host_id"]
            || pending["override_id"] != subject["override_id"]
            || pending
                .get("effective_height")
                .is_some_and(|h| h.as_u64() != Some(eff))
        {
            return Err("MANIFEST_MISMATCH".into());
        }
        if i["chain"]["tip_height"].as_u64().is_none_or(|v| v >= eff) {
            return Err("INVOKE_TIME_INVALID".into());
        }
    }
    if p["subject"]["visibility"] == "private"
        && (!i["private_body_hex"].is_null() || !i["private_body_salt_hex"].is_null())
    {
        let encoded = i["private_body_salt_hex"]
            .as_str()
            .ok_or("WIRE_SIGNATURE")?;
        if encoded.len() != 64
            || !encoded
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("WIRE_SIGNATURE".into());
        }
        let salt = hex::decode(encoded).map_err(|_| "WIRE_SIGNATURE")?;
        let body = hex::decode(i["private_body_hex"].as_str().ok_or("WIRE_SIGNATURE")?)
            .map_err(|_| "WIRE_SIGNATURE")?;
        if p["body_sha256"] != hex::encode(tagged("seallink-clause/1", &[salt, body].concat())) {
            return Err("MANIFEST_MISMATCH".into());
        }
    }
    if !p["seal"].is_null() {
        live_seal(i, &p["seal"], shared.as_deref_mut())?;
    }
    if let Some(j) = shared {
        let subj = &p["subject"];
        let fields: &[&str] = match kind {
            "config-section" => &["host_id", "section"],
            "transport-binding" => &["endpoint", "transport"],
            "profile-section" => &["section_kind"],
            "root-rotate" => &["host_id"],
            "root-cancel" => &["host_id", "override_id"],
            "migration-fence" | "migration-accept" => &["migration_id"],
            "identity-link" => &["relation"],
            _ => return Err("WIRE_MEMBER".into()),
        };
        let mut scope = json!({});
        for k in fields {
            if let Some(v) = subj.get(*k) {
                scope[k] = v.clone()
            }
        }
        if kind == "transport-binding" {
            scope["endpoint"] =
                canonical_endpoint(subj["endpoint"].as_str().ok_or("WIRE_MEMBER")?).into();
            scope["transport"] = subj["transport"]
                .as_str()
                .ok_or("WIRE_MEMBER")?
                .to_ascii_lowercase()
                .into();
        }
        if kind == "identity-link" {
            scope["peer_name"] = subj["peer"]["name"].clone();
            scope["peer_registration"] = subj["peer"]["registration"].clone();
        }
        let key = object_id(&json!({"scope":scope,"statement_kind":kind}));
        let ca = object_id(p);
        let signer_class = if device { "device" } else { "role" };
        let head = json!({
            "issuer_name":pin["name"], "issuer_registration":pin["registration"],
            "statement_kind":kind, "signer_class":signer_class, "scope_key":key,
            "seq":p["seq"], "statement_id":ca,
        });
        let repeat = j.check_statement_head(&head)?;
        if r.manifest.is_some() {
            record_manifest(j, i, &r)?;
        }
        if !repeat {
            j.append("statement-head", &head)?;
        }
    }
    Ok("ADMIT")
}

pub fn manifest_body(
    i: &Value,
    r: &origin::Resolved,
    m: &Value,
    anchor: &Value,
) -> Result<Option<Value>, String> {
    let s = &i["journal"];
    if s.is_null() {
        return Ok(None);
    }
    crate::journal::continuity(s, i)?;
    let name = &m["owner"];
    let reg = &r.registration;
    let key = format!(
        "{}:{}",
        reg["txid"].as_str().ok_or("NAME_OWNER_MISMATCH")?,
        reg["vout"].as_u64().ok_or("NAME_OWNER_MISMATCH")?
    );
    let mut previous = None;
    for body in s["manifest_heads"].as_array().into_iter().flatten().chain(
        s["initial_entries"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| entry["kind"] == "manifest-head")
            .map(|e| &e["body"]),
    ) {
        if &body["name"] == name && (&body["registration"] == reg || body["reg_key"] == key) {
            previous = Some(body);
        }
    }
    let mut removed = json!({});
    let hash = object_id(m);
    let sets = m.get("sets").cloned().unwrap_or_else(|| json!({}));
    if let Some(prev) = previous {
        removed = prev
            .get("removed_sets")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let chain = &i["chain"];
        let old_anchor = prev["anchoring_txid"].as_str();
        let active = if let Some(id) = old_anchor {
            let tx = &chain["txs"][id];
            let in_chain = !tx["confirmed_height"].is_null()
                && tx["block_hash"]
                    .as_str()
                    .is_some_and(|h| chain["blocks"][h] == tx["confirmed_height"]);
            let found = in_chain
                || chain["names"][name.as_str().ok_or("NAME_NOT_FOUND")?]["updates"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|u| {
                        u["txid"] == id
                            && !u["confirmed_height"].is_null()
                            && u["block_hash"]
                                .as_str()
                                .is_some_and(|h| chain["blocks"][h] == u["confirmed_height"])
                    });
            // A sparse transaction index alone cannot prove an old head was orphaned.
            if found {
                true
            } else if let Some(active) = prev["anchoring_txid_active"].as_bool() {
                active
            } else if chain["absent_txids"]
                .as_array()
                .is_some_and(|ids| ids.contains(&json!(id)))
            {
                false
            } else {
                return Err("MANIFEST_UNAVAILABLE".into());
            }
        } else {
            prev["anchoring_txid_active"].as_bool().unwrap_or(true)
        };
        let oldhash = prev.get("manifest_sha256").unwrap_or(&prev["sha256"]);
        let newseq = m["seq"].as_u64().ok_or("WIRE_INTEGER")?;
        let oldseq = prev["seq"].as_u64().ok_or("JOURNAL_LOST")?;
        if active && (newseq < oldseq || newseq == oldseq && oldhash != &hash) {
            return Err("MANIFEST_ROLLBACK".into());
        }
        for k in ["auth", "devices", "certs", "members", "card"] {
            let old = &prev["sets"][k];
            let new = &sets[k];
            if let Some(n) = new["seq"].as_u64() {
                if removed[k].as_u64().is_some_and(|limit| n <= limit) {
                    return Err("MANIFEST_ROLLBACK".into());
                }
                if active
                    && old["seq"]
                        .as_u64()
                        .is_some_and(|seen| n < seen || n == seen && old["sha256"] != new["sha256"])
                {
                    return Err("MANIFEST_ROLLBACK".into());
                }
            } else if let Some(n) = old["seq"].as_u64() {
                removed[k] = json!(removed[k].as_u64().unwrap_or(0).max(n))
            }
        }
        if oldhash == &hash
            && newseq == oldseq
            && &prev["anchoring_txid"] == anchor
            && prev.get("sets").unwrap_or(&json!({})) == &sets
            && prev.get("removed_sets").unwrap_or(&json!({})) == &removed
        {
            return Ok(None);
        }
    }
    let mut out = json!({"name":name,"registration":reg,"seq":m["seq"],"manifest_sha256":hash,"anchoring_txid":anchor});
    if sets.as_object().is_some_and(|s| !s.is_empty()) {
        out["sets"] = sets;
    }
    if removed.as_object().is_some_and(|m| !m.is_empty()) {
        out["removed_sets"] = removed
    }
    Ok(Some(out))
}
fn record_manifest(j: &mut Journal, i: &Value, r: &origin::Resolved) -> Result<(), String> {
    let m = r.manifest.as_ref().ok_or("MANIFEST_UNAVAILABLE")?;
    if let Some(b) = manifest_body(i, r, m, &r.anchoring_txid)? {
        j.append("manifest-head", &b)?;
    }
    Ok(())
}
