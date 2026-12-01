use super::sets::{append, check_seal, membership};
use super::*;
use std::sync::OnceLock;

pub(super) fn static_code(code: &str) -> &'static str {
    #[derive(serde::Deserialize)]
    struct Code<'a> {
        code: &'a str,
    }
    #[derive(serde::Deserialize)]
    struct Registry<'a> {
        #[serde(borrow)]
        codes: Vec<Code<'a>>,
    }
    static REG: OnceLock<Registry<'static>> = OnceLock::new();
    REG.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../registry/refusal-codes.json"))
            .expect("embedded registry")
    })
    .codes
    .iter()
    .find(|c| c.code == code)
    .map_or(UNIMPLEMENTED, |c| c.code)
}
fn string_array(v: &Value) -> Vec<String> {
    arr(v)
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

fn bounds(i: &Value, p: &Value) -> R<()> {
    let chain = &i["chain"];
    if p["network"] != chain["network"] || p["genesis"] != chain["genesis"] {
        return Err("CHAIN_MISMATCH");
    }
    if num(&chain["now"]) < num(&chain["clock_watermark"]) {
        return Err("CHAIN_CLOCK_ERROR");
    }
    Ok(())
}
fn nonce(i: &Value, j: &mut Value, p: &Value, scope: &str, expires: &Value) -> R<()> {
    let state = crate::grants::Journal::from_seed(
        j,
        strv(&i["chain"]["network"]),
        strv(&i["chain"]["genesis"]),
    )?
    .state;
    if !state["scoped_nonces"][scope][strv(&p["nonce"])].is_null() {
        return Err(if scope == "auth" {
            "AUTH_CHALLENGE_INVALID"
        } else {
            "INVOKE_REPLAY"
        });
    }
    append(
        i,
        j,
        "nonce",
        &json!({"scope":scope,"nonce":p["nonce"],"invocation_id":hash(p),"expires_at":expires}),
    )
}
fn service_host(id: &str) -> Option<&str> {
    if id.contains(['?', '#', '@', '\\']) {
        return None;
    }
    let host = if let Some(url) = id.strip_prefix("https://") {
        url.split('/').next()?
    } else {
        if id.contains('/') {
            return None;
        }
        id
    };
    let bare = if let Some((name, port)) = host.split_once(':') {
        if port.is_empty()
            || !port.bytes().all(|c| c.is_ascii_digit())
            || port.parse::<u16>().ok()? == 0
        {
            return None;
        }
        name
    } else {
        host
    };
    if bare.len() > 253
        || !bare.contains('.')
        || !bare.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
    {
        return None;
    }
    Some(bare)
}

fn check_policy(entry: &Value, env: &Value, code: &'static str) -> R<()> {
    let policy = &env["signatures"]["policy"];
    if policy["m"] != 1
        || arr(&policy["pks"]) != [entry["key"].clone()]
        || entry["alg"].as_str().unwrap_or("bip340") != policy["alg"].as_str().unwrap_or("bip340")
        || entry["rp_id"] != policy["rp_id"]
    {
        return Err(code);
    }
    Ok(())
}

fn verify_device(i: &Value, env: &Value, entry: &Value, auth: bool) -> R<()> {
    let alg = env["signatures"]["policy"]["alg"]
        .as_str()
        .unwrap_or("bip340");
    if !alg.starts_with("fido2-") {
        return Ok(());
    }
    let policy = &env["signatures"]["policy"];
    let rp = policy["rp_id"].as_str().ok_or("WIRE_SIGNATURE")?;
    let mut hosts = string_array(
        i.get("expected_origin_hosts")
            .unwrap_or(&i["expected_hosts"]),
    );
    if auth {
        let host = service_host(strv(&env["payload"]["service_id"]));
        if let Some(exp) = i["expected_rp_id"].as_str() {
            if exp != rp {
                return Err("AUTH_CHALLENGE_INVALID");
            }
        } else {
            let h = host.ok_or("AUTH_CHALLENGE_INVALID")?;
            if !rp.contains('.')
                || (h != rp && !h.strip_suffix(rp).is_some_and(|p| p.ends_with('.')))
            {
                return Err("AUTH_CHALLENGE_INVALID");
            }
        }
        if hosts.is_empty() {
            hosts.push(host.unwrap_or(rp).into());
        }
    } else {
        if i["expected_rp_id"].as_str() != Some(rp) {
            return Err("WIRE_SIGNATURE");
        }
        if hosts.is_empty() {
            hosts.push(rp.into());
        }
    }
    wire::verify_envelope_hosts(
        env,
        Some(rp),
        &hosts,
        &string_array(&i["allowed_fido2_origins"]),
        entry["presence"].as_str(),
    )
}

fn auth(i: &Value, upgrade: bool, j: &mut Value) -> R<()> {
    let kind = if upgrade {
        "auth-upgrade"
    } else {
        "auth-challenge"
    };
    let env = &i[if upgrade { "upgrade" } else { "challenge" }];
    let p = &env["payload"];
    wire::validate(env, Some(&format!("seallink-{kind}/1")), i)?;
    bounds(i, p)?;

    let chain = &i["chain"];
    for (k, config) in [
        ("audience", "expected_audience"),
        ("channel_binding", "expected_channel_binding"),
        ("account_id", "expected_account_id"),
    ] {
        if i.get(config).is_some_and(|value| value != &p[k]) {
            return Err("AUTH_CHALLENGE_INVALID");
        }
    }
    let validated =
        crate::grants::Journal::from_seed(j, strv(&chain["network"]), strv(&chain["genesis"]))?;
    let expected = if upgrade {
        &i["expected_service_id"]
    } else {
        &i["service_id"]
    };
    if &p["service_id"] != expected {
        return Err("AUTH_CHALLENGE_INVALID");
    }
    let rec = &validated.state["auth_nonces"][strv(&p["nonce"])];
    let iss = num(&p["issued_at"]);
    let exp = num(&p["expires_at"]);
    let now = num(&chain["now"]);
    if exp <= iss
        || rec["used"] == true
        || rec["purpose"] != kind
        || [
            "service_id",
            "issued_at",
            "expires_at",
            "audience",
            "channel_binding",
        ]
        .iter()
        .any(|k| p[*k] != rec[*k])
    {
        return Err("AUTH_CHALLENGE_INVALID");
    }
    if !(iss..exp).contains(&now) || exp - iss > 120 {
        return Err("AUTH_CHALLENGE_EXPIRED");
    }
    let expected_key = json!({"key":p["auth_pubkey"],"alg":p["auth_alg"],"rp_id":p["rp_id"]});
    check_policy(&expected_key, env, "WIRE_SIGNATURE")?;
    verify_device(i, env, &Value::Null, true)?;
    if upgrade
        && (i["expected_provisional_auth_pubkey"] != p["auth_pubkey"]
            || i["expected_provisional_auth_alg"]
                .as_str()
                .unwrap_or("bip340")
                != strv(&p["auth_alg"])
            || i["expected_provisional_rp_id"] != p["rp_id"])
    {
        return Err("AUTH_KEY_UNPINNED");
    }
    let mut entry = Value::Null;
    if let Some(name) = p["name"].as_str() {
        ledger::observe(i)?;
        let r = resolve(i, name, &i["expected_registration"], &Value::Null, None)?;
        if upgrade {
            if r.registration["txid"] != p["firstupdate_txid"] {
                return Err(OWNER);
            }
            let depth = num(&chain["tip_height"])
                .saturating_sub(num(&r.history[0].raw["confirmed_height"]))
                + 1;
            if depth < num(&i["operator_min_depth"]).max(1) {
                return Err("CHAIN_DEPTH_INSUFFICIENT");
            }
        }
        gate(i, &r, true)?;
        let m = manifest(i, &r, &Value::Null, j)?;
        if i["auth_proof"]["head"].is_object()
            && i["auth_proof"]["head"]["type"] != "seallink-set-head/1"
        {
            return Err("AUTH_KEY_UNPINNED");
        }
        membership(i, "auth", &i["auth_proof"], &r, &m)?;
        entry = i["auth_proof"]["entry"].clone();
        check_policy(&entry, env, "AUTH_KEY_UNPINNED")?;
    } else if upgrade || i["expected_registration"].is_object() || i["expect_registration"] == true
    {
        return Err("AUTH_KEY_UNPINNED");
    }
    verify_device(i, env, &entry, true)?;
    if !entry.is_null() {
        check_seal(i, &entry["seal"], j)?;
    }
    nonce(i, j, p, "auth", &p["expires_at"])
}

fn command(i: &Value, j: &mut Value) -> R<()> {
    let env = &i["command"];
    let p = &env["payload"];
    wire::validate(env, Some("seallink-owner-command/1"), i)?;
    if i["is_foreign_service"] == true {
        return Err("DEVICE_UNAUTHORIZED");
    }
    bounds(i, p)?;
    ledger::observe(i)?;
    let now = num(&i["chain"]["now"]);
    if !(num(&p["iat"])..num(&p["exp"])).contains(&now) {
        return Err("INVOKE_TIME_INVALID");
    }
    if i["expected_target_executor"] != p["target_executor"] {
        return Err("DEVICE_UNAUTHORIZED");
    }
    let pin = &i["trust_root_pin"];
    if !pin.is_object() || pin["name"] != p["owner"] {
        return Err(OWNER);
    }

    if j.is_null() {
        return Err("JOURNAL_LOST");
    }
    let r = resolve(
        i,
        strv(&p["owner"]),
        &pin["registration"],
        &pin["owner_policy"],
        None,
    )?;
    gate(i, &r, true)?;
    let m = manifest(i, &r, &i["owner_manifest"], j).map_err(|e| {
        if e == "MANIFEST_UNAVAILABLE" {
            "DEVICE_UNAUTHORIZED"
        } else {
            e
        }
    })?;
    membership(i, "devices", &i["device_proof"], &r, &m)?;
    let entry = &i["device_proof"]["entry"];
    check_policy(entry, env, "DEVICE_UNAUTHORIZED")?;
    if num(&p["level"]) > num(&entry["ceiling"]) {
        return Err("DEVICE_UNAUTHORIZED");
    }
    verify_device(i, env, entry, false)?;
    check_seal(i, &entry["seal"], j)?;
    nonce(i, j, p, "owner-command", &p["exp"])
}

fn statement_slot(p: &Value) -> R<String> {
    let subject = &p["subject"];
    let fields: &[&str] = match strv(&p["statement_kind"]) {
        "config-section" => &["host_id", "section"],
        "transport-binding" => &["endpoint", "transport"],
        "profile-section" => &["section_kind"],
        "root-rotate" => &["host_id"],
        "root-cancel" => &["host_id", "override_id"],
        "migration-accept" | "migration-fence" => &["migration_id"],
        "identity-link" => &[],
        _ => return Err("WIRE_MEMBER"),
    };
    let mut slot = json!({});
    for k in fields {
        if let Some(v) = subject.get(*k) {
            slot[*k] = v.clone()
        }
    }
    if p["statement_kind"] == "identity-link" {
        slot = json!({"peer_name":subject["peer"]["name"],"peer_registration":subject["peer"]["registration"],"relation":subject["relation"]})
    }
    Ok(hash(&json!([
        p["issuer"]["name"],
        p["issuer"]["registration"],
        p["statement_kind"],
        hash(&slot)
    ])))
}

fn statement(i: &Value, j: &mut Value) -> R<()> {
    let env = &i["statement"];
    let p = &env["payload"];
    let pin = &p["issuer"];
    wire::validate(env, Some("seallink-statement/1"), i)?;
    bounds(i, p)?;
    ledger::observe(i)?;
    let now = num(&i["chain"]["now"]);
    if !(num(&p["not_before"])..num(&p["not_after"])).contains(&now) {
        return Err("INVOKE_TIME_INVALID");
    }
    let r = resolve(
        i,
        strv(&pin["name"]),
        &pin["registration"],
        &pin["owner_policy"],
        None,
    )?;
    let guardian = env.get("guardian_approvals").is_some();
    if guardian && !i["expected_policy"].is_null() {
        return Err("WIRE_SIGNATURE");
    }
    if guardian && p["guardian_context"]["ward_name"] != pin["name"] {
        return Err("ORIGIN_UNVERIFIED");
    }
    if guardian && r.origin.is_none() {
        return Err("ORIGIN_UNVERIFIED");
    }
    gate(i, &r, !guardian)?;
    let kind = strv(&p["statement_kind"]);
    let device = !i["device_proof"].is_null() || !env["signatures"]["policy"]["alg"].is_null();
    if i["is_foreign_service"] == true
        && (device || matches!(kind, "root-rotate" | "root-cancel" | "config-section"))
    {
        return Err("DEVICE_UNAUTHORIZED");
    }
    if !i["expected_policy"].is_null() && i["expected_policy"] != env["signatures"]["policy"] {
        return Err("WIRE_SIGNATURE");
    }
    if guardian {
        crate::origin::guardian_approvals(i, pin, env, None).map_err(|o| match o {
            Outcome::Refuse(code) => static_code(&code),
            _ => UNIMPLEMENTED,
        })?;
    } else if device {
        if matches!(
            kind,
            "root-rotate" | "root-cancel" | "migration-accept" | "migration-fence"
        ) {
            return Err("DEVICE_UNAUTHORIZED");
        }
        if env["signatures"]["policy"]["alg"]
            .as_str()
            .unwrap_or("")
            .starts_with("fido2-")
            && i["expected_rp_id"].is_null()
        {
            return Err("WIRE_SIGNATURE");
        }
        if i["device_proof"].is_null() {
            return Err("DEVICE_UNAUTHORIZED");
        }

        let m = manifest(i, &r, &i["owner_manifest"], j)?;
        membership(i, "devices", &i["device_proof"], &r, &m)?;
        let entry = &i["device_proof"]["entry"];
        check_policy(entry, env, "DEVICE_UNAUTHORIZED")?;
        let needed = if kind == "config-section" { 2 } else { 1 };
        if num(&entry["ceiling"]) < needed {
            return Err("DEVICE_UNAUTHORIZED");
        }
        verify_device(i, env, entry, false)?;
        check_seal(i, &entry["seal"], j)?;
    } else if matches!(kind, "migration-accept" | "migration-fence") {
        let m = manifest(i, &r, &i["owner_manifest"], j).map_err(|_| "WIRE_SIGNATURE")?;
        if m["service"]["receipt_key"].is_null()
            || env["signatures"]["policy"] != single(&m["service"]["receipt_key"])
        {
            return Err("WIRE_SIGNATURE");
        }
    } else {
        issuer(i, pin, env, "grant", num(&i["chain"]["tip_height"]))?;
    }
    if kind == "profile-section"
        && p["subject"]["visibility"] == "private"
        && (!i["private_body_hex"].is_null() || !i["private_body_salt_hex"].is_null())
    {
        let mut bytes = wire::unhex(strv(&i["private_body_salt_hex"]))
            .filter(|s| s.len() == 32)
            .ok_or("MANIFEST_MISMATCH")?;
        bytes.extend(
            wire::unhex(i["private_body_hex"].as_str().ok_or("MANIFEST_MISMATCH")?)
                .ok_or("MANIFEST_MISMATCH")?,
        );
        if p["body_sha256"] != wire::hex(&wire::tagged("seallink-clause/1", &bytes)) {
            return Err("MANIFEST_MISMATCH");
        }
    }
    if !p["seal"].is_null() {
        check_seal(i, &p["seal"], j)?;
    }
    if !j.is_null() {
        let slot = statement_slot(p)?;
        let old = &j["statement_heads"][&slot];
        let seq = num(&p["seq"]);
        let sha = hash(p);
        if seq < num(&old["seq"]) || (old["seq"] == p["seq"] && old["object_id"] != sha) {
            return Err("MANIFEST_ROLLBACK");
        }
        j["statement_heads"][slot] = json!({"seq":seq,"object_id":sha});
    }
    Ok(())
}

pub(super) fn entrypoint(name: &str, i: &Value) -> R<()> {
    verify_authority(name, i, &mut i["journal"].clone())
}

pub fn verify_authority(name: &str, i: &Value, j: &mut Value) -> R<()> {
    match name {
        "auth_challenge" => auth(i, false, j),
        "auth_upgrade" => auth(i, true, j),
        "owner_command" => command(i, j),
        "statement" => statement(i, j),
        _ => Err(UNIMPLEMENTED),
    }
}
