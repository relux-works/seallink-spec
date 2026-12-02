use super::{host_port, signature_set_with};
use crate::{
    constraints, ledger, name,
    trace::{Journal, Witness},
    wire, Decision,
};
use serde_json::{json, Value};

const MAIN: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
const BAD_CHALLENGE: &str = "AUTH_CHALLENGE_INVALID";
type R<T> = Result<T, String>;

fn digest(value: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(value)))
}
fn texts<'a>(v: &'a Value) -> R<Vec<&'a str>> {
    if v.is_null() {
        return Ok(vec![]);
    }
    v.as_array()
        .and_then(|a| a.iter().map(Value::as_str).collect())
        .ok_or_else(|| "WIRE_MEMBER".into())
}
fn guard(ok: bool, code: &str) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err(code.into())
    }
}
fn typ(v: &Value, kind: &str) -> R<()> {
    guard(v["type"] == kind, "WIRE_TYPE")
}
fn int(v: &Value) -> R<u64> {
    v.as_u64().ok_or_else(|| "WIRE_MEMBER".into())
}
fn result(res: R<()>) -> Decision {
    match res {
        Ok(()) => Decision::admit(),
        Err(s)
            if s.chars()
                .all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit()) =>
        {
            Decision::refuse(s)
        }
        Err(s) => Decision::unsupported(s),
    }
}

fn service_host(service: &str) -> Option<&str> {
    if service.contains(['?', '#', '@', '\\']) {
        return None;
    }
    let authority = if let Some(s) = service.strip_prefix("https://") {
        s.split('/').next()?
    } else {
        service
    };
    host_port(authority, 443).map(|_| authority)
}

fn credential_policy(p: &Value) -> Value {
    let mut policy = json!({"m":1,"pks":[p["auth_pubkey"]]});
    if p["auth_alg"] != "bip340" {
        policy["alg"] = p["auth_alg"].clone();
    }
    if let Some(rp) = p.get("rp_id") {
        policy["rp_id"] = rp.clone();
    }
    policy
}

fn nonce_record<'a>(i: &'a Value, p: &Value, upgrade: bool, j: &Journal) -> R<&'a Value> {
    let purpose = if upgrade {
        "auth-upgrade"
    } else {
        "auth-challenge"
    };
    let service = if upgrade {
        &i["expected_service_id"]
    } else {
        &i["service_id"]
    };
    let token = p["nonce"].as_str().ok_or("WIRE_MEMBER")?;
    let record = &i["journal"]["auth_nonces"][token];
    guard(
        record.is_object()
            && record["purpose"] == purpose
            && record["used"] != true
            && !j.seen_nonce("auth", token),
        BAD_CHALLENGE,
    )?;
    guard(
        service == &p["service_id"]
            && record["service_id"] == p["service_id"]
            && ["issued_at", "expires_at", "audience", "channel_binding"]
                .iter()
                .all(|k| record.get(k) == p.get(k))
            && i.get("expected_audience")
                .is_none_or(|v| p.get("audience") == Some(v))
            && i.get("expected_channel_binding")
                .is_none_or(|v| p.get("channel_binding") == Some(v)),
        BAD_CHALLENGE,
    )?;
    if let Some(account) = i.get("expected_account_id") {
        guard(account == &p["account_id"], BAD_CHALLENGE)?;
    }
    Ok(record)
}

fn validated_proof(
    i: &Value,
    modules: &[&str],
    kind: &str,
    proof: &Value,
    manifest: &Value,
    update: &Value,
    mut journal: Option<(&mut Journal, &mut Witness)>,
) -> R<()> {
    let (entry_type, depth, refusal) = match kind {
        "auth" => ("seallink-auth-entry/1", 16, "AUTH_KEY_UNPINNED"),
        "devices" => ("seallink-device-entry/1", 16, "DEVICE_UNAUTHORIZED"),
        "certs" => ("seallink-cert-entry/1", 20, "MANIFEST_MISMATCH"),
        "members" => ("seallink-member-entry/1", 34, "MANIFEST_MISMATCH"),
        _ => return Err("WIRE_MEMBER".into()),
    };
    guard(!proof.is_null(), refusal)?;
    let head = &proof["head"];
    let entry = &proof["entry"];
    let path = &proof["proof"];
    guard(
        proof.as_object().is_some_and(|v| {
            v.len() == 3
                && ["head", "entry", "proof"]
                    .iter()
                    .all(|k| v.contains_key(*k))
        }),
        "WIRE_MEMBER",
    )?;
    typ(head, "seallink-set-head/1")?;
    typ(entry, entry_type)?;
    wire::validate(head, modules)?;
    wire::validate(entry, modules)?;
    guard(
        constraints::validate_schema(
            "schemas/common.schema.json#/$defs/SetEntryMerkleProof",
            path,
        )?,
        "WIRE_MEMBER",
    )?;
    guard(head["set_kind"] == kind, refusal)?;
    guard(
        head["network"] == manifest["network"] && head["owner"] == manifest["owner"],
        "MANIFEST_MISMATCH",
    )?;
    let pin = &manifest["sets"][kind];
    guard(pin.is_object(), refusal)?;
    guard(
        pin["sha256"] == digest(head) && pin["seq"] == head["seq"],
        if kind == "devices" {
            "MANIFEST_MISMATCH"
        } else {
            refusal
        },
    )?;
    guard(
        entry["network"] == head["network"] && entry["owner"] == head["owner"],
        "MANIFEST_MISMATCH",
    )?;
    guard(
        path["leaf_digest"] == wire::hex(&wire::h_tag(entry_type, &wire::jcs(entry)))
            && path["root"] == head["merkle_root"]
            && wire::set_proof(
                entry,
                &path["steps"],
                depth,
                head["merkle_root"].as_str().ok_or(refusal)?,
            ),
        refusal,
    )?;
    if matches!(kind, "auth" | "devices") && entry.get("alg").is_none() {
        let key = &entry["key"];
        let single = digest(&json!({"m":1,"pks":[key]}));
        let value = &update["value"];
        for role in ["grant", "cred", "notary", "release"] {
            let pin = &value["link"][role];
            let preimage = &manifest["role_policies"][role];
            if pin == key
                || pin["p"] == single
                || pin.get("p").is_some()
                    && pin["p"] == digest(preimage)
                    && preimage["pks"]
                        .as_array()
                        .is_some_and(|pks| pks.contains(key))
            {
                return Err("NAME_VALUE_INVALID".into());
            }
        }
        if value.get("nostr") == Some(key) || value.pointer("/nostr/names/_") == Some(key) {
            return Err("NAME_VALUE_INVALID".into());
        }
        let owner = &update["owner_policy"];
        for signer in owner
            .get("pk")
            .into_iter()
            .chain(owner["pks"].as_array().into_iter().flatten())
        {
            if signer.as_str().and_then(|v| v.get(2..)) == key.as_str() {
                return Err("NAME_VALUE_INVALID".into());
            }
        }
    }
    if kind != "certs" {
        let seal = &entry["seal"];
        let token = format!(
            "seal:{}:{}",
            seal["txid"].as_str().ok_or("WIRE_MEMBER")?,
            int(&seal["vout"])?
        );
        guard(i["journal"]["closures"].get(&token).is_none(), "SEAL_SPENT")?;
        let mut ctx = i.clone();
        ctx["seal"] = seal.clone();
        let subject =
            json!({"subject_kind":"seal","outpoint":{"txid":seal["txid"],"vout":seal["vout"]}});
        if journal.as_ref().is_some_and(|(j, _)| j.is_closed(&subject)) {
            return Err("SEAL_SPENT".into());
        }
        if let Err(code) = ledger::evaluate_seal(&ctx, false) {
            if code == "SEAL_SPENT" {
                if let Some((j, w)) = journal.take() {
                    j.close(
                        w,
                        json!({"cause":code,"observed_at":i["chain"]["now"],"subject":subject}),
                    )?;
                }
            }
            return Err(code.into());
        }
    }
    Ok(())
}

fn origin_gate(
    c: &Value,
    owner: &str,
    update: &Value,
    i: &Value,
    modules: &[&str],
    forbid_ward: bool,
) -> R<Option<crate::origin::Status>> {
    let reg = &update["registration"];
    let mut linked = update.get("historical_origin").is_some();
    for u in c["names"][owner]["updates"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if u["op"] == "NAME_FIRSTUPDATE" && u["firstupdate_self_funded"] != true {
            continue;
        }
        for frame in u["opreturns"].as_array().into_iter().flatten() {
            let raw = frame["script_pubkey_hex"]
                .as_str()
                .ok_or("CHAIN_FRAME_INVALID")?;
            if let Some(f) = ledger::decode_frame(&wire::decode(raw)?)? {
                linked |= matches!(f["action"].as_str(), Some("0x0c" | "0x13"));
            }
        }
    }
    for (_, tx) in c["txs"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, tx)| tx["confirmed_height"].is_u64())
    {
        for op in tx["opreturns"].as_array().into_iter().flatten() {
            if let Some(s) = op["script_pubkey_hex"]
                .as_str()
                .filter(|s| s.starts_with("6a05534c4e4b13"))
            {
                if let Some(f) = ledger::decode_frame(&wire::decode(s)?)? {
                    linked |= f["b2_reg_txid"] == reg["txid"] && f["b2_reg_vout"] == reg["vout"];
                }
            }
        }
    }
    if linked || i.get("origin_bundle").is_some() {
        let source = if i["origin_bundle"].is_object() {
            i["origin_bundle"].clone()
        } else {
            let oid = update["historical_origin"]
                .as_str()
                .or_else(|| update["value"]["link"]["origin"].as_str())
                .ok_or("ORIGIN_UNVERIFIED")?;
            i["origin_bundles_by_oid"]
                .get(oid)
                .cloned()
                .ok_or("ORIGIN_UNVERIFIED")?
        };
        let mut ctx = i.clone();
        ctx["origin_bundle"] = source;
        let status = crate::origin::verify(&ctx, modules)?;
        guard(
            status.binding["name"] == owner
                && status.binding["registration"] == *reg
                && status.binding["owner_policy"] == update["owner_policy"]
                && update["value"]["link"]["origin"] == status.oid,
            "ORIGIN_UNVERIFIED",
        )?;
        guard(!forbid_ward || !status.ward, "WARD_AUTONOMOUS_FORBIDDEN")?;
        return Ok(Some(status));
    }
    Ok(None)
}

struct AnchoredSet {
    manifest: Value,
    update: Value,
    name: String,
}
impl AnchoredSet {
    fn load(
        i: &Value,
        modules: &[&str],
        owner: &str,
        registration: &Value,
        policy: &Value,
        presented: &Value,
        forbid_ward: bool,
    ) -> R<Self> {
        let c = &i["chain"];
        let u = name::resolve(c, owner, registration, policy, None, true)?;
        origin_gate(c, owner, &u, i, modules, forbid_ward)?;
        let m = name::manifest(c, &u, presented, modules)?;
        Ok(Self {
            manifest: m,
            update: u,
            name: owner.to_string(),
        })
    }
    fn record(&self, i: &Value, j: &mut Journal, w: &mut Witness) -> R<()> {
        let reg = &self.update["registration"];
        let mut body = json!({"name":self.name,"registration":reg,"seq":self.manifest["seq"],"manifest_sha256":digest(&self.manifest),"anchoring_txid":self.update["txid"]});
        if let Some(sets) = self.manifest.get("sets") {
            body["sets"] = sets.clone();
        }
        let previous = j.manifest(&self.name, reg);
        let active = previous
            .and_then(|v| v["anchoring_txid"].as_str())
            .is_some_and(|id| {
                i["chain"]["names"][&self.name]["updates"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|v| v["txid"] == id)
            });
        j.record_manifest(w, body, active)?;
        Ok(())
    }
}
fn challenge(
    i: &Value,
    modules: &[&str],
    env: &Value,
    upgrade: bool,
    j: &mut Journal,
    w: &mut Witness,
) -> R<()> {
    let p = &env["payload"];
    let c = &i["chain"];
    nonce_record(i, p, upgrade, j)?;
    let (start, end, now) = (
        int(&p["issued_at"])?,
        int(&p["expires_at"])?,
        int(&c["now"])?,
    );
    guard(end > start, BAD_CHALLENGE)?;
    guard(
        start <= now && now < end && end - start <= 120,
        "AUTH_CHALLENGE_EXPIRED",
    )?;
    guard(
        env["signatures"]["policy"] == credential_policy(p),
        "WIRE_SIGNATURE",
    )?;
    let fido = p["auth_alg"]
        .as_str()
        .is_some_and(|s| s.starts_with("fido2-"));
    let mut hosts = texts(&i["expected_origin_hosts"])?;
    let origins = texts(&i["allowed_fido2_origins"])?;
    if fido {
        let rp = p["rp_id"].as_str().ok_or("WIRE_SIGNATURE")?;
        let service = p["service_id"].as_str().ok_or(BAD_CHALLENGE)?;
        let endpoint = service_host(service);
        if let Some(exp) = i.get("expected_rp_id") {
            guard(exp == rp, BAD_CHALLENGE)?;
        } else {
            let (host, _) = endpoint
                .and_then(|s| host_port(s, 443))
                .ok_or(BAD_CHALLENGE)?;
            guard(
                host == rp
                    || rp != "localhost" && host.strip_suffix(rp).is_some_and(|s| s.ends_with('.')),
                BAD_CHALLENGE,
            )?;
        }
        if hosts.is_empty() {
            hosts.push(endpoint.unwrap_or(rp));
        }
        signature_set_with(env, &origins, &hosts, false)?;
    }
    if upgrade {
        guard(
            p["auth_pubkey"] == i["expected_provisional_auth_pubkey"]
                && p["auth_alg"]
                    == i["expected_provisional_auth_alg"]
                        .as_str()
                        .unwrap_or("bip340")
                && p.get("rp_id") == i.get("expected_provisional_rp_id"),
            "AUTH_KEY_UNPINNED",
        )?;
    }
    let mut verified = None;
    if let Some(owner) = p["name"].as_str() {
        let reg = &c["names"][owner]["registration"];
        if upgrade {
            guard(reg["txid"] == p["firstupdate_txid"], "NAME_OWNER_MISMATCH")?;
            let h = c["names"][owner]["updates"]
                .as_array()
                .and_then(|a| a.iter().find(|v| v["txid"] == p["firstupdate_txid"]))
                .and_then(|v| v["confirmed_height"].as_u64())
                .ok_or("CHAIN_DEPTH_INSUFFICIENT")?;
            guard(
                int(&c["tip_height"])?
                    .checked_sub(h)
                    .is_some_and(|n| n + 1 >= i["operator_min_depth"].as_u64().unwrap_or(1)),
                "CHAIN_DEPTH_INSUFFICIENT",
            )?;
        }
        let set = AnchoredSet::load(
            i,
            modules,
            owner,
            i.get("expected_registration").unwrap_or(reg),
            &Value::Null,
            &i["manifests"],
            true,
        )?;
        let proof = &i["auth_proof"];
        validated_proof(
            i,
            modules,
            "auth",
            proof,
            &set.manifest,
            &set.update,
            Some((j, w)),
        )?;
        let entry = &proof["entry"];
        guard(
            entry["key"] == p["auth_pubkey"]
                && entry["alg"].as_str().unwrap_or("bip340") == p["auth_alg"]
                && entry.get("rp_id") == p.get("rp_id"),
            "AUTH_KEY_UNPINNED",
        )?;
        if fido {
            signature_set_with(env, &origins, &hosts, entry["presence"] == "uv")?;
        }
        if let Some(expected) = i.get("expect_registration") {
            guard(expected == reg, "registration assertion failed")?;
        }
        verified = Some(set);
    } else {
        guard(!upgrade, "AUTH_KEY_UNPINNED")?;
    }
    if let Some(set) = verified {
        set.record(i, j, w)?;
    }
    let body =
        json!({"scope":"auth","nonce":p["nonce"],"invocation_id":digest(p),"expires_at":end});
    j.append(w, "nonce", body)?;
    Ok(())
}
fn owner_command(
    i: &Value,
    modules: &[&str],
    env: &Value,
    j: &mut Journal,
    w: &mut Witness,
) -> R<()> {
    let p = &env["payload"];
    let c = &i["chain"];
    guard(i["is_foreign_service"] != true, "DEVICE_UNAUTHORIZED")?;
    let now = int(&c["now"])?;
    guard(
        int(&p["iat"])? <= now && now < int(&p["exp"])?,
        "INVOKE_TIME_INVALID",
    )?;
    let owner = p["owner"].as_str().ok_or("WIRE_MEMBER")?;
    let pin = &i["trust_root_pin"];
    guard(
        p["target_executor"] == i["expected_target_executor"]
            && (i["owner_manifest"].is_object() || i["manifests"].is_object())
            && pin.is_object(),
        "DEVICE_UNAUTHORIZED",
    )?;
    guard(pin["name"] == owner, "NAME_OWNER_MISMATCH")?;
    let set = AnchoredSet::load(
        i,
        modules,
        owner,
        &pin["registration"],
        &pin["owner_policy"],
        i.get("owner_manifest").unwrap_or(&i["manifests"]),
        true,
    )?;
    let proof = &i["device_proof"];
    validated_proof(
        i,
        modules,
        "devices",
        proof,
        &set.manifest,
        &set.update,
        Some((j, w)),
    )?;
    let e = &proof["entry"];
    let policy = &env["signatures"]["policy"];
    guard(
        policy["m"] == 1
            && policy["pks"] == json!([e["key"]])
            && policy.get("alg") == e.get("alg")
            && policy.get("rp_id") == e.get("rp_id")
            && int(&e["ceiling"])? >= int(&p["level"])?,
        "DEVICE_UNAUTHORIZED",
    )?;
    if let Some(rp) = e.get("rp_id") {
        guard(i.get("expected_rp_id") == Some(rp), "WIRE_SIGNATURE")?;
        let mut hosts = texts(&i["expected_hosts"])?;
        if hosts.is_empty() {
            hosts.push(rp.as_str().ok_or("WIRE_SIGNATURE")?);
        }
        signature_set_with(
            env,
            &texts(&i["allowed_fido2_origins"])?,
            &hosts,
            e["presence"] == "uv",
        )?;
    }
    let nonce = p["nonce"].as_str().ok_or("WIRE_MEMBER")?;
    guard(!j.seen_nonce("owner-command", nonce), "INVOKE_REPLAY")?;
    set.record(i, j, w)?;
    j.append(w,"nonce",json!({"scope":"owner-command","nonce":nonce,"invocation_id":digest(p),"expires_at":p["exp"]}))?;
    Ok(())
}

fn envelope<'a>(runner: &str, i: &'a Value) -> Option<(&'a Value, &'static str)> {
    match runner {
        "statement" | "cert_entry_proof" => Some((&i["statement"], "seallink-statement/1")),
        "auth_challenge" => Some((&i["challenge"], "seallink-auth-challenge/1")),
        "auth_upgrade" => Some((&i["upgrade"], "seallink-auth-upgrade/1")),
        "owner_command" => Some((&i["command"], "seallink-owner-command/1")),
        _ => None,
    }
}
fn preflight(i: &Value, modules: &[&str], env: &Value, kind: &str) -> R<()> {
    typ(&env["payload"], kind)?;
    wire::validate_with_origins(env, modules, &texts(&i["allowed_fido2_origins"])?)?;
    let p = &env["payload"];
    let net = i["pinned_network"].as_str().unwrap_or("main");
    let genesis = i["pinned_genesis"].as_str().unwrap_or(MAIN);
    guard(
        p["network"] == net && p["genesis"] == genesis,
        "CHAIN_MISMATCH",
    )?;
    ledger::observe(i)?;
    Ok(())
}
fn verify(
    r: &str,
    i: &Value,
    modules: &[&str],
    env: &Value,
    j: &mut Journal,
    w: &mut Witness,
) -> R<()> {
    guard(&j.witness == w, "JOURNAL_FENCED")?;
    if matches!(r, "statement" | "cert_entry_proof") {
        statement(i, modules, env, r == "cert_entry_proof", Some((j, w)))
    } else if r == "owner_command" {
        owner_command(i, modules, env, j, w)
    } else {
        challenge(i, modules, env, r == "auth_upgrade", j, w)
    }
}
pub fn run_with_journal(
    r: &str,
    i: &Value,
    modules: &[&str],
    j: &mut Journal,
    w: &mut Witness,
) -> Option<Decision> {
    let (env, kind) = envelope(r, i)?;
    Some(result(
        preflight(i, modules, env, kind).and_then(|_| verify(r, i, modules, env, j, w)),
    ))
}
fn standalone_set(r: &str, i: &Value, modules: &[&str]) -> R<()> {
    let member = r == "member_entry_proof";
    let kind = if member {
        "members"
    } else {
        i["set_kind"].as_str().ok_or("WIRE_MEMBER")?
    };
    guard(
        matches!(kind, "auth" | "devices" | "certs" | "members"),
        "WIRE_MEMBER",
    )?;
    ledger::observe(i)?;
    let owner = i[if member {
        "operator_name"
    } else {
        "owner_name"
    }]
    .as_str()
    .ok_or("NAME_NOT_FOUND")?;
    let provided = &i[if member {
        "operator_manifest"
    } else {
        "owner_manifest"
    }];
    let set = AnchoredSet::load(
        i,
        modules,
        owner,
        &i["expected_registration"],
        &i["expected_owner_policy"],
        provided,
        kind != "certs",
    )?;
    let proof = &i[if member {
        "member_proof"
    } else {
        "entry_proof"
    }];
    let mut journal = i
        .get("journal")
        .map(|s| {
            Journal::from_seed(
                s,
                i["pinned_network"].as_str().unwrap_or("main"),
                i["pinned_genesis"].as_str().unwrap_or(MAIN),
            )
        })
        .transpose()?;
    validated_proof(
        i,
        modules,
        kind,
        proof,
        &set.manifest,
        &set.update,
        journal.as_mut().map(|(j, w)| (j, w)),
    )?;
    if member {
        guard(
            ["name", "registration", "owner_policy"]
                .iter()
                .all(|k| proof["entry"][k] == i["member_pin"][k]),
            "MANIFEST_MISMATCH",
        )?;
    }
    if let Some((j, w)) = &mut journal {
        set.record(i, j, w)?;
    }
    Ok(())
}
pub fn run(r: &str, i: &Value, modules: &[&str]) -> Option<Decision> {
    if matches!(r, "member_entry_proof" | "set_entry") {
        return Some(result(standalone_set(r, i, modules)));
    }
    let (env, kind) = envelope(r, i)?;
    let out = (|| {
        preflight(i, modules, env, kind)?;
        let seed = &i["journal"];
        if seed.is_null() && matches!(r, "statement" | "cert_entry_proof") {
            return statement(i, modules, env, r == "cert_entry_proof", None);
        }
        if seed.is_null()
            && r == "owner_command"
            && i["owner_manifest"].is_null()
            && i["trust_root_pin"].is_null()
        {
            return Err("DEVICE_UNAUTHORIZED".into());
        }
        guard(seed.is_object(), "JOURNAL_LOST")?;
        let (mut j, mut w) = Journal::from_seed(
            seed,
            i["pinned_network"].as_str().unwrap_or("main"),
            i["pinned_genesis"].as_str().unwrap_or(MAIN),
        )?;
        verify(r, i, modules, env, &mut j, &mut w)
    })();
    Some(result(out))
}

fn check_role(head: &Value, chain: &Value, role: &str, policy: &Value) -> R<()> {
    let direct = &head["value"]["link"][role];
    guard(
        (direct.is_string() && policy == &json!({"m":1,"pks":[direct]}))
            || direct["p"] == digest(policy),
        "WIRE_SIGNATURE",
    )?;
    let disclosed = json!({"role_policies":{role:policy}});
    name::disjoint(&head["value"], &head["owner_policy"], &disclosed)?;
    name::check_break(
        head,
        &chain["genesis"],
        role,
        policy,
        int(&chain["tip_height"])?,
    )
}

fn guardian_statement(
    i: &Value,
    modules: &[&str],
    env: &Value,
    s: &crate::origin::Status,
) -> R<()> {
    let p = &env["payload"];
    let ctx = &p["guardian_context"];

    guard(
        ctx["ward_name"] == p["issuer"]["name"] && ctx["origin_id"] == s.oid,
        "ORIGIN_UNVERIFIED",
    )?;
    guard(
        s.ward
            && p["statement_kind"] == "identity-link"
            && ctx["event_class"] == "contract_assent"
            && ctx["revision"] == s.roster["revision"],
        "GUARDIAN_QUORUM_UNMET",
    )?;
    let mut names = std::collections::HashSet::new();
    let mut registrations = std::collections::HashSet::new();
    let mut keys = std::collections::HashSet::new();
    for a in env["guardian_approvals"]
        .as_array()
        .ok_or("GUARDIAN_QUORUM_UNMET")?
    {
        guard(a["revision"] == ctx["revision"], "GUARDIAN_QUORUM_UNMET")?;
        let slot = int(&a["slot"])?.to_string();
        let guardian = &s.slot_records[&slot]["payload"]["guardian"];
        guard(
            s.slots[&slot] == "active" && a["guardian_name"] == guardian["name"],
            "GUARDIAN_INACTIVE",
        )?;
        let n = guardian["name"].as_str().ok_or("GUARDIAN_INACTIVE")?;
        guard(
            names.insert(n.to_owned())
                && registrations.insert(wire::jcs(&guardian["registration"])),
            "GUARDIAN_INACTIVE",
        )?;
        for sig in a["signatures"]["sigs"].as_array().ok_or("WIRE_SIGNATURE")? {
            guard(
                keys.insert(sig["pk"].as_str().ok_or("WIRE_SIGNATURE")?),
                "GUARDIAN_INACTIVE",
            )?;
        }
        let g = name::resolve(
            &i["chain"],
            n,
            &guardian["registration"],
            &guardian["owner_policy"],
            None,
            true,
        )?;
        let mut guardian_ctx = i.clone();
        guardian_ctx
            .as_object_mut()
            .ok_or("WIRE_MEMBER")?
            .remove("origin_bundle");
        origin_gate(&i["chain"], n, &g, &guardian_ctx, modules, true)?;
        check_role(&g, &i["chain"], "grant", &a["signatures"]["policy"])?;
    }
    let q = &s.roster["quorums"]["contract_assent"];
    let den = int(&q["den"])?;
    guard(den > 0, "GUARDIAN_QUORUM_UNMET")?;
    let needed =
        int(&q["min"])?.max((int(&s.roster["revision_size"])? * int(&q["num"])?).div_ceil(den));
    guard(names.len() as u64 >= needed, "GUARDIAN_QUORUM_UNMET")
}

fn statement_scope(p: &Value) -> R<String> {
    let kind = p["statement_kind"].as_str().ok_or("WIRE_MEMBER")?;
    let s = &p["subject"];
    let fields: &[&str] = match kind {
        "config-section" => &["host_id", "section"],
        "transport-binding" => &["endpoint", "transport"],
        "profile-section" => &["section_kind"],
        "root-rotate" => &["host_id"],
        "root-cancel" => &["host_id", "override_id"],
        "migration-accept" | "migration-fence" => &["migration_id"],
        "identity-link" => &["relation"],
        _ => return Err("WIRE_MEMBER".into()),
    };
    let mut scope = json!({});
    for k in fields {
        if let Some(v) = s.get(k) {
            scope[k] = v.clone();
        }
    }
    if kind == "identity-link" {
        scope["peer_name"] = s["peer"]["name"].clone();
        scope["peer_registration"] = s["peer"]["registration"].clone();
    }
    Ok(digest(&json!({"scope":scope,"statement_kind":kind})))
}

fn statement(
    i: &Value,
    modules: &[&str],
    env: &Value,
    cert: bool,
    mut journal: Option<(&mut Journal, &mut Witness)>,
) -> R<()> {
    let p = &env["payload"];
    let pin = &p["issuer"];
    let n = pin["name"].as_str().ok_or("WIRE_MEMBER")?;
    let chain = &i["chain"];
    let now = int(&chain["now"])?;
    let policy = &env["signatures"]["policy"];
    let kind = p["statement_kind"].as_str().ok_or("WIRE_MEMBER")?;
    let device = i.get("device_proof").is_some() || policy.get("alg").is_some();
    let guarded = env.get("guardian_approvals").is_some();
    let migrated = matches!(kind, "migration-fence" | "migration-accept");
    guard(
        i["is_foreign_service"] != true
            || !(device || matches!(kind, "config-section" | "root-rotate" | "root-cancel")),
        "DEVICE_UNAUTHORIZED",
    )?;
    guard(
        int(&p["not_before"])? <= now && now < int(&p["not_after"])?,
        "INVOKE_TIME_INVALID",
    )?;
    let upd = name::resolve(
        chain,
        n,
        &pin["registration"],
        &pin["owner_policy"],
        None,
        true,
    )?;
    let status = origin_gate(chain, n, &upd, i, modules, !guarded)?;
    if i.get("expected_policy").is_some() {
        guard(
            !guarded && i["expected_policy"] == *policy,
            "WIRE_SIGNATURE",
        )?;
    }
    let mut verified = None;
    let presented = i.get("owner_manifest").unwrap_or(&i["manifests"]);
    if device || migrated || cert {
        let manifest = name::manifest(chain, &upd, presented, modules)?;
        let set = AnchoredSet {
            manifest,
            update: upd.clone(),
            name: n.into(),
        };
        if cert {
            let proof = &i["cert_proof"];
            validated_proof(i, modules, "certs", proof, &set.manifest, &upd, None)?;
            let entry = &proof["entry"];
            guard(
                entry["seq"] == p["seq"]
                    && entry["statement_kind"] == kind
                    && entry["statement_id"] == digest(p)
                    && entry["statement_content_addr"] == digest(env),
                "MANIFEST_MISMATCH",
            )?;
        }
        if device {
            guard(
                !migrated && !matches!(kind, "root-cancel" | "root-rotate"),
                "DEVICE_UNAUTHORIZED",
            )?;
            let proof = &i["device_proof"];
            if let Some(rp) = policy.get("rp_id") {
                guard(i.get("expected_rp_id") == Some(rp), "WIRE_SIGNATURE")?;
            }
            guard(!proof.is_null(), "DEVICE_UNAUTHORIZED")?;
            validated_proof(
                i,
                modules,
                "devices",
                proof,
                &set.manifest,
                &upd,
                journal.as_mut().map(|(j, w)| (&mut **j, &mut **w)),
            )?;
            let entry = &proof["entry"];
            guard(
                policy["m"] == 1
                    && policy["pks"] == json!([entry["key"]])
                    && policy.get("alg") == entry.get("alg")
                    && policy.get("rp_id") == entry.get("rp_id"),
                "DEVICE_UNAUTHORIZED",
            )?;
            guard(
                int(&entry["ceiling"])? >= if kind == "config-section" { 2 } else { 1 },
                "DEVICE_UNAUTHORIZED",
            )?;
            if let Some(rp) = policy.get("rp_id") {
                let mut hosts = texts(&i["expected_hosts"])?;
                if hosts.is_empty() {
                    hosts.push(rp.as_str().ok_or("WIRE_SIGNATURE")?);
                }
                signature_set_with(
                    env,
                    &texts(&i["allowed_fido2_origins"])?,
                    &hosts,
                    entry["presence"] == "uv",
                )?;
            }
        } else if migrated {
            let key = &set.manifest["service"]["receipt_key"];
            guard(key.is_string(), "SERVICE_MIGRATION_INVALID")?;
            guard(policy == &json!({"m":1,"pks":[key]}), "WIRE_SIGNATURE")?;
        }
        verified = Some(set);
    }
    if guarded {
        guardian_statement(i, modules, env, status.as_ref().ok_or("ORIGIN_UNVERIFIED")?)?;
    } else if !device && !migrated {
        check_role(&upd, chain, "grant", policy)?;
    }
    if let Some(seal) = p.get("seal") {
        let subject =
            json!({"subject_kind":"seal","outpoint":{"txid":seal["txid"],"vout":seal["vout"]}});
        guard(
            !journal.as_ref().is_some_and(|(j, _)| j.is_closed(&subject)),
            "SEAL_SPENT",
        )?;
        let mut ctx = i.clone();
        ctx["seal"] = seal.clone();
        if let Err(code) = ledger::evaluate_seal(&ctx, false) {
            if code == "SEAL_SPENT" {
                if let Some((j, w)) = journal.as_mut() {
                    j.close(w, json!({"cause":code,"observed_at":now,"subject":subject}))?;
                }
            }
            return Err(code.into());
        }
    }
    if kind == "profile-section"
        && p["subject"]["visibility"] == "private"
        && (i.get("private_body_hex").is_some() || i.get("private_body_salt_hex").is_some())
    {
        let mut body = wire::decode(
            i["private_body_salt_hex"]
                .as_str()
                .ok_or("MANIFEST_MISMATCH")?,
        )
        .map_err(|_| "MANIFEST_MISMATCH")?;
        guard(body.len() == 32, "MANIFEST_MISMATCH")?;
        body.extend(
            wire::decode(i["private_body_hex"].as_str().ok_or("MANIFEST_MISMATCH")?)
                .map_err(|_| "MANIFEST_MISMATCH")?,
        );
        guard(
            wire::hex(&wire::h_tag("seallink-clause/1", &body)) == p["body_sha256"],
            "MANIFEST_MISMATCH",
        )?;
    }
    if let Some((j, w)) = journal {
        let scope = statement_scope(p)?;
        // Validate both the cache and durable head before advancing either.
        let mut next = j.clone();
        let mut witness = w.clone();
        next.check_statement(
            n,
            &pin["registration"],
            kind,
            &scope,
            int(&p["seq"])?,
            &digest(env),
        )?;
        if let Some(set) = verified {
            set.record(i, &mut next, &mut witness)?;
        }
        *j = next;
        *w = witness;
    }
    Ok(())
}
