use super::*;
pub(super) fn gate(root: &Path, c: &V, n: &Name, i: &V, cfg: &V, forbid_ward: bool) -> R<()> {
    if n.origin.is_null() {
        return Ok(());
    }
    let b = i["origin_bundles_by_oid"]
        .get(s(&n.origin))
        .unwrap_or(&i["origin_bundle"]);
    guard(
        b.is_object() && hash(&b["origin"]["payload"]) == n.origin,
        "ORIGIN_UNVERIFIED",
    )?;
    let verdict = origin(root, c, b, i, cfg)?;
    guard(
        !forbid_ward || verdict != "ADMIT_WARD",
        "WARD_AUTONOMOUS_FORBIDDEN",
    )?;
    if b["origin"]["payload"]["name_recovery"]["mode"] == "none"
        && array(&b["voluntary_rebind_bindings"]).is_empty()
        && b["capacity_record"].is_null()
    {
        let bind = &b["name_binding"];
        guard(
            bind["name"] == n.name
                && bind["registration"] == n.reg
                && bind["owner_policy"] == n.head().owner,
            "ORIGIN_BINDING_INVALID",
        )?;
        Ok(())
    } else {
        Err(TODO.into())
    }
}
fn entry(
    root: &Path,
    c: &V,
    kind: &str,
    n: &Name,
    explicit: &V,
    proof: &V,
    i: &V,
    cfg: &V,
) -> R<V> {
    gate(root, c, n, i, cfg, false)?;
    let m = manifest(root, c, n, i, explicit, cfg)?;
    let head = &proof["head"];
    let e = &proof["entry"];
    let p = &proof["proof"];
    let (typ, d, error) = match kind {
        "auth" => ("seallink-auth-entry/1", 16, "AUTH_KEY_UNPINNED"),
        "devices" => ("seallink-device-entry/1", 16, "DEVICE_UNAUTHORIZED"),
        "members" => ("seallink-member-entry/1", 34, "MANIFEST_MISMATCH"),
        "certs" => ("seallink-cert-entry/1", 20, "MANIFEST_MISMATCH"),
        _ => return Err("WIRE_TYPE".into()),
    };
    let pin = &m["sets"][kind];
    guard(
        pin.is_object()
            && head["type"] == "seallink-set-head/1"
            && head["set_kind"] == kind
            && head["owner"] == n.name
            && head["network"] == c["network"]
            && pin["seq"] == head["seq"]
            && pin["sha256"] == hash(head),
        error,
    )?;
    wire_obj(root, head, "seallink-set-head/1", cfg)?;
    guard(
        e["type"] == typ && e["owner"] == n.name && e["network"] == c["network"],
        error,
    )?;
    wire_obj(root, e, typ, cfg)?;
    guard(
        p["root"] == head["merkle_root"]
            && p["leaf_digest"] == digest(e)
            && array(&p["steps"]).len() == d,
        error,
    )?;
    ledger::merkle_proof(p, s(&head["merkle_root"]), d).map_err(|_| error)?;
    if matches!(kind, "auth" | "devices") && e["alg"].as_str().unwrap_or("bip340") == "bip340" {
        disjoint(
            &n.head().value,
            &n.head().owner,
            &m["role_policies"],
            Some(&e["key"]),
        )?;
    }
    if kind != "certs" {
        let q = &e["seal"];
        let key = regkey(q);
        guard(i["journal"]["closures"][&key].is_null(), "SEAL_SPENT")?;
        seal(c, q, depth(i, cfg), None)?;
    }
    Ok(e.clone())
}
fn sign_policy(key: &V, alg: &V, rp: &V) -> V {
    let mut v = threshold(key);
    if alg.as_str().is_some_and(|a| a != "bip340") {
        v["alg"] = alg.clone();
    }
    if !rp.is_null() {
        v["rp_id"] = rp.clone();
    }
    v
}
fn signature_presence(env: &V, e: &V) -> R<()> {
    let flags = match s(&e["presence"]) {
        "up" => 1,
        "uv" => 5,
        _ => return Ok(()),
    };
    for sig in array(&env["signatures"]["sigs"]) {
        let bytes = hex::decode(s(&sig["authenticator_data_hex"])).map_err(|_| "WIRE_SIGNATURE")?;
        guard(
            bytes.get(32).is_some_and(|b| b & flags == flags),
            "WIRE_SIGNATURE",
        )?;
    }
    Ok(())
}
fn device(root: &Path, c: &V, n: &Name, env: &V, i: &V, cfg: &V, level: u64) -> R<()> {
    guard(
        option(i, cfg, "is_foreign_service") != true,
        "DEVICE_UNAUTHORIZED",
    )?;
    let e = entry(
        root,
        c,
        "devices",
        n,
        &i["owner_manifest"],
        &i["device_proof"],
        i,
        cfg,
    )?;
    guard(
        num(&e["ceiling"]).is_some_and(|n| n >= level)
            && sign_policy(&e["key"], &e["alg"], &e["rp_id"]) == env["signatures"]["policy"],
        "DEVICE_UNAUTHORIZED",
    )?;
    signature_presence(env, &e)
}
fn statement(root: &Path, c: &V, env: &V, i: &V, cfg: &V) -> R<()> {
    wire_obj(root, env, "seallink-statement/1", cfg)?;
    let p = &env["payload"];
    let pin = &p["issuer"];
    matching_chain(p, c)?;
    observation(c, i, cfg, false)?;
    let now = uint(&c["now"], "CHAIN_CLOCK_ERROR")?;
    guard(
        num(&p["not_before"]).is_some_and(|a| a <= now)
            && num(&p["not_after"]).is_some_and(|b| b > now),
        "INVOKE_TIME_INVALID",
    )?;
    let kind = s(&p["statement_kind"]);
    if matches!(kind, "migration-fence" | "migration-accept") {
        guard(
            array(&cfg["enabled_modules"]).contains(&json!("service-migration")),
            "ACTION_UNSUPPORTED",
        )?;
    }
    let n = resolve(
        root,
        c,
        s(&pin["name"]),
        &pin["registration"],
        &pin["owner_policy"],
        None,
        i,
        cfg,
    )?;
    gate(root, c, &n, i, cfg, env["guardian_approvals"].is_null())?;
    if !env["guardian_approvals"].is_null() {
        return Err(TODO.into());
    }
    if let Some(expected) = i.get("expected_policy") {
        guard(env["signatures"]["policy"] == *expected, "WIRE_SIGNATURE")?;
    }
    if !i["device_proof"].is_null() {
        guard(
            matches!(
                kind,
                "config-section" | "profile-section" | "transport-binding" | "identity-link"
            ),
            "DEVICE_UNAUTHORIZED",
        )?;
        device(
            root,
            c,
            &n,
            env,
            i,
            cfg,
            if kind == "config-section" { 2 } else { 1 },
        )?;
    } else if kind == "migration-fence" {
        return Err(TODO.into());
    } else {
        let mut signer = pin.clone();
        signer["role_policy"] = env["signatures"]["policy"].clone();
        issuer(
            root,
            c,
            &signer,
            "grant",
            env,
            uint(&c["tip_height"], "CHAIN_UNHEALTHY")?,
            true,
            i,
            cfg,
        )?;
    }
    if p["subject"]["visibility"] == "private"
        && (i.get("private_body_hex").is_some() || i.get("private_body_salt_hex").is_some())
    {
        let mut salt =
            hex::decode(s(&i["private_body_salt_hex"])).map_err(|_| "MANIFEST_MISMATCH")?;
        guard(salt.len() == 32, "MANIFEST_MISMATCH")?;
        salt.extend(
            hex::decode(i["private_body_hex"].as_str().ok_or("MANIFEST_MISMATCH")?)
                .map_err(|_| "MANIFEST_MISMATCH")?,
        );
        guard(
            p["body_sha256"] == hex::encode(wire::tagged("seallink-clause/1", &salt)),
            "MANIFEST_MISMATCH",
        )?;
    }
    if let Some(q) = p.get("seal") {
        guard(i["journal"]["closures"][regkey(q)].is_null(), "SEAL_SPENT")?;
        seal(c, q, depth(i, cfg), None)?;
    }
    if i["journal"].get("statement_heads").is_some() {
        return Err(TODO.into());
    }
    Ok(())
}
fn auth(root: &Path, c: &V, i: &V, cfg: &V, up: bool, journal: &mut V) -> R<()> {
    let (env, typ, service) = if up {
        (
            &i["upgrade"],
            "seallink-auth-upgrade/1",
            &i["expected_service_id"],
        )
    } else {
        (
            &i["challenge"],
            "seallink-auth-challenge/1",
            &i["service_id"],
        )
    };
    wire_obj(root, env, typ, cfg)?;
    let p = &env["payload"];
    matching_chain(p, c)?;
    crate::journal::continuity(journal)?;
    let j = &*journal;
    let rec = &j["auth_nonces"][s(&p["nonce"])];
    let err = "AUTH_CHALLENGE_INVALID";
    guard(!j.is_null(), "JOURNAL_LOST")?;
    guard(
        p["service_id"] == *service
            && rec.is_object()
            && rec["used"] == false
            && [
                "service_id",
                "issued_at",
                "expires_at",
                "audience",
                "channel_binding",
            ]
            .iter()
            .all(|k| p[*k] == rec[*k]),
        err,
    )?;
    for (field, local) in [
        ("audience", "expected_audience"),
        ("channel_binding", "expected_channel_binding"),
    ] {
        if let Some(v) = i.get(local) {
            guard(p[field] == *v, err)?;
        }
    }
    let now = uint(&c["now"], "CHAIN_CLOCK_ERROR")?;
    let a = uint(&p["issued_at"], "AUTH_CHALLENGE_EXPIRED")?;
    let b = uint(&p["expires_at"], "AUTH_CHALLENGE_EXPIRED")?;
    guard(
        a <= now && now < b && b - a <= 120,
        "AUTH_CHALLENGE_EXPIRED",
    )?;
    let alg = s(&p["auth_alg"]);
    if up {
        guard(
            i.get("expected_account_id")
                .is_none_or(|v| *v == p["account_id"])
                && p["auth_pubkey"] == i["expected_provisional_auth_pubkey"]
                && p["auth_alg"]
                    == option(i, cfg, "expected_provisional_auth_alg")
                        .as_str()
                        .unwrap_or("bip340")
                && p["rp_id"] == i["expected_provisional_rp_id"],
            err,
        )?;
    }
    if alg.starts_with("fido2-") {
        let srv = s(service);
        guard(!srv.contains(['?', '#', '@']), err)?;
        let url = if srv.contains("://") {
            srv.into()
        } else {
            format!("https://{srv}")
        };
        let host = url::Url::parse(&url).map_err(|_| err)?;
        let rp = i["expected_rp_id"]
            .as_str()
            .or(host.host_str())
            .ok_or(err)?;
        guard(rp.contains('.') && p["rp_id"] == rp, err)?;
    }
    guard(
        env["signatures"]["policy"] == sign_policy(&p["auth_pubkey"], &p["auth_alg"], &p["rp_id"]),
        "WIRE_SIGNATURE",
    )?;
    if let Some(name) = p["name"].as_str() {
        observation(c, i, cfg, false)?;
        let n = resolve(
            root,
            c,
            name,
            &i["expected_registration"],
            &V::Null,
            None,
            i,
            cfg,
        )?;
        gate(root, c, &n, i, cfg, true)?;
        if up {
            guard(n.reg["txid"] == p["firstupdate_txid"], err)?;
            guard(
                num(&c["tip_height"]).unwrap_or(0).saturating_sub(
                    num(&n.confirmed[0].raw["confirmed_height"]).unwrap_or(u64::MAX),
                ) + 1
                    >= depth(i, cfg),
                "CHAIN_DEPTH_INSUFFICIENT",
            )?;
        }
        let e = entry(root, c, "auth", &n, &V::Null, &i["auth_proof"], i, cfg)?;
        guard(
            e["key"] == p["auth_pubkey"]
                && e["rp_id"] == p["rp_id"]
                && e["alg"].as_str().unwrap_or("bip340") == alg,
            "AUTH_KEY_UNPINNED",
        )?;
        signature_presence(env, &e)?;
    }
    crate::journal::consume_nonce(root, journal, "auth", s(&p["nonce"]), &hash(p), b, cfg).map_err(
        |e| {
            if e == "INVOKE_REPLAY" {
                "AUTH_CHALLENGE_INVALID".into()
            } else {
                e
            }
        },
    )
}
fn assent(root: &Path, c: &V, contract: &V, env: &V, i: &V, cfg: &V) -> R<()> {
    wire_obj(root, contract, "seallink-contract/1", cfg)?;
    wire_obj(root, env, "seallink-assent/1", cfg)?;
    matching_chain(contract, c)?;
    let p = &env["payload"];
    matching_chain(p, c)?;
    let er = "CONTRACT_ASSENT_INVALID";
    guard(
        p["target_type"] == contract["type"] && p["target_id"] == hash(contract),
        er,
    )?;
    let party = array(&contract["parties"])
        .iter()
        .find(|x| x["party_id"] == p["party_id"])
        .ok_or(er)?;
    guard(
        party["role"] == p["party_role"]
            && (p["party_name"].is_null() || p["party_name"] == party["name_pin"]["name"]),
        er,
    )?;
    let mut height = num(&i["anchor_height"]);
    let mut t = num(&i["anchor_time"]);
    if let Some(a) = i["contract_anchor_txid"].as_str() {
        let tx = &c["txs"][a];
        let h = confirmed(c, tx, depth(i, cfg), "CHAIN_FRAME_INVALID")?;
        anchor_frame(tx, 7, &hash(contract))?;
        guard(height.is_none_or(|x| x == h), "CHAIN_FRAME_INVALID")?;
        height = Some(h);
        let tm = uint(&tx["block_time"], "CHAIN_FRAME_INVALID")?;
        guard(t.is_none_or(|x| x == tm), "CHAIN_FRAME_INVALID")?;
        t = Some(tm);
    }
    if height.is_some() && t.is_none() {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    let time = t.unwrap_or(uint(&c["now"], "CHAIN_CLOCK_ERROR")?);
    let issued = uint(&p["issued_at"], er)?;
    let exp = uint(&p["expires_at"], er)?;
    guard(issued <= time && time < exp && exp - issued <= 259200, er)?;
    if !party["ward_origin_id"].is_null() {
        guard(
            !env["guardian_approvals"].is_null(),
            "WARD_AUTONOMOUS_FORBIDDEN",
        )?;
        let b = i["origin_bundles_by_oid"]
            .get(s(&party["ward_origin_id"]))
            .unwrap_or(&i["origin_bundle"]);
        guard(
            !b.is_null() && hash(&b["origin"]["payload"]) == party["ward_origin_id"],
            "ORIGIN_UNVERIFIED",
        )?;
        guard(
            p["guardian_context"]["origin_id"] == party["ward_origin_id"]
                && p["guardian_context"]["ward_name"] == party["name_pin"]["name"],
            "ORIGIN_UNVERIFIED",
        )?;
        if let Some(h) = height {
            let mut opts = i.clone();
            opts["at_height"] = h.into();
            opts["at_time"] = time.into();
            origin(root, c, b, &opts, cfg)?;
        } else {
            origin(root, c, b, i, cfg)?;
        }
        return Err(TODO.into());
    }
    guard(
        env["signatures"]["policy"] == party["signing_policy"],
        "WIRE_SIGNATURE",
    )?;
    if let Some(pin) = party.get("name_pin") {
        let mut signer = pin.clone();
        signer["role_policy"] = party["signing_policy"].clone();
        issuer(
            root,
            c,
            &signer,
            "grant",
            env,
            height.unwrap_or(uint(&c["tip_height"], "CHAIN_UNHEALTHY")?),
            height.is_none(),
            i,
            cfg,
        )?;
    }
    Ok(())
}
pub(super) fn run(r: &str, i: &V, cfg: &V, root: &Path) -> R<String> {
    let c = &i["chain"];
    match r {
        "statement" => statement(root, c, &i["statement"], i, cfg)?,
        "auth_challenge" | "auth_upgrade" => {
            return with_journal(r, i, cfg, root, &mut i["journal"].clone());
        }
        "set_entry" | "cert_entry_proof" | "member_entry_proof" => {
            let (kind, proof, name, man) = match r {
                "set_entry" => (
                    s(&i["set_kind"]),
                    &i["entry_proof"],
                    &i["owner_name"],
                    &i["owner_manifest"],
                ),
                "member_entry_proof" => (
                    "members",
                    &i["member_proof"],
                    &i["operator_name"],
                    &i["operator_manifest"],
                ),
                _ => (
                    "certs",
                    &i["cert_proof"],
                    &i["statement"]["payload"]["issuer"]["name"],
                    &i["owner_manifest"],
                ),
            };
            observation(c, i, cfg, false)?;
            let n = resolve(
                root,
                c,
                s(name),
                &i["expected_registration"],
                &i["expected_owner_policy"],
                None,
                i,
                cfg,
            )?;
            let e = entry(root, c, kind, &n, man, proof, i, cfg)?;
            if r == "cert_entry_proof" {
                let env = &i["statement"];
                let p = &env["payload"];
                guard(
                    e["statement_id"] == hash(p)
                        && e["statement_content_addr"] == hash(env)
                        && e["statement_kind"] == p["statement_kind"]
                        && e["seq"] == p["seq"],
                    "MANIFEST_MISMATCH",
                )?;
                statement(root, c, env, i, cfg)?;
            } else if r == "member_entry_proof" {
                let p = &i["member_pin"];
                guard(pin_eq(&e, p), "NAME_OWNER_MISMATCH")?;
                let m = resolve(
                    root,
                    c,
                    s(&p["name"]),
                    &p["registration"],
                    &p["owner_policy"],
                    None,
                    i,
                    cfg,
                )?;
                gate(root, c, &m, i, cfg, false)?;
            }
        }
        "owner_command" => return with_journal(r, i, cfg, root, &mut i["journal"].clone()),
        "assent" | "contract_assents" => {
            observation(c, i, cfg, false)?;
            let k = &i["contract"];
            if r == "assent" {
                assent(root, c, k, &i["assent"], i, cfg)?;
            } else {
                wire_obj(root, k, "seallink-contract/1", cfg)?;
                let mut seen = HashSet::new();
                for a in array(&i["assents"]) {
                    guard(
                        seen.insert(s(&a["payload"]["party_id"])),
                        "CONTRACT_ASSENT_INVALID",
                    )?;
                    assent(root, c, k, a, i, cfg)?;
                }
                guard(
                    seen.len() == array(&k["parties"]).len(),
                    "CONTRACT_ASSENT_INVALID",
                )?;
            }
        }
        "verdict" => verdict(root, c, i, cfg)?,
        "termination" => termination(root, c, i, cfg)?,
        "credential" | "release" | "notary_act" => attestation(root, c, r, i, cfg)?,
        "invocation" => return invocation(root, c, i, cfg, &mut i["journal"].clone()),
        _ => return Err(TODO.into()),
    }
    Ok("ADMIT".into())
}
fn attestation(root: &Path, c: &V, r: &str, i: &V, cfg: &V) -> R<()> {
    let (role, kind, env, act, pin_field) = match r {
        "credential" => (
            "cred",
            "seallink-credential/1",
            &i["credential"],
            9,
            "issuer",
        ),
        "release" => ("release", "seallink-release/1", &i["release"], 9, "issuer"),
        _ => (
            "notary",
            "seallink-notary/1",
            i.get("notary").unwrap_or(&i["notary_act"]),
            4,
            "notary",
        ),
    };
    wire_obj(root, env, kind, cfg)?;
    let p = &env["payload"];
    if role == "cred" {
        guard(
            i.get("supported_kinds")
                .is_none_or(|a| array(a).contains(&p["credential_kind"])),
            "WIRE_TYPE",
        )?;
    }
    matching_chain(p, c)?;
    observation(c, i, cfg, false)?;
    if role == "release" || p["act_kind"] == "artifact-notarization" {
        let art = if role == "release" {
            &p["artifact_identity"]
        } else {
            &p["details"]["artifact_identity"]
        };
        let id = json!({"digest":art["digest"],"scheme":art["scheme"]});
        guard(
            p["target_sha256"]
                == hex::encode(wire::tagged(
                    "seallink-artifact-id/1",
                    &wire::canonical(&id),
                )),
            "WIRE_MEMBER",
        )?;
    }
    if p["act_kind"] == "contract-ruling" && i.get("contract_obj").is_some() {
        let k = &i["contract_obj"];
        wire_obj(root, k, "seallink-contract/1", cfg)?;
        guard(
            p["details"]["contract_id"] == hash(k),
            "CONTRACT_ID_MISMATCH",
        )?;
        guard(
            array(&p["details"]["disclosed_clause_indices"])
                .iter()
                .all(|x| num(x).is_some_and(|a| a < array(&k["clause_commitments"]).len() as u64)),
            "CONTRACT_TERMS_MISMATCH",
        )?;
    }
    if p["lifecycle"] == "log_tracked" {
        if let Some(log) = i.get("expected_log_id") {
            guard(p["log_id"] == *log, "TICKET_PROOF_INVALID")?;
        }
        return Err(TODO.into());
    }
    let tx = &c["txs"][s(&i["anchor_txid"])];
    let h = confirmed(c, tx, depth(i, cfg), "CRED_ANCHOR_MISSING")?;
    anchor_frame(tx, act, &hash(env)).map_err(|_| "CRED_ANCHOR_MISSING")?;
    let live = p["lifecycle"] == "revocable";
    if let Some(sub) = p.get("subject") {
        match s(&sub["mode"]) {
            "name" => {
                let pin = &sub["name_pin"];
                let n = resolve(
                    root,
                    c,
                    s(&pin["name"]),
                    &pin["registration"],
                    &pin["owner_policy"],
                    (!live).then_some(h),
                    i,
                    cfg,
                )?;
                if live {
                    gate(root, c, &n, i, cfg, false)?;
                }
            }
            "origin" => {
                let b = &i["origin_bundle"];
                guard(
                    !b.is_null() && hash(&b["origin"]["payload"]) == sub["origin_id"],
                    "ORIGIN_UNVERIFIED",
                )?;
                let mut opts = i.clone();
                if !live {
                    opts["at_height"] = h.into();
                    opts["historical_existence_only"] = true.into();
                }
                origin(root, c, b, &opts, cfg)?;
            }
            _ => {}
        }
    }
    issuer(root, c, &p[pin_field], role, env, h, live, i, cfg)?;
    let tip = uint(&c["tip_height"], "CHAIN_UNHEALTHY")?;
    let now = uint(&c["now"], "CHAIN_CLOCK_ERROR")?;
    guard(
        num(&p["not_before_height"]).is_none_or(|n| tip >= n)
            && num(&p["not_after_height"]).is_none_or(|n| tip < n)
            && num(&p["not_after_unix"]).is_none_or(|n| now < n),
        "CRED_WINDOW_CLOSED",
    )?;
    let id = hash(p);
    if let Some(clos) = i["journal"]["closures"].as_object() {
        for v in clos.values() {
            if v["subject"]["subject_id"] == id && v["subject"]["subject_kind"] == "credential" {
                let cause = s(&v["cause"]);
                return Err(if cause == "CRED_REVOKED_FOR_CAUSE" {
                    cause
                } else {
                    "SEAL_SPENT"
                }
                .into());
            }
        }
    }
    if live {
        let q = if role == "notary" {
            &p["notary_seal"]
        } else {
            &p["revocation_seal"]
        };
        let state = seal(c, q, depth(i, cfg), None);
        if state.as_ref().is_err_and(|e| e == "SEAL_SPENT") {
            let o = output(&c["txs"][s(&q["txid"])], q);
            let spend = &c["txs"][s(&o["spent_by_txid"])];
            for f in frames(spend)? {
                if f["action"] == if role == "notary" { "0x05" } else { "0x0a" } {
                    if let Some(doc) = i.get("withdrawal_doc") {
                        wire_obj(root, doc, "seallink-credential-withdrawal/1", cfg)?;
                        guard(
                            doc["credential_id"] == id && digest(doc) == f["commitment"],
                            "CHAIN_FRAME_INVALID",
                        )?;
                    }
                    return Err("CRED_REVOKED_FOR_CAUSE".into());
                }
            }
        }
        state?;
    }
    if role == "notary" {
        if let Some(pin) = i.get("expected_notary_name") {
            guard(*pin == p["notary"]["name"], "NOTARY_REQUIRED")?;
        }
        if let Some(list) = i.get("allowed_notaries") {
            guard(
                array(list).iter().any(|v| pin_eq(v, &p["notary"])),
                "NOTARY_REQUIRED",
            )?;
        }
        if let Some(ch) = i.get("expected_child_binding") {
            guard(
                p["act_kind"] == "child-within-parent"
                    && ["parent_grant_id", "child_grant_id", "ordinal"]
                        .iter()
                        .all(|k| p["details"][*k] == ch[*k]),
                "NOTARY_REQUIRED",
            )?;
        }
    }
    Ok(())
}
pub(super) fn invocation(root: &Path, c: &V, i: &V, cfg: &V, journal: &mut V) -> R<String> {
    let env = &i["invocation"];
    let p = &env["payload"];
    let exec = &i["executor_cfg"];
    wire_obj(root, env, "seallink-invocation/1", cfg)?;
    let now = uint(&c["now"], "CHAIN_CLOCK_ERROR")?;
    guard(
        num(&p["iat"]).is_some_and(|a| a <= now) && num(&p["exp"]).is_some_and(|a| now < a),
        "INVOKE_TIME_INVALID",
    )?;
    guard(
        p["executor"]["key"] == exec["key"] && p["executor"]["name"] == exec["name"],
        "GRANT_EXECUTOR_MISMATCH",
    )?;
    let b = &i["bundle"];
    let grants = array(&b["grants"]);
    let path = array(&p["proof_path"]);
    for g in grants {
        wire_obj(root, g, "seallink-grant/1", cfg)?;
    }
    for k in ["contract", "framework_contract"] {
        if let Some(obj) = b.get(k) {
            wire_obj(root, obj, "seallink-contract/1", cfg)?;
        }
    }
    for v in b["manifests"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, v)| v)
    {
        wire_obj(root, v, "seallink-manifest/1", cfg)?;
    }
    guard(
        !grants.is_empty() && grants.len() == path.len(),
        "CHAIN_FRAME_INVALID",
    )?;
    let mut ordered = vec![];
    for step in path {
        let g = grants
            .iter()
            .find(|g| step["grant_id"] == hash(&g["payload"]))
            .ok_or("CHAIN_FRAME_INVALID")?;
        ordered.push(g);
    }
    let (first, last) = (
        &ordered[0]["payload"],
        &ordered[ordered.len() - 1]["payload"],
    );
    let recipient = &last["recipient"];
    if recipient["mode"] == "key" || recipient["mode"] == "group" {
        let pol = if recipient["mode"] == "group" {
            recipient["policy"].clone()
        } else {
            sign_policy(&recipient["key"], &recipient["alg"], &recipient["rp_id"])
        };
        guard(env["signatures"]["policy"] == pol, "WIRE_SIGNATURE")?;
        signature_presence(env, recipient)?;
        if let Some(v) = prior_invocation(root, p, journal, exec, cfg)? {
            return Ok(v);
        }
    }
    observation(c, i, cfg, false)?;
    matching_chain(p, c)?;
    for g in &ordered {
        matching_chain(&g["payload"], c)?;
    }
    let j = &*journal;
    crate::journal::continuity(j)?;
    if let Some(k) = j.get("network") {
        guard(
            *k == c["network"] && j["genesis"] == c["genesis"],
            "JOURNAL_LOST",
        )?;
    }
    if let Some(w) = i.get("external_witness") {
        guard(w["journal_id"] == j["journal_id"], "JOURNAL_LOST")?;
        if let Some(t) = i.get("write_token") {
            guard(*t == w["active_write_token"], "JOURNAL_FENCED")?;
        }
        let pos = num(&j["pos"]).unwrap_or(0);
        guard(num(&w["pos"]) == Some(pos), "JOURNAL_LOST")?;
        if pos != 0 || j.get("commitment").is_some() {
            guard(w["commitment"] == j["commitment"], "JOURNAL_LOST")?;
        }
    }
    let closes = &j["closures"];
    for g in &ordered {
        let id = hash(&g["payload"]);
        if let Some(x) = closes.get(format!("grant:{id}")) {
            return Err(if x["cause"] == "SINGLE_USE_CONSUMED" {
                "INVOKE_REPLAY"
            } else {
                "GRANT_CLOSED"
            }
            .into());
        }
    }
    let h = uint(&c["tip_height"], "CHAIN_UNHEALTHY")?;
    let pin = &first["issuer"];
    let ph = hash(&pin["role_policy"]);
    for x in closes.as_object().into_iter().flat_map(|m| m.values()) {
        let sub = &x["subject"];
        if sub["subject_kind"] == "role"
            && sub["name"] == pin["name"]
            && sub["registration"] == pin["registration"]
            && sub["role"] == "grant"
            && sub["policy_sha256"] == ph
        {
            if x["cause"] == "CRED_ISSUER_CLOSED"
                && num(&sub["cutoff_height"]).is_some_and(|n| h >= n)
            {
                return Err("CRED_ISSUER_CLOSED".into());
            }
            if x["cause"] == "NAME_ROLE_CHANGED"
                && num(&c["blocks"][s(&first["recent_block"])])
                    .zip(num(&sub["retired_before_height"]))
                    .is_some_and(|(r, h)| r < h)
            {
                return Err("NAME_ROLE_CHANGED".into());
            }
        }
    }
    let mut opts = i.clone();
    let r = num(&c["blocks"][s(&first["recent_block"])]);
    if let Some(r) = r {
        opts["recent_block_height"] = r.into();
    }
    let n = resolve(
        root,
        c,
        s(&pin["name"]),
        &pin["registration"],
        &pin["owner_policy"],
        None,
        &opts,
        cfg,
    )?;
    if ordered[0]["guardian_approvals"].is_null() {
        role_policy(&n, "grant", &pin["role_policy"], &opts, root, cfg)?;
        guard(
            ordered[0]["signatures"]["policy"] == pin["role_policy"],
            "WIRE_SIGNATURE",
        )?;
        let mut no_rec = i.clone();
        no_rec["origin_bundle"] = b["origin_bundle"].clone();
        issuer(root, c, pin, "grant", ordered[0], h, true, &no_rec, cfg)?;
    }
    if !n.origin.is_null() {
        let mut gateopts = i.clone();
        gateopts["origin_bundle"] = b["origin_bundle"].clone();
        gateopts["origin_bundles_by_oid"] = b["origin_bundles_by_oid"].clone();
        gate(
            root,
            c,
            &n,
            &gateopts,
            cfg,
            ordered[0]["guardian_approvals"].is_null(),
        )?;
    }
    if !ordered[0]["guardian_approvals"].is_null() {
        return Err(TODO.into());
    }
    static ACTIONS: std::sync::OnceLock<V> = std::sync::OnceLock::new();
    let registry = ACTIONS.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../registry/actions.json"))
            .expect("action registry")
    });
    let action = array(&registry["actions"])
        .iter()
        .find(|a| a["action"] == p["action"]);
    if action.is_some_and(|a| a["requires_contract"] == true) {
        guard(!first["contract_id"].is_null(), "GRANT_CONTRACT_REQUIRED")?;
    }
    if let Some(id) = first.get("contract_id") {
        let k = b.get("contract").ok_or("CONTRACT_NOT_PRESENTED")?;
        guard(*id == hash(k), "CONTRACT_ID_MISMATCH")?;
        guard(
            closes.get(format!("contract:{}", s(id))).is_none(),
            "SEAL_SPENT",
        )?;
        if k.get("framework_id").is_some() {
            guard(!b["framework_contract"].is_null(), "CONTRACT_NOT_PRESENTED")?;
        }
        let mut seen = HashSet::new();
        for a in array(&b["contract_assents"]) {
            guard(
                seen.insert(s(&a["payload"]["party_id"])),
                "CONTRACT_ASSENT_INVALID",
            )?;
            let mut opt = i.clone();
            opt["contract_anchor_txid"] = b["contract_anchor_txid"].clone();
            opt["origin_bundle"] = b["origin_bundle"].clone();
            if opt["contract_anchor_txid"].is_null() {
                let it = &c["txs"][s(&path[0]["issuance_txid"])];
                opt["anchor_height"] =
                    confirmed(c, it, depth(i, cfg), "CHAIN_FRAME_INVALID")?.into();
                opt["anchor_time"] = uint(&it["block_time"], "CHAIN_FRAME_INVALID")?.into();
            }
            assent(root, c, k, a, &opt, cfg)?;
        }
        guard(
            seen.len() == array(&k["parties"]).len(),
            "CONTRACT_ASSENT_INVALID",
        )?;
        return Err(TODO.into());
    }
    if ordered.len() > 1 {
        guard(
            ordered.len() == 2 && first["delegate"].is_object(),
            "GRANT_NOT_DELEGABLE",
        )?;
        return Err(TODO.into());
    }
    guard(
        num(&first["not_before_height"]).is_some_and(|a| a <= h)
            && num(&first["not_after_height"]).is_some_and(|b| h < b)
            && num(&first["not_after_unix"]).is_none_or(|t| now < t),
        "GRANT_WINDOW_CLOSED",
    )?;
    let rev = &first["revocation"];
    if rev["mode"] == "window_only" {
        guard(
            option(i, cfg, "allow_window_only") == true,
            "GRANT_SEAL_REQUIRED",
        )?;
    } else {
        root_anchor(root, c, ordered[0], &path[0], cfg)?;
        let q = &rev["seal"];
        let single = rev["kind"] == "single_use";
        let ca = json!(hash(env));
        seal(
            c,
            q,
            depth(i, cfg).max(num(&first["min_depth"]).unwrap_or(1)),
            single.then_some((&i["use_txid"], &ca)),
        )?;
        if single {
            return Err(TODO.into());
        }
    }
    if rev["mode"] == "window_only" {
        guard(
            action.is_none_or(|a| a["require_seal"] != true),
            "GRANT_SEAL_REQUIRED",
        )?;
        let recent = r.ok_or("CHAIN_RECENCY_INVALID")?;
        guard(
            num(&first["not_before_height"]).is_some_and(|n| recent <= n),
            "GRANT_WINDOW_CLOSED",
        )?;
    }
    guard(first.get("executor_ref").is_none(), TODO)?;
    guard(
        first["executor"] == p["executor"],
        "GRANT_EXECUTOR_MISMATCH",
    )?;
    if recipient["mode"] == "name" {
        return Err(TODO.into());
    }
    let a = action.ok_or("INVOKE_ACTION_DENIED")?;
    guard(
        array(&exec["actions"]).contains(&p["action"]),
        "INVOKE_ACTION_DENIED",
    )?;
    let capabilities = array(&last["capabilities"]);
    guard(
        capabilities.iter().any(|v| v["action"] == p["action"]),
        "INVOKE_ACTION_DENIED",
    )?;
    if first.get("terms_text").is_some() {
        guard(p["action"] == "agent/brief", "GRANT_TEXT_FORBIDDEN")?;
    }
    if a["target_authority"] == "mailbox_owner" {
        guard(
            s(&p["target"])
                .strip_prefix("mailbox:")
                .and_then(|s| s.split_once(':'))
                .is_some_and(|(n, _)| n == pin["name"]),
            "GRANT_TARGET_UNAUTHORIZED",
        )?;
    }
    if a["target_authority"] == "station_host" {
        let (host, slot) = s(&p["target"])
            .strip_prefix("station:")
            .and_then(|t| t.split_once(':'))
            .ok_or("GRANT_TARGET_UNAUTHORIZED")?;
        guard(
            host == exec["name"]
                && !slot.is_empty()
                && slot.len() <= 64
                && slot.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                }),
            "GRANT_TARGET_UNAUTHORIZED",
        )?;
        let hostpin = &exec["pin"];
        guard(
            array(&exec["station_slot_bindings"][s(&p["target"])])
                .iter()
                .any(|q| pin_eq(q, pin))
                || (hostpin["name"] == host && pin_eq(hostpin, pin)),
            "GRANT_TARGET_UNAUTHORIZED",
        )?;
    }
    let candidates = capabilities
        .iter()
        .filter(|v| v["action"] == p["action"] && v["target"] == p["target"]);
    let cap = candidates
        .into_iter()
        .find(|cap| {
            cap["where"].as_object().is_none_or(|m| {
                m.iter()
                    .all(|(k, cond)| crate::constraints::matches(cond, &p["arguments"][k]))
            })
        })
        .ok_or("INVOKE_CONSTRAINT_FAILED")?;
    if !(rev["mode"] == "window_only" && p["action"] == "agent/brief") {
        return Err(TODO.into());
    }
    // Only the quota-accounted cognitive action has a standard unsealed profile.
    // Unmodeled executor/CAS extensions cannot silently widen this admission.
    if exec.get("operator_ceilings").is_some()
        || i.get("external_witness").is_some()
        || i.get("write_race").is_some()
        || exec.get("action_profiles").is_some()
    {
        return Err(TODO.into());
    }
    if closes.as_object().is_some_and(|m| !m.is_empty()) {
        return Err(TODO.into());
    }
    let reg = n.head().raw["confirmed_height"]
        .as_u64()
        .ok_or("NAME_HISTORY_UNAVAILABLE")?;
    guard(
        num(&first["not_after_height"])
            .is_some_and(|b| b <= reg + if c["network"] == "regtest" { 30 } else { 36000 }),
        "GRANT_WINDOW_CLOSED",
    )?;
    observation(c, i, cfg, true)?;
    let clock = num(&c["rebracket_tip"]["now"]).unwrap_or(now);
    guard(
        clock < num(&p["exp"]).ok_or("INVOKE_TIME_INVALID")?,
        "INVOKE_TIME_INVALID",
    )?;
    guard(
        num(&first["not_after_unix"]).is_none_or(|t| clock < t),
        "GRANT_WINDOW_CLOSED",
    )?;
    // The snapshot includes refreshed queries only when the adapter closed its pre-effect bracket.
    guard(
        c["observation_bracket"]["pre_effect_rechecked"] == true,
        "CHAIN_OBSERVATION_VOID",
    )?;
    let mut next = journal.clone();
    let lines = reserve_root(
        &mut next,
        &p["arguments"],
        first,
        cap,
        &p["target"],
        a,
        h,
        clock,
    )?;
    let body = json!({"invocation_id":hash(p),"grant_id":hash(first),"action":p["action"],"nonce":p["nonce"],"expires_at":p["exp"],"recorded_at":clock,"reservations":lines});
    crate::journal::append(root, &mut next, "reservation", &body, cfg)?;
    *journal = next;
    Ok("ADMIT".into())
}

pub(super) fn with_journal(r: &str, i: &V, cfg: &V, root: &Path, journal: &mut V) -> R<String> {
    let c = &i["chain"];
    for k in ["network", "genesis"] {
        if journal.get(k).is_some() {
            guard(journal[k] == c[k], "JOURNAL_LOST")?;
        }
    }
    match r {
        "auth_challenge" | "auth_upgrade" => auth(root, c, i, cfg, r == "auth_upgrade", journal)?,
        "owner_command" => {
            let env = &i["command"];
            wire_obj(root, env, "seallink-owner-command/1", cfg)?;
            let p = &env["payload"];
            matching_chain(p, c)?;
            crate::journal::continuity(journal)?;
            guard(
                option(i, cfg, "is_foreign_service") != true
                    && i.get("expected_target_executor")
                        .is_none_or(|v| *v == p["target_executor"]),
                "DEVICE_UNAUTHORIZED",
            )?;
            let now = uint(&c["now"], "CHAIN_CLOCK_ERROR")?;
            guard(
                num(&p["iat"]).is_some_and(|a| a <= now) && num(&p["exp"]).is_some_and(|b| b > now),
                "INVOKE_TIME_INVALID",
            )?;
            observation(c, i, cfg, false)?;
            let n = resolve(root, c, s(&p["owner"]), &V::Null, &V::Null, None, i, cfg)?;
            gate(root, c, &n, i, cfg, true)?;
            device(
                root,
                c,
                &n,
                env,
                i,
                cfg,
                uint(&p["level"], "DEVICE_UNAUTHORIZED")?,
            )?;
            crate::journal::consume_nonce(
                root,
                journal,
                "owner-command",
                s(&p["nonce"]),
                &hash(p),
                uint(&p["exp"], "INVOKE_TIME_INVALID")?,
                cfg,
            )?;
        }
        _ => return Err(TODO.into()),
    }
    Ok("ADMIT".into())
}

fn prior_invocation(root: &Path, p: &V, j: &V, exec: &V, cfg: &V) -> R<Option<String>> {
    let id = hash(p);
    let mut reserved = false;
    let mut last = None;
    for e in array(&j["entries"]) {
        let b = &e["body"];
        if e["kind"] == "reservation" && b["nonce"] == p["nonce"] && b["invocation_id"] != id {
            return Err("INVOKE_REPLAY".into());
        }
        if b["invocation_id"] == id {
            if e["kind"] == "reservation" {
                reserved = true
            }
            if e["kind"] == "settlement" {
                last = Some(b)
            }
        }
    }
    if let Some(b) = last {
        if b["outcome"] == "uncertain" {
            return Ok(Some("UNCERTAIN".into()));
        }
        let blob = &j["receipt_store"][s(&b["receipt_sha256"])];
        guard(
            hash(blob) == b["receipt_sha256"] && !blob.is_null(),
            "INVOKE_REPLAY",
        )?;
        wire_obj(root, blob, "seallink-receipt/1", cfg)?;
        guard(
            blob["signatures"]["policy"] == threshold(&exec["key"])
                && blob["payload"]["invocation_id"] == id
                && blob["payload"]["outcome"] == b["outcome"]
                && blob["payload"]["grant_id"] == b["grant_id"],
            "INVOKE_REPLAY",
        )?;
        return Ok(Some("ADMIT".into()));
    }
    Ok(reserved.then(|| "UNCERTAIN".into()))
}

fn reserve_root(
    j: &mut V,
    args: &V,
    g: &V,
    cap: &V,
    target: &V,
    action: &V,
    height: u64,
    clock: u64,
) -> R<Vec<V>> {
    let err = "QUOTA_EXCEEDED";
    let grant = hash(g);
    let mut lines = vec![];
    for req in array(&action["required_quotas"]) {
        guard(
            array(&cap["quotas"]).iter().any(|q| {
                q["kind"] == req["kind"] && q["unit"] == req["unit"] && q["resource"] == *target
            }),
            err,
        )?;
    }
    for q in array(&cap["quotas"]) {
        let kind = s(&q["kind"]);
        let arg = &args;
        let amount: u64 = match kind {
            "seallink/count" => 1,
            "seallink/bytes" => ["size_bytes", "max_output_bytes", "max_bytes"]
                .into_iter()
                .find_map(|k| arg.get(k))
                .map_or(Ok(1), |v| s(v).parse().map_err(|_| err))?,
            "seallink/duration" => ["max_duration_sec", "max_wall_sec"]
                .into_iter()
                .find_map(|k| arg.get(k))
                .map_or(Ok(1), |v| s(v).parse().map_err(|_| err))?,
            "seallink/tokens" | "seallink/cost" | "seallink/coins" => s(&arg[match kind {
                "seallink/tokens" => "max_tokens",
                "seallink/cost" => "max_cost",
                _ => "amount",
            }])
            .parse()
            .map_err(|_| err)?,
            _ => return Err(TODO.into()),
        };
        let window = s(&q["window"]);
        let qkey = format!(
            "{}|{}|{}|{}",
            kind,
            s(&q["resource"]),
            s(&q["unit"]),
            window
        );
        let scope = format!("own:{grant}");
        let bucket = if window == "term" {
            String::from("term")
        } else {
            let (mode, period) = window.split_once(':').ok_or(err)?;
            let n = period.parse::<u64>().ok().filter(|n| *n > 0).ok_or(err)?;
            if mode == "seconds" {
                // An unsupported persisted watermark shape cannot reset a seconds window.
                if j["quota_watermarks"].is_array() {
                    return Err(TODO.into());
                }
                let prev = &j["quota_watermarks"][&qkey];
                guard(
                    prev.is_null() || num(prev).is_some_and(|n| n <= clock),
                    "QUOTA_CLOCK_REGRESSION",
                )?;
                j["quota_watermarks"][&qkey] = clock.into();
                format!("sec:{}", clock - clock % n)
            } else if mode == "blocks" {
                let anchor = uint(&g["not_before_height"], err)?;
                guard(height >= anchor, err)?;
                format!("blk:{}", height - (height - anchor) % n)
            } else {
                return Err(err.into());
            }
        };
        if j["quotas_used"].is_null() {
            j["quotas_used"] = json!([]);
        }
        let used = j["quotas_used"].as_array_mut().ok_or(TODO)?;
        let idx = used.iter().position(|u| {
            u["scope"] == scope && u["quota_key"] == qkey && u["bucket_id"] == bucket
        });
        let prior = match idx {
            Some(idx) => used[idx]["used"].as_u64().ok_or("JOURNAL_LOST")?,
            None => 0,
        };
        let next = prior.checked_add(amount).ok_or(err)?;
        guard(next <= s(&q["max"]).parse::<u64>().map_err(|_| err)?, err)?;
        match idx {
            Some(idx) => used[idx]["used"] = next.into(),
            None => {
                used.push(json!({"scope":scope,"quota_key":qkey,"bucket_id":bucket,"used":next}))
            }
        }
        lines.push(json!({"account":"own","grant_id":grant,"quota_kind":kind,"resource":q["resource"],"unit":q["unit"],"window":window,"bucket_id":bucket,"amount":amount.to_string()}));
    }
    Ok(lines)
}

fn verdict(root: &Path, c: &V, i: &V, cfg: &V) -> R<()> {
    let k = &i["contract"];
    let env = &i["verdict"];
    let p = &env["payload"];
    wire_obj(root, k, "seallink-contract/1", cfg)?;
    wire_obj(root, env, "seallink-verdict/1", cfg)?;
    matching_chain(p, c)?;
    matching_chain(k, c)?;
    guard(p["contract_id"] == hash(k), "CONTRACT_ID_MISMATCH")?;
    let modr = &k["moderation"];
    guard(
        modr.is_object() && env["signatures"]["policy"] == threshold(&modr["moderator_key"]),
        "WIRE_SIGNATURE",
    )?;
    guard(
        p["rules_sha256"] == modr["rules_sha256"],
        "CONTRACT_TERMS_MISMATCH",
    )?;
    if let Some(prev) = i.get("prev_verdict") {
        let pp = &prev["payload"];
        wire_obj(root, prev, "seallink-verdict/1", cfg)?;
        guard(
            prev["signatures"]["policy"] == env["signatures"]["policy"],
            "WIRE_SIGNATURE",
        )?;
        guard(
            p["prev_verdict_id"] == hash(pp)
                && num(&p["ordinal"])
                    .zip(num(&pp["ordinal"]))
                    .is_some_and(|(n, m)| n == m + 1)
                && [
                    "contract_id",
                    "grant_id",
                    "rules_sha256",
                    "network",
                    "genesis",
                ]
                .iter()
                .all(|key| p[*key] == pp[*key]),
            "CONTRACT_TERMS_MISMATCH",
        )?;
    } else {
        guard(p["ordinal"] == 1, "CONTRACT_TERMS_MISMATCH")?;
    }
    observation(c, i, cfg, false)?;
    if let Some(id) = i["anchor_txid"].as_str() {
        let tx = &c["txs"][id];
        confirmed(c, tx, depth(i, cfg), "CHAIN_FRAME_INVALID")?;
        anchor_frame(tx, 3, &digest(p))?;
    }
    Ok(())
}

fn termination(root: &Path, c: &V, i: &V, cfg: &V) -> R<()> {
    let k = &i["contract"];
    let env = &i["termination"];
    let p = &env["payload"];
    wire_obj(root, k, "seallink-contract/1", cfg)?;
    wire_obj(root, env, "seallink-termination/1", cfg)?;
    matching_chain(k, c)?;
    matching_chain(p, c)?;
    observation(c, i, cfg, false)?;
    guard(p["contract_id"] == hash(k), "CONTRACT_ID_MISMATCH")?;
    let q = &k["seal"];
    let policy = &q["script_policy"];
    let br = s(&p["termination_branch"]);
    let w = &env["signatures"]["policy"];
    if br == "arbiter" {
        guard(
            env["guardian_approvals"].is_null(),
            "WARD_AUTONOMOUS_FORBIDDEN",
        )?;
        guard(
            k.get("arbiter_signing_policy") == Some(w)
                || (k["arbiter_signing_policy"].is_null()
                    && k["moderation"]["moderator_key"].is_string()
                    && *w == threshold(&k["moderation"]["moderator_key"])),
            "WIRE_SIGNATURE",
        )?;
    } else {
        if !env["guardian_approvals"].is_null() {
            return Err(TODO.into());
        }
        let party = array(&k["parties"])
            .iter()
            .find(|a| a["signing_policy"] == *w)
            .ok_or("WIRE_SIGNATURE")?;
        if let Some(pin) = party.get("name_pin") {
            let mut pin = pin.clone();
            pin["role_policy"] = w.clone();
            issuer(
                root,
                c,
                &pin,
                "grant",
                env,
                uint(&c["tip_height"], "CHAIN_UNHEALTHY")?,
                true,
                i,
                cfg,
            )?;
        }
    }
    let allowed = match s(&policy["template"]) {
        "either_of_2" => br == "either_party",
        "both_of_2" => br == "both_together",
        "arbiter_or_both" => matches!(br, "arbiter" | "both_together"),
        _ => matches!(s(&policy["kind"]), "key" | "multisig") && br == "issuer_only",
    };
    guard(allowed, "CONTRACT_TERMS_MISMATCH")?;
    let funding = &c["txs"][s(&q["txid"])];
    confirmed(c, funding, depth(i, cfg), "CONTRACT_SEAL_MISSING")?;
    let o = output(funding, q);
    guard(
        o["script_pubkey_hex"] == hex::encode(ledger_policy(policy)?.0),
        "CONTRACT_SEAL_MISSING",
    )?;
    let id = i["spend_txid"]
        .as_str()
        .or_else(|| o["spent_by_txid"].as_str())
        .ok_or("SEAL_UNAVAILABLE")?;
    let tx = &c["txs"][id];
    confirmed(c, tx, depth(i, cfg), "SEAL_UNAVAILABLE")?;
    let input = spend_input(tx, q).ok_or("SEAL_UNAVAILABLE")?;
    funding_witness(input, o)?;
    if policy["template"] == "arbiter_or_both" {
        let stack = array(&input["witness"]);
        guard(stack.len() >= 3, "CHAIN_TX_CONSTRUCTION")?;
        let selector = &stack[stack.len() - 2];
        guard(
            (selector == "" && br == "arbiter") || (selector == "01" && br == "both_together"),
            "CONTRACT_TERMS_MISMATCH",
        )?;
    }
    anchor_frame(tx, 8, &digest(p))?;
    Ok(())
}
