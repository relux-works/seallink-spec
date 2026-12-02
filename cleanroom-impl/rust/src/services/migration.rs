use super::*;

fn inventory(item: &Value) -> bool {
    let t = item["media_type"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        t.as_str(),
        "application/x-pem-file"
            | "application/pkcs8"
            | "application/x-pkcs12"
            | "application/x-x509-key"
            | "application/vnd.seallink.secret"
    ) {
        return false;
    }
    let path = item["path"].as_str().unwrap_or("");
    if path.is_empty() || path.starts_with(['/', '\\']) || path.chars().any(char::is_control) {
        return false;
    }
    let normalized = path.to_ascii_lowercase().replace('\\', "/");
    let mut segments = Vec::new();
    for part in normalized.split('/') {
        if matches!(part, ".." | "." | "") {
            return false;
        }
        let segment = part.trim_end_matches('.');
        if matches!(
            segment,
            ".seallink" | "seallink-secrets" | "secrets" | "keys"
        ) {
            return false;
        }
        segments.push(segment);
    }
    let file = segments.last().copied().unwrap_or("");
    !file.starts_with(".env.")
        && ![
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            ".jks",
            ".keystore",
            ".seed",
            ".mnemonic",
            ".env",
        ]
        .iter()
        .any(|e| file.ends_with(e))
}

pub(super) fn precheck(i: &Value, modules: &[&str]) -> R<()> {
    let env = &i["migration"];
    wire::validate(env, modules)?;
    if env["payload"]["type"] != "seallink-migration/1" {
        return Err("WIRE_TYPE".into());
    }
    let mode = i["mode"].as_str().unwrap_or("activate");
    if !matches!(mode, "stage" | "activate") {
        return Err(MIG.into());
    }
    if (mode == "activate" || i.get("local_executor_pin").is_some())
        && i["local_executor_pin"] != env["payload"]["dest_executor"]
    {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    let p = &env["payload"];
    let ch = &i["chain"];
    if !ch.is_object() {
        return Err(MIG.into());
    }
    if p["network"] != ch["network"] || p["genesis"] != ch["genesis"] {
        return Err("CHAIN_MISMATCH".into());
    }
    Ok(())
}

fn receipt_policy(manifest: &Value) -> R<Value> {
    let key = manifest["service"].get("receipt_key").ok_or(MIG)?;
    Ok(json!({"m":1,"pks":[key]}))
}

fn statement(
    i: &Value,
    e: &Value,
    p: &Value,
    which: &str,
    policy: &Value,
    mods: &[&str],
    now: u64,
) -> R<()> {
    wire::validate(e, mods).map_err(|_| MIG.to_string())?;
    let v = &e["payload"];
    let s = &v["subject"];
    let (signer, peer) = if which == "migration-fence" {
        ("source_executor", "dest_executor")
    } else {
        ("dest_executor", "source_executor")
    };
    if v["type"] != "seallink-statement/1"
        || v["statement_kind"] != which
        || v["issuer"] != p[signer]
        || e["signatures"]["policy"] != *policy
        || v["network"] != p["network"]
        || v["genesis"] != p["genesis"]
        || v["not_before"].as_u64().is_none_or(|n| now < n)
        || v["not_after"].as_u64().is_none_or(|n| now >= n)
        || ["migration_id", "holder", "inventory_sha256", peer]
            .iter()
            .any(|k| s[k] != p[k])
    {
        return Err(MIG.into());
    }
    if which == "migration-fence" {
        if s["source_journal_pos"] != p["journal_pos"]
            || s["source_journal_commitment"] != p["journal_commitment"]
        {
            return Err(MIG.into());
        }
        for seal in s["predecessor_grant_seals"].as_array().ok_or(MIG)? {
            let c = &i["chain"];
            let tx = &c["txs"][str_field(seal, "txid", MIG)?];
            let h = tx["confirmed_height"].as_u64().ok_or(MIG)?;
            ledger::witness(c, tx).map_err(|_| MIG.to_owned())?;
            ledger::funding(c, tx, h, &[]).map_err(|_| MIG.to_owned())?;
            let out = &tx["outputs"][seal["vout"].as_u64().ok_or(MIG)?.to_string()];
            let (script, _) =
                ledger::compile(&seal["script_policy"]).map_err(|_| MIG.to_owned())?;
            if out["script_pubkey_hex"] != wire::hex(&script) {
                return Err(MIG.into());
            }
            let mut spends = c["txs"]
                .as_object()
                .ok_or(MIG)?
                .iter()
                .filter(|(_, spend)| {
                    spend["inputs"].as_array().is_some_and(|a| {
                        a.iter().any(|v| {
                            v["prev_txid"] == seal["txid"] && v["prev_vout"] == seal["vout"]
                        })
                    })
                });
            let (txid, spend) = spends.next().ok_or(MIG)?;
            let spent_h = spend["confirmed_height"].as_u64().ok_or(MIG)?;
            if spends.next().is_some()
                || out.get("spent_by_txid").is_some_and(|v| v != txid)
                || c["blocks"].get(str_field(spend, "block_hash", MIG)?)
                    != Some(&spend["confirmed_height"])
                || spent_h < h
                || c["tip_height"]
                    .as_u64()
                    .and_then(|tip| tip.checked_sub(spent_h))
                    .is_none_or(|n| n + 1 < i["operator_min_depth"].as_u64().unwrap_or(1).max(1))
            {
                return Err(MIG.into());
            }
        }
    }
    Ok(())
}

pub(super) fn verify(i: &Value, mods: &[&str], j: &mut Journal, w: &mut Witness) -> R<()> {
    precheck(i, mods)?;
    ledger::observe(i)?;
    let env = &i["migration"];
    let p = &env["payload"];
    let ch = &i["chain"];
    let b = &i["export_bundle"];
    if !constraints::validate_schema(
        "schemas/invocation.schema.json#/$defs/MigrationExportBundle",
        b,
    )? {
        return Err(MIG.into());
    }
    let src = pin(ch, &p["source_executor"])?;

    gate_origin(i, &src, &p["source_executor"], true, mods)?;

    let src_manifest = name::manifest(ch, &src, &i["manifests"], mods)?;
    let key = receipt_policy(&src_manifest)?;
    if env["signatures"]["policy"] != key {
        return Err("WIRE_SIGNATURE".into());
    }
    let dst = pin(ch, &p["dest_executor"])?;
    gate_origin(i, &dst, &p["dest_executor"], true, mods)?;
    let inv = &b["inventory"];
    if inv["migration_id"] != p["migration_id"]
        || inv["holder_name"] != p["holder"]["name"]
        || inv["service_type"] != p["service_type"]
        || inv["label"] != p["label"]
        || sha(inv) != p["inventory_sha256"]
        || b["source_journal_pos"] != p["journal_pos"]
        || b["source_journal_commitment"] != p["journal_commitment"]
        || !inv["items"]
            .as_array()
            .is_some_and(|items| items.iter().all(inventory))
    {
        return Err(MIG.into());
    }
    if i["mode"] == "stage" {
        return Ok(());
    }
    let now = accounting_time(ch, &i["journal"])?;
    statement(
        i,
        &b["fencing_statement"],
        p,
        "migration-fence",
        &key,
        mods,
        now,
    )?;
    let a = &i["holder_assent"];
    let ap = &a["payload"];
    wire::validate(a, mods).map_err(|_| MIG.to_string())?;
    if ap["type"] != "seallink-assent/1"
        || ap["target_type"] != p["type"]
        || ap["target_id"] != id(p)
        || ap["network"] != p["network"]
        || ap["genesis"] != p["genesis"]
        || ap["party_name"] != p["holder"]["name"]
        || ap["issued_at"].as_u64().is_none_or(|n| now < n)
        || ap["expires_at"].as_u64().is_none_or(|n| now >= n)
    {
        return Err(MIG.into());
    }
    let holder = pin(ch, &p["holder"])?;
    if i.get("origin_bundle").is_some()
        && holder.get("historical_origin").is_none()
        && holder["value"]["link"].get("origin").is_none()
    {
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    let certified = gate_origin(i, &holder, &p["holder"], false, mods)?;
    if let Some(ward) = certified.as_ref().filter(|s| s.ward) {
        authorize_ward(i, a, ward, "custody_change", mods)?;
    } else {
        let role = &holder["value"]["link"]["grant"];
        let r = &a["signatures"]["policy"];
        if !(role.is_string() && *r == json!({"m":1,"pks":[role]}) || role["p"] == sha(r)) {
            return Err(MIG.into());
        }
    }
    let (m, body, _) = trace::manifest_body(ch, &p["holder"], &i["manifests"])?;
    let mut candidate = j.clone();
    let mut external = w.clone();
    trace::record_manifest(&mut candidate, &mut external, ch, body)?;
    if !m["providers"].as_array().into_iter().flatten().any(|r| {
        r["service_type"] == p["service_type"]
            && r["label"] == p["label"]
            && r["provider"] == p["dest_executor"]
    }) {
        return Err("SERVICE_PROVIDER_UNBOUND".into());
    }
    let dm = name::manifest(ch, &dst, &i["manifests"], mods).map_err(|e| {
        if e == "MANIFEST_UNAVAILABLE" {
            MIG.to_owned()
        } else {
            e
        }
    })?;
    statement(
        i,
        &i["dest_accept_stmt"],
        p,
        "migration-accept",
        &receipt_policy(&dm)?,
        mods,
        now,
    )?;
    let mid = str_field(p, "migration_id", MIG)?;
    if candidate.applied(mid) {
        return Err(MIG.into());
    }
    candidate.append(&mut external,"migration-applied",json!({"migration_id":mid,"holder_name":p["holder"]["name"],"source_name":p["source_executor"]["name"],"inventory_sha256":p["inventory_sha256"],"recorded_at":now}))?;
    *j = candidate;
    *w = external;
    Ok(())
}
