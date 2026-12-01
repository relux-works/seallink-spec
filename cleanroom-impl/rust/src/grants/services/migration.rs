use super::*;
const MIG: &str = "SERVICE_MIGRATION_INVALID";
fn receipt_key<'a>(manifest: &'a Value) -> R<&'a Value> {
    manifest["service"]
        .get("receipt_key")
        .ok_or_else(|| refusal(MIG))
}
fn key_policy(env: &Value, key: &Value) -> bool {
    env["signatures"]["policy"] == json!({"m":1,"pks":[key]})
}
fn stmt(i: &Value, env: &Value, t: &str, signer: &Value, key: &Value, subject: &Value) -> R<()> {
    signed(i, env, "seallink-statement/1").map_err(|_| refusal(MIG))?;
    let p = &env["payload"];
    let now = nums(&i["chain"]["now"]);
    if p["issuer"] != *signer
        || p["statement_kind"] != t
        || p["subject"] != *subject
        || !key_policy(env, key)
        || now < nums(&p["not_before"])
        || p["not_after"].as_u64().is_some_and(|t| t <= now)
    {
        return Err(refusal(MIG));
    }
    Ok(())
}

pub(super) fn verify(i: &Value) -> R<()> {
    let env = &i["migration"];
    let p = &env["payload"];
    let exp = &i["export_bundle"];
    let inv = &exp["inventory"];
    let stage = match i.get("mode") {
        None => false,
        Some(v) if v == "stage" => true,
        Some(v) if v == "activate" => false,
        _ => return Err(refusal(MIG)),
    };
    if i["chain"].is_null() || i["journal"].is_null() {
        return Err(refusal(MIG));
    }

    let pin = &i["local_executor_pin"];
    let dest = &p["dest_executor"];
    let src = &p["source_executor"];
    if !stage && (pin.is_null() || pin != dest) {
        return Err(refusal("GRANT_EXECUTOR_MISMATCH"));
    }
    signed(i, env, "seallink-migration/1")?;
    if stage && !pin.is_null() && pin != dest {
        return Err(refusal("GRANT_EXECUTOR_MISMATCH"));
    }
    check(ledger::observe(i))?;
    let mut seed = i["journal"].clone();
    let mut j = journal(i)?;
    check(j.continuity())?;
    if !schema::valid_def("invocation.schema.json", "MigrationExportBundle", exp) {
        return Err(refusal(MIG));
    }
    let source = resolved(i, src)?;
    origin_gate(i, &source, src)?;
    let mut ctx = i.clone();
    if stage {
        ctx["record_head"] = json!(false);
    }
    let sm = check(identity::manifest(&ctx, &source, &Value::Null, &mut seed))?;
    let sk = receipt_key(&sm)?;
    if !key_policy(env, sk) {
        return Err(refusal("WIRE_SIGNATURE"));
    }
    if !portable_inventory(inv)
        || inv["migration_id"] != p["migration_id"]
        || inv["holder_name"] != p["holder"]["name"]
        || inv["service_type"] != p["service_type"]
        || oid(inv) != st(&p["inventory_sha256"])
        || exp["source_journal_pos"] != p["journal_pos"]
        || exp["source_journal_commitment"] != p["journal_commitment"]
    {
        return Err(refusal(MIG));
    }
    let destination = resolved(i, dest)?;
    origin_gate(i, &destination, dest)?;
    if stage {
        return Ok(());
    }
    let fence = &exp["fencing_statement"];
    let seals = &fence["payload"]["subject"]["predecessor_grant_seals"];
    let subject = json!({"migration_id":p["migration_id"],"holder":p["holder"],"dest_executor":dest,"source_journal_pos":p["journal_pos"],
        "source_journal_commitment":p["journal_commitment"],"inventory_sha256":p["inventory_sha256"],"predecessor_grant_seals":seals});
    stmt(i, fence, "migration-fence", src, sk, &subject)?;
    let c = &i["chain"];
    let depth = 1.max(nums(&i["operator_min_depth"]));
    for seal in list(seals) {
        let output = ledger::seal_output(c, seal, depth).map_err(|_| refusal(MIG))?;
        let (_, spend, _) = ledger::observed_spend(c, seal, output)
            .map_err(|_| refusal(MIG))?
            .ok_or_else(|| refusal(MIG))?;
        let sh = spend["confirmed_height"]
            .as_u64()
            .ok_or_else(|| refusal(MIG))?;
        if nums(&c["tip_height"]).saturating_add(1).saturating_sub(sh) < depth {
            return Err(refusal(MIG));
        }
        // The spending transaction must itself satisfy W, including every prevout binding.
        check(ledger::profile_w(c, spend))?;
    }
    let holder = &p["holder"];
    let h = resolved(i, holder)?;
    if h.origin.is_none() && i.get("origin_bundle").is_some_and(|b| !b.is_null()) {
        return Err(refusal("ORIGIN_BINDING_INVALID"));
    }
    let assent = i.get("holder_assent").unwrap_or(&exp["holder_assent"]);
    signed(i, assent, "seallink-assent/1").map_err(|_| refusal(MIG))?;
    let ap = &assent["payload"];
    let now = c["rebracket_tip"]["now"]
        .as_u64()
        .unwrap_or(nums(&c["now"]));
    if ap["target_type"] != "seallink-migration/1"
        || ap["target_id"] != oid(p)
        || ap["party_name"] != holder["name"]
        || now < nums(&ap["issued_at"])
        || now >= nums(&ap["expires_at"])
    {
        return Err(refusal(MIG));
    }
    let ward = if let Some(oid) = h.origin.as_deref() {
        crate::origin::actor_approvals(i, holder, oid, assent, "custody_change")?
    } else {
        false
    };
    if !ward {
        if assent.get("guardian_approvals").is_some() {
            return Err(refusal(MIG));
        }
        let expected =
            identity::role(i, &h, "grant", &assent["signatures"]["policy"]).map_err(|e| {
                if e == "WIRE_SIGNATURE" {
                    refusal(MIG)
                } else {
                    refusal(e)
                }
            })?;
        if expected != assent["signatures"]["policy"] {
            return Err(refusal(MIG));
        }
    }
    let m = check(identity::manifest(i, &h, &Value::Null, &mut seed))?;
    if !list(&m["providers"])
        .iter()
        .any(|b| b["service_type"] == p["service_type"] && b["provider"] == *dest)
    {
        return Err(refusal("SERVICE_PROVIDER_UNBOUND"));
    }
    let dm = check(identity::manifest(i, &destination, &Value::Null, &mut seed))?;
    let target = json!({"migration_id":p["migration_id"],"holder":holder,"source_executor":src,"inventory_sha256":p["inventory_sha256"]});
    stmt(
        i,
        i.get("dest_accept_stmt")
            .unwrap_or(&exp["dest_accept_stmt"]),
        "migration-accept",
        dest,
        receipt_key(&dm)?,
        &target,
    )?;
    if list(&j.state["migrations_applied"]).contains(&p["migration_id"]) {
        return Err(refusal(MIG));
    }
    let (net, gen) = chain(i);
    j = check(Journal::from_seed(&seed, net, gen))?;
    check(j.append("migration-applied",&json!({"migration_id":p["migration_id"],"holder_name":holder["name"],"source_name":src["name"],"inventory_sha256":p["inventory_sha256"],"recorded_at":now})))
}

// Export metadata is a canonical, unsigned object (SPEC-07 §2.2.1).
fn portable_inventory(inv: &Value) -> bool {
    wire::parse(&wire::jcs(inv), 1_048_576).is_ok()
        && list(&inv["items"])
            .iter()
            .all(|v| portable_item(st(&v["path"]), st(&v["media_type"])))
}
fn portable_item(path: &str, media_type: &str) -> bool {
    if matches!(
        media_type.to_ascii_lowercase().as_str(),
        "application/x-pem-file"
            | "application/pkcs8"
            | "application/x-pkcs12"
            | "application/x-x509-key"
            | "application/vnd.seallink.secret"
    ) {
        return false;
    }
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let mut components = Vec::new();
    for part in normalized.split('/') {
        match part {
            "" | "." => (),
            ".." => {
                if components.pop().is_none() {
                    return false;
                }
            }
            other => {
                let clean = other.trim_end_matches('.');
                if clean.is_empty() {
                    return false;
                }
                components.push(clean)
            }
        }
    }
    let Some((filename, dirs)) = components.split_last() else {
        return false;
    };
    if dirs
        .iter()
        .any(|d| matches!(*d, ".seallink" | "seallink-secrets" | "secrets" | "keys"))
    {
        return false;
    }
    !filename.starts_with(".env.")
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
        .any(|ext| filename.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn export_eligibility_binds_media_and_normalized_components() {
        assert!(portable_item(
            "notes/history-of-private-keys.md",
            "text/markdown"
        ));
        assert!(!portable_item(r"docs\Secrets.\config", "text/plain"));
        assert!(!portable_item("app/.env.production", "text/plain"));
        assert!(!portable_item("holder/archive", "APPLICATION/X-PEM-FILE"));
        assert!(portable_item(
            "data/keynotes/keys_summary.txt",
            "application/octet-stream"
        ));
    }
}
