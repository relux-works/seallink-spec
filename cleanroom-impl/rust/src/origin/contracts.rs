use super::*;

fn contract(i: &Value) -> R<&Value> {
    let c = &i["contract"];
    object(i, c, "seallink-contract/1")?;
    Ok(c)
}

fn moderator(c: &Value) -> R<Value> {
    let key = c["moderation"]["moderator_key"]
        .as_str()
        .ok_or("CONTRACT_TERMS_MISMATCH")?;
    Ok(json!({"m":1,"pks":[key]}))
}

fn verdict_record(i: &Value, c: &Value, v: &Value) -> R<()> {
    object(i, v, "seallink-verdict/1")?;
    if v["signatures"]["policy"] != moderator(c)? {
        return Err("WIRE_SIGNATURE".into());
    }
    let p = &v["payload"];
    if p["contract_id"] != digest(c) || p["rules_sha256"] != c["moderation"]["rules_sha256"] {
        return Err("CONTRACT_TERMS_MISMATCH".into());
    }
    Ok(())
}

pub(super) fn verdict(i: &Value) -> R<()> {
    let c = contract(i)?;
    let v = &i["verdict"];
    verdict_record(i, c, v)?;
    let p = &v["payload"];
    let ordinal = p["ordinal"].as_u64().ok_or("WIRE_INTEGER")?;
    if ordinal > 1 {
        let prev = i.get("prev_verdict").ok_or("CONTRACT_TERMS_MISMATCH")?;
        verdict_record(i, c, prev)?;
        if prev["payload"]["ordinal"].as_u64() != Some(ordinal - 1)
            || p["prev_verdict_id"] != digest(&prev["payload"])
        {
            return Err("CONTRACT_TERMS_MISMATCH".into());
        }
    } else if p.get("prev_verdict_id").is_some() {
        return Err("CONTRACT_TERMS_MISMATCH".into());
    }
    if let Some(id) = i.get("anchor_txid") {
        anchored(i, id, "0x03", &typed(v)?)?;
    }
    Ok(())
}

fn identities(c: &Value) -> R<()> {
    let mut names = BTreeSet::new();
    let mut wards = BTreeSet::new();
    let mut policies = BTreeSet::new();
    for party in array(&c["parties"]) {
        if let Some(pin) = party.get("name_pin") {
            if !names.insert((pin["name"].as_str(), wire::jcs(&pin["registration"]))) {
                return Err("CONTRACT_TERMS_MISMATCH".into());
            }
        }
        if let Some(oid) = party["ward_origin_id"].as_str() {
            if !wards.insert(oid) {
                return Err("CONTRACT_TERMS_MISMATCH".into());
            }
        } else if party.get("name_pin").is_none()
            && !policies.insert(wire::jcs(&party["signing_policy"]))
        {
            return Err("CONTRACT_TERMS_MISMATCH".into());
        }
    }
    Ok(())
}

fn journal(i: &Value) -> R<()> {
    if i["journal"].is_null() {
        return Ok(());
    }
    Err(Error::Incomplete(
        "contract evaluation with a durable journal",
    ))
}

fn signed_party(i: &Value, party: &Value, env: &Value, at: Option<u64>) -> R<()> {
    if env["signatures"]["policy"] != party["signing_policy"] {
        return Err("WIRE_SIGNATURE".into());
    }
    if let Some(pin) = party.get("name_pin") {
        let res = identity::resolve(
            i,
            pin["name"].as_str().ok_or("WIRE_MEMBER")?,
            &pin["registration"],
            &pin["owner_policy"],
            at,
        )?;
        status::actor(i, pin, res.origin.as_deref(), at, true)?;
        identity::role(i, &res, "grant", &party["signing_policy"])?;
        let h = at
            .or_else(|| i["chain"]["tip_height"].as_u64())
            .ok_or("CHAIN_UNHEALTHY")?;
        identity::issuer(i, pin, env, "grant", h)?;
    }
    Ok(())
}

fn confirmed_seal(i: &Value, c: &Value) -> R<()> {
    if let Some(seal) = c.get("seal") {
        let depth = i["operator_min_depth"].as_u64().unwrap_or(1).max(1);
        let result = ledger::seal_output(&i["chain"], seal, depth);
        if let Err(e) = result {
            return Err((if e == "CHAIN_SCRIPT_UNSUPPORTED" {
                "CONTRACT_SEAL_MISSING"
            } else {
                e
            })
            .into());
        }
    }
    Ok(())
}

pub(super) fn termination(i: &Value) -> R<()> {
    let c = contract(i)?;
    let env = &i["termination"];
    object(i, env, "seallink-termination/1")?;
    let p = &env["payload"];
    if p["contract_id"] != digest(c) {
        return Err("CONTRACT_ID_MISMATCH".into());
    }
    let seal = &c["seal"];
    if seal.is_null() && i.get("spend_txid").is_some() {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    let template = &seal["script_policy"];
    let branch = p["termination_branch"].as_str().ok_or("WIRE_MEMBER")?;
    let allowed = match template["kind"].as_str() {
        Some("key" | "multisig") => branch == "issuer_only",
        Some("branch") => match template["template"].as_str() {
            Some("both_of_2") => branch == "both_together",
            Some("either_of_2") => branch == "either_party",
            Some("arbiter_or_both") => matches!(branch, "arbiter" | "both_together"),
            _ => false,
        },
        _ => false,
    };
    if !allowed {
        return Err("CONTRACT_TERMS_MISMATCH".into());
    }
    if branch == "arbiter" {
        let authorized = env["signatures"].get("policy").ok_or("WIRE_SIGNATURE")?;
        let permitted = c.get("arbiter_signing_policy") == Some(authorized)
            || moderator(c).ok().as_ref() == Some(authorized);
        if !permitted
            || array(&c["parties"])
                .iter()
                .flat_map(|party| array(&party["signing_policy"]["pks"]))
                .any(|key| array(&authorized["pks"]).contains(key))
        {
            return Err("WIRE_SIGNATURE".into());
        }
    } else if let Some(ctx) = p.get("guardian_context") {
        let party = array(&c["parties"])
            .iter()
            .find(|a| a.get("ward_origin_id") == ctx.get("origin_id"))
            .ok_or("WIRE_SIGNATURE")?;
        ward(i, party, env, None)?;
    } else {
        let party = array(&c["parties"])
            .iter()
            .find(|a| {
                a.get("signing_policy").is_some()
                    && a["signing_policy"] == env["signatures"]["policy"]
            })
            .ok_or("WIRE_SIGNATURE")?;
        signed_party(i, party, env, None)?;
    }
    if let Some(txid) = i.get("spend_txid") {
        let (tx, _) = anchored(i, txid, "0x08", &typed(env)?)?;
        if !spends(tx, seal) {
            return Err("CHAIN_FRAME_INVALID".into());
        }
    }
    confirmed_seal(i, c)?;
    journal(i)
}

pub(super) fn fresh(env: &Value, time: u64) -> R<()> {
    let p = &env["payload"];
    let issued = p["issued_at"].as_u64().ok_or("WIRE_INTEGER")?;
    let exp = p["expires_at"].as_u64().ok_or("WIRE_INTEGER")?;
    if issued > time || time >= exp || exp - issued > 259200 {
        return Err("CONTRACT_ASSENT_INVALID".into());
    }
    Ok(())
}

fn ward(i: &Value, party: &Value, env: &Value, at: Option<u64>) -> R<()> {
    let oid = party["ward_origin_id"].as_str().ok_or("WIRE_MEMBER")?;
    let b = status::bundle(i, Some(oid)).ok_or("ORIGIN_UNVERIFIED")?;
    let s = status::verify(i, b, at)?;
    if !s.ward {
        return Err("GUARDIAN_QUORUM_UNMET".into());
    }
    let pin = &party["name_pin"];
    if !same_reg(pin, &s.pin) || !same_policy(&pin["owner_policy"], &s.pin["owner_policy"])? {
        return Err("ORIGIN_BINDING_INVALID".into());
    }
    super::slots::approvals(i, env, &s, b, at, "contract_assent")
}

pub(super) fn assent(i: &Value, env: &Value) -> R<()> {
    assent_at(i, env, None)
}
fn assent_at(i: &Value, env: &Value, grant_anchor: Option<(u64, u64)>) -> R<()> {
    let c = contract(i)?;
    object(i, env, "seallink-assent/1")?;
    let p = &env["payload"];
    let party = array(&c["parties"])
        .iter()
        .find(|v| v["party_id"] == p["party_id"])
        .ok_or("CONTRACT_ASSENT_INVALID")?;
    if p["target_type"] != "seallink-contract/1"
        || p["target_id"] != digest(c)
        || p["party_role"] != party["role"]
        || p.get("party_name")
            .is_some_and(|n| n != &party["name_pin"]["name"])
    {
        return Err("CONTRACT_ASSENT_INVALID".into());
    }
    let at = grant_anchor
        .map(|v| v.0)
        .or_else(|| i["anchor_height"].as_u64());
    let checked_time = if let Some(txid) = i.get("contract_anchor_txid") {
        let (tx, h) = anchored(i, txid, "0x07", &digest(c))?;
        if Some(h) != at {
            return Err("CHAIN_FRAME_INVALID".into());
        }
        tx["block_time"].as_u64().ok_or("CHAIN_FRAME_INVALID")?
    } else if let Some((_, t)) = grant_anchor {
        t
    } else if at.is_some() {
        // Standalone runner may be supplied height/time from a calling grant verifier;
        // require confirmed anchor evidence to use that historical decision.
        return Err(Error::Incomplete(
            "historical assent without a verified contract or grant anchor",
        ));
    } else {
        i["chain"]["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?
    };
    fresh(env, checked_time)?;
    if party.get("ward_origin_id").is_some() {
        if let Some(h) = at {
            let per_party = i["assent_anchors"].get(p["party_id"].as_str().ok_or("WIRE_MEMBER")?);
            let id = per_party
                .and_then(|v| v.get("anchor_txid").or_else(|| v.as_str().map(|_| v)))
                .or_else(|| i.get("assent_anchor_txid"))
                .ok_or("CONTRACT_ASSENT_INVALID")?;
            let receipt = digest(env);
            let th = if let Some(proof) = per_party
                .and_then(|v| v.get("batch_proof"))
                .or_else(|| i.get("assent_batch_proof"))
            {
                let root = proof["root"].as_str().ok_or("CHAIN_FRAME_INVALID")?;
                ledger::batch_proof(proof, &receipt, root)?;
                anchored(i, id, "0x02", root)?.1
            } else {
                anchored(i, id, "0x01", &receipt)?.1
            };
            if th > h {
                return Err("CONTRACT_ASSENT_INVALID".into());
            }
        }
        ward(i, party, env, at)?;
    } else {
        if p.get("guardian_context").is_some() {
            return Err("CONTRACT_ASSENT_INVALID".into());
        }
        signed_party(i, party, env, at)?;
    }
    confirmed_seal(i, c)?;
    journal(i)
}

pub(super) fn assents(i: &Value) -> R<()> {
    assents_at(i, None)
}
pub(super) fn assents_at(i: &Value, verified: Option<(u64, u64)>) -> R<()> {
    let c = contract(i)?;
    identities(c)?;
    let mut ids = BTreeSet::new();
    for env in array(&i["assents"]) {
        if let Err(e) = assent_at(i, env, verified) {
            return match e {
                Error::Refused(code)
                    if !(code.starts_with("CHAIN_")
                        || code.starts_with("JOURNAL_")
                        || code.starts_with("ORIGIN_")
                        || matches!(code, "SUBJECT_ENDED" | "CRED_ISSUER_CLOSED")) =>
                {
                    Err("CONTRACT_ASSENT_INVALID".into())
                }
                _ => Err(e),
            };
        }
        if !ids.insert(env["payload"]["party_id"].as_str()) {
            return Err("CONTRACT_ASSENT_INVALID".into());
        }
    }
    if ids.len() != array(&c["parties"]).len() {
        return Err("CONTRACT_ASSENT_INVALID".into());
    }
    Ok(())
}

fn same_policy(a: &Value, b: &Value) -> Result<bool, &'static str> {
    Ok(ledger::compile(a)?.0 == ledger::compile(b)?.0)
}
