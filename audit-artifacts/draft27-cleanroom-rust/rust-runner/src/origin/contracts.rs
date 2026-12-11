use super::*;

const ASSENT: &str = "CONTRACT_ASSENT_INVALID";
const TERMS: &str = "CONTRACT_TERMS_MISMATCH";
const FRAME: &str = "CHAIN_FRAME_INVALID";
const MISSING: &str = "CONTRACT_SEAL_MISSING";

pub(crate) fn parties(contract: &Value) -> Result<&[Value], String> {
    let mut identities = HashSet::new();
    let mut wards = HashSet::new();
    let mut signing_keys = HashSet::new();
    let list = contract["parties"].as_array().ok_or(TERMS)?;
    for p in list {
        for key in arr(&p["signing_policy"]["pks"]) {
            if !signing_keys.insert(key.as_str().ok_or(TERMS)?) {
                return Err(TERMS.into());
            }
        }
        if let Some(ward) = p["ward_origin_id"].as_str() {
            if !wards.insert(ward) {
                return Err(TERMS.into());
            }
        }
        let key = if let Some(pin) = p.get("name_pin") {
            json!([pin["name"], pin["registration"]])
        } else {
            p["signing_policy"].clone()
        };
        if !identities.insert(crypto::object_id(&key)) {
            return Err(TERMS.into());
        }
    }
    Ok(list)
}

fn party_auth(i: &Value, env: &Value, party: &Value, height: u64) -> Result<(), String> {
    let policy = &party["signing_policy"];
    if policy.is_null() {
        return Err(ASSENT.into());
    }
    if let Some(name) = party.get("name_pin") {
        let mut pin = name.clone();
        pin["role_policy"] = policy.clone();
        issuer(i, env, &pin, "grant", height, false)
    } else {
        signature(env, policy, i)
    }
}

fn seal_output<'a>(i: &'a Value, seal: &Value) -> Result<&'a Value, String> {
    let c = &i["chain"];
    let id = seal["txid"].as_str().ok_or(MISSING)?;
    let tx = c["txs"].get(id).ok_or_else(|| {
        if arr(&c["absent_txids"]).contains(&seal["txid"]) {
            MISSING
        } else {
            "SEAL_UNAVAILABLE"
        }
    })?;
    let h = tx["confirmed_height"].as_u64().ok_or(MISSING)?;
    let tip = c["tip_height"].as_u64().ok_or(MISSING)?;
    let bh = tx["block_hash"].as_str().ok_or(MISSING)?;
    if c["blocks"][bh] != h || h > tip {
        return Err(MISSING.into());
    }
    if tip - h + 1 < i["operator_min_depth"].as_u64().unwrap_or(1).max(1) {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    let out = ledger::output(tx, seal["vout"].as_u64().ok_or(MISSING)?).ok_or(MISSING)?;
    if out["script_pubkey_hex"] != hex::encode(ledger::compile(&seal["script_policy"])?.0) {
        return Err(MISSING.into());
    }
    ledger::witness_profile(c, tx)?;
    Ok(out)
}

fn assent_anchor(i: &Value, env: &Value, height: Option<u64>) -> Result<(), String> {
    if let Some(h_contract) = height {
        let txid = i.get("assent_anchor_txid").ok_or(ASSENT)?;
        if let Some(proof) = i.get("assent_batch_proof") {
            let (tx, h_a) = anchored(
                i,
                txid,
                "0x02",
                proof["root"].as_str().ok_or(ASSENT)?,
                ASSENT,
            )?;
            if h_a > h_contract {
                return Err(ASSENT.into());
            }
            ledger::witness_profile(&i["chain"], tx)?;
            if proof["leaf_digest"] != crypto::object_id(env)
                || !ledger::batch_verify(proof, proof["root"].as_str().ok_or(ASSENT)?)
            {
                return Err(ASSENT.into());
            }
        } else {
            let (_, h_a) = anchored(i, txid, "0x01", &crypto::object_id(env), ASSENT)?;
            if h_a > h_contract {
                return Err(ASSENT.into());
            }
        }
    }
    Ok(())
}

fn assent(i: &Value, env: &Value) -> Outcome {
    let c = &i["contract"];
    ingress(env, "seallink-assent/1", i)?;
    ingress(c, "seallink-contract/1", i)?;
    if !i["journal"].is_null() {
        crate::journal::continuity(&i["journal"], i)?;
    }
    ledger::observation(i)?;
    let p = &env["payload"];
    let cid = crypto::object_id(c);
    if p["target_type"] != "seallink-contract/1" || p["target_id"] != cid {
        return Err(ASSENT.into());
    }
    let mut height = i["anchor_height"].as_u64();
    let mut time = i["anchor_time"].as_u64();
    if time.is_some() != height.is_some() {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    if let Some(txid) = i.get("contract_anchor_txid") {
        let (tx, h) = anchored(i, txid, "0x07", &cid, FRAME)?;
        let t = tx["block_time"].as_u64().ok_or(FRAME)?;
        if height.is_some_and(|v| v != h) || time.is_some_and(|v| v != t) {
            return Err(FRAME.into());
        }
        height = Some(h);
        time = Some(t);
    }
    let when = if height.is_some() {
        time.ok_or(FRAME)?
    } else {
        i["chain"]["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?
    };
    let issued = p["issued_at"].as_u64().ok_or(ASSENT)?;
    let expires = p["expires_at"].as_u64().ok_or(ASSENT)?;
    if expires <= issued
        || expires - issued > 259200
        || when >= expires
        || issued > when.saturating_add(if height.is_some() { 7200 } else { 0 })
        || when.saturating_sub(issued) > 259200
    {
        return Err(ASSENT.into());
    }
    let h = height
        .or_else(|| i["chain"]["tip_height"].as_u64())
        .ok_or(FRAME)?;
    let party = arr(&c["parties"])
        .iter()
        .find(|q| q["party_id"] == p["party_id"] && q["role"] == p["party_role"])
        .ok_or(ASSENT)?;
    if let Some(oid) = party["ward_origin_id"].as_str() {
        let mut scoped = i.clone();
        scoped["origin_bundle"] = i["origin_bundles_by_oid"]
            .get(oid)
            .unwrap_or(&i["origin_bundle"])
            .clone();
        if scoped["origin_bundle"].is_null()
            || crypto::object_id(&scoped["origin_bundle"]["origin"]["payload"]) != oid
        {
            return Err(ORIGIN.into());
        }
        scoped["at_height"] = json!(h);
        scoped["at_time"] = json!(when);
        let ward = origin_for(&scoped, Some(&party["name_pin"]))? == "ADMIT_WARD";
        if ward {
            if env.get("guardian_approvals").is_none() {
                return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
            }
            if p.get("party_name")
                .is_some_and(|n| n != &party["name_pin"]["name"])
            {
                return Err(ASSENT.into());
            }
            assent_anchor(i, env, height)?;
            if height.is_none() {
                scoped.as_object_mut().unwrap().remove("at_height");
            }
            verify_ward(&scoped, env, &party["name_pin"], "contract_assent", h, when)?;
        } else {
            party_auth(&scoped, env, party, h)?;
            assent_anchor(i, env, height)?;
        }
    } else {
        if let Some(pin) = party.get("name_pin") {
            if p.get("party_name").is_some_and(|n| n != &pin["name"]) {
                return Err(ASSENT.into());
            }
            let mut args = i.clone();
            args["name"] = pin["name"].clone();
            args["expected_registration"] = pin["registration"].clone();
            args["expected_owner_policy"] = pin["owner_policy"].clone();
            if let Some(height) = height {
                args["at_height"] = json!(height);
            }
            let (actor, breaks) = resolve_inner(&args, false)?;
            if actor.origin_capacity == Some("ward") {
                return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
            }
            args["check_role"] = json!("grant");
            args["presented_role_policy"] = party["signing_policy"].clone();
            resolve_inner(&args, false).map_err(|err| {
                if matches!(err.as_str(), "WIRE_SIGNATURE" | "NAME_ROLE_CHANGED") {
                    ASSENT.into()
                } else {
                    err
                }
            })?;
            let mut role_pin = pin.clone();
            role_pin["role_policy"] = party["signing_policy"].clone();
            signature(env, &party["signing_policy"], i)?;
            role_closure(i, &role_pin, "grant", h, &breaks)?;
            if policy_hash(&actor.value["link"]["grant"]).as_deref()
                != Some(&crypto::object_id(&party["signing_policy"]))
            {
                return Err(ASSENT.into());
            }
        }
        if party["signing_policy"].is_null() {
            return Err(ASSENT.into());
        }
        assent_anchor(i, env, height)?;
        signature(env, &party["signing_policy"], i)?;
    }
    // This runner authenticates the assent, not a grant bound to the
    // contract. SPEC-06 step 8 evaluates the contract seal after all assents.
    Ok("ADMIT")
}

fn ward_evidence(i: &Value, ward_id: &str) -> Result<(Value, VerifiedOrigin), String> {
    let bundle = i["origin_bundles_by_oid"]
        .get(ward_id)
        .or_else(|| i.get("origin_bundle"))
        .filter(|b| crypto::object_id(&b["origin"]["payload"]) == ward_id)
        .ok_or(ORIGIN)?;
    let mut ctx = i.clone();
    ctx["origin_bundle"] = bundle.clone();
    let certified = origin_for_inner(&ctx, None, None)?;
    Ok((ctx, certified))
}

pub(crate) fn current_ward_pin(i: &Value, ward_id: &str) -> Result<(&'static str, Value), String> {
    let (_, origin) = ward_evidence(i, ward_id)?;
    Ok((origin.verdict, origin.active_pin.ok_or(ORIGIN)?))
}

fn formation_height(i: &Value) -> Result<u64, String> {
    let c = &i["contract"];
    if let Some(id) = i.get("contract_anchor_txid") {
        return Ok(anchored(i, id, "0x07", &crypto::object_id(c), FRAME)?.1);
    }
    if let Some(h) = i["anchor_height"].as_u64() {
        return Ok(h);
    }
    let chain = &i["chain"];
    let tip = chain["tip_height"].as_u64().ok_or(FRAME)?;
    if let Some(tx) = c["seal"]["txid"]
        .as_str()
        .and_then(|id| chain["txs"].get(id))
    {
        if let (Some(h), Some(b)) = (tx["confirmed_height"].as_u64(), tx["block_hash"].as_str()) {
            if h <= tip && chain["blocks"][b] == h {
                return Ok(h);
            }
        }
    }
    Ok(c["window"]["not_before_height"]
        .as_u64()
        .filter(|h| *h > 0)
        .unwrap_or(tip)
        .min(tip))
}

fn key_overlap(policy: &Value, script: &Value) -> bool {
    let mut pubkeys = Vec::new();
    keys(script, &mut pubkeys);
    arr(&policy["pks"])
        .iter()
        .any(|k| k.as_str().is_some_and(|s| pubkeys.contains(&s)))
}

fn arbiter_grant_disjoint(i: &Value, pin: &Value, h: u64, policy: &Value) -> Result<(), String> {
    if key_overlap(policy, &pin["owner_policy"]) {
        return Err("WIRE_SIGNATURE".into());
    }
    let name = pin["name"].as_str().ok_or(HISTORY)?;
    let mut ctx = scope_bundle(i, &pin["name"], &pin["registration"]);
    ctx["name"] = pin["name"].clone();
    ctx["expected_registration"] = pin["registration"].clone();
    ctx["expected_owner_policy"] = pin["owner_policy"].clone();
    ctx["at_height"] = json!(h);
    let (resolved, _) = resolve_inner(&ctx, true)?;
    let role = &resolved.value["link"]["grant"];
    let candidates = arr(&policy["pks"]);
    if candidates.contains(role) {
        return Err("WIRE_SIGNATURE".into());
    }
    if let Some(hash) = role["p"].as_str() {
        let manifests = &i["manifests"];
        let m = resolved.value["m"]["h"]
            .as_str()
            .and_then(|id| manifests.get(id))
            .or_else(|| manifests.get(name));
        // A matching preimage identifies every key in the dormant policy,
        // including every threshold/subset overlap, without enumerating 2^32 sets.
        let disclosed = &m.unwrap_or(&Value::Null)["role_policies"]["grant"];
        if !disclosed.is_object()
            || crypto::object_id(disclosed) != hash
            || arr(&disclosed["pks"])
                .iter()
                .any(|key| candidates.contains(key))
        {
            return Err("WIRE_SIGNATURE".into());
        }
    }
    Ok(())
}

pub(super) fn neutral_disjoint(i: &Value, list: &[Value], policy: &Value) -> Result<(), String> {
    if list.iter().any(|party| {
        arr(&party["signing_policy"]["pks"])
            .iter()
            .any(|k| arr(&policy["pks"]).contains(k))
    }) {
        return Err("WIRE_SIGNATURE".into());
    }
    let seal = &i["contract"]["seal"]["script_policy"];
    let overlap = if seal["template"] == "arbiter_or_both" {
        key_overlap(policy, &seal["keys"]["a"]) || key_overlap(policy, &seal["keys"]["b"])
    } else {
        key_overlap(policy, seal)
    };
    if overlap {
        return Err("WIRE_SIGNATURE".into());
    }
    let h = formation_height(i)?;
    let mut ctx = i.clone();
    ctx["at_height"] = h.into();
    for party in list {
        if let Some(oid) = party["ward_origin_id"].as_str() {
            let (scope, status) = ward_evidence(&ctx, oid)?;
            let cert = &scope["origin_bundle"]["origin"]["payload"];
            if cert["guardian_policy"].is_object() {
                let roster = state::slots::evaluate(&scope, cert, h)?;
                if roster["disclosure_missing"] == true {
                    return Err("ORIGIN_STATUS_INCOMPLETE".into());
                }
                for tenure in arr(&roster["guardians"]) {
                    arbiter_grant_disjoint(&scope, &tenure["pin"], h, policy)?;
                }
            }
            arbiter_grant_disjoint(&scope, &status.active_pin.ok_or(ORIGIN)?, h, policy)?;
        }
        if let Some(pin) = party.get("name_pin") {
            arbiter_grant_disjoint(&ctx, pin, h, policy)?;
        }
    }
    Ok(())
}

fn disjoint_guardian_parties(i: &Value, env: &Value, parties: &[Value]) -> Result<(), String> {
    let Some(approvals) = env["guardian_approvals"].as_array() else {
        return Ok(());
    };
    let ward = env["payload"]["guardian_context"]["origin_id"]
        .as_str()
        .ok_or(ORIGIN)?;
    let mut ctx = i.clone();
    let h = if i.get("contract_anchor_txid").is_some() || i.get("anchor_height").is_some() {
        formation_height(i)?
    } else {
        i["chain"]["tip_height"].as_u64().ok_or(FRAME)?
    };
    ctx["origin_bundle"] = i["origin_bundles_by_oid"]
        .get(ward)
        .unwrap_or(&i["origin_bundle"])
        .clone();
    let cert = &ctx["origin_bundle"]["origin"]["payload"];
    let roster = state::slots::evaluate(&ctx, cert, h)?;
    for a in approvals {
        let guardian = &roster["slots"][a["slot"].to_string()]["guardian"];
        let mut gkeys = state::owner_xcoords(&guardian["owner_policy"]);
        gkeys.extend(
            arr(&a["signatures"]["policy"]["pks"])
                .iter()
                .filter_map(Value::as_str),
        );
        for party in parties.iter().filter(|p| p["signing_policy"].is_object()) {
            let actor = &party["name_pin"];
            let mut pkeys = state::owner_xcoords(&actor["owner_policy"]);
            pkeys.extend(
                arr(&party["signing_policy"]["pks"])
                    .iter()
                    .filter_map(Value::as_str),
            );
            if !pkeys.is_disjoint(&gkeys)
                || (actor["name"] == guardian["name"]
                    && actor["registration"] == guardian["registration"])
            {
                return Err(TERMS.into());
            }
        }
    }
    Ok(())
}

fn verify_party_termination(i: &Value, env: &Value, parties: &[Value]) -> Result<(), String> {
    let tip = i["chain"]["tip_height"].as_u64().ok_or(FRAME)?;
    let sig = &env["signatures"]["policy"];
    if let Some(party) = parties.iter().find(|q| q["signing_policy"] == *sig) {
        return if let Some(pin) = party.get("name_pin") {
            party_auth(
                &scope_bundle(i, &pin["name"], &pin["registration"]),
                env,
                party,
                tip,
            )
        } else {
            party_auth(i, env, party, tip)
        };
    }
    let offered = crypto::object_id(sig);
    let mut first_error = None;
    for party in parties {
        // The object has no signer index. A missing unrelated party cannot veto
        // a matching live signer. Preserve resolution errors if no signer matches.
        let candidate = (|| -> Result<Option<(Value, Value)>, String> {
            let (ctx, pin) = if let Some(id) = party["ward_origin_id"].as_str() {
                let (ctx, origin) = ward_evidence(i, id)?;
                if origin.verdict == "ADMIT_WARD" {
                    return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
                }
                (ctx, origin.active_pin.ok_or(ORIGIN)?)
            } else if let Some(pin) = party.get("name_pin") {
                (
                    scope_bundle(i, &pin["name"], &pin["registration"]),
                    pin.clone(),
                )
            } else {
                return Ok(None);
            };
            let mut lookup = ctx.clone();
            lookup["name"] = pin["name"].clone();
            lookup["expected_registration"] = pin["registration"].clone();
            lookup["expected_owner_policy"] = pin["owner_policy"].clone();
            let live = resolve(&lookup)?;
            Ok(
                (policy_hash(&live.value["link"]["grant"]).as_deref() == Some(offered.as_str()))
                    .then_some((ctx, pin)),
            )
        })();
        match candidate {
            Ok(Some((ctx, mut pin))) => {
                pin["role_policy"] = sig.clone();
                return issuer(&ctx, env, &pin, "grant", tip, false);
            }
            Ok(None) => (),
            Err(code) => {
                first_error.get_or_insert(code);
            }
        }
    }
    Err(first_error.unwrap_or_else(|| "WIRE_SIGNATURE".into()))
}

fn termination(i: &Value) -> Outcome {
    let c = &i["contract"];
    let env = &i["termination"];
    let p = &env["payload"];
    ingress(env, "seallink-termination/1", i)?;
    ingress(c, "seallink-contract/1", i)?;
    ledger::observation(i)?;
    if !i["journal"].is_null() {
        crate::journal::continuity(&i["journal"], i)?;
    }
    if p["contract_id"] != crypto::object_id(c) {
        return Err("CONTRACT_ID_MISMATCH".into());
    }
    let pol = &c["seal"]["script_policy"];
    if i.get("spend_txid").is_some() && c.get("seal").is_none() {
        return Err(FRAME.into());
    }
    let template = pol["template"].as_str().unwrap_or_default();
    let branch = p["termination_branch"].as_str().ok_or(TERMS)?;
    let allowed = match pol["kind"].as_str() {
        Some("key" | "multisig") => branch == "issuer_only",
        Some("branch") => matches!(
            (template, branch),
            ("either_of_2", "either_party")
                | ("both_of_2", "both_together")
                | ("arbiter_or_both", "arbiter" | "both_together")
        ),
        _ => false,
    };
    let detached = i.get("spend_txid").is_none();
    let list = parties(c)?;
    let list = if detached && branch == "issuer_only" {
        let unique = |field: &str| {
            let mut issuers = list.iter().filter(|party| party[field] == "issuer");
            let first = issuers.next()?;
            issuers.next().is_none().then_some(first)
        };
        let signer = unique("role")
            .or_else(|| unique("party_id"))
            .or(list.first())
            .ok_or(TERMS)?;
        if env["guardian_approvals"].is_array()
            && signer["ward_origin_id"] != p["guardian_context"]["origin_id"]
        {
            return Err("WIRE_SIGNATURE".into());
        }
        std::slice::from_ref(signer)
    } else {
        list
    };
    if !allowed && !pol.is_null() {
        return Err(TERMS.into());
    }
    if detached && branch == "both_together" {
        return Err("WIRE_SIGNATURE".into());
    }
    if branch == "arbiter" {
        let fallback = json!({"m":1,"pks":[c["moderation"]["moderator_key"]]});
        let policy = c.get("arbiter_signing_policy").unwrap_or(&fallback);
        neutral_disjoint(i, list, policy)?;
        signature(env, policy, i)?;
    } else {
        if env.get("guardian_approvals").is_some() {
            let ctx = &p["guardian_context"];
            let party = list
                .iter()
                .find(|q| {
                    q["ward_origin_id"] == ctx["origin_id"] && q.get("ward_origin_id").is_some()
                })
                .ok_or("WIRE_SIGNATURE")?;
            let mut a = i.clone();
            if let Some(b) =
                i["origin_bundles_by_oid"].get(ctx["origin_id"].as_str().ok_or(ORIGIN)?)
            {
                a["origin_bundle"] = b.clone();
            }
            if origin_for(&a, None)? != "ADMIT_WARD" {
                return Err("GUARDIAN_QUORUM_UNMET".into());
            }
            verify_ward(
                &a,
                env,
                &party["name_pin"],
                "contract_assent",
                i["chain"]["tip_height"].as_u64().ok_or(FRAME)?,
                i["chain"]["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?,
            )?;
        } else {
            verify_party_termination(i, env, list)?;
        }
    }
    if !allowed {
        return Err(TERMS.into());
    }
    if let Some(spend) = i.get("spend_txid") {
        let seal = &c["seal"];
        let out = seal_output(i, seal)?;
        if out["spent_by_txid"] != *spend {
            return Err(FRAME.into());
        }
        let chain = &i["chain"];
        let tx = &chain["txs"][spend.as_str().ok_or(FRAME)?];
        let digest = hex::encode(crypto::signing_digest(p));
        if tx["confirmed_height"].is_null() && tx["in_mempool"] == true {
            let frame = ledger::frame_from_tx(tx)?;
            if frame["action"] != "0x08" || frame["commitment"] != digest {
                return Err(FRAME.into());
            }
            ledger::witness_profile(chain, tx)?;
        } else {
            anchored(i, spend, "0x08", &digest, FRAME)?;
        }
        let input = arr(&tx["inputs"])
            .iter()
            .find(|inp| inp["prev_txid"] == seal["txid"] && inp["prev_vout"] == seal["vout"])
            .ok_or(FRAME)?;
        if template == "arbiter_or_both" {
            let stack = arr(&input["witness"]);
            let selector = stack
                .len()
                .checked_sub(2)
                .and_then(|ix| stack[ix].as_str())
                .ok_or(FRAME)?;
            if hex::decode(selector)
                .ok()
                .as_deref()
                .and_then(ledger::selector)
                != Some(branch != "arbiter")
            {
                return Err(FRAME.into());
            }
        }
    }
    Ok("ADMIT")
}

pub(super) fn run(runner: &str, i: &Value) -> Outcome {
    match runner {
        "assent" => assent(i, &i["assent"]),
        "termination" => termination(i),
        "contract_assents" => {
            ingress(&i["contract"], "seallink-contract/1", i)?;
            if !i["journal"].is_null() {
                crate::journal::continuity(&i["journal"], i)?;
            }
            ledger::observation(i)?;
            let list = parties(&i["contract"])?;
            let mut seen = HashSet::new();
            for env in arr(&i["assents"]) {
                let mut a = i.clone();
                if let Some(k) = env["payload"]["party_id"].as_str() {
                    if let Some(anchor) = i["assent_anchors"].get(k) {
                        a["assent_anchor_txid"] = anchor.get("txid").ok_or(ASSENT)?.clone();
                        if let Some(proof) = anchor.get("batch_proof") {
                            a["assent_batch_proof"] = proof.clone();
                        }
                    }
                }
                match assent(&a, env) {
                    Err(e) if e.starts_with("WIRE_") => return Err(ASSENT.into()),
                    other => {
                        other?;
                    }
                }
                disjoint_guardian_parties(&a, env, list)?;
                if !seen.insert(env["payload"]["party_id"].as_str().ok_or(ASSENT)?) {
                    return Err(ASSENT.into());
                }
            }
            if seen.len() != list.len() {
                return Err(ASSENT.into());
            }
            let c = &i["contract"];
            if let Some(policy) = c.get("arbiter_signing_policy") {
                neutral_disjoint(i, list, policy)?;
            }
            if let Some(key) = c["moderation"].get("moderator_key") {
                neutral_disjoint(i, list, &json!({"m":1,"pks":[key]}))?;
            }
            Ok("ADMIT")
        }
        _ => unknown(runner),
    }
}

/// SPEC-04 §3.3: inactive tenures precede every key-policy/closure
/// comparison, even if a different approval is listed first.
pub(crate) fn verify_ward(
    i: &Value,
    env: &Value,
    pin: &Value,
    class: &str,
    h: u64,
    when: u64,
) -> Result<(Vec<u64>, Vec<String>), String> {
    verify_ward_with_journal(i, env, pin, class, h, when, None)
}
pub(crate) fn verify_ward_with_journal(
    i: &Value,
    env: &Value,
    pin: &Value,
    class: &str,
    h: u64,
    when: u64,
    mut journal: Option<&mut crate::journal::Journal>,
) -> Result<(Vec<u64>, Vec<String>), String> {
    let ctx = &env["payload"]["guardian_context"];
    if !env["guardian_approvals"].is_array() || env.get("signatures").is_some() {
        return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
    }
    if ctx["origin_id"] != crypto::object_id(&i["origin_bundle"]["origin"]["payload"])
        || ctx["ward_name"] != pin["name"]
    {
        return Err(ORIGIN.into());
    }
    let historical = i["at_height"].is_u64() || h != i["chain"]["tip_height"].as_u64().unwrap_or(0);
    let mut scoped = i.clone();
    if historical {
        scoped["at_height"] = json!(h);
        scoped["at_time"] = json!(when);
    } else {
        scoped.as_object_mut().unwrap().remove("at_time");
    }
    if origin_for(&scoped, Some(pin))? != "ADMIT_WARD" {
        return Err("GUARDIAN_QUORUM_UNMET".into());
    }
    let i = &scoped;

    let p = &env["payload"];
    let ctx = &p["guardian_context"];
    let cert = &i["origin_bundle"]["origin"]["payload"];
    let roster = state::slots::evaluate(i, cert, h)?;
    let approvals = env["guardian_approvals"]
        .as_array()
        .ok_or("WARD_AUTONOMOUS_FORBIDDEN")?;
    if ctx["revision"] != roster["revision"]
        || approvals.iter().any(|e| e["revision"] != ctx["revision"])
    {
        return Err("GUARDIAN_QUORUM_UNMET".into());
    }
    let mut names = HashSet::new();
    let mut regs = HashSet::new();
    let mut signers = HashSet::new();
    let mut subjects = vec![];
    let mut closed_roles = Vec::new();
    let mut pending_halts = Vec::new();
    let mut accepted_slots = vec![];
    let mut accepted_names = vec![];
    for e in approvals {
        let slot = e["slot"].as_u64().ok_or("GUARDIAN_INACTIVE")?;
        let tenure = &roster["slots"][slot.to_string()];
        if state::slots::persisted_halt(
            &i["journal"],
            ctx["origin_id"].as_str().ok_or(ORIGIN)?,
            &tenure["outpoint"],
            historical.then_some(h),
        ) {
            return Err("GUARDIAN_INACTIVE".into());
        }
        let pin = &tenure["guardian"];
        let term = &tenure["term"];
        if let Some(end) = term["not_after_unix"].as_u64() {
            if historical {
                if when >= end {
                    return Err("GUARDIAN_INACTIVE".into());
                }
            } else {
                let interval = &i["chain"]["credible_utc_interval"];
                let low = interval[0].as_u64().ok_or("GUARDIAN_TIME_BOUNDARY")?;
                let high = interval[1].as_u64().ok_or("GUARDIAN_TIME_BOUNDARY")?;
                let mtp = i["chain"]["tip_median_time_past"]
                    .as_u64()
                    .ok_or("GUARDIAN_TIME_BOUNDARY")?;
                if low > high {
                    return Err("GUARDIAN_TIME_BOUNDARY".into());
                }
                if low >= end {
                    return Err("GUARDIAN_INACTIVE".into());
                }
                if high >= end || mtp >= end {
                    return Err("GUARDIAN_TIME_BOUNDARY".into());
                }
            }
        }
        let halted = tenure["state"] == "halted" && !historical;
        if (tenure["state"] != "active" && !halted)
            || e["guardian_name"] != pin["name"]
            || term["ceiling_height"].as_u64().is_some_and(|end| h >= end)
            || !names.insert(&e["guardian_name"])
            || !regs.insert(crypto::object_id(&pin["registration"]))
            || arr(&e["signatures"]["sigs"])
                .iter()
                .any(|sig| !signers.insert(&sig["pk"]))
        {
            return Err("GUARDIAN_INACTIVE".into());
        }
        let mut a = i.clone();
        a.as_object_mut().unwrap().remove("origin_bundle");
        a["name"] = pin["name"].clone();
        a["expected_registration"] = pin["registration"].clone();
        a["expected_owner_policy"] = pin["owner_policy"].clone();
        if historical {
            a["at_height"] = json!(h);
        }
        let (r, breaks) = resolve_inner(&a, false).map_err(|_| "GUARDIAN_INACTIVE")?;
        if r.origin_capacity == Some("ward") || r.value["link"]["grant"].is_null() {
            return Err("GUARDIAN_INACTIVE".into());
        }
        let closures = &i["journal"]["closures"];
        if arr(&i["journal"]["initial_entries"])
            .iter()
            .filter(|e| e["kind"] == "closure")
            .map(|e| &e["body"])
            .chain(arr(closures))
            .chain(closures.as_object().into_iter().flat_map(|m| m.values()))
            .any(|body| {
                let subject = &body["subject"];
                body["cause"] == "NAME_ROLE_CHANGED"
                    && subject["subject_kind"] == "role"
                    && subject["role"] == "grant"
                    && subject["name"] == pin["name"]
                    && subject["registration"] == pin["registration"]
                    && subject["policy_sha256"].as_str().is_some_and(|hash| {
                        Some(hash.to_owned()) == policy_hash(&r.value["link"]["grant"])
                    })
                    && subject["retired_before_height"]
                        .as_u64()
                        .is_none_or(|retired| {
                            i["recent_block_height"].as_u64().unwrap_or(h) < retired
                        })
            })
        {
            return Err("GUARDIAN_INACTIVE".into());
        }
        if halted {
            let body = arr(&roster["closures"])
                .iter()
                .find(|b| b["subject"]["outpoint"] == tenure["outpoint"]);
            let Some(body) = body else {
                return Err("GUARDIAN_INACTIVE".into());
            };
            pending_halts.push(body.clone());
        }
        let mut authorized_role = policy_hash(&r.value["link"]["grant"]);
        if let Some(recent) = i.get("recent_block_height") {
            a["recent_block_height"] = recent.clone();
            a["check_role"] = json!("grant");
            // Pass 1 evaluates continuity of the on-chain policy. A validly
            // signed but unrelated approval key is a Pass 2 signature error.
            let live = &r.value["link"]["grant"];
            if live.is_string() {
                a["presented_role_policy"] = json!({"m":1,"pks":[live]});
            } else if let Some(pol) = r
                .manifest
                .as_ref()
                .and_then(|m| m["role_policies"].get("grant"))
            {
                a["presented_role_policy"] = pol.clone();
            } else if live["p"] == crypto::object_id(&e["signatures"]["policy"]) {
                a["presented_role_policy"] = e["signatures"]["policy"].clone();
            }
            if let Err(code) = resolve_inner(&a, false) {
                if code != "NAME_ROLE_CHANGED" || historical {
                    return Err("GUARDIAN_INACTIVE".into());
                }
                let mut history = a.clone();
                history["at_height"] = recent.clone();
                history.as_object_mut().unwrap().remove("check_role");
                let previous = resolve_inner(&history, false)
                    .map_err(|_| "GUARDIAN_INACTIVE")?
                    .0;
                let pol = &e["signatures"]["policy"];
                authorized_role = policy_hash(&previous.value["link"]["grant"]);
                if authorized_role != Some(crypto::object_id(pol)) {
                    return Err("GUARDIAN_INACTIVE".into());
                }
                let mut historical_pin = pin.clone();
                historical_pin["role_policy"] = pol.clone();
                let retired = grant_retired_before(&a, &historical_pin)
                    .map_err(|_| "GUARDIAN_INACTIVE")?
                    .ok_or("GUARDIAN_INACTIVE")?;
                pending_halts.push(json!({"cause":"NAME_ROLE_CHANGED", "observed_at":i["chain"]["now"],
                    "observed_height":h, "subject":{"subject_kind":"role","role":"grant","name":pin["name"],
                    "registration":pin["registration"],"policy_sha256":crypto::object_id(pol),"retired_before_height":retired}}));
            }
        }
        subjects.push((e, pin.clone(), r, breaks, slot, authorized_role));
    }
    let mut approved_policy_keys = HashSet::new();
    for (e, _, r, _, _, _) in &subjects {
        let offered = &e["signatures"]["policy"];
        let live = &r.value["link"]["grant"];
        let disclosed = if live.is_string() {
            vec![live]
        } else if live["p"] == crypto::object_id(offered) {
            arr(&offered["pks"]).iter().collect()
        } else {
            Vec::new()
        };
        if disclosed
            .iter()
            .any(|k| !approved_policy_keys.insert((*k).clone()))
        {
            return Err("GUARDIAN_INACTIVE".into());
        }
    }
    for (e, mut pin, _, breaks, slot, authorized_role) in subjects {
        let pol = &e["signatures"]["policy"];
        pin["role_policy"] = pol.clone();
        if authorized_role.as_deref() != Some(&crypto::object_id(pol)) {
            return Err(if pending_halts.is_empty() {
                "WIRE_SIGNATURE"
            } else {
                "GUARDIAN_INACTIVE"
            }
            .into());
        }
        let mut bytes = crypto::signing_digest(p).to_vec();
        bytes.extend_from_slice(&(slot as u32).to_be_bytes());
        bytes.extend_from_slice(
            e["guardian_name"]
                .as_str()
                .ok_or("GUARDIAN_INACTIVE")?
                .as_bytes(),
        );
        if !crypto::check_set(
            &e["signatures"],
            &crypto::tagged("seallink-guardian-approval/1", &bytes),
            i,
        ) {
            return Err(if pending_halts.is_empty() {
                "WIRE_SIGNATURE"
            } else {
                "GUARDIAN_INACTIVE"
            }
            .into());
        }
        if let Err(code) = role_closure(i, &pin, "grant", h, &breaks) {
            if code != "CRED_ISSUER_CLOSED" {
                return Err(code);
            }
            closed_roles.push((compromise_cutoff(i, &pin, "grant", &breaks)?, pin));
        }
        accepted_slots.push(slot);
        accepted_names.push(
            e["guardian_name"]
                .as_str()
                .ok_or("GUARDIAN_INACTIVE")?
                .to_owned(),
        );
    }
    let q = &roster["quorums"][class];
    let n = roster["revision_size"]
        .as_u64()
        .ok_or("GUARDIAN_QUORUM_UNMET")?;
    let den = q["den"]
        .as_u64()
        .filter(|d| *d > 0)
        .ok_or("GUARDIAN_QUORUM_UNMET")?;
    let need = (n * q["num"].as_u64().ok_or("GUARDIAN_QUORUM_UNMET")?)
        .div_ceil(den)
        .max(q["min"].as_u64().ok_or("GUARDIAN_QUORUM_UNMET")?);
    let quorum = ctx["event_class"] == class && approvals.len() as u64 >= need;
    if !pending_halts.is_empty() {
        if let Some(j) = journal.as_deref_mut().filter(|_| quorum) {
            for body in pending_halts {
                j.record_closure(&body)?;
            }
        }
        return Err("GUARDIAN_INACTIVE".into());
    }
    if !closed_roles.is_empty() {
        if let Some(j) = journal.as_deref_mut().filter(|_| quorum) {
            for (cutoff, pin) in closed_roles {
                if let Some(h_c) = cutoff.filter(|hc| h >= *hc) {
                    let subject = json!({"subject_kind":"role","name":pin["name"],"registration":pin["registration"],"role":"grant","policy_sha256":crypto::object_id(&pin["role_policy"]),"cutoff_height":h_c});
                    j.record_closure(&json!({"cause":"CRED_ISSUER_CLOSED","subject":subject,"observed_height":i["chain"]["tip_height"],"observed_at":i["chain"]["now"]}))?;
                }
            }
        }
        return Err("CRED_ISSUER_CLOSED".into());
    }
    if !quorum {
        return Err("GUARDIAN_QUORUM_UNMET".into());
    }
    Ok((accepted_slots, accepted_names))
}
