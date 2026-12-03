use super::*;

const ASSENT: &str = "CONTRACT_ASSENT_INVALID";
const TERMS: &str = "CONTRACT_TERMS_MISMATCH";
const FRAME: &str = "CHAIN_FRAME_INVALID";
const MISSING: &str = "CONTRACT_SEAL_MISSING";

fn parties(contract: &Value) -> Result<&[Value], String> {
    let mut identities = HashSet::new();
    let mut wards = HashSet::new();
    let list = contract["parties"].as_array().ok_or(TERMS)?;
    for p in list {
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

fn assent(i: &Value, env: &Value) -> Outcome {
    let c = &i["contract"];
    ingress(env, "seallink-assent/1", i)?;
    ingress(c, "seallink-contract/1", i)?;
    ledger::observation(i)?;
    if !i["journal"].is_null() {
        crate::journal::continuity(&i["journal"], i)?;
    }
    let p = &env["payload"];
    let cid = crypto::object_id(c);
    if p["target_type"] != "seallink-contract/1" || p["target_id"] != cid {
        return Err(ASSENT.into());
    }
    let party = parties(c)?
        .iter()
        .find(|q| q["party_id"] == p["party_id"] && q["role"] == p["party_role"])
        .ok_or(ASSENT)?;
    if let Some(name) = p.get("party_name") {
        if !party["name_pin"].is_null() && *name != party["name_pin"]["name"] {
            return Err(ASSENT.into());
        }
    }
    let mut height = i["anchor_height"].as_u64();
    let mut time = i["anchor_time"].as_u64();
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
    if party.get("ward_origin_id").is_some() {
        let oid = party["ward_origin_id"].as_str().ok_or(ORIGIN)?;
        let gc = &p["guardian_context"];
        if gc.is_null() || env.get("guardian_approvals").is_none() {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
        }
        if gc["origin_id"] != oid || gc["ward_name"] != party["name_pin"]["name"] {
            return Err(ORIGIN.into());
        }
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
                return unknown("ward assent batch proof");
            }
            let (_, h_a) = anchored(i, txid, "0x01", &crypto::object_id(env), ASSENT)?;
            if h_a > h_contract {
                return Err(ASSENT.into());
            }
        }
        let mut a = i.clone();
        a["origin_bundle"] = i["origin_bundles_by_oid"]
            .get(oid)
            .unwrap_or(&i["origin_bundle"])
            .clone();
        if a["origin_bundle"].is_null()
            || crypto::object_id(&a["origin_bundle"]["origin"]["payload"]) != oid
        {
            return Err(ORIGIN.into());
        }
        a["at_height"] = json!(h);
        origin_status(&a)?;
        return unknown("active ward guardian quorum and represented signature");
    }
    party_auth(i, env, party, h)?;
    if let Some(seal) = c.get("seal") {
        seal_output(i, seal)?;
    }
    if c.get("assent_output").is_some() {
        return unknown("contract assent output binding");
    }
    Ok("ADMIT")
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
    if !allowed {
        return Err(TERMS.into());
    }
    let list = parties(c)?;
    if branch == "arbiter" {
        let fallback = json!({"m":1,"pks":[c["moderation"]["moderator_key"]]});
        let policy = c.get("arbiter_signing_policy").unwrap_or(&fallback);
        if list.iter().any(|party| {
            arr(&party["signing_policy"]["pks"])
                .iter()
                .any(|k| arr(&policy["pks"]).contains(k))
        }) {
            return Err("WIRE_SIGNATURE".into());
        }
        signature(env, policy, i)?;
    } else {
        if env.get("guardian_approvals").is_some() {
            return unknown("ward termination quorum");
        }
        let party = list
            .iter()
            .find(|q| q["signing_policy"] == env["signatures"]["policy"])
            .ok_or("WIRE_SIGNATURE")?;
        party_auth(
            i,
            env,
            party,
            i["chain"]["tip_height"].as_u64().ok_or(FRAME)?,
        )?;
    }
    if let Some(spend) = i.get("spend_txid") {
        let seal = &c["seal"];
        let out = seal_output(i, seal)?;
        if out["spent_by_txid"] != *spend {
            return Err(FRAME.into());
        }
        let (tx, _) = anchored(
            i,
            spend,
            "0x08",
            &hex::encode(crypto::signing_digest(p)),
            FRAME,
        )?;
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
            if selector != if branch == "arbiter" { "" } else { "01" } {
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
            let list = parties(&i["contract"])?;
            let mut seen = HashSet::new();
            for env in arr(&i["assents"]) {
                let mut a = i.clone();
                if let Some(k) = env["payload"]["party_id"].as_str() {
                    if let Some(anchor) = i["assent_anchors"].get(k) {
                        a["assent_anchor_txid"] = anchor.clone();
                    }
                }
                match assent(&a, env) {
                    Err(e) if e.starts_with("WIRE_") => return Err(ASSENT.into()),
                    other => {
                        other?;
                    }
                }
                if !seen.insert(env["payload"]["party_id"].as_str().ok_or(ASSENT)?) {
                    return Err(ASSENT.into());
                }
            }
            if seen.len() != list.len() {
                return Err(ASSENT.into());
            }
            Ok("ADMIT")
        }
        _ => unknown(runner),
    }
}
