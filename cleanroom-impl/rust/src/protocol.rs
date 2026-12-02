//! Entry points for identity, credentials, assents and invocation admission.
mod contracts;
use crate::{constraints, ledger, name, trace, wire, Decision};
use serde_json::{json, Value};
use std::{collections::HashSet, sync::LazyLock};

const MAIN: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
static ACTIONS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("../../../registry/actions.json")).unwrap());
fn id(v: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(v)))
}
fn typed(x: &Value, tag: &str, m: &[&str]) -> Result<(), String> {
    if x.get("payload").unwrap_or(x)["type"] != tag {
        return Err("WIRE_TYPE".into());
    }
    wire::validate(x, m)
}
fn pins(i: &Value, v: &Value) -> Result<(), String> {
    let p = v.get("payload").unwrap_or(v);
    let n = i["pinned_network"].as_str().unwrap_or("main");
    let g = i["pinned_genesis"].as_str().unwrap_or(MAIN);
    if p.get("network").is_some_and(|v| v != n) || p.get("genesis").is_some_and(|v| v != g) {
        Err("CHAIN_MISMATCH".into())
    } else {
        Ok(())
    }
}
fn observation(i: &Value) -> Result<(), String> {
    ledger::observe(i)?;
    if let Some(j) = i.get("journal") {
        trace::continuity(
            j,
            i["chain"]["network"].as_str().ok_or("CHAIN_MISMATCH")?,
            i["chain"]["genesis"].as_str().ok_or("CHAIN_MISMATCH")?,
        )?;
    }
    Ok(())
}
fn fresh(p: &Value, t: u64, lag: u64) -> bool {
    match (p["issued_at"].as_u64(), p["expires_at"].as_u64()) {
        (Some(l), Some(r)) => {
            l <= t.saturating_add(lag)
                && t < r
                && r.checked_sub(l).is_some_and(|d| d <= 259200)
                && t.saturating_sub(l) <= 259200
        }
        _ => false,
    }
}
fn anchored(
    i: &Value,
    txid: &Value,
    action: &str,
    commit: &str,
    missing: &str,
) -> Result<(u64, Option<u64>), String> {
    let c = &i["chain"];
    let tx = &c["txs"][txid.as_str().ok_or(missing)?];
    let h = tx["confirmed_height"].as_u64().ok_or(missing)?;
    let (_, frame) = ledger::anchor_frame(tx)?;
    if frame["action"] != action || frame["commitment"] != commit {
        return Err("CHAIN_FRAME_INVALID".into());
    }
    ledger::witness(c, tx)?;
    ledger::funding(c, tx, h, &[])?;
    let depth = c["tip_height"]
        .as_u64()
        .and_then(|t| t.checked_sub(h))
        .and_then(|d| d.checked_add(1))
        .ok_or("CHAIN_UNHEALTHY")?;
    if depth < i["operator_min_depth"].as_u64().unwrap_or(1).max(1) {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    Ok((h, tx["block_time"].as_u64()))
}
fn assent(i: &Value, m: &[&str]) -> Result<(), String> {
    let a = &i["assent"];
    let p = &a["payload"];
    let contract = &i["contract"];
    typed(a, "seallink-assent/1", m)?;
    typed(contract, "seallink-contract/1", m)?;
    pins(i, a)?;
    pins(i, contract)?;
    observation(i)?;
    let cid = id(contract);
    if p["target_type"] != "seallink-contract/1" || p["target_id"] != cid {
        return Err("CONTRACT_ASSENT_INVALID".into());
    }
    let (at, t) = if let Some(tx) = i.get("contract_anchor_txid") {
        let (h, t) = anchored(i, tx, "0x07", &cid, "CONTRACT_ASSENT_INVALID")?;
        if i["anchor_height"].as_u64().is_some_and(|x| x != h) {
            return Err("CONTRACT_ASSENT_INVALID".into());
        }
        (Some(h), t.ok_or("CHAIN_FRAME_INVALID")?)
    } else if let Some(h) = i["anchor_height"].as_u64() {
        let t = i["chain"]["block_times"][h.to_string()]
            .as_u64()
            .or_else(|| i["anchor_time"].as_u64())
            .ok_or("CHAIN_FRAME_INVALID")?;
        (Some(h), t)
    } else {
        (None, i["chain"]["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?)
    };
    if !fresh(p, t, if at.is_some() { 7200 } else { 0 }) {
        return Err("CONTRACT_ASSENT_INVALID".into());
    }
    let party = contract["parties"]
        .as_array()
        .and_then(|a| a.iter().find(|v| v["party_id"] == p["party_id"]))
        .ok_or("CONTRACT_ASSENT_INVALID")?;
    if p["party_role"] != party["role"]
        || p.get("party_name")
            .is_some_and(|n| *n != party["name_pin"]["name"])
    {
        return Err("CONTRACT_ASSENT_INVALID".into());
    }
    if let Some(oid) = party.get("ward_origin_id") {
        let bundle = i["origin_bundles_by_oid"]
            .get(oid.as_str().ok_or("ORIGIN_UNVERIFIED")?)
            .or_else(|| i.get("origin_bundle"))
            .ok_or("ORIGIN_UNVERIFIED")?;
        if p.get("guardian_context").is_none() || a.get("guardian_approvals").is_none() {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
        }
        if p["guardian_context"]["origin_id"] != *oid {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        let mut subject = i.clone();
        subject["origin_bundle"] = bundle.clone();
        if let Some(h) = at {
            subject["at_height"] = json!(h);
            subject["at_time"] = json!(t);
        }
        let status = crate::origin::verify(&subject, m)?;
        if status.oid != *oid
            || status.binding["name"] != party["name_pin"]["name"]
            || status.binding["registration"] != party["name_pin"]["registration"]
            || status.binding["owner_policy"] != party["name_pin"]["owner_policy"]
        {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        ledger::ward_approvals(&subject, a, &status, "contract_assent", at, t, m)?;
        if let Some(h) = at {
            let txid = i
                .get("assent_anchor_txid")
                .ok_or("CONTRACT_ASSENT_INVALID")?;
            let tx = &i["chain"]["txs"][txid.as_str().ok_or("CONTRACT_ASSENT_INVALID")?];
            let (_, frame) = ledger::anchor_frame(tx).map_err(|_| "CONTRACT_ASSENT_INVALID")?;
            let (act, commit) = if frame["action"] == "0x02" {
                let proof = &i["assent_batch_proof"];
                if proof["leaf_digest"] != id(a) {
                    return Err("CONTRACT_ASSENT_INVALID".into());
                }
                let root = frame["commitment"]
                    .as_str()
                    .ok_or("CONTRACT_ASSENT_INVALID")?;
                ledger::verify_batch_proof(proof, &wire::decode(root)?)
                    .map_err(|_| "CONTRACT_ASSENT_INVALID")?;
                ("0x02", root.to_owned())
            } else {
                ("0x01", id(a))
            };
            let (included, _) = anchored(i, txid, act, &commit, "CONTRACT_ASSENT_INVALID")?;
            if included > h {
                return Err("CONTRACT_ASSENT_INVALID".into());
            }
        }
        return Ok(());
    }
    if a["signatures"]["policy"] != party["signing_policy"] {
        return Err("WIRE_SIGNATURE".into());
    }
    if let Some(pin) = party.get("name_pin") {
        let mut subject = i.clone();
        subject["issuer_pin"] = pin.clone();
        name::issuer(
            &subject,
            a,
            "grant",
            at.unwrap_or(i["chain"]["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?),
            m,
        )?;
    }
    Ok(())
}
fn credential(i: &Value, m: &[&str]) -> Result<(), String> {
    let env = &i["credential"];
    let p = &env["payload"];
    let c = &i["chain"];
    typed(env, "seallink-credential/1", m)?;
    if i["supported_kinds"]
        .as_array()
        .is_some_and(|a| !a.contains(&p["credential_kind"]))
    {
        return Err("WIRE_TYPE".into());
    }
    pins(i, env)?;
    observation(i)?;
    let h = if p["lifecycle"] == "log_tracked" {
        crate::state::tracked(i, env, "cred", m)?
    } else {
        anchored(
            i,
            &i["anchor_txid"],
            "0x09",
            &id(env),
            "CRED_ANCHOR_MISSING",
        )?
        .0
    };
    let height = c["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
    let at = if p["lifecycle"] == "revocable" {
        height
    } else {
        h
    };
    let sub = &p["subject"];
    match sub["mode"].as_str() {
        Some("name") => {
            let pin = &sub["name_pin"];
            name::resolve(
                c,
                pin["name"].as_str().ok_or("NAME_NOT_FOUND")?,
                &pin["registration"],
                &pin["owner_policy"],
                Some(at),
                true,
            )?;
        }
        Some("origin") => {
            if i["origin_bundle"].is_null() {
                return Err("ORIGIN_UNVERIFIED".into());
            }
            let mut req = i.clone();
            req["at_height"] = json!(at);
            req["historical_existence_only"] = json!(p["lifecycle"] != "revocable");
            let status = crate::origin::verify(&req, m)?;
            if status.oid != sub["origin_id"] {
                return Err("ORIGIN_UNVERIFIED".into());
            }
        }
        Some("key") => (),
        _ => return Err("WIRE_MEMBER".into()),
    }
    name::issuer(i, env, "cred", at, m)?;
    if p["not_before_height"].as_u64().is_some_and(|x| height < x)
        || p["not_after_height"].as_u64().is_some_and(|x| height >= x)
        || p["not_after_unix"]
            .as_u64()
            .is_some_and(|x| c["now"].as_u64().is_some_and(|t| t >= x))
    {
        return Err("CRED_WINDOW_CLOSED".into());
    }
    if let Some(seed) = i.get("journal") {
        let (j, _) = trace::Journal::from_seed(
            seed,
            c["network"].as_str().ok_or("CHAIN_MISMATCH")?,
            c["genesis"].as_str().ok_or("CHAIN_MISMATCH")?,
        )?;
        if j.is_closed(&json!({"subject_kind":"credential","subject_id":id(p)})) {
            return Err("CRED_REVOKED_FOR_CAUSE".into());
        }
    }
    if p["lifecycle"] == "revocable" {
        let mut s = i.clone();
        s["seal"] = p["revocation_seal"].clone();
        match ledger::evaluate_seal(&s, false) {
            Err("SEAL_SPENT") => {
                let seal = &p["revocation_seal"];
                let mut cause = false;
                for tx in c["txs"].as_object().ok_or("CHAIN_UNHEALTHY")?.values() {
                    if !tx["inputs"].as_array().is_some_and(|ins| {
                        ins.iter().any(|x| {
                            x["prev_txid"] == seal["txid"] && x["prev_vout"] == seal["vout"]
                        })
                    }) {
                        continue;
                    }
                    for out in tx["outputs"]
                        .as_object()
                        .into_iter()
                        .flat_map(|o| o.values())
                    {
                        let Some(raw) = out["script_pubkey_hex"].as_str() else {
                            continue;
                        };
                        if !raw.starts_with("6a05534c4e4b0a") {
                            continue;
                        }
                        let (_, f) = ledger::anchor_frame(tx)?;
                        ledger::witness(c, tx)?;
                        if let Some(h) = tx["confirmed_height"].as_u64() {
                            ledger::funding(c, tx, h, &[])?;
                        }
                        if let Some(w) = i.get("withdrawal_doc") {
                            typed(w, "seallink-credential-withdrawal/1", m)?;
                            if w["credential_id"] != id(p)
                                || w["genesis"] != p["genesis"]
                                || f["commitment"]
                                    != wire::hex(&wire::h_tag(
                                        "seallink-credential-withdrawal/1",
                                        &wire::jcs(w),
                                    ))
                            {
                                return Err("CHAIN_FRAME_INVALID".into());
                            }
                        }
                        cause = true;
                    }
                }
                return Err(if cause {
                    "CRED_REVOKED_FOR_CAUSE"
                } else {
                    "SEAL_SPENT"
                }
                .into());
            }
            other => other?,
        }
    }
    Ok(())
}
enum Admission {
    Reserve(Value, Vec<Value>),
    Cached,
    Uncertain,
}
pub fn invocation(i: &Value, m: &[&str]) -> Decision {
    let result = (|| {
        let plan = preflight(i, m, None)?;
        let (mut j, mut w) = prepare_journal(i)?;
        finish(i, plan, &mut j, &mut w)
    })();
    match result {
        Err(e) if e == "outcome: UNCERTAIN" => Decision::verdict("UNCERTAIN"),
        other => name::decision(other),
    }
}
fn prepare_journal(i: &Value) -> Result<(trace::Journal, trace::Witness), String> {
    // Journal fencing is evaluated at Step 5 inside preflight. Delay journal decoding
    // until the preliminary wire, time and chain checks have run.
    Ok(trace::Journal::from_seed(
        &i["journal"],
        i["pinned_network"].as_str().unwrap_or("main"),
        i["pinned_genesis"].as_str().unwrap_or(MAIN),
    )?)
}
pub fn admission(i: &Value, m: &[&str]) -> Result<Value, String> {
    match preflight(i, m, None)? {
        Admission::Reserve(cap, _) => Ok(cap),
        Admission::Cached => Err("outcome: cached".into()),
        Admission::Uncertain => Err("outcome: UNCERTAIN".into()),
    }
}
pub fn admit_with_journal(
    i: &Value,
    m: &[&str],
    journal: &mut trace::Journal,
    w: &mut trace::Witness,
) -> Result<(), String> {
    let plan = preflight(i, m, Some(journal))?;
    finish(i, plan, journal, w)
}
fn finish(
    i: &Value,
    plan: Admission,
    journal: &mut trace::Journal,
    w: &mut trace::Witness,
) -> Result<(), String> {
    let (cap, heads) = match plan {
        Admission::Uncertain => return Err("outcome: UNCERTAIN".into()),
        Admission::Cached => return Ok(()),
        Admission::Reserve(c, h) => (c, h),
    };
    for head in heads {
        trace::record_manifest(journal, w, &i["chain"], head)?;
    }
    trace::reserve(i, &cap, journal, w)
}
fn preflight(
    i: &Value,
    m: &[&str],
    supplied: Option<&trace::Journal>,
) -> Result<Admission, String> {
    let env = &i["invocation"];
    let p = &env["payload"];
    let c = &i["chain"];
    let cfg = &i["executor_cfg"];
    let b = &i["bundle"];
    typed(env, "seallink-invocation/1", m)?;
    let action = ACTIONS["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["action"] == p["action"]);
    if let Some(a) = action {
        if !constraints::validate_schema(
            a["args_schema"].as_str().ok_or("WIRE_MEMBER")?,
            &p["arguments"],
        )? {
            return Err("WIRE_MEMBER".into());
        }
    }
    let t = c["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?;
    if p["iat"].as_u64().is_none_or(|v| v > t) || p["exp"].as_u64().is_none_or(|v| v <= t) {
        return Err("INVOKE_TIME_INVALID".into());
    }
    if p["executor"]["name"] != cfg["name"] || p["executor"]["key"] != cfg["key"] {
        return Err("GRANT_EXECUTOR_MISMATCH".into());
    }
    pins(i, env)?;
    let grants = &b["grants"];
    let mut values: Vec<&Value> = Vec::new();
    if let Some(map) = grants.as_object() {
        values.extend(map.values());
    } else if let Some(a) = grants.as_array() {
        values.extend(a);
    } else {
        return Err("WIRE_MEMBER".into());
    }
    for g in &values {
        typed(g, "seallink-grant/1", m)?;
        pins(i, g)?;
    }
    for v in ["contract", "framework_contract", "recipient_manifest"]
        .into_iter()
        .filter_map(|k| b.get(k))
        .chain(
            b["manifests"]
                .as_object()
                .into_iter()
                .flat_map(|v| v.values()),
        )
    {
        wire::validate(v, m)?;
        pins(i, v)?;
    }
    let by_id: std::collections::HashMap<_, _> =
        values.into_iter().map(|v| (id(&v["payload"]), v)).collect();
    let path = p["proof_path"].as_array().ok_or("WIRE_MEMBER")?;
    let mut gs = Vec::new();
    for e in path {
        gs.push(
            *by_id
                .get(e["grant_id"].as_str().ok_or("WIRE_MEMBER")?)
                .ok_or("WIRE_MEMBER")?,
        );
    }
    let root = gs.first().ok_or("WIRE_MEMBER")?;
    let leaf = gs.last().unwrap();
    let l = &leaf["payload"];
    let rp = &root["payload"];
    if !rp["issuer"].is_object() {
        return Err("GRANT_NOT_DELEGABLE".into());
    }
    let mut opts = i.clone();
    if let Some(a) = action {
        opts["risk_class"] = a["risk_class"].clone();
    }
    observation(&opts)?;
    let mut heads = Vec::new();
    let recipient = &l["recipient"];
    let sig = &env["signatures"]["policy"];
    match recipient["mode"].as_str() {
        Some("key") => {
            if sig["m"] != 1
                || sig["pks"] != json!([recipient["key"]])
                || sig["alg"].as_str().unwrap_or("bip340")
                    != recipient["alg"].as_str().unwrap_or("bip340")
            {
                return Err("WIRE_SIGNATURE".into());
            }
            if sig.get("rp_id") != recipient.get("rp_id") {
                return Err("WIRE_SIGNATURE".into());
            }
            crate::auth::check_presence(
                env,
                cfg,
                recipient["presence"].as_str().unwrap_or("none"),
            )?;
        }
        Some("group") => {
            if sig != &recipient["threshold"] {
                return Err("WIRE_SIGNATURE".into());
            }
            crate::auth::check_presence(
                env,
                cfg,
                recipient["presence"].as_str().unwrap_or("none"),
            )?;
        }
        Some("name") => {
            if sig["m"] != 1 || sig["pks"].as_array().is_none_or(|a| a.len() != 1) {
                return Err("WIRE_SIGNATURE".into());
            }
            let mut req = i.clone();
            req["owner_name"] = recipient["name"].clone();
            req["expected_registration"] = recipient["registration"].clone();
            req["expected_owner_policy"] = recipient["owner_policy"].clone();
            req["owner_manifest"] = b["recipient_manifest"].clone();
            req["entry_proof"] = b["recipient_auth_proof"].clone();
            req["set_kind"] = json!("auth");
            req["manifests"] = b["manifests"].clone();
            if let Some(bundle) = b.get("origin_bundle") {
                req["origin_bundle"] = bundle.clone();
            }
            if let Some(bundles) = b.get("origin_bundles_by_oid") {
                req["origin_bundles_by_oid"] = bundles.clone();
            }
            // Standalone verification may record metadata in its scratch journal. The shared
            // journal receives this actor's head only after verifying the invocation signature.
            match crate::auth::run("set_entry", &req, m) {
                Some(Decision::Verdict(v, None)) if v == "ADMIT" => (),
                Some(Decision::Verdict(_, Some(code))) => return Err(code),
                Some(Decision::Incomplete(reason)) => return Err(reason),
                _ => return Err("AUTH_KEY_UNPINNED".into()),
            }
            let e = &b["recipient_auth_proof"]["entry"];
            if sig["pks"][0] != e["auth_pubkey"]
                || sig["alg"].as_str().unwrap_or("bip340")
                    != e["auth_alg"].as_str().unwrap_or("bip340")
            {
                return Err("WIRE_SIGNATURE".into());
            }
            let level = |v: &Value| match v.as_str() {
                Some("uv") => 3,
                Some("up") => 2,
                Some("declared") => 1,
                _ => 0,
            };
            if sig.get("rp_id") != e.get("rp_id")
                || level(&e["presence"]) < level(&recipient["min_presence"])
            {
                return Err("WIRE_SIGNATURE".into());
            }
            crate::auth::check_presence(env, cfg, e["presence"].as_str().unwrap_or("none"))?;
            let (_, head, _) = trace::manifest_body(c, recipient, &b["recipient_manifest"])?;
            heads.push(head);
        }
        _ => return Err("WIRE_MEMBER".into()),
    }
    let local;
    let journal = match supplied {
        Some(j) => j,
        None => {
            local = prepare_journal(i)?.0;
            &local
        }
    };
    let gid = path.last().ok_or("WIRE_MEMBER")?["grant_id"]
        .as_str()
        .ok_or("WIRE_MEMBER")?;
    let iid = id(p);
    match journal.cached(&iid) {
        Ok(Some(_)) => return Ok(Admission::Cached),
        Err("UNCERTAIN") => return Ok(Admission::Uncertain),
        Err(code) => return Err(code.into()),
        Ok(None) => {}
    }
    if journal.seen_nonce(gid, p["nonce"].as_str().ok_or("WIRE_MEMBER")?) {
        return Err("INVOKE_REPLAY".into());
    }
    let height = c["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
    for key in path {
        let subject = json!({"subject_kind":"grant","subject_id":key["grant_id"]});
        if journal.is_closed(&subject) {
            return Err(
                if journal.closure_cause(&subject) == Some("SINGLE_USE_CONSUMED") {
                    "INVOKE_REPLAY"
                } else {
                    "GRANT_CLOSED"
                }
                .into(),
            );
        }
    }
    if let Some(ordinal) = l["parent"].get("ordinal") {
        if journal.is_closed(
            &json!({"subject_kind":"row","grant_id":path[0]["grant_id"],"ordinal":ordinal}),
        ) {
            return Err("GRANT_ROW_STOPPED".into());
        }
    }
    let who = &rp["issuer"];
    let now_h = c["blocks"][rp["recent_block"].as_str().unwrap_or("")]
        .as_u64()
        .unwrap_or(height);
    if let Some(n) = who["name"].as_str() {
        if let Some(code) = journal.role_closure(
            n,
            &who["registration"],
            "grant",
            &id(&who["role_policy"]),
            height,
            now_h,
        ) {
            return Err(code.into());
        }
    }
    for env in &gs {
        let g = &env["payload"];
        for (k, kind, code) in [
            ("contract_id", "contract", "SEAL_SPENT"),
            ("framework_id", "contract", "SEAL_SPENT"),
            ("origin_id", "origin", "SUBJECT_ENDED"),
        ] {
            if let Some(x) = g.get(k) {
                if journal.is_closed(&json!({"subject_kind":kind,"subject_id":x})) {
                    return Err(code.into());
                }
            }
        }
        let seal = &g["revocation"]["seal"];
        if g["revocation"]["kind"]!="single_use" && journal.is_closed(&json!({"subject_kind":"seal","outpoint":{"txid":seal["txid"],"vout":seal["vout"]}})){
            return Err("SEAL_SPENT".into());
        }
    }
    if root.get("guardian_approvals").is_some() {
        let mut cfg = i.clone();
        cfg["origin_bundle"] = b["origin_bundle"].clone();
        let status = crate::origin::verify(&cfg, m)?;
        if status.binding["name"] != rp["issuer"]["name"]
            || status.binding["registration"] != rp["issuer"]["registration"]
            || status.binding["owner_policy"] != rp["issuer"]["owner_policy"]
            || status.oid != rp["guardian_context"]["origin_id"]
        {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        ledger::ward_approvals(
            &cfg,
            root,
            &status,
            action
                .and_then(|a| a["guardian_event_class"].as_str())
                .ok_or("INVOKE_ACTION_DENIED")?,
            None,
            t,
            m,
        )?;
    } else {
        name::issuer(i, root, "grant", height, m)?;
    }
    if action.is_some_and(|a| a["requires_contract"] == true) && l["contract_id"].is_null() {
        return Err("GRANT_CONTRACT_REQUIRED".into());
    }
    if l.get("contract_id").is_some() || rp.get("contract_id").is_some() {
        contracts::bind(i, rp, l, &path[0], journal, m)?;
    }
    if gs.len() > 2 {
        return Err("GRANT_NOT_DELEGABLE".into());
    }
    if rp.get("delegate").is_some() {
        ledger::delegation_budget(rp)?;
        ledger::delegation_ranges(rp)?;
    }
    let row = if gs.len() == 2 {
        Some(ledger::delegated_row(i, root, leaf, &path[1], m)?)
    } else {
        None
    };
    ledger::grant_anchor(i, root, &rp["issuer"], &path[0], None)?;
    if let Some((txid, vout, _)) = row {
        ledger::grant_anchor(i, leaf, &rp["issuer"], &path[1], Some((&txid, vout)))?;
    }
    let pin = &rp["issuer"];
    let n = pin["name"].as_str().ok_or("NAME_NOT_FOUND")?;
    let Some(a) = action else {
        return Err("INVOKE_ACTION_DENIED".into());
    };
    let target = p["target"].as_str().ok_or("GRANT_TARGET_UNAUTHORIZED")?;
    let owner_prefix = format!("mailbox:{n}:");
    let label = target.strip_prefix(&owner_prefix);
    if let Some(e) = l.get("executor") {
        if e != &p["executor"] {
            return Err("GRANT_EXECUTOR_MISMATCH".into());
        }
    } else {
        let er = &l["executor_ref"];
        let caps = l["capabilities"].as_array().ok_or("WIRE_MEMBER")?;
        if l.get("delegate").is_some()
            || l["revocation"]["kind"] == "single_use"
            || caps.iter().any(|cap| {
                cap.get("quotas").is_some()
                    || !ACTIONS["actions"].as_array().unwrap().iter().any(|x| {
                        x["action"] == cap["action"]
                            && x["external_mutation"] == false
                            && x["allows_executor_ref"] == true
                    })
            })
        {
            return Err("GRANT_EXECUTOR_REF_FORBIDDEN".into());
        }
        if er["provider_of"] != n {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        if er["label"].as_str() != label || er["service_type"] != a["service_type"] {
            return Err("SERVICE_PROVIDER_UNBOUND".into());
        }
    }
    if cfg["actions"]
        .as_array()
        .is_some_and(|v| !v.contains(&p["action"]))
    {
        return Err("INVOKE_ACTION_DENIED".into());
    }
    if a["mechanical"] == true && l.get("terms_text").is_some() {
        return Err("GRANT_TEXT_FORBIDDEN".into());
    }
    let caps = l["capabilities"].as_array().ok_or("WIRE_MEMBER")?;
    if !caps.iter().any(|v| v["action"] == p["action"]) {
        return Err("INVOKE_ACTION_DENIED".into());
    }
    let cap = caps
        .iter()
        .find(|v| v["action"] == p["action"] && v["target"] == p["target"])
        .ok_or("GRANT_TARGET_UNAUTHORIZED")?;
    if a["service_type"] == "agent" {
        trace::agent_action(i, leaf, cap)?;
    } else if a["service_type"] == "mail" {
        let label = label.ok_or("GRANT_TARGET_UNAUTHORIZED")?;
        if let Some(map) = cfg.get("mailbox_bindings") {
            let host = &map[target];
            if host.get("origin_id").is_some() {
                return Err("incomplete: origin-bound mailbox".into());
            }
            if host["name"] != n || host["registration"] != pin["registration"] {
                return Err("GRANT_TARGET_UNAUTHORIZED".into());
            }
        } else if cfg["pin"]["name"] != n
            || cfg["pin"]["registration"] != pin["registration"]
            || cfg["pin"]["owner_policy"] != pin["owner_policy"]
        {
            return Err("GRANT_TARGET_UNAUTHORIZED".into());
        }
        let (owner_doc, owner_head, _) = trace::manifest_body(c, pin, &b["manifests"])?;
        let service = owner_doc["providers"]
            .as_array()
            .and_then(|v| {
                v.iter()
                    .find(|x| x["service_type"] == "mail" && x["label"] == label)
            })
            .ok_or("SERVICE_PROVIDER_UNBOUND")?;
        if service["provider"] != cfg["pin"] {
            return Err("SERVICE_PROVIDER_UNBOUND".into());
        }
        let (host, host_head, host_update) =
            trace::manifest_body(c, &service["provider"], &b["manifests"])?;
        if host_update["historical_origin"].is_string() {
            return Err("incomplete: origin-certified mail executor".into());
        }
        if host["service"]["receipt_key"] != cfg["key"] || host["service"]["service_type"] != "mail"
        {
            return Err("GRANT_EXECUTOR_MISMATCH".into());
        }
        if !host["service"]["actions"]
            .as_array()
            .is_some_and(|v| v.contains(&p["action"]))
        {
            return Err("INVOKE_ACTION_DENIED".into());
        }
        heads.push(owner_head);
        heads.push(host_head);
        for (k, pred) in cap["where"].as_object().into_iter().flatten() {
            if !a["allowed_where_predicates"][k]
                .as_array()
                .is_some_and(|v| {
                    pred.as_object()
                        .is_some_and(|o| o.len() == 1 && o.keys().all(|op| v.contains(&json!(op))))
                })
            {
                return Err("INVOKE_CONSTRAINT_FAILED".into());
            }
            let observed = p["action"] == "mail/read"
                && matches!(k.as_str(), "folder" | "sender_domain" | "max_bytes");
            if (!observed || k == "folder")
                && !constraints::predicates::matches(pred, &p["arguments"][k])
            {
                return Err("INVOKE_CONSTRAINT_FAILED".into());
            }
            if observed
                && !constraints::predicates::matches(
                    pred,
                    &i["actual_message_meta"][if k == "max_bytes" { "size_bytes" } else { k }],
                )
            {
                return Err("INVOKE_CONSTRAINT_FAILED".into());
            }
        }
        if p["action"] != "mail/read" {
            return Err("incomplete: remaining mail action checks".into());
        }
    } else {
        return Err("INVOKE_ACTION_DENIED".into());
    }
    let mut recheck = opts;
    recheck["rebracket"] = json!(c["rebracket_tip"].is_object());
    ledger::observe(&recheck)?;
    let now = c["rebracket_tip"]["now"].as_u64().unwrap_or(t);
    if now >= p["exp"].as_u64().ok_or("WIRE_MEMBER")? {
        return Err("INVOKE_TIME_INVALID".into());
    }
    if l["not_after_unix"].as_u64().is_some_and(|v| now >= v) {
        return Err("GRANT_WINDOW_CLOSED".into());
    }
    Ok(Admission::Reserve(cap.clone(), heads))
}
fn historical(i: &Value, m: &[&str]) -> Result<(), String> {
    observation(i)?;
    let n = i["name"].as_str().ok_or("NAME_NOT_FOUND")?;
    let ch = &i["chain"];
    name::resolve(
        ch,
        n,
        &i["new_registration"],
        &i["new_owner_policy"],
        None,
        true,
    )?;
    match name::resolve(
        ch,
        n,
        &i["old_registration"],
        &i["old_owner_policy"],
        None,
        true,
    ) {
        Err(e) if e == "NAME_OWNER_MISMATCH" => (),
        _ => return Err("incomplete: historical live name isolation failed".into()),
    }
    let mut old = i.clone();
    old["credential"] = i["old_credential"].clone();
    old["anchor_txid"] = i["old_anchor_txid"].clone();
    credential(&old, m)?;
    old["credential"] = i["post_expiry_credential"].clone();
    old["anchor_txid"] = i["post_expiry_anchor_txid"].clone();
    match credential(&old, m) {
        Err(e) if e == "NAME_EXPIRED" => Ok(()),
        _ => Err("incomplete: expired historical registration accepted or wrong refusal".into()),
    }
}
pub fn run(r: &str, i: &Value, m: &[&str]) -> Option<Decision> {
    let result = match r {
        "init_verifier" => {
            let mut seen = HashSet::new();
            if i.get("binding_profile").is_some_and(|v| {
                [
                    "name_expiry_blocks",
                    "voluntary_rebind_max_delay_blocks",
                    "recency_window_blocks",
                ]
                .iter()
                .any(|k| v[k].as_u64().is_none_or(|n| n == 0))
            }) {
                return Some(Decision::refuse("ORIGIN_UNVERIFIED"));
            }
            if i.get("trusted_origin_issuer_pins").is_none()
                || i["trusted_origin_issuer_pins"].as_array().is_some_and(|a| {
                    a.iter().all(|p| {
                        constraints::validate_schema("schemas/common.schema.json#/$defs/NamePin", p)
                            == Ok(true)
                            && ledger::compile(&p["owner_policy"]).is_ok()
                            && seen.insert(id(p))
                    })
                })
            {
                Ok(())
            } else {
                Err("ORIGIN_UNVERIFIED".into())
            }
        }
        "historical_rereg" => historical(i, m),
        "name_resolve" => name::run_name(i, m),
        "issuer_role" => (|| {
            observation(i)?;
            let env = &i["envelope"];
            wire::validate(env, m)?;
            pins(i, env)?;
            name::issuer(
                i,
                env,
                i["role"].as_str().ok_or("WIRE_MEMBER")?,
                i["anchor_height"].as_u64().ok_or("CHAIN_FRAME_INVALID")?,
                m,
            )
        })(),
        "invocation" => return Some(invocation(i, m)),
        "assent" => assent(i, m),
        "contract_assents" => (|| {
            let mut seen = HashSet::new();
            let a = i["assents"].as_array().ok_or("CONTRACT_ASSENT_INVALID")?;
            for x in a {
                let mut sub = i.clone();
                sub["assent"] = x.clone();
                assent(&sub, m)?;
                if !seen.insert(x["payload"]["party_id"].as_str().ok_or("WIRE_MEMBER")?) {
                    return Err("CONTRACT_ASSENT_INVALID".into());
                }
            }
            if Some(seen.len()) != i["contract"]["parties"].as_array().map(Vec::len) {
                return Err("CONTRACT_ASSENT_INVALID".into());
            }
            contracts::unique_parties(&i["contract"])
        })(),
        "credential" => credential(i, m),
        _ => return None,
    };
    Some(name::decision(result))
}
