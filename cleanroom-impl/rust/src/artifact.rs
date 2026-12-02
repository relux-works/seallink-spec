//! SealLink Core notarization and release records, and the optional artifact ticket gatekeeper.
mod gate;
use crate::{constraints, ledger, name, state, trace, wire, Decision};
use serde_json::{json, Value};
type R<T> = Result<T, String>;
const PROOF: &str = "TICKET_PROOF_INVALID";
const DENY: &str = "ARTIFACT_POLICY_DENIED";
const FRAME: &str = "CHAIN_FRAME_INVALID";
fn check(ok: bool, code: &str) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err(code.into())
    }
}
fn addr(v: &Value) -> String {
    wire::hex(&wire::sha(&wire::jcs(v)))
}
fn id(v: &Value) -> String {
    addr(v.get("payload").unwrap_or(v))
}
fn target(identity: &Value) -> String {
    wire::hex(&wire::h_tag(
        "seallink-artifact-id/1",
        &wire::jcs(&json!({"digest":identity["digest"],"scheme":identity["scheme"]})),
    ))
}
fn actor(a: &Value, b: &Value) -> bool {
    a["name"].is_string()
        && a["name"] == b["name"]
        && a["registration"].is_object()
        && a["registration"] == b["registration"]
}
fn pin(a: &Value, b: &Value) -> bool {
    actor(a, b) && a["owner_policy"] == b["owner_policy"]
}
fn chain(c: &Value, p: &Value) -> R<()> {
    check(
        c["network"] == p["network"] && c["genesis"] == p["genesis"],
        "CHAIN_MISMATCH",
    )
}
fn child(i: &Value) -> Value {
    let mut o = json!({});
    for k in [
        "chain",
        "journal",
        "pinned_network",
        "pinned_genesis",
        "operator_min_depth",
        "required_depth",
        "origin_bundle",
        "origin_bundles_by_oid",
        "trusted_origin_issuer_pins",
        "risk_class",
        "require_observation_bracket",
    ] {
        if let Some(v) = i.get(k) {
            o[k] = v.clone();
        }
    }
    o
}
fn issuer(i: &Value, env: &Value, role: &str, pin: &Value, h: u64, mods: &[&str]) -> R<()> {
    let mut context = child(i);
    context["issuer_pin"] = pin.clone();
    name::issuer(&context, env, role, h, mods)?;
    if env["payload"]["lifecycle"] == "revocable" {
        let live = name::resolve(
            &i["chain"],
            pin["name"].as_str().ok_or("NAME_NOT_FOUND")?,
            &pin["registration"],
            &pin["owner_policy"],
            None,
            true,
        )?;
        let policy = &env["signatures"]["policy"];
        let bound = &live["value"]["link"][role];
        check(
            bound
                .as_str()
                .is_some_and(|k| *policy == json!({"m":1,"pks":[k]}))
                || bound["p"] == addr(policy),
            "WIRE_SIGNATURE",
        )?;
    }
    if i.get("origin_bundle").is_some() {
        if env["payload"]["lifecycle"] != "revocable" {
            context["at_height"] = json!(h);
            context["historical_existence_only"] = true.into();
        }
        let s = crate::origin::verify(&context, mods)?;
        check(
            s.binding["name"] == pin["name"]
                && s.binding["registration"] == pin["registration"]
                && s.binding["owner_policy"] == pin["owner_policy"],
            "ORIGIN_BINDING_INVALID",
        )?;
    }
    Ok(())
}
fn anchored(i: &Value, env: &Value, action: &str) -> R<u64> {
    let c = &i["chain"];
    let t = c["txs"]
        .get(i["anchor_txid"].as_str().ok_or("CRED_ANCHOR_MISSING")?)
        .ok_or("CRED_ANCHOR_MISSING")?;
    let h = t["confirmed_height"]
        .as_u64()
        .ok_or("CRED_ANCHOR_MISSING")?;
    let depth = c["tip_height"]
        .as_u64()
        .and_then(|v| v.checked_sub(h))
        .ok_or("CRED_ANCHOR_MISSING")?
        + 1;
    let (_, f) = ledger::anchor_frame(t).map_err(|_| "CRED_ANCHOR_MISSING")?;
    check(
        f["action"] == action && f["commitment"] == addr(env),
        "CRED_ANCHOR_MISSING",
    )?;
    check(
        depth
            >= i["required_depth"]
                .as_u64()
                .unwrap_or(1)
                .max(i["operator_min_depth"].as_u64().unwrap_or(1)),
        "CHAIN_DEPTH_INSUFFICIENT",
    )?;
    ledger::witness(c, t)?;
    ledger::funding(c, t, h, &[])?;
    Ok(h)
}
fn revocable(i: &Value, env: &Value, mods: &[&str]) -> R<()> {
    let p = &env["payload"];
    let s = &p["notary_seal"];
    let c = &i["chain"];
    let mut arg = child(i);
    arg["seal"] = s.clone();
    match ledger::evaluate_seal(&arg, false) {
        Ok(()) => return Ok(()),
        Err("SEAL_SPENT") => (),
        Err(e) => return Err(e.into()),
    }
    let spend = c["txs"]
        .as_object()
        .into_iter()
        .flat_map(|txs| txs.values())
        .find(|t| {
            t["inputs"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|x| x["prev_txid"] == s["txid"] && x["prev_vout"] == s["vout"])
            })
        })
        .ok_or("SEAL_SPENT")?;
    let Ok((_, f)) = ledger::anchor_frame(spend) else {
        return Err("SEAL_SPENT".into());
    };
    if f["action"] != "0x05" {
        return Err("SEAL_SPENT".into());
    }
    ledger::witness(c, spend)?;
    if let Some(h) = spend["confirmed_height"].as_u64() {
        ledger::funding(c, spend, h, &[])?;
    }
    if let Some(doc) = i.get("withdrawal_doc") {
        wire::validate(doc, mods).map_err(|_| FRAME)?;
        let p = doc.get("payload").unwrap_or(doc);
        let ty = p["type"].as_str().ok_or(FRAME)?;
        check(
            ty == "seallink-credential-withdrawal/1"
                && f["commitment"] == wire::hex(&wire::h_tag(ty, &wire::jcs(p))),
            FRAME,
        )?;
    }
    Err("CRED_REVOKED_FOR_CAUSE".into())
}
struct ProofState {
    journal: trace::Journal,
    witness: trace::Witness,
}
impl ProofState {
    fn from_input(i: &Value) -> R<Self> {
        let empty = json!({"journal_id":"00".repeat(32)});
        let (journal, witness) = trace::Journal::from_seed(
            i.get("journal").unwrap_or(&empty),
            i["chain"]["network"].as_str().ok_or("CHAIN_MISMATCH")?,
            i["chain"]["genesis"].as_str().ok_or("CHAIN_MISMATCH")?,
        )?;
        Ok(Self { journal, witness })
    }
}
fn verify(i: &Value, env: &Value, role: &str, mods: &[&str]) -> R<()> {
    let mut session = None;
    verify_session(i, env, role, mods, &mut session)
}
fn verify_session(
    i: &Value,
    env: &Value,
    role: &str,
    mods: &[&str],
    state: &mut Option<ProofState>,
) -> R<()> {
    let p = &env["payload"];
    let c = &i["chain"];
    let release = role == "release";
    check(
        p["type"]
            == if release {
                "seallink-release/1"
            } else {
                "seallink-notary/1"
            },
        "WIRE_TYPE",
    )?;
    wire::validate(env, mods)?;
    chain(c, p)?;
    ledger::observe(i)?;
    if state.is_none() {
        *state = Some(ProofState::from_input(i)?);
    }
    let state = state.as_mut().unwrap();
    let identity = if release {
        p.get("artifact_identity")
    } else if p["act_kind"] == "artifact-notarization" {
        p["details"].get("artifact_identity")
    } else {
        None
    };
    if let Some(identity) = identity {
        check(p["target_sha256"] == target(identity), "WIRE_MEMBER")?;
    }
    let actor = if release { &p["issuer"] } else { &p["notary"] };
    let h = if p["lifecycle"] == "log_tracked" {
        if i["journal"]["closures"]
            .get(format!("log:{}", p["log_id"].as_str().ok_or(FRAME)?))
            .is_some()
        {
            return Err("LOG_COMPROMISED".into());
        }
        if state
            .journal
            .is_closed(&json!({"subject_kind":"log","role":role,"log_id":p["log_id"]}))
        {
            return Err("LOG_COMPROMISED".into());
        }
        state::tracked_with_journal(i, env, role, mods, &mut state.journal, &mut state.witness)?
    } else {
        anchored(i, env, if release { "0x09" } else { "0x04" })?
    };
    issuer(i, env, role, actor, h, mods)?;
    if release {
        return Ok(());
    }
    let subject = json!({"subject_kind":"credential","subject_id":id(env)});
    if state.journal.is_closed(&subject) {
        return Err("CRED_REVOKED_FOR_CAUSE".into());
    }
    if p["lifecycle"] == "revocable" {
        if let Err(e) = revocable(i, env, mods) {
            if e == "CRED_REVOKED_FOR_CAUSE" && !state.journal.is_closed(&subject) {
                let body = json!({"subject":subject,"cause":e,"observed_at":c["now"],"observed_height":c["tip_height"]});
                state.journal.append(&mut state.witness, "closure", body)?;
            }
            return Err(e);
        }
    }
    if let Some(expected) = i.get("expected_child_binding") {
        check(
            p["act_kind"] == "child-within-parent"
                && ["parent_grant_id", "child_grant_id", "ordinal"]
                    .iter()
                    .all(|k| p["details"][*k] == expected[*k]),
            "NOTARY_REQUIRED",
        )?;
    }
    if let Some(expected) = i.get("expected_notary_name") {
        check(expected == &actor["name"], "NOTARY_REQUIRED")?;
    }
    if let Some(list) = i.get("allowed_notaries") {
        check(
            list.as_array()
                .is_some_and(|a| a.iter().any(|n| pin(n, actor))),
            "NOTARY_REQUIRED",
        )?;
    }
    if p["act_kind"] == "contract-ruling" {
        if let Some(contract) = i.get("contract_obj") {
            let cp = contract.get("payload").unwrap_or(contract);
            chain(c, cp)?;
            wire::validate(contract, mods)?;
            check(
                id(contract) == p["details"]["contract_id"],
                "CONTRACT_ID_MISMATCH",
            )?;
            let count = cp["clause_commitments"]
                .as_array()
                .ok_or("CONTRACT_TERMS_MISMATCH")?
                .len() as u64;
            check(
                p["details"]["disclosed_clause_indices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .all(|n| n.as_u64().is_some_and(|n| n < count)),
                "CONTRACT_TERMS_MISMATCH",
            )?;
        }
    }
    Ok(())
}
pub fn run(runner: &str, i: &Value, mods: &[&str]) -> Option<Decision> {
    let result = match runner {
        "release" => verify(i, &i["release"], "release", mods),
        "notary_act" => verify(
            i,
            i.get("notary").unwrap_or(&i["notary_act"]),
            "notary",
            mods,
        ),
        "artifact_ticket" => gate::ticket(i, mods),
        _ => return None,
    };
    Some(name::decision(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    #[test]
    fn artifact_anchor_requires_earlier_funding_and_a_zero_value_output() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/security-conformance.json");
        let cases: Value =
            serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(path).unwrap()))
                .unwrap();
        let sample = cases["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "d11-release-eternal-0x09-admit")
            .unwrap();
        let mut i = sample["inputs"].clone();
        let env = i["release"].clone();
        let fail = |args: &Value| anchored(args, &env, "0x09");
        assert_eq!(fail(&i), Err("CHAIN_TX_CONSTRUCTION".into()));
        let anchor = i["anchor_txid"].as_str().unwrap().to_owned();
        let fund = i["chain"]["txs"][&anchor]["inputs"][0]["prev_txid"]
            .as_str()
            .unwrap()
            .to_owned();
        let h = i["chain"]["txs"][&anchor]["confirmed_height"]
            .as_u64()
            .unwrap();
        let earlier = "a3".repeat(32);
        i["chain"]["blocks"][earlier.as_str()] = json!(h - 1);
        i["chain"]["txs"][&fund]["confirmed_height"] = json!(h - 1);
        i["chain"]["txs"][&fund]["block_hash"] = json!(earlier);
        assert_eq!(fail(&i), Ok(h));
        i["chain"]["txs"][&anchor]["outputs"]["0"]["value_sat"] = json!(1);
        assert_eq!(fail(&i), Err("CRED_ANCHOR_MISSING".into()));
    }
}
