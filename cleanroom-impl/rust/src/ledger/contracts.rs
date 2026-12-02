use super::*;
use crate::{name, origin, wire};
use std::collections::HashSet;

const TERMS: &str = "CONTRACT_TERMS_MISMATCH";
const SIG: &str = "WIRE_SIGNATURE";
type ResultStr<T> = Result<T, String>;
fn object_id(v: &Value) -> String {
    hex(&Sha256::digest(wire::jcs(v)))
}
fn net(v: &Value, c: &Value) -> ResultStr<()> {
    if v["network"] != c["network"] || v["genesis"] != c["genesis"] {
        return Err("CHAIN_MISMATCH".into());
    }
    Ok(())
}
fn wire_type(env: &Value, expected: &str, modules: &[&str]) -> ResultStr<()> {
    let p = env.get("payload").unwrap_or(env);
    if p["type"] != expected {
        return Err("WIRE_TYPE".into());
    }
    wire::validate(env, modules)
}
fn typed_digest(p: &Value) -> ResultStr<String> {
    Ok(hex(&tag(
        p["type"].as_str().ok_or("WIRE_TYPE")?,
        &wire::jcs(p),
    )))
}
fn signed_contract_input<'a>(
    i: &'a Value,
    k: &str,
    ty: &str,
    mods: &[&str],
) -> ResultStr<(&'a Value, &'a Value, &'a Value)> {
    let env = &i[k];
    let con = &i["contract"];
    let p = &env["payload"];
    wire_type(con, "seallink-contract/1", mods)?;
    wire_type(env, ty, mods)?;
    observe(i)?;
    net(con, &i["chain"])?;
    net(p, &i["chain"])?;
    if p["contract_id"] != object_id(con) {
        return Err("CONTRACT_ID_MISMATCH".into());
    }
    Ok((env, p, con))
}
fn bound_frame(t: &Value, p: &Value, a: &str) -> ResultStr<()> {
    let (_, f) = anchor_frame(t)?;
    if f["action"] != a || f["commitment"] != typed_digest(p)? {
        return Err(FRAME.into());
    }
    Ok(())
}
fn verdict(i: &Value, mods: &[&str]) -> ResultStr<()> {
    let (env, p, con) = signed_contract_input(i, "verdict", "seallink-verdict/1", mods)?;
    let moderator = &con["moderation"];
    let expected = json!({"m":1,"pks":[moderator["moderator_key"]]});
    let context = |v: &Value| -> ResultStr<()> {
        let pp = &v["payload"];
        net(pp, &i["chain"])?;
        if pp["rules_sha256"] != moderator["rules_sha256"]
            || !moderator["moderator_key"].is_string()
        {
            return Err(TERMS.into());
        }
        if v["signatures"]["policy"] != expected {
            return Err(SIG.into());
        }
        Ok(())
    };
    context(env)?;
    let ord = p["ordinal"].as_u64().ok_or(TERMS)?;
    if ord > 1 {
        let prev = i.get("prev_verdict").ok_or(TERMS)?;
        wire_type(prev, "seallink-verdict/1", mods)?;
        context(prev)?;
        let q = &prev["payload"];
        if q["contract_id"] != p["contract_id"]
            || q["ordinal"].as_u64() != Some(ord - 1)
            || p["prev_verdict_id"] != object_id(q)
        {
            return Err(TERMS.into());
        }
    } else if ord != 1 || p.get("prev_verdict_id").is_some() {
        return Err(TERMS.into());
    }
    if let Some(id) = i.get("anchor_txid") {
        let t = i["chain"]["txs"]
            .get(id.as_str().ok_or(FRAME)?)
            .ok_or(FRAME)?;
        let height = chain::height(&i["chain"], t).map_err(|_| FRAME)?;
        bound_frame(t, p, "0x03")?;
        witness(&i["chain"], t)?;
        funding(&i["chain"], t, height, &[])?;
    }
    Ok(())
}
fn check_name(i: &Value, pin: &Value, policy: &Value, mods: &[&str]) -> ResultStr<()> {
    let head = name::resolve(
        &i["chain"],
        pin["name"].as_str().ok_or("NAME_NOT_FOUND")?,
        &pin["registration"],
        &pin["owner_policy"],
        None,
        true,
    )?;
    if let Some(oid) = head["historical_origin"].as_str() {
        let mut args = i.clone();
        if let Some(bundle) = i["origin_bundles_by_oid"].get(oid) {
            args["origin_bundle"] = bundle.clone()
        }
        let status = origin::verify(&args, mods)?;
        if status.oid != oid || !pin_matches(pin, &status.binding) {
            return Err("ORIGIN_BINDING_INVALID".into());
        }
        if status.ward {
            return Err("WARD_AUTONOMOUS_FORBIDDEN".into());
        }
    }
    name::check_break(
        &head,
        &i["chain"]["genesis"],
        "grant",
        policy,
        i["chain"]["tip_height"].as_u64().ok_or(VOID)?,
    )
}
pub(super) fn pin_matches(pin: &Value, binding: &Value) -> bool {
    pin["name"] == binding["name"]
        && pin["registration"] == binding["registration"]
        && compile(&pin["owner_policy"])
            .ok()
            .zip(compile(&binding["owner_policy"]).ok())
            .is_some_and(|(l, r)| l.0 == r.0)
}
fn termination_signer(
    i: &Value,
    env: &Value,
    con: &Value,
    branch: &str,
    mods: &[&str],
) -> ResultStr<()> {
    let parties = con["parties"].as_array().ok_or(SIG)?;
    let policy = &env["signatures"]["policy"];
    let guardian = env.get("guardian_approvals").is_some();
    if branch == "arbiter" {
        if guardian {
            return Err(SIG.into());
        }
        let fallback = json!({"m":1,"pks":[con["moderation"]["moderator_key"]]});
        let arb = con.get("arbiter_signing_policy").unwrap_or(&fallback);
        if arb != policy {
            return Err(SIG.into());
        }
        let keys: HashSet<_> = parties
            .iter()
            .flat_map(|p| {
                p["signing_policy"]["pks"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
            })
            .collect();
        if arb["pks"].as_array().is_none_or(|p| {
            p.iter()
                .any(|v| v.as_str().is_none_or(|k| keys.contains(k)))
        }) {
            return Err(SIG.into());
        }
    } else if guardian {
        let gc = &env["payload"]["guardian_context"];
        let party = parties
            .iter()
            .find(|p| p["ward_origin_id"].is_string() && p["ward_origin_id"] == gc["origin_id"])
            .ok_or(SIG)?;
        let status = origin::verify(i, mods)?;
        if !status.ward {
            return Err("GUARDIAN_QUORUM_UNMET".into());
        }
        if status.oid != gc["origin_id"].as_str().ok_or(SIG)?
            || gc["ward_name"] != status.binding["name"]
            || !pin_matches(&party["name_pin"], &status.binding)
        {
            return Err("ORIGIN_BINDING_INVALID".into());
        }
        return super::ward_approvals(
            i,
            env,
            &status,
            "contract_assent",
            None,
            i["chain"]["now"].as_u64().ok_or(CLOCK)?,
            mods,
        );
    } else {
        let party = parties
            .iter()
            .find(|p| p["signing_policy"].is_object() && p["signing_policy"] == *policy)
            .ok_or(SIG)?;
        if let Some(pin) = party.get("name_pin") {
            check_name(i, pin, policy, mods)?
        }
    }
    Ok(())
}
fn matches_clause(args: &[Value], spec: &Value) -> bool {
    let n = if spec.is_string() {
        1
    } else {
        spec["m"].as_u64().unwrap_or(u64::MAX)
    };
    let dummy = usize::from(spec.is_object());
    n <= 15
        && args.len() == n as usize + dummy
        && (dummy == 0 || args[0] == "")
        && args[dummy..]
            .iter()
            .all(|v| bytes(v, CONSTRUCTION).is_ok_and(|raw| chain::der_all(&raw)))
}
fn branch_stack(input: &Value, pol: &Value, branch: &str) -> bool {
    let Some((_, args)) = input["witness"].as_array().and_then(|w| w.split_last()) else {
        return false;
    };
    let keys = &pol["keys"];
    match pol["template"].as_str() {
        Some("arbiter_or_both") => {
            let Some((selector, sigs)) = args.split_last() else {
                return false;
            };
            if branch == "arbiter" {
                selector == "" && matches_clause(sigs, &keys["arbiter"])
            } else {
                selector == "01" && matches_clause(sigs, &json!({"m":2}))
            }
        }
        Some("either_of_2") if keys["a"].is_object() || keys["b"].is_object() => {
            let Some((sel, sigs)) = args.split_last() else {
                return false;
            };
            match sel.as_str() {
                Some("01") => matches_clause(sigs, &keys["a"]),
                Some("") => matches_clause(sigs, &keys["b"]),
                _ => false,
            }
        }
        Some("both_of_2") if keys["a"].is_object() || keys["b"].is_object() => {
            let b = &keys["b"];
            let n = if b.is_string() {
                1
            } else {
                1 + b["m"].as_u64().unwrap_or(0) as usize
            };
            args.split_at_checked(n)
                .is_some_and(|(bs, as_)| matches_clause(bs, b) && matches_clause(as_, &keys["a"]))
        }
        Some("either_of_2") => matches_clause(args, &json!({"m":1})),
        Some("both_of_2") => matches_clause(args, &json!({"m":2})),
        None if pol["kind"] == "key" => matches_clause(args, &pol["pk"]),
        None => matches_clause(args, pol),
        _ => false,
    }
}
fn termination(i: &Value, mods: &[&str]) -> ResultStr<()> {
    let (env, p, con) = signed_contract_input(i, "termination", "seallink-termination/1", mods)?;
    let seal = &con["seal"];
    let policy = &seal["script_policy"];
    let branch = p["termination_branch"].as_str().ok_or(TERMS)?;
    if seal.is_null() && i.get("spend_txid").is_some() {
        return Err(FRAME.into());
    }
    let permitted = match (policy["kind"].as_str(), policy["template"].as_str()) {
        (Some("key" | "multisig"), _) => branch == "issuer_only",
        (Some("branch"), Some("either_of_2")) => branch == "either_party",
        (Some("branch"), Some("both_of_2")) => branch == "both_together",
        (Some("branch"), Some("arbiter_or_both")) => matches!(branch, "arbiter" | "both_together"),
        _ => false,
    };
    if !permitted {
        return Err(TERMS.into());
    }
    termination_signer(i, env, con, branch, mods)?;
    if let Some(id) = i.get("spend_txid") {
        let c = &i["chain"];
        let txs = &c["txs"];
        let t = txs.get(seal["txid"].as_str().ok_or(FRAME)?).ok_or(FRAME)?;
        let sp = txs.get(id.as_str().ok_or(FRAME)?).ok_or(FRAME)?;
        let th = chain::height(c, t).map_err(|_| FRAME)?;
        let sh = chain::height(c, sp).map_err(|_| FRAME)?;
        let vout = seal["vout"].as_u64().ok_or(FRAME)?;
        let o = &t["outputs"][vout.to_string()];
        if th > sh
            || o["spent_by_txid"] != *id
            || bytes(&o["script_pubkey_hex"], FRAME)? != compile(policy)?.0
        {
            return Err(FRAME.into());
        }
        bound_frame(sp, p, "0x08")?;
        let input = sp["inputs"]
            .as_array()
            .and_then(|xs| {
                xs.iter()
                    .find(|x| x["prev_txid"] == seal["txid"] && x["prev_vout"] == vout)
            })
            .ok_or(FRAME)?;
        witness(c, t)?;
        funding(c, t, sh, &[])?;
        witness(c, sp)?;
        funding(c, sp, sh, &[])?;
        if !branch_stack(input, policy, branch) {
            return Err(FRAME.into());
        }
    }
    Ok(())
}
pub(super) fn run(r: &str, i: &Value, m: &[&str]) -> Option<Decision> {
    let result = match r {
        "verdict" => verdict(i, m),
        "termination" => termination(i, m),
        _ => return None,
    };
    Some(match result {
        Ok(()) => Decision::admit(),
        Err(e) if e.starts_with("incomplete:") || e.starts_with("unimplemented") => {
            Decision::unsupported(e)
        }
        Err(e) => Decision::refuse(e),
    })
}
