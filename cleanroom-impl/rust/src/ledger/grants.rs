use super::*;
use crate::wire::jcs;
use std::sync::OnceLock;

const RECENCY: &str = "CHAIN_RECENCY_INVALID";
const WINDOW: &str = "GRANT_WINDOW_CLOSED";
fn needs_seal(i: &Value) -> bool {
    let name = &i["invocation"]["payload"]["action"];
    static REG: OnceLock<Value> = OnceLock::new();
    let reg = REG.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../registry/actions.json"))
            .expect("action registry")
    });
    let action = reg["actions"]
        .as_array()
        .and_then(|a| a.iter().find(|v| &v["action"] == name));
    action.is_none_or(|profile| profile["require_seal"] != false)
}
/// Verify Steps 10a–c for an already authenticated envelope and independently selected delegation row.
pub fn grant_anchor(
    i: &Value,
    env: &Value,
    root_issuer: &Value,
    path: &Value,
    row_coin: Option<(&str, u64)>,
) -> Result<(), String> {
    let c = &i["chain"];
    let g = &env["payload"];
    let t_now = c["now"].as_u64().ok_or(CLOCK)?;
    let tip = c["tip_height"].as_u64().ok_or(VOID)?;
    let recent = c["blocks"]
        .get(g["recent_block"].as_str().ok_or(RECENCY)?)
        .and_then(Value::as_u64)
        .ok_or(RECENCY)?;
    let start = g["not_before_height"].as_u64().ok_or(WINDOW)?;
    let end = g["not_after_height"].as_u64().ok_or(WINDOW)?;
    if recent > start
        || !(start..end).contains(&tip)
        || g.get("not_after_unix")
            .is_some_and(|v| v.as_u64().is_none_or(|t| t_now >= t))
    {
        return Err(WINDOW.into());
    }
    let rev = &g["revocation"];
    if rev["mode"] == "window_only" {
        let opted = i["executor_cfg"]
            .get("allow_window_only")
            .or_else(|| i.get("allow_window_only"))
            .and_then(Value::as_bool)
            == Some(true);
        if !opted
            || needs_seal(i)
            || g.get("parent").is_some()
            || g.get("delegate").is_some()
            || end - start > 12
        {
            return Err("GRANT_SEAL_REQUIRED".into());
        }
        return Ok(());
    }
    if rev["mode"] != "seal" {
        return Err("WIRE_MEMBER".into());
    }
    let anchor_id = path["issuance_txid"].as_str().ok_or(FRAME)?;
    let a = c["txs"].get(anchor_id).ok_or(FRAME)?;
    let ah = chain::height(c, a).map_err(|_| "CHAIN_DEPTH_INSUFFICIENT")?;
    let line = c["names"]
        .get(root_issuer["name"].as_str().ok_or("NAME_NOT_FOUND")?)
        .ok_or("NAME_NOT_FOUND")?;
    if line["registration"] != root_issuer["registration"] {
        return Err("NAME_OWNER_MISMATCH".into());
    }
    let last = line["updates"]
        .as_array()
        .ok_or("NAME_HISTORY_UNAVAILABLE")?
        .iter()
        .filter_map(|u| u["confirmed_height"].as_u64().filter(|n| *n <= ah))
        .max()
        .ok_or("NAME_NOT_FOUND")?;
    let expiry = match c["network"].as_str() {
        Some("main") => 36_000,
        Some("regtest") => 30,
        _ => return Err("CHAIN_MISMATCH".into()),
    };
    if end > last.saturating_add(expiry) {
        return Err(WINDOW.into());
    }
    let id = hex(&Sha256::digest(jcs(g)));
    if path["grant_id"] != id {
        return Err("WIRE_MEMBER".into());
    }
    let mut prep = json!({"type":"seallink-issuance/1","genesis":g["genesis"],"grant_id":id,"grant_content_addr":hex(&Sha256::digest(jcs(env)))});
    if let Some(contract) = g.get("contract_id") {
        prep["contract_id"] = contract.clone()
    }
    let digest = tag("seallink-issuance/1", &jcs(&prep));
    let (_, frame) = anchor_frame(a)?;
    match frame["action"].as_str() {
        Some("0x01")
            if frame["commitment"] == hex(&digest) && path.get("batch_proof").is_none() => {}
        Some("0x02") if g.get("parent").is_none() => {
            let p = &path["batch_proof"];
            if p["leaf_digest"] != hex(&digest) {
                return Err(FRAME.into());
            }
            direct::proof(p, &bytes(&frame["commitment"], FRAME)?)?
        }
        _ => return Err(FRAME.into()),
    }
    if ah <= recent || ah - recent > 432 {
        return Err(RECENCY.into());
    }
    if rev["construction"] != "W" {
        return Err(CONSTRUCTION.into());
    }
    let seal = &rev["seal"];
    let st = seal["txid"].as_str().ok_or(CONSTRUCTION)?;
    let sv = seal["vout"]
        .as_u64()
        .filter(|x| *x < u32::MAX as u64)
        .ok_or(CONSTRUCTION)?;
    let t = c["txs"].get(st).ok_or("SEAL_UNAVAILABLE")?;
    if chain::height(c, t).map_err(|_| "SEAL_UNAVAILABLE")? > ah {
        return Err(CONSTRUCTION.into());
    }
    let link = (st, sv + 1);
    let spk = bytes(
        &t["outputs"][(sv + 1).to_string()]["script_pubkey_hex"],
        CONSTRUCTION,
    )?;
    if !script::native_v0(&spk) {
        return Err(CONSTRUCTION.into());
    }
    let mut required = vec![link];
    if g.get("parent").is_some() {
        required.push(row_coin.ok_or("GRANT_ROW_INVALID")?)
    }
    let ins = a["inputs"].as_array().ok_or(CONSTRUCTION)?;
    let spends = |(id, vout): (&str, u64)| {
        ins.iter()
            .any(|x| x["prev_txid"] == id && x["prev_vout"] == vout)
    };
    if !required.iter().copied().all(spends) || spends((st, sv)) {
        return Err(CONSTRUCTION.into());
    }
    witness(c, t)?;
    witness(c, a)?;
    funding(c, t, ah, &[])?;
    funding(c, a, ah, &required)?;
    let depth = g["min_depth"]
        .as_u64()
        .unwrap_or(1)
        .max(i["operator_min_depth"].as_u64().unwrap_or(1))
        .max(
            i["executor_cfg"]["operator_min_depth"]
                .as_u64()
                .unwrap_or(1),
        );
    if tip - ah + 1 < depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT".into());
    }
    let use_txid = i.get("use_txid").unwrap_or(&i["bundle"]["use_txid"]);
    chain::live_seal(
        c,
        seal,
        depth,
        rev["kind"] == "single_use",
        Some(ah),
        &json!(hex(&Sha256::digest(jcs(&i["invocation"])))),
        use_txid,
    )?;
    Ok(())
}
