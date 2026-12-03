//! Proof verification is side-effect free until every obligation is satisfied.
use super::*;
use std::sync::LazyLock;
type H = [u8; 32];
fn pair(tag: &str, a: &H, b: &H) -> H {
    let mut v = [0; 64];
    v[..32].copy_from_slice(a);
    v[32..].copy_from_slice(b);
    crypto::tagged(tag, &v)
}
static EMPTY: LazyLock<Vec<H>> = LazyLock::new(|| {
    let mut a = vec![crypto::tagged("seallink-smt-empty/1", &[])];
    for n in 0..256 {
        let prev = a[n];
        a.push(pair("seallink-smt-node/1", &prev, &prev));
    }
    a
});
fn digest(v: &Value) -> Result<H, String> {
    hex::decode(v.as_str().ok_or(FRAME)?)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| FRAME.into())
}
pub(super) fn smt(proof: &Value, key: &str, root: &Value) -> Result<Option<H>, String> {
    let key_hash = crypto::sha(key.as_bytes());
    let bitmap = digest(&proof["bitmap_hex"])?;
    require(proof["key_str"] == key && proof["root"] == *root, FRAME)?;
    let siblings = proof["siblings"].as_array().ok_or(FRAME)?;
    let mut siblings = siblings.iter();
    let value = match proof["state"].as_str() {
        Some("included") => Some(digest(&proof["value"])?),
        Some("absent") if proof.get("value").is_none() => None,
        _ => return Err(FRAME.into()),
    };
    let mut cur = value
        .map(|v| pair("seallink-smt-leaf/1", &key_hash, &v))
        .unwrap_or(EMPTY[0]);
    for d in (0..256).rev() {
        let h = 255 - d;
        let flag = 1u8 << (7 - (d % 8));
        let sibling = if bitmap[d / 8] & flag != 0 {
            let x = digest(siblings.next().ok_or(FRAME)?)?;
            require(x != EMPTY[h], FRAME)?;
            x
        } else {
            EMPTY[h]
        };
        cur = if key_hash[d / 8] & flag == 0 {
            pair("seallink-smt-node/1", &cur, &sibling)
        } else {
            pair("seallink-smt-node/1", &sibling, &cur)
        };
    }
    require(siblings.next().is_none() && cur == digest(root)?, FRAME)?;
    Ok(value)
}
fn raw_payload(i: &Value, f: &Value) -> Outcome {
    let raw = hex::decode(f["cp_next_raw_hex"].as_str().ok_or(FRAME)?).map_err(|_| FRAME)?;
    let t = &f["cp_next_txid"];
    confirmed(i, t, "CRED_ANCHOR_MISSING")?;
    let chain = &i["chain"];
    let tx = &chain["txs"][t.as_str().ok_or(FRAME)?];
    let out = ledger::output(tx, 0).ok_or(FRAME)?;
    let frame = ledger::frame_from_tx(tx)?;
    require(
        out["value_sat"] == 0
            && ledger::decode_frame(
                &hex::decode(out["script_pubkey_hex"].as_str().ok_or(FRAME)?).map_err(|_| FRAME)?,
            )? == frame
            && frame["action"] == "0x14"
            && frame["commitment"] == hex::encode(crypto::sha(&raw)),
        FRAME,
    )?;
    let origin = &f["genesis_seal_outpoint"];
    let prior = f
        .get("cp_prev_txid")
        .map(|id| json!({"txid":id,"vout":1}))
        .unwrap_or_else(|| origin.clone());
    require(
        tx["inputs"].as_array().is_some_and(|xs| {
            xs.iter()
                .any(|x| x["prev_txid"] == prior["txid"] && x["prev_vout"] == prior["vout"])
        }),
        FRAME,
    )?;
    ledger::witness_profile(chain, tx)?;
    if f.get("cp_prev_txid").is_none() {
        let genesis = &chain["txs"][origin["txid"].as_str().ok_or(FRAME)?];
        ledger::witness_profile(chain, genesis)?;
    }
    match wire::verify(
        &raw,
        &json!({"expected_type":"seallink-log-checkpoint/1","enabled_modules":i["enabled_modules"]}),
    ) {
        Ok(_) => Err(FRAME.into()),
        Err(e) if e.starts_with("UNIMPLEMENTED") => Err(e),
        Err(_) => incomplete("authorized raw checkpoint issuer/log-seal break and closure"),
    }
}
fn close(i: &Value, f: &Value) -> Outcome {
    if !i["journal"].is_null() {
        let mut j = journal::Journal::from_seed(&i["journal"], i)?;
        let subject = json!({"subject_kind":"log","log_id":f["log_id"],"role":f["role"]});
        j.append("closure",&json!({"subject":subject,"cause":"LOG_COMPROMISED","observed_at":i["chain"]["now"],"observed_height":i["chain"]["tip_height"]}))?;
        if i["expect_zero_writes"] == true || i["expect_zero_closures"] == true {
            return Err("RUNNER_ASSERTION: log closure".into());
        }
    }
    if !i["post_fraud_ticket"].is_null() || !i["post_fraud_release"].is_null() {
        return incomplete("recheck release/ticket against newly persisted log closure");
    }
    Ok("ADMIT")
}
pub(super) fn verify(i: &Value) -> Outcome {
    let f = &i["fraud"];
    ingress(i, f, "seallink-log-fraud/1")?;
    chain(i, f)?;
    if !f["cp_next_raw_hex"].is_null() {
        return raw_payload(i, f);
    }
    let mode = f["fraud_mode"].as_str().ok_or(FRAME)?;
    if mode == "invalid_checkpoint_chain" {
        return incomplete("authenticated Mode 4 terminal and malformed state transition");
    }
    let b = &f["cp_b"];
    let bp = &b["payload"];
    let a = &f["cp_a"];
    let ap = &a["payload"];
    let sb = bp["seq"].as_u64().ok_or(FRAME)?;
    require(
        (1..=4096).contains(&sb)
            && bp["log_id"] == f["log_id"]
            && bp["role"] == f["role"]
            && bp["genesis_seal_outpoint"] == f["genesis_seal_outpoint"],
        FRAME,
    )?;
    let sa = if a.is_null() {
        0
    } else {
        ap["seq"].as_u64().ok_or(FRAME)?
    };
    if !a.is_null() && ap["log_id"] != bp["log_id"] {
        return incomplete("fraud across handover lineage");
    }
    require(
        sa <= sb
            && (mode != "illegal_reversion" || sa < sb)
            && (sa != sb || (a == b && f["cp_a_txid"] == f["cp_b_txid"])),
        FRAME,
    )?;
    if a.is_null() {
        require(sb == 1 && bp["predecessor_log_id"].is_null(), FRAME)?;
    }
    if sa > 0 {
        require((1..=4096).contains(&sa), FRAME)?;
    }
    if !i["trusted_epoch_anchor"].is_null() || !f["predecessor_chain"].is_null() {
        return incomplete("authenticated fraud epoch handover boundary");
    }
    // For the same immutable log genesis, two verified active-chain paths of
    // different lengths are necessarily ancestor/descendant (one spend per UTXO).
    let mut cost = sb;
    if sa > 0 && a != b {
        cost = cost.saturating_add(sa)
    }
    require(
        cost <= i["max_total_0x14_steps"].as_u64().unwrap_or(16384),
        FRAME,
    )?;
    for (key, id) in [("cp_b", "cp_b_txid"), ("cp_a", "cp_a_txid")] {
        let cp = &f[key];
        if cp.is_null() || (key == "cp_a" && a == b) {
            continue;
        }
        let mut local = i.clone();
        local["checkpoint"] = cp.clone();
        local["checkpoint_txid"] = f[id].clone();
        local["is_head"] = json!(false);
        local.as_object_mut().ok_or(FRAME)?.remove("journal");
        if i["journal"].get("initial_entries").is_some() || i["journal"].get("log_heads").is_some()
        {
            return incomplete("authenticated fraud with persisted head equivocation state");
        }
        checkpoint::verify(&local)?;
    }
    if f.get("checkpoints_proof").is_some() || f.get("rec_b_inclusion").is_some() {
        return incomplete("validate supplied RFC9162 ancestry or record introduction proof");
    }
    let key = if mode == "revocation_omission" {
        f["revocation"]["payload"]["denial_key"].as_str()
    } else {
        f["smt_proof_b"]["key_str"].as_str()
    }
    .ok_or(FRAME)?;
    if mode == "revocation_omission" {
        let rev = &f["revocation"];
        ingress(i, rev, "seallink-log-revocation/1")?;
        let r = &rev["payload"];
        require(
            r["log_id"] == ap["log_id"]
                && r["role"] == ap["role"]
                && r["issuer"]["name"] == ap["issuer"]["name"]
                && r["issuer"]["registration"] == ap["issuer"]["registration"],
            FRAME,
        )?;
        batch_kind(&f["batch_proof"], rev, ap, 2)?;
        let ha = confirmed(i, &f["cp_a_txid"], "CRED_ANCHOR_MISSING")?;
        issuer(i, rev, &r["issuer"], r["role"].as_str().ok_or(FRAME)?, ha)?;
        if smt(&f["smt_proof"], key, &bp["denials_root"])?.is_none() {
            return close(i, f);
        }
        return incomplete("Mode 2 historical successor authorization");
    }
    let before = if sa > 0 {
        smt(&f["smt_proof_a"], key, &ap["denials_root"])?
    } else {
        None
    };
    let after = smt(&f["smt_proof_b"], key, &bp["denials_root"])?;
    if let Some(hash) = before {
        require(crypto::sha(&crypto::jcs(&f["rec_a"])) == hash, FRAME)?;
    }
    if before.is_some() && after.is_none() {
        return close(i, f);
    }
    let Some(hash) = after else {
        return Err(FRAME.into());
    };
    if let Some(raw) = f["rec_b_raw_hex"].as_str() {
        let data = hex::decode(raw).map_err(|_| FRAME)?;
        require(crypto::sha(&data) == hash, FRAME)?;
        return incomplete("wire-invalid state record and interval signature adjudication");
    }
    let rb = &f["rec_b"];
    require(crypto::sha(&crypto::jcs(rb)) == hash, FRAME)?;
    let pb = &rb["payload"];
    let new = pb["state_seq"].as_u64().ok_or(FRAME)?;
    let old = if before.is_some() {
        f["rec_a"]["payload"]["state_seq"].as_u64().ok_or(FRAME)?
    } else {
        0
    };
    let delta = sb - sa;
    if new > old.saturating_add(delta)
        || new < old
        || new == old && before != after
        || (delta == 1
            && before.is_some()
            && before != after
            && pb["prev_record_id"] != crypto::object_id(&f["rec_a"]))
    {
        return close(i, f);
    }
    incomplete("Mode 3 historical record authorization and introduction")
}
