use super::{
    checkpoint::{self, ensure, FRAME, R},
    documents::{batch, digest, option_journal, same_actor},
    primitives::*,
};
use crate::wire::{jcs, sha};
use crate::{identity, ledger, wire};
use serde_json::{json, Value as V};

fn auth(i: &V, f: &V, k: &str, budget: &mut u64) -> R<u64> {
    let cp = &f[k];
    let p = &cp["payload"];
    let tid = &f[format!("{k}_txid")];
    wire::validate(cp, Some("seallink-log-checkpoint/1"), i).map_err(|_| FRAME)?;
    ensure(
        p["role"] == f["role"] && p["network"] == f["network"] && p["genesis"] == f["genesis"],
        FRAME,
    )?;
    ensure(
        p["log_id"] == f["log_id"] && p["genesis_seal_outpoint"] == f["genesis_seal_outpoint"],
        FRAME,
    )?;
    let (t, h) = checkpoint::anchor(i, cp, tid, "0x14")?;
    // Mode 4 must authenticate a committed state even when it has a bad sequence.
    checkpoint::layout(t, p)?;
    checkpoint::walk(i, p, tid, budget)?;
    let mut opts = i.clone();
    if let Some(pred) = f.get("predecessor_chain") {
        opts["predecessor_chain"] = pred.clone();
    }
    checkpoint::handover(&opts, p, budget)?;
    identity::issuer(i, &p["issuer"], cp, p["role"].as_str().ok_or(FRAME)?, h)?;
    Ok(h)
}
fn related(a: &V, b: &V, proof: &V) -> R<()> {
    ensure(
        same_actor(&a["issuer"], &b["issuer"]) && a["log_id"] == b["log_id"],
        FRAME,
    )?;
    if a == b {
        return Ok(());
    }
    let n = b["seq"]
        .as_u64()
        .and_then(|n| n.checked_sub(1))
        .ok_or(FRAME)?;
    ensure(
        ck_proof(
            proof,
            &state_id(a).ok_or(FRAME)?,
            a["seq"].as_u64().ok_or(FRAME)?,
            n,
        ) == hash(&b["checkpoints_root"]),
        FRAME,
    )
}
fn proof(proof: &V, cp: &V, k: &str) -> R<()> {
    ensure(
        proof["root"] == cp["denials_root"]
            && smt_proof(proof, k, &smt_defaults()) == hash(&cp["denials_root"]),
        FRAME,
    )
}
fn bound_record(f: &V, k: &str, slot: &V) -> R<V> {
    if let Some(rec) = f.get(k) {
        ensure(digest(rec) == slot["value"], FRAME)?;
        return Ok(rec.clone());
    }
    let raw = bytes(&f[format!("{k}_raw_hex")]).ok_or(FRAME)?;
    ensure(Some(sha(&raw)) == hash(&slot["value"]), FRAME)?;
    Ok(wire::parse(&raw, 1_048_576).unwrap_or(V::Null))
}
fn seq4(i: &V, f: &V, budget: &mut u64) -> R<bool> {
    auth(i, f, "cp_next", budget)?;
    let p = &f["cp_next"]["payload"];
    if p["seq"] == 1 {
        return Ok(hash(&p["checkpoints_root"]) != Some(ck_empty())
            || p["cumulative_entries_count"] != p["batch_count"]);
    }
    auth(i, f, "cp_prev", budget)?;
    let pp = &f["cp_prev"]["payload"];
    ensure(
        p["prev_log_outpoint"] == json!({"txid":f["cp_prev_txid"],"vout":1})
            && same_actor(&p["issuer"], &pp["issuer"]),
        FRAME,
    )?;
    if pp["terminal"] == true
        || pp["seq"].as_u64().and_then(|n| n.checked_add(1)) != p["seq"].as_u64()
        || state_id(pp) != hash(&p["prev_checkpoint_id"])
    {
        return Ok(true);
    }
    let peaks = &f["peaks"];
    if peaks.is_null() {
        return Ok(false);
    }
    let n = p["seq"]
        .as_u64()
        .and_then(|v| v.checked_sub(2))
        .ok_or(FRAME)?;
    let hs = peaks
        .as_array()
        .ok_or(FRAME)?
        .iter()
        .map(hash)
        .collect::<Option<Vec<_>>>()
        .ok_or(FRAME)?;
    ensure(
        hs.len() == n.count_ones() as usize && Some(root(&hs)) == hash(&pp["checkpoints_root"]),
        FRAME,
    )?;
    Ok(checkpoint::append_check(p, pp, peaks).is_err())
}

fn inclusion(
    i: &V,
    f: &V,
    rec: &V,
    a: &V,
    b: &V,
    ha: u64,
    hb: u64,
    budget: &mut u64,
) -> R<Option<(u64, u64)>> {
    let Some(inc) = f.get("rec_b_inclusion") else {
        return Ok(None);
    };
    let cp = &inc["checkpoint"];
    let intro = &cp["payload"];
    let tid = &inc["checkpoint_txid"];
    let mode2 = f["fraud_mode"] == "revocation_omission";
    let seq = intro["seq"].as_u64().ok_or(FRAME)?;
    let min = if a.is_null() || a["log_id"] != b["log_id"] {
        1
    } else {
        a["seq"].as_u64().ok_or(FRAME)? + u64::from(!mode2)
    };
    ensure(
        seq >= min && intro["log_id"] == b["log_id"] && same_actor(&intro["issuer"], &b["issuer"]),
        FRAME,
    )?;
    let mut auth_f = f.clone();
    auth_f["intro"] = cp.clone();
    auth_f["intro_txid"] = tid.clone();
    let h = auth(i, &auth_f, "intro", budget).map_err(|e| {
        if matches!(e, "NAME_HISTORY_UNAVAILABLE" | "CHAIN_UNHEALTHY") {
            e
        } else {
            FRAME
        }
    })?;
    ensure(h >= ha && h <= hb, FRAME)?;
    related(intro, b, &inc["checkpoints_proof"])?;
    let k = match rec["payload"]["type"].as_str() {
        Some("seallink-log-revocation/1") => 2,
        Some("seallink-log-reinstatement/1") => 3,
        _ => return Err(FRAME),
    };
    batch(
        &inc["batch_proof"],
        &entry(k, sha(&jcs(rec))),
        &intro["batch_root"],
    )?;
    Ok(Some((seq, h)))
}
fn invalid_across(i: &V, record: &V, b: &V, key: &str, low: u64, high: u64) -> R<bool> {
    let pin = &b["issuer"];
    let role = b["role"].as_str().ok_or(FRAME)?;
    let name = pin["name"].as_str().ok_or(FRAME)?;
    let lineage = identity::lineage(&i["chain"], name, &pin["registration"], Some(high))?;
    ensure(
        lineage["history_truncated"] != true,
        "NAME_HISTORY_UNAVAILABLE",
    )?;
    let updates = lineage["updates"]
        .as_array()
        .ok_or("NAME_HISTORY_UNAVAILABLE")?;
    let low = if low == 0 {
        let first = updates.first().ok_or("NAME_HISTORY_UNAVAILABLE")?;
        // Custody attribution at genesis requires an owner-authored registration.
        ensure(
            first["firstupdate_self_funded"] == true,
            "NAME_HISTORY_UNAVAILABLE",
        )?;
        first["confirmed_height"]
            .as_u64()
            .ok_or("NAME_HISTORY_UNAVAILABLE")?
    } else {
        low
    };
    ensure(low <= high, FRAME)?;
    let mut heights = vec![low, high];
    for u in updates {
        let h = u["confirmed_height"]
            .as_u64()
            .ok_or("NAME_HISTORY_UNAVAILABLE")?;
        if (low..=high).contains(&h) {
            heights.push(h);
        }
    }
    heights.sort_unstable();
    heights.dedup();
    let p = &record["payload"];
    let Some(kind) = p["type"].as_str() else {
        return Ok(true);
    };
    if !matches!(
        kind,
        "seallink-log-revocation/1" | "seallink-log-reinstatement/1"
    ) || wire::validate(record, Some(kind), i).is_err()
        || p["network"] != b["network"]
        || p["genesis"] != b["genesis"]
        || p["denial_key"] != key
        || p["role"] != role
        || p["log_id"] != b["log_id"]
        || !same_actor(&p["issuer"], pin)
    {
        return Ok(true);
    }
    for h in heights {
        match super::documents::issuer(i, &p["issuer"], record, role, h, false) {
            Ok(()) => return Ok(false),
            Err(
                "WIRE_SIGNATURE"
                | "NAME_OWNER_MISMATCH"
                | "NAME_ROLE_CHANGED"
                | "CRED_ISSUER_CLOSED"
                | "NAME_NOT_FOUND"
                | "NAME_VALUE_INVALID",
            ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}
fn prove(i: &V, f: &V) -> R<bool> {
    let mut budget = i["max_total_0x14_steps"]
        .as_u64()
        .unwrap_or(16384)
        .min(16384);
    if f["fraud_mode"] == "invalid_checkpoint_chain" {
        return seq4(i, f, &mut budget);
    }
    let hb = auth(i, f, "cp_b", &mut budget)?;
    let b = &f["cp_b"]["payload"];
    let a = &f["cp_a"]["payload"];
    let ha = if !a.is_null() {
        let h = auth(i, f, "cp_a", &mut budget)?;
        ensure(h <= hb, FRAME)?;
        related(a, b, &f["checkpoints_proof"])?;
        h
    } else {
        ensure(b["seq"] == 1 && b["predecessor_log_id"].is_null(), FRAME)?;
        0
    };
    let rev_mode = f["fraud_mode"] == "revocation_omission";
    let slot = if rev_mode {
        &f["smt_proof"]
    } else {
        &f["smt_proof_b"]
    };
    let key = slot["key_str"].as_str().ok_or(FRAME)?;
    proof(slot, b, key)?;
    // The optional inclusion has its own historical signature and interval checks.
    let inc = if f.get("rec_b_inclusion").is_some() {
        ensure(slot["state"] == "included", FRAME)?;
        inclusion(
            i,
            f,
            &bound_record(f, "rec_b", slot)?,
            a,
            b,
            ha,
            hb,
            &mut budget,
        )?
    } else {
        None
    };
    let end = inc.map_or(hb, |(_, height)| height);
    let adjacent = a["seq"].as_u64().and_then(|s| s.checked_add(1)) == b["seq"].as_u64();
    if rev_mode {
        let rec = &f["revocation"];
        let rp = &rec["payload"];
        wire::validate(rec, Some("seallink-log-revocation/1"), i).map_err(|_| FRAME)?;
        ensure(
            rp["denial_key"] == key
                && rp["log_id"] == a["log_id"]
                && rp["role"] == a["role"]
                && same_actor(&rp["issuer"], &a["issuer"]),
            FRAME,
        )?;
        identity::issuer(i, &rp["issuer"], rec, a["role"].as_str().ok_or(FRAME)?, ha)?;
        batch(
            &f["batch_proof"],
            &entry(2, sha(&jcs(rec))),
            &a["batch_root"],
        )?;
        if slot["state"] == "absent" {
            return Ok(true);
        }
        let other = bound_record(f, "rec_b", slot)?;
        if rec == &other {
            return Ok(false);
        }
        if other["payload"]["state_seq"]
            .as_u64()
            .zip(rp["state_seq"].as_u64())
            .is_some_and(|(o, r)| o <= r)
        {
            return Ok(true);
        }
        return invalid_across(i, &other, b, key, ha, end);
    }
    let absent = if a.is_null() {
        true
    } else {
        let pa = &f["smt_proof_a"];
        proof(pa, a, key)?;
        pa["state"] == "absent"
    };
    if absent {
        if !a.is_null() {
            ensure(
                adjacent
                    || inc.is_some_and(|(s, _)| {
                        a["seq"].as_u64().and_then(|n| n.checked_add(1)) == Some(s)
                    }),
                FRAME,
            )?
        }
        ensure(slot["state"] == "included", FRAME)?;
        let other = bound_record(f, "rec_b", slot)?;
        let op = &other["payload"];
        if op["type"] != "seallink-log-revocation/1"
            || op["state_seq"] != 1
            || op["denial_key"] != key
            || op["log_id"] != b["log_id"]
            || op["role"] != b["role"]
            || !same_actor(&op["issuer"], &b["issuer"])
        {
            return Ok(true);
        }
        return invalid_across(i, &other, b, key, ha, end);
    }
    if slot["state"] == "absent" {
        return Ok(true);
    }
    let a_record = bound_record(f, "rec_a", &f["smt_proof_a"])?;
    let b_record = bound_record(f, "rec_b", slot)?;
    if a_record == b_record {
        return Ok(false);
    }
    let ap = &a_record["payload"];
    let bp = &b_record["payload"];
    let sa = ap["state_seq"].as_u64().ok_or(FRAME)?;
    let sb = bp["state_seq"].as_u64().ok_or(FRAME)?;
    // Authenticate both the old record and its scope before relying on its sequence.
    let old_type = ap["type"].as_str().ok_or(FRAME)?;
    ensure(
        matches!(
            old_type,
            "seallink-log-revocation/1" | "seallink-log-reinstatement/1"
        ),
        FRAME,
    )?;
    wire::validate(&a_record, Some(old_type), i)?;
    ensure(
        ap["denial_key"] == key
            && ap["log_id"] == a["log_id"]
            && same_actor(&ap["issuer"], &a["issuer"])
            && ap["role"] == a["role"],
        FRAME,
    )?;
    identity::issuer(
        i,
        &ap["issuer"],
        &a_record,
        a["role"].as_str().ok_or(FRAME)?,
        ha,
    )?;
    if sb <= sa || sb == sa + 1 && bp["prev_record_id"] != digest(&a_record) {
        return Ok(true);
    }
    ensure(adjacent || inc.is_some(), FRAME)?;
    invalid_across(i, &b_record, b, key, ha, end)
}
pub fn verify(i: &V) -> R<()> {
    let f = &i["fraud"];
    let mut j = option_journal(i)?;
    wire::validate(f, Some("seallink-log-fraud/1"), i)?;
    checkpoint::chain_match(i, f)?;
    ledger::observe(i)?;
    ledger::confirmed_blocks(&i["chain"])?;
    if !prove(i, f)? {
        return Err(FRAME);
    }
    if let Some(ref mut journal) = j {
        journal.record_closure(&json!({"cause":"LOG_COMPROMISED","subject":{"subject_kind":"log","role":f["role"],"log_id":f["log_id"]},"observed_at":i["chain"]["now"],"observed_height":i["chain"]["tip_height"]}))?;
        if i.get("post_fraud_ticket").is_some() || i.get("post_fraud_release").is_some() {
            let mut next = i.clone();
            next["journal"]["initial_entries"] = json!(journal
                .entries
                .iter()
                .map(|e| json!({"kind":e["kind"],"body":e["body"]}))
                .collect::<Vec<_>>());
            if let Some(t) = i.get("post_fraud_ticket") {
                next["ticket"] = t.clone();
                next["policy"] = i["post_fraud_policy"].clone();
                return super::ticket::verify(&next);
            }
            next["release"] = i["post_fraud_release"].clone();
            next["log_ctx"] = i["post_fraud_log_ctx"].clone();
            return super::documents::verify("release", &next);
        }
    }
    Ok(())
}
