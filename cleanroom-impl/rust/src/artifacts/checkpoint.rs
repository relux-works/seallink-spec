use super::primitives::*;
use crate::wire::{hex, jcs, sha};
use crate::{ledger, wire};
use serde_json::{json, Value as V};
use std::collections::BTreeSet;

pub type R<T> = Result<T, &'static str>;
pub const FRAME: &str = "CHAIN_FRAME_INVALID";
pub fn ensure(ok: bool, code: &'static str) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err(code)
    }
}
pub fn depth(i: &V) -> u64 {
    i["operator_min_depth"]
        .as_u64()
        .unwrap_or(1)
        .max(i["required_depth"].as_u64().unwrap_or(1))
        .max(1)
}
pub fn chain_match(i: &V, p: &V) -> R<()> {
    let c = &i["chain"];
    let net = i["pinned_network"].as_str().unwrap_or("main");
    let genesis = i["pinned_genesis"]
        .as_str()
        .unwrap_or("000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770");
    ensure(
        c["network"] == net
            && p["network"] == net
            && c["genesis"] == genesis
            && p["genesis"] == genesis,
        "CHAIN_MISMATCH",
    )
}
pub fn tx<'a>(chain: &'a V, tid: &V) -> R<&'a V> {
    chain["txs"].get(tid.as_str().ok_or(FRAME)?).ok_or(FRAME)
}
pub fn height(c: &V, t: &V) -> R<u64> {
    let h = t["confirmed_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
    let b = t["block_hash"].as_str().ok_or("CHAIN_UNHEALTHY")?;
    ensure(
        c["blocks"][b].as_u64() == Some(h) && c["tip_height"].as_u64().is_some_and(|tip| tip >= h),
        "CHAIN_UNHEALTHY",
    )?;
    Ok(h)
}
pub fn anchor<'a>(i: &'a V, doc: &V, tid: &V, action: &str) -> R<(&'a V, u64)> {
    let c = &i["chain"];
    let t = tx(c, tid).map_err(|_| "CRED_ANCHOR_MISSING")?;
    let h = height(c, t).map_err(|_| "CRED_ANCHOR_MISSING")?;
    ledger::profile_w(c, t)?;
    let f = ledger::frame_in(t)?.ok_or("CRED_ANCHOR_MISSING")?;
    ensure(
        f["action"] == action && f["commitment"] == hex(&sha(&jcs(doc))),
        "CRED_ANCHOR_MISSING",
    )?;
    ensure(
        c["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")? - h + 1 >= depth(i),
        "CHAIN_DEPTH_INSUFFICIENT",
    )?;
    Ok((t, h))
}
fn spk(t: &V, n: u64) -> Option<String> {
    t["outputs"]
        .get(n.to_string())
        .and_then(|v| v["script_pubkey_hex"].as_str())
        .map(str::to_owned)
}
pub(super) fn layout(t: &V, p: &V) -> R<()> {
    let outputs = t["outputs"].as_object().ok_or(FRAME)?;
    if let Some(ops) = t.get("opreturns") {
        ensure(
            ops.as_array().ok_or(FRAME)?.iter().any(|op| {
                op["vout"] == 0
                    && op["value_sat"] == 0
                    && op["script_pubkey_hex"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("6a05534c4e4b14"))
            }),
            FRAME,
        )?;
    }
    if let Some(out) = outputs.get("0") {
        ensure(
            out["script_pubkey_hex"] == t["opreturn_hex"]
                && out["value_sat"].as_u64().unwrap_or(0) == 0,
            FRAME,
        )?;
    }
    if p["terminal"] == false || !p["handover_next_policy"].is_null() {
        let (field, vout) = if p["terminal"] == false {
            ("next_log_policy", "next_log_vout")
        } else {
            ("handover_next_policy", "handover_next_vout")
        };
        ensure(p[vout] == 1, "WIRE_MEMBER")?;
        let policy = ledger::compile(&p[field])?;
        ensure(spk(t, 1) == Some(hex(&policy.0)), FRAME)
    } else {
        ensure(
            outputs
                .keys()
                .all(|k| matches!(k.as_str(), "0" | "1" | "2")),
            FRAME,
        )?;
        ensure(
            (spk(t, 1).is_none() && spk(t, 2).is_none())
                || spk(t, 1).as_deref() == Some("51024e73"),
            FRAME,
        )
    }
}
fn spends(c: &V, input: &V, prev: &V, tid: &V) -> R<()> {
    let n = prev["vout"].as_u64().ok_or(FRAME)?;
    ensure(
        input["prev_txid"] == prev["txid"] && input["prev_vout"] == n,
        FRAME,
    )?;
    let t = tx(c, &prev["txid"])?;
    height(c, t)?;
    let out = &t["outputs"][n.to_string()];
    ensure(
        out["spent_by_txid"] == *tid && out["script_pubkey_hex"] != "51024e73",
        FRAME,
    )
}
pub(super) fn walk(i: &V, p: &V, tid: &V, remaining: &mut u64) -> R<()> {
    let c = &i["chain"];
    let mut t = tx(c, tid)?;
    let mut cursor = tid;
    let g = &p["genesis_seal_outpoint"];
    let mut prev = p["prev_log_outpoint"].clone();
    let n = p["seq"].as_u64().ok_or(FRAME)?;
    ensure(n > 0 && n - 1 <= *remaining, FRAME)?;
    *remaining -= n - 1;
    super::charge(n - 1)?;
    for seq in (1..=n).rev() {
        if seq == 1 {
            ensure(prev == *g, FRAME)?
        } else {
            ensure(prev["vout"] == 1 && prev != *g, FRAME)?;
        }
        let inputs = t["inputs"].as_array().ok_or(FRAME)?;
        let matches: Vec<_> = inputs
            .iter()
            .filter(|v| v["prev_txid"] == prev["txid"] && v["prev_vout"] == prev["vout"])
            .collect();
        ensure(matches.len() == 1, FRAME)?;
        spends(c, matches[0], &prev, cursor)?;
        if seq == 1 {
            // The first checkpoint consumes the log seal. Authenticate the
            // construction of that funding transaction as well as every hop.
            ledger::profile_w(c, tx(c, &g["txid"])?)?;
            break;
        }
        cursor = &matches[0]["prev_txid"];
        t = tx(c, cursor)?;
        height(c, t)?;
        ledger::profile_w(c, t)?;
        ensure(
            ledger::frame_in(t)?.is_some_and(|f| f["action"] == "0x14"),
            FRAME,
        )?;
        let candidates: Vec<_> = t["inputs"]
            .as_array()
            .ok_or(FRAME)?
            .iter()
            .filter(|x| {
                (seq == 2 && x["prev_txid"] == g["txid"] && x["prev_vout"] == g["vout"])
                    || (seq > 2
                        && x["prev_vout"] == 1
                        && tx(c, &x["prev_txid"])
                            .ok()
                            .and_then(|prev_tx| ledger::frame_in(prev_tx).ok().flatten())
                            .is_some_and(|f| f["action"] == "0x14"))
            })
            .collect();
        ensure(candidates.len() == 1, FRAME)?;
        prev = json!({"txid":candidates[0]["prev_txid"],"vout":candidates[0]["prev_vout"]});
    }
    Ok(())
}
fn fresh(i: &V, t: &V, p: &V) -> R<()> {
    if p["terminal"] == true && p["handover_next_policy"].is_null() {
        return Ok(());
    }
    let out = &t["outputs"]["1"];
    if let Some(spend) = out.get("spent_by_txid") {
        let c = &i["chain"];
        let next = tx(c, spend)?;
        ensure(
            ledger::frame_in(next)?.is_some_and(|f| f["action"] == "0x14"),
            FRAME,
        )?;
        if next["confirmed_height"].as_u64().is_some() {
            let h = height(c, next)?;
            ensure(
                c["tip_height"].as_u64().ok_or(FRAME)? - h + 1 < depth(i),
                FRAME,
            )
        } else {
            ensure(next["in_mempool"] == true, FRAME)
        }
    } else {
        ensure(out["absent_from_utxo"] != true, FRAME)
    }
}
fn base<'a>(i: &'a V, cp: &V, tid: &V) -> R<(&'a V, u64)> {
    let p = &cp["payload"];
    wire::validate(cp, Some("seallink-log-checkpoint/1"), i)?;
    chain_match(i, p)?;
    let (t, h) = anchor(i, cp, tid, "0x14")?;
    layout(t, p)?;
    ensure(
        p["batch_count"] != 0
            || hash(&p["batch_root"]) == Some(wire::tagged("seallink-batch-empty/1", &[])),
        FRAME,
    )?;
    if p["seq"] == 1 {
        ensure(
            hash(&p["checkpoints_root"]) == Some(ck_empty())
                && p["cumulative_entries_count"] == p["batch_count"],
            FRAME,
        )?;
    }
    super::documents::issuer(
        i,
        &p["issuer"],
        cp,
        p["role"].as_str().ok_or(FRAME)?,
        h,
        false,
    )?;
    Ok((t, h))
}
fn load_head<'a>(journal: &'a V, log: &str) -> Option<&'a V> {
    journal["initial_entries"]
        .as_array()
        .into_iter()
        .flatten()
        .rev()
        .find(|e| e["kind"] == "log-head" && e["body"]["log_id"] == log)
        .map(|e| &e["body"])
        .or_else(|| journal["log_heads"].get(log))
}
pub fn closed(journal: &V, log: &V) -> bool {
    journal["closures"]
        .get(format!("log:{}", log.as_str().unwrap_or("")))
        .is_some_and(|b| b["cause"] == "LOG_COMPROMISED")
        || journal["initial_entries"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| {
                e["kind"] == "closure"
                    && e["body"]["cause"] == "LOG_COMPROMISED"
                    && e["body"]["subject"]["log_id"] == *log
            })
}
pub(super) fn append_check(p: &V, prev: &V, peaks_proof: &V) -> R<()> {
    let n = p["seq"]
        .as_u64()
        .ok_or(FRAME)?
        .checked_sub(2)
        .ok_or(FRAME)?;
    ensure(
        prev["seq"] == n + 1 && prev["terminal"] == false && prev["log_id"] == p["log_id"],
        FRAME,
    )?;
    let sid = state_id(prev).ok_or(FRAME)?;
    ensure(hash(&p["prev_checkpoint_id"]) == Some(sid), FRAME)?;
    ensure(
        prev["cumulative_entries_count"]
            .as_u64()
            .and_then(|q| q.checked_add(p["batch_count"].as_u64()?))
            == p["cumulative_entries_count"].as_u64(),
        FRAME,
    )?;
    let mut peaks = if let Some(xs) = peaks_proof.as_array() {
        xs.iter()
            .map(hash)
            .collect::<Option<Vec<_>>>()
            .ok_or(FRAME)?
    } else if n == 0 {
        vec![]
    } else if n.is_power_of_two() {
        vec![hash(&prev["checkpoints_root"]).ok_or(FRAME)?]
    } else {
        return Err(FRAME);
    };
    ensure(
        peaks.len() == n.count_ones() as usize
            && Some(root(&peaks)) == hash(&prev["checkpoints_root"]),
        FRAME,
    )?;
    let mut leaf = ck_leaf(n + 1, &sid);
    for _ in 0..n.trailing_ones() {
        leaf = ck_node(&peaks.pop().ok_or(FRAME)?, &leaf)
    }
    peaks.push(leaf);
    ensure(hash(&p["checkpoints_root"]) == Some(root(&peaks)), FRAME)
}
pub(super) fn handover(i: &V, p: &V, remaining: &mut u64) -> R<BTreeSet<String>> {
    let mut records: Vec<&V> = i["predecessor_chain"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    if let Some(t) = i.get("predecessor_terminal_checkpoint") {
        ensure(records.is_empty(), FRAME)?;
        records.push(t)
    }
    let mut seen = BTreeSet::new();
    let mut child = p;
    for index in 0..=64 {
        let log = child["log_id"].as_str().ok_or(FRAME)?;
        ensure(!closed(&i["journal"], &child["log_id"]), "LOG_COMPROMISED")?;
        ensure(seen.insert(log.into()), FRAME)?;
        let Some(pred) = child["predecessor_log_id"].as_str() else {
            ensure(
                log_id(child, None) == hash(&child["log_id"]) && records.len() == index,
                FRAME,
            )?;
            return Ok(seen);
        };
        ensure(
            !closed(&i["journal"], &child["predecessor_log_id"]),
            "LOG_COMPROMISED",
        )?;
        let Some(record) = records.get(index) else {
            let journal = &i["journal"];
            let mut link = pred;
            let mut first = true;
            loop {
                ensure(seen.len() <= 64 && seen.insert(link.to_owned()), FRAME)?;
                ensure(
                    !closed(journal, &V::String(link.to_owned())),
                    "LOG_COMPROMISED",
                )?;
                let h = load_head(journal, link).ok_or(FRAME)?;
                ensure(
                    h["terminal"] == true
                        && h["role"] == p["role"]
                        && h["issuer_name"] == p["issuer"]["name"]
                        && h["issuer_registration"] == p["issuer"]["registration"],
                    FRAME,
                )?;
                let chain = &i["chain"];
                let anchored = tx(chain, &h["checkpoint_txid"])?;
                ensure(
                    height(chain, anchored)? == h["confirmed_height"].as_u64().ok_or(FRAME)?
                        && h["block_hash"] == anchored["block_hash"],
                    FRAME,
                )?;
                let id = ledger::frame_in(anchored)?.ok_or(FRAME)?;
                ensure(
                    id["action"] == "0x14" && id["commitment"] == h["checkpoint_id"],
                    FRAME,
                )?;
                let out = &h["handover_next_outpoint"];
                ensure(
                    out == &json!({"txid":h["checkpoint_txid"],"vout":1})
                        && spk(anchored, 1)
                            == Some(hex(&ledger::compile(&h["handover_next_policy"])?.0)),
                    FRAME,
                )?;
                if first {
                    ensure(
                        out == &child["genesis_seal_outpoint"]
                            && log_id(child, Some(&h["denials_root"])) == hash(&child["log_id"]),
                        FRAME,
                    )?;
                    if child["seq"] == 1 {
                        ensure(
                            child["predecessor_terminal_denials_root"] == h["denials_root"]
                                && child["denials_root"] == h["denials_root"],
                            FRAME,
                        )?;
                    }
                    first = false;
                }
                match h["predecessor_log_id"].as_str() {
                    Some(next) => link = next,
                    None => return Ok(seen),
                }
            }
        };
        let cp = &record["checkpoint"];
        let pp = &cp["payload"];
        ensure(
            pp["log_id"] == pred
                && pp["terminal"] == true
                && pp["role"] == child["role"]
                && pp["issuer"]["name"] == child["issuer"]["name"]
                && pp["issuer"]["registration"] == child["issuer"]["registration"],
            FRAME,
        )?;
        ensure(
            pp.get("handover_next_policy").is_some()
                && child["genesis_seal_outpoint"]
                    == json!({"txid":record["checkpoint_txid"],"vout":1}),
            FRAME,
        )?;
        base(i, cp, &record["checkpoint_txid"]).map_err(|_| FRAME)?;
        walk(i, pp, &record["checkpoint_txid"], remaining).map_err(|_| FRAME)?;
        // A bare transaction chain authenticates spends, not a missing signed state preimage.
        ensure(pp["seq"] == 1, FRAME)?;
        ensure(
            log_id(child, Some(&pp["denials_root"])) == hash(&child["log_id"]),
            FRAME,
        )?;
        if child["seq"] == 1 {
            ensure(
                child["predecessor_terminal_denials_root"] == pp["denials_root"]
                    && child["denials_root"] == pp["denials_root"],
                FRAME,
            )?;
        }
        child = pp;
    }
    Err(FRAME)
}
fn validate(i: &V) -> R<()> {
    let cp = &i["checkpoint"];
    let p = &cp["payload"];
    let tid = &i["checkpoint_txid"];
    let mut budget = i["max_total_0x14_steps"]
        .as_u64()
        .unwrap_or(16384)
        .min(16384);
    let (t, _h) = base(i, cp, tid)?;
    walk(i, p, tid, &mut budget)?;
    if let Some(g) = i.get("genesis_seal") {
        let id = &p["genesis_seal_outpoint"];
        ensure(g["txid"] == id["txid"] && g["vout"] == id["vout"], FRAME)?;
        let script = ledger::compile(&g["script_policy"])?;
        ensure(
            spk(
                tx(&i["chain"], &id["txid"])?,
                id["vout"].as_u64().ok_or(FRAME)?,
            ) == Some(hex(&script.0)),
            FRAME,
        )?;
    }
    let logs = handover(i, p, &mut budget)?;
    if let Some(pin) = i["expected_log_id"].as_str() {
        ensure(logs.contains(pin), FRAME)?
    }
    if i["is_head"].as_bool().unwrap_or(true) {
        fresh(i, t, p)?
    }
    let seq = p["seq"].as_u64().ok_or(FRAME)?;
    let log = p["log_id"].as_str().ok_or(FRAME)?;
    let journal = &i["journal"];
    let head = if i["is_head"] == false {
        None
    } else {
        load_head(journal, log)
    };
    let mut prev = i.get("prev_checkpoint");
    let mut prev_id = &i["prev_checkpoint_txid"];
    if let Some(h) = head {
        let n = h["max_seq"].as_u64().ok_or(FRAME)?;
        ensure(
            h["role"] == p["role"]
                && h["issuer_name"] == p["issuer"]["name"]
                && h["issuer_registration"] == p["issuer"]["registration"]
                && seq >= n,
            FRAME,
        )?;
        if n == seq {
            ensure(
                hash(&h["checkpoint_state_id"]) == state_id(p),
                "equivocation",
            )?;
            if h["checkpoint_txid"] == *tid {
                return Ok(());
            }
            ensure(
                i["chain"]["blocks"]
                    .get(h["block_hash"].as_str().ok_or(FRAME)?)
                    .is_none(),
                FRAME,
            )?;
            // The saved state commits to every semantic field including the previous state and history root.
            return Ok(());
        } else {
            ensure(h["terminal"] != true, FRAME)?;
            if i["chain"]["blocks"]
                .get(h["block_hash"].as_str().ok_or(FRAME)?)
                .is_none()
            {
                let reorg = i.get("reorg_prev_checkpoint").ok_or(FRAME)?;
                let old = &reorg["payload"];
                let id = &i["reorg_prev_checkpoint_txid"];
                base(i, reorg, id).map_err(|_| FRAME)?;
                walk(i, old, id, &mut budget).map_err(|_| FRAME)?;
                ensure(old["seq"] == n && old["log_id"] == log, FRAME)?;
                let sid = state_id(old).ok_or(FRAME)?;
                ensure(
                    ck_proof(&i["reorg_prev_checkpoints_proof"], &sid, n, seq - 1)
                        == hash(&p["checkpoints_root"]),
                    FRAME,
                )?;
                ensure(hash(&h["checkpoint_state_id"]) == Some(sid), "equivocation")?;
                if n + 1 == seq {
                    prev = Some(reorg);
                    prev_id = id
                }
            } else if n + 1 == seq {
                ensure(
                    h["next_log_outpoint"] == p["prev_log_outpoint"]
                        && h["checkpoint_state_id"] == p["prev_checkpoint_id"],
                    FRAME,
                )?;
            }
        }
    }
    // Verify every disclosed predecessor state back to genesis or to a trusted
    // checkpoint at the same position. An on-chain frame alone supplies only
    // the signed-content hash and cannot disclose its checkpoint payload.
    let mut current = p;
    let mut current_seq = seq;
    while current_seq > 1 {
        let id = &current["prev_log_outpoint"]["txid"];
        if let Some(h) = head {
            if h["max_seq"].as_u64() == Some(current_seq - 1) && h["checkpoint_txid"] == *id {
                ensure(
                    h["checkpoint_state_id"] == current["prev_checkpoint_id"]
                        && h["next_log_outpoint"] == current["prev_log_outpoint"],
                    FRAME,
                )?;
            }
        }
        let prior = if let Some(supplied) = prev.take() {
            ensure(prev_id == id, FRAME)?;
            supplied
        } else {
            i["checkpoint_history"]
                .get(id.as_str().ok_or(FRAME)?)
                .ok_or(FRAME)?
        };
        let prior_payload = &prior["payload"];
        let (prior_tx, _) = base(i, prior, id).map_err(|_| FRAME)?;
        let prior_prev = &prior_payload["prev_log_outpoint"];
        let vin = prior_tx["inputs"].as_array().ok_or(FRAME)?;
        let mut matching = vin.iter().filter(|v| {
            v["prev_txid"] == prior_prev["txid"] && v["prev_vout"] == prior_prev["vout"]
        });
        spends(&i["chain"], matching.next().ok_or(FRAME)?, prior_prev, id)?;
        ensure(matching.next().is_none(), FRAME)?;
        let witness = if current_seq == seq {
            &i["peaks"]
        } else {
            &i["checkpoint_peaks"][current_seq.to_string()]
        };
        append_check(current, prior_payload, witness)?;
        if let Some(h) = head {
            if h["max_seq"].as_u64() == Some(current_seq - 1) && h["checkpoint_txid"] == *id {
                ensure(h["checkpoint_id"] == hex(&sha(&jcs(prior))), FRAME)?;
                break;
            }
        }
        current = prior_payload;
        current_seq -= 1;
    }

    Ok(())
}

pub fn verify(i: &V) -> R<()> {
    use crate::grants::Journal;
    let c = &i["chain"];
    let mut journal = if let Some(seed) = i.get("journal").filter(|v| !v.is_null()) {
        Some(Journal::from_seed(
            seed,
            c["network"].as_str().ok_or("CHAIN_MISMATCH")?,
            c["genesis"].as_str().ok_or("CHAIN_MISMATCH")?,
        )?)
    } else {
        None
    };
    apply(i, journal.as_mut())
}

pub(super) fn apply(i: &V, mut journal: Option<&mut crate::grants::Journal>) -> R<()> {
    if let Some(ref j) = journal {
        j.continuity()?
    }
    let c = &i["chain"];
    let before = journal.as_ref().map_or(0, |j| j.entries.len());
    ledger::observe(i)?;
    ledger::confirmed_blocks(c)?;
    let cp = &i["checkpoint"];
    let p = &cp["payload"];
    let tid = &i["checkpoint_txid"];
    let log = p["log_id"].as_str().ok_or("WIRE_MEMBER")?;
    let outcome = validate(i);
    if let Some(ref mut j) = journal {
        match outcome {
            Ok(())
                if i["is_head"] != false
                    && j.state["log_heads"][log]["checkpoint_txid"] != *tid =>
            {
                let t = tx(c, tid)?;
                let mut body = json!({"log_id":log,"role":p["role"],"issuer_name":p["issuer"]["name"],"issuer_registration":p["issuer"]["registration"],
                    "max_seq":p["seq"],"checkpoint_id":hex(&sha(&jcs(cp))),"checkpoint_object_id":hex(&sha(&jcs(p))),"checkpoint_state_id":hex(&state_id(p).ok_or(FRAME)?),
                    "checkpoint_txid":tid,"block_hash":t["block_hash"],"confirmed_height":t["confirmed_height"],"denials_root":p["denials_root"],"checkpoints_root":p["checkpoints_root"],"terminal":p["terminal"]});
                for key in ["handover_next", "next_log"] {
                    let policy = format!("{key}_policy");
                    if let Some(pol) = p.get(&policy) {
                        body[&policy] = pol.clone();
                        body[format!("{key}_outpoint")] = json!({"txid":tid,"vout":1});
                    }
                }
                if let Some(id) = p.get("predecessor_log_id") {
                    body["predecessor_log_id"] = id.clone()
                }
                j.append("log-head", &body)?;
            }
            Err("equivocation") => {
                j.record_closure(&json!({"cause":"LOG_COMPROMISED","subject":{"subject_kind":"log","role":p["role"],"log_id":log},"observed_at":c["now"],"observed_height":c["tip_height"]}))?;
            }
            _ => {}
        }
        if i["replay_restart_check"] == true {
            let r = j.restarted()?;
            ensure(r.state == j.state, "JOURNAL_LOST")?;
        }
        if let Some(n) = i["expect_journal_writes"].as_u64() {
            ensure(
                (j.entries.len() - before) as u64 == n,
                "unsupported journal postcondition mismatch",
            )?
        }
        if let Some(tid) = i.get("expect_log_head_txid") {
            ensure(
                j.state["log_heads"][log]["checkpoint_txid"] == *tid,
                "unsupported journal postcondition mismatch",
            )?
        }
        if i["expect_closure_written"] == true {
            ensure(
                j.state["closures"][format!("log:{log}")]["cause"] == "LOG_COMPROMISED",
                "unsupported journal postcondition mismatch",
            )?
        }
    }
    outcome.map_err(|e| {
        if e == "equivocation" {
            "LOG_COMPROMISED"
        } else {
            e
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checkpoint_position_comes_from_output_index() {
        let payload = json!({"terminal":true});
        let mut t = json!({"opreturns":[{"vout":0,"value_sat":0,"script_pubkey_hex":"6a05534c4e4b14"}],"outputs":{}});
        assert!(layout(&t, &payload).is_ok());
        t["opreturns"][0]["vout"] = json!(1);
        assert_eq!(layout(&t, &payload), Err(FRAME));
    }
    #[test]
    fn first_checkpoint_validates_the_funding_transaction_witness() {
        use std::{fs::File, io::BufReader};
        let vectors = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/security-conformance.json");
        let suite: V =
            serde_json::from_reader(BufReader::new(File::open(vectors).unwrap())).unwrap();
        // Complete the missing genesis funding input in a private test copy.
        let mut i = suite["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit")
            .unwrap()["inputs"]
            .clone();
        let genesis = i["checkpoint"]["payload"]["genesis_seal_outpoint"]["txid"]
            .as_str()
            .unwrap()
            .to_string();
        let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let prev_script = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
        i["chain"]["txs"][&genesis]["inputs"] = json!([{"prev_txid":"aa".repeat(32),"prev_vout":0,"script_sig_hex":"","prevout_script_pubkey_hex":prev_script,"witness":["300602010102010101",key]}]);
        assert_eq!(verify(&i), Ok(()));
        i["chain"]["txs"][&genesis]["inputs"]
            .as_array_mut()
            .unwrap()
            .clear();
        assert_eq!(verify(&i), Err("CHAIN_TX_CONSTRUCTION"));
    }
    #[test]
    fn checkpoint_history_commits_to_semantics_across_reanchoring() {
        let mut older =
            json!({"seq":1,"batch_root":"abc","prev_log_outpoint":{"txid":"old","vout":0}});
        let initial = state_id(&older).unwrap();
        older["prev_log_outpoint"]["txid"] = json!("replacement");
        assert_eq!(state_id(&older), Some(initial));
        let mut child = json!({"seq":2,"prev_checkpoint_id":hex(&initial),"prev_log_outpoint":{"txid":"old-parent","vout":1}});
        let child_id = state_id(&child).unwrap();
        child["prev_log_outpoint"]["txid"] = json!("replacement-parent");
        assert_eq!(state_id(&child), Some(child_id));
        older["batch_root"] = json!("def");
        child["prev_checkpoint_id"] = json!(hex(&state_id(&older).unwrap()));
        assert_ne!(state_id(&child), Some(child_id));
    }
}
