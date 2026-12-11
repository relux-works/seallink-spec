//! Bind an item from a pre-anchor epoch to its authenticated handover terminal.
use super::*;

pub(super) fn suffix<'a>(ctx: &'a Value, tea: &Value) -> (&'a [Value], &'a [Value]) {
    let hops = ctx["predecessor_chain"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let split = hops
        .iter()
        .position(|h| pre_anchor_epoch(tea, &h["checkpoint"]["payload"]["log_id"]))
        .unwrap_or(hops.len());
    hops.split_at(split)
}

/// A ticket may contain multiple history openings. The head consumes only the
/// post-anchor prefix; the oldest requested proof determines the end of the suffix.
pub(super) fn prepare_head(cfg: &mut Value, ctx: &Value) -> Result<(), String> {
    let tea = &cfg["trusted_epoch_anchor"];
    let (above, below) = suffix(ctx, tea);
    if below.is_empty() {
        return Ok(());
    }
    require(above.len() + below.len() <= 64, FRAME)?;
    let last_id = &below.last().ok_or(FRAME)?["checkpoint"]["payload"]["log_id"];
    let mut ids = HashSet::new();
    require(
        below.iter().all(|hop| {
            hop["checkpoint"]["payload"]["log_id"]
                .as_str()
                .is_some_and(|id| ids.insert(id))
        }),
        FRAME,
    )?;
    let carries_last = &ctx["checkpoint"]["payload"]["log_id"] == last_id
        || [
            ("state_record_inclusion", "smt_proof"),
            ("act_state_inclusion", "act_smt_proof"),
            ("target_state_inclusion", "target_smt_proof"),
            ("state_inclusion", "smt_proof"),
        ]
        .iter()
        .any(|(inc, proof)| {
            ctx[proof]["state"] == "included"
                && &ctx[inc]["checkpoint"]["payload"]["log_id"] == last_id
        });
    require(carries_last, FRAME)?;
    cfg["predecessor_chain"] = json!(above);
    Ok(())
}

fn saved<'a>(i: &'a Value, id: &Value) -> Option<&'a Value> {
    i["journal"]["initial_entries"]
        .as_array()
        .into_iter()
        .flatten()
        .rev()
        .filter(|e| e["kind"] == "log-head")
        .map(|e| &e["body"])
        .find(|b| b["log_id"] == *id)
        .or_else(|| i["journal"]["log_heads"].get(id.as_str()?))
}

pub(super) fn bind(
    i: &Value,
    ctx: &Value,
    evidence: &checkpoint::ProofEvidence,
    cp: &Value,
    tid: &Value,
    proof: &Value,
    opening: Option<&Value>,
    budget: &mut u64,
) -> Result<(), String> {
    let tea = &i["trusted_epoch_anchor"];
    let q = &cp["payload"];
    let seq = q["seq"].as_u64().ok_or(FRAME)?;
    let hi = confirmed(i, tid, FRAME)?;
    let mut ceiling = active_height(i, &tea["checkpoint_txid"], FRAME)?;
    let mut lid = &tea["predecessor_log_id"];
    let mut outpoint = Some(tea["genesis_seal_outpoint"].clone());
    let mut denials = Some(tea["predecessor_terminal_denials_root"].clone());
    let mut visited = HashSet::new();
    let mut cold = suffix(ctx, tea).1.iter();
    let mut child_epoch: Option<&Value> = None;
    let anchor_id = &tea["checkpoint_txid"];
    let anchor_seal = &tea["genesis_seal_outpoint"]["txid"];
    require(
        &q["prev_log_outpoint"]["txid"] != anchor_id
            && &q["prev_log_outpoint"]["txid"] != anchor_seal,
        FRAME,
    )?;
    let (terminal_seq, terminal_txid, terminal_state, terminal_root) = loop {
        let id = lid.as_str().ok_or(FRAME)?;
        require(visited.insert(id), FRAME)?;
        if closure(i, "log", id) == Some("LOG_COMPROMISED") {
            return Err("LOG_COMPROMISED".into());
        }
        let direct = lid == &q["log_id"] && outpoint.as_ref().is_some_and(|op| op["txid"] == *tid);
        let hop = cold.next();
        if let Some(hop) = hop {
            let env = &hop["checkpoint"];
            let h = &env["payload"];
            let txid = &hop["checkpoint_txid"];
            let height = confirmed(i, txid, FRAME)?;
            require(
                h["log_id"] == id
                    && h["terminal"] == true
                    && h["role"] == q["role"]
                    && h["issuer"]["name"] == tea["issuer_name"]
                    && h["issuer"]["registration"] == tea["issuer_registration"]
                    && h["network"] == q["network"]
                    && h["genesis"] == q["genesis"]
                    && height <= ceiling
                    && h["handover_next_vout"] == 1
                    && outpoint
                        .as_ref()
                        .is_none_or(|op| *op == json!({"txid":txid,"vout":1}))
                    && denials.as_ref().is_none_or(|d| d == &h["denials_root"]),
                FRAME,
            )?;
            ingress(i, env, "seallink-log-checkpoint/1").map_err(|_| FRAME)?;
            checkpoint::verify_layout(&i["chain"], env, txid)?;
            checkpoint::lookup_scoped_freeze(i, env, height, evidence)?;
            let tx = &i["chain"]["txs"][txid.as_str().ok_or(FRAME)?];
            ledger::witness_profile(&i["chain"], tx)?;
            checkpoint::verify_terminal_spine(i, h, txid, budget, &[anchor_id, anchor_seal, txid])?;
            if let Some(child) = child_epoch {
                let mut identity = child.clone();
                identity["predecessor_terminal_denials_root"] = h["denials_root"].clone();
                require(checkpoint::id(&identity) == child["log_id"], FRAME)?;
            }
            ceiling = height;
            if lid == &q["log_id"] {
                break (
                    h["seq"].as_u64().ok_or(FRAME)?,
                    txid,
                    json!(checkpoint::sid(h)),
                    &h["checkpoints_root"],
                );
            }
            child_epoch = Some(h);
            lid = &h["predecessor_log_id"];
            outpoint = Some(h["genesis_seal_outpoint"].clone());
            denials = h.get("predecessor_terminal_denials_root").cloned();
        } else if direct {
            require(
                q["terminal"] == true
                    && q["handover_next_vout"] == 1
                    && hi <= ceiling
                    && outpoint.as_ref().is_some_and(|o| o["vout"] == 1)
                    && denials.as_ref().is_none_or(|d| d == &q["denials_root"]),
                FRAME,
            )?;
            ceiling = hi;
            break (seq, tid, json!(checkpoint::sid(q)), &q["checkpoints_root"]);
        } else {
            let b = saved(i, lid).ok_or(FRAME)?;
            let txid = &b["checkpoint_txid"];
            let height = b["confirmed_height"].as_u64().ok_or(FRAME)?;
            require(
                b["terminal"] == true
                    && b["role"] == q["role"]
                    && b["issuer_name"] == tea["issuer_name"]
                    && b["issuer_registration"] == tea["issuer_registration"]
                    && b["log_root_height"] == tea["log_root_height"]
                    && b["block_hash"]
                        .as_str()
                        .is_some_and(|bh| i["chain"]["blocks"][bh] == height)
                    && height <= ceiling
                    && b["handover_next_outpoint"] == json!({"txid":txid,"vout":1})
                    && outpoint
                        .as_ref()
                        .is_none_or(|op| *op == b["handover_next_outpoint"])
                    && denials.as_ref().is_none_or(|d| d == &b["denials_root"]),
                FRAME,
            )?;
            ceiling = height;
            if lid == &q["log_id"] {
                break (
                    b["max_seq"].as_u64().ok_or(FRAME)?,
                    txid,
                    b["checkpoint_state_id"].clone(),
                    &b["checkpoints_root"],
                );
            }
            lid = &b["predecessor_log_id"];
            outpoint = None;
            denials = None;
        }
    };
    require(hi <= ceiling && seq <= terminal_seq, FRAME)?;
    if seq == terminal_seq {
        require(
            tid == terminal_txid && terminal_state == checkpoint::sid(q),
            FRAME,
        )?;
    } else {
        checkpoint::inclusion(
            proof,
            seq,
            &checkpoint::sid(q),
            terminal_seq - 1,
            terminal_root,
        )?;
    }
    checkpoint::verify_historical_spine(
        i,
        cp,
        tid,
        opening,
        budget,
        &[anchor_id, anchor_seal, terminal_txid],
    )?;
    Ok(())
}
