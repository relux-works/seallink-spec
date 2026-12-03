//! Anchored epoch headers, non-retroactive key breaks and the live seal spine.
use super::*;
fn ud(v: &Value) -> Result<u64, String> {
    v.as_u64().ok_or_else(|| FRAME.into())
}
fn op(i: &Value) -> Value {
    json!({"txid":i["prev_txid"],"vout":i["prev_vout"]})
}
fn id(p: &Value) -> String {
    let mut fields = json!({"genesis":p["genesis"],"genesis_seal_outpoint":p["genesis_seal_outpoint"],
        "issuer_name":p["issuer"]["name"],"issuer_registration":p["issuer"]["registration"],
        "network":p["network"],"role":p["role"]});
    if !p["predecessor_log_id"].is_null() {
        fields["predecessor_log_id"] = p["predecessor_log_id"].clone();
        fields["predecessor_terminal_denials_root"] =
            p["predecessor_terminal_denials_root"].clone();
    }
    hex::encode(crypto::tagged("seallink-log-id/1", &crypto::jcs(&fields)))
}
fn sid(p: &Value) -> String {
    let mut q = p.clone();
    if let Some(m) = q.as_object_mut() {
        m.remove("prev_log_outpoint");
    }
    crypto::object_id(&q)
}
fn txout<'a>(chain: &'a Value, op: &Value) -> Result<&'a Value, String> {
    ledger::output(
        &chain["txs"][op["txid"].as_str().ok_or(FRAME)?],
        ud(&op["vout"])?,
    )
    .ok_or_else(|| FRAME.into())
}
fn verify_layout(c: &Value, cp: &Value, id: &Value) -> Result<(), String> {
    let t = &c["txs"][id.as_str().ok_or(FRAME)?];
    let frame = ledger::frame_from_tx(t)?;
    let out = ledger::output(t, 0).ok_or(FRAME)?;
    require(
        out["value_sat"] == 0
            && ledger::decode_frame(
                &hex::decode(out["script_pubkey_hex"].as_str().ok_or(FRAME)?).map_err(|_| FRAME)?,
            )? == frame
            && frame["action"] == "0x14"
            && frame["commitment"] == crypto::object_id(cp),
        FRAME,
    )?;
    let p = &cp["payload"];
    let out1 = ledger::output(t, 1);
    for (n, o) in t["outputs"].as_object().into_iter().flatten() {
        require(
            n.parse::<usize>().is_ok()
                && o["script_pubkey_hex"]
                    .as_str()
                    .is_some_and(|s| hex::decode(s).is_ok()),
            FRAME,
        )?;
    }
    if p["terminal"] == false || !p["handover_next_policy"].is_null() {
        let next = if p["terminal"] == false {
            &p["next_log_policy"]
        } else {
            &p["handover_next_policy"]
        };
        let spk = hex::encode(ledger::compile(next)?.0);
        require(out1.is_some_and(|o| o["script_pubkey_hex"] == spk), FRAME)?;
    } else {
        let len = t["outputs"]
            .as_object()
            .map(|m| m.len())
            .or_else(|| t["outputs"].as_array().map(|a| a.len()))
            .ok_or(FRAME)?;
        require(
            len == 1 || (len <= 3 && out1.is_some_and(|o| o["script_pubkey_hex"] == "51024e73")),
            FRAME,
        )?;
    }
    Ok(())
}
fn spine(i: &Value, p: &Value, txid: &Value, seq: u64) -> Result<(), String> {
    let chain = &i["chain"];
    let genesis = &p["genesis_seal_outpoint"];
    let mut current = p["prev_log_outpoint"].clone();
    let mut spender = txid.clone();
    let mut visited = HashSet::new();
    let mut left = i["max_total_0x14_steps"]
        .as_u64()
        .unwrap_or(16384)
        .min(16384);
    for remaining in (1..=seq).rev() {
        require(left > 0, FRAME)?;
        left -= 1;
        let parent_id = current["txid"].as_str().ok_or(FRAME)?;
        require(visited.insert(parent_id.to_owned()), FRAME)?;
        let tx = &chain["txs"][spender.as_str().ok_or(FRAME)?];
        let parent = &chain["txs"][parent_id];
        let h = ud(&tx["confirmed_height"])?;
        let ph = ud(&parent["confirmed_height"])?;
        require(
            ph < h
                && tx["inputs"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| op(x) == current)),
            FRAME,
        )?;
        let out = txout(chain, &current)?;
        require(
            out["script_pubkey_hex"] != "51024e73"
                && out.get("spent_by_txid").is_none_or(|v| v == &spender),
            FRAME,
        )?;
        ledger::witness_profile(chain, tx)?;
        ledger::funding_heights(chain, tx, h, &[])?;
        if remaining > 1 {
            let zero = ledger::output(parent, 0).ok_or(FRAME)?;
            let script =
                hex::decode(zero["script_pubkey_hex"].as_str().ok_or(FRAME)?).map_err(|_| FRAME)?;
            let frame = ledger::decode_frame(&script)?;
            require(
                zero["value_sat"] == 0
                    && frame["action"] == "0x14"
                    && ledger::frame_from_tx(parent)? == frame,
                FRAME,
            )?;
        }
        if remaining == 1 {
            require(current == *genesis, FRAME)?;
            ledger::witness_profile(chain, parent)?;
            if let Some(seal) = i.get("genesis_seal") {
                require(
                    seal["txid"] == current["txid"]
                        && seal["vout"] == current["vout"]
                        && out["script_pubkey_hex"]
                            == hex::encode(ledger::compile(&seal["script_policy"])?.0),
                    FRAME,
                )?;
            }
            return Ok(());
        }
        require(
            current != *genesis
                && current["vout"] == 1
                && ledger::frame_from_tx(parent)?["action"] == "0x14",
            FRAME,
        )?;
        let mut candidates = parent["inputs"]
            .as_array()
            .ok_or(FRAME)?
            .iter()
            .map(op)
            .filter(|v| {
                if remaining == 2 {
                    return v == genesis;
                }
                v["vout"] == 1
                    && v["txid"].as_str().is_some_and(|id| {
                        ledger::frame_from_tx(&chain["txs"][id])
                            .is_ok_and(|f| f["action"] == "0x14")
                    })
            });
        let next = candidates.next().ok_or(FRAME)?;
        require(candidates.next().is_none(), FRAME)?;
        spender = current["txid"].clone();
        current = next;
    }
    Err(FRAME.into())
}
pub(super) fn lookup_frozen(i: &Value, env: &Value, h: u64) -> Result<Option<u64>, String> {
    let p = &env["payload"];
    let pin = &p["issuer"];
    let mut a = i.clone();
    a["name"] = pin["name"].clone();
    a["expected_registration"] = pin["registration"].clone();
    a["expected_owner_policy"] = pin["owner_policy"].clone();
    a["at_height"] = json!(h);
    a["check_role"] = p["role"].clone();
    a["presented_role_policy"] = pin["role_policy"].clone();
    let breaks = crate::origin::breaks(&a)?;
    require(
        env["signatures"]["policy"] == pin["role_policy"]
            && crypto::check_set(&env["signatures"], &crypto::signing_digest(p), i),
        "WIRE_SIGNATURE",
    )?;
    let mut earliest = None;
    for (u, f) in breaks {
        let prev = &u["prev_input"];
        let mut b = json!({"type":"seallink-credential-break/1","genesis":p["genesis"],"issuer":{"name":pin["name"],"registration":pin["registration"]},"role":"log_seal","h_c":f["h_c"],"name_input":{"txid":prev["txid"],"vout":prev["vout"]}});
        let mut matches = f["commitment"] == hex::encode(crypto::signing_digest(&b));
        b["log_id"] = p["log_id"].clone();
        matches |= f["commitment"] == hex::encode(crypto::signing_digest(&b));
        if matches {
            let cut = ud(&f["h_c"])?;
            earliest = Some(earliest.map_or(cut, |c: u64| c.min(cut)));
        }
    }
    if earliest.is_some_and(|cut| h >= cut) {
        return Err("CRED_ISSUER_CLOSED".into());
    }
    Ok(earliest)
}
pub(super) fn verify(i: &Value) -> Outcome {
    let env = &i["checkpoint"];
    let p = &env["payload"];
    let txid = &i["checkpoint_txid"];
    let chainview = &i["chain"];
    let seq = ud(&p["seq"])?;
    require((1..=4096).contains(&seq), FRAME)?;
    ingress(i, env, "seallink-log-checkpoint/1")?;
    chain(i, p)?;
    let lid = p["log_id"].as_str().ok_or(FRAME)?;
    let pred = p["predecessor_log_id"].as_str();
    let existing = i["journal"]["initial_entries"]
        .as_array()
        .into_iter()
        .flatten()
        .rev()
        .find(|e| e["kind"] == "log-head" && e["body"]["log_id"] == lid)
        .map(|e| &e["body"])
        .unwrap_or(&i["journal"]["log_heads"][lid]);
    if closure(i, "log", lid).is_some() || pred.is_some_and(|s| closure(i, "log", s).is_some()) {
        return Err("LOG_COMPROMISED".into());
    }
    if pred.is_none() || seq == 1 {
        require(id(p) == lid, FRAME)?;
    }
    if pred.is_none() {
        require(i.get("expected_log_id").is_none_or(|v| v == lid), FRAME)?;
    }
    let mut expected = pred;
    let mut seen = HashSet::from([lid]);
    let mut child = p;
    let tea = &i["trusted_epoch_anchor"];
    for hop in i["predecessor_chain"].as_array().into_iter().flatten() {
        let older = &hop["checkpoint"]["payload"];
        let parent_id = older["log_id"].as_str().ok_or(FRAME)?;
        require(expected == Some(parent_id) && seen.insert(parent_id), FRAME)?;
        if closure(i, "log", parent_id).is_some() {
            return Err("LOG_COMPROMISED".into());
        }
        require(
            older["terminal"] == true
                && !older["handover_next_policy"].is_null()
                && older["role"] == child["role"]
                && older["issuer"]["name"] == child["issuer"]["name"]
                && older["issuer"]["registration"] == child["issuer"]["registration"]
                && child["genesis_seal_outpoint"]
                    == json!({"txid":hop["checkpoint_txid"],"vout":1})
                && (child["seq"] != 1
                    || child["predecessor_terminal_denials_root"] == older["denials_root"]),
            FRAME,
        )?;
        if tea["log_id"] == parent_id {
            require(
                tea["checkpoint_txid"] == hop["checkpoint_txid"]
                    && tea["checkpoint_state_id"] == sid(older)
                    && tea["denials_root"] == older["denials_root"]
                    && tea["issuer_name"] == older["issuer"]["name"]
                    && tea["issuer_registration"] == older["issuer"]["registration"]
                    && tea["genesis_seal_outpoint"] == older["genesis_seal_outpoint"],
                FRAME,
            )?;
        }
        verify_layout(chainview, &hop["checkpoint"], &hop["checkpoint_txid"])?;
        expected = older["predecessor_log_id"].as_str();
        child = older;
    }
    if seq == 1 {
        require(
            p["cumulative_entries_count"] == p["batch_count"]
                && p["checkpoints_root"]
                    == hex::encode(crypto::tagged("seallink-log-ckpt-empty/1", &[]))
                && p["prev_log_outpoint"] == p["genesis_seal_outpoint"]
                && (pred.is_none() || p["denials_root"] == p["predecessor_terminal_denials_root"]),
            FRAME,
        )?;
    }
    if p["batch_count"] == 0 {
        require(
            p["batch_root"] == hex::encode(crypto::tagged("seallink-batch-empty/1", &[])),
            FRAME,
        )?;
    }
    let h = confirmed(i, txid, "CRED_ANCHOR_MISSING")?;
    verify_layout(chainview, env, txid)?;
    if let Some(max) = existing["max_seq"].as_u64() {
        require(
            existing
                .get("issuer_name")
                .is_none_or(|v| v == &p["issuer"]["name"])
                && existing
                    .get("issuer_registration")
                    .is_none_or(|v| v == &p["issuer"]["registration"]),
            FRAME,
        )?;
        if max == seq && existing["checkpoint_state_id"] != sid(p) {
            return Err("LOG_COMPROMISED".into());
        }
        if max == seq && existing["checkpoint_txid"] != *txid {
            return incomplete("stateful same-sequence RBF recovery");
        }
        if max > seq && i["is_head"] != false {
            return Err(FRAME.into());
        }
        if seq == max + 1 {
            require(
                existing["terminal"] != true
                    && p["prev_checkpoint_id"] == existing["checkpoint_state_id"]
                    && p["prev_log_outpoint"] == existing["next_log_outpoint"],
                FRAME,
            )?;
        }
    }
    if !tea.is_null() && (p["log_id"] == tea["log_id"] || p["predecessor_log_id"] == tea["log_id"])
    {
        require(
            p["issuer"]["name"] == tea["issuer_name"]
                && p["issuer"]["registration"] == tea["issuer_registration"],
            FRAME,
        )?;
        if p["predecessor_log_id"] == tea["log_id"] {
            require(
                p["genesis_seal_outpoint"] == json!({"txid":tea["checkpoint_txid"],"vout":1})
                    && (seq != 1 || p["predecessor_terminal_denials_root"] == tea["denials_root"]),
                FRAME,
            )?;
        }
        let anchor_tx = &chainview["txs"][tea["checkpoint_txid"].as_str().ok_or(FRAME)?];
        require(ledger::frame_from_tx(anchor_tx)?["action"] == "0x14", FRAME)?;
    }
    if !tea.is_null() || pred.is_some() || !existing.is_null() {
        return incomplete("stateful RBF, epoch-anchor or authenticated predecessor handover");
    }
    spine(i, p, txid, seq)?;
    let frozen = lookup_frozen(i, env, h)?;
    if (p["terminal"] == false || !p["handover_next_policy"].is_null()) && i["is_head"] != false {
        let next = txout(chainview, &json!({"txid":txid,"vout":1}))?;
        if let Some(s) = next["spent_by_txid"].as_str() {
            let spend = &chainview["txs"][s];
            let sh = spend["confirmed_height"].as_u64();
            let maturity = i["operator_min_depth"]
                .as_u64()
                .unwrap_or(1)
                .max(i["required_depth"].as_u64().unwrap_or(1));
            let grace = sh.is_some_and(|n| {
                chainview["tip_height"]
                    .as_u64()
                    .is_some_and(|tip| tip >= n && tip - n + 1 < maturity)
            }) || spend["in_mempool"] == true;
            require(
                frozen.is_some_and(|cut| sh.is_none_or(|n| n >= cut))
                    || grace && ledger::frame_from_tx(spend).is_ok_and(|f| f["action"] == "0x14"),
                FRAME,
            )?;
        } else {
            require(next["absent_from_utxo"] != true || frozen.is_some(), FRAME)?;
        }
    }
    if !i["journal"].is_null()
        || !i["prev_checkpoint"].is_null()
        || !i["reorg_prev_checkpoint"].is_null()
    {
        return incomplete("checkpoint predecessor/root assertions and durable head update");
    }
    if i.get("expect_journal_writes").is_some_and(|v| v != 0)
        || i.get("expect_cumulative_entries_count")
            .is_some_and(|v| v != &p["cumulative_entries_count"])
        || i.get("expect_log_head_txid").is_some()
        || i.get("expect_peaks_len").is_some()
        || i["expect_closure_written"] == true
    {
        return Err("RUNNER_ASSERTION: checkpoint state".into());
    }
    Ok("ADMIT")
}
