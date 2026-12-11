//! Anchored epoch headers, non-retroactive key breaks and the live seal spine.
use super::*;
fn ud(v: &Value) -> Result<u64, String> {
    v.as_u64().ok_or_else(|| FRAME.into())
}
fn op(i: &Value) -> Value {
    json!({"txid":i["prev_txid"],"vout":i["prev_vout"]})
}
pub(super) fn id(p: &Value) -> String {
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
pub(super) fn sid(p: &Value) -> String {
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
pub(super) fn verify_layout(c: &Value, cp: &Value, id: &Value) -> Result<(), String> {
    let t = &c["txs"][id.as_str().ok_or(FRAME)?];
    verify_commitment(t, cp)?;
    verify_successor_outputs(t, &cp["payload"])
}
pub(super) fn verify_commitment(t: &Value, cp: &Value) -> Result<(), String> {
    let out = ledger::output(t, 0).ok_or(FRAME)?;
    let frame = ledger::frame_from_tx(t)?;
    require(
        out["value_sat"] == 0
            && ledger::decode_frame(
                &hex::decode(out["script_pubkey_hex"].as_str().ok_or(FRAME)?).map_err(|_| FRAME)?,
            )? == frame
            && frame["action"] == "0x14"
            && frame["commitment"] == crypto::object_id(cp),
        FRAME,
    )
}
pub(super) fn verify_successor_outputs(t: &Value, p: &Value) -> Result<(), String> {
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
fn spine(
    i: &Value,
    p: &Value,
    txid: &Value,
    seq: u64,
    stop: &Value,
    left: &mut u64,
) -> Result<u64, String> {
    spine_bounded(i, p, txid, seq, stop, left, &[])
}
fn spine_bounded(
    i: &Value,
    p: &Value,
    txid: &Value,
    seq: u64,
    stop: &Value,
    left: &mut u64,
    forbidden: &[&Value],
) -> Result<u64, String> {
    let chain = &i["chain"];
    let genesis = &p["genesis_seal_outpoint"];
    let mut current = p["prev_log_outpoint"].clone();
    let mut spender = txid.clone();
    let mut visited = HashSet::new();
    // When an active-chain walk encounters the root's first checkpoint its
    // confirmed height independently constrains the policy or journal pin.
    let check_stop_height = |at: &Value| -> Result<(), String> {
        if p.get("predecessor_log_id").is_none() && stop["seq"] == 1 {
            require(stop["log_root_height"] == *at, FRAME)?;
        }
        Ok(())
    };
    if stop["checkpoint_txid"] == *txid {
        check_stop_height(&chain["txs"][txid.as_str().ok_or(FRAME)?]["confirmed_height"])?;
        require(
            seq == ud(&stop["seq"])?
                && p["terminal"] == stop["terminal"]
                && sid(p) == stop["checkpoint_state_id"],
            FRAME,
        )?;
        return ud(&stop["log_root_height"]);
    }
    for remaining in (1..=seq).rev() {
        require(*left > 0, FRAME)?;
        *left -= 1;
        require(!forbidden.contains(&&current["txid"]), FRAME)?;
        let parent_id = current["txid"].as_str().ok_or(FRAME)?;
        require(visited.insert(parent_id.to_owned()), FRAME)?;
        let tx = &chain["txs"][spender.as_str().ok_or(FRAME)?];
        let parent = &chain["txs"][parent_id];
        let h = ud(&tx["confirmed_height"])?;
        let ph = ud(&parent["confirmed_height"])?;
        require(
            ph <= h
                && chain["blocks"][parent["block_hash"].as_str().ok_or(FRAME)?] == ph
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
        if remaining > 1 {
            for b in i["journal"]["log_heads"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .chain(
                    i["journal"]["initial_entries"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|e| e["kind"] == "log-head")
                        .map(|e| &e["body"]),
                )
            {
                if b["checkpoint_txid"] == current["txid"] {
                    require(b["log_id"] == p["log_id"] && b["terminal"] != true, FRAME)?;
                }
            }
        }
        if current["txid"] == stop["checkpoint_txid"] {
            check_stop_height(&parent["confirmed_height"])?;
            require(
                current["vout"] == 1
                    && stop.get("next_log_outpoint").is_none_or(|o| o == &current)
                    && stop["terminal"] == false
                    && ud(&stop["seq"])? + 1 == remaining
                    && out["script_pubkey_hex"]
                        == hex::encode(ledger::compile(&stop["next_log_policy"])?.0),
                FRAME,
            )?;
            return ud(&stop["log_root_height"]);
        }
        if remaining == 1 {
            require(current == *genesis && stop.is_null(), FRAME)?;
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
            return Ok(h);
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
pub(super) fn verify_terminal_spine(
    i: &Value,
    p: &Value,
    txid: &Value,
    left: &mut u64,
    forbidden: &[&Value],
) -> Result<(), String> {
    let seq = ud(&p["seq"])?;
    require((1..=4096).contains(&seq) && p["terminal"] == true, FRAME)?;
    spine_bounded(i, p, txid, seq, &Value::Null, left, forbidden).map(drop)
}
pub(super) fn verify_historical_spine(
    i: &Value,
    cp: &Value,
    txid: &Value,
    opening: Option<&Value>,
    left: &mut u64,
    forbidden: &[&Value],
) -> Result<(), String> {
    let p = &cp["payload"];
    let seq = ud(&p["seq"])?;
    require(
        (1..=4096).contains(&seq) && (seq < 4096 || p["terminal"] == true),
        FRAME,
    )?;
    // The historical opening belongs to this proof and is pinned by the epoch ID.
    let mut identity = p.clone();
    if let Some(root) = opening {
        identity["predecessor_terminal_denials_root"] = root.clone();
    }
    require(id(&identity) == p["log_id"], FRAME)?;
    spine_bounded(i, p, txid, seq, &Value::Null, left, forbidden).map(drop)
}
#[derive(Clone)]
pub(super) struct ProofEvidence {
    pub(super) admission: bool,
    pub(super) log_root_height: u64,
    pub(super) lineage: Vec<String>,
}
pub(super) fn lookup_scoped_freeze(
    i: &Value,
    env: &Value,
    h: u64,
    evidence: &ProofEvidence,
) -> Result<Option<u64>, String> {
    frozen_with(i, env, h, evidence, &mut Vec::new())
}
fn frozen_with(
    i: &Value,
    env: &Value,
    h: u64,
    evidence: &ProofEvidence,
    closures: &mut Vec<Value>,
) -> Result<Option<u64>, String> {
    let p = &env["payload"];
    let pin = &p["issuer"];
    let mut a = i.clone();
    a["name"] = pin["name"].clone();
    a["expected_registration"] = pin["registration"].clone();
    a["expected_owner_policy"] = pin["owner_policy"].clone();
    a["at_height"] = json!(h);
    a.as_object_mut().unwrap().remove("check_role");
    if evidence.admission {
        let resolved = crate::origin::resolve(&a)?;
        if let Some(floor) = resolved.segment_start {
            require(
                i["require_custody_chain"] == false && evidence.log_root_height >= floor,
                "NAME_WRITER_UNVERIFIED",
            )?;
        }
    }
    let breaks = crate::origin::checkpoint_breaks(&a, env, p["role"].as_str().ok_or(FRAME)?, pin)?;
    let mut earliest = None;
    let root_in_scope =
        |floor: Option<u64>| floor.is_none_or(|floor| evidence.log_root_height >= floor);
    for observation in breaks {
        let (u, f) = (&observation.update, &observation.frame);
        let prev = &u["prev_input"];
        let mut b = json!({"type":"seallink-credential-break/1","genesis":p["genesis"],"issuer":{"name":pin["name"],"registration":pin["registration"]},"role":"log_seal","h_c":f["h_c"],"name_input":{"txid":prev["txid"],"vout":prev["vout"]}});
        let mut matches = f["commitment"] == hex::encode(crypto::signing_digest(&b));
        let mut matched = None;
        for lid in &evidence.lineage {
            b["log_id"] = json!(lid);
            if f["commitment"] == hex::encode(crypto::signing_digest(&b)) {
                matches = true;
                matched = Some(lid);
                break;
            }
        }
        if matches && root_in_scope(observation.segment_start) {
            let cut = ud(&f["h_c"])?;
            earliest = Some(earliest.map_or(cut, |c: u64| c.min(cut)));
            let mut subject = json!({"subject_kind":"log_seal","name":pin["name"],"registration":pin["registration"],"cutoff_height":cut});
            if let Some(floor) = observation.segment_start {
                subject["min_log_root_height"] = json!(floor);
            }
            if let Some(lid) = matched {
                subject["log_id"] = json!(lid);
            }
            closures.push(json!({"subject":subject,"cause":"CRED_ISSUER_CLOSED","observed_at":i["chain"]["now"],"observed_height":i["chain"]["tip_height"]}));
        }
    }
    for b in i["journal"]["initial_entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["kind"] == "closure")
        .map(|e| &e["body"])
        .chain(
            i["journal"]["closures"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values()),
        )
    {
        let q = &b["subject"];
        if b["cause"] == "CRED_ISSUER_CLOSED"
            && q["subject_kind"] == "log_seal"
            && q["name"] == pin["name"]
            && q["registration"] == pin["registration"]
            && q["log_id"]
                .as_str()
                .is_none_or(|lid| evidence.lineage.iter().any(|id| id == lid))
            && root_in_scope(q.get("min_log_root_height").map(ud).transpose()?)
        {
            let cut = ud(&q["cutoff_height"])?;
            earliest = Some(earliest.map_or(cut, |v: u64| v.min(cut)));
        }
    }
    if earliest.is_some_and(|cut| h >= cut) {
        return Err("CRED_ISSUER_CLOSED".into());
    }
    Ok(earliest)
}
pub(super) fn verify(i: &Value) -> Outcome {
    let mut budget = i["max_total_0x14_steps"]
        .as_u64()
        .unwrap_or(16384)
        .min(16384);
    verify_journal(i, &mut budget, &mut None)
}
pub(super) fn verify_journal(
    i: &Value,
    left: &mut u64,
    j: &mut Option<journal::Journal>,
) -> Outcome {
    verify_journal_evidence(i, left, j).map(|_| "ADMIT")
}
pub(super) fn verify_journal_evidence(
    i: &Value,
    left: &mut u64,
    j: &mut Option<journal::Journal>,
) -> Result<ProofEvidence, String> {
    check_checkpoint_input(i)?;
    if let Some(current) = j {
        current.check(false)?;
    } else if !i["journal"].is_null() {
        *j = Some(journal::Journal::from_seed(&i["journal"], i)?);
    }
    // Stage predecessor-head writes; presenter proof failure cannot advance a partial chain.
    let before = j.as_ref().map_or(0, |j| j.pos);
    let mut staged = j.clone();
    let result = verify_body(i, left, &mut staged, false, false, false);
    finish_journal(j, staged, &result)?;
    if let Some(want) = i["expect_closure_written"].as_bool() {
        let written = j.as_ref().is_some_and(|j| {
            j.domain_seed()["initial_entries"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|e| e["kind"] == "closure" && e["pos"].as_u64().is_some_and(|p| p > before))
        });
        if want != written {
            return Err("RUNNER_ASSERTION: expect_closure_written".into());
        }
    }
    result
}
pub(super) fn verify_proof(i: &Value, left: &mut u64) -> Outcome {
    verify_read_only(i, left, false, false, false).map(|_| "ADMIT")
}
pub(super) fn verify_proof_evidence(i: &Value, left: &mut u64) -> Result<ProofEvidence, String> {
    verify_read_only(i, left, true, false, false)
}
// Mode 3 authenticates the challenged successor to prove a forbidden denial-state
// change at a handover; admitting that successor as a normal head still refuses it.
pub(super) fn verify_challenged_denials(
    i: &Value,
    left: &mut u64,
) -> Result<ProofEvidence, String> {
    verify_read_only(i, left, true, true, false)
}
fn check_checkpoint_input(i: &Value) -> Result<(), String> {
    let cp = &i["checkpoint"];
    ingress(i, cp, "seallink-log-checkpoint/1")?;
    let p = &cp["payload"];
    network_binding(i, p)?;
    let seq = ud(&p["seq"])?;
    require(
        (1..=4096).contains(&seq) && (seq < 4096 || p["terminal"] == true),
        FRAME,
    )?;
    ledger::observation(i).map(drop)
}

fn verify_read_only(
    i: &Value,
    left: &mut u64,
    historical_proof: bool,
    prove_denial_fraud: bool,
    reorg_replacement: bool,
) -> Result<ProofEvidence, String> {
    check_checkpoint_input(i)?;
    if !i["journal"].is_null() {
        journal::continuity(&i["journal"], i)?;
    }
    verify_body(
        i,
        left,
        &mut None,
        historical_proof,
        prove_denial_fraud,
        reorg_replacement,
    )
}

fn verify_body(
    i: &Value,
    left: &mut u64,
    j: &mut Option<journal::Journal>,
    historical_proof: bool,
    prove_denial_fraud: bool,
    reorg_replacement: bool,
) -> Result<ProofEvidence, String> {
    let presented_id = i["checkpoint"]["payload"]["log_id"].as_str().ok_or(FRAME)?;
    require(
        closure(i, "log", presented_id) != Some("LOG_COMPROMISED"),
        "LOG_COMPROMISED",
    )?;
    let pos = j.as_ref().map_or(0, |j| j.pos);
    let tea = &i["trusted_epoch_anchor"];
    if !tea.is_null() {
        wire::schema("schemas/log.schema.json#/$defs/TrustedEpochAnchor", tea)
            .map_err(|_| FRAME)?;
        if tea["seq"] == 1 {
            require(
                tea["checkpoints_root"]
                    == hex::encode(crypto::tagged("seallink-log-ckpt-empty/1", &[])),
                FRAME,
            )?;
        }
        if tea.get("predecessor_log_id").is_some()
            && tea["predecessor_log_id"] != tea["root_log_id"]
        {
            require(tea["ancestor_log_ids"].is_array(), FRAME)?;
        }
        if let Some(ancestors) = tea["ancestor_log_ids"].as_array() {
            require(
                ancestors.first() == Some(&tea["root_log_id"])
                    && ancestors.last() == Some(&tea["predecessor_log_id"])
                    && !ancestors.contains(&tea["log_id"]),
                FRAME,
            )?;
        }
        require(
            (tea["root_log_id"] == tea["log_id"]) == tea.get("predecessor_log_id").is_none(),
            FRAME,
        )?;
    }
    let mut hops: Vec<&Value> = i["predecessor_chain"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    if let Some(prev) = i.get("predecessor_terminal_checkpoint") {
        require(hops.is_empty(), FRAME)?;
        hops.push(prev);
    }
    require(hops.len() <= 64, FRAME)?;
    if !tea.is_null() {
        let anchor_id = &tea["log_id"];
        require(
            &i["checkpoint"]["payload"]["log_id"] != anchor_id || hops.is_empty(),
            FRAME,
        )?;
        if let Some(position) = hops
            .iter()
            .position(|hop| &hop["checkpoint"]["payload"]["log_id"] == anchor_id)
        {
            require(position + 1 == hops.len(), FRAME)?;
        }
    }
    hops.reverse();
    hops.push(i);
    let mut prior = Value::Null;
    let mut ids = Vec::new();
    let mut bound = tea.is_null();
    let mut heads = i["journal"]["log_heads"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    for e in i["journal"]["initial_entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["kind"] == "log-head")
    {
        let b = &e["body"];
        heads.insert(b["log_id"].as_str().ok_or(FRAME)?.into(), b.clone());
    }
    let mut last_body = Value::Null;
    let mut last_evidence = None;
    for opt in hops {
        let cp = &opt["checkpoint"];
        let p = &cp["payload"];
        let txid = &opt["checkpoint_txid"];
        let seq = ud(&p["seq"])?;
        require(
            (1..=4096).contains(&seq) && (seq != 4096 || p["terminal"] == true),
            FRAME,
        )?;
        ingress(i, cp, "seallink-log-checkpoint/1")?;
        require(
            p["network"] == i["checkpoint"]["payload"]["network"]
                && p["genesis"] == i["checkpoint"]["payload"]["genesis"],
            "CHAIN_MISMATCH",
        )?;
        let lid = p["log_id"].as_str().ok_or(FRAME)?;
        require(!ids.contains(&lid), FRAME)?;
        let pred = p["predecessor_log_id"].as_str();
        let same_anchor = tea["log_id"] == lid;
        let existing = heads.get(lid).cloned().unwrap_or(Value::Null);
        let mut root = json!(lid);
        let mut root_height = existing["log_root_height"].as_u64();
        let mut dr = Value::Null;
        let mut stop = Value::Null;
        let mut lineage = ids.clone();
        lineage.push(lid);
        if existing.get("log_id").is_some() {
            require(existing["log_id"] == lid, FRAME)?;
        }
        let mut walk = pred;
        let mut visited = HashSet::new();
        let mut saved_anc = Vec::new();
        while let Some(n) = walk {
            require(visited.insert(n), FRAME)?;
            if closure(i, "log", n) == Some("LOG_COMPROMISED") {
                return Err("LOG_COMPROMISED".into());
            }
            saved_anc.push(n.to_owned());
            if tea["log_id"] == n {
                if let Some(head) = heads.get(n) {
                    require(head["log_root_height"] == tea["log_root_height"], FRAME)?;
                }
                bound = true;
                break;
            }
            if same_anchor {
                break;
            }
            let b = heads.get(n).ok_or(FRAME)?;
            require(
                b["terminal"] == true
                    && b["block_hash"].as_str().is_some_and(|hash| {
                        i["chain"]["blocks"].get(hash) == b.get("confirmed_height")
                    })
                    && b["role"] == p["role"]
                    && (b["max_seq"] != 1
                        || b.get("predecessor_log_id").is_some()
                        || b["log_root_height"] == b["confirmed_height"])
                    && b["log_id"] == n
                    && b["issuer_name"] == p["issuer"]["name"]
                    && b["issuer_registration"] == p["issuer"]["registration"],
                FRAME,
            )?;
            let saved_root = b.get("root_log_id").unwrap_or(&b["log_id"]);
            if let Some(expected_root) = heads
                .get(pred.unwrap_or(n))
                .and_then(|v| v.get("root_log_id"))
            {
                require(saved_root == expected_root, FRAME)?;
            }
            if let Some(height) = root_height {
                require(b["log_root_height"] == height, FRAME)?;
            }
            root_height = Some(ud(&b["log_root_height"])?);
            walk = b["predecessor_log_id"].as_str();
            require(walk.is_some() || saved_root == n, FRAME)?;
        }
        lineage.extend(saved_anc.iter().map(String::as_str));
        if let Some(pred_id) = pred {
            let source = if !prior.is_null() {
                &prior
            } else if tea["log_id"] == pred_id {
                bound = true;
                if tea["terminal"] == true {
                    tea
                } else {
                    let terminal = heads.get(pred_id).ok_or(FRAME)?;
                    require(terminal["max_seq"].as_u64() > tea["seq"].as_u64(), FRAME)?;
                    terminal
                }
            } else {
                heads.get(pred_id).unwrap_or(&Value::Null)
            };
            if same_anchor && prior.is_null() {
                dr = tea["predecessor_terminal_denials_root"].clone();
                root = tea["root_log_id"].clone();
            } else {
                require(
                    source["log_id"] == pred_id
                        && source["terminal"] == true
                        && source["issuer_name"] == p["issuer"]["name"]
                        && source["issuer_registration"] == p["issuer"]["registration"],
                    FRAME,
                )?;
                require(
                    source["role"].as_str().is_none_or(|r| p["role"] == r),
                    FRAME,
                )?;
                let gen = &p["genesis_seal_outpoint"];
                require(
                    gen["txid"] == source["checkpoint_txid"]
                        && gen["vout"] == 1
                        && source["handover_next_policy"].is_object(),
                    FRAME,
                )?;
                let prev_tx = &i["chain"]["txs"][gen["txid"].as_str().ok_or(FRAME)?];
                require(
                    ledger::frame_from_tx(prev_tx)?["action"] == "0x14"
                        && txout(&i["chain"], gen)?["script_pubkey_hex"]
                            == hex::encode(ledger::compile(&source["handover_next_policy"])?.0),
                    FRAME,
                )?;
                let height = ud(&source["log_root_height"])?;
                require(root_height.is_none_or(|value| value == height), FRAME)?;
                root_height = Some(height);
                dr = source["denials_root"].clone();
                root = source
                    .get("root_log_id")
                    .unwrap_or(&source["log_id"])
                    .clone();
            }
            lineage.push(pred_id);
        } else {
            require(prior.is_null(), FRAME)?;
        }
        if seq == 1 && pred.is_some() {
            require(
                dr == p["predecessor_terminal_denials_root"]
                    && ((prove_denial_fraud && std::ptr::eq(i, opt)) || dr == p["denials_root"]),
                FRAME,
            )?;
        }
        let mut identity = p.clone();
        if pred.is_some() {
            identity["predecessor_terminal_denials_root"] = dr;
        }
        require(id(&identity) == lid, FRAME)?;
        if same_anchor {
            require(
                tea["issuer_name"] == p["issuer"]["name"]
                    && tea["issuer_registration"] == p["issuer"]["registration"]
                    && tea["genesis_seal_outpoint"] == p["genesis_seal_outpoint"]
                    && tea["predecessor_log_id"] == p["predecessor_log_id"],
                FRAME,
            )?;
            require(
                seq > ud(&tea["seq"])?
                    || (txid == &tea["checkpoint_txid"]
                        && p["denials_root"] == tea["denials_root"]
                        && p["checkpoints_root"] == tea["checkpoints_root"]),
                FRAME,
            )?;
            require(prior.is_null() || root == tea["root_log_id"], FRAME)?;
            if seq == ud(&tea["seq"])? {
                for k in [
                    "next_log_policy",
                    "next_log_vout",
                    "handover_next_policy",
                    "handover_next_vout",
                ] {
                    require(tea.get(k).is_none_or(|v| p.get(k) == Some(v)), FRAME)?;
                }
            } else {
                require(tea["terminal"] == false, FRAME)?;
            }
            stop = tea.clone();
            bound = true;
            root = tea["root_log_id"].clone();
        }
        let max = existing["max_seq"].as_u64();
        let warm_anchor = !same_anchor
            || existing["tea_verified_at"] == tea["checkpoint_state_id"]
            || (existing["max_seq"] == tea["seq"]
                && [
                    "checkpoint_state_id",
                    "checkpoint_txid",
                    "denials_root",
                    "checkpoints_root",
                ]
                .iter()
                .all(|key| existing[key] == tea[key]));
        let h = (|| {
            let h = active_height(i, txid, "CRED_ANCHOR_MISSING")?;
            verify_layout(&i["chain"], cp, txid)?;
            ledger::witness_profile(&i["chain"], &i["chain"]["txs"][txid.as_str().ok_or(FRAME)?])?;
            check_depth(i, h)?;
            Ok(h)
        })()
        .map_err(|e: String| {
            if !std::ptr::eq(opt, i)
                && matches!(
                    e.as_str(),
                    "CRED_ANCHOR_MISSING" | "CHAIN_DEPTH_INSUFFICIENT"
                )
            {
                FRAME.to_owned()
            } else {
                e
            }
        })?;
        lineage.extend(root.as_str());
        if bound {
            lineage.extend(tea["log_id"].as_str());
            lineage.extend(tea["predecessor_log_id"].as_str());
            lineage.extend(
                tea["ancestor_log_ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str),
            );
        }
        if lineage.iter().any(|id| closure(i, "log", id).is_some()) {
            return Err("LOG_COMPROMISED".into());
        }
        if bound && !tea.is_null() {
            let pinned_height = ud(&tea["log_root_height"])?;
            require(
                root_height.is_none_or(|height| height == pinned_height),
                FRAME,
            )?;
            root_height = Some(pinned_height);
        }
        let mut walked = false;
        let active = existing["block_hash"]
            .as_str()
            .is_some_and(|b| i["chain"]["blocks"].get(b) == existing.get("confirmed_height"));
        if seq == 1 && pred.is_none() && !active && max == Some(1) && tea.is_null() {
            root_height = Some(h);
        }
        let actual_root = match root_height {
            Some(height) => height,
            None if seq == 1 && pred.is_none() => h,
            None => {
                // A cold UTXO walk reaches the root epoch's first checkpoint.
                require(pred.is_none(), FRAME)?;
                walked = true;
                spine(i, p, txid, seq, &stop, left)?
            }
        };
        if seq == 1 && pred.is_none() && (existing["checkpoint_txid"].is_null() || active) {
            require(actual_root == h, FRAME)?;
        }
        require(actual_root > 0 && actual_root <= h, FRAME)?;
        let evidence = ProofEvidence {
            admission: !historical_proof,
            log_root_height: actual_root,
            lineage: lineage.iter().map(|id| (*id).to_owned()).collect(),
        };
        let mut freeze_closures = Vec::new();
        let frozen = match frozen_with(i, cp, h, &evidence, &mut freeze_closures) {
            Err(code) if code == "CRED_ISSUER_CLOSED" => {
                // Only a physically authenticated checkpoint can make a freeze durable.
                if !walked {
                    let mut freeze_stop = stop.clone();
                    if active
                        && max.is_some_and(|n| n < seq)
                        && warm_anchor
                        && (!same_anchor || tea["seq"].as_u64() <= max)
                        && opt.get("reorg_prev_checkpoint").is_none()
                    {
                        freeze_stop = existing.clone();
                        freeze_stop["seq"] = existing["max_seq"].clone();
                    }
                    let walked_height = spine(i, p, txid, seq, &freeze_stop, left)?;
                    if pred.is_none() && (active || existing.is_null()) {
                        require(walked_height == actual_root, FRAME)?;
                    }
                }
                if let Some(journal) = j {
                    for closure in freeze_closures {
                        if h >= ud(&closure["subject"]["cutoff_height"])? {
                            journal.record_closure(&closure)?;
                        }
                    }
                }
                return Err(code);
            }
            result => result?,
        };
        let mut peaks = if (seq - 1).is_power_of_two() {
            json!([p["checkpoints_root"]])
        } else {
            json!([])
        };
        if seq == 1 {
            require(
                prove_denial_fraud
                    || pred.is_some()
                    || p["batch_count"] != 0
                    || fraud::empty_denials(&p["denials_root"]),
                FRAME,
            )?;
            require(
                p["cumulative_entries_count"] == p["batch_count"]
                    && p["prev_log_outpoint"] == p["genesis_seal_outpoint"]
                    && p["checkpoints_root"]
                        == hex::encode(crypto::tagged("seallink-log-ckpt-empty/1", &[])),
                FRAME,
            )?;
        }
        require(
            (p["batch_count"] == 0)
                == (p["batch_root"] == hex::encode(crypto::tagged("seallink-batch-empty/1", &[]))),
            FRAME,
        )?;
        let compromised = |j: &mut Option<journal::Journal>| -> Result<(), String> {
            if let Some(j) = j {
                j.append("closure",&json!({"subject":{"subject_kind":"log","log_id":lid,"role":p["role"]},"cause":"LOG_COMPROMISED","observed_at":i["chain"]["now"],"observed_height":i["chain"]["tip_height"]}))?;
            }
            Err("LOG_COMPROMISED".into())
        };
        let mut checked_anchor_proofs = false;
        if same_anchor {
            let k = ud(&tea["seq"])?;
            let state = tea["checkpoint_state_id"].as_str().ok_or(FRAME)?;
            if seq == k + 1
                && p["prev_log_outpoint"] == json!({"txid":tea["checkpoint_txid"],"vout":1})
            {
                let n = k - 1;
                let peaks = if n == 0 {
                    Some(json!([]))
                } else if n.is_power_of_two() {
                    Some(json!([tea["checkpoints_root"]]))
                } else {
                    None
                };
                let wrong_root = if let Some(peaks) = peaks {
                    next_peaks(&peaks, k, state, &tea["checkpoints_root"])?.1
                        != p["checkpoints_root"]
                } else {
                    false
                };
                if p["prev_checkpoint_id"] != tea["checkpoint_state_id"] || wrong_root {
                    spine(i, p, txid, seq, tea, left)?;
                    compromised(j)?;
                }
            }
            let superseded = active && warm_anchor && max.is_some_and(|max| max >= k);
            if !reorg_replacement
                && !superseded
                && (seq >= k + 2 || seq == k + 1 && (k - 1).count_ones() > 1)
            {
                checked_anchor_proofs = true;
                inclusion(
                    &opt["head_inclusion_proof"],
                    k,
                    state,
                    seq - 1,
                    &p["checkpoints_root"],
                )?;
                if k > 1 || opt.get("head_consistency_proof").is_some() {
                    consistency(
                        &opt["head_consistency_proof"],
                        k - 1,
                        seq - 1,
                        &tea["checkpoints_root"],
                        &p["checkpoints_root"],
                    )?;
                }
            }
        }
        let mut violation = false;
        if historical_proof {
            // A cached head can be an earlier UTXO stop only. Even at equal
            // sequence the fully authenticated observation must agree with its state.
            if let Some(stored_seq) = max {
                require(
                    existing["issuer_name"] == p["issuer"]["name"]
                        && existing["issuer_registration"] == p["issuer"]["registration"],
                    FRAME,
                )?;
                if stored_seq == seq {
                    violation = existing["checkpoint_state_id"] != sid(p);
                    require(
                        violation || !active || existing["checkpoint_txid"] == *txid,
                        FRAME,
                    )?;
                }
            }
            if let Some(max) = max.filter(|n| {
                *n < seq
                    && active
                    && warm_anchor
                    && (!same_anchor || tea["seq"].as_u64().is_some_and(|t| t <= *n))
            }) {
                stop = existing.clone();
                stop["seq"] = json!(max);
            }
        } else if let Some(max) = max {
            require(
                existing["issuer_name"] == p["issuer"]["name"]
                    && existing["issuer_registration"] == p["issuer"]["registration"],
                FRAME,
            )?;
            if max == seq {
                if sid(p) != existing["checkpoint_state_id"] {
                    violation = true;
                }
                require(
                    violation || !active || existing["checkpoint_txid"] == *txid,
                    FRAME,
                )?;
                peaks = existing["checkpoints_peaks"].clone();
            } else if max > seq {
                require(
                    opt["is_head"] == false
                        || frozen.is_some_and(|cut| {
                            existing["confirmed_height"]
                                .as_u64()
                                .is_some_and(|n| n >= cut)
                        }),
                    FRAME,
                )?;
            } else {
                let mut prev_id = existing["checkpoint_txid"].clone();
                if opt.get("reorg_prev_checkpoint").is_some() {
                    let r = &opt["reorg_prev_checkpoint"];
                    let rp = &r["payload"];
                    let rt = &opt["reorg_prev_checkpoint_txid"];
                    require(
                        rp["log_id"] == lid && rp["seq"] == max && rp["role"] == p["role"],
                        FRAME,
                    )?;
                    // Authenticate the replacement independently of the stale journal head.
                    // Its presenter-supplied bytes cannot write a durable closure.
                    let mut auth = i.clone();
                    auth["checkpoint"] = r.clone();
                    auth["checkpoint_txid"] = rt.clone();
                    auth["is_head"] = json!(false);
                    let fields = auth.as_object_mut().ok_or(FRAME)?;
                    fields.remove("journal");
                    fields.remove("head_consistency_proof");
                    fields.remove("head_inclusion_proof");
                    if same_anchor && max < ud(&tea["seq"])? {
                        fields.remove("trusted_epoch_anchor");
                    }
                    fields.retain(|k, _| {
                        !k.starts_with("expect_")
                            && !k.starts_with("reorg_prev_")
                            && !matches!(
                                k.as_str(),
                                "replay_restart_check" | "prev_checkpoint" | "prev_checkpoint_txid"
                            )
                    });
                    if let Some(hops) = fields
                        .get_mut("predecessor_chain")
                        .and_then(Value::as_array_mut)
                    {
                        let skip = hops
                            .iter()
                            .position(|hop| {
                                hop["checkpoint"]["payload"]["log_id"] == rp["predecessor_log_id"]
                            })
                            .unwrap_or(hops.len());
                        hops.drain(..skip);
                    }
                    verify_read_only(&auth, left, false, false, true)
                        .map_err(|_| FRAME.to_owned())?;
                    inclusion(
                        &opt["reorg_prev_checkpoints_proof"],
                        max,
                        &sid(rp),
                        seq - 1,
                        &p["checkpoints_root"],
                    )?;
                    if sid(rp) != existing["checkpoint_state_id"] {
                        // A durable verdict also authenticates the presenting checkpoint's spine.
                        spine(i, p, txid, seq, &stop, left)?;
                        compromised(j)?;
                    }
                    prev_id = rt.clone();
                } else {
                    require(active, FRAME)?;
                }
                let sparse = max > 1
                    && existing["checkpoints_peaks"]
                        .as_array()
                        .is_some_and(|peaks| peaks.is_empty());
                let reorg = opt.get("reorg_prev_checkpoint").is_some();
                let need_path = sparse || seq > max + 1 || reorg;
                if need_path && max > 1 {
                    if reorg {
                        require(opt.get("reorg_prev_consistency_proof").is_some(), FRAME)?;
                    } else {
                        require(
                            opt.get("head_consistency_proof").is_some()
                                || opt.get("reorg_prev_consistency_proof").is_some(),
                            FRAME,
                        )?;
                    }
                }
                if let Some(proof) = opt.get("reorg_prev_consistency_proof") {
                    consistency(
                        proof,
                        max - 1,
                        seq - 1,
                        &existing["checkpoints_root"],
                        &p["checkpoints_root"],
                    )?;
                }
                if need_path {
                    if opt.get("reorg_prev_checkpoint").is_none() {
                        inclusion(
                            &opt["head_inclusion_proof"],
                            max,
                            existing["checkpoint_state_id"].as_str().ok_or(FRAME)?,
                            seq - 1,
                            &p["checkpoints_root"],
                        )?;
                    }
                }
                if seq == max + 1 {
                    if p["prev_checkpoint_id"] != existing["checkpoint_state_id"]
                        || (p["batch_count"] == 0 && p["denials_root"] != existing["denials_root"])
                        || ud(&p["cumulative_entries_count"])?
                            != ud(&existing["cumulative_entries_count"])? + ud(&p["batch_count"])?
                    {
                        violation = true;
                    }
                    let old = &existing["checkpoints_peaks"];
                    if old
                        .as_array()
                        .is_some_and(|xs| xs.len() == (max - 1).count_ones() as usize)
                    {
                        let (new, root) = next_peaks(
                            old,
                            max,
                            existing["checkpoint_state_id"].as_str().ok_or(FRAME)?,
                            &existing["checkpoints_root"],
                        )?;
                        if root != p["checkpoints_root"] {
                            violation = true;
                        }
                        peaks = new;
                    }
                } else {
                    if ud(&p["cumulative_entries_count"])?
                        < ud(&existing["cumulative_entries_count"])? + ud(&p["batch_count"])?
                    {
                        violation = true;
                    }
                }
                if active
                    && warm_anchor
                    && (!same_anchor || bound && stop["seq"].as_u64().is_none_or(|n| n <= max))
                {
                    stop = existing.clone();
                    stop["seq"] = json!(max);
                    stop["checkpoint_txid"] = prev_id.clone();
                    if opt.get("reorg_prev_checkpoint").is_some() {
                        let rp = &opt["reorg_prev_checkpoint"]["payload"];
                        stop["terminal"] = rp["terminal"].clone();
                        stop["next_log_policy"] = rp["next_log_policy"].clone();
                        stop["next_log_outpoint"] = json!({"txid":prev_id,"vout":1});
                    }
                }
            }
        }
        // Every supplied head proof is bound, including optional evidence on cold,
        // consecutive, reorg and policy-upgrade paths.
        if !checked_anchor_proofs
            && (opt.get("head_inclusion_proof").is_some()
                || opt.get("head_consistency_proof").is_some())
        {
            let anchor_seq = tea["seq"].as_u64();
            let anchor_bound = same_anchor
                && tea["terminal"] == false
                && anchor_seq.is_some_and(|k| k < seq && max.is_none_or(|n| k > n));
            let (k, state, old_root) = if anchor_bound {
                (
                    ud(&tea["seq"])?,
                    &tea["checkpoint_state_id"],
                    &tea["checkpoints_root"],
                )
            } else {
                let k = max.filter(|n| *n < seq).ok_or(FRAME)?;
                (
                    k,
                    &existing["checkpoint_state_id"],
                    &existing["checkpoints_root"],
                )
            };
            if let Some(proof) = opt.get("head_inclusion_proof") {
                inclusion(
                    proof,
                    k,
                    state.as_str().ok_or(FRAME)?,
                    seq - 1,
                    &p["checkpoints_root"],
                )?;
            }
            if let Some(proof) = opt.get("head_consistency_proof") {
                consistency(proof, k - 1, seq - 1, old_root, &p["checkpoints_root"])?;
            }
        }
        if [
            "reorg_prev_checkpoint",
            "reorg_prev_checkpoint_txid",
            "reorg_prev_checkpoints_proof",
            "reorg_prev_consistency_proof",
        ]
        .iter()
        .any(|key| opt.get(*key).is_some())
        {
            require(
                max.is_some_and(|n| n < seq) && opt.get("reorg_prev_checkpoint").is_some(),
                FRAME,
            )?;
        }
        if let Some(prev) = opt.get("prev_checkpoint") {
            let pp = &prev["payload"];
            let tid = &opt["prev_checkpoint_txid"];
            require(
                pp["log_id"] == lid
                    && pp["seq"].as_u64() == seq.checked_sub(1)
                    && pp["terminal"] == false
                    && (p["batch_count"] != 0 || pp["denials_root"] == p["denials_root"])
                    && p["prev_checkpoint_id"] == sid(pp)
                    && p["prev_log_outpoint"] == json!({"txid":tid,"vout":1})
                    && ud(&p["cumulative_entries_count"])?
                        == ud(&pp["cumulative_entries_count"])? + ud(&p["batch_count"])?,
                FRAME,
            )?;
            verify_layout(&i["chain"], prev, tid)?;
        }
        if !walked {
            let walked_height = spine(i, p, txid, seq, &stop, left)?;
            if pred.is_none() && (active || existing.is_null()) {
                require(walked_height == actual_root, FRAME)?;
            }
        }
        let latest = std::ptr::eq(opt, i);
        if latest && !bound {
            return Err(FRAME.into());
        }
        if latest
            && opt["is_head"] != false
            && (p["terminal"] == false || !p["handover_next_policy"].is_null())
        {
            let out = txout(&i["chain"], &json!({"txid":txid,"vout":1}))?;
            if let Some(spent) = out["spent_by_txid"].as_str() {
                let tx = &i["chain"]["txs"][spent];
                let sh = tx["confirmed_height"].as_u64();
                let mp = tx["in_mempool"] == true;
                let grace = mp
                    || sh.is_some_and(|h| {
                        i["chain"]["tip_height"].as_u64().is_some_and(|tip| {
                            tip >= h
                                && tip - h + 1
                                    < i["operator_min_depth"]
                                        .as_u64()
                                        .unwrap_or(1)
                                        .max(i["required_depth"].as_u64().unwrap_or(1))
                        })
                    });
                require(
                    frozen.is_some_and(|cut| mp || sh.is_some_and(|n| n >= cut))
                        || grace && ledger::frame_from_tx(tx).is_ok_and(|f| f["action"] == "0x14"),
                    FRAME,
                )?;
            } else {
                require(out["absent_from_utxo"] != true, FRAME)?;
            }
        }
        if violation {
            compromised(j)?;
        }
        ids.push(lid);
        let mut b = json!({"log_id":lid,"root_log_id":root,"log_root_height":actual_root,"role":p["role"],"issuer_name":p["issuer"]["name"],"issuer_registration":p["issuer"]["registration"],"max_seq":seq,"checkpoint_id":crypto::object_id(cp),"checkpoint_object_id":crypto::object_id(p),"checkpoint_state_id":sid(p),"checkpoint_txid":txid,"block_hash":i["chain"]["txs"][txid.as_str().ok_or(FRAME)?]["block_hash"],"confirmed_height":h,"denials_root":p["denials_root"],"checkpoints_root":p["checkpoints_root"],"checkpoints_peaks":peaks,"cumulative_entries_count":p["cumulative_entries_count"],"terminal":p["terminal"]});
        if !tea.is_null() && bound {
            b["tea_verified_at"] = tea["checkpoint_state_id"].clone();
        } else if let Some(mark) = existing.get("tea_verified_at") {
            b["tea_verified_at"] = mark.clone();
        }
        if let Some(pr) = pred {
            b["predecessor_log_id"] = json!(pr);
        }
        for prefix in ["next_log", "handover_next"] {
            let k = format!("{prefix}_policy");
            if let Some(v) = p.get(&k) {
                b[&k] = v.clone();
                b[format!("{prefix}_outpoint")] = json!({"txid":txid,"vout":1});
            }
        }
        if i.get("expected_log_id").is_some() && latest {
            require(
                i["expected_log_id"] == root || lineage.iter().any(|v| i["expected_log_id"] == *v),
                FRAME,
            )?;
        }
        if let Some(j) = j.as_mut() {
            // A freeze can invalidate an already stored head. Retain the
            // authenticated cutoff when installing the older safe head, so a
            // subsequent reorg cannot resurrect the invalidated spender.
            for closure in freeze_closures {
                let cut = ud(&closure["subject"]["cutoff_height"])?;
                if existing["confirmed_height"]
                    .as_u64()
                    .is_some_and(|old| old >= cut)
                {
                    j.record_closure(&closure)?;
                }
            }
            if (existing["checkpoint_txid"] != *txid
                || existing["confirmed_height"] != h
                || existing["log_root_height"] != actual_root
                || existing["block_hash"] != b["block_hash"]
                || existing.get("tea_verified_at") != b.get("tea_verified_at"))
                && !(opt["is_head"] == false && max.is_some_and(|n| n > seq))
            {
                j.append("log-head", &b)?;
            }
        }
        heads.insert(lid.into(), b.clone());
        prior = b.clone();
        last_body = b;
        last_evidence = Some(evidence);
    }
    for (assertion, field) in [
        ("expect_root_log_id", "root_log_id"),
        (
            "expect_cumulative_entries_count",
            "cumulative_entries_count",
        ),
        ("expect_log_head_txid", "checkpoint_txid"),
    ] {
        if i.get(assertion).is_some_and(|v| v != &last_body[field]) {
            return Err(format!("RUNNER_ASSERTION: {assertion}"));
        }
    }
    if i["expect_journal_writes"]
        .as_u64()
        .is_some_and(|n| n != j.as_ref().map_or(0, |j| j.pos - pos))
        || i["expect_peaks_len"].as_u64().is_some_and(|n| {
            last_body["checkpoints_peaks"]
                .as_array()
                .map(|a| a.len() as u64)
                != Some(n)
        })
    {
        return Err("RUNNER_ASSERTION: checkpoint postconditions".into());
    }
    if i["replay_restart_check"] == true {
        let j = j.as_ref().ok_or(FRAME)?;
        journal::reopen_trace(&j, i)?;
    }
    last_evidence.ok_or_else(|| FRAME.into())
}

fn leaf(seq: u64, id: &str) -> Result<[u8; 32], String> {
    let id = hex::decode(id).map_err(|_| FRAME)?;
    require(id.len() == 32 && seq > 0, FRAME)?;
    Ok(crypto::tagged(
        "seallink-log-ckpt-leaf/1",
        &[seq.to_be_bytes().as_slice(), id.as_slice()].concat(),
    ))
}
fn node(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    crypto::tagged(
        "seallink-log-ckpt-node/1",
        &[a.as_slice(), b.as_slice()].concat(),
    )
}
fn hash32(v: &Value) -> Result<[u8; 32], String> {
    hex::decode(v.as_str().ok_or(FRAME)?)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| FRAME.into())
}
pub(super) fn inclusion(
    proof: &Value,
    seq: u64,
    id: &str,
    size: u64,
    root: &Value,
) -> Result<(), String> {
    require(
        seq > 0 && seq <= size && proof["leaf_index"] == seq - 1 && proof["tree_size"] == size,
        FRAME,
    )?;
    let mut cur = leaf(seq, id)?;
    let mut pos = seq - 1;
    let mut last = size - 1;
    for sib in proof["hashes"].as_array().ok_or(FRAME)? {
        require(last > 0, FRAME)?;
        let h = hash32(sib)?;
        if pos % 2 == 1 || pos == last {
            cur = node(&h, &cur);
            while pos > 0 && pos % 2 == 0 {
                pos >>= 1;
                last >>= 1;
            }
        } else {
            cur = node(&cur, &h);
        }
        pos >>= 1;
        last >>= 1;
    }
    require(last == 0 && hex::encode(cur) == *root, FRAME)
}
/// Verify RFC 9162 §2.1.4 with SealLink's domain-separated internal node.
pub(crate) fn consistency(
    proof: &Value,
    first: u64,
    second: u64,
    old: &Value,
    new: &Value,
) -> Result<(), String> {
    require(
        first > 0 && first <= second && proof["first"] == first && proof["second"] == second,
        FRAME,
    )?;
    let hashes = proof["hashes"].as_array().ok_or(FRAME)?;
    require(hashes.len() <= 64, FRAME)?;
    if first == second {
        return require(hashes.is_empty() && hash32(old)? == hash32(new)?, FRAME);
    }
    let mut path = hashes.iter();
    let (mut f, mut s) = (first - 1, second - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let mut left = if first.is_power_of_two() {
        hash32(old)?
    } else {
        hash32(path.next().ok_or(FRAME)?)?
    };
    let mut right = left;
    for sibling in path {
        require(s != 0, FRAME)?;
        let h = hash32(sibling)?;
        if f & 1 == 1 || f == s {
            left = node(&h, &left);
            right = node(&h, &right);
            while f > 0 && f & 1 == 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            right = node(&right, &h);
        }
        f >>= 1;
        s >>= 1;
    }
    require(
        s == 0 && left == hash32(old)? && right == hash32(new)?,
        FRAME,
    )
}
pub(super) fn next_peaks(
    old: &Value,
    seq: u64,
    state: &str,
    old_root: &Value,
) -> Result<(Value, String), String> {
    let mut peaks = old
        .as_array()
        .ok_or(FRAME)?
        .iter()
        .map(hash32)
        .collect::<Result<Vec<_>, _>>()?;
    let n = seq.checked_sub(1).ok_or(FRAME)?;
    require(peaks.len() == n.count_ones() as usize, FRAME)?;
    let bag = |peaks: &Vec<[u8; 32]>| {
        peaks
            .iter()
            .rev()
            .copied()
            .reduce(|r, l| node(&l, &r))
            .unwrap_or_else(|| crypto::tagged("seallink-log-ckpt-empty/1", &[]))
    };
    require(hex::encode(bag(&peaks)) == *old_root, FRAME)?;
    let mut ch = leaf(seq, state)?;
    for _ in 0..n.trailing_ones() {
        ch = node(&peaks.pop().ok_or(FRAME)?, &ch)
    }
    peaks.push(ch);
    Ok((
        json!(peaks.iter().map(hex::encode).collect::<Vec<_>>()),
        hex::encode(bag(&peaks)),
    ))
}

#[cfg(test)]
mod consistency_tests {
    use super::*;

    fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.len() == 1 {
            return leaves[0];
        }
        let k = leaves.len().next_power_of_two() / 2;
        node(&root(&leaves[..k]), &root(&leaves[k..]))
    }

    // RFC 9162 SUBPROOF(m, D[n], b), constructed independently of the verifier.
    fn subproof(m: usize, leaves: &[[u8; 32]], complete: bool, path: &mut Vec<String>) {
        if m == leaves.len() {
            if !complete {
                path.push(hex::encode(root(leaves)));
            }
            return;
        }
        let k = leaves.len().next_power_of_two() / 2;
        if m <= k {
            subproof(m, &leaves[..k], complete, path);
            path.push(hex::encode(root(&leaves[k..])));
        } else {
            subproof(m - k, &leaves[k..], false, path);
            path.push(hex::encode(root(&leaves[..k])));
        }
    }

    #[test]
    fn consistency_accepts_every_prefix_and_rejects_trailing_hash() {
        let leaves: Vec<_> = (0u8..20).map(|i| crypto::sha(&[i])).collect();
        for n in 1..=leaves.len() {
            let new = json!(hex::encode(root(&leaves[..n])));
            for m in 1..=n {
                let old = json!(hex::encode(root(&leaves[..m])));
                let mut path = Vec::new();
                subproof(m, &leaves[..n], true, &mut path);
                let proof = json!({"first":m,"second":n,"hashes":path});
                assert!(consistency(&proof, m as u64, n as u64, &old, &new).is_ok());
                path.push(hex::encode(leaves[0]));
                let extra = json!({"first":m,"second":n,"hashes":path});
                assert!(consistency(&extra, m as u64, n as u64, &old, &new).is_err());
            }
        }
    }
}

#[cfg(test)]
mod reanchor_tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::path::Path;

    #[test]
    fn remined_root_persists_both_heights_and_skips_duplicate_writes() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../vectors/security-conformance-03-grants-sessions-modules.json");
        let line = BufReader::new(std::fs::File::open(path).unwrap())
            .lines()
            .map(Result::unwrap)
            .find(|l| l.contains("\"id\":\"d27-sbug021-root-seq1-honest-reanchor-updates-lrh\""))
            .unwrap();
        let case: Value = serde_json::from_str(line.trim().trim_end_matches(',')).unwrap();
        let seed = &case["inputs"]["journal"];
        let steps = case["inputs"]["steps"].as_array().unwrap();
        let mut journal = journal::Journal::from_seed(seed, &steps[0]).unwrap();
        let mut first_height = None;
        for (step, expected_pos) in steps.iter().zip([1, 1, 2, 2]) {
            assert_eq!(
                crate::logs::run_in_journal("log_checkpoint", step, &mut journal),
                Ok("ADMIT")
            );
            assert_eq!(journal.pos, expected_pos);
            let head = &journal.entries().last().unwrap()["body"];
            let txid = step["checkpoint_txid"].as_str().unwrap();
            let tx = &step["chain"]["txs"][txid];
            assert_eq!(head["block_hash"], tx["block_hash"]);
            assert_eq!(head["confirmed_height"], tx["confirmed_height"]);
            assert_eq!(head["log_root_height"], tx["confirmed_height"]);
            if expected_pos == 1 {
                first_height = Some(tx["confirmed_height"].clone());
            } else {
                assert_ne!(first_height.as_ref(), Some(&tx["confirmed_height"]));
            }
        }
    }
}
