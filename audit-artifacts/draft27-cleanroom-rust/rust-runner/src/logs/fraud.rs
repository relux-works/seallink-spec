//! Proof verification is side-effect free until every obligation is satisfied.
use super::*;
use std::sync::LazyLock;
type H = [u8; 32];
fn conclusive(code: &str) -> bool {
    matches!(
        code,
        "WIRE_SIGNATURE"
            | "WIRE_DUPLICATE"
            | "CHAIN_SCRIPT_UNSUPPORTED"
            | "NAME_OWNER_MISMATCH"
            | "NAME_ROLE_CHANGED"
            | "NAME_WRITER_UNVERIFIED"
            | "CRED_ISSUER_CLOSED"
            | "NAME_NOT_FOUND"
            | "NAME_VALUE_INVALID"
    )
}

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
pub(super) fn empty_denials(root: &Value) -> bool {
    root == &hex::encode(EMPTY[256])
}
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
// Physical seal spend and signed continuation attribution are separate obligations.
// A structured challenge can prove an intervening physical seal succession even
// when the signed sequence is fraudulent. The raw-evidence ABI requires direct spend.
fn terminal_descent(
    i: &Value,
    mut outpoint: Value,
    prior: &Value,
    left: &mut u64,
) -> Result<(), String> {
    let chain = &i["chain"];
    while outpoint != *prior {
        require(*left > 0 && outpoint["vout"] == 1, FRAME)?;
        *left -= 1;
        let id = &outpoint["txid"];
        let h = confirmed(i, id, FRAME)?;
        let tx = &chain["txs"][id.as_str().ok_or(FRAME)?];
        let out = ledger::output(tx, 0).ok_or(FRAME)?;
        let encoded =
            hex::decode(out["script_pubkey_hex"].as_str().ok_or(FRAME)?).map_err(|_| FRAME)?;
        let frame = ledger::decode_frame(&encoded)?;
        require(
            out["value_sat"] == 0
                && frame["action"] == "0x14"
                && frame == ledger::frame_from_tx(tx)?,
            FRAME,
        )?;
        ledger::witness_profile(chain, tx)?;
        ledger::funding_heights(chain, tx, h, &[])?;
        let mut parents = tx["inputs"]
            .as_array()
            .ok_or(FRAME)?
            .iter()
            .filter(|input| {
                input["prev_vout"] == 1
                    && input["prev_txid"].as_str().is_some_and(|parent| {
                        let origin = &chain["txs"][parent];
                        origin["confirmed_height"].as_u64().is_some_and(|ph| ph < h)
                            && ledger::frame_from_tx(origin).is_ok_and(|f| f["action"] == "0x14")
                    })
            });
        let parent = parents.next().ok_or(FRAME)?;
        require(parents.next().is_none(), FRAME)?;
        outpoint = json!({"txid": parent["prev_txid"], "vout": 1});
    }
    Ok(())
}
fn bind_terminal_continuation(p: &Value, q: &Value) -> Result<(), String> {
    require(
        q["log_id"] == p["log_id"]
            && q["genesis_seal_outpoint"] == p["genesis_seal_outpoint"]
            && q["network"] == p["network"]
            && q["genesis"] == p["genesis"]
            && q["seq"].as_u64().ok_or(FRAME)? > p["seq"].as_u64().ok_or(FRAME)?
            && q["issuer"]["name"] == p["issuer"]["name"]
            && q["issuer"]["registration"] == p["issuer"]["registration"]
            && q["role"] == p["role"],
        FRAME,
    )
}

fn raw_payload(i: &Value, f: &Value) -> Outcome {
    let raw = hex::decode(f["cp_next_raw_hex"].as_str().ok_or(FRAME)?).map_err(|_| FRAME)?;
    let env = f.get("cp_prev").ok_or(FRAME)?;
    let p = &env["payload"];
    let prev = f.get("cp_prev_txid").ok_or(FRAME)?;
    let prev_height = confirmed(i, prev, "CRED_ANCHOR_MISSING")?;
    crate::origin::verify_rebound_pin(i, &p["issuer"], prev_height)?;
    let mut budget = i["max_total_0x14_steps"]
        .as_u64()
        .unwrap_or(16384)
        .min(16384);
    let mut evidence = prove_checkpoint(i, f, env, prev, &mut budget)?;
    let t = &f["cp_next_txid"];
    let h = active_height(i, t, "CRED_ANCHOR_MISSING")?;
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
    require(
        p["role"] == f["role"] && p["network"] == f["network"] && p["genesis"] == f["genesis"],
        FRAME,
    )?;
    let handover = p["terminal"] == true;
    let vout = &p[if handover {
        "handover_next_vout"
    } else {
        "next_log_vout"
    }];
    require(
        vout == 1 && (!handover || p.get("handover_next_policy").is_some()),
        FRAME,
    )?;
    let prior = json!({"txid":prev,"vout":vout});
    require(
        tx["inputs"].as_array().is_some_and(|xs| {
            xs.iter()
                .any(|x| x["prev_txid"] == *prev && x["prev_vout"] == *vout)
        }),
        FRAME,
    )?;
    let zombie = handover && f["log_id"] == p["log_id"];
    let lid = if handover && !zombie {
        let q = json!({"network":p["network"],"genesis":p["genesis"],"issuer":p["issuer"],"role":p["role"],"genesis_seal_outpoint":prior,"predecessor_log_id":p["log_id"],"predecessor_terminal_denials_root":p["denials_root"]});
        require(
            f["predecessor_log_id"] == p["log_id"] && f["genesis_seal_outpoint"] == prior,
            FRAME,
        )?;
        checkpoint::id(&q)
    } else {
        require(
            f["genesis_seal_outpoint"] == p["genesis_seal_outpoint"],
            FRAME,
        )?;
        p["log_id"].as_str().ok_or(FRAME)?.to_owned()
    };
    require(f["log_id"] == lid, FRAME)?;
    ledger::witness_profile(chain, tx)?;
    check_depth(i, h)?;
    ledger::funding_heights(chain, tx, h, &[])?;
    // A legitimate role-key rotation between the two checkpoints cannot change
    // who signed the predecessor. Apply the authenticated cutoff to the successor.
    if !evidence.lineage.contains(&lid) {
        evidence.lineage.push(lid.clone());
    }
    let freeze = checkpoint::lookup_scoped_freeze(i, env, prev_height, &evidence)?;
    require(freeze.is_none_or(|cutoff| h < cutoff), "CRED_ISSUER_CLOSED")?;
    // Wire ingress checks signature math too. Isolate presenter-controlled origin
    // evidence before letting either that failure or the role check convict the log.
    if let Ok(candidate) = wire::parse_jcs(&raw) {
        if wire::schema("schemas/log.schema.json#/$defs/LogCheckpoint", &candidate).is_ok() {
            crate::origin::verify_rebound_pin(i, &candidate["payload"]["issuer"], h)?;
        }
    }
    let parsed = wire::verify(
        &raw, &json!({"expected_type":"seallink-log-checkpoint/1","enabled_modules":i["enabled_modules"]}),
    ).and_then(|_| wire::parse_jcs(&raw));
    let successor = match parsed {
        Ok(v) => v,
        Err(e) if e.starts_with("UNIMPLEMENTED") => return Err(e),
        Err(_) if zombie => return Err(FRAME.into()),
        Err(_) => return close(i, f),
    };
    let q = &successor["payload"];
    if zombie {
        require(q["prev_log_outpoint"] == prior, FRAME)?;
        bind_terminal_continuation(p, q)?;
    }
    let signature = checkpoint::lookup_scoped_freeze(i, &successor, h, &evidence);
    let invalid_signer = match signature {
        Ok(_) => false,
        Err(e) if e != "CRED_ISSUER_CLOSED" && conclusive(&e) => true,
        Err(e) => return Err(e),
    };
    if zombie {
        return if invalid_signer {
            Err(FRAME.into())
        } else {
            close(i, f)
        };
    }
    let violates_identity = q["log_id"] != lid
        || q["network"] != p["network"]
        || q["genesis"] != p["genesis"]
        || q["role"] != p["role"]
        || q["issuer"]["name"] != p["issuer"]["name"]
        || q["issuer"]["registration"] != p["issuer"]["registration"]
        || q["genesis_seal_outpoint"] != f["genesis_seal_outpoint"]
        || q["prev_log_outpoint"] != prior;
    let violates_chain = if handover {
        q["seq"] != 1
            || q["predecessor_log_id"] != p["log_id"]
            || q["predecessor_terminal_denials_root"] != p["denials_root"]
            || q["denials_root"] != p["denials_root"]
            || q["cumulative_entries_count"] != q["batch_count"]
            || q["checkpoints_root"]
                != hex::encode(crypto::tagged("seallink-log-ckpt-empty/1", &[]))
    } else {
        let n = p["seq"].as_u64().ok_or(FRAME)?;
        let mut bad = q["seq"] != n + 1
            || q["seq"]
                .as_u64()
                .is_none_or(|s| s > 4096 || s == 4096 && q["terminal"] != true)
            || q["prev_checkpoint_id"] != checkpoint::sid(p)
            || q["predecessor_log_id"] != p["predecessor_log_id"]
            || q["cumulative_entries_count"].as_u64()
                != p["cumulative_entries_count"]
                    .as_u64()
                    .and_then(|old| old.checked_add(q["batch_count"].as_u64()?));
        if let Some(peaks) = f.get("peaks") {
            let (_, root) =
                checkpoint::next_peaks(peaks, n, &checkpoint::sid(p), &p["checkpoints_root"])?;
            bad |= q["checkpoints_root"] != root;
        } else if n == 1 {
            let (_, root) =
                checkpoint::next_peaks(&json!([]), n, &checkpoint::sid(p), &p["checkpoints_root"])?;
            bad |= q["checkpoints_root"] != root;
        }
        bad
    };
    if invalid_signer
        || violates_identity
        || violates_chain
        || invalid_batch(q)
        || (!handover && q["batch_count"] == 0 && q["denials_root"] != p["denials_root"])
        || checkpoint::verify_layout(chain, &successor, t).is_err()
    {
        close(i, f)
    } else {
        Err(FRAME.into())
    }
}
fn invalid_batch(q: &Value) -> bool {
    (q["batch_count"] == 0)
        != (q["batch_root"] == hex::encode(crypto::tagged("seallink-batch-empty/1", &[])))
}
fn close(i: &Value, f: &Value) -> Outcome {
    let mut after = i.clone();
    if !i["journal"].is_null() {
        let mut j = journal::Journal::from_seed(&i["journal"], i)?;
        let subject = json!({"subject_kind":"log","log_id":f["log_id"],"role":f["role"]});
        j.append("closure",&json!({"subject":subject,"cause":"LOG_COMPROMISED","observed_at":i["chain"]["now"],"observed_height":i["chain"]["tip_height"]}))?;
        after["journal"] = j.domain_seed();
        if i["expect_zero_writes"] == true || i["expect_zero_closures"] == true {
            return Err("RUNNER_ASSERTION: log closure".into());
        }
    }
    for (field, runner) in [
        ("post_fraud_ticket", "artifact_ticket"),
        ("post_fraud_release", "release"),
    ] {
        if let Some(obj) = i.get(field) {
            let mut cfg = after.clone();
            cfg[if runner == "artifact_ticket" {
                "ticket"
            } else {
                "release"
            }] = obj.clone();
            cfg["enabled_modules"] = json!(["core", "artifact-notarization"]);
            cfg["policy"] = i["post_fraud_policy"].clone();
            cfg["log_ctx"] = i["post_fraud_log_ctx"].clone();
            let observed = super::run(runner, &cfg);
            if observed == Err("LOG_COMPROMISED".into()) {
                return observed;
            }
            return Err("RUNNER_ASSERTION: post-fraud closure".into());
        }
    }
    Ok("ADMIT")
}
fn prove_checkpoint(
    i: &Value,
    f: &Value,
    cp: &Value,
    t: &Value,
    left: &mut u64,
) -> Result<checkpoint::ProofEvidence, String> {
    let mut arg = i.clone();
    arg["checkpoint"] = cp.clone();
    arg["checkpoint_txid"] = t.clone();
    arg["is_head"] = json!(false);
    if let Some(chain) = f["predecessor_chain"].as_array() {
        if let Some(pos) = chain.iter().position(|hop| {
            hop["checkpoint"]["payload"]["log_id"] == cp["payload"]["predecessor_log_id"]
        }) {
            arg["predecessor_chain"] = json!(&chain[pos..]);
        } else if cp["payload"]["predecessor_log_id"].is_null() {
            if cp == &f["cp_b"] || cp == &f["cp_next"] {
                require(chain.is_empty(), FRAME)?;
            }
            arg.as_object_mut().unwrap().remove("predecessor_chain");
        }
    }
    require(
        cp["payload"]["network"] == f["network"] && cp["payload"]["genesis"] == f["genesis"],
        FRAME,
    )?;
    if f["fraud_mode"] == "illegal_reversion" && cp == &f["cp_b"] {
        checkpoint::verify_challenged_denials(&arg, left)
    } else {
        checkpoint::verify_proof_evidence(&arg, left)
    }
}
fn structured(i: &Value, f: &Value, left: &mut u64) -> Outcome {
    let cp = &f["cp_next"];
    let next = &cp["payload"];
    let tid = &f["cp_next_txid"];
    let prev = &f["cp_prev"];
    ingress(i, cp, "seallink-log-checkpoint/1")?;
    require(
        next["log_id"] == f["log_id"]
            && next["role"] == f["role"]
            && next["network"] == f["network"]
            && next["genesis"] == f["genesis"]
            && next["genesis_seal_outpoint"] == f["genesis_seal_outpoint"],
        FRAME,
    )?;
    let h = active_height(i, tid, "CRED_ANCHOR_MISSING")?;
    let tx = &i["chain"]["txs"][tid.as_str().ok_or(FRAME)?];
    checkpoint::verify_commitment(tx, cp)?;
    let mut source = next["genesis_seal_outpoint"].clone();
    let mut evidence = checkpoint::ProofEvidence {
        admission: false,
        log_root_height: h,
        lineage: vec![next["log_id"].as_str().ok_or(FRAME)?.to_owned()],
    };
    let violation = if prev.is_null() {
        require(
            next["seq"] == 1 && checkpoint::id(next) == f["log_id"],
            FRAME,
        )?;
        let mut handover_invalid = false;
        if let Some(lid) = next.get("predecessor_log_id") {
            let hops = f["predecessor_chain"].as_array().ok_or(FRAME)?;
            let terminal = hops.first().ok_or(FRAME)?;
            let p = &terminal["checkpoint"]["payload"];
            require(
                p["log_id"] == *lid
                    && p["terminal"] == true
                    && p["handover_next_vout"] == 1
                    && source == json!({"txid":terminal["checkpoint_txid"],"vout":1})
                    && p["issuer"]["name"] == next["issuer"]["name"]
                    && p["issuer"]["registration"] == next["issuer"]["registration"],
                FRAME,
            )?;
            evidence = prove_checkpoint(
                i,
                f,
                &terminal["checkpoint"],
                &terminal["checkpoint_txid"],
                left,
            )?;
            evidence
                .lineage
                .push(next["log_id"].as_str().ok_or(FRAME)?.to_owned());
            handover_invalid = next["predecessor_terminal_denials_root"] != p["denials_root"]
                || next["denials_root"] != p["denials_root"];
        }
        let parent = &i["chain"]["txs"][source["txid"].as_str().ok_or(FRAME)?];
        ledger::witness_profile(&i["chain"], parent)?;
        handover_invalid
            || (next.get("predecessor_log_id").is_none()
                && next["batch_count"] == 0
                && !empty_denials(&next["denials_root"]))
            || next["checkpoints_root"]
                != hex::encode(crypto::tagged("seallink-log-ckpt-empty/1", &[]))
            || next["batch_count"] != next["cumulative_entries_count"]
    } else {
        let p = &prev["payload"];
        let id = &f["cp_prev_txid"];
        require(
            p["log_id"] == f["log_id"]
                && p["issuer"]["name"] == next["issuer"]["name"]
                && p["issuer"]["registration"] == next["issuer"]["registration"]
                && p["role"] == next["role"],
            FRAME,
        )?;
        evidence = prove_checkpoint(i, f, prev, id, left)?;
        source = json!({"txid":id,"vout":1});
        if p["terminal"] == true {
            require(
                p["handover_next_vout"] == 1 && p.get("handover_next_policy").is_some(),
                FRAME,
            )?;
            bind_terminal_continuation(p, next)?;
            terminal_descent(i, next["prev_log_outpoint"].clone(), &source, left)?;
            source = next["prev_log_outpoint"].clone();
        }
        let seq = p["seq"].as_u64().ok_or(FRAME)?;
        let mut violation = p["terminal"] == true
            || (next["batch_count"] == 0 && next["denials_root"] != p["denials_root"])
            || next["prev_log_outpoint"] != source
            || next["predecessor_log_id"] != p["predecessor_log_id"]
            || next["seq"] != seq + 1
            || next["seq"]
                .as_u64()
                .is_none_or(|s| s > 4096 || s == 4096 && next["terminal"] != true)
            || next["prev_checkpoint_id"] != checkpoint::sid(p)
            || next["cumulative_entries_count"].as_u64()
                != p["cumulative_entries_count"]
                    .as_u64()
                    .and_then(|n| n.checked_add(next["batch_count"].as_u64()?));
        if let Some(peaks) = f.get("peaks") {
            let (_, root) =
                checkpoint::next_peaks(peaks, seq, &checkpoint::sid(p), &p["checkpoints_root"])?;
            violation |= next["checkpoints_root"] != root;
        } else if seq == 1 {
            let (_, root) = checkpoint::next_peaks(
                &json!([]),
                seq,
                &checkpoint::sid(p),
                &p["checkpoints_root"],
            )?;
            violation |= next["checkpoints_root"] != root;
        }
        violation
    };
    require(
        tx["inputs"].as_array().is_some_and(|xs| {
            xs.iter()
                .any(|x| x["prev_txid"] == source["txid"] && x["prev_vout"] == source["vout"])
        }),
        FRAME,
    )?;
    ledger::witness_profile(&i["chain"], tx)?;
    check_depth(i, h)?;
    ledger::funding_heights(&i["chain"], tx, h, &[])?;
    checkpoint::lookup_scoped_freeze(i, cp, h, &evidence)?;
    if violation || invalid_batch(next) || checkpoint::verify_successor_outputs(tx, next).is_err() {
        close(i, f)
    } else {
        Err(FRAME.into())
    }
}
pub(super) fn verify(i: &Value) -> Outcome {
    let f = &i["fraud"];
    ingress(i, f, "seallink-log-fraud/1")?;
    chain(i, f)?;
    if let Some(anchor) = i.get("trusted_epoch_anchor") {
        let hops = f["predecessor_chain"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        if let Some(index) = hops
            .iter()
            .position(|hop| hop["checkpoint"]["payload"]["log_id"] == anchor["log_id"])
        {
            require(index + 1 == hops.len(), FRAME)?;
        }
    }
    if !f["cp_next_raw_hex"].is_null() {
        return raw_payload(i, f);
    }
    let mut left = i["max_total_0x14_steps"]
        .as_u64()
        .unwrap_or(16384)
        .min(16384);
    let mode = f["fraud_mode"].as_str().ok_or(FRAME)?;
    if mode == "invalid_checkpoint_chain" {
        return structured(i, f, &mut left);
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
    require(bp["predecessor_log_id"] == f["predecessor_log_id"], FRAME)?;
    let cross = !a.is_null() && ap["log_id"] != bp["log_id"];
    let mut delta = sb;
    if a.is_null() {
        require(sb == 1 && bp["predecessor_log_id"].is_null(), FRAME)?;
    } else {
        require((1..=4096).contains(&sa), FRAME)?;
        let mut target_seq = sb;
        let mut target_tx = f["cp_b_txid"].clone();
        let mut target_sid = checkpoint::sid(bp);
        let mut target_root = bp["checkpoints_root"].clone();
        if cross {
            let hops = f["predecessor_chain"].as_array();
            let saved = |lid: &Value| {
                i["journal"]["initial_entries"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .rev()
                    .filter(|e| e["kind"] == "log-head")
                    .map(|e| &e["body"])
                    .find(|b| b["log_id"] == *lid)
                    .or_else(|| {
                        lid.as_str()
                            .and_then(|id| i["journal"]["log_heads"].get(id))
                    })
            };
            let mut lid = &bp["predecessor_log_id"];
            let mut visited = HashSet::new();
            delta = sb - 1;
            loop {
                require(visited.insert(lid.as_str().ok_or(FRAME)?), FRAME)?;
                let (s, tx, st, root, parent) = if let Some(hop) = hops
                    .into_iter()
                    .flatten()
                    .find(|hop| hop["checkpoint"]["payload"]["log_id"] == *lid)
                {
                    let qp = &hop["checkpoint"]["payload"];
                    require(qp["terminal"] == true, FRAME)?;
                    (
                        qp["seq"].as_u64().ok_or(FRAME)?,
                        &hop["checkpoint_txid"],
                        checkpoint::sid(qp),
                        &qp["checkpoints_root"],
                        &qp["predecessor_log_id"],
                    )
                } else {
                    let b = saved(lid).ok_or(FRAME)?;
                    require(b["terminal"] == true, FRAME)?;
                    (
                        b["max_seq"].as_u64().ok_or(FRAME)?,
                        &b["checkpoint_txid"],
                        b["checkpoint_state_id"].as_str().ok_or(FRAME)?.into(),
                        &b["checkpoints_root"],
                        &b["predecessor_log_id"],
                    )
                };
                if *lid == ap["log_id"] {
                    target_seq = s;
                    target_tx = tx.clone();
                    target_sid = st;
                    target_root = root.clone();
                    delta += s.checked_sub(sa).ok_or(FRAME)?;
                    break;
                }
                delta += s.checked_sub(1).ok_or(FRAME)?;
                lid = parent;
            }
        } else {
            delta = sb.checked_sub(sa).ok_or(FRAME)?;
        }
        require(mode != "illegal_reversion" || cross || delta > 0, FRAME)?;
        if sa == target_seq {
            require(
                f["cp_a_txid"] == target_tx && checkpoint::sid(ap) == target_sid,
                FRAME,
            )?;
        }
        if let Some(proof) = f.get("checkpoints_proof") {
            checkpoint::inclusion(
                proof,
                sa,
                &checkpoint::sid(ap),
                target_seq.checked_sub(1).ok_or(FRAME)?,
                &target_root,
            )?;
        }
    }
    let evidence = prove_checkpoint(i, f, b, &f["cp_b_txid"], &mut left)?;
    if !a.is_null() && a != b {
        prove_checkpoint(i, f, a, &f["cp_a_txid"], &mut left)?;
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
        let after = smt(&f["smt_proof"], key, &bp["denials_root"])?;
        if let Some(hash) = after {
            if hash == crypto::sha(&crypto::jcs(rev)) {
                return Err(FRAME.into());
            }
            return validate_record(
                i,
                f,
                key,
                hash,
                ha,
                sa,
                delta,
                Some(rev),
                false,
                &evidence,
                &mut left,
            );
        }
        return close(i, f);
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
    if before.is_some() && after == before {
        require(
            crypto::object_id(&f["rec_a"]) == crypto::object_id(&f["rec_b"]),
            FRAME,
        )?;
        return Err(FRAME.into());
    }
    if before.is_some() && after.is_none() {
        return close(i, f);
    }
    let Some(hash) = after else {
        return Err(FRAME.into());
    };
    let ha = if sa > 0 {
        confirmed(i, &f["cp_a_txid"], FRAME)?
    } else {
        let p = &bp["issuer"];
        let line = lineage(i, p)?;
        let mut start = None;
        for up in line["updates"]
            .as_array()
            .ok_or("NAME_HISTORY_UNAVAILABLE")?
        {
            let h = up["confirmed_height"].as_u64().ok_or(FRAME)?;
            if h > confirmed(i, &f["cp_b_txid"], FRAME)? {
                break;
            }
            match crate::origin::resolve(
                &json!({"name":p["name"],"chain":i["chain"],"expected_registration":p["registration"],"at_height":h,"require_writer":true}),
            ) {
                Ok(_) => {
                    start = Some(h);
                    break;
                }
                Err(e)
                    if matches!(
                        e.as_str(),
                        "NAME_WRITER_UNVERIFIED"
                            | "NAME_VALUE_INVALID"
                            | "CHAIN_SCRIPT_UNSUPPORTED"
                            | "WIRE_DUPLICATE"
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        start.ok_or("NAME_HISTORY_UNAVAILABLE")?
    };
    validate_record(
        i,
        f,
        key,
        hash,
        ha,
        sa,
        delta,
        if before.is_some() {
            Some(&f["rec_a"])
        } else {
            None
        },
        true,
        &evidence,
        &mut left,
    )
}
fn lineage<'a>(i: &'a Value, p: &Value) -> Result<&'a Value, String> {
    let name = p["name"].as_str().ok_or(FRAME)?;
    let c = &i["chain"];
    let l = &c["names"][name];
    if l["registration"] == p["registration"] {
        return Ok(l);
    }
    c["name_registrations"][name]
        .as_array()
        .into_iter()
        .flatten()
        .find(|line| line["registration"] == p["registration"])
        .ok_or_else(|| "NAME_HISTORY_UNAVAILABLE".into())
}
#[allow(clippy::too_many_arguments)]
fn validate_record(
    i: &Value,
    f: &Value,
    key: &str,
    hash: H,
    ha: u64,
    sa: u64,
    delta: u64,
    old: Option<&Value>,
    mode3: bool,
    evidence: &checkpoint::ProofEvidence,
    left: &mut u64,
) -> Outcome {
    let b = &f["cp_b"];
    let p = &b["payload"];
    let sb = p["seq"].as_u64().ok_or(FRAME)?;
    let inc = &f["rec_b_inclusion"];
    let hb = confirmed(i, &f["cp_b_txid"], FRAME)?;
    let mut hi = hb;
    let data = if let Some(raw) = f["rec_b_raw_hex"].as_str() {
        hex::decode(raw).map_err(|_| FRAME)?
    } else {
        crypto::jcs(&f["rec_b"])
    };
    require(crypto::sha(&data) == hash, FRAME)?;
    let parsed = wire::verify(&data, &json!({"enabled_modules":i["enabled_modules"]}))
        .and_then(|_| wire::parse_jcs(&data));
    let rec = match parsed {
        Ok(rec) => Some(rec),
        Err(e) if e.starts_with("UNIMPLEMENTED") => return Err(e),
        Err(_) => None,
    };
    let record_kind = |rec: &Value| match rec["payload"]["type"].as_str() {
        Some("seallink-log-revocation/1") => Some(2),
        Some("seallink-log-reinstatement/1") => Some(3),
        _ => None,
    };
    let kind = rec.as_ref().and_then(record_kind);
    let mut adjacent = delta == 1;
    if !inc.is_null() {
        let cp = &inc["checkpoint"];
        let intro = &cp["payload"];
        let seq = intro["seq"].as_u64().ok_or(FRAME)?;
        require(intro["log_id"] == p["log_id"] && seq <= sb, FRAME)?;
        if f["cp_a"]["payload"]["log_id"] == p["log_id"] {
            require(seq >= sa && (!mode3 || seq > sa), FRAME)?;
        }
        if !f["cp_a"].is_null() {
            let intro_delta = delta.checked_sub(sb - seq).ok_or(FRAME)?;
            adjacent |= intro_delta == 1;
        }
        if seq == sb {
            require(cp == b && inc["checkpoint_txid"] == f["cp_b_txid"], FRAME)?;
        } else {
            prove_checkpoint(i, f, cp, &inc["checkpoint_txid"], left).map_err(|err| {
                if matches!(
                    err.as_str(),
                    "WIRE_MEMBER"
                        | "WIRE_VALUE"
                        | "WIRE_SIGNATURE"
                        | "WIRE_DUPLICATE"
                        | "WIRE_INTEGER"
                        | "WIRE_TYPE"
                ) {
                    FRAME.into()
                } else {
                    err
                }
            })?;
            if let Some(v) = inc.get("checkpoints_proof") {
                checkpoint::inclusion(
                    v,
                    seq,
                    &checkpoint::sid(intro),
                    sb - 1,
                    &p["checkpoints_root"],
                )?;
            }
        }
        // Invalid wire bytes still have an authenticated content address. Check
        // their claimed introduction before allowing an operator closure.
        let proof = &inc["batch_proof"];
        match kind {
            Some(k) => batch_kind_hash(proof, &hash, intro, k)?,
            None => {
                batch_kind_hash(proof, &hash, intro, 2)
                    .or_else(|_| batch_kind_hash(proof, &hash, intro, 3))?;
            }
        }
        hi = confirmed(i, &inc["checkpoint_txid"], FRAME)?;
        require(ha <= hi && hi <= hb, FRAME)?;
    }
    let (Some(rec), Some(kind)) = (rec, kind) else {
        return close(i, f);
    };
    let q = &rec["payload"];
    let valid_log = q["log_id"]
        .as_str()
        .is_some_and(|id| evidence.lineage.iter().any(|valid| valid == id));
    let invalid_context = !valid_log
        || q["issuer"]["name"] != p["issuer"]["name"]
        || q["issuer"]["registration"] != p["issuer"]["registration"]
        || q["role"] != p["role"]
        || q["denial_key"] != key
        || q["genesis"] != p["genesis"]
        || q["network"] != p["network"];
    let new = q["state_seq"].as_u64().ok_or(FRAME)?;
    let previous = old
        .and_then(|r| r["payload"]["state_seq"].as_u64())
        .unwrap_or(0);
    let bad_transition = new <= previous
        || (mode3
            && (new > previous.saturating_add(delta)
                || (adjacent
                    && (previous.checked_add(1) != Some(new)
                        || old.is_none() && kind != 2
                        || old.is_some_and(|a| q["prev_record_id"] != crypto::object_id(a))))));
    let line = lineage(i, &p["issuer"])?;
    if line["history_truncated"] == true {
        return Err("NAME_HISTORY_UNAVAILABLE".into());
    }
    let first_height = if inc.is_null() { ha } else { hi };
    let mut heights = std::collections::BTreeSet::from([first_height, hi]);
    for up in line["updates"]
        .as_array()
        .ok_or("NAME_HISTORY_UNAVAILABLE")?
    {
        let h = up["confirmed_height"].as_u64().ok_or(FRAME)?;
        if (first_height..=hi).contains(&h) {
            heights.insert(h);
        }
    }
    // The authenticated log chooses the registration and role whose historical keys count.
    // The record supplies its candidate owner/signing policies only.
    let mut signer = q["issuer"].clone();
    signer["name"] = p["issuer"]["name"].clone();
    signer["registration"] = p["issuer"]["registration"].clone();
    let mut authenticated = false;
    for h in heights {
        match crate::origin::fraud_issuer_at(
            i,
            &rec,
            &signer,
            p["role"].as_str().ok_or(FRAME)?,
            h,
            if inc.is_null() && sa != 0 { h } else { hi },
        ) {
            Ok(()) => {
                authenticated = true;
                break;
            }
            Err(e) if conclusive(&e) => {}
            Err(e) => return Err(e),
        }
    }
    if invalid_context || bad_transition || !authenticated {
        close(i, f)
    } else {
        Err(FRAME.into())
    }
}
