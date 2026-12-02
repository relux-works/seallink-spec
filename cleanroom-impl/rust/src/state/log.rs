use crate::ledger::{anchor_frame, compile, funding, observe, witness};
use crate::trace::{Journal, Witness};
use crate::wire::{decode, h_tag, hex, jcs, sha, validate};
use crate::Decision;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(super) type R<T> = Result<T, String>;
pub(super) const FRAME: &str = "CHAIN_FRAME_INVALID";
pub(super) const BAD: &str = "LOG_COMPROMISED";
pub(super) fn require(ok: bool) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err(FRAME.into())
    }
}
pub(super) fn n(v: &Value) -> R<u64> {
    v.as_u64().ok_or_else(|| FRAME.into())
}
pub(super) fn s(v: &Value) -> R<&str> {
    v.as_str().ok_or_else(|| FRAME.into())
}
pub(super) fn list(v: &Value) -> R<&[Value]> {
    v.as_array().map(Vec::as_slice).ok_or_else(|| FRAME.into())
}
pub(super) fn digest(v: &Value) -> String {
    hex(&sha(&jcs(v)))
}
pub(super) fn state_id(p: &Value) -> String {
    let mut stripped = p.clone();
    if let Some(m) = stripped.as_object_mut() {
        m.remove("prev_log_outpoint");
    }
    digest(&stripped)
}
fn leaf(seq: u64, id: &Value) -> R<Vec<u8>> {
    let mut body = seq.to_be_bytes().to_vec();
    let d = decode(s(id)?)?;
    require(d.len() == 32)?;
    body.extend(d);
    Ok(h_tag("seallink-log-ckpt-leaf/1", &body).to_vec())
}
pub(super) fn node(a: &[u8], b: &[u8]) -> Vec<u8> {
    h_tag("seallink-log-ckpt-node/1", &[a, b].concat()).to_vec()
}
pub(super) fn append(ex: &Value) -> R<(Vec<Value>, String)> {
    let seq = n(&ex["max_seq"])?;
    require(seq > 0)?;
    let mut peaks = list(&ex["checkpoints_peaks"])?
        .iter()
        .map(|p| decode(s(p)?).map_err(str::to_string))
        .collect::<R<Vec<_>>>()?;
    let mut count = seq - 1;
    require(peaks.len() == count.count_ones() as usize && peaks.iter().all(|p| p.len() == 32))?;
    let mut carry = leaf(seq, &ex["checkpoint_state_id"])?;
    while count & 1 == 1 {
        carry = node(&peaks.pop().ok_or(FRAME)?, &carry);
        count >>= 1;
    }
    peaks.push(carry);
    let root = peaks
        .iter()
        .rev()
        .cloned()
        .reduce(|r, l| node(&l, &r))
        .ok_or(FRAME)?;
    Ok((peaks.iter().map(|p| json!(hex(p))).collect(), hex(&root)))
}
pub(super) fn included(proof: &Value, seq: u64, size: u64, id: &Value, root: &Value) -> R<()> {
    require(
        seq > 0 && seq <= size && proof["leaf_index"] == seq - 1 && proof["tree_size"] == size,
    )?;
    let mut ix = seq - 1;
    let mut limit = size - 1;
    let mut current = leaf(seq, id)?;
    for h in list(&proof["hashes"])? {
        require(limit != 0)?;
        let sib = decode(s(h)?)?;
        require(sib.len() == 32)?;
        if ix & 1 != 0 || ix == limit {
            current = node(&sib, &current);
            while ix != 0 && ix & 1 == 0 {
                ix >>= 1;
                limit >>= 1;
            }
        } else {
            current = node(&current, &sib);
        }
        ix >>= 1;
        limit >>= 1;
    }
    require(limit == 0 && root == &hex(&current))
}
pub(super) fn subject(p: &Value) -> Value {
    json!({"subject_kind":"log","role":p["role"],"log_id":p["log_id"]})
}
pub(super) fn tx<'a>(chain: &'a Value, id: &str) -> R<&'a Value> {
    let t = chain["txs"].get(id).ok_or("CRED_ANCHOR_MISSING")?;
    let h = t["confirmed_height"]
        .as_u64()
        .ok_or("CRED_ANCHOR_MISSING")?;
    let block = t["block_hash"].as_str().ok_or("CRED_ANCHOR_MISSING")?;
    if chain["blocks"][block] != h || h > n(&chain["tip_height"])? {
        return Err("CRED_ANCHOR_MISSING".into());
    }
    Ok(t)
}
fn output<'a>(t: &'a Value, vout: u64) -> R<&'a Value> {
    t["outputs"]
        .get(vout.to_string())
        .ok_or_else(|| FRAME.into())
}
pub(super) fn point(id: &str, vout: u64) -> Value {
    json!({"txid":id,"vout":vout})
}
fn spends(i: &Value, out: &Value) -> bool {
    i["prev_txid"] == out["txid"] && i["prev_vout"] == out["vout"]
}
pub(super) fn anchored(t: &Value, cp: Option<&Value>) -> R<Value> {
    let (ix, f) = anchor_frame(t)?;
    require(ix == 0 && f["action"] == "0x14")?;
    if let Some(cp) = cp {
        require(f["commitment"] == digest(cp))?;
    }
    Ok(f)
}
fn next_policy(p: &Value) -> Option<&Value> {
    if p["terminal"] == true {
        p.get("handover_next_policy")
    } else {
        p.get("next_log_policy")
    }
}
fn layout(t: &Value, p: &Value) -> R<()> {
    let outputs = t["outputs"].as_object().ok_or(FRAME)?;
    if let Some(policy) = next_policy(p) {
        require(output(t, 1)?["script_pubkey_hex"] == hex(&compile(policy)?.0))?;
    } else if outputs.len() != 1 {
        require(
            (2..=3).contains(&outputs.len())
                && output(t, 1)?["script_pubkey_hex"] == "51024e73"
                && (outputs.len() != 3 || output(t, 2)?["script_pubkey_hex"] != "51024e73"),
        )?;
    }
    Ok(())
}
fn fresh(c: &Value, t: &Value, id: &str, p: &Value, depth: u64) -> R<()> {
    if next_policy(p).is_none() {
        return Ok(());
    }
    let out = output(t, 1)?;
    if let Some(spender) = out.get("spent_by_txid") {
        let spending = c["txs"].get(s(spender)?).ok_or(FRAME)?;
        anchored(spending, None)?;
        require(
            list(&spending["inputs"])?
                .iter()
                .any(|x| spends(x, &point(id, 1))),
        )?;
        if let Some(h) = spending["confirmed_height"].as_u64() {
            let block = s(&spending["block_hash"])?;
            require(c["blocks"][block] == h && n(&c["tip_height"])? - h + 1 < depth)?;
        } else {
            require(
                c["mempool_txids"]
                    .as_array()
                    .is_some_and(|a| a.contains(spender))
                    || spending["in_mempool"] == true
                    || spending["mempool"] == true,
            )?;
        }
    } else {
        require(out["absent_from_utxo"] != true)?;
    }
    Ok(())
}

pub(super) struct Context<'a> {
    pub(super) input: &'a Value,
    pub(super) chain: &'a Value,
    pub(super) modules: &'a [&'a str],
    pub(super) depth: u64,
    pub(super) budget: u64,
    pub(super) proven_ancestor: bool,
    pub(super) journal: &'a mut Journal,
    pub(super) witness: &'a mut Witness,
}
impl Context<'_> {
    fn compromised<T>(&mut self, p: &Value) -> R<T> {
        let body = json!({"cause":BAD,"subject":subject(p),"observed_at":self.chain["now"],"observed_height":self.chain["tip_height"]});
        self.journal.close(self.witness, body)?;
        Err(BAD.into())
    }
    fn closed(&self, p: &Value) -> R<()> {
        if self.journal.is_closed(&subject(p)) {
            Err(BAD.into())
        } else {
            Ok(())
        }
    }
    pub(super) fn spine(
        &mut self,
        t: &Value,
        p: &Value,
        existing: Option<&Value>,
        same_active: bool,
    ) -> R<()> {
        let seq = n(&p["seq"])?;
        let g = &p["genesis_seal_outpoint"];
        let mut link = p["prev_log_outpoint"].clone();
        let mut spender = t;
        let mut spender_id: Option<String> = None;
        let mut stop = 1;
        let mut root = g;
        if let Some(ex) =
            existing.filter(|ex| same_active && ex["max_seq"].as_u64().is_some_and(|n| n < seq))
        {
            if ex["terminal"] == true {
                return Err(FRAME.into());
            }
            stop = n(&ex["max_seq"])? + 1;
            root = &ex["next_log_outpoint"];
        }
        let mut k = seq;
        while k >= stop {
            require(list(&spender["inputs"])?.iter().any(|v| spends(v, &link)))?;
            let id = s(&link["txid"])?;
            let vout = n(&link["vout"])?;
            let parent = tx(self.chain, id).map_err(|_| FRAME)?;
            let out = output(parent, vout)?;
            if let Some(sid) = spender_id {
                if let Some(found) = out.get("spent_by_txid") {
                    require(found.as_str() == Some(sid.as_str()))?;
                }
            }
            witness(self.chain, spender)?;
            funding(
                self.chain,
                spender,
                n(&spender["confirmed_height"])?,
                &[(id, vout)],
            )?;
            if k == stop {
                require(link == *root)?;
                if stop > 1 {
                    let ex = existing.ok_or(FRAME)?;
                    require(
                        anchored(parent, None)?["commitment"] == ex["checkpoint_id"]
                            && out["script_pubkey_hex"] == hex(&compile(&ex["next_log_policy"])?.0),
                    )?;
                } else if p.get("predecessor_log_id").is_none() {
                    witness(self.chain, parent)?;
                    funding(self.chain, parent, n(&spender["confirmed_height"])?, &[])?;
                }
                break;
            }
            self.budget = self.budget.checked_sub(1).ok_or(FRAME)?;
            super::consume_walk_step()?;
            require(
                vout == 1
                    && out["script_pubkey_hex"] != "51024e73"
                    && n(&parent["confirmed_height"])? <= n(&spender["confirmed_height"])?,
            )?;
            anchored(parent, None)?;
            let mut paths = list(&parent["inputs"])?.iter().filter(|input| {
                if spends(input, root) {
                    return true;
                }
                input["prev_vout"] == 1
                    && input["prev_txid"].as_str().is_some_and(|s| {
                        self.chain["txs"]
                            .get(s)
                            .is_some_and(|t| anchored(t, None).is_ok())
                    })
            });
            let path = paths.next().ok_or(FRAME)?;
            require(paths.next().is_none())?;
            spender_id = Some(id.to_owned());
            spender = parent;
            link = json!({"txid":path["prev_txid"],"vout":path["prev_vout"]});
            k -= 1;
        }
        Ok(())
    }

    pub(super) fn one(
        &mut self,
        cp: &Value,
        id: &str,
        pred: Option<&Value>,
        head: bool,
        external: bool,
    ) -> R<Value> {
        let p = &cp["payload"];
        validate(cp, self.modules)?;
        self.closed(p)?;
        require(cp["signatures"]["policy"] == p["issuer"]["role_policy"])?;
        let log_id = s(&p["log_id"])?;
        let seq = n(&p["seq"])?;
        require(seq > 0)?;
        let issuer = &p["issuer"];
        let mut identity = json!({"network":p["network"],"genesis":p["genesis"],"role":p["role"],"issuer_name":issuer["name"],"issuer_registration":issuer["registration"],"genesis_seal_outpoint":p["genesis_seal_outpoint"]});
        if let Some(pred_id) = p.get("predecessor_log_id") {
            let h = pred.ok_or(FRAME)?;
            require(
                h["terminal"] == true
                    && h["issuer_name"] == issuer["name"]
                    && h["issuer_registration"] == issuer["registration"]
                    && h["role"] == p["role"]
                    && h["log_id"] == *pred_id,
            )?;
            require(
                h["handover_next_outpoint"] == p["genesis_seal_outpoint"]
                    && !h["handover_next_policy"].is_null(),
            )?;
            if seq == 1 {
                require(
                    p["predecessor_terminal_denials_root"] == h["denials_root"]
                        && p["denials_root"] == h["denials_root"],
                )?;
            }
            identity["predecessor_log_id"] = pred_id.clone();
            identity["predecessor_terminal_denials_root"] = h["denials_root"].clone();
        } else {
            require(pred.is_none())?;
        }
        require(hex(&h_tag("seallink-log-id/1", &jcs(&identity))) == log_id)?;
        let t = tx(self.chain, id)?;
        let h = n(&t["confirmed_height"])?;
        if n(&self.chain["tip_height"])? - h + 1 < self.depth {
            return Err(if external {
                "CHAIN_DEPTH_INSUFFICIENT"
            } else {
                FRAME
            }
            .into());
        }
        anchored(t, Some(cp))?;
        let previous = &p["prev_log_outpoint"];
        let previous_tx = tx(self.chain, s(&previous["txid"])?)?;
        let previous_out = output(previous_tx, n(&previous["vout"])?)?;
        if let Some(spender) = previous_out.get("spent_by_txid") {
            require(spender == id)?;
        }
        layout(t, p)?;
        if p["batch_count"] == 0 {
            require(p["batch_root"] == hex(&h_tag("seallink-batch-empty/1", &[])))?;
        }
        if seq == 1 {
            require(
                p["checkpoints_root"] == hex(&h_tag("seallink-log-ckpt-empty/1", &[]))
                    && p["batch_count"] == p["cumulative_entries_count"],
            )?;
        }
        let old = self.journal.log_head(log_id).cloned();
        let active = old.as_ref().is_some_and(|h| {
            h["block_hash"].as_str().is_some_and(|hash| {
                self.chain["blocks"]
                    .get(hash)
                    .is_some_and(|ht| ht == &h["confirmed_height"])
            })
        });
        self.spine(t, p, old.as_ref(), active)?;
        // Confirm the issuer before any equivocation can permanently close the log.
        crate::name::issuer(self.input, cp, s(&p["role"])?, h, self.modules)?;
        let state = json!(state_id(p));
        let mut peaks = if (seq - 1).is_power_of_two() {
            vec![p["checkpoints_root"].clone()]
        } else {
            vec![]
        };
        if let Some(ex) = &old {
            require(
                ex["issuer_name"] == issuer["name"]
                    && ex["issuer_registration"] == issuer["registration"]
                    && ex["role"] == p["role"],
            )?;
            let max = n(&ex["max_seq"])?;
            require(seq >= max || (self.proven_ancestor && external && !head))?;
            if seq == max {
                if ex["checkpoint_state_id"] != state {
                    return self.compromised(p);
                }
                require(!active || ex["checkpoint_txid"] == id)?;
                if let Some(v) = ex["checkpoints_peaks"].as_array() {
                    peaks = v.clone();
                }
            } else if seq > max {
                require(ex["terminal"] != true)?;
                if !active {
                    let reorg = &self.input["reorg_prev_checkpoint"];
                    let prior_id = s(&self.input["reorg_prev_checkpoint_txid"])?;
                    let prior = tx(self.chain, prior_id).map_err(|_| FRAME)?;
                    validate(reorg, self.modules).map_err(|_| FRAME)?;
                    require(
                        reorg["payload"]["log_id"] == log_id && reorg["payload"]["seq"] == max,
                    )?;
                    let rp = &reorg["payload"];
                    for field in [
                        "network",
                        "genesis",
                        "role",
                        "genesis_seal_outpoint",
                        "predecessor_log_id",
                    ] {
                        require(rp[field] == p[field])?;
                    }
                    require(
                        rp["issuer"]["name"] == issuer["name"]
                            && rp["issuer"]["registration"] == issuer["registration"],
                    )?;
                    anchored(prior, Some(reorg))?;
                    layout(prior, rp)?;
                    self.spine(prior, rp, None, false)?;
                    crate::name::issuer(
                        self.input,
                        reorg,
                        s(&rp["role"])?,
                        n(&prior["confirmed_height"])?,
                        self.modules,
                    )?;
                    let prev_state = json!(state_id(&reorg["payload"]));
                    included(
                        &self.input["reorg_prev_checkpoints_proof"],
                        max,
                        seq - 1,
                        &prev_state,
                        &p["checkpoints_root"],
                    )?;
                    if ex["checkpoint_state_id"] != prev_state {
                        return self.compromised(p);
                    }
                }
                if seq == max + 1 {
                    if ex["checkpoint_state_id"] != p["prev_checkpoint_id"] {
                        return self.compromised(p);
                    }
                    if let Some(count) = ex["cumulative_entries_count"].as_u64() {
                        if Some(n(&p["cumulative_entries_count"])?)
                            != count.checked_add(n(&p["batch_count"])?)
                        {
                            return self.compromised(p);
                        }
                    } else {
                        return Err("incomplete: persisted head lacks cumulative_entries_count required for consecutive verification".into());
                    }
                    if let Some(ps) = ex["checkpoints_peaks"].as_array() {
                        if ps.len() == (max - 1).count_ones() as usize {
                            let (new_peaks, root) = append(ex)?;
                            if p["checkpoints_root"] != root {
                                return self.compromised(p);
                            }
                            peaks = new_peaks;
                        }
                    }
                }
            }
        }
        if external {
            if let Some(gen) = self.input.get("genesis_seal") {
                require(
                    gen["txid"] == p["genesis_seal_outpoint"]["txid"]
                        && gen["vout"] == p["genesis_seal_outpoint"]["vout"],
                )?;
                let g = tx(self.chain, s(&gen["txid"])?)?;
                require(
                    output(g, n(&gen["vout"])?)?["script_pubkey_hex"]
                        == hex(&compile(&gen["script_policy"])?.0),
                )?;
            }
            if let Some(prev) = self.input.get("prev_checkpoint") {
                let q = &prev["payload"];
                let qid = s(&self.input["prev_checkpoint_txid"])?;
                validate(prev, self.modules).map_err(|_| FRAME)?;
                let qt = tx(self.chain, qid).map_err(|_| FRAME)?;
                anchored(qt, Some(prev))?;
                require(
                    seq > 1
                        && q["seq"] == seq - 1
                        && p["log_id"] == q["log_id"]
                        && q["terminal"] == false
                        && p["prev_log_outpoint"] == point(qid, 1)
                        && p["prev_checkpoint_id"] == state_id(q)
                        && n(&q["cumulative_entries_count"])?.checked_add(n(&p["batch_count"])?)
                            == p["cumulative_entries_count"].as_u64(),
                )?;
            }
        }
        if head {
            fresh(self.chain, t, id, p, self.depth)?;
        }
        let mut body = json!({"role":p["role"],"log_id":log_id,"issuer_name":issuer["name"],"issuer_registration":issuer["registration"],"max_seq":seq,"terminal":p["terminal"],"checkpoint_id":digest(cp),"checkpoint_object_id":digest(p),"checkpoint_state_id":state,"checkpoints_peaks":peaks,"checkpoints_root":p["checkpoints_root"],"denials_root":p["denials_root"],"cumulative_entries_count":p["cumulative_entries_count"],"checkpoint_txid":id,"confirmed_height":h,"block_hash":t["block_hash"]});
        if let Some(pid) = p.get("predecessor_log_id") {
            body["predecessor_log_id"] = pid.clone();
        }
        if let Some(pol) = next_policy(p) {
            let prefix = if p["terminal"] == true {
                "handover_next"
            } else {
                "next_log"
            };
            body[format!("{prefix}_policy")] = pol.clone();
            body[format!("{prefix}_outpoint")] = point(id, 1);
        }
        if head
            && self.input.get("journal").is_some()
            && !old.as_ref().is_some_and(|e| {
                e["checkpoint_txid"] == id && e["checkpoint_id"] == body["checkpoint_id"]
            })
        {
            self.journal
                .append(self.witness, "log-head", body.clone())?;
        }
        Ok(body)
    }
    pub(super) fn verify(&mut self) -> R<(Value, Vec<String>)> {
        let i = self.input;
        let cp = &i["checkpoint"];
        let p = &cp["payload"];
        validate(cp, self.modules)?;
        if p["network"] != self.chain["network"] || p["genesis"] != self.chain["genesis"] {
            return Err("CHAIN_MISMATCH".into());
        }
        observe(i)?;
        self.closed(p)?;
        let mut paths = Vec::new();
        if let Some(chain) = i.get("predecessor_chain") {
            paths.extend(list(chain)?.iter());
        }
        if let Some(h) = i.get("predecessor_terminal_checkpoint") {
            require(paths.is_empty())?;
            paths.push(h);
        }
        require(paths.len() <= 64)?;
        let mut current = p;
        let mut seen = BTreeSet::new();
        let mut prior = None;
        for hop in &paths {
            require(seen.insert(s(&current["log_id"])?))?;
            let pp = &hop["checkpoint"]["payload"];
            require(
                current.get("predecessor_log_id").is_some()
                    && current["predecessor_log_id"] == pp["log_id"]
                    && pp["terminal"] == true,
            )?;
            self.closed(pp)?;
            current = pp;
        }
        require(seen.insert(s(&current["log_id"])?))?;
        if let Some(pid) = current.get("predecessor_log_id") {
            require(!seen.contains(s(pid)?))?;
            let sub = json!({"subject_kind":"log","role":current["role"],"log_id":pid});
            if self.journal.is_closed(&sub) {
                return Err(BAD.into());
            }
            let head = self.journal.log_head(s(pid)?).ok_or(FRAME)?.clone();
            require(head["terminal"] == true)?;
            prior = Some(head);
            seen.insert(s(pid)?);
        }
        if let Some(pin) = i.get("expected_log_id") {
            require(seen.contains(s(pin)?))?;
        }
        for hop in paths.into_iter().rev() {
            prior = Some(
                self.one(
                    &hop["checkpoint"],
                    s(&hop["checkpoint_txid"])?,
                    prior.as_ref(),
                    false,
                    false,
                )
                .map_err(|e| {
                    if e == BAD || e.starts_with("incomplete:") {
                        e
                    } else {
                        FRAME.into()
                    }
                })?,
            );
        }
        let body = self.one(
            cp,
            s(&i["checkpoint_txid"])?,
            prior.as_ref(),
            i["is_head"] != false,
            true,
        )?;
        Ok((body, seen.into_iter().map(str::to_owned).collect()))
    }
}

pub(super) fn with_journal(i: &Value, m: &[&str], j: &mut Journal, w: &mut Witness) -> Decision {
    let initial_pos = w.pos;
    let subj = subject(&i["checkpoint"]["payload"]);
    let old_closed = j.is_closed(&subj);
    let depth = i["required_depth"]
        .as_u64()
        .unwrap_or(1)
        .max(i["operator_min_depth"].as_u64().unwrap_or(1))
        .max(1);
    let budget = i["max_total_0x14_steps"].as_u64().unwrap_or(16384);
    let result = Context {
        input: i,
        chain: &i["chain"],
        modules: m,
        depth,
        budget,
        proven_ancestor: false,
        journal: j,
        witness: w,
    }
    .verify()
    .map(|(body, _)| body);
    if let Some(writes) = i["expect_journal_writes"].as_u64() {
        if w.pos - initial_pos != writes {
            return Decision::unsupported(format!(
                "log checkpoint returned {}, wrote {} journal entries; expected {writes}",
                result.as_ref().err().map(String::as_str).unwrap_or("ADMIT"),
                w.pos - initial_pos
            ));
        }
    }
    if let Some(closure) = i["expect_closure_written"].as_bool() {
        if (j.is_closed(&subj) && !old_closed) != closure {
            return Decision::unsupported(format!(
                "log checkpoint returned {}, observed new closure {}, expected {closure}",
                result.as_ref().err().map(String::as_str).unwrap_or("ADMIT"),
                j.is_closed(&subj) && !old_closed
            ));
        }
    }
    match result {
        Ok(body) => {
            if i["replay_restart_check"] == true {
                match j.restart(w) {
                    Err(e) => return Decision::refuse(e),
                    Ok(replayed) => {
                        let Some(head) = replayed.log_head(body["log_id"].as_str().unwrap_or(""))
                        else {
                            return Decision::unsupported("replayed log head absent");
                        };
                        if head != &body {
                            return Decision::unsupported("replayed log head diverged");
                        }
                    }
                }
            }
            for (k, value) in [
                (
                    "expect_peaks_len",
                    json!(body["checkpoints_peaks"].as_array().map(Vec::len)),
                ),
                ("expect_log_head_txid", body["checkpoint_txid"].clone()),
                (
                    "expect_cumulative_entries_count",
                    body["cumulative_entries_count"].clone(),
                ),
            ] {
                if i.get(k).is_some_and(|v| v != &value) {
                    return Decision::unsupported(format!(
                        "log checkpoint postcondition mismatch: {k}"
                    ));
                }
            }
            Decision::admit()
        }
        Err(msg) if msg.starts_with("incomplete:") => Decision::unsupported(msg),
        Err(msg) => Decision::refuse(msg),
    }
}

pub(super) fn run(i: &Value, modules: &[&str]) -> Decision {
    let network = i["pinned_network"].as_str().unwrap_or("main");
    let genesis = i["pinned_genesis"]
        .as_str()
        .unwrap_or("000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770");
    let default = json!({"journal_id":"00".repeat(32)});
    let seed = i.get("journal").unwrap_or(&default);
    match Journal::from_seed(seed, network, genesis) {
        Err(e) => Decision::refuse(e),
        Ok((mut j, mut w)) => with_journal(i, modules, &mut j, &mut w),
    }
}
