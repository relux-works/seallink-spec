//! Evidence verification remains read-only until the entire fraud predicate holds.
use super::log::*;
use crate::trace::Journal;
use crate::wire::{decode, h_tag, hex, jcs, sha, validate};
use crate::Decision;
use serde_json::{json, Value};

pub(super) fn verify_batch(cp: &Value, proof: &Value, entry: &Value, kind: u8) -> R<()> {
    let mut body = vec![kind];
    body.extend(sha(&jcs(entry)));
    let entry_hash = h_tag("seallink-log-entry/1", &body);
    require(
        proof["leaf_digest"] == hex(&entry_hash)
            && proof["root"] == cp["batch_root"]
            && n(&cp["batch_count"])? > 0,
    )?;
    let mut cur = h_tag("seallink-merkle-leaf/1", &entry_hash);
    let steps = list(&proof["steps"])?;
    require(steps.len() <= 16)?;
    for step in steps {
        let sib = decode(s(&step["hash"])?)?;
        require(sib.len() == 32)?;
        let input = match s(&step["side"])? {
            "L" => [&sib[..], &cur].concat(),
            "R" => [&cur[..], &sib].concat(),
            _ => return Err(FRAME.into()),
        };
        cur = h_tag("seallink-merkle-node/1", &input);
    }
    require(proof["root"] == hex(&cur))
}
pub(super) fn smt(proof: &Value, cp: &Value, key: &Value) -> R<()> {
    require(proof["key_str"] == *key && proof["root"] == cp["denials_root"])?;
    let keyhash = sha(s(key)?.as_bytes());
    let bitmap = decode(s(&proof["bitmap_hex"])?)?;
    let sibs = list(&proof["siblings"])?;
    require(
        bitmap.len() == 32
            && sibs.len()
                == bitmap
                    .iter()
                    .map(|v| v.count_ones() as usize)
                    .sum::<usize>(),
    )?;
    let mut empty = h_tag("seallink-smt-empty/1", &[]);
    let mut cur = if proof["state"] == "absent" {
        empty
    } else {
        require(proof["state"] == "included")?;
        let value = decode(s(&proof["value"])?)?;
        require(value.len() == 32)?;
        h_tag("seallink-smt-leaf/1", &[&keyhash[..], &value].concat())
    };
    let mut siblings = sibs.iter();
    for d in (0..256).rev() {
        let mask = 1 << (7 - d % 8);
        let sib = if bitmap[d / 8] & mask != 0 {
            let s32: [u8; 32] = decode(s(siblings.next().ok_or(FRAME)?)?)?
                .try_into()
                .map_err(|_| FRAME)?;
            require(s32 != empty)?;
            s32
        } else {
            empty
        };
        cur = h_tag(
            "seallink-smt-node/1",
            &if keyhash[d / 8] & mask != 0 {
                [sib, cur].concat()
            } else {
                [cur, sib].concat()
            },
        );
        empty = h_tag("seallink-smt-node/1", &[empty, empty].concat());
    }
    require(proof["root"] == hex(&cur))
}

struct Proof<'a> {
    input: &'a Value,
    f: &'a Value,
    chain: &'a Value,
    modules: &'a [&'a str],
    depth: u64,
    budget: u64,
    ancestors: std::collections::BTreeMap<String, Value>,
}
impl Proof<'_> {
    /// Validate the on-chain authority for a supplied checkpoint, without assuming
    /// its signed accumulator transition is honest or writing it to the journal.
    fn checkpoint(&mut self, cp: &Value, id: &str) -> R<u64> {
        let p = &cp["payload"];
        validate(cp, self.modules).map_err(|_| FRAME)?;
        for k in ["network", "genesis", "role"] {
            require(p[k] == self.f[k])?;
        }
        let lid = s(&p["log_id"])?;
        let last = self.f.get("cp_b").unwrap_or(&self.f["cp_next"]);
        let issuer = &last["payload"]["issuer"];
        require(
            p["issuer"]["name"] == issuer["name"]
                && p["issuer"]["registration"] == issuer["registration"],
        )?;
        if p["log_id"] == self.f["log_id"] {
            require(
                p["genesis_seal_outpoint"] == self.f["genesis_seal_outpoint"]
                    && p["predecessor_log_id"] == self.f["predecessor_log_id"],
            )?;
        } else {
            require(self.ancestors.contains_key(lid))?;
        }
        let mut identity = json!({"network":p["network"],"genesis":p["genesis"],"role":p["role"],"issuer_name":p["issuer"]["name"],"issuer_registration":p["issuer"]["registration"],"genesis_seal_outpoint":p["genesis_seal_outpoint"]});
        if let Some(pr) = p.get("predecessor_log_id") {
            let parent = self.ancestors.get(s(pr)?).ok_or(FRAME)?;
            require(p["genesis_seal_outpoint"] == parent["handover_next_outpoint"])?;
            identity["predecessor_log_id"] = pr.clone();
            identity["predecessor_terminal_denials_root"] = parent["denials_root"].clone();
        }
        require(hex(&h_tag("seallink-log-id/1", &jcs(&identity))) == lid)?;
        let t = tx(self.chain, id)?;
        let h = n(&t["confirmed_height"])?;
        if n(&self.chain["tip_height"])? - h + 1 < self.depth {
            return Err("CHAIN_DEPTH_INSUFFICIENT".into());
        }
        anchored(t, Some(cp))?;
        let (mut j, mut w) = Journal::from_seed(
            &json!({"journal_id":"00".repeat(32)}),
            s(&p["network"])?,
            s(&p["genesis"])?,
        )?;
        let mut ctx = Context {
            input: self.input,
            chain: self.chain,
            modules: self.modules,
            depth: self.depth,
            budget: self.budget,
            proven_ancestor: false,
            journal: &mut j,
            witness: &mut w,
        };
        ctx.spine(t, p, None, false)?;
        self.budget = ctx.budget;
        crate::name::issuer(self.input, cp, s(&p["role"])?, h, self.modules)?;
        Ok(h)
    }
    fn authenticate_handovers(&mut self) -> R<()> {
        let f = self.f;
        let required = f.get("predecessor_log_id");
        let hops = f
            .get("predecessor_chain")
            .map(list)
            .transpose()?
            .unwrap_or(&[]);
        require(hops.len() <= 64)?;
        let default = json!({"journal_id":"00".repeat(32)});
        let (mut j, mut w) = Journal::from_seed(
            self.input.get("journal").unwrap_or(&default),
            s(&f["network"])?,
            s(&f["genesis"])?,
        )?;
        let mut next = required;
        let mut used = std::collections::BTreeSet::new();
        for h in hops {
            let hp = &h["checkpoint"]["payload"];
            require(
                next == hp.get("log_id")
                    && hp["terminal"] == true
                    && used.insert(s(&hp["log_id"])?),
            )?;
            next = hp.get("predecessor_log_id");
        }
        let mut prior = None;
        if let Some(pid) = next {
            require(!used.contains(s(pid)?))?;
            let h = j.log_head(s(pid)?).cloned().ok_or(FRAME)?;
            require(h["terminal"] == true && h["role"] == f["role"])?;
            if j.is_closed(&json!({"subject_kind":"log","role":h["role"],"log_id":pid})) {
                return Err(BAD.into());
            }
            self.ancestors.insert(s(pid)?.into(), h.clone());
            prior = Some(h);
        }
        let mut context = Context {
            input: self.input,
            chain: self.chain,
            modules: self.modules,
            depth: self.depth,
            budget: self.budget,
            proven_ancestor: false,
            journal: &mut j,
            witness: &mut w,
        };
        for h in hops.iter().rev() {
            let body = context.one(
                &h["checkpoint"],
                s(&h["checkpoint_txid"])?,
                prior.as_ref(),
                false,
                false,
            )?;
            self.ancestors
                .insert(s(&body["log_id"])?.into(), body.clone());
            prior = Some(body);
        }
        self.budget = context.budget;
        Ok(())
    }
    fn valid_record(&self, cp: &Value, obj: &Value, key: &Value, h: u64) -> R<()> {
        validate(obj, self.modules)?;
        let r = &obj["payload"];
        for k in ["log_id", "genesis", "network", "role"] {
            require(r[k] == cp[k])?;
        }
        require(
            r["denial_key"] == *key
                && r["issuer"]["name"] == cp["issuer"]["name"]
                && r["issuer"]["registration"] == cp["issuer"]["registration"],
        )?;
        crate::name::issuer(self.input, obj, s(&r["role"])?, h, self.modules)
    }
    fn mode4(&mut self) -> R<()> {
        let f = self.f;
        let next = &f["cp_next"];
        let q = &next["payload"];
        self.checkpoint(next, s(&f["cp_next_txid"])?)?;
        let k = n(&q["seq"])?;
        if k == 1 {
            let bad_handover = if let Some(pid) = q.get("predecessor_log_id") {
                let expected = &self.ancestors.get(s(pid)?).ok_or(FRAME)?["denials_root"];
                &q["predecessor_terminal_denials_root"] != expected
                    || &q["denials_root"] != expected
            } else {
                false
            };
            return require(
                bad_handover
                    || q["checkpoints_root"] != hex(&h_tag("seallink-log-ckpt-empty/1", &[]))
                    || q["batch_count"] != q["cumulative_entries_count"],
            );
        }
        let prev = &f["cp_prev"];
        let p = &prev["payload"];
        require(p["log_id"] == q["log_id"])?;
        let id = s(&f["cp_prev_txid"])?;
        self.checkpoint(prev, id)?;
        require(q["prev_log_outpoint"] == point(id, 1))?;
        let bad = p["terminal"] == true
            || p["seq"] != k - 1
            || q["prev_checkpoint_id"] != state_id(p)
            || n(&p["cumulative_entries_count"])?.checked_add(n(&q["batch_count"])?)
                != q["cumulative_entries_count"].as_u64();
        if let Some(ps) = f.get("peaks") {
            let peaks = list(ps)?;
            require(peaks.len() == (k - 2).count_ones() as usize)?;
            let bytes = peaks
                .iter()
                .map(|v| decode(s(v)?).map_err(str::to_string))
                .collect::<R<Vec<_>>>()?;
            let raw_root = bytes
                .iter()
                .rev()
                .cloned()
                .reduce(|r, l| node(&l, &r))
                .unwrap_or_else(|| h_tag("seallink-log-ckpt-empty/1", &[]).to_vec());
            require(p["checkpoints_root"] == hex(&raw_root))?;
            let ex =
                json!({"max_seq":k-1,"checkpoints_peaks":ps,"checkpoint_state_id":state_id(p)});
            return require(bad || q["checkpoints_root"] != append(&ex)?.1);
        }
        require(bad)
    }
    fn check(&mut self) -> R<()> {
        let f = self.f;
        validate(f, self.modules)?;
        if f["network"] != self.chain["network"] || f["genesis"] != self.chain["genesis"] {
            return Err("CHAIN_MISMATCH".into());
        }
        crate::ledger::observe(self.input)?;
        let target = &f[if f["fraud_mode"] == "invalid_checkpoint_chain" {
            "cp_next"
        } else {
            "cp_b"
        }]["payload"];
        for field in [
            "network",
            "genesis",
            "log_id",
            "genesis_seal_outpoint",
            "predecessor_log_id",
            "role",
        ] {
            require(target[field] == f[field])?;
        }
        self.authenticate_handovers()?;
        if f["fraud_mode"] == "invalid_checkpoint_chain" {
            return self.mode4();
        }
        let b = &f["cp_b"]["payload"];
        let h_b = self.checkpoint(&f["cp_b"], s(&f["cp_b_txid"])?)?;
        let seq_b = n(&b["seq"])?;
        let a = &f["cp_a"]["payload"];
        let has_a = f.get("cp_a").is_some();
        let (seq_a, h_a) = if has_a {
            let h = self.checkpoint(&f["cp_a"], s(&f["cp_a_txid"])?)?;
            require(
                a["issuer"]["name"] == b["issuer"]["name"]
                    && a["issuer"]["registration"] == b["issuer"]["registration"]
                    && h <= h_b,
            )?;
            let seq = n(&a["seq"])?;
            let (end_seq, root, end_id) = if a["log_id"] == b["log_id"] {
                (seq_b, &b["checkpoints_root"], &f["cp_b_txid"])
            } else {
                let terminal = self.ancestors.get(s(&a["log_id"])?).ok_or(FRAME)?;
                (
                    n(&terminal["max_seq"])?,
                    &terminal["checkpoints_root"],
                    &terminal["checkpoint_txid"],
                )
            };
            require(seq <= end_seq)?;
            if seq == end_seq {
                require(&f["cp_a_txid"] == end_id)?;
            } else {
                included(
                    &f["checkpoints_proof"],
                    seq,
                    end_seq - 1,
                    &json!(state_id(a)),
                    root,
                )?;
            }
            (seq, h)
        } else {
            require(seq_b == 1)?;
            (0, 0)
        };
        let omission = f["fraud_mode"] == "revocation_omission";
        let bproof = if omission {
            &f["smt_proof"]
        } else {
            &f["smt_proof_b"]
        };
        let key = &bproof["key_str"];
        smt(bproof, b, key)?;
        let first = if omission {
            &f["revocation"]
        } else {
            &f["rec_a"]
        };
        let old_present = if omission {
            require(has_a && first["payload"]["type"] == "seallink-log-revocation/1")?;
            self.valid_record(a, first, key, h_a)?;
            verify_batch(a, &f["batch_proof"], first, 2)?;
            true
        } else if has_a {
            let a_proof = &f["smt_proof_a"];
            smt(a_proof, a, key)?;
            if a_proof["state"] == "included" {
                require(a_proof["value"] == digest(first))?;
                self.valid_record(a, first, key, h_a)?;
                true
            } else {
                require(first.is_null())?;
                false
            }
        } else {
            false
        };
        let rec = &f["rec_b"];
        let mut upper = h_b;
        let mut intro_seq = None;
        if let Some(inc) = f.get("rec_b_inclusion") {
            let ic = &inc["checkpoint"];
            let ip = &ic["payload"];
            let ih = self.checkpoint(ic, s(&inc["checkpoint_txid"])?)?;
            let seq = n(&ip["seq"])?;
            require(
                ip["log_id"] == b["log_id"]
                    && seq <= seq_b
                    && if a["log_id"] != b["log_id"] {
                        seq >= 1
                    } else if omission {
                        seq >= seq_a
                    } else {
                        seq > seq_a
                    },
            )?;
            if seq == seq_b {
                require(inc["checkpoint_txid"] == f["cp_b_txid"])?;
            } else {
                included(
                    &inc["checkpoints_proof"],
                    seq,
                    seq_b - 1,
                    &json!(state_id(ip)),
                    &b["checkpoints_root"],
                )?;
            }
            require(h_a <= ih && ih <= h_b)?;
            let kind = if rec["payload"]["type"] == "seallink-log-revocation/1" {
                2
            } else {
                3
            };
            verify_batch(ip, &inc["batch_proof"], rec, kind)?;
            upper = ih;
            intro_seq = Some(seq);
        }
        if bproof["state"] == "absent" {
            return require(old_present);
        }
        let value = s(&bproof["value"])?;
        let adjacent = (!has_a || a["log_id"] == b["log_id"]) && seq_b == seq_a + 1;
        if !old_present {
            require(adjacent || intro_seq == Some(seq_a + 1))?;
        }
        if let Some(raw) = f.get("rec_b_raw_hex") {
            let blob = decode(s(raw)?)?;
            require(hex(&sha(&blob)) == value)?;
            let invalid = serde_json::from_slice::<Value>(&blob).map_or(true, |v| {
                jcs(&v) != blob || validate(&v, self.modules).is_err()
            });
            require(invalid)?;
            return require(omission || adjacent || intro_seq.is_some());
        }
        require(value == digest(rec))?;
        let r = &rec["payload"];
        if old_present {
            require(value != digest(first))?;
            if n(&r["state_seq"])? <= n(&first["payload"]["state_seq"])? {
                return Ok(());
            }
            if !omission
                && n(&r["state_seq"])? == n(&first["payload"]["state_seq"])? + 1
                && r["prev_record_id"] != digest(first)
            {
                return Ok(());
            }
        } else if r["type"] != "seallink-log-revocation/1" || r["state_seq"] != 1 {
            return Ok(());
        }
        require(omission || adjacent || intro_seq.is_some())?;
        let name = s(&b["issuer"]["name"])?;
        let updates =
            list(&self.chain["names"][name]["updates"]).map_err(|_| "NAME_HISTORY_UNAVAILABLE")?;
        let start = if has_a {
            h_a
        } else {
            n(&updates.first().ok_or("NAME_HISTORY_UNAVAILABLE")?["confirmed_height"])?
        };
        let mut heights = vec![start, upper];
        for u in updates {
            let h = n(&u["confirmed_height"])?;
            if (start..=upper).contains(&h) {
                heights.push(h);
            }
        }
        heights.sort_unstable();
        heights.dedup();
        for h in heights {
            match self.valid_record(b, rec, key, h) {
                Ok(()) => return Err(FRAME.into()),
                Err(err)
                    if matches!(
                        err.as_str(),
                        "WIRE_SIGNATURE"
                            | "NAME_OWNER_MISMATCH"
                            | "NAME_ROLE_CHANGED"
                            | "CRED_ISSUER_CLOSED"
                            | "NAME_NOT_FOUND"
                            | "NAME_VALUE_INVALID"
                            | FRAME
                    ) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

pub(super) fn run(i: &Value, modules: &[&str]) -> Decision {
    let f = &i["fraud"];
    let depth = i["operator_min_depth"].as_u64().unwrap_or(1).max(1);
    let result = Proof {
        input: i,
        f,
        chain: &i["chain"],
        modules,
        depth,
        budget: i["max_total_0x14_steps"].as_u64().unwrap_or(16384),
        ancestors: Default::default(),
    }
    .check();
    if let Err(err) = result {
        if err.starts_with("incomplete:") {
            return Decision::unsupported(err);
        }
        return Decision::refuse(err);
    }
    let default = json!({"journal_id":"00".repeat(32)});
    let saved = Journal::from_seed(
        i.get("journal").unwrap_or(&default),
        i["chain"]["network"].as_str().unwrap_or("main"),
        i["chain"]["genesis"].as_str().unwrap_or(""),
    );
    let (mut journal, mut witness) = match saved {
        Ok(v) => v,
        Err(e) => return Decision::refuse(e),
    };
    let body = json!({"cause":BAD,"subject":subject(f),"observed_at":i["chain"]["now"],"observed_height":i["chain"]["tip_height"]});
    if let Err(err) = journal.close(&mut witness, body) {
        return Decision::refuse(err);
    }
    let followup = if let Some(ticket) = i.get("post_fraud_ticket") {
        Some(("artifact_ticket", "ticket", ticket))
    } else {
        i.get("post_fraud_release")
            .map(|r| ("release", "release", r))
    };
    if let Some((runner, key, value)) = followup {
        let mut args = i.clone();
        args[key] = value.clone();
        args["policy"] = i["post_fraud_policy"].clone();
        args["log_ctx"] = i["post_fraud_log_ctx"].clone();
        let mut stored = i.get("journal").cloned().unwrap_or(default);
        stored["initial_entries"] = json!(journal.entries);
        for k in [
            "pos",
            "commitment",
            "witness_pos",
            "witness_commitment",
            "external_witness",
        ] {
            if let Some(m) = stored.as_object_mut() {
                m.remove(k);
            }
        }
        args["journal"] = stored;
        let mut enabled = modules.to_vec();
        if runner == "artifact_ticket" && !enabled.contains(&"artifact-notarization") {
            enabled.push("artifact-notarization");
        }
        return crate::artifact::run(runner, &args, &enabled)
            .unwrap_or_else(|| Decision::unsupported("post-fraud artifact verification"));
    }
    Decision::admit()
}
