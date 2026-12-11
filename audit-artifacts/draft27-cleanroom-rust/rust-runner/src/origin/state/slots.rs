//! SPEC-04 §§3.4–3.5. Follow spends independently of the holder's presentation order.
use super::*;

struct View<'a, 'j> {
    journal: Option<&'j mut crate::journal::Journal>,
    i: &'a Value,
    cert: &'a Value,
    oid: String,
    closures: Vec<Value>,
    guardians: Vec<Value>,
    disclosure_missing: bool,
}
type C<T> = Result<T, String>;

fn num(v: &Value) -> C<u64> {
    v.as_u64().ok_or_else(|| INCOMPLETE.into())
}
fn id(v: &Value) -> C<&str> {
    v.as_str().ok_or_else(|| INCOMPLETE.into())
}
fn op(txid: &str, vout: u64) -> Value {
    json!({"txid":txid,"vout":vout})
}
fn vacant(state: &str, pt: Value) -> Value {
    json!({"state":state,"outpoint":pt})
}
fn txo<'a>(c: &'a Value, point: &Value) -> C<&'a Value> {
    ledger::output(&c["txs"][id(&point["txid"])?], num(&point["vout"])?)
        .ok_or_else(|| INCOMPLETE.into())
}
fn spk(tx: &Value, n: u64, pol: &Value) -> bool {
    ledger::compile(pol)
        .ok()
        .zip(ledger::output(tx, n))
        .is_some_and(|((s, _), o)| o["script_pubkey_hex"] == hex::encode(s))
}
fn spends(tx: &Value, pt: &Value) -> bool {
    arr(&tx["inputs"])
        .iter()
        .any(|i| i["prev_txid"] == pt["txid"] && i["prev_vout"] == pt["vout"])
}
fn spent<'a>(c: &'a Value, pt: &Value) -> C<Option<(&'a str, &'a Value, Option<u64>)>> {
    let out = txo(c, pt)?;
    let explicit = out["spent_by_txid"]
        .as_str()
        .or(out["mempool_spent_by_txid"].as_str());
    let mut spending = None;
    for (txid, tx) in c["txs"].as_object().ok_or(INCOMPLETE)? {
        if spends(tx, pt) {
            if explicit.is_some_and(|x| x != txid) || spending.is_some() {
                return Err(INCOMPLETE.into());
            }
            let h = tx["confirmed_height"].as_u64();
            if let Some(h) = h {
                if c["blocks"][id(&tx["block_hash"])?] != h {
                    return Err(INCOMPLETE.into());
                }
            } else if tx["in_mempool"] != true {
                return Err(INCOMPLETE.into());
            }
            spending = Some((txid.as_str(), tx, h));
        }
    }
    if explicit.is_some() && spending.is_none() {
        return Err(INCOMPLETE.into());
    }
    Ok(spending)
}
fn halts_slot(body: &Value, origin_id: &str, point: &Value, cutoff: Option<u64>) -> bool {
    let subject = &body["subject"];
    body["cause"] == "SEAL_SPENT"
        && subject["subject_kind"] == "guardian_slot"
        && subject["origin_id"] == origin_id
        && subject["outpoint"] == *point
        && cutoff.is_none_or(|limit| body["observed_height"].as_u64().is_some_and(|h| h <= limit))
}

pub(in crate::origin) fn persisted_halt(
    journal: &Value,
    origin_id: &str,
    point: &Value,
    cutoff: Option<u64>,
) -> bool {
    let closures = &journal["closures"];
    arr(&journal["initial_entries"])
        .iter()
        .filter(|entry| entry["kind"] == "closure")
        .map(|entry| &entry["body"])
        .chain(arr(closures))
        .chain(
            closures
                .as_object()
                .into_iter()
                .flat_map(|map| map.values()),
        )
        .any(|body| halts_slot(body, origin_id, point, cutoff))
}
impl<'a> View<'a, '_> {
    fn actor_context(&self) -> Value {
        let mut i = self.i.clone();
        let m = i.as_object_mut().unwrap();
        m.remove("origin_bundle");
        // Resolve *this actor's* certificate by the oid of its own verified name.
        m.remove("assert_binding_id");
        m.remove("expect_slot_states");
        i
    }
    fn authority(&self, env: &Value, h: u64) -> C<()> {
        let p = &env["payload"];
        let pin = &p["issuer"];
        if !["issuer", "capacity_authority"].iter().any(|k| {
            self.cert[*k].is_object()
                && ["name", "registration"]
                    .iter()
                    .all(|f| pin[*f] == self.cert[*k][*f])
        }) {
            return Err(INCOMPLETE.into());
        }
        verify_issuer(&self.actor_context(), env, pin, "cred", h, false, None)
    }
    fn assented(&self, env: &Value, h: u64, time: u64) -> bool {
        let p = &env["payload"];
        let gid = crypto::object_id(p);
        arr(&self.i["origin_bundle"]["guardian_assents"])
            .iter()
            .any(|a| {
                let x = &a["payload"];
                let Some(issued) = x["issued_at"].as_u64() else {
                    return false;
                };
                let Some(expired) = x["expires_at"].as_u64() else {
                    return false;
                };
                if x["target_type"] != "seallink-guardian/1"
                    || x["target_id"] != gid
                    || x["party_name"] != p["guardian"]["name"]
                    || x["party_role"] != "guardian"
                    || expired <= issued
                    || expired - issued > 259200
                    || issued > time.saturating_add(7200)
                    || expired <= time
                    || check_chain_scope(a, &self.i["chain"]).is_err()
                    || ingress(a, "seallink-assent/1", self.i).is_err()
                {
                    return false;
                }
                let anchors = &self.i["origin_bundle"]["guardian_assent_anchors"];
                let aid = crypto::object_id(a);
                let Some(desc) = anchors.get(&gid).or_else(|| anchors.get(&aid)) else {
                    return false;
                };
                let txid = desc.get("txid").unwrap_or(desc);
                let proof = desc.get("batch_proof");
                let (action, digest) = match proof {
                    Some(proof)
                        if proof["leaf_digest"] == aid
                            && proof["root"]
                                .as_str()
                                .is_some_and(|root| ledger::batch_verify(proof, root)) =>
                    {
                        ("0x02", proof["root"].as_str().unwrap())
                    }
                    Some(_) => return false,
                    None => ("0x01", aid.as_str()),
                };
                let Ok((anchor, anchor_height)) =
                    anchored(self.i, txid, action, digest, INCOMPLETE)
                else {
                    return false;
                };
                let Some(at) = anchor["block_time"]
                    .as_u64()
                    .or_else(|| self.i["chain"]["block_times"][anchor_height.to_string()].as_u64())
                else {
                    return false;
                };
                if anchor_height > h || issued > at.saturating_add(7200) || at >= expired {
                    return false;
                }
                let mut pin = p["guardian"].clone();
                pin["role_policy"] = a["signatures"]["policy"].clone();
                verify_issuer(&self.actor_context(), a, &pin, "grant", h, false, Some(h)).is_ok()
            })
    }
    fn closed(&self, pt: &Value, cutoff: Option<u64>) -> bool {
        persisted_halt(&self.i["journal"], &self.oid, pt, cutoff)
            || self
                .closures
                .iter()
                .any(|body| halts_slot(body, &self.oid, pt, cutoff))
    }
    fn close(&mut self, pt: &Value, spend: Option<&str>) -> C<()> {
        if self.i["at_height"].is_u64() || self.closed(pt, None) {
            return Ok(());
        }
        let mut b = json!({"cause":"SEAL_SPENT","observed_at":self.i["chain"]["now"],"observed_height":self.i["chain"]["tip_height"],"subject":{"subject_kind":"guardian_slot","origin_id":self.oid,"outpoint":pt}});
        if let Some(s) = spend {
            b["spend_txid"] = s.into();
        }
        // Persist on the supplied fenced journal before advancing to a successor.
        if let Some(j) = self.journal.as_deref_mut() {
            j.record_closure(&b)?;
        }
        self.closures.push(b);
        Ok(())
    }
    fn appoint(
        &self,
        cur: &Value,
        num_slot: &str,
        roster: &Value,
        txid: &str,
        tx: &Value,
        h: u64,
        effective: u64,
    ) -> C<Value> {
        let c = &self.i["chain"];
        let f = ledger::frame_from_tx(tx)?;
        let initial = f["action"] == "0x12";
        if !(initial && cur["state"] == "initial_vacant" && roster["revision"] == 1
            || f["action"] == "0x0d")
        {
            return Err(INCOMPLETE.into());
        }
        let env = arr(&self.i["origin_bundle"]["guardian_records"])
            .iter()
            .find(|r| f["commitment"] == crypto::object_id(r))
            .ok_or(INCOMPLETE)?;
        let p = &env["payload"];
        ingress(env, "seallink-guardian/1", self.i)?;
        if p["network"] != c["network"]
            || p["genesis"] != c["genesis"]
            || p["activation_mode"] != if initial { "initial" } else { "appointed" }
            || p["origin_id"] != self.oid
            || p["slot"].to_string() != num_slot
            || p["revision"] != roster["revision"]
            || p["prev_outpoint"] != cur["outpoint"]
        {
            return Err(INCOMPLETE.into());
        }
        self.authority(env, h)?;
        let a = &p["active_policy"];
        let d = &roster["disposer_pk"];
        if a["template"] != "either_of_2"
            || a["keys"]["a"] != *d && a["keys"]["b"] != *d
            || a["keys"]["a"] == a["keys"]["b"]
        {
            return Err(INCOMPLETE.into());
        }
        let g = if a["keys"]["a"] == *d {
            &a["keys"]["b"]
        } else {
            &a["keys"]["a"]
        };
        let authorized = tx["block_time"]
            .as_u64()
            .or_else(|| c["block_times"][h.to_string()].as_u64())
            .is_some_and(|time| self.assented(env, h, time));
        if p["term"]["mode"] == "calendar"
            && self.i["origin_bundle"]["opened_majority_unix"]
                .as_u64()
                .is_some_and(|t| p["term"]["not_after_unix"].as_u64().is_none_or(|n| n > t))
        {
            return Err("GUARDIAN_INACTIVE".into());
        }
        let (state, n) = if initial {
            let record = arr(&self.cert["guardian_policy"]["slots"])
                .iter()
                .find(|s| s["slot"] == p["slot"])
                .ok_or(INCOMPLETE)?;
            let d = &self.i["origin_bundle"]["initial_guardian_disclosures"][num_slot];
            let mut salt = hex::decode(id(&d["salt_hex"])?).map_err(|_| INCOMPLETE)?;
            if salt.len() != 32 || d.get("name_pin").is_some_and(|v| *v != p["guardian"]) {
                return Err(INCOMPLETE.into());
            }
            salt.extend(crypto::jcs(&p["guardian"]));
            if record["initial_guardian_commitment"]
                != hex::encode(crypto::tagged("seallink-clause/1", &salt))
            {
                return Err(INCOMPLETE.into());
            }
            let n = num(&p["active_vout"])?;
            if !spk(tx, n, a) {
                return Err(INCOMPLETE.into());
            }
            (
                if authorized {
                    "active"
                } else {
                    "zero_authority"
                },
                n,
            )
        } else {
            let n = num(&p["pending_vout"])?;
            let delay = num(&p["effective_delay_blocks"])?;
            if h < effective
                || delay < num(&self.cert["guardian_policy"]["appointment_delay_blocks"])?
            {
                return Err("GUARDIAN_INACTIVE".into());
            }
            let policy = json!({"kind":"branch","template":"guardian_slot_pending","keys":{"guardian":g,"disposer":d,"challenger":roster["challenger_pk"]},"delay_blocks":delay});
            if policy != p["pending_policy"] || !spk(tx, n, &policy) {
                return Err(INCOMPLETE.into());
            }
            ("pending_delay", n)
        };
        Ok(
            json!({"state":state,"outpoint":op(txid,n),"guardian":p["guardian"],"term":p["term"],"guardian_id":crypto::object_id(p),"active_since":h,"record":p,"assented":authorized}),
        )
    }
    fn walk(&mut self, mut cur: Value, n: &str, roster: &Value, eval: u64, eff: u64) -> C<Value> {
        let c = &self.i["chain"];
        let vacant_policy = both(&roster["disposer_pk"], &roster["arbiter_pk"]);
        let d = self.i["operator_min_depth"].as_u64().unwrap_or(1).max(1);
        for hops in 0..=256 {
            if cur["state"] == "contested_burned" {
                return Ok(cur);
            }
            let pt = cur["outpoint"].clone();
            let out = txo(c, &pt)?;
            let active = ["active", "zero_authority", "halted"]
                .contains(&cur["state"].as_str().unwrap_or(""));
            let spending = spent(c, &pt)?;
            if cur["state"] == "active" {
                let start = num(&cur["active_since"])?.max(eff);
                let end = spending
                    .and_then(|(_, _, height)| height)
                    .unwrap_or(eval)
                    .min(eval);
                if start <= end {
                    self.guardians
                        .push(json!({"pin":cur["guardian"], "from":start, "through":end}));
                }
            }
            if spending.is_some_and(|(_, _, height)| height.is_some_and(|h| h > eval)) {
                // The confirmed spend supersedes an earlier local mempool halt.
                // At this roster snapshot the coin remained unspent.
                return Ok(cur);
            }
            let Some((txid, tx, h)) =
                spending.filter(|(_, _, height)| height.is_some() || c["tip_height"] == eval)
            else {
                if active
                    && eval == c["tip_height"].as_u64().unwrap_or(0)
                    && out["absent_from_utxo"] == true
                {
                    self.close(&pt, None)?;
                    cur["state"] = "halted".into();
                } else if active
                    && self.closed(
                        &pt,
                        (self.i["at_height"].is_u64() || c["tip_height"] != eval).then_some(eval),
                    )
                {
                    cur["state"] = "halted".into();
                } else if !active
                    && out["absent_from_utxo"] == true
                    && eval == num(&c["tip_height"])?
                {
                    return Err(INCOMPLETE.into());
                }
                return Ok(cur);
            };
            let confirmed = h.is_some_and(|h| {
                num(&c["tip_height"])
                    .ok()
                    .is_some_and(|t| t >= h && t - h + 1 >= d)
            });
            if !confirmed {
                if active {
                    self.close(&pt, Some(txid))?;
                    cur["state"] = "halted".into();
                }
                return Ok(cur);
            }
            if h.is_some_and(|height| height < eff) && roster["revision"] == 1 {
                cur["state"] = "contested_burned".into();
                return Ok(cur);
            }
            if hops == 256 {
                return Err(INCOMPLETE.into());
            }
            let h = h.ok_or(INCOMPLETE)?;
            let structural = || -> C<Value> {
                ledger::witness_profile(c, tx)?;
                if cur["state"] == "initial_vacant" || cur["state"] == "vacant" {
                    return self.appoint(&cur, n, roster, txid, tx, h, eff);
                }
                if active {
                    if spk(tx, 0, &vacant_policy) {
                        return Ok(vacant("vacant", op(txid, 0)));
                    }
                    return Err(INCOMPLETE.into());
                }
                if cur["state"] != "pending_delay" {
                    return Err(INCOMPLETE.into());
                }
                let f = ledger::frame_from_tx(tx).ok();
                let p = &cur["record"];
                if !f.as_ref().is_some_and(|f| f["action"] == "0x0e") {
                    return if spk(tx, 0, &vacant_policy) {
                        Ok(vacant("vacant", op(txid, 0)))
                    } else {
                        Err(INCOMPLETE.into())
                    };
                }
                if f.unwrap()["commitment"] != cur["guardian_id"]
                    || !spk(tx, 0, &p["active_policy"])
                {
                    return Err(INCOMPLETE.into());
                }
                let i = arr(&tx["inputs"])
                    .iter()
                    .find(|a| a["prev_txid"] == pt["txid"] && a["prev_vout"] == pt["vout"])
                    .ok_or(INCOMPLETE)?;
                let w = arr(&i["witness"]);
                let csv = num(&i["sequence"])?;
                let delay = num(&p["effective_delay_blocks"])?;
                let script = ledger::compile(&p["pending_policy"])?.1;
                if w.len() != 4
                    || w[3] != hex::encode(script)
                    || w[1..3].iter().any(|s| {
                        s.as_str()
                            .and_then(|h| hex::decode(h).ok())
                            .and_then(|v| ledger::selector(&v))
                            != Some(false)
                    })
                    || csv > u32::MAX as u64
                    || csv & 0x80400000 != 0
                    || (csv & 65535) < delay
                    || h < num(&cur["active_since"])?.saturating_add(delay)
                {
                    return Err(INCOMPLETE.into());
                }
                let mut next = cur.clone();
                next["state"] = if cur["assented"] == true {
                    "active"
                } else {
                    "zero_authority"
                }
                .into();
                next["active_since"] = h.into();
                next["outpoint"] = op(txid, 0);
                Ok(next)
            };
            match structural() {
                Ok(new) => {
                    if active && new["state"] == "vacant" {
                        self.close(&pt, Some(txid))?;
                    }
                    cur = new;
                }
                Err(e) if e.starts_with("UNIMPLEMENTED") => return Err(e),
                Err(_) => {
                    if let Ok(frame) = ledger::frame_from_tx(tx) {
                        if matches!(frame["action"].as_str(), Some("0x12" | "0x0d")) {
                            let records = arr(&self.i["origin_bundle"]["guardian_records"]);
                            let missing = !records
                                .iter()
                                .any(|r| crypto::object_id(r) == frame["commitment"]);
                            self.disclosure_missing |= missing
                                || (frame["action"] == "0x12"
                                    && self.i["origin_bundle"]["initial_guardian_disclosures"]
                                        .get(n)
                                        .is_none());
                        }
                    }
                    cur["state"] = "contested_burned".into();
                    return Ok(cur);
                }
            }
        }
        Err(INCOMPLETE.into())
    }
    fn all(&mut self, slots: &mut Value, roster: &Value, horizon: u64, eff: u64) -> C<()> {
        for (k, v) in slots.as_object_mut().ok_or(INCOMPLETE)? {
            *v = self.walk(v.clone(), k, roster, horizon, eff)?;
        }
        Ok(())
    }
}
pub(in crate::origin) fn evaluate(i: &Value, p: &Value, eval: u64) -> C<Value> {
    evaluate_with_journal(i, p, eval, None)
}
pub(super) fn evaluate_with_journal(
    i: &Value,
    p: &Value,
    eval: u64,
    journal: Option<&mut crate::journal::Journal>,
) -> C<Value> {
    let c = &i["chain"];
    let b = &i["origin_bundle"];
    let mut roster = p["guardian_policy"].clone();
    let mut view = View {
        i,
        journal,
        cert: p,
        oid: crypto::object_id(p),
        closures: vec![],
        guardians: vec![],
        disclosure_missing: false,
    };
    let mut eff = num(&c["txs"][id(&b["origin_anchor_txid"])?]["confirmed_height"])?;
    let mut pt = outpoint(&roster["roster_seal"]);
    let mut slots = json!({});
    for s in arr(&roster["slots"]) {
        slots[s["slot"].to_string()] = vacant("initial_vacant", outpoint(&s["vacant_utxo"]));
    }
    if b.get("roster_records").is_some_and(|x| !x.is_array()) {
        return Err(INCOMPLETE.into());
    }
    for depth in 0..=256 {
        let spend = spent(c, &pt)?
            .filter(|(_, _, h)| h.map_or(c["tip_height"] == eval, |height| height <= eval));
        let Some((txid, tx, h)) = spend else {
            if txo(c, &pt)?["absent_from_utxo"] == true && num(&c["tip_height"])? == eval {
                return Err(INCOMPLETE.into());
            }
            break;
        };
        let Some(h) = h else { break };
        if depth == 256 || h < eff {
            return Err(INCOMPLETE.into());
        }
        let f = ledger::frame_from_tx(tx).map_err(|_| INCOMPLETE)?;
        if f["action"] != "0x0f" {
            return Err(INCOMPLETE.into());
        }
        let env = arr(&b["roster_records"])
            .iter()
            .find(|r| f["commitment"] == crypto::object_id(r))
            .ok_or(INCOMPLETE)?;
        let r = &env["payload"];
        let delay = num(&r["effective_delay_blocks"])?;
        if check_chain_scope(env, c).is_err()
            || r["origin_id"] != view.oid
            || r["prev_revision"] != roster["revision"]
            || num(&r["revision"])? != num(&roster["revision"])? + 1
            || r["prev_roster_outpoint"] != pt
            || delay < num(&p["guardian_policy"]["appointment_delay_blocks"])?
        {
            return Err(INCOMPLETE.into());
        }
        ledger::witness_profile(c, tx).map_err(|_| INCOMPLETE)?;
        ingress(env, "seallink-guardian-roster/1", i).map_err(|_| INCOMPLETE)?;
        view.authority(env, h)?;
        let next_eff = eff.max(h.checked_add(delay).ok_or(INCOMPLETE)?);
        let vac = both(&r["disposer_pk"], &r["arbiter_pk"]);
        let n = num(&r["next_roster_vout"])?;
        if r["next_roster_policy"] != vac || !spk(tx, n, &vac) {
            return Err(INCOMPLETE.into());
        }
        if next_eff > eval {
            break;
        }
        if num(&c["tip_height"])? - h + 1 < i["operator_min_depth"].as_u64().unwrap_or(1) {
            return Err("CHAIN_DEPTH_INSUFFICIENT".into());
        }
        view.all(&mut slots, &roster, next_eff, eff)?;
        let mut new = json!({});
        let mut consumed = HashSet::new();
        consumed.insert(crypto::object_id(&op(txid, n)));
        for s in arr(&r["slots"]) {
            let mode = id(&s["action"])?;
            let dest = s["slot"].to_string();
            let moved = if mode == "new_vacant" {
                let idx = num(&s["new_vacant_vout"])?;
                let pt = op(txid, idx);
                if s["new_vacant_policy"] != vac
                    || !spk(tx, idx, &vac)
                    || !consumed.insert(crypto::object_id(&pt))
                {
                    return Err(INCOMPLETE.into());
                }
                vacant("vacant", pt)
            } else {
                if roster["disposer_pk"] != r["disposer_pk"]
                    || roster["arbiter_pk"] != r["arbiter_pk"]
                {
                    return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
                }
                let active = mode == "retain_active";
                let dst = &s[if active {
                    "active_outpoint"
                } else {
                    "vacant_outpoint"
                }];
                let prior = slots.as_object().ok_or(INCOMPLETE)?.values().find(|it| {
                    it["outpoint"] == *dst
                        && if active {
                            ["active", "zero_authority"]
                                .contains(&it["state"].as_str().unwrap_or(""))
                                && it["guardian_id"] == s["guardian_id"]
                        } else {
                            it["state"] == "vacant" || it["state"] == "initial_vacant"
                        }
                });
                if consumed.insert(crypto::object_id(dst)) {
                    prior.cloned().map(|mut x| {
                        if !active {
                            x["state"] = "vacant".into();
                        }
                        x
                    })
                } else {
                    None
                }
                .unwrap_or_else(|| vacant("contested_burned", dst.clone()))
            };
            new[dest] = moved;
        }
        slots = new;
        pt = op(txid, n);
        roster = r.clone();
        eff = next_eff;
    }
    view.all(&mut slots, &roster, eval, eff)?;
    Ok(
        json!({"revision":roster["revision"],"revision_size":roster["revision_size"],"quorums":roster["quorums"],"slots":slots,"closures":view.closures,"guardians":view.guardians,"disclosure_missing":view.disclosure_missing}),
    )
}
