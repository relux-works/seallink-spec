//! Fenced-journal protocol model for the conformance runner (SPEC-06 §6).
//! Local entry storage and the external CAS register are logically independent.
//! Neither the JSON snapshots nor this in-process register provide crash durability.
use crate::wire::{canonical, tagged, verify};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
type Check<T> = Result<T, String>;
const DOMAIN: &str = "seallink-journal/1";
fn c0(id: &Value) -> Check<String> {
    let s = id.as_str().ok_or("JOURNAL_LOST")?;
    if s.len() != 64
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("JOURNAL_LOST".into());
    }
    Ok(hex::encode(tagged(
        DOMAIN,
        &hex::decode(s).map_err(|_| "JOURNAL_LOST")?,
    )))
}
fn advance_hash(prev: &str, b: &[u8]) -> Check<String> {
    let mut pre = hex::decode(prev).map_err(|_| "JOURNAL_LOST")?;
    pre.extend_from_slice(b);
    Ok(hex::encode(tagged(DOMAIN, &pre)))
}
fn position(j: &Value, k: &str) -> Check<u64> {
    match j.get(k) {
        None => Ok(0),
        Some(v) => v.as_u64().ok_or_else(|| "JOURNAL_LOST".into()),
    }
}
pub fn continuity(j: &Value) -> Check<()> {
    if j["witness_readable"] == false || j["store_readable"] == false {
        return Err("JOURNAL_LOST".into());
    }
    let head0 = c0(&j["journal_id"])?;
    if j.get("witness_journal_id")
        .is_some_and(|x| x != &j["journal_id"])
    {
        return Err("JOURNAL_LOST".into());
    }
    if j["write_token_active"] == false
        || j.get("active_write_token")
            .is_some_and(|x| j.get("write_token").is_some_and(|t| t != x))
    {
        return Err("JOURNAL_FENCED".into());
    }
    let pos = position(j, "pos")?;
    let wp = position(j, "witness_pos")?;
    let head = j["commitment"]
        .as_str()
        .or_else(|| (pos == 0).then_some(head0.as_str()));
    let witness = j["witness_commitment"]
        .as_str()
        .or_else(|| (wp == 0).then_some(head0.as_str()))
        .ok_or("JOURNAL_LOST")?;
    if pos == wp && head == Some(witness) {
        return Ok(());
    }
    if wp.checked_add(1) == Some(pos)
        && j["entries"]
            .as_array()
            .and_then(|a| a.last())
            .is_some_and(|e| {
                e["prev_commitment"] == witness
                    && e["pos"] == pos
                    && e["journal_id"] == j["journal_id"]
                    && advance_hash(witness, &canonical(e)).ok().as_deref() == head
                    && head.is_some()
            })
    {
        return Ok(());
    }
    Err("JOURNAL_LOST".into())
}
// One atomic compare-and-advance operation at the witness. Replicas retain
// independent local head and write token; observing a newer token cannot renew it.
#[derive(Clone)]
struct Cas {
    s: Arc<Mutex<(String, u64, u64, String)>>,
}
impl Cas {
    fn new(id: &str, head: String) -> Self {
        Self {
            s: Arc::new(Mutex::new((id.into(), 1, 0, head))),
        }
    }
    fn fence(&self) -> Check<()> {
        let mut s = self.s.lock().map_err(|_| "JOURNAL_LOST")?;
        s.1 = s.1.checked_add(1).ok_or("JOURNAL_LOST")?;
        Ok(())
    }
    fn read(&self) -> Check<(String, u64, u64, String)> {
        Ok(self.s.lock().map_err(|_| "JOURNAL_LOST")?.clone())
    }
    fn advance(&self, id: &str, token: u64, pos: u64, from: &str, to: &str) -> Check<()> {
        let mut s = self.s.lock().map_err(|_| "JOURNAL_LOST")?;
        if s.0 != id {
            return Err("JOURNAL_LOST".into());
        }
        if s.1 != token || s.2 != pos || s.3 != from {
            return Err("JOURNAL_FENCED".into());
        }
        s.2 = s.2.checked_add(1).ok_or("JOURNAL_LOST")?;
        s.3 = to.into();
        Ok(())
    }
}
fn retained(e: &Value) -> bool {
    !(e["kind"] == "settlement"
        && e["body"]["outcome"] == "uncertain"
        && e["body"]["settlements"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|s| s["released"] != "0"))
}
fn write(
    root: &Path,
    j: &mut Value,
    kind: &str,
    body: &Value,
    cfg: &Value,
    external: Option<(&Cas, u64)>,
) -> Check<Value> {
    continuity(j)?;
    let id = j["journal_id"].as_str().ok_or("JOURNAL_LOST")?.to_owned();
    let pos = position(j, "pos")?;
    let prev = j["commitment"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or(c0(&j["journal_id"])?);
    let old_wp = position(j, "witness_pos")?;
    if old_wp < pos {
        let entry = j["entries"]
            .as_array()
            .and_then(|a| a.last())
            .ok_or("JOURNAL_LOST")?;
        verify(root, &canonical(entry), cfg).map_err(|_| "JOURNAL_LOST")?;
        if !retained(entry) {
            return Err("JOURNAL_LOST".into());
        }
        if let Some((w, t)) = external {
            w.advance(
                &id,
                t,
                old_wp,
                entry["prev_commitment"].as_str().ok_or("JOURNAL_LOST")?,
                &prev,
            )?
        }
        j["witness_pos"] = pos.into();
        j["witness_commitment"] = prev.clone().into();
    }
    if let Some((w, t)) = external {
        let (actual, token, wp, wh) = w.read()?;
        if actual != id {
            return Err("JOURNAL_LOST".into());
        }
        if token != t || wp != pos || wh != prev {
            return Err("JOURNAL_FENCED".into());
        }
    }
    if j.get("entries").is_some_and(|e| !e.is_array()) {
        return Err("JOURNAL_LOST".into());
    }
    let n = pos.checked_add(1).ok_or("JOURNAL_LOST")?;
    let entry = json!({"type":"seallink-journal-entry/1","journal_id":id,"pos":n,"prev_commitment":prev,"kind":kind,"body":body});
    let data = canonical(&entry);
    verify(root, &data, cfg)?;
    if !retained(&entry) {
        return Err("WIRE_MEMBER".into());
    }
    let head = advance_hash(&prev, &data)?;
    if j.get("entries").is_none() {
        j["entries"] = json!([])
    }
    j["entries"]
        .as_array_mut()
        .ok_or("JOURNAL_LOST")?
        .push(entry.clone());
    j["pos"] = n.into();
    j["commitment"] = head.clone().into();
    if let Some((w, t)) = external {
        w.advance(&id, t, pos, &prev, &head)?
    }
    j["witness_pos"] = n.into();
    j["witness_commitment"] = head.into();
    Ok(entry)
}
pub fn append(root: &Path, j: &mut Value, kind: &str, body: &Value, cfg: &Value) -> Check<Value> {
    write(root, j, kind, body, cfg, None)
}
pub fn consume_nonce(
    root: &Path,
    j: &mut Value,
    scope: &str,
    nonce: &str,
    request_id: &str,
    expires_at: u64,
    cfg: &Value,
) -> Check<()> {
    continuity(j)?;
    if j["auth_nonces"][nonce]["used"] == true
        || j["entries"].as_array().into_iter().flatten().any(|e| {
            e["kind"] == "nonce" && e["body"]["scope"] == scope && e["body"]["nonce"] == nonce
        })
    {
        return Err("INVOKE_REPLAY".into());
    }
    append(
        root,
        j,
        "nonce",
        &json!({"scope":scope,"nonce":nonce,"invocation_id":request_id,"expires_at":expires_at}),
        cfg,
    )?;
    if j["auth_nonces"].get(nonce).is_some() {
        j["auth_nonces"][nonce]["used"] = true.into()
    }
    Ok(())
}
fn replay(root: &Path, i: &Value, cfg: &Value) -> Check<Value> {
    let id = &i["journal_id"];
    let mut head = c0(id)?;
    let mut n = 0u64;
    let mut previous = head.clone();
    let entries = i["entries"].as_array().ok_or("JOURNAL_LOST")?;
    let require = i["require_witness"] != false;
    if require
        && (i["witness_pos"].as_u64().is_none() || i["witness_commitment"].as_str().is_none())
    {
        return Err("JOURNAL_LOST".into());
    }
    if i["write_token_active"] == false {
        return Err("JOURNAL_FENCED".into());
    }
    let mut reconstructed = json!({"closures":[],"nonces":{},"sessions":{},"migrations_applied":{},"log_heads":{},"manifest_heads":{},"invocations":{},"quota_balances":{},"quota_watermarks":{}});
    for e in entries {
        n = n.checked_add(1).ok_or("JOURNAL_LOST")?;
        let data = canonical(e);
        verify(root, &data, cfg).map_err(|_| "JOURNAL_LOST")?;
        if e["journal_id"] != *id || e["pos"] != n || e["prev_commitment"] != head || !retained(e) {
            return Err("JOURNAL_LOST".into());
        }
        previous = head;
        head = advance_hash(&previous, &data)?;
        let b = &e["body"];
        let field = |k: &str| b[k].as_str().ok_or("JOURNAL_LOST");
        match e["kind"].as_str() {
            Some("closure") => reconstructed["closures"]
                .as_array_mut()
                .ok_or("JOURNAL_LOST")?
                .push(b.clone()),
            Some("nonce") => reconstructed["nonces"][field("scope")?][field("nonce")?] = b.clone(),
            Some("manifest-head") => reconstructed["manifest_heads"][field("name")?] = b.clone(),
            Some("log-head") => reconstructed["log_heads"][field("log_id")?] = b.clone(),
            Some("session-state") => reconstructed["sessions"][field("session_id")?] = b.clone(),
            Some("migration-applied") => {
                reconstructed["migrations_applied"][field("migration_id")?] = b.clone()
            }
            Some("reservation") => {
                reconstructed["invocations"][field("invocation_id")?] =
                    json!({"outcome":"uncertain","reservation":b});
                reconstructed["nonces"]["invocation"][field("nonce")?] = b.clone();
                apply_debit(&mut reconstructed, b, "reservations", "amount", false)?;
            }
            Some("session-use") => apply_debit(&mut reconstructed, b, "debits", "amount", false)?,
            Some("settlement") => {
                let rid = field("invocation_id")?;
                let ca = field("receipt_sha256")?;
                let blob = i["receipt_store"].get(ca).ok_or("JOURNAL_LOST")?;
                if hex::encode(Sha256::digest(canonical(blob))) != ca
                    || verify(root, &canonical(blob), cfg).is_err()
                    || blob["payload"]["invocation_id"] != rid
                    || blob["payload"]["outcome"] != b["outcome"]
                    || blob["payload"]["grant_id"] != b["grant_id"]
                {
                    return Err("JOURNAL_LOST".into());
                }
                if reconstructed["invocations"][rid].is_null()
                    || reconstructed["invocations"][rid]["outcome"] != "uncertain"
                    || !reconciled(
                        &reconstructed["invocations"][rid]["reservation"],
                        b,
                        &blob["payload"],
                    )
                {
                    return Err("JOURNAL_LOST".into());
                }
                apply_debit(&mut reconstructed, b, "settlements", "released", true)?;
                reconstructed["invocations"][rid]["outcome"] = b["outcome"].clone();
                reconstructed["invocations"][rid]["receipt"] = blob.clone();
                if b["single_use_consumed"] == true {
                    reconstructed["single_use_consumed"][rid] = b["use_txid"].clone()
                }
            }
            _ => {}
        }
    }
    if require {
        let wp = i["witness_pos"].as_u64().ok_or("JOURNAL_LOST")?;
        let wh = i["witness_commitment"].as_str().ok_or("JOURNAL_LOST")?;
        if !(wp == n && wh == head || wp.checked_add(1) == Some(n) && wh == previous) {
            return Err("JOURNAL_LOST".into());
        }
    }
    Ok(json!({"verdict":"ADMIT","writes":0,"pos":n,"commitment":head,"state":reconstructed}))
}
fn reconciled(res: &Value, entry: &Value, receipt: &Value) -> bool {
    if res["grant_id"] != receipt["grant_id"]
        || res["action"] != receipt["action"]
        || entry["recorded_at"] != receipt["recorded_at"]
    {
        return false;
    }
    let Some(reserved) = res["reservations"].as_array() else {
        return false;
    };
    let Some(saved) = entry["settlements"].as_array() else {
        return false;
    };
    let Some(signed) = receipt["settlements"].as_array() else {
        return false;
    };
    if saved.len() != reserved.len() || saved.len() != signed.len() {
        return false;
    }
    let mut used = std::collections::HashSet::new();
    for (line, sig) in saved.iter().zip(signed) {
        if [
            "settled",
            "released",
            "account",
            "row_ordinal",
            "resource",
            "unit",
            "window",
        ]
        .iter()
        .any(|k| line[*k] != sig[*k])
            || line["quota_kind"] != sig["kind"]
        {
            return false;
        }
        let mut matches = reserved.iter().enumerate().filter(|(_, r)| {
            [
                "account",
                "row_ordinal",
                "grant_id",
                "quota_kind",
                "resource",
                "unit",
                "window",
                "bucket_id",
            ]
            .iter()
            .all(|k| line[*k] == r[*k])
        });
        let Some((n, r)) = matches.next() else {
            return false;
        };
        if matches.next().is_some() || !used.insert(n) || r["amount"] != sig["reserved"] {
            return false;
        }
    }
    true
}
fn apply_debit(
    state: &mut Value,
    b: &Value,
    lines: &str,
    amount: &str,
    release: bool,
) -> Check<()> {
    for l in b[lines].as_array().into_iter().flatten() {
        let key = json!([
            l["account"],
            l["grant_id"],
            l["row_ordinal"],
            l["quota_kind"],
            l["resource"],
            l["unit"],
            l["window"]
        ])
        .to_string();
        let balance = json!([key, l["bucket_id"]]).to_string();
        let n = l[amount]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("JOURNAL_LOST")?;
        let v = state["quota_balances"][&balance].as_u64().unwrap_or(0);
        state["quota_balances"][&balance] = if release {
            v.checked_sub(n)
        } else {
            v.checked_add(n)
        }
        .ok_or("JOURNAL_LOST")?
        .into();
        if l["window"]
            .as_str()
            .is_some_and(|s| s.starts_with("seconds:"))
        {
            let t = b["recorded_at"].as_u64().ok_or("JOURNAL_LOST")?;
            let high = t.max(state["quota_watermarks"][&key].as_u64().unwrap_or(0));
            state["quota_watermarks"][&key] = high.into();
        }
    }
    Ok(())
}
pub fn dispatch(root: &Path, runner: &str, i: &Value, cfg: &Value) -> Option<Check<Value>> {
    Some(match runner {
        "continuity" => continuity(&i["journal"]).map(|_| json!({"verdict":"ADMIT","writes":0})),
        "journal_entry_wire" => (|| {
            let mut j = json!({"journal_id":i["journal_id"]});
            let n = i["kind"].as_str().ok_or("runner input: missing kind")?;
            let e = append(root, &mut j, n, &i["body"], cfg)?;
            let data = canonical(&e);
            verify(root, &data, cfg)?;
            if i["expect_gt_16384"] == true && data.len() <= 16384
                || i["expect_exact_bytes"]
                    .as_u64()
                    .is_some_and(|n| n != data.len() as u64)
            {
                return Err("journal size assertion mismatch".into());
            }
            Ok(
                json!({"verdict":"ADMIT","writes":1,"pos":j["pos"],"commitment":j["commitment"],"bytes":data.len()}),
            )
        })(),
        "replay_journal_tamper" => replay(root, i, cfg),
        "journal_cas_fence" => (|| {
            let id = i["journal_id"].as_str().ok_or("JOURNAL_LOST")?;
            let w = Cas::new(id, c0(&i["journal_id"])?);
            let mut replica_a = json!({"journal_id":id});
            let (_, token, _, _) = w.read()?;
            let replica_b = w.clone();
            replica_b.fence()?;
            // The stale replica has no valid write authority. The continuity
            // gate runs before reading a prospective entry body.
            let entry = json!({"fenced_at":0,"prev_write_token":token,"new_write_token":token+1});
            write(
                root,
                &mut replica_a,
                "recovery",
                &entry,
                cfg,
                Some((&w, token)),
            )?;
            Err("CAS fence failed to stop stale writer".into())
        })(),
        _ => return None,
    })
}

/// Record the minimum compromised cutoff and maximum retirement height for
/// each (cause, name, registration, role, policy). New causes never alias.
pub fn record_closure(root: &Path, j: &mut Value, body: &Value, cfg: &Value) -> Check<bool> {
    continuity(j)?;
    let subject = &body["subject"];
    let cause = &body["cause"];
    let old = j["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["kind"] == "closure")
        .map(|e| &e["body"])
        .chain(j["closures"].as_array().into_iter().flatten());
    for prior in old {
        if &prior["cause"] != cause {
            continue;
        }
        let p = &prior["subject"];
        if subject == p {
            return Ok(false);
        }
        if subject["subject_kind"] == "role"
            && p["subject_kind"] == "role"
            && ["name", "registration", "role", "policy_sha256"]
                .iter()
                .all(|k| subject[*k] == p[*k])
        {
            if cause == "CRED_ISSUER_CLOSED"
                && p["cutoff_height"]
                    .as_u64()
                    .zip(subject["cutoff_height"].as_u64())
                    .is_some_and(|(old, new)| new >= old)
            {
                return Ok(false);
            }
            if cause == "NAME_ROLE_CHANGED"
                && p["retired_before_height"]
                    .as_u64()
                    .zip(subject["retired_before_height"].as_u64())
                    .is_some_and(|(old, new)| new <= old)
            {
                return Ok(false);
            }
        }
    }
    append(root, j, "closure", body, cfg)?;
    if j.get("closures").is_none() {
        j["closures"] = json!([])
    }
    if let Some(a) = j["closures"].as_array_mut() {
        a.push(body.clone())
    }
    Ok(true)
}
pub(crate) fn restart(root: &Path, j: &mut Value, cfg: &Value) -> Check<()> {
    let mut persisted = json!({"journal_id":j["journal_id"],"entries":j.get("entries").cloned().unwrap_or_else(||json!([])),
        "receipt_store":j.get("receipt_store").cloned().unwrap_or_else(||json!({})),
        "witness_pos":j.get("witness_pos").cloned().unwrap_or_else(||json!(0)),
        "witness_commitment":j.get("witness_commitment").cloned().unwrap_or_else(||Value::Null)});
    if persisted["witness_commitment"].is_null() {
        persisted["witness_commitment"] = c0(&j["journal_id"])?.into()
    }
    let restored = replay(root, &persisted, cfg)?;
    let state = &restored["state"];
    // Nonce issuance is separate from journaled consumption: issuer-generated
    // live challenges remain input; the used bit comes from replayed entries.
    let mut issued = j.get("auth_nonces").cloned().unwrap_or_else(|| json!({}));
    if let Some(m) = issued.as_object_mut() {
        for (nonce, record) in m {
            record["used"] = state["nonces"]["auth"].get(nonce).is_some().into()
        }
    }
    let mut next = state.clone();
    next["auth_nonces"] = issued;
    for k in [
        "journal_id",
        "entries",
        "receipt_store",
        "witness_pos",
        "witness_commitment",
    ] {
        next[k] = persisted[k].clone()
    }
    for k in [
        "network",
        "genesis",
        "write_token",
        "active_write_token",
        "write_token_active",
    ] {
        if let Some(v) = j.get(k) {
            next[k] = v.clone()
        }
    }
    next["pos"] = restored["pos"].clone();
    next["commitment"] = restored["commitment"].clone();
    *j = next;
    continuity(j)
}
/// Stateful domain entrypoints receive the live journal. Missing entrypoints
/// return None; substep oracle values are examined only after actual execution.
pub fn multi_step<F>(root: &Path, i: &Value, cfg: &Value, mut domain: F) -> Check<Value>
where
    F: FnMut(&str, &Value, &Value, &Path, &mut Value) -> Option<Check<String>>,
{
    let mut j = i["journal"].clone();
    continuity(&j)?;
    if let Some(a) = j["initial_entries"].as_array().cloned() {
        for e in a {
            append(
                root,
                &mut j,
                e["kind"].as_str().ok_or("missing initial entry kind")?,
                &e["body"],
                cfg,
            )?;
        }
    }
    let initial_pos = position(&j, "pos")?;
    let mut observations = vec![];
    for (n, s) in i["steps"]
        .as_array()
        .ok_or("runner input: missing journal steps")?
        .iter()
        .enumerate()
    {
        let op = s["kind"]
            .as_str()
            .ok_or("runner input: missing step kind")?;
        let mut conf = cfg.clone();
        for k in ["operator_min_depth", "trusted_origin_issuer_pins"] {
            if let Some(v) = i.get(k) {
                conf[k] = v.clone()
            }
        }
        let count = |j: &Value| {
            j["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|v| v["kind"] == "closure")
                .count()
        };
        let before = position(&j, "pos")?;
        let old = count(&j);
        let result = match op {
            "replay_restart" => restart(root, &mut j, &conf).map(|_| "ADMIT".to_owned()),
            "record_closure" => {
                let mut b = json!({});
                for k in [
                    "cause",
                    "subject",
                    "observed_at",
                    "observed_height",
                    "spend_txid",
                ] {
                    if let Some(v) = s.get(k) {
                        b[k] = v.clone()
                    }
                }
                record_closure(root, &mut j, &b, &conf).map(|_| "ADMIT".into())
            }
            k => domain(k, s, &conf, root, &mut j)
                .ok_or_else(|| format!("UNIMPLEMENTED: stateful journal substep {k}"))?,
        };
        let verdict = result.as_ref().map(String::as_str).unwrap_or("REFUSE");
        let err = result.as_ref().err().map(String::as_str);
        let delta = position(&j, "pos")?
            .checked_sub(before)
            .ok_or("journal position regressed")?;
        let closure_delta = count(&j)
            .checked_sub(old)
            .ok_or("closure count regressed")? as u64;
        observations.push(json!({"index":n,"kind":op,"verdict":verdict,"refusal":err,"writes":delta,"closure_writes":closure_delta}));
        let expected = s["want_verdict"].as_str().unwrap_or("ADMIT");
        if verdict != expected
            || err != s["want_refusal"].as_str()
            || s["expect_entries_delta"]
                .as_u64()
                .is_some_and(|v| v != delta)
            || s["expect_closures_delta"]
                .as_u64()
                .is_some_and(|v| v != closure_delta)
        {
            return Err(format!(
                "journal substep {n} ({op}): observed {}",
                observations.last().ok_or("no observation")?
            ));
        }
    }
    let head = j["commitment"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or(c0(&j["journal_id"])?);
    if i["expect_head_commitment"]
        .as_str()
        .is_some_and(|s| s != head)
    {
        return Err("journal final commitment mismatch".into());
    }
    Ok(
        json!({"verdict":"ADMIT","writes":position(&j,"pos")?-initial_pos,"pos":position(&j,"pos")?,"commitment":head,"steps":observations}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    // An honest writer advances once; retaining the old head or an old token
    // cannot advance the witness or overwrite the accepted commitment.
    #[test]
    fn cas_stale_head_and_stale_token() {
        let w = Cas::new("id", "zero".into());
        assert_eq!(w.advance("id", 1, 0, "zero", "one"), Ok(()));
        assert_eq!(
            w.advance("id", 1, 0, "zero", "other").unwrap_err(),
            "JOURNAL_FENCED"
        );
        w.fence().unwrap();
        assert_eq!(
            w.advance("id", 1, 1, "one", "new").unwrap_err(),
            "JOURNAL_FENCED"
        );
        assert_eq!(w.read().unwrap(), ("id".into(), 2, 1, "one".into()));
        assert_eq!(w.advance("id", 2, 1, "one", "two"), Ok(()));
    }
    // A one-entry local lead with the right predecessor is pending; changing
    // that predecessor or falling two entries behind is loss, never a repair.
    #[test]
    fn pending_requires_exact_predecessor() {
        let id = Value::from("ab".repeat(32));
        let zero = c0(&id).unwrap();
        let entry = json!({"type":"seallink-journal-entry/1","kind":"recovery","body":{"fenced_at":0,"prev_write_token":1,"new_write_token":2},"journal_id":id,"pos":1,"prev_commitment":zero});
        let head = advance_hash(&zero, &canonical(&entry)).unwrap();
        let mut j =
            json!({"journal_id":id,"pos":1,"commitment":head,"witness_pos":0,"entries":[entry]});
        assert!(continuity(&j).is_ok());
        j["entries"][0]["prev_commitment"] = "bad".into();
        assert_eq!(continuity(&j).unwrap_err(), "JOURNAL_LOST");
        j["pos"] = 2.into();
        assert_eq!(continuity(&j).unwrap_err(), "JOURNAL_LOST");
    }
}
