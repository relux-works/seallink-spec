use crate::wire::{hex, jcs, sha, tagged, unhex};
use serde_json::{json, Value};

pub const MAIN_GENESIS: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
type Check<T> = Result<T, &'static str>;
const LOST: &str = "JOURNAL_LOST";
const FENCED: &str = "JOURNAL_FENCED";

fn s(v: &Value, key: &str) -> Check<String> {
    v[key].as_str().map(str::to_owned).ok_or(LOST)
}
fn hex32(s: &str) -> Check<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LOST);
    }
    unhex(s).and_then(|v| v.try_into().ok()).ok_or(LOST)
}
pub fn initial(jid: &str, network: &str, genesis: &str) -> Check<String> {
    if network.is_empty() || network.as_bytes().contains(&0) {
        return Err(LOST);
    }
    let mut pre = hex32(jid)?.to_vec();
    pre.extend(network.as_bytes());
    pre.push(0);
    pre.extend(hex32(genesis)?);
    Ok(hex(&tagged("seallink-journal/1", &pre)))
}

#[derive(Clone)]
struct Witness {
    id: String,
    network: String,
    genesis: String,
    pos: u64,
    commitment: String,
    token: u64,
}

#[derive(Clone)]
pub struct Journal {
    id: String,
    network: String,
    genesis: String,
    token: u64,
    witness: std::sync::Arc<std::sync::Mutex<Witness>>,
    pub entries: Vec<Value>,
    pub commitment: String,
    pub state: Value,
    base_state: Value,
}

fn opkey(op: &Value) -> Check<String> {
    Ok(format!(
        "{}:{}",
        s(op, "txid")?,
        op["vout"].as_u64().ok_or(LOST)?
    ))
}
fn closure_key(body: &Value) -> Check<String> {
    let sub = &body["subject"];
    Ok(match sub["subject_kind"].as_str().ok_or(LOST)? {
        "grant" | "contract" | "credential" | "origin" => s(sub, "subject_id")?,
        "seal" => format!("seal:{}", opkey(&sub["outpoint"])?),
        "row" => format!("row:{}:{}", s(sub, "grant_id")?, sub["ordinal"]),
        "guardian_slot" => format!(
            "guardian_slot:{}:{}:{}",
            s(sub, "origin_id")?,
            sub["slot"],
            opkey(&sub["outpoint"])?
        ),
        "log" => format!("log:{}", s(sub, "log_id")?),
        "role" => format!(
            "role:{}:{}:{}:{}:{}",
            s(body, "cause")?,
            s(sub, "name")?,
            opkey(&sub["registration"])?,
            s(sub, "role")?,
            s(sub, "policy_sha256")?
        ),
        _ => return Err(LOST),
    })
}

fn debit(state: &mut Value, body: &Value, line: &Value, release: bool) -> Check<()> {
    let tuple = json!([
        line["quota_kind"],
        line["resource"],
        line["unit"],
        line["window"]
    ]);
    let grant = s(line, "grant_id")?;
    let scope = match line["account"].as_str() {
        Some("own") => format!("own:{grant}"),
        Some("row") => format!("row:{grant}:{}", line["row_ordinal"].as_u64().ok_or(LOST)?),
        Some("session") => format!("session:{}", s(body, "session_id")?),
        _ => return Err(LOST),
    };
    let amount = s(line, if release { "released" } else { "amount" })?
        .parse::<u64>()
        .map_err(|_| LOST)?;
    let balances = state["quotas_used"].as_array_mut().ok_or(LOST)?;
    let keys = tuple
        .as_array()
        .ok_or(LOST)?
        .iter()
        .map(|v| v.as_str().ok_or(LOST))
        .collect::<Check<Vec<_>>>()?;
    let legacy_key = (!keys.iter().any(|v| v.contains('|'))).then(|| keys.join("|"));
    let found = balances.iter_mut().find(|row| {
        row["scope"] == scope
            && row["bucket_id"] == line["bucket_id"]
            && (row["quota_tuple"] == tuple
                || (row["quota_tuple"].is_null()
                    && legacy_key.as_deref().is_some_and(|k| row["quota_key"] == k)))
    });
    let used = found
        .as_ref()
        .map(|v| v["used"].as_u64().ok_or(LOST))
        .transpose()?
        .unwrap_or(0);
    let next = if release {
        used.checked_sub(amount)
    } else {
        used.checked_add(amount)
    }
    .ok_or(LOST)?;
    if let Some(row) = found {
        row["used"] = json!(next);
    } else {
        balances.push(
            json!({"scope":scope,"bucket_id":line["bucket_id"],"quota_tuple":tuple,"used":next}),
        );
    }
    if keys[3].starts_with("seconds:") {
        let t = body["recorded_at"].as_u64().ok_or(LOST)?;
        let key = String::from_utf8(jcs(&tuple)).map_err(|_| LOST)?;
        let slot = &mut state["quota_watermarks"][key];
        *slot = json!(t.max(slot.as_u64().unwrap_or(0)));
    }
    Ok(())
}

// Called on a candidate projection. Failed validation never changes the live head.
fn project(state: &mut Value, kind: &str, body: &Value) -> Check<()> {
    match kind {
        "closure" => {
            let key = closure_key(body)?;
            state["closures"][key] = body.clone();
        }
        "recovery" => state["fenced_at"] = body["fenced_at"].clone(),
        "boundary" => {
            let f = state["fenced_at"].as_u64().ok_or(LOST)?;
            if body["header_time"].as_u64().unwrap_or(0) <= f.saturating_add(7200) {
                return Err(FENCED);
            }
            state["fenced_at"] = Value::Null;
        }
        "manifest-head" => {
            let reg = opkey(&body["registration"])?;
            let heads = state["manifest_heads"].as_array_mut().ok_or(LOST)?;
            heads.retain(|h| h["name"] != body["name"] || h["reg_key"] != reg);
            heads.push(json!({"name":body["name"],"reg_key":reg,"seq":body["seq"],"sha256":body["manifest_sha256"],
                "anchoring_txid":body["anchoring_txid"],"sets":body.get("sets").cloned().unwrap_or(json!({})),
                "removed_sets":body.get("removed_sets").cloned().unwrap_or(json!({}))}));
        }
        "log-head" => state["log_heads"][s(body, "log_id")?] = body.clone(),
        "migration-applied" => state["migrations_applied"]
            .as_array_mut()
            .ok_or(LOST)?
            .push(body["migration_id"].clone()),
        "nonce" => {
            let nonce = s(body, "nonce")?;
            let scope = s(body, "scope")?;
            state["scoped_nonces"][&scope][&nonce] = body["invocation_id"].clone();
            if scope == "auth" && state["auth_nonces"][&nonce].is_object() {
                state["auth_nonces"][&nonce]["used"] = json!(true);
            }
        }
        "session-state" => {
            let sid = s(body, "session_id")?;
            let op = s(body, "op")?;
            let sess = &mut state["sessions"][&sid];
            if op != "open" && !sess.is_object() {
                return Err(LOST);
            }
            for (key, value) in body.as_object().ok_or(LOST)? {
                sess[key] = value.clone();
            }
            sess["exp"] = body["expires_at"].clone();
            sess["closed"] = json!(op == "close");
            if let Some(nonce) = body["nonce"].as_str() {
                state["scoped_nonces"]["session-open"][nonce] = json!(sid);
            }
        }
        "session-use" => {
            for line in body["debits"].as_array().ok_or(LOST)? {
                debit(state, body, line, false)?;
            }
        }
        "reservation" => {
            let id = s(body, "invocation_id")?;
            let grant = s(body, "grant_id")?;
            let nonce = s(body, "nonce")?;
            if !state["reservations"][&id].is_null()
                || !state["grant_nonces"][&grant][&nonce].is_null()
            {
                return Err(LOST);
            }
            for line in body["reservations"].as_array().ok_or(LOST)? {
                debit(state, body, line, false)?;
            }
            state["reservations"][&id] = body.clone();
            state["grant_nonces"][grant][nonce] = json!(id);
        }
        "settlement" => {
            let id = s(body, "invocation_id")?;
            let res = &state["reservations"][&id];
            if !res.is_object() || res["grant_id"] != body["grant_id"] {
                return Err(LOST);
            }
            let prior = &state["settlements"][&id];
            if prior.is_object() && prior["outcome"] != "uncertain" {
                return Err(LOST);
            }
            let lines = body["settlements"].as_array().ok_or(LOST)?;
            let reservations = res["reservations"].as_array().ok_or(LOST)?;
            let mut seen = vec![false; reservations.len()];
            if lines.len() != seen.len() {
                return Err(LOST);
            }
            for line in lines {
                let fields = [
                    "account",
                    "grant_id",
                    "row_ordinal",
                    "quota_kind",
                    "resource",
                    "unit",
                    "window",
                    "bucket_id",
                ];
                let ix = reservations
                    .iter()
                    .position(|r| fields.iter().all(|k| r[k] == line[k]))
                    .ok_or(LOST)?;
                if seen[ix] {
                    return Err(LOST);
                }
                seen[ix] = true;
                let reserved = s(&reservations[ix], "amount")?
                    .parse::<u64>()
                    .map_err(|_| LOST)?;
                let used = s(line, "settled")?.parse::<u64>().map_err(|_| LOST)?;
                let released = s(line, "released")?.parse::<u64>().map_err(|_| LOST)?;
                if used.checked_add(released) != Some(reserved) {
                    return Err(LOST);
                }
            }
            for line in lines {
                debit(state, body, line, true)?;
            }
            let digest = s(body, "receipt_sha256")?;
            if let Some(blob) = state["receipt_store"].get(&digest) {
                if hex(&sha(&jcs(blob))) == digest {
                    state["cached_receipts"][&id] = blob.clone();
                }
            }
            if body["single_use_consumed"] == true {
                if body["closes_grant_id"] != body["grant_id"]
                    || body["use_txid"] != state["reservations"][&id]["use_txid"]
                {
                    return Err(LOST);
                }
                state["closures"][s(body, "grant_id")?] =
                    json!({"cause":"SINGLE_USE_CONSUMED","invocation_id":id});
            }
            state["settlements"][id] = body.clone();
        }
        _ => return Err(LOST),
    }
    Ok(())
}

impl Journal {
    /// Replay persisted wire records against a separately verified ledger scope and witness head.
    /// The fixture-only constructor can synthesize metadata for compact JournalSeed initializers.
    pub fn replay(
        id: &str,
        scope: (&str, &str),
        entries: &[Value],
        witness_pos: u64,
        witness_commitment: &str,
        active: bool,
        receipts: &Value,
    ) -> Check<Self> {
        hex32(witness_commitment)?;
        if !active {
            return Err(FENCED);
        }
        if !receipts.is_object()
            || entries.iter().any(|v| {
                !v.as_object().is_some_and(|o| {
                    o.len() == 6
                        && [
                            "type",
                            "journal_id",
                            "pos",
                            "prev_commitment",
                            "kind",
                            "body",
                        ]
                        .iter()
                        .all(|k| o.contains_key(*k))
                })
            })
        {
            return Err(LOST);
        }
        let seed = json!({"journal_id":id,"network":scope.0,"genesis":scope.1,"initial_entries":entries,"witness_commitment":witness_commitment,
            "witness_pos":witness_pos,"receipt_store":receipts});
        let journal = Self::from_seed(&seed, scope.0, scope.1)?;
        journal.continuity()?;
        Ok(journal)
    }
    pub fn from_seed(seed: &Value, network: &str, genesis: &str) -> Check<Self> {
        let mut original;
        let seed = if let Some(base) = seed.get("_base_seed") {
            original = base.clone();
            for k in [
                "initial_entries",
                "external_witness",
                "receipt_store",
                "write_token",
                "write_token_active",
                "witness_readable",
                "store_readable",
            ] {
                if let Some(v) = seed.get(k) {
                    original[k] = v.clone();
                }
            }
            &original
        } else {
            seed
        };
        if seed.get("network").is_some_and(|v| v != network)
            || seed.get("genesis").is_some_and(|v| v != genesis)
        {
            return Err("CHAIN_MISMATCH");
        }
        if seed["chain_bound"] == false
            || seed["witness_readable"] == false
            || seed["store_readable"] == false
        {
            return Err(LOST);
        }
        let id = s(seed, "journal_id")?;
        let c0 = initial(&id, network, genesis)?;
        let ew = &seed["external_witness"];
        if seed
            .get("witness_journal_id")
            .is_some_and(|v| v != id.as_str())
            || ew.get("journal_id").is_some_and(|v| v != id.as_str())
            || ew.get("network").is_some_and(|v| v != network)
            || ew.get("genesis").is_some_and(|v| v != genesis)
        {
            return Err(LOST);
        }
        if seed["continuity_error"] == "JOURNAL_LOST" {
            return Err(LOST);
        }
        let token = seed["write_token"].as_u64().unwrap_or(1);
        if seed["write_token_active"] == false
            || seed["continuity_error"] == FENCED
            || ew["active_write_token"]
                .as_u64()
                .is_some_and(|t| t != token)
        {
            return Err(FENCED);
        }
        let mut state = json!({"quotas_used":[],"quota_watermarks":{},"closures":{},"manifest_heads":[],"log_heads":{},"sessions":{},"migrations_applied":[],"receipt_store":{}});
        for key in [
            "quotas_used",
            "quota_watermarks",
            "closures",
            "manifest_heads",
            "log_heads",
            "sessions",
            "auth_nonces",
            "migrations_applied",
            "receipt_store",
            "nonces",
        ] {
            if let Some(val) = seed.get(key) {
                let array = matches!(key, "quotas_used" | "manifest_heads" | "migrations_applied");
                if (array && !val.is_array())
                    || (!array && !val.is_object() && !(key == "nonces" && val.is_array()))
                {
                    return Err(LOST);
                }
                state[key] = val.clone();
            }
        }
        let witness = Witness {
            id: id.clone(),
            network: network.into(),
            genesis: genesis.into(),
            pos: 0,
            commitment: c0.clone(),
            token,
        };
        let mut out = Self {
            id,
            network: network.into(),
            genesis: genesis.into(),
            token,
            witness: std::sync::Arc::new(std::sync::Mutex::new(witness)),
            entries: vec![],
            commitment: c0,
            state: state.clone(),
            base_state: state,
        };
        for entry in seed
            .get("initial_entries")
            .map(|v| v.as_array().ok_or(LOST))
            .transpose()?
            .into_iter()
            .flatten()
        {
            if entry.get("type").is_some() {
                out.accept(entry.clone(), true).map_err(|_| LOST)?
            } else if entry.as_object().is_some_and(|m| m.len() == 2) {
                out.append(s(entry, "kind")?.as_str(), &entry["body"])
                    .map_err(|_| LOST)?
            } else {
                return Err(LOST);
            }
        }
        let n = out.entries.len() as u64;
        if seed.get("pos").is_some_and(|v| v.as_u64() != Some(n))
            || seed
                .get("commitment")
                .is_some_and(|v| v != out.commitment.as_str())
        {
            return Err(LOST);
        }
        let witness_pos = ew.get("witness_pos").or_else(|| seed.get("witness_pos"));
        let witness_commit = ew
            .get("witness_commitment")
            .or_else(|| seed.get("witness_commitment"));
        if let Some(pos) = witness_pos {
            let p = pos.as_u64().ok_or(LOST)?;
            if p == n {
                if witness_commit.is_some_and(|v| v != out.commitment.as_str()) {
                    return Err(LOST);
                }
            } else if p.checked_add(1) == Some(n) {
                // The authenticated preceding head and the active write token authorize
                // completion of one durable local write lost before its external CAS.
                let prev = out
                    .entries
                    .last()
                    .ok_or(LOST)?
                    .get("prev_commitment")
                    .ok_or(LOST)?;
                if witness_commit != Some(prev) {
                    return Err(LOST);
                }
            } else {
                return Err(LOST);
            }
        } else if witness_commit.is_some_and(|v| v != out.commitment.as_str()) {
            return Err(LOST);
        }
        Ok(out)
    }
    pub fn continuity(&self) -> Check<()> {
        let w = self.witness.lock().map_err(|_| LOST)?;
        if w.id != self.id || w.genesis != self.genesis || w.network != self.network {
            return Err(LOST);
        }
        if self.token != w.token || self.state["fenced_at"].is_u64() {
            return Err(FENCED);
        }
        if w.pos != self.entries.len() as u64 || w.commitment != self.commitment {
            return Err(LOST);
        }
        Ok(())
    }
    /// Adopt a sequence staged by an identity/manifest verifier without detaching the live writer.
    pub fn apply_new_entries(&mut self, seed: &Value) -> Check<()> {
        let candidate = Self::from_seed(seed, &self.network, &self.genesis)?;
        if candidate.id != self.id || !candidate.entries.starts_with(&self.entries) {
            return Err(LOST);
        }
        for entry in candidate.entries.into_iter().skip(self.entries.len()) {
            self.accept(entry, false)?;
        }
        Ok(())
    }
    pub fn append(&mut self, kind: &str, body: &Value) -> Check<()> {
        let entry = json!({"type":"seallink-journal-entry/1","journal_id":self.id,"pos":self.entries.len()+1,"prev_commitment":self.commitment,"kind":kind,"body":body});
        self.accept(entry, false)
    }
    fn accept(&mut self, entry: Value, replay: bool) -> Check<()> {
        // The recovery boundary is the one append allowed to clear an active fence.
        let recovering = self.state["fenced_at"].is_u64() && entry["kind"] == "boundary";
        let mut witness = self.witness.lock().map_err(|_| LOST)?;
        if witness.id != self.id
            || witness.network != self.network
            || witness.genesis != self.genesis
        {
            return Err(LOST);
        }
        if witness.token != self.token
            || self.state["fenced_at"].is_u64() && !recovering
            || witness.pos > self.entries.len() as u64
        {
            return Err(FENCED);
        }
        if witness.pos != self.entries.len() as u64 || witness.commitment != self.commitment {
            return Err(LOST);
        }
        if entry["pos"].as_u64() != Some(self.entries.len() as u64 + 1)
            || entry["journal_id"] != self.id.as_str()
            || entry["prev_commitment"] != self.commitment.as_str()
        {
            return Err(LOST);
        }
        let bytes = jcs(&entry);
        if bytes.len() > 65536 {
            return Err("WIRE_SIZE");
        }
        crate::wire::validate(
            &entry,
            Some("seallink-journal-entry/1"),
            &json!({"max_wire_bytes":65536,"enabled_modules":["core"]}),
        )?;
        let mut state = self.state.clone();
        project(&mut state, &s(&entry, "kind")?, &entry["body"]).map_err(|e| {
            if replay {
                LOST
            } else {
                e
            }
        })?;
        let mut digest = hex32(&self.commitment)?.to_vec();
        digest.extend(bytes);
        let next = hex(&tagged("seallink-journal/1", &digest));
        self.entries.push(entry);
        self.commitment = next.clone();
        witness.pos += 1;
        witness.commitment = next;
        self.state = state;
        Ok(())
    }
    pub fn record_closure(&mut self, body: &Value) -> Check<()> {
        self.continuity()?;
        let old = &self.state["closures"][closure_key(body)?];
        if !old.is_null() {
            let changed = match body["cause"].as_str() {
                Some("CRED_ISSUER_CLOSED") => {
                    body["subject"]["cutoff_height"].as_u64()
                        < old["subject"]["cutoff_height"].as_u64()
                }
                Some("NAME_ROLE_CHANGED") => {
                    body["subject"]["retired_before_height"].as_u64()
                        > old["subject"]["retired_before_height"].as_u64()
                }
                _ => false,
            };
            if !changed {
                return Ok(());
            }
        }
        self.append("closure", body)
    }
    pub fn seed(&self) -> Value {
        let mut seed = self.base_state.clone();
        seed["journal_id"] = json!(self.id);
        seed["network"] = json!(self.network);
        seed["genesis"] = json!(self.genesis);
        seed["initial_entries"] = json!(self.entries);
        let Ok(w) = self.witness.lock() else {
            return Value::Null;
        };
        seed["external_witness"] = json!({"journal_id":w.id,"network":w.network,"genesis":w.genesis,"witness_pos":w.pos,"witness_commitment":w.commitment,"active_write_token":w.token});
        seed["write_token"] = json!(self.token);
        seed["receipt_store"] = self.state["receipt_store"].clone();
        seed
    }
    pub fn restarted(&self) -> Check<Self> {
        self.continuity()?;
        if self.entries.iter().any(|v| {
            !v.as_object()
                .is_some_and(|m| m.len() == 6 && m.contains_key("type"))
        }) {
            return Err(LOST);
        }
        let mut restored = Self::from_seed(&self.seed(), &self.network, &self.genesis)?;
        restored.witness = self.witness.clone();
        restored.continuity()?;
        Ok(restored)
    }
    pub fn stale_writer_probe(&mut self) -> Check<()> {
        self.witness.lock().map_err(|_| LOST)?.token = self.token.checked_add(1).ok_or(LOST)?;
        let body =
            json!({"scope":"invocation","nonce":self.id,"invocation_id":self.id,"expires_at":0});
        self.append("nonce", &body)
    }
}
pub fn append_to_seed(
    seed: &mut Value,
    network: &str,
    genesis: &str,
    kind: &str,
    body: &Value,
) -> Check<()> {
    // Reconstruct against the original snapshots; regenerated projections must never be applied twice.
    let base = seed.get("_base_seed").unwrap_or(seed).clone();
    let mut input = base.clone();
    for k in ["initial_entries", "external_witness"] {
        if let Some(v) = seed.get(k) {
            input[k] = v.clone()
        }
    }
    let mut journal = Journal::from_seed(&input, network, genesis)?;
    journal.append(kind, body)?;
    let mut next = seed.clone();
    next["_base_seed"] = base;
    for (k, v) in journal.state.as_object().ok_or(LOST)? {
        next[k] = v.clone();
    }
    next["initial_entries"] = json!(journal.entries);
    next["external_witness"] = journal.seed()["external_witness"].clone();
    *seed = next;
    Ok(())
}
