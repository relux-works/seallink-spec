mod phase;
use crate::wire::{decode, h_tag, hex, jcs, sha};
pub(super) use phase::runner as accounting_runner;
pub use phase::{bucket_for, commit_result, debit_for, reserve};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const MAIN: &str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";
type R<T> = Result<T, &'static str>;

fn digest_hex(v: &Value) -> String {
    hex(&sha(&jcs(v)))
}
fn field<'a>(v: &'a Value, key: &str) -> R<&'a str> {
    v[key].as_str().ok_or("WIRE_MEMBER")
}
fn number(v: &Value, key: &str) -> R<u128> {
    field(v, key)?.parse().map_err(|_| "WIRE_MEMBER")
}
fn hash_string(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn initial(id: &str, network: &str, genesis: &str) -> R<String> {
    if !hash_string(id) || !hash_string(genesis) || network.is_empty() {
        return Err("JOURNAL_LOST");
    }
    Ok(hex(&h_tag(
        "seallink-journal-init/1",
        &jcs(&json!({"genesis":genesis,"journal_id":id,"network":network})),
    )))
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Witness {
    journal_id: String,
    network: String,
    genesis: String,
    pub pos: u64,
    pub head: String,
    token: u64,
}

impl Witness {
    fn advance(&mut self, previous: &Witness, next: &str) -> R<()> {
        if self != previous {
            return Err("JOURNAL_FENCED");
        }
        self.pos = self.pos.checked_add(1).ok_or("JOURNAL_LOST")?;
        self.head = next.to_owned();
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct QuotaKey {
    kind: String,
    resource: String,
    unit: String,
    window: String,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct BalanceKey {
    account: String,
    grant: String,
    row: Option<u64>,
    quota: QuotaKey,
    bucket: String,
}
impl BalanceKey {
    fn read(v: &Value) -> R<Self> {
        Ok(Self {
            account: field(v, "account")?.into(),
            grant: field(v, "grant_id")?.into(),
            row: v["row_ordinal"].as_u64(),
            quota: QuotaKey {
                kind: field(v, "quota_kind")?.into(),
                resource: field(v, "resource")?.into(),
                unit: field(v, "unit")?.into(),
                window: field(v, "window")?.into(),
            },
            bucket: field(v, "bucket_id")?.into(),
        })
    }
}

#[derive(Clone, Default)]
struct Indexes {
    statements: BTreeMap<(String, Vec<u8>, String, String), (u64, String)>,
    logs: BTreeMap<String, Value>,
    migrations: BTreeSet<String>,
    sessions: BTreeMap<String, Value>,
    recovery: Option<u64>,
    balances: BTreeMap<BalanceKey, u128>,
    watermarks: BTreeMap<QuotaKey, u64>,
    reservations: BTreeMap<String, Value>,
    settled: BTreeMap<String, Value>,
    receipts: BTreeMap<String, Value>,
    nonces: BTreeSet<(String, String)>,
    closures: BTreeMap<Vec<u8>, Value>,
    heads: BTreeMap<(String, Vec<u8>), Value>,
}

#[derive(Clone)]
pub struct Journal {
    pub witness: Witness,
    pub entries: Vec<Value>,
    indexes: Indexes,
}

impl Journal {
    pub fn new(id: &str, network: &str, genesis: &str) -> R<Self> {
        let witness = Witness {
            journal_id: id.into(),
            network: network.into(),
            genesis: genesis.into(),
            pos: 0,
            head: initial(id, network, genesis)?,
            token: 1,
        };
        Ok(Self {
            witness,
            entries: Vec::new(),
            indexes: Indexes::default(),
        })
    }
    pub fn entry(&self, kind: &str, body: Value) -> Value {
        json!({"type":"seallink-journal-entry/1","journal_id":self.witness.journal_id,"pos":self.witness.pos+1,"prev_commitment":self.witness.head,"kind":kind,"body":body})
    }
    pub fn append(&mut self, external: &mut Witness, kind: &str, body: Value) -> R<Value> {
        let e = self.entry(kind, body);
        self.apply(external, &e)?;
        Ok(e)
    }
    fn apply(&mut self, external: &mut Witness, e: &Value) -> R<()> {
        if &self.witness != external {
            return Err("JOURNAL_FENCED");
        }
        if e["journal_id"] != self.witness.journal_id
            || e["pos"] != self.witness.pos + 1
            || e["prev_commitment"] != self.witness.head
        {
            return Err("JOURNAL_LOST");
        }
        let bytes = jcs(e);
        if bytes.len() > 65536 {
            return Err("WIRE_SIZE");
        }
        crate::wire::validate(e, &[]).map_err(|_| "WIRE_MEMBER")?;
        let mut indexes = self.indexes.clone();
        indexes.update(e)?;
        let mut input = decode(&self.witness.head).map_err(|_| "JOURNAL_LOST")?;
        input.extend(bytes);
        let next = hex(&h_tag("seallink-journal-step/1", &input));
        external.advance(&self.witness, &next)?;
        self.entries.push(e.clone());
        self.indexes = indexes;
        self.witness = external.clone();
        Ok(())
    }
    pub fn replay(
        id: &str,
        network: &str,
        genesis: &str,
        entries: &[Value],
        witness: &Witness,
        store: &BTreeMap<String, Value>,
    ) -> R<Self> {
        let mut store_copy = Self::new(id, network, genesis)?;
        if (id, network, genesis)
            != (
                witness.journal_id.as_str(),
                witness.network.as_str(),
                witness.genesis.as_str(),
            )
            || witness.pos != entries.len() as u64
        {
            return Err("JOURNAL_LOST");
        }
        store_copy.indexes.receipts = store.clone();
        let mut temp = store_copy.witness.clone();
        for e in entries {
            store_copy.apply(&mut temp, e).map_err(|_| "JOURNAL_LOST")?;
        }
        if temp.head != witness.head {
            return Err("JOURNAL_LOST");
        }
        store_copy.witness.token = witness.token;
        Ok(store_copy)
    }
    pub fn persist_receipt(&mut self, receipt: &Value) {
        self.indexes
            .receipts
            .insert(digest_hex(receipt), receipt.clone());
    }
    pub fn closure_cause(&self, subject: &Value) -> Option<&str> {
        let body = self.indexes.closures.get(&jcs(subject))?;
        body["cause"].as_str().or_else(|| body["reason"].as_str())
    }
    pub fn is_closed(&self, subject: &Value) -> bool {
        self.indexes.closures.contains_key(&jcs(subject))
    }
    pub fn record_manifest(
        &mut self,
        external: &mut Witness,
        mut body: Value,
        anchor_active: bool,
    ) -> R<()> {
        let key = (field(&body, "name")?.to_owned(), jcs(&body["registration"]));
        if let Some(old) = self.indexes.heads.get(&key) {
            let previous = old["seq"].as_u64().ok_or("JOURNAL_LOST")?;
            let next = body["seq"].as_u64().ok_or("WIRE_MEMBER")?;
            if anchor_active
                && (next < previous
                    || (next == previous && old["manifest_sha256"] != body["manifest_sha256"]))
            {
                return Err("MANIFEST_ROLLBACK");
            }
            if old["anchoring_txid"] == body["anchoring_txid"]
                && previous == next
                && old["manifest_sha256"] == body["manifest_sha256"]
            {
                return Ok(());
            }
            let mut removed = old["removed_sets"].as_object().cloned().unwrap_or_default();
            if let Some(sets) = old["sets"].as_object() {
                for (k, v) in sets {
                    if body["sets"].get(k).is_none() {
                        let n = v["seq"].as_u64().ok_or("JOURNAL_LOST")?;
                        let old_mark = removed.get(k).and_then(Value::as_u64).unwrap_or(0);
                        removed.insert(k.clone(), json!(n.max(old_mark)));
                    } else if anchor_active {
                        let new_pin = &body["sets"][k];
                        if new_pin["seq"].as_u64() < v["seq"].as_u64()
                            || (new_pin["seq"] == v["seq"] && new_pin["sha256"] != v["sha256"])
                        {
                            return Err("MANIFEST_ROLLBACK");
                        }
                    }
                }
            }
            if !removed.is_empty() {
                body["removed_sets"] = Value::Object(removed)
            }
        }
        self.append(external, "manifest-head", body)?;
        Ok(())
    }
}

impl Indexes {
    fn update(&mut self, entry: &Value) -> R<()> {
        let b = &entry["body"];
        match field(entry, "kind")? {
            "reservation" => {
                let grant = field(b, "grant_id")?;
                let id = field(b, "invocation_id")?;
                if self.reservations.contains_key(id)
                    || !self
                        .nonces
                        .insert((grant.into(), field(b, "nonce")?.into()))
                {
                    return Err("INVOKE_REPLAY");
                }
                let mut unique = BTreeSet::new();
                for line in b["reservations"].as_array().ok_or("WIRE_MEMBER")? {
                    let key = BalanceKey::read(line)?;
                    if !unique.insert(key.clone()) {
                        return Err("WIRE_MEMBER");
                    }
                    if key.quota.window.starts_with("seconds:") {
                        let time = b["recorded_at"].as_u64().ok_or("WIRE_MEMBER")?;
                        let mark = self.watermarks.entry(key.quota.clone()).or_default();
                        if *mark > time {
                            return Err("QUOTA_CLOCK_REGRESSION");
                        }
                        *mark = time;
                    }
                    let balance = self.balances.entry(key).or_default();
                    *balance = balance
                        .checked_add(number(line, "amount")?)
                        .ok_or("QUOTA_EXCEEDED")?;
                }
                self.reservations.insert(id.into(), b.clone());
            }
            "settlement" => {
                let id = field(b, "invocation_id")?;
                let res = self.reservations.get(id).ok_or("INVOKE_REPLAY")?;
                if res["grant_id"] != b["grant_id"] {
                    return Err("WIRE_MEMBER");
                }
                if self
                    .settled
                    .get(id)
                    .is_some_and(|s| s["outcome"] != "uncertain")
                {
                    return Err("INVOKE_REPLAY");
                }
                let mut original = BTreeMap::new();
                for l in res["reservations"].as_array().ok_or("WIRE_MEMBER")? {
                    original.insert(BalanceKey::read(l)?, number(l, "amount")?);
                }
                let lines = b["settlements"].as_array().ok_or("WIRE_MEMBER")?;
                let mut actual = BTreeMap::new();
                for line in lines {
                    let key = BalanceKey::read(line)?;
                    let reserved = original.remove(&key).ok_or("WIRE_MEMBER")?;
                    let settled = number(line, "settled")?;
                    let released = number(line, "released")?;
                    if settled > reserved {
                        return Err("QUOTA_EXCEEDED");
                    }
                    if settled.checked_add(released) != Some(reserved)
                        || (b["outcome"] == "uncertain" && released != 0)
                    {
                        return Err("WIRE_MEMBER");
                    }
                    if actual
                        .insert(key.quota.clone(), settled)
                        .is_some_and(|v| v != settled)
                    {
                        return Err("WIRE_MEMBER");
                    }
                    let balance = self.balances.get_mut(&key).ok_or("JOURNAL_LOST")?;
                    *balance = balance.checked_sub(released).ok_or("JOURNAL_LOST")?;
                }
                if !original.is_empty() {
                    return Err("WIRE_MEMBER");
                }
                self.settled.insert(id.into(), b.clone());
                if b["single_use_consumed"] == true {
                    if res["single_use"] != true
                        || res["use_txid"] != b["use_txid"]
                        || b["closes_grant_id"] != b["grant_id"]
                    {
                        return Err("WIRE_MEMBER");
                    }
                    self.closures.insert(
                        jcs(&json!({"subject_kind":"grant","subject_id":b["grant_id"]})),
                        b.clone(),
                    );
                }
            }
            "closure" => {
                self.closures.insert(closure_key(b), b.clone());
            }
            "nonce" => {
                if !self
                    .nonces
                    .insert((field(b, "scope")?.into(), field(b, "nonce")?.into()))
                {
                    return Err("INVOKE_REPLAY");
                }
            }
            "manifest-head" => {
                let key = (field(b, "name")?.to_owned(), jcs(&b["registration"]));
                let old = self.heads.get(&key);
                for (k, v) in old
                    .and_then(|old| old["removed_sets"].as_object())
                    .into_iter()
                    .flatten()
                {
                    if b["removed_sets"][k].as_u64() < v.as_u64() {
                        return Err("MANIFEST_ROLLBACK");
                    }
                }
                for (k, v) in b["removed_sets"].as_object().into_iter().flatten() {
                    if b["sets"].get(k).is_some() && b["sets"][k]["seq"].as_u64() <= v.as_u64() {
                        return Err("MANIFEST_ROLLBACK");
                    }
                }
                self.heads.insert(key, b.clone());
            }
            "log-head" => {
                self.logs.insert(field(b, "log_id")?.to_owned(), b.clone());
            }
            "migration-applied" => {
                if !self.migrations.insert(field(b, "migration_id")?.to_owned()) {
                    return Err("INVOKE_REPLAY");
                }
            }
            "recovery" => {
                let prev = b["prev_write_token"].as_u64().ok_or("WIRE_MEMBER")?;
                let new = b["new_write_token"].as_u64().ok_or("WIRE_MEMBER")?;
                if new <= prev {
                    return Err("WIRE_MEMBER");
                }
                self.recovery = Some(b["fenced_at"].as_u64().ok_or("WIRE_MEMBER")?);
            }
            "boundary" => {
                let at = self.recovery.ok_or("JOURNAL_LOST")?;
                if b["header_time"].as_u64().ok_or("WIRE_MEMBER")? <= at.saturating_add(7200) {
                    return Err("JOURNAL_FENCED");
                }
                self.recovery = None;
            }
            "session-state" => {
                let id = field(b, "session_id")?.to_owned();
                if let Some(nonce) = b["nonce"].as_str() {
                    if !self.nonces.insert(("session-open".into(), nonce.into())) {
                        return Err("INVOKE_REPLAY");
                    }
                }
                match field(b, "op")? {
                    "open" => {
                        let mut session = b.clone();
                        session["exp"] = b["expires_at"].clone();
                        session["closed"] = json!(false);
                        if self.sessions.insert(id, session).is_some() {
                            return Err("INVOKE_REPLAY");
                        }
                    }
                    "extend" | "close" => {
                        let s = self.sessions.get_mut(&id).ok_or("JOURNAL_LOST")?;
                        if s["grant_id"] != b["grant_id"] || s["slot_binding"] != b["slot_binding"]
                        {
                            return Err("JOURNAL_LOST");
                        }
                        s["expires_at"] = b["expires_at"].clone();
                        s["exp"] = b["expires_at"].clone();
                        s["recorded_at"] = b["recorded_at"].clone();
                        if b["op"] == "close" {
                            s["closed"] = json!(true)
                        }
                        if let Some(q) = b.get("quotas") {
                            s["quotas"] = q.clone()
                        }
                    }
                    _ => return Err("WIRE_MEMBER"),
                }
            }
            "session-use" => {
                for l in b["debits"].as_array().ok_or("WIRE_MEMBER")? {
                    let mut key = BalanceKey::read(l)?;
                    if key.account == "session" {
                        key.grant = field(b, "session_id")?.to_owned();
                    }
                    if key.quota.window.starts_with("seconds:") {
                        let mark = self.watermarks.entry(key.quota.clone()).or_default();
                        *mark = (*mark).max(b["recorded_at"].as_u64().ok_or("WIRE_MEMBER")?);
                    }
                    let bal = self.balances.entry(key).or_default();
                    *bal = bal
                        .checked_add(number(l, "amount")?)
                        .ok_or("QUOTA_EXCEEDED")?;
                }
            }
            // Reconstruction is atomic. Unknown stateful entry kinds cannot silently lose indexes.
            _ => return Err("JOURNAL_LOST"),
        }
        Ok(())
    }
}

pub fn continuity(seed: &Value, network: &str, genesis: &str) -> R<()> {
    let id = seed["journal_id"].as_str().ok_or("JOURNAL_LOST")?;
    let empty = initial(id, network, genesis)?;
    if let Some(scope) = seed.get("chain_scope") {
        if scope.is_null() {
            return Err("JOURNAL_LOST");
        }
        if *scope != json!([network, genesis]) {
            return Err("CHAIN_MISMATCH");
        }
    }
    if seed.get("network").is_some_and(|x| x != network)
        || seed.get("genesis").is_some_and(|x| x != genesis)
    {
        return Err("CHAIN_MISMATCH");
    }
    let ext = &seed["external_witness"];
    let pos = seed["pos"].as_u64().unwrap_or(0);
    let head = seed["commitment"].as_str().unwrap_or(&empty);
    let wpos = ext["pos"]
        .as_u64()
        .or(seed["witness_pos"].as_u64())
        .unwrap_or(pos);
    let whead = ext["commitment"]
        .as_str()
        .or(seed["witness_commitment"].as_str())
        .unwrap_or(head);
    if seed["witness_readable"] == false
        || seed["store_readable"] == false
        || ext
            .get("journal_id")
            .or(seed.get("witness_journal_id"))
            .is_some_and(|x| x != id)
        || ext.get("network").is_some_and(|x| x != network)
        || ext.get("genesis").is_some_and(|x| x != genesis)
    {
        return Err("JOURNAL_LOST");
    }
    if seed["write_token_active"] == false
        || ext["active_write_token"]
            .as_u64()
            .is_some_and(|t| t != seed["write_token"].as_u64().unwrap_or(1))
    {
        return Err("JOURNAL_FENCED");
    }
    if pos == wpos && head == whead {
        return Ok(());
    }
    if pos.checked_sub(1) == Some(wpos)
        && seed["initial_entries"]
            .as_array()
            .and_then(|a| a.last())
            .is_some_and(|e| {
                e["prev_commitment"] == whead
                    && e["pos"] == pos
                    && e["journal_id"] == id
                    && e["type"] == "seallink-journal-entry/1"
            })
    {
        let e = seed["initial_entries"]
            .as_array()
            .and_then(|a| a.last())
            .ok_or("JOURNAL_LOST")?;
        crate::wire::validate(e, &[]).map_err(|_| "JOURNAL_LOST")?;
        let mut input = decode(whead).map_err(|_| "JOURNAL_LOST")?;
        input.extend(jcs(e));
        if hex(&h_tag("seallink-journal-step/1", &input)) == head {
            return Ok(());
        }
    }
    Err("JOURNAL_LOST")
}

impl Journal {
    pub fn from_seed(seed: &Value, network: &str, genesis: &str) -> R<(Self, Witness)> {
        continuity(seed, network, genesis)?;
        let mut j = Self::new(field(seed, "journal_id")?, network, genesis)?;
        let mut w = j.witness.clone();
        if let Some(sessions) = seed["sessions"].as_object() {
            for (token, info) in sessions {
                let mut session = info.clone();
                if session.get("token_sha256").is_none() {
                    session["token_sha256"] = json!(token)
                }
                let id = session["session_id"].as_str().unwrap_or(token).to_owned();
                j.indexes.sessions.insert(id, session);
            }
        }
        if let Some(closures) = seed["closures"].as_object() {
            for (key, b) in closures {
                let mut body = b.clone();
                if b["subject"].is_null() {
                    let (a, b) = key.split_once(':').unwrap_or(("grant", key));
                    body["subject"] = if hash_string(a) {
                        let n = b.parse::<u32>().map_err(|_| "JOURNAL_LOST")?;
                        if body["cause"] == "GRANT_ROW_STOPPED" {
                            json!({"subject_kind":"row","grant_id":a,"ordinal":n})
                        } else if body["cause"] == "SEAL_SPENT" {
                            json!({"subject_kind":"seal","outpoint":{"txid":a,"vout":n}})
                        } else {
                            return Err("JOURNAL_LOST");
                        }
                    } else if hash_string(b)
                        && matches!(a, "grant" | "contract" | "credential" | "origin")
                    {
                        json!({"subject_kind":a,"subject_id":b})
                    } else {
                        return Err("JOURNAL_LOST");
                    };
                }
                j.indexes.closures.insert(closure_key(&body), body);
            }
        }
        if let Some(used) = seed["quotas_used"].as_array() {
            for v in used {
                let parts = v["qkey"]
                    .as_array()
                    .or(v["quota_key"].as_array())
                    .ok_or("JOURNAL_LOST")?;
                if parts.len() != 4 {
                    return Err("JOURNAL_LOST");
                }
                let scope = field(v, "scope")?;
                let mut keys = scope.split(':');
                let account = keys.next().ok_or("JOURNAL_LOST")?;
                let grant = keys.next().ok_or("JOURNAL_LOST")?;
                let row = keys
                    .next()
                    .map(|x| x.parse::<u64>().map_err(|_| "JOURNAL_LOST"))
                    .transpose()?;
                if keys.next().is_some() || (row.is_some() != (account == "row")) {
                    return Err("JOURNAL_LOST");
                }
                let key = BalanceKey {
                    account: account.into(),
                    grant: grant.into(),
                    row,
                    quota: QuotaKey {
                        kind: parts[0].as_str().ok_or("JOURNAL_LOST")?.into(),
                        resource: parts[1].as_str().ok_or("JOURNAL_LOST")?.into(),
                        unit: parts[2].as_str().ok_or("JOURNAL_LOST")?.into(),
                        window: parts[3].as_str().ok_or("JOURNAL_LOST")?.into(),
                    },
                    bucket: field(v, "bucket_id")?.into(),
                };
                j.indexes
                    .balances
                    .insert(key, v["used"].as_u64().ok_or("JOURNAL_LOST")? as u128);
            }
        }
        if let Some(heads) = seed["statement_heads"].as_array() {
            for h in heads {
                j.check_statement(
                    field(h, "name")?,
                    &h["registration"],
                    field(h, "statement_kind")?,
                    field(h, "subject_scope_key")?,
                    h["seq"].as_u64().ok_or("JOURNAL_LOST")?,
                    field(h, "content_addr")?,
                )?;
            }
        }
        if let Some(logs) = seed.get("log_heads") {
            for (id, h) in logs.as_object().ok_or("JOURNAL_LOST")? {
                j.indexes.logs.insert(id.clone(), h.clone());
            }
        }
        if let Some(applied) = seed["migrations_applied"].as_array() {
            for id in applied {
                j.indexes
                    .migrations
                    .insert(id.as_str().ok_or("JOURNAL_LOST")?.into());
            }
        }
        if let Some(blobs) = seed["receipt_store"].as_object() {
            for (ca, receipt) in blobs {
                j.indexes.receipts.insert(ca.clone(), receipt.clone());
            }
        }
        if let Some(entries) = seed.get("initial_entries") {
            for e in entries.as_array().ok_or("JOURNAL_LOST")? {
                if e.get("type").is_none() {
                    j.append(&mut w, field(e, "kind")?, e["body"].clone())?;
                } else {
                    j.apply(&mut w, e)?;
                }
            }
        }
        if seed.get("pos").is_some_and(|v| *v != w.pos)
            || seed.get("commitment").is_some_and(|v| *v != w.head)
        {
            return Err("JOURNAL_LOST");
        }
        if let Some(heads) = seed.get("manifest_heads") {
            for h in heads.as_array().ok_or("JOURNAL_LOST")? {
                let (tx, vout) = field(h, "reg_key")?.split_once(':').ok_or("JOURNAL_LOST")?;
                let reg = json!({"txid":tx,"vout":vout.parse::<u32>().map_err(|_|"JOURNAL_LOST")?});
                let mut head = json!({"name":h["name"],"registration":reg,"seq":h["seq"],"manifest_sha256":h["sha256"],"anchoring_txid":h["anchoring_txid"]});
                for k in ["sets", "removed_sets"] {
                    if let Some(v) = h.get(k) {
                        head[k] = v.clone();
                    }
                }
                j.indexes
                    .heads
                    .insert((field(h, "name")?.to_owned(), jcs(&reg)), head);
            }
        }
        w.token = seed["write_token"].as_u64().unwrap_or(1);
        j.witness.token = w.token;
        Ok((j, w))
    }
    pub fn check_statement(
        &mut self,
        name: &str,
        registration: &Value,
        kind: &str,
        scope: &str,
        seq: u64,
        content_addr: &str,
    ) -> R<()> {
        let key = (name.into(), jcs(registration), kind.into(), scope.into());
        if self
            .indexes
            .statements
            .get(&key)
            .is_some_and(|(n, h)| seq < *n || (seq == *n && h != content_addr))
        {
            return Err("MANIFEST_ROLLBACK");
        }
        self.indexes
            .statements
            .insert(key, (seq, content_addr.into()));
        Ok(())
    }
    pub fn role_closure(
        &self,
        name: &str,
        reg: &Value,
        role: &str,
        policy_sha256: &str,
        break_height: u64,
        change_height: u64,
    ) -> Option<&str> {
        for code in ["CRED_ISSUER_CLOSED", "NAME_ROLE_CHANGED"] {
            for b in self.indexes.closures.values() {
                let s = &b["subject"];
                if b["cause"] == code
                    && s["subject_kind"] == "role"
                    && s["name"] == name
                    && s["registration"] == *reg
                    && s["role"] == role
                    && s["policy_sha256"] == policy_sha256
                    && (s["cutoff_height"]
                        .as_u64()
                        .is_some_and(|h| break_height >= h)
                        || s["retired_before_height"]
                            .as_u64()
                            .is_some_and(|h| change_height < h))
                {
                    return Some(code);
                }
            }
        }
        None
    }
    pub fn pending(&self, id: &str) -> bool {
        self.indexes.reservations.contains_key(id)
            && self
                .indexes
                .settled
                .get(id)
                .is_none_or(|b| b["outcome"] == "uncertain")
    }
    pub fn session(&self, id: &str) -> Option<&Value> {
        self.indexes.sessions.get(id)
    }
    pub fn session_token(&self, digest: &str) -> Option<&Value> {
        use k256::elliptic_curve::subtle::ConstantTimeEq;
        if !hash_string(digest) {
            return None;
        }
        let mut found = None;
        for session in self.indexes.sessions.values() {
            if let Some(v) = session["token_sha256"].as_str() {
                if bool::from(v.as_bytes().ct_eq(digest.as_bytes())) {
                    found = Some(session)
                }
            }
        }
        found
    }
    pub fn balance(&self, line: &Value) -> R<u128> {
        let k = BalanceKey::read(line)?;
        Ok(self.indexes.balances.get(&k).copied().unwrap_or(0))
    }
    pub fn watermark(&self, q: &Value) -> R<Option<u64>> {
        Ok(self
            .indexes
            .watermarks
            .get(&QuotaKey {
                kind: field(q, "kind")?.into(),
                resource: field(q, "resource")?.into(),
                unit: field(q, "unit")?.into(),
                window: field(q, "window")?.into(),
            })
            .copied())
    }
    pub fn log_head(&self, id: &str) -> Option<&Value> {
        self.indexes.logs.get(id)
    }
    pub fn applied(&self, id: &str) -> bool {
        self.indexes.migrations.contains(id)
    }
    pub fn seen_nonce(&self, scope: &str, nonce: &str) -> bool {
        self.indexes.nonces.contains(&(scope.into(), nonce.into()))
    }
    pub fn manifest(&self, name: &str, reg: &Value) -> Option<&Value> {
        self.indexes.heads.get(&(name.into(), jcs(reg)))
    }
    pub fn restart(&self, w: &Witness) -> R<Self> {
        let mut recovered = Self::replay(
            &w.journal_id,
            &w.network,
            &w.genesis,
            &self.entries,
            w,
            &self.indexes.receipts,
        )?;
        recovered.indexes.statements = self.indexes.statements.clone();
        Ok(recovered)
    }
    pub fn cached(&self, id: &str) -> R<Option<&Value>> {
        if let Some(b) = self.indexes.settled.get(id) {
            let digest = field(b, "receipt_sha256")?;
            let receipt = self.indexes.receipts.get(digest).ok_or("INVOKE_REPLAY")?;
            if digest_hex(receipt) != digest {
                return Err("INVOKE_REPLAY");
            }
            if b["outcome"] == "uncertain" {
                return Err("UNCERTAIN");
            }
            return Ok(Some(receipt));
        }
        if self.indexes.reservations.contains_key(id) {
            return Err("UNCERTAIN");
        }
        Ok(None)
    }
    pub fn closure_count(&self) -> usize {
        self.indexes.closures.len()
    }
}

pub fn journal_runner(runner: &str, i: &Value) -> Option<crate::Decision> {
    if !matches!(
        runner,
        "continuity" | "journal_entry_wire" | "replay_journal_tamper" | "journal_cas_fence"
    ) {
        return None;
    }
    let result = (|| -> R<()> {
        if runner == "continuity" {
            return continuity(&i["journal"], "main", MAIN);
        }
        let id = field(i, "journal_id")?;
        let mut j = Journal::new(id, "main", MAIN)?;
        match runner {
            "journal_entry_wire" => {
                let entry = j.entry(field(i, "kind")?, i["body"].clone());
                if jcs(&entry).len() > 65536 {
                    return Err("WIRE_SIZE");
                }
                crate::wire::validate(&entry, &[]).map_err(|_| "WIRE_MEMBER")
            }
            "replay_journal_tamper" => {
                let pos = i["witness_pos"].as_u64().ok_or("JOURNAL_LOST")?;
                let head = field(i, "witness_commitment").map_err(|_| "JOURNAL_LOST")?;
                if i["write_token_active"] == false {
                    return Err("JOURNAL_FENCED");
                }
                let mut w = j.witness.clone();
                w.pos = pos;
                w.head = head.to_owned();
                Journal::replay(
                    id,
                    "main",
                    MAIN,
                    i["entries"].as_array().ok_or("JOURNAL_LOST")?,
                    &w,
                    &BTreeMap::new(),
                )
                .map(|_| ())
            }
            "journal_cas_fence" => {
                let mut external = j.witness.clone();
                let mut rival = j.clone();
                let record = json!({"scope":"auth","nonce":"00".repeat(32),"invocation_id":"11".repeat(32),"expires_at":1});
                rival.append(&mut external, "nonce", record.clone())?;
                j.append(&mut external, "nonce", record).map(|_| ())
            }
            _ => unreachable!(),
        }
    })();
    Some(match result {
        Ok(()) => crate::Decision::admit(),
        Err(code) => crate::Decision::refuse(code),
    })
}

fn closure_key(b: &Value) -> Vec<u8> {
    let mut subject = b["subject"].clone();
    if subject["subject_kind"] == "role" {
        let obj = subject.as_object_mut().unwrap();
        obj.remove("cutoff_height");
        obj.remove("retired_before_height");
        obj.insert("cause".into(), b["cause"].clone());
    }
    jcs(&subject)
}
impl Journal {
    pub fn close(&mut self, w: &mut Witness, body: Value) -> R<()> {
        if let Some(old) = self.indexes.closures.get(&closure_key(&body)) {
            let s = &body["subject"];
            let prev = &old["subject"];
            let tightens = s["cutoff_height"]
                .as_u64()
                .zip(prev["cutoff_height"].as_u64())
                .is_some_and(|(n, o)| n < o)
                || s["retired_before_height"]
                    .as_u64()
                    .zip(prev["retired_before_height"].as_u64())
                    .is_some_and(|(n, o)| n > o);
            if !tightens {
                return Ok(());
            }
        }
        self.append(w, "closure", body).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn store() -> (Journal, Witness) {
        let j = Journal::new(&"1a".repeat(32), "main", MAIN).unwrap();
        let w = j.witness.clone();
        (j, w)
    }
    fn head(seq: u64, h: &str, set: Option<u64>) -> Value {
        let mut b = json!({"name":"id/holder","registration":{"txid":"0a".repeat(32),"vout":0},"seq":seq,
            "manifest_sha256":h.repeat(32),"anchoring_txid":h.repeat(32)});
        if let Some(s) = set {
            b["sets"] = json!({"auth":{"seq":s,"sha256":"5f".repeat(32)}})
        }
        b
    }
    #[test]
    fn removal_survives_reintroduction_replay_and_reorg() {
        let (mut j, mut w) = store();
        j.record_manifest(&mut w, head(1, "0b", Some(2)), true)
            .unwrap();
        j.record_manifest(&mut w, head(2, "0c", None), true)
            .unwrap();
        j.record_manifest(&mut w, head(3, "0d", Some(3)), true)
            .unwrap();
        let mut recovered = j.restart(&w).unwrap();
        let old = w.clone();
        assert_eq!(
            recovered.record_manifest(&mut w, head(1, "0e", Some(2)), false),
            Err("MANIFEST_ROLLBACK")
        );
        assert_eq!(old, w);
        assert_eq!(recovered.entries, j.entries);
    }
    #[test]
    fn losing_writer_keeps_local_position_and_indexes() {
        let (mut a, mut w) = store();
        let mut b = a.clone();
        let nonce = json!({"scope":"auth","nonce":"2a".repeat(32),"invocation_id":"3b".repeat(32),"expires_at":100});
        a.append(&mut w, "nonce", nonce.clone()).unwrap();
        assert_eq!(b.append(&mut w, "nonce", nonce), Err("JOURNAL_FENCED"));
        assert_eq!(b.entries.len(), 0);
        assert!(!b.seen_nonce("auth", &"2a".repeat(32)));
    }
    #[test]
    fn replay_consults_witness_after_full_fold() {
        let (mut j, mut w) = store();
        let body = json!({"scope":"owner-command","nonce":"2a".repeat(32),"invocation_id":"3b".repeat(32),"expires_at":100});
        j.append(&mut w, "nonce", body).unwrap();
        let mut corrupt = j.clone();
        corrupt.entries[0]["body"]["expires_at"] = json!(101);
        assert!(matches!(corrupt.restart(&w), Err("JOURNAL_LOST")));
        assert!(j
            .restart(&w)
            .unwrap()
            .seen_nonce("owner-command", &"2a".repeat(32)));
    }
    #[test]
    fn account_keys_do_not_alias_when_fields_contain_delimiters() {
        let mut first = json!({"account":"own","grant_id":"11".repeat(32),"quota_kind":"seallink/count","resource":"a|b","unit":"c","window":"term","bucket_id":"term"});
        let left = BalanceKey::read(&first).unwrap();
        first["resource"] = json!("a");
        first["unit"] = json!("b|c");
        assert_ne!(left, BalanceKey::read(&first).unwrap());
    }
}
