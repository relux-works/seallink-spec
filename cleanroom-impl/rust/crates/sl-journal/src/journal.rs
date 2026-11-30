//! [`FencedJournal`]: SPEC-06 §6 anti-rollback fenced journal.

use crate::closure::{ClosureRecord, ClosureSubject};
use crate::entry::{build_entry, validate_entry, EntryKind};
use crate::refusal::{refuse, RResult, Refusal};
use crate::state::{JournalState, ManifestHead, NonceRecord, ReservationRecord};
use crate::witness::{SharedWitness, WitnessHead};
use sl_core::{codes, Hash32, Value};
use sl_merkle::journal::{journal_c0, journal_next_jcs};
use std::collections::BTreeMap;

/// Outcome of a successful continuity check (SPEC-06 §6 item 4 (5)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Continuity {
    /// `store.pos == witness.pos` with equal commitment.
    Intact,
    /// `store.pos == witness.pos + 1` with matching `prev_commitment` (completion pending).
    Pending,
}

/// Result of a successful [`FencedJournal::append`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Appended {
    /// Position of the new entry.
    pub pos: u64,
    /// New head commitment `c(pos)`.
    pub commitment: Hash32,
    /// The full entry object.
    pub entry: Value,
    /// Its canonical JCS bytes (as hashed into the chain).
    pub bytes: Vec<u8>,
}

/// Witness head supplied to [`FencedJournal::replay_persisted_entries`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayWitness {
    pub pos: u64,
    pub commitment: Hash32,
    /// Whether this verifier still holds the active write token (`false` => `JOURNAL_FENCED`).
    pub write_token_active: bool,
}

/// Options of [`FencedJournal::replay_persisted_entries`].
#[derive(Clone, Debug)]
pub struct ReplayOptions {
    /// `require_witness` (default `true`): a missing witness head fails closed `JOURNAL_LOST`.
    pub require_witness: bool,
    /// External witness head (`None` = not supplied).
    pub witness: Option<ReplayWitness>,
    /// Durable content-addressed receipt store `content_addr(receipt_env) hex -> receipt_env`.
    pub receipt_store: BTreeMap<String, Value>,
    /// `(network, genesis)` partition the journal belongs to.
    pub partition: Option<(String, String)>,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        ReplayOptions { require_witness: true, witness: None, receipt_store: BTreeMap::new(), partition: None }
    }
}

/// A complete persisted image of a journal (what survives a restart).
#[derive(Clone, Debug, PartialEq)]
pub struct PersistedJournal {
    pub journal_id: Hash32,
    pub entries: Vec<Value>,
    pub receipt_store: BTreeMap<String, Value>,
    /// External witness head at export time.
    pub witness: Option<WitnessHead>,
    pub partition: Option<(String, String)>,
}

/// Local store head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoreHead {
    pos: u64,
    /// `c(pos)`; `None` for an opaque snapshot prefix (positions compared only).
    commitment: Option<Hash32>,
}

/// A `(network, genesis)`-partitioned hash-chained journal with an external CAS witness.
///
/// * Construction: [`FencedJournal::new`] (fresh), [`FencedJournal::from_value`] (runner
///   `journal` snapshot object), [`FencedJournal::replay_persisted_entries`] (restart).
/// * Writes: [`FencedJournal::append`] (continuity -> wire validation -> local write -> CAS
///   witness advance) and typed helpers ([`FencedJournal::record_closure`], ...).
/// * Reads: [`FencedJournal::state`] (closures, nonces, reservations, receipts, quotas, sessions,
///   manifest and log heads) plus lookup helpers.
#[derive(Clone, Debug)]
pub struct FencedJournal {
    journal_id: Hash32,
    partition: Option<(String, String)>,
    store: StoreHead,
    store_readable: bool,
    entries: Vec<Value>,
    witness: SharedWitness,
    write_token: u64,
    receipt_store: BTreeMap<String, Value>,
    state: JournalState,
    writes: u64,
}

fn hex32_of(v: &Value, key: &str) -> Option<Hash32> {
    v.str_of(key).and_then(sl_core::hex32)
}

impl FencedJournal {
    /// Fresh journal at `pos = 0`, `c(0)`, with its own witness holding `write_token = 1`.
    pub fn new(journal_id: Hash32) -> FencedJournal {
        FencedJournal {
            journal_id,
            partition: None,
            store: StoreHead { pos: 0, commitment: Some(journal_c0(&journal_id)) },
            store_readable: true,
            entries: Vec::new(),
            witness: SharedWitness::new(journal_id),
            write_token: 1,
            receipt_store: BTreeMap::new(),
            state: JournalState::default(),
            writes: 0,
        }
    }

    /// Fresh journal bound to a `(network, genesis)` partition.
    pub fn new_partitioned(journal_id: Hash32, network: &str, genesis: &str) -> FencedJournal {
        let mut j = FencedJournal::new(journal_id);
        j.partition = Some((network.to_string(), genesis.to_string()));
        j
    }

    /// Construct from a runner `journal` object (`FencedJournal.from_dict`).
    ///
    /// Recognized members (all optional except `journal_id`):
    /// * `journal_id` (hex64; missing/malformed => `JOURNAL_LOST`), `network` + `genesis` (partition);
    /// * local store / witness: `pos`, `witness_pos` (default `pos`), `witness_commitment`,
    ///   `witness_journal_id` (default `journal_id`), `witness_readable`, `store_readable`
    ///   (default `true`), `write_token_active` (default `true`);
    /// * seeded state: `closures`, `nonces`, `auth_nonces`, `sessions`, `quotas_used`,
    ///   `quota_watermarks`, `manifest_heads`, `log_heads`, `migrations_applied`;
    /// * `initial_entries[] = {kind, body}` appended (fully validated) after seeding.
    // SPEC-GAP JOURNAL-G1
    pub fn from_value(j: &Value) -> RResult<FencedJournal> {
        let jid = hex32_of(j, "journal_id").ok_or_else(|| Refusal::new(codes::JOURNAL_LOST, "journal_id missing or malformed"))?;
        let mut jr = FencedJournal::new(jid);
        if let (Some(n), Some(g)) = (j.str_of("network"), j.str_of("genesis")) {
            jr.partition = Some((n.to_string(), g.to_string()));
        }
        let pos = j.u64_of("pos").unwrap_or(0);
        let witness_pos = j.u64_of("witness_pos").unwrap_or(pos);
        let witness_jid = match j.get("witness_journal_id") {
            None => jid,
            Some(v) => v.as_str().and_then(sl_core::hex32).ok_or_else(|| Refusal::new(codes::JOURNAL_LOST, "witness_journal_id malformed"))?,
        };
        if pos != 0 {
            jr.store = StoreHead { pos, commitment: None };
        }
        let witness_commitment = match hex32_of(j, "witness_commitment") {
            Some(c) => Some(c),
            None if witness_pos == 0 => Some(journal_c0(&witness_jid)),
            None => None,
        };
        let active = j.bool_of("write_token_active").unwrap_or(true);
        jr.write_token = 1;
        jr.witness = SharedWitness::with_head(WitnessHead {
            journal_id: witness_jid,
            pos: witness_pos,
            commitment: witness_commitment,
            write_token: if active { 1 } else { 2 },
        });
        if j.bool_of("witness_readable") == Some(false) {
            jr.witness.set_readable(false);
        }
        if j.bool_of("store_readable") == Some(false) || j.bool_of("local_readable") == Some(false) {
            jr.store_readable = false;
        }
        jr.seed_state(j);
        for (i, e) in j.arr_of("initial_entries").iter().enumerate() {
            let kind = e.str_of("kind").ok_or_else(|| Refusal::new(codes::JOURNAL_LOST, format!("initial_entries[{i}] without kind")))?;
            let body = e.get("body").cloned().unwrap_or(Value::Null);
            jr.append(kind, body).map_err(|r| r.context(format!("initial_entries[{i}]")))?;
        }
        jr.writes = 0;
        Ok(jr)
    }

    fn seed_state(&mut self, j: &Value) {
        let st = &mut self.state;
        if let Some(m) = j.get("closures").and_then(Value::as_object) {
            for (k, v) in m.iter() {
                let rec = ClosureRecord::from_snapshot(k, v);
                st.closures.insert(rec.key.clone(), rec);
            }
        }
        if let Some(m) = j.get("nonces").and_then(Value::as_object) {
            for (k, v) in m.iter() {
                let inv = v.as_str().map(String::from).or_else(|| v.str_of("invocation_id").map(String::from)).unwrap_or_default();
                st.nonces.insert(k.clone(), NonceRecord { scope: v.str_of("scope").map(String::from), invocation_id: inv, expires_at: v.u64_of("expires_at") });
            }
        }
        if let Some(m) = j.get("auth_nonces").and_then(Value::as_object) {
            for (k, v) in m.iter() {
                st.auth_nonces.insert(k.clone(), v.clone());
            }
        }
        if let Some(m) = j.get("sessions").and_then(Value::as_object) {
            for (k, v) in m.iter() {
                st.sessions.insert(k.clone(), v.clone());
            }
        }
        for q in j.arr_of("quotas_used") {
            if let (Some(s), Some(k), Some(b)) = (q.str_of("scope"), q.str_of("quota_key"), q.str_of("bucket_id")) {
                let used = q.get("used").and_then(Value::as_u128).unwrap_or(0);
                st.quotas_used.insert((s.into(), k.into(), b.into()), used);
            }
        }
        if let Some(m) = j.get("quota_watermarks").and_then(Value::as_object) {
            for (k, v) in m.iter() {
                if let Some(t) = v.as_u64() {
                    st.quota_watermarks.insert(k.clone(), t);
                }
            }
        }
        for h in j.arr_of("manifest_heads") {
            if let Some(mh) = ManifestHead::from_snapshot(h) {
                st.manifest_heads.insert(mh.reg_key.clone(), mh);
            }
        }
        if let Some(m) = j.get("log_heads").and_then(Value::as_object) {
            for (k, v) in m.iter() {
                st.log_heads.insert(k.clone(), v.clone());
            }
        }
        for m in j.arr_of("migrations_applied") {
            if let Some(s) = m.as_str() {
                st.migrations_applied.insert(s.to_string());
            }
        }
    }

    // ------------------------------------------------------------------
    // Accessors
    // ------------------------------------------------------------------

    /// The journal id.
    pub fn journal_id(&self) -> &Hash32 {
        &self.journal_id
    }
    /// Local head position (number of entries).
    pub fn pos(&self) -> u64 {
        self.store.pos
    }
    /// Local head commitment `c(pos)` (`None` for an opaque snapshot prefix).
    pub fn commitment(&self) -> Option<Hash32> {
        self.store.commitment
    }
    /// The persisted entries appended or replayed in this instance (in order).
    pub fn entries(&self) -> &[Value] {
        &self.entries
    }
    /// Derived state.
    pub fn state(&self) -> &JournalState {
        &self.state
    }
    /// Number of successful appends since construction (snapshot `initial_entries` and replayed
    /// entries do not count).
    pub fn writes(&self) -> u64 {
        self.writes
    }
    /// The `(network, genesis)` partition, if bound.
    pub fn partition(&self) -> Option<(&str, &str)> {
        self.partition.as_ref().map(|(n, g)| (n.as_str(), g.as_str()))
    }
    /// The shared witness handle (clone it to build a second replica).
    pub fn witness(&self) -> &SharedWitness {
        &self.witness
    }
    /// The write token this replica believes it holds.
    pub fn write_token(&self) -> u64 {
        self.write_token
    }
    /// Durable receipt store (`content_addr hex -> receipt_env`).
    pub fn receipt_store(&self) -> &BTreeMap<String, Value> {
        &self.receipt_store
    }

    // ------------------------------------------------------------------
    // Partition, continuity, fencing
    // ------------------------------------------------------------------

    /// Bind the journal to `(network, genesis)` if unbound, else require equality
    /// (`CHAIN_MISMATCH` on cross-chain reuse, SPEC-06 §6 item 1).
    // SPEC-GAP JOURNAL-G2
    pub fn check_partition(&mut self, network: &str, genesis: &str) -> RResult<()> {
        match &self.partition {
            None => {
                self.partition = Some((network.to_string(), genesis.to_string()));
                Ok(())
            }
            Some((n, g)) if n == network && g == genesis => Ok(()),
            Some((n, g)) => refuse(codes::CHAIN_MISMATCH, format!("journal partition ({n}, {g}) != ({network}, {genesis})")),
        }
    }

    /// SPEC-06 §6 item 4 continuity precedence: (1) witness readable, (2) local store readable,
    /// (3) matching `journal_id` (`JOURNAL_LOST`); (4) active `write_token` held
    /// (`JOURNAL_FENCED`); (5) `Intact` or `Pending`, else `JOURNAL_LOST`.
    pub fn check_continuity(&self) -> RResult<Continuity> {
        let w = self.witness.read().ok_or_else(|| Refusal::new(codes::JOURNAL_LOST, "external witness unreadable"))?;
        if !self.store_readable {
            return refuse(codes::JOURNAL_LOST, "local store unreadable");
        }
        if w.journal_id != self.journal_id {
            return refuse(codes::JOURNAL_LOST, "witness journal_id != store journal_id");
        }
        if w.write_token != self.write_token {
            return refuse(codes::JOURNAL_FENCED, format!("active write token {} not held (local {})", w.write_token, self.write_token));
        }
        let commit_eq = |a: Option<Hash32>, b: Option<Hash32>| match (a, b) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        if self.store.pos == w.pos && commit_eq(self.store.commitment, w.commitment) {
            return Ok(Continuity::Intact);
        }
        if self.store.pos == w.pos + 1 {
            let prev = self.entries.last().and_then(|e| hex32_of(e, "prev_commitment"));
            if commit_eq(prev, w.commitment) {
                return Ok(Continuity::Pending);
            }
        }
        refuse(codes::JOURNAL_LOST, format!("store head pos {} does not continue witness pos {}", self.store.pos, w.pos))
    }

    /// A second replica sharing this journal's external witness and a copy of its local store
    /// (same write token).
    pub fn replica(&self) -> FencedJournal {
        let mut r = self.clone();
        r.writes = 0;
        r
    }

    /// Fence the shared witness (strictly increment `write_token`) and adopt the new token.
    /// With `fenced_at = Some(t)` a `recovery` entry `{fenced_at, prev_write_token,
    /// new_write_token}` is appended under the new token.
    pub fn fence(&mut self, fenced_at: Option<u64>) -> RResult<u64> {
        let prev = self.write_token;
        let token = self.witness.fence();
        self.write_token = token;
        if let Some(t) = fenced_at {
            let body = sl_core::obj! { "fenced_at" => t, "prev_write_token" => prev, "new_write_token" => token };
            self.append("recovery", body)?;
        }
        Ok(token)
    }

    // ------------------------------------------------------------------
    // Append
    // ------------------------------------------------------------------

    /// Append one entry: continuity (witness readable / journal id / write token; a `Pending`
    /// head is completed first) -> full wire validation of the entry (`WIRE_*`) -> local write
    /// -> CAS witness advance (`JOURNAL_FENCED` if another replica fenced or advanced the head).
    /// On any refusal the journal state is unchanged.
    pub fn append(&mut self, kind: &str, body: Value) -> RResult<Appended> {
        // Continuity first (SPEC-06 §6 item 3 write order).
        let w = self.witness.read().ok_or_else(|| Refusal::new(codes::JOURNAL_LOST, "external witness unreadable"))?;
        if !self.store_readable {
            return refuse(codes::JOURNAL_LOST, "local store unreadable");
        }
        if w.journal_id != self.journal_id {
            return refuse(codes::JOURNAL_LOST, "witness journal_id != store journal_id");
        }
        if w.write_token != self.write_token {
            return refuse(codes::JOURNAL_FENCED, format!("write token {} superseded by {}", self.write_token, w.write_token));
        }
        let prev = self.store.commitment.ok_or_else(|| Refusal::new(codes::JOURNAL_LOST, "local head commitment unknown (opaque snapshot)"))?;
        if self.check_continuity()? == Continuity::Pending {
            // Complete the pending witness advance before writing a new entry.
            let from = self.entries.last().and_then(|e| hex32_of(e, "prev_commitment")).unwrap_or(prev);
            self.witness.advance(&self.journal_id, self.write_token, self.store.pos - 1, &from, &prev)?;
        }
        let ek = EntryKind::parse(kind).ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, format!("unknown journal entry kind {kind:?}")))?;
        let pos = self.store.pos + 1;
        let entry = build_entry(&self.journal_id, pos, &prev, kind, body);
        let bytes = validate_entry(&entry)?;
        let next = journal_next_jcs(&prev, &bytes);
        // CAS against the external witness (atomic check of token + expected head).
        self.witness.advance(&self.journal_id, self.write_token, self.store.pos, &prev, &next)?;
        self.store = StoreHead { pos, commitment: Some(next) };
        self.state.apply(ek, entry.get("body").expect("built entry has body"));
        self.entries.push(entry.clone());
        self.writes += 1;
        Ok(Appended { pos, commitment: next, entry, bytes })
    }

    // ------------------------------------------------------------------
    // Replay / export
    // ------------------------------------------------------------------

    /// Witness-verified restart reconstruction (SPEC-06 §6 item 6). Every entry must pass full
    /// wire + schema validation, carry `journal_id`, `pos == n` and `prev_commitment == c(n-1)`
    /// (any violation `JOURNAL_LOST`) before it mutates the reconstructed state; then the local
    /// head is checked against the external witness: missing head with `require_witness`
    /// (`JOURNAL_LOST`), inactive write token (`JOURNAL_FENCED`), divergent head (`JOURNAL_LOST`).
    // SPEC-GAP JOURNAL-G3
    pub fn replay_persisted_entries(journal_id: Hash32, entries: &[Value], opts: &ReplayOptions) -> RResult<FencedJournal> {
        let mut j = FencedJournal::new(journal_id);
        j.partition = opts.partition.clone();
        j.receipt_store = opts.receipt_store.clone();
        let jid_hex = sl_core::to_hex(&journal_id);
        let mut head = journal_c0(&journal_id);
        for (i, e) in entries.iter().enumerate() {
            let n = i as u64 + 1;
            let lost = |d: String| Refusal::new(codes::JOURNAL_LOST, format!("replayed entry {n}: {d}"));
            let bytes = validate_entry(e).map_err(|r| lost(format!("wire validation failed ({r})")))?;
            if e.str_of("journal_id") != Some(jid_hex.as_str()) {
                return Err(lost("journal_id mismatch".into()));
            }
            if e.u64_of("pos") != Some(n) {
                return Err(lost(format!("pos {:?} != {n}", e.get("pos"))));
            }
            if hex32_of(e, "prev_commitment") != Some(head) {
                return Err(lost("prev_commitment does not match c(n-1)".into()));
            }
            let kind = e.str_of("kind").and_then(EntryKind::parse).ok_or_else(|| lost("unknown kind".into()))?;
            head = journal_next_jcs(&head, &bytes);
            j.state.apply(kind, e.get("body").expect("validated entry has body"));
            j.entries.push(e.clone());
        }
        j.store = StoreHead { pos: entries.len() as u64, commitment: Some(head) };
        match opts.witness {
            Some(w) => {
                j.witness = SharedWitness::with_head(WitnessHead {
                    journal_id,
                    pos: w.pos,
                    commitment: Some(w.commitment),
                    write_token: if w.write_token_active { 1 } else { 2 },
                });
            }
            None if opts.require_witness => return refuse(codes::JOURNAL_LOST, "external witness head missing (require_witness)"),
            None => {
                j.witness = SharedWitness::with_head(WitnessHead { journal_id, pos: j.store.pos, commitment: Some(head), write_token: 1 });
            }
        }
        j.check_continuity()?;
        Ok(j)
    }

    /// Persisted image (entries + receipt store + witness head) for a later
    /// [`FencedJournal::replay_persisted_entries`].
    pub fn export(&self) -> PersistedJournal {
        PersistedJournal {
            journal_id: self.journal_id,
            entries: self.entries.clone(),
            receipt_store: self.receipt_store.clone(),
            witness: self.witness.read(),
            partition: self.partition.clone(),
        }
    }

    /// Replay a [`PersistedJournal`] (witness head from the image; `write_token_active` as given).
    pub fn restore(img: &PersistedJournal, write_token_active: bool) -> RResult<FencedJournal> {
        let witness = img.witness.and_then(|w| w.commitment.map(|c| ReplayWitness { pos: w.pos, commitment: c, write_token_active }));
        let opts = ReplayOptions { require_witness: true, witness, receipt_store: img.receipt_store.clone(), partition: img.partition.clone() };
        FencedJournal::replay_persisted_entries(img.journal_id, &img.entries, &opts)
    }

    // ------------------------------------------------------------------
    // Typed writers
    // ------------------------------------------------------------------

    /// Write a durable closure. Idempotent: an existing closure with the same canonical key
    /// (cause-scoped for role closures) is not re-written, except that a role closure is
    /// re-journaled when the new bound is strictly tighter (`CRED_ISSUER_CLOSED`: lower
    /// `cutoff_height`; `NAME_ROLE_CHANGED`: higher `retired_before_height`), see
    /// [`ClosureRecord::tightened_by`]. Returns `Ok(true)` iff an entry was appended.
    pub fn record_closure(&mut self, subject: ClosureSubject, cause: &str, observed_at: u64, observed_height: Option<u64>, spend_txid: Option<&str>) -> RResult<bool> {
        let key = ClosureRecord::canonical_key(&subject, cause);
        let rec = ClosureRecord {
            key,
            subject: Some(subject),
            cause: Some(cause.to_string()),
            observed_at: Some(observed_at),
            observed_height,
            spend_txid: spend_txid.map(String::from),
        };
        let rec = match self.state.closures.get(&rec.key) {
            None => rec,
            Some(old) => match old.tightened_by(&rec) {
                Some(merged) => merged,
                None => return Ok(false),
            },
        };
        let body = rec.to_body().ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "closure subject cannot be journaled"))?;
        self.append("closure", body)?;
        Ok(true)
    }

    /// Durably store a verified receipt envelope; returns `content_addr(receipt_env)` hex.
    pub fn store_receipt(&mut self, receipt_env: &Value) -> String {
        let ca = sl_core::to_hex(&sl_core::content_addr(receipt_env));
        self.receipt_store.insert(ca.clone(), receipt_env.clone());
        ca
    }

    /// Remove a receipt blob from the store (fault injection: blob lost on restart).
    pub fn drop_receipt(&mut self, content_addr_hex: &str) {
        self.receipt_store.remove(content_addr_hex);
    }

    /// Cached receipt for `invocation_id`: `Some(Ok(env))` if a settlement names a receipt present
    /// in the store with matching content address, `Some(Err(()))` if the settlement exists but
    /// the blob is missing or corrupted, `None` if no settlement exists.
    #[allow(clippy::result_unit_err)]
    pub fn cached_receipt(&self, invocation_id: &str) -> Option<Result<&Value, ()>> {
        let ca = self.state.receipts.get(invocation_id)?;
        match self.receipt_store.get(ca) {
            Some(env) if sl_core::to_hex(&sl_core::content_addr(env)) == *ca => Some(Ok(env)),
            _ => Some(Err(())),
        }
    }

    /// Reservation of `invocation_id`.
    pub fn reservation(&self, invocation_id: &str) -> Option<&ReservationRecord> {
        self.state.reservations.get(invocation_id)
    }

    /// Invocation id that consumed `nonce`.
    pub fn nonce_owner(&self, nonce: &str) -> Option<&str> {
        self.state.nonces.get(nonce).map(|r| r.invocation_id.as_str())
    }
}
