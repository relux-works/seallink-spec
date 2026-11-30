use crate::crypto::{content_addr, journal_c0, journal_next_commit};
use crate::jcs::jcs_encode;
use crate::schemas::{default_core_modules, verify_wire_bytes};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

#[derive(Debug, Clone)]
pub struct ExternalCasWitness {
    pub journal_id: String,
    pub pos: u64,
    pub commitment: String,
    pub active_write_token: u64,
    pub readable: bool,
}

impl ExternalCasWitness {
    pub fn new(journal_id: &str) -> Self {
        let c0 = journal_c0(journal_id).unwrap_or_else(|_| "0".repeat(64));
        Self {
            journal_id: journal_id.to_string(),
            pos: 0,
            commitment: c0,
            active_write_token: 1,
            readable: true,
        }
    }

    pub fn fence(&mut self) -> u64 {
        self.active_write_token += 1;
        self.active_write_token
    }

    pub fn advance(
        &mut self,
        journal_id: &str,
        token: u64,
        expected_pos: u64,
        from_commit: &str,
        to_commit: &str,
    ) -> Result<(), String> {
        if !self.readable {
            return Err("JOURNAL_LOST".to_string());
        }
        if self.journal_id != journal_id {
            return Err("JOURNAL_LOST".to_string());
        }
        if token != self.active_write_token {
            return Err("JOURNAL_FENCED".to_string());
        }
        if self.pos != expected_pos || self.commitment != from_commit {
            return Err("JOURNAL_FENCED".to_string());
        }
        self.pos = expected_pos + 1;
        self.commitment = to_commit.to_string();
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContinuityStatus {
    Intact,
    Pending,
}

#[derive(Debug, Clone)]
pub struct RoleClosure {
    pub name: String,
    pub reg_txid: String,
    pub reg_vout: u64,
    pub role: String,
    pub policy_sha256: String,
    pub cause: String, // "NAME_ROLE_CHANGED" or "CRED_ISSUER_CLOSED"
    pub cutoff_height: Option<u64>,
    pub retired_before_height: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ManifestHeadState {
    pub name: String,
    pub reg_txid: String,
    pub reg_vout: u64,
    pub seq: u64,
    pub manifest_sha256: String,
    pub anchoring_txid: String,
    pub anchoring_txid_active: Option<bool>,
    pub sets: HashMap<String, (u64, String)>, // set_name -> (seq, sha256)
    pub removed_sets: HashMap<String, u64>,   // set_name -> max_seq_before_removal
}

#[derive(Debug, Clone)]
pub struct AuthNonceRecord {
    pub service_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub used: bool,
    pub audience: Option<String>,
    pub channel_binding: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SessionState {
    pub session_id: String,
    pub grant_id: String,
    pub slot_binding: String,
    pub token_sha256: String,
    pub expires_at: u64,
    pub closed: bool,
    pub quotas: Vec<Value>,
    pub proof_path: Option<Vec<Value>>,
    pub root_recent_height: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct LogHeadState {
    pub log_id: String,
    pub role: String,
    pub max_seq: u64,
    pub checkpoint_id: String,
    pub checkpoint_object_id: String,
    pub checkpoint_state_id: String,
    pub checkpoint_txid: String,
    pub block_hash: String,
    pub confirmed_height: u64,
    pub denials_root: String,
    pub checkpoints_root: String,
    pub terminal: bool,
    pub predecessor_log_id: Option<String>,
    pub next_log_outpoint: Option<Value>,
    pub next_log_policy: Option<Value>,
    pub handover_next_outpoint: Option<Value>,
    pub handover_next_policy: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct FencedJournal {
    pub network: String,
    pub genesis: String,
    pub journal_id: String,
    pub pos: u64,
    pub commitment: String,
    pub prev_commitment: Option<String>,
    pub local_readable: bool,
    pub write_token: u64,
    pub witness: Rc<RefCell<ExternalCasWitness>>,
    pub write_race: Option<String>,

    pub entries: Vec<Value>,
    pub receipt_store: HashMap<String, Value>, // receipt content_addr -> signed receipt object

    // Reconstructed state
    pub closed_grants: HashMap<String, String>,
    pub closed_contracts: HashMap<String, String>,
    pub closed_credentials: HashMap<String, String>,
    pub closed_origins: HashMap<String, String>,
    pub closed_seals: HashMap<(String, u64), String>,
    pub closed_rows: HashMap<(String, u64), String>,
    pub closed_roles: Vec<RoleClosure>,
    pub closed_guardian_slots: HashMap<(String, u64, String, u64), String>,
    pub closed_logs: HashMap<String, String>, // log_id -> cause

    pub used_nonces: HashMap<(String, String), String>, // (scope, nonce) -> invocation_id
    pub auth_nonces: HashMap<String, AuthNonceRecord>,

    pub pending_reservations: HashMap<String, Value>, // invocation_id -> reservation body
    pub settled_invocations: HashMap<String, (String, String)>, // invocation_id -> (outcome, receipt_sha256)
    pub single_use_consumed: HashMap<String, String>, // grant_id -> invocation_id

    pub quotas_used: HashMap<(String, String, String), u128>, // (scope, quota_key, bucket_id) -> used
    pub quota_watermarks: HashMap<String, u64>,               // quota_key -> max_recorded_at

    pub manifest_heads: HashMap<(String, String, u64), ManifestHeadState>,
    pub sessions: HashMap<String, SessionState>,   // session_id -> state
    pub token_to_session: HashMap<String, String>, // token_sha256 -> session_id
    pub applied_migrations: HashSet<String>,
    pub log_heads: HashMap<String, LogHeadState>,
    pub closure_write_count: usize,
}

impl FencedJournal {
    pub fn new(journal_id: &str, network: &str, genesis: &str) -> Self {
        let c0 = journal_c0(journal_id).unwrap_or_else(|_| "0".repeat(64));
        let witness = Rc::new(RefCell::new(ExternalCasWitness::new(journal_id)));
        Self {
            network: network.to_string(),
            genesis: genesis.to_string(),
            journal_id: journal_id.to_string(),
            pos: 0,
            commitment: c0,
            prev_commitment: None,
            local_readable: true,
            write_token: 1,
            witness,
            write_race: None,
            entries: Vec::new(),
            receipt_store: HashMap::new(),
            closed_grants: HashMap::new(),
            closed_contracts: HashMap::new(),
            closed_credentials: HashMap::new(),
            closed_origins: HashMap::new(),
            closed_seals: HashMap::new(),
            closed_rows: HashMap::new(),
            closed_roles: Vec::new(),
            closed_guardian_slots: HashMap::new(),
            closed_logs: HashMap::new(),
            used_nonces: HashMap::new(),
            auth_nonces: HashMap::new(),
            pending_reservations: HashMap::new(),
            settled_invocations: HashMap::new(),
            single_use_consumed: HashMap::new(),
            quotas_used: HashMap::new(),
            quota_watermarks: HashMap::new(),
            manifest_heads: HashMap::new(),
            sessions: HashMap::new(),
            token_to_session: HashMap::new(),
            applied_migrations: HashSet::new(),
            log_heads: HashMap::new(),
            closure_write_count: 0,
        }
    }

    pub fn new_with_witness(
        journal_id: &str,
        network: &str,
        genesis: &str,
        witness: Rc<RefCell<ExternalCasWitness>>,
        write_token: u64,
    ) -> Self {
        let mut j = Self::new(journal_id, network, genesis);
        j.witness = witness;
        j.write_token = write_token;
        j
    }

    pub fn from_dict(val: &Value, default_net: &str, default_gen: &str) -> Self {
        let jid = val
            .get("journal_id")
            .and_then(|v| v.as_str())
            .unwrap_or("0000000000000000000000000000000000000000000000000000000000000001");
        let net = val
            .get("network")
            .and_then(|v| v.as_str())
            .unwrap_or(default_net);
        let genesis = val
            .get("genesis")
            .and_then(|v| v.as_str())
            .unwrap_or(default_gen);

        let mut j = Self::new(jid, net, genesis);

        if let Some(lr) = val.get("local_readable").and_then(|v| v.as_bool()) {
            j.local_readable = lr;
        }
        if let Some(wr) = val.get("witness_readable").and_then(|v| v.as_bool()) {
            j.witness.borrow_mut().readable = wr;
        }
        if let Some(wjid) = val.get("witness_journal_id").and_then(|v| v.as_str()) {
            j.witness.borrow_mut().journal_id = wjid.to_string();
        }
        if let Some(wta) = val.get("write_token_active").and_then(|v| v.as_bool()) {
            if !wta {
                j.witness.borrow_mut().active_write_token = j.write_token + 1;
            }
        }
        if let Some(p) = val.get("pos").and_then(|v| v.as_u64()) {
            j.pos = p;
            if val.get("witness_pos").is_none() {
                j.witness.borrow_mut().pos = p;
            }
        }
        if let Some(wp) = val.get("witness_pos").and_then(|v| v.as_u64()) {
            j.witness.borrow_mut().pos = wp;
        }
        if let Some(c) = val.get("commitment").and_then(|v| v.as_str()) {
            j.commitment = c.to_string();
            if val.get("witness_commitment").is_none() {
                j.witness.borrow_mut().commitment = c.to_string();
            }
        }
        if let Some(wc) = val.get("witness_commitment").and_then(|v| v.as_str()) {
            j.witness.borrow_mut().commitment = wc.to_string();
        }
        if let Some(pc) = val.get("prev_commitment").and_then(|v| v.as_str()) {
            j.prev_commitment = Some(pc.to_string());
        }

        // Load auth_nonces
        if let Some(an) = val.get("auth_nonces").and_then(|v| v.as_object()) {
            for (nonce, rec) in an {
                j.auth_nonces.insert(
                    nonce.clone(),
                    AuthNonceRecord {
                        service_id: rec
                            .get("service_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        issued_at: rec.get("issued_at").and_then(|v| v.as_u64()).unwrap_or(0),
                        expires_at: rec.get("expires_at").and_then(|v| v.as_u64()).unwrap_or(0),
                        used: rec.get("used").and_then(|v| v.as_bool()).unwrap_or(false),
                        audience: rec
                            .get("audience")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        channel_binding: rec
                            .get("channel_binding")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                    },
                );
            }
        }

        // Load nonces
        if let Some(ns) = val.get("nonces").and_then(|v| v.as_object()) {
            for (nonce, inv_id) in ns {
                if let Some(id_s) = inv_id.as_str() {
                    j.used_nonces
                        .insert(("invocation".to_string(), nonce.clone()), id_s.to_string());
                    // Also check if nonce used as owner-command/auth/assent/session-open
                    j.used_nonces
                        .insert(("owner-command".to_string(), nonce.clone()), id_s.to_string());
                }
            }
        }

        // Load closures
        if let Some(cls) = val.get("closures").and_then(|v| v.as_object()) {
            for (k, v) in cls {
                j.load_fixture_closure(k, v);
            }
        }

        // Load quotas_used
        if let Some(qus) = val.get("quotas_used").and_then(|v| v.as_array()) {
            for item in qus {
                if let (Some(sc), Some(qk), Some(bid), Some(used)) = (
                    item.get("scope").and_then(|v| v.as_str()),
                    item.get("quota_key").and_then(|v| v.as_str()),
                    item.get("bucket_id").and_then(|v| v.as_str()),
                    item.get("used")
                        .and_then(|v| v.as_u64().map(|x| x as u128).or_else(|| v.as_str().and_then(|s| s.parse::<u128>().ok()))),
                ) {
                    j.quotas_used
                        .insert((sc.to_string(), qk.to_string(), bid.to_string()), used);
                }
            }
        }

        // Load quota_watermarks
        if let Some(qws) = val.get("quota_watermarks").and_then(|v| v.as_object()) {
            for (qk, wm) in qws {
                if let Some(t) = wm.as_u64() {
                    j.quota_watermarks.insert(qk.clone(), t);
                }
            }
        }

        // Load manifest_heads
        if let Some(mhs) = val.get("manifest_heads").and_then(|v| v.as_array()) {
            for item in mhs {
                let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let (reg_txid, reg_vout) = if let Some(rk) = item.get("reg_key").and_then(|v| v.as_str()) {
                    parse_outpoint_str(rk).unwrap_or_default()
                } else if let Some(reg) = item.get("registration") {
                    (
                        reg.get("txid").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        reg.get("vout").and_then(|v| v.as_u64()).unwrap_or(0),
                    )
                } else {
                    (String::new(), 0)
                };
                let seq = item.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
                let sha = item
                    .get("sha256")
                    .or_else(|| item.get("manifest_sha256"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let anchor_txid = item
                    .get("anchoring_txid")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let active_opt = item.get("anchoring_txid_active").and_then(|v| v.as_bool());
                let mut sets_map = HashMap::new();
                if let Some(so) = item.get("sets").and_then(|v| v.as_object()) {
                    for (sn, sv) in so {
                        if let (Some(ss), Some(sh)) = (
                            sv.get("seq").and_then(|v| v.as_u64()),
                            sv.get("sha256").and_then(|v| v.as_str()),
                        ) {
                            sets_map.insert(sn.clone(), (ss, sh.to_string()));
                        }
                    }
                }
                let mut rem_map = HashMap::new();
                if let Some(ro) = item.get("removed_sets").and_then(|v| v.as_object()) {
                    for (sn, sv) in ro {
                        if let Some(ss) = sv.as_u64() {
                            rem_map.insert(sn.clone(), ss);
                        }
                    }
                }
                j.manifest_heads.insert(
                    (name.to_string(), reg_txid.clone(), reg_vout),
                    ManifestHeadState {
                        name: name.to_string(),
                        reg_txid,
                        reg_vout,
                        seq,
                        manifest_sha256: sha,
                        anchoring_txid: anchor_txid,
                        anchoring_txid_active: active_opt,
                        sets: sets_map,
                        removed_sets: rem_map,
                    },
                );
            }
        }

        // Load sessions
        if let Some(sess) = val.get("sessions").and_then(|v| v.as_object()) {
            for (tok_hash, sv) in sess {
                let sid = sv
                    .get("session_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(tok_hash.as_str())
                    .to_string();
                let tsha = sv
                    .get("token_sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or(tok_hash.as_str())
                    .to_string();
                let st = SessionState {
                    session_id: sid.clone(),
                    grant_id: sv
                        .get("grant_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    slot_binding: sv
                        .get("slot_binding")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    token_sha256: tsha.clone(),
                    expires_at: sv
                        .get("exp")
                        .or_else(|| sv.get("expires_at"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    closed: sv.get("closed").and_then(|v| v.as_bool()).unwrap_or(false),
                    quotas: sv
                        .get("quotas")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default(),
                    proof_path: sv.get("proof_path").and_then(|v| v.as_array()).cloned(),
                    root_recent_height: sv.get("root_recent_height").and_then(|v| v.as_u64()),
                };
                j.token_to_session.insert(tsha, sid.clone());
                j.sessions.insert(sid, st);
            }
        }

        // Load migrations_applied
        if let Some(ma) = val.get("migrations_applied").and_then(|v| v.as_array()) {
            for m in ma {
                if let Some(s) = m.as_str() {
                    j.applied_migrations.insert(s.to_string());
                }
            }
        }

        // Load log_heads
        if let Some(lhs) = val.get("log_heads").and_then(|v| v.as_object()) {
            for (lid, lv) in lhs {
                j.log_heads.insert(
                    lid.clone(),
                    LogHeadState {
                        log_id: lv
                            .get("log_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or(lid.as_str())
                            .to_string(),
                        role: lv
                            .get("role")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        max_seq: lv.get("max_seq").and_then(|v| v.as_u64()).unwrap_or(0),
                        checkpoint_id: lv
                            .get("checkpoint_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        checkpoint_object_id: lv
                            .get("checkpoint_object_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        checkpoint_state_id: lv
                            .get("checkpoint_state_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        checkpoint_txid: lv
                            .get("checkpoint_txid")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        block_hash: lv
                            .get("block_hash")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        confirmed_height: lv
                            .get("confirmed_height")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        denials_root: lv
                            .get("denials_root")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        checkpoints_root: lv
                            .get("checkpoints_root")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        terminal: lv
                            .get("terminal")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        predecessor_log_id: lv
                            .get("predecessor_log_id")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        next_log_outpoint: lv.get("next_log_outpoint").cloned(),
                        next_log_policy: lv.get("next_log_policy").cloned(),
                        handover_next_outpoint: lv.get("handover_next_outpoint").cloned(),
                        handover_next_policy: lv.get("handover_next_policy").cloned(),
                    },
                );
            }
        }

        // Load initial_entries (appended as real entries!)
        if let Some(init) = val.get("initial_entries").and_then(|v| v.as_array()) {
            for ent in init {
                if let (Some(kind), Some(body)) = (
                    ent.get("kind").and_then(|v| v.as_str()),
                    ent.get("body"),
                ) {
                    let _ = j.append(kind, body.clone());
                }
            }
            // Reset closure_write_count after fixture preloading
            j.closure_write_count = 0;
        }

        j
    }

    fn load_fixture_closure(&mut self, key: &str, val: &Value) {
        let cause = val
            .get("cause")
            .or_else(|| val.get("reason"))
            .and_then(|v| v.as_str())
            .unwrap_or("SEAL_SPENT")
            .to_string();

        if let Some(subj) = val.get("subject").and_then(|v| v.as_object()) {
            self.apply_closure_subject(&Value::Object(subj.clone()), &cause);
            return;
        }
        // Fallback when subject is flat on val or encoded in key
        if let Some(sk) = val.get("subject_kind").and_then(|v| v.as_str()) {
            let sid = val
                .get("subject_id")
                .and_then(|v| v.as_str())
                .unwrap_or(key);
            match sk {
                "grant" => {
                    self.closed_grants.insert(sid.to_string(), cause);
                }
                "contract" => {
                    self.closed_contracts.insert(sid.to_string(), cause);
                }
                "credential" => {
                    self.closed_credentials.insert(sid.to_string(), cause);
                }
                "origin" => {
                    self.closed_origins.insert(sid.to_string(), cause);
                }
                "log" => {
                    let lid = val.get("log_id").and_then(|v| v.as_str()).unwrap_or(sid);
                    self.closed_logs.insert(lid.to_string(), cause);
                }
                _ => {}
            }
            return;
        }
        // Parse by key prefix
        if let Some(rest) = key.strip_prefix("grant:") {
            self.closed_grants.insert(rest.to_string(), cause);
        } else if let Some(rest) = key.strip_prefix("contract:") {
            self.closed_contracts.insert(rest.to_string(), cause);
        } else if let Some(rest) = key.strip_prefix("credential:") {
            self.closed_credentials.insert(rest.to_string(), cause);
        } else if let Some(rest) = key.strip_prefix("origin:") {
            self.closed_origins.insert(rest.to_string(), cause);
        } else if let Some(rest) = key.strip_prefix("log:") {
            self.closed_logs.insert(rest.to_string(), cause);
        } else if let Some(rest) = key.strip_prefix("seal:") {
            if let Some((tx, vo)) = parse_outpoint_str(rest) {
                self.closed_seals.insert((tx, vo), cause);
            }
        } else if let Some(rest) = key.strip_prefix("row:") {
            if let Some((gid, ord)) = parse_outpoint_str(rest) {
                self.closed_rows.insert((gid, ord), cause);
            }
        } else if let Some(rest) = key.strip_prefix("guardian_slot:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() == 4 {
                if let (Ok(slot), Ok(vout)) = (parts[1].parse::<u64>(), parts[3].parse::<u64>()) {
                    self.closed_guardian_slots.insert(
                        (parts[0].to_string(), slot, parts[2].to_string(), vout),
                        cause,
                    );
                }
            }
        } else if let Some((id_part, num_part)) = parse_outpoint_str(key) {
            if cause == "GRANT_ROW_STOPPED" {
                self.closed_rows.insert((id_part, num_part), cause);
            } else {
                self.closed_seals.insert((id_part, num_part), cause);
            }
        } else if key.len() == 64 {
            self.closed_grants.insert(key.to_string(), cause);
        }
    }

    pub fn check_partition(&self, expected_net: &str, expected_gen: &str) -> Result<(), String> {
        if self.network != expected_net || self.genesis != expected_gen {
            return Err("CHAIN_MISMATCH".to_string());
        }
        Ok(())
    }

    /// Continuity precedence (SPEC-06 §6 item 4):
    /// (1) witness readable, (2) local store readable, (3) matching journal_id -> JOURNAL_LOST;
    /// (4) active write_token held -> JOURNAL_FENCED;
    /// (5) store.pos == witness.pos and equal commitment (Intact), or
    ///     store.pos == witness.pos + 1 with matching prev_commitment (Pending), else JOURNAL_LOST.
    pub fn check_continuity(&self) -> Result<ContinuityStatus, String> {
        let w = self.witness.borrow();
        if !w.readable {
            return Err("JOURNAL_LOST".to_string());
        }
        if !self.local_readable {
            return Err("JOURNAL_LOST".to_string());
        }
        if w.journal_id != self.journal_id {
            return Err("JOURNAL_LOST".to_string());
        }
        if self.write_token != w.active_write_token {
            return Err("JOURNAL_FENCED".to_string());
        }
        if self.pos == w.pos && self.commitment == w.commitment {
            return Ok(ContinuityStatus::Intact);
        }
        if self.pos == w.pos + 1 {
            if let Some(ref pc) = self.prev_commitment {
                if pc == &w.commitment {
                    return Ok(ContinuityStatus::Pending);
                }
            }
        }
        Err("JOURNAL_LOST".to_string())
    }

    pub fn append(&mut self, kind: &str, body: Value) -> Result<Value, String> {
        let status = self.check_continuity()?;
        if status == ContinuityStatus::Pending {
            return Err("JOURNAL_LOST".to_string());
        }
        if let Some(ref race) = self.write_race {
            match race.as_str() {
                "fence" => return Err("JOURNAL_FENCED".to_string()),
                "drift" => return Err("JOURNAL_LOST".to_string()),
                "value_err" => return Err("WIRE_SIZE".to_string()),
                _ => return Err("JOURNAL_FENCED".to_string()),
            }
        }

        let next_pos = self.pos + 1;
        let prev_c = self.commitment.clone();
        let entry = json!({
            "type": "seallink-journal-entry/1",
            "journal_id": self.journal_id,
            "pos": next_pos,
            "prev_commitment": prev_c,
            "kind": kind,
            "body": body,
        });

        // Full SPEC-01 §7 wire validation (<= 65536 bytes) BEFORE mutating state!
        let jcs_str = jcs_encode(&entry).map_err(|e| e.to_string())?;
        let mods = default_core_modules();
        verify_wire_bytes(
            jcs_str.as_bytes(),
            Some("seallink-journal-entry/1"),
            &mods,
            &[],
        )?;

        let new_c = journal_next_commit(&prev_c, &entry).map_err(|e| e.to_string())?;

        // Advance external CAS witness atomically
        self.witness
            .borrow_mut()
            .advance(&self.journal_id, self.write_token, self.pos, &prev_c, &new_c)?;

        // Mutate local state
        self.prev_commitment = Some(prev_c);
        self.pos = next_pos;
        self.commitment = new_c;
        self.entries.push(entry.clone());
        self.apply_entry(&entry)?;
        if kind == "closure" {
            self.closure_write_count += 1;
        }
        Ok(entry)
    }

    pub fn record_closure(
        &mut self,
        subject: Value,
        cause: &str,
        observed_at: u64,
        observed_height: Option<u64>,
        spend_txid: Option<&str>,
    ) -> Result<Value, String> {
        // Idempotency & monotonic tightening (SL-GRNT-014 / D10-L1):
        // Never append a duplicate or weaker closure entry!
        match subject.get("subject_kind").and_then(|v| v.as_str()) {
            Some("role") => {
                let name = subject.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let reg_txid = subject
                    .get("registration")
                    .and_then(|r| r.get("txid"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let reg_vout = subject
                    .get("registration")
                    .and_then(|r| r.get("vout"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let role = subject.get("role").and_then(|v| v.as_str()).unwrap_or("");
                let psha = subject
                    .get("policy_sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let new_hc = subject.get("cutoff_height").and_then(|v| v.as_u64());
                let new_rbh = subject
                    .get("retired_before_height")
                    .and_then(|v| v.as_u64());
                for rc in &self.closed_roles {
                    if rc.cause == cause
                        && rc.name == name
                        && rc.reg_txid == reg_txid
                        && rc.reg_vout == reg_vout
                        && rc.role == role
                        && rc.policy_sha256 == psha
                    {
                        if cause == "CRED_ISSUER_CLOSED" {
                            // Tighter means EARLIER cutoff_height (smaller number).
                            let already_covered = match (rc.cutoff_height, new_hc) {
                                (None, _) => true,
                                (Some(eh), Some(nh)) => eh <= nh,
                                (Some(_), None) => false,
                            };
                            if already_covered {
                                return Ok(Value::Null);
                            }
                        } else if cause == "NAME_ROLE_CHANGED" {
                            // Tighter means LATER retired_before_height (larger number).
                            let already_covered = match (rc.retired_before_height, new_rbh) {
                                (None, _) => true,
                                (Some(er), Some(nr)) => er >= nr,
                                (Some(_), None) => false,
                            };
                            if already_covered {
                                return Ok(Value::Null);
                            }
                        } else {
                            return Ok(Value::Null);
                        }
                    }
                }
            }
            Some("grant") => {
                if let Some(sid) = subject.get("subject_id").and_then(|v| v.as_str()) {
                    if self.closed_grants.get(sid).map(|c| c.as_str()) == Some(cause) {
                        return Ok(Value::Null);
                    }
                }
            }
            Some("contract") => {
                if let Some(sid) = subject.get("subject_id").and_then(|v| v.as_str()) {
                    if self.closed_contracts.get(sid).map(|c| c.as_str()) == Some(cause) {
                        return Ok(Value::Null);
                    }
                }
            }
            Some("credential") => {
                if let Some(sid) = subject.get("subject_id").and_then(|v| v.as_str()) {
                    if self.closed_credentials.get(sid).map(|c| c.as_str()) == Some(cause) {
                        return Ok(Value::Null);
                    }
                }
            }
            Some("seal") => {
                if let Some(op) = subject.get("outpoint") {
                    let tx = op.get("txid").and_then(|v| v.as_str()).unwrap_or("");
                    let vo = op.get("vout").and_then(|v| v.as_u64()).unwrap_or(0);
                    if self.closed_seals.get(&(tx.to_string(), vo)).map(|c| c.as_str()) == Some(cause) {
                        return Ok(Value::Null);
                    }
                }
            }
            Some("row") => {
                let gid = subject.get("grant_id").and_then(|v| v.as_str()).unwrap_or("");
                let ord = subject.get("ordinal").and_then(|v| v.as_u64()).unwrap_or(0);
                if self.closed_rows.get(&(gid.to_string(), ord)).map(|c| c.as_str()) == Some(cause) {
                    return Ok(Value::Null);
                }
            }
            _ => {}
        }

        let mut body = serde_json::Map::new();
        body.insert("subject".into(), subject);
        body.insert("cause".into(), Value::String(cause.to_string()));
        body.insert("observed_at".into(), json!(observed_at));
        if let Some(h) = observed_height {
            body.insert("observed_height".into(), json!(h));
        }
        if let Some(tx) = spend_txid {
            body.insert("spend_txid".into(), Value::String(tx.to_string()));
        }
        self.append("closure", Value::Object(body))
    }

    pub fn persist_receipt(&mut self, receipt_env: &Value) -> Result<String, String> {
        let ca = content_addr(receipt_env).map_err(|e| e.to_string())?;
        self.receipt_store.insert(ca.clone(), receipt_env.clone());
        Ok(ca)
    }

    pub fn get_verified_receipt(&self, receipt_sha256: &str) -> Option<&Value> {
        let rec = self.receipt_store.get(receipt_sha256)?;
        let ca = content_addr(rec).ok()?;
        if ca == receipt_sha256 {
            Some(rec)
        } else {
            None
        }
    }

    /// Witness-verified restart reconstruction (SPEC-06 §6 item 6).
    pub fn replay_persisted_entries(
        journal_id: &str,
        network: &str,
        genesis: &str,
        entries: &[Value],
        receipt_store: &HashMap<String, Value>,
        witness_pos: Option<u64>,
        witness_commitment: Option<&str>,
        require_witness: bool,
        write_token_active: bool,
    ) -> Result<Self, String> {
        let mut j = Self::new(journal_id, network, genesis);
        j.receipt_store = receipt_store.clone();
        if !write_token_active {
            j.witness.borrow_mut().active_write_token = j.write_token + 1;
        }
        if require_witness && (witness_pos.is_none() || witness_commitment.is_none()) {
            return Err("JOURNAL_LOST".to_string());
        }

        let mods = default_core_modules();
        let mut cur_pos: u64 = 0;
        let mut cur_commit = journal_c0(journal_id).map_err(|_| "JOURNAL_LOST".to_string())?;
        let mut prev_commit: Option<String> = None;

        for entry in entries {
            // Wire validate every replayed entry BEFORE mutating state
            let jcs_str = jcs_encode(entry).map_err(|_| "JOURNAL_LOST".to_string())?;
            if verify_wire_bytes(
                jcs_str.as_bytes(),
                Some("seallink-journal-entry/1"),
                &mods,
                &[],
            )
            .is_err()
            {
                return Err("JOURNAL_LOST".to_string());
            }
            let e_jid = entry
                .get("journal_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let e_pos = entry.get("pos").and_then(|v| v.as_u64()).unwrap_or(0);
            let e_prev = entry
                .get("prev_commitment")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if e_jid != journal_id || e_pos != cur_pos + 1 || e_prev != cur_commit {
                return Err("JOURNAL_LOST".to_string());
            }
            let next_c = journal_next_commit(&cur_commit, entry)
                .map_err(|_| "JOURNAL_LOST".to_string())?;
            prev_commit = Some(cur_commit);
            cur_commit = next_c;
            cur_pos += 1;
            j.entries.push(entry.clone());
            j.apply_entry(entry)?;
        }

        j.pos = cur_pos;
        j.commitment = cur_commit.clone();
        j.prev_commitment = prev_commit;

        if let (Some(wp), Some(wc)) = (witness_pos, witness_commitment) {
            j.witness.borrow_mut().pos = wp;
            j.witness.borrow_mut().commitment = wc.to_string();
        } else {
            j.witness.borrow_mut().pos = cur_pos;
            j.witness.borrow_mut().commitment = cur_commit;
        }

        // Verify continuity against witness!
        j.check_continuity()?;
        Ok(j)
    }

    fn apply_closure_subject(&mut self, subj: &Value, cause: &str) {
        let Some(sk) = subj.get("subject_kind").and_then(|v| v.as_str()) else {
            return;
        };
        match sk {
            "grant" => {
                if let Some(sid) = subj.get("subject_id").and_then(|v| v.as_str()) {
                    self.closed_grants
                        .insert(sid.to_string(), cause.to_string());
                }
            }
            "contract" => {
                if let Some(sid) = subj.get("subject_id").and_then(|v| v.as_str()) {
                    self.closed_contracts
                        .insert(sid.to_string(), cause.to_string());
                }
            }
            "credential" => {
                if let Some(sid) = subj.get("subject_id").and_then(|v| v.as_str()) {
                    self.closed_credentials
                        .insert(sid.to_string(), cause.to_string());
                }
            }
            "origin" => {
                if let Some(sid) = subj.get("subject_id").and_then(|v| v.as_str()) {
                    self.closed_origins
                        .insert(sid.to_string(), cause.to_string());
                }
            }
            "seal" => {
                if let (Some(txid), Some(vout)) = (
                    subj.get("outpoint")
                        .and_then(|o| o.get("txid"))
                        .and_then(|v| v.as_str()),
                    subj.get("outpoint")
                        .and_then(|o| o.get("vout"))
                        .and_then(|v| v.as_u64()),
                ) {
                    self.closed_seals
                        .insert((txid.to_string(), vout), cause.to_string());
                }
            }
            "row" => {
                if let (Some(gid), Some(ord)) = (
                    subj.get("grant_id").and_then(|v| v.as_str()),
                    subj.get("ordinal").and_then(|v| v.as_u64()),
                ) {
                    self.closed_rows
                        .insert((gid.to_string(), ord), cause.to_string());
                }
            }
            "role" => {
                if let (Some(name), Some(reg_tx), Some(reg_vo), Some(role), Some(psha)) = (
                    subj.get("name").and_then(|v| v.as_str()),
                    subj.get("registration")
                        .and_then(|r| r.get("txid"))
                        .and_then(|v| v.as_str()),
                    subj.get("registration")
                        .and_then(|r| r.get("vout"))
                        .and_then(|v| v.as_u64()),
                    subj.get("role").and_then(|v| v.as_str()),
                    subj.get("policy_sha256").and_then(|v| v.as_str()),
                ) {
                    let cutoff = subj.get("cutoff_height").and_then(|v| v.as_u64());
                    let retired = subj.get("retired_before_height").and_then(|v| v.as_u64());
                    self.closed_roles.push(RoleClosure {
                        name: name.to_string(),
                        reg_txid: reg_tx.to_string(),
                        reg_vout: reg_vo,
                        role: role.to_string(),
                        policy_sha256: psha.to_string(),
                        cause: cause.to_string(),
                        cutoff_height: cutoff,
                        retired_before_height: retired,
                    });
                }
            }
            "guardian_slot" => {
                if let (Some(oid), Some(slot), Some(tx), Some(vo)) = (
                    subj.get("origin_id").and_then(|v| v.as_str()),
                    subj.get("slot").and_then(|v| v.as_u64()),
                    subj.get("outpoint")
                        .and_then(|o| o.get("txid"))
                        .and_then(|v| v.as_str()),
                    subj.get("outpoint")
                        .and_then(|o| o.get("vout"))
                        .and_then(|v| v.as_u64()),
                ) {
                    self.closed_guardian_slots.insert(
                        (oid.to_string(), slot, tx.to_string(), vo),
                        cause.to_string(),
                    );
                }
            }
            "log" => {
                if let Some(lid) = subj.get("log_id").and_then(|v| v.as_str()) {
                    self.closed_logs.insert(lid.to_string(), cause.to_string());
                }
            }
            _ => {}
        }
    }

    fn apply_entry(&mut self, entry: &Value) -> Result<(), String> {
        let kind = entry.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let body = &entry["body"];
        match kind {
            "closure" => {
                let cause = body
                    .get("cause")
                    .and_then(|v| v.as_str())
                    .unwrap_or("SEAL_SPENT");
                self.apply_closure_subject(&body["subject"], cause);
            }
            "nonce" => {
                let scope = body["scope"].as_str().unwrap_or("invocation").to_string();
                let nonce = body["nonce"].as_str().unwrap_or("").to_string();
                let inv_id = body["invocation_id"].as_str().unwrap_or("").to_string();
                self.used_nonces.insert((scope.clone(), nonce.clone()), inv_id);
                if scope == "auth" {
                    if let Some(rec) = self.auth_nonces.get_mut(&nonce) {
                        rec.used = true;
                    }
                }
            }
            "reservation" => {
                let inv_id = body["invocation_id"].as_str().unwrap_or("").to_string();
                let nonce = body["nonce"].as_str().unwrap_or("").to_string();
                let rec_at = body["recorded_at"].as_u64().unwrap_or(0);
                self.used_nonces
                    .insert(("invocation".to_string(), nonce), inv_id.clone());
                if let Some(lines) = body.get("reservations").and_then(|v| v.as_array()) {
                    for line in lines {
                        let scope = quota_line_scope(line);
                        let qk = quota_line_key(line);
                        let bid = line["bucket_id"].as_str().unwrap_or("").to_string();
                        let amt: u128 = line["amount"]
                            .as_str()
                            .and_then(|s| s.parse::<u128>().ok())
                            .unwrap_or(0);
                        let cur = self
                            .quotas_used
                            .entry((scope, qk.clone(), bid))
                            .or_insert(0);
                        *cur = cur.saturating_add(amt);
                        if line["window"]
                            .as_str()
                            .map(|w| w.starts_with("seconds:"))
                            .unwrap_or(false)
                        {
                            let wm = self.quota_watermarks.entry(qk).or_insert(0);
                            if rec_at > *wm {
                                *wm = rec_at;
                            }
                        }
                    }
                }
                self.pending_reservations.insert(inv_id, body.clone());
            }
            "settlement" => {
                let inv_id = body["invocation_id"].as_str().unwrap_or("").to_string();
                let outcome = body["outcome"].as_str().unwrap_or("").to_string();
                let rsha = body["receipt_sha256"].as_str().unwrap_or("").to_string();
                // Refund released amounts from reserved balances
                if let Some(lines) = body.get("settlements").and_then(|v| v.as_array()) {
                    for line in lines {
                        let scope = quota_line_scope(line);
                        let qk = quota_line_key(line);
                        let bid = line["bucket_id"].as_str().unwrap_or("").to_string();
                        let released: u128 = line["released"]
                            .as_str()
                            .and_then(|s| s.parse::<u128>().ok())
                            .unwrap_or(0);
                        if released > 0 {
                            if let Some(cur) = self.quotas_used.get_mut(&(scope, qk, bid)) {
                                *cur = cur.saturating_sub(released);
                            }
                        }
                    }
                }
                if body
                    .get("single_use_consumed")
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    if let Some(cgid) = body.get("closes_grant_id").and_then(|v| v.as_str()) {
                        self.single_use_consumed
                            .insert(cgid.to_string(), inv_id.clone());
                        self.closed_grants
                            .insert(cgid.to_string(), "SINGLE_USE_CONSUMED".to_string());
                    }
                }
                if outcome != "uncertain" {
                    self.pending_reservations.remove(&inv_id);
                }
                self.settled_invocations.insert(inv_id, (outcome, rsha));
            }
            "manifest-head" => {
                let name = body["name"].as_str().unwrap_or("").to_string();
                let reg_tx = body["registration"]["txid"].as_str().unwrap_or("").to_string();
                let reg_vo = body["registration"]["vout"].as_u64().unwrap_or(0);
                let seq = body["seq"].as_u64().unwrap_or(0);
                let msha = body["manifest_sha256"].as_str().unwrap_or("").to_string();
                let atx = body["anchoring_txid"].as_str().unwrap_or("").to_string();
                let mut sets = HashMap::new();
                if let Some(so) = body.get("sets").and_then(|v| v.as_object()) {
                    for (sn, sv) in so {
                        if let (Some(ss), Some(sh)) = (
                            sv.get("seq").and_then(|v| v.as_u64()),
                            sv.get("sha256").and_then(|v| v.as_str()),
                        ) {
                            sets.insert(sn.clone(), (ss, sh.to_string()));
                        }
                    }
                }
                let mut rem = HashMap::new();
                if let Some(ro) = body.get("removed_sets").and_then(|v| v.as_object()) {
                    for (sn, sv) in ro {
                        if let Some(ss) = sv.as_u64() {
                            rem.insert(sn.clone(), ss);
                        }
                    }
                }
                self.manifest_heads.insert(
                    (name.clone(), reg_tx.clone(), reg_vo),
                    ManifestHeadState {
                        name,
                        reg_txid: reg_tx,
                        reg_vout: reg_vo,
                        seq,
                        manifest_sha256: msha,
                        anchoring_txid: atx,
                        anchoring_txid_active: None,
                        sets,
                        removed_sets: rem,
                    },
                );
            }
            "session-state" => {
                let sid = body["session_id"].as_str().unwrap_or("").to_string();
                let op = body["op"].as_str().unwrap_or("");
                if let Some(nonce) = body.get("nonce").and_then(|v| v.as_str()) {
                    self.used_nonces
                        .insert(("session-open".to_string(), nonce.to_string()), sid.clone());
                }
                match op {
                    "open" => {
                        let tsha = body["token_sha256"].as_str().unwrap_or("").to_string();
                        let st = SessionState {
                            session_id: sid.clone(),
                            grant_id: body["grant_id"].as_str().unwrap_or("").to_string(),
                            slot_binding: body["slot_binding"].as_str().unwrap_or("").to_string(),
                            token_sha256: tsha.clone(),
                            expires_at: body["expires_at"].as_u64().unwrap_or(0),
                            closed: false,
                            quotas: body
                                .get("quotas")
                                .and_then(|v| v.as_array())
                                .cloned()
                                .unwrap_or_default(),
                            proof_path: body.get("proof_path").and_then(|v| v.as_array()).cloned(),
                            root_recent_height: body
                                .get("root_recent_height")
                                .and_then(|v| v.as_u64()),
                        };
                        self.token_to_session.insert(tsha, sid.clone());
                        self.sessions.insert(sid, st);
                    }
                    "extend" => {
                        if let Some(st) = self.sessions.get_mut(&sid) {
                            st.expires_at = body["expires_at"].as_u64().unwrap_or(st.expires_at);
                            if let Some(q) = body.get("quotas").and_then(|v| v.as_array()) {
                                st.quotas = q.clone();
                            }
                        }
                    }
                    "close" => {
                        if let Some(st) = self.sessions.get_mut(&sid) {
                            st.closed = true;
                        }
                    }
                    _ => {}
                }
            }
            "session-use" => {
                let rec_at = body["recorded_at"].as_u64().unwrap_or(0);
                if let Some(debits) = body.get("debits").and_then(|v| v.as_array()) {
                    for line in debits {
                        let scope = quota_line_scope(line);
                        let qk = quota_line_key(line);
                        let bid = line["bucket_id"].as_str().unwrap_or("").to_string();
                        let amt: u128 = line["amount"]
                            .as_str()
                            .and_then(|s| s.parse::<u128>().ok())
                            .unwrap_or(0);
                        let cur = self
                            .quotas_used
                            .entry((scope, qk.clone(), bid))
                            .or_insert(0);
                        *cur = cur.saturating_add(amt);
                        if line["window"]
                            .as_str()
                            .map(|w| w.starts_with("seconds:"))
                            .unwrap_or(false)
                        {
                            let wm = self.quota_watermarks.entry(qk).or_insert(0);
                            if rec_at > *wm {
                                *wm = rec_at;
                            }
                        }
                    }
                }
            }
            "migration-applied" => {
                if let Some(mid) = body.get("migration_id").and_then(|v| v.as_str()) {
                    self.applied_migrations.insert(mid.to_string());
                }
            }
            "log-head" => {
                let lid = body["log_id"].as_str().unwrap_or("").to_string();
                self.log_heads.insert(
                    lid.clone(),
                    LogHeadState {
                        log_id: lid,
                        role: body["role"].as_str().unwrap_or("").to_string(),
                        max_seq: body["max_seq"].as_u64().unwrap_or(0),
                        checkpoint_id: body["checkpoint_id"].as_str().unwrap_or("").to_string(),
                        checkpoint_object_id: body["checkpoint_object_id"]
                            .as_str()
                            .unwrap_or("")
                            .to_string(),
                        checkpoint_state_id: body["checkpoint_state_id"]
                            .as_str()
                            .unwrap_or("")
                            .to_string(),
                        checkpoint_txid: body["checkpoint_txid"].as_str().unwrap_or("").to_string(),
                        block_hash: body["block_hash"].as_str().unwrap_or("").to_string(),
                        confirmed_height: body["confirmed_height"].as_u64().unwrap_or(0),
                        denials_root: body["denials_root"].as_str().unwrap_or("").to_string(),
                        checkpoints_root: body["checkpoints_root"]
                            .as_str()
                            .unwrap_or("")
                            .to_string(),
                        terminal: body["terminal"].as_bool().unwrap_or(false),
                        predecessor_log_id: body
                            .get("predecessor_log_id")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        next_log_outpoint: body.get("next_log_outpoint").cloned(),
                        next_log_policy: body.get("next_log_policy").cloned(),
                        handover_next_outpoint: body.get("handover_next_outpoint").cloned(),
                        handover_next_policy: body.get("handover_next_policy").cloned(),
                    },
                );
            }
            _ => {}
        }
        Ok(())
    }

    /// Check role closures for `(name, reg_txid, reg_vout, role, policy_sha256)`.
    /// Precedence (SPEC-06 §4 Step 6c): `CRED_ISSUER_CLOSED` before `NAME_ROLE_CHANGED`!
    pub fn check_role_closure(
        &self,
        name: &str,
        reg_txid: &str,
        reg_vout: u64,
        role: &str,
        policy_sha256: &str,
        eval_height: Option<u64>,
        recent_block_height: Option<u64>,
    ) -> Result<(), String> {
        // First pass: CRED_ISSUER_CLOSED (0x0b break)
        for rc in &self.closed_roles {
            if rc.cause == "CRED_ISSUER_CLOSED"
                && rc.name == name
                && rc.reg_txid == reg_txid
                && rc.reg_vout == reg_vout
                && rc.role == role
                && rc.policy_sha256 == policy_sha256
            {
                if let (Some(eh), Some(hc)) = (eval_height, rc.cutoff_height) {
                    if eh >= hc {
                        return Err("CRED_ISSUER_CLOSED".to_string());
                    }
                } else {
                    return Err("CRED_ISSUER_CLOSED".to_string());
                }
            }
        }
        // Second pass: NAME_ROLE_CHANGED
        for rc in &self.closed_roles {
            if rc.cause == "NAME_ROLE_CHANGED"
                && rc.name == name
                && rc.reg_txid == reg_txid
                && rc.reg_vout == reg_vout
                && rc.role == role
                && rc.policy_sha256 == policy_sha256
            {
                if let (Some(rbh), Some(ret_h)) = (recent_block_height, rc.retired_before_height) {
                    if rbh < ret_h {
                        return Err("NAME_ROLE_CHANGED".to_string());
                    }
                } else {
                    return Err("NAME_ROLE_CHANGED".to_string());
                }
            }
        }
        Ok(())
    }

    pub fn check_credential_closure(&self, cred_id: &str) -> Option<&str> {
        self.closed_credentials.get(cred_id).map(|s| s.as_str())
    }

    pub fn check_contract_closure(&self, contract_id: &str) -> Option<&str> {
        self.closed_contracts.get(contract_id).map(|s| s.as_str())
    }

    pub fn check_grant_closure(&self, grant_id: &str) -> Option<&str> {
        self.closed_grants.get(grant_id).map(|s| s.as_str())
    }

    pub fn is_log_closed(&self, log_id: &str) -> bool {
        self.closed_logs.contains_key(log_id)
    }

    pub fn is_seal_closed(&self, txid: &str, vout: u64) -> bool {
        self.closed_seals.contains_key(&(txid.to_string(), vout))
    }

    pub fn is_guardian_slot_closed(&self, origin_id: &str, slot: u64, txid: &str, vout: u64) -> bool {
        self.closed_guardian_slots
            .contains_key(&(origin_id.to_string(), slot, txid.to_string(), vout))
            || self.closed_seals.contains_key(&(txid.to_string(), vout))
    }
}

pub fn parse_outpoint_str(s: &str) -> Option<(String, u64)> {
    let (tx, vo) = s.rsplit_once(':')?;
    let v = vo.parse::<u64>().ok()?;
    Some((tx.to_string(), v))
}

pub fn quota_key(kind: &str, resource: &str, unit: &str, window: &str) -> String {
    format!("{}|{}|{}|{}", kind, resource, unit, window)
}

pub fn quota_line_key(line: &Value) -> String {
    let kind = line
        .get("quota_kind")
        .or_else(|| line.get("kind"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let res = line.get("resource").and_then(|v| v.as_str()).unwrap_or("");
    let unit = line.get("unit").and_then(|v| v.as_str()).unwrap_or("");
    let win = line.get("window").and_then(|v| v.as_str()).unwrap_or("");
    quota_key(kind, res, unit, win)
}

pub fn quota_line_scope(line: &Value) -> String {
    let acct = line.get("account").and_then(|v| v.as_str()).unwrap_or("own");
    let gid = line.get("grant_id").and_then(|v| v.as_str()).unwrap_or("");
    match acct {
        "row" => {
            let ord = line.get("row_ordinal").and_then(|v| v.as_u64()).unwrap_or(0);
            format!("row:{}:{}", gid, ord)
        }
        "session" => format!("session:{}", gid),
        _ => format!("own:{}", gid),
    }
}

pub fn compute_bucket_id(window: &str, anchor_height: u64, tip_height: u64, now: u64) -> Result<String, String> {
    if window == "term" {
        return Ok("term".to_string());
    }
    if let Some(n_str) = window.strip_prefix("blocks:") {
        let n: u64 = n_str.parse().map_err(|_| "WIRE_MEMBER".to_string())?;
        if n == 0 {
            return Err("WIRE_MEMBER".to_string());
        }
        let delta = tip_height.saturating_sub(anchor_height);
        let bucket_start = anchor_height + (delta / n) * n;
        return Ok(format!("blk:{}", bucket_start));
    }
    if let Some(s_str) = window.strip_prefix("seconds:") {
        let s: u64 = s_str.parse().map_err(|_| "WIRE_MEMBER".to_string())?;
        if s == 0 {
            return Err("WIRE_MEMBER".to_string());
        }
        let bucket_start = (now / s) * s;
        return Ok(format!("sec:{}", bucket_start));
    }
    Err("WIRE_MEMBER".to_string())
}
