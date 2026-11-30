//! `vectors/trace-04-agent-guardian-intake.json` — `PROFILE-agent-v1` `agent/guardian-message`
//! intake for a ward agent: `strict_drop` of an unauthenticated sender (`WIRE_SIGNATURE`), an
//! inactive guardian slot (`GUARDIAN_INACTIVE`), a downgraded `routine_read` event class
//! (`GUARDIAN_QUORUM_UNMET`), and a 2-of-2 `effect_grant` admitted into an Authority Frame.
//!
//! The origin bundle is assembled from the trace's fixtures (`origin`, `name_binding`,
//! `guardian_records`, `guardian_assents`, `initial_guardian_disclosures` as
//! `{slot: {salt_hex}}`, RUNNERS.md §3.1) plus the document's `origin_anchor_txid` /
//! `name_binding_txid`. Each invocation's bundle is `{grants: [grant_ref], origin_bundle}`;
//! the raw message bytes are the trace's `raw_message_utf8` (UTF-8).
//!
//! Sections and checks:
//! * `fixtures` — every fixture field ([`util::check_fixtures`]);
//! * `origin` — the `0x09` (`content_addr(origin)`) and `0x0c` (`id(name_binding)`) anchors, the
//!   `0x12` activation of each initially active slot; each initial guardian disclosure
//!   (`commitment_hex = clause_commit(salt, name_pin)` = the origin slot commitment, `name_pin`
//!   = the slot record's guardian); `pinned_ward_origin_id = id(origin)`; both ward grants'
//!   `guardian_context` names the origin and the bound ward name;
//! * `step1`..`step4` — chain patch, `profile_args_schema`, `SHA256(raw_message_utf8) =
//!   arguments.message_sha256`, verdict (`sl_exec::admit_and_reserve`),
//!   zero writes for refused / dropped messages; step 4: exact reservation entry, receipt members,
//!   `commit_result` and the exact settlement entry; `derived_event_class`, `verified_slots` and
//!   `verified_guardians` from `sl_origin::verify_guardian_approvals`; the `AgentGuardianMessageResult`
//!   (`delivered`, `message_sha256`, `recorded_at`, verified sets) and its `frame_sha256` =
//!   `SHA256(JCS(AuthorityFrame))` of the canonical frame (schema-valid);
//! * `final` — journal head / continuity and a witness-verified restart.

use crate::config::VerifierConfig;
use crate::direct::DirectResult;
use crate::outcome::Verdict;
use crate::runners::exec::{admission_outcome, exec_options};
use crate::runners::multistep::replay_restart;
use crate::runners::origin::origin_config;
use crate::traces::util::{self, ca_hex, check_anchor, check_fixtures, check_head, check_journal_write, check_outcome, check_schema, find_anchor, obj, oid_hex, refusal, ChainState};
use sl_chain::FencedJournal;
use sl_core::{Map, Value};
use sl_exec::{admit_and_reserve, commit_result, Admission, CommitOptions, ExecOptions, ExecutorConfig, InvocationRequest};
use sl_origin::{ApprovalOptions, OriginOptions};

struct Trace<'a> {
    doc: &'a Value,
    res: DirectResult,
    cfg: VerifierConfig,
    opts: ExecOptions,
    exec: ExecutorConfig,
    chain: ChainState,
    journal: FencedJournal,
}

impl<'a> Trace<'a> {
    fn origin_bundle(&self) -> Value {
        let doc = self.doc;
        let origin = obj(doc.get("origin").unwrap_or(&Value::Null)).clone();
        let binding = obj(doc.get("name_binding").unwrap_or(&Value::Null)).clone();
        let mut m = Map::new();
        for k in ["origin_anchor_txid", "name_binding_txid"] {
            if let Some(t) = doc.get(k) {
                m.insert(k, t.clone());
            }
        }
        m.insert("origin", origin);
        m.insert("name_binding", binding);
        m.insert("guardian_records", Value::Array(doc.arr_of("guardian_records").iter().map(|f| obj(f).clone()).collect()));
        m.insert("guardian_assents", Value::Array(doc.arr_of("guardian_assents").iter().map(|f| obj(f).clone()).collect()));
        let mut disc = Map::new();
        if let Some(d) = doc.get("initial_guardian_disclosures").and_then(Value::as_object) {
            for (slot, v) in d.iter() {
                let mut e = Map::new();
                e.insert("salt_hex", v.get("salt_hex").cloned().unwrap_or(Value::Null));
                disc.insert(slot.clone(), Value::Object(e));
            }
        }
        m.insert("initial_guardian_disclosures", Value::Object(disc));
        Value::Object(m)
    }

    fn origin(&mut self) {
        let s = "origin";
        let doc = self.doc;
        let origin = obj(doc.get("origin").unwrap_or(&Value::Null)).clone();
        let binding = obj(doc.get("name_binding").unwrap_or(&Value::Null)).clone();
        let oid = oid_hex(&origin);
        for (key, action, com) in [("origin_anchor_txid", 0x09u8, sl_core::content_addr(&origin)), ("name_binding_txid", 0x0c, sl_core::object_id(&binding))] {
            let txid = doc.str_of(key).unwrap_or_default().to_string();
            check_anchor(&mut self.res, s, key, &self.chain, &txid, None, (action, &com));
        }
        self.res.eq(s, "name_binding:origin_id", binding.str_of("origin_id").map(String::from), Some(oid.clone()));
        let gp = sl_core::payload_of(&origin).get("guardian_policy").cloned().unwrap_or(Value::Null);
        let disclosures = doc.get("initial_guardian_disclosures").and_then(Value::as_object).cloned().unwrap_or_default();
        for (slot, d) in disclosures.iter() {
            let id = format!("disclosure[{slot}]");
            let salt = d.str_of("salt_hex").and_then(sl_core::hex32);
            let pin = d.get("name_pin").cloned().unwrap_or(Value::Null);
            let com = salt.map(|s| util::hex(&sl_core::clause_commit(&s, &pin)));
            self.res.eq(s, format!("{id}:commitment_hex"), com.clone(), d.str_of("commitment_hex").map(String::from));
            let slot_n: u64 = slot.parse().unwrap_or(0);
            let origin_com = gp.arr_of("slots").iter().find(|x| x.u64_of("slot") == Some(slot_n)).and_then(|x| x.str_of("initial_guardian_commitment")).map(String::from);
            self.res.eq(s, format!("{id}:origin_slot_commitment"), com, origin_com);
            let rec = doc.arr_of("guardian_records").iter().map(obj).find(|r| sl_core::payload_of(r).u64_of("slot") == Some(slot_n));
            self.res.eq(s, format!("{id}:record_guardian"), rec.and_then(|r| sl_core::payload_of(r).get("guardian")).map(Value::to_jcs_string), Some(pin.to_jcs_string()));
        }
        for rec in doc.arr_of("guardian_records").iter().map(obj) {
            let p = sl_core::payload_of(rec);
            let slot = p.u64_of("slot").unwrap_or(0);
            if let Some(t) = find_anchor(&self.chain.view, 0x12, &sl_core::content_addr(rec)) {
                self.res.check(s, format!("slot{slot}:activation(0x12)"), true, format!("initially active via {t}"));
            }
            let vacant = gp.arr_of("slots").iter().find(|x| x.u64_of("slot") == Some(slot)).and_then(|x| x.get("vacant_utxo")).map(Value::to_jcs_string);
            self.res.eq(s, format!("slot{slot}:prev_outpoint=vacant_utxo"), p.get("prev_outpoint").map(Value::to_jcs_string), vacant);
            self.res.eq(s, format!("slot{slot}:origin_id"), p.str_of("origin_id").map(String::from), Some(oid.clone()));
        }
        for a in doc.arr_of("guardian_assents").iter().map(obj) {
            let p = sl_core::payload_of(a);
            let target = doc.arr_of("guardian_records").iter().map(obj).find(|r| oid_hex(r) == p.str_of("target_id").unwrap_or_default());
            self.res.check(s, format!("assent[{}]:targets_record", p.str_of("party_id").unwrap_or_default()), target.is_some(), "guardian assent targets no presented guardian record");
        }
        self.res.eq(s, "executor:pinned_ward_origin_id", self.exec.pinned_ward_origin_id.clone(), Some(oid.clone()));
        for key in ["ward_grant_valid", "ward_grant_downgraded"] {
            let g = obj(doc.get(key).unwrap_or(&Value::Null));
            let gc = sl_core::payload_of(g).get("guardian_context").cloned().unwrap_or(Value::Null);
            self.res.eq(s, format!("{key}:guardian_context.origin_id"), gc.str_of("origin_id").map(String::from), Some(oid.clone()));
            self.res.eq(s, format!("{key}:guardian_context.ward_name"), gc.str_of("ward_name").map(String::from), binding.str_of("name").map(String::from));
        }
    }

    fn step(&mut self, st: &Value) {
        let n = st.u64_of("step").unwrap_or(0);
        let s = format!("step{n}");
        let s = s.as_str();
        let doc = self.doc;
        if let Some(p) = st.get("chain_patch") {
            self.chain.patch(p);
            // Every SLNK frame the patch introduces is a 0x12 activation of a presented record.
            for (txid, tx) in p.get("txs").and_then(Value::as_object).map(|m| m.iter().collect::<Vec<_>>()).unwrap_or_default() {
                let Some((action, com)) = tx.str_of("opreturn_hex").and_then(util::decode_frame_hex) else { continue };
                let rec = doc.arr_of("guardian_records").iter().map(obj).find(|r| sl_core::content_addr(r) == com);
                self.res.check(s, format!("chain_patch:{txid}:frame"), action == 0x12 && rec.is_some(), format!("action 0x{action:02x}, commits a presented guardian record: {}", rec.is_some()));
                if let Some(r) = rec {
                    let prev = sl_core::payload_of(r).get("prev_outpoint").cloned().unwrap_or(Value::Null);
                    let spent_by = prev.str_of("txid").and_then(|t| self.chain.raw.get("txs")?.get(t)?.get("outputs")?.get(&prev.u64_of("vout")?.to_string())?.str_of("spent_by_txid").map(String::from));
                    self.res.eq(s, format!("chain_patch:{txid}:spends_prev_outpoint"), spent_by, Some(txid.clone()));
                }
            }
        }
        let inv = obj(st.get("invocation").unwrap_or(&Value::Null)).clone();
        let args = sl_core::payload_of(&inv).get("arguments").cloned().unwrap_or(Value::Null);
        if let Some(schema) = st.str_of("profile_args_schema") {
            check_schema(&mut self.res, s, "arguments:profile_args_schema", schema, &args);
        }
        let gref = st.str_of("grant_ref").unwrap_or_default();
        let grant = obj(doc.get(gref).unwrap_or(&Value::Null)).clone();
        let pp = sl_core::payload_of(&inv).arr_of("proof_path").first().and_then(|e| e.str_of("grant_id")).map(String::from);
        self.res.eq(s, "proof_path:grant_ref", pp, Some(oid_hex(&grant)));
        let ob = self.origin_bundle();
        let mut b = Map::new();
        b.insert("grants", Value::Array(vec![grant.clone()]));
        b.insert("origin_bundle", ob.clone());
        let bundle = Value::Object(b);
        let (pos0, cl0) = (self.journal.pos(), self.journal.state().closures.len());
        let raw = doc.str_of("raw_message_utf8").map(str::as_bytes);
        self.res.eq(s, "raw_message:sha256", raw.map(|b| util::hex(&sl_core::sha256(b))), args.str_of("message_sha256").map(String::from));
        let req = InvocationRequest { invocation: Some(&inv), bundle: Some(&bundle), raw_message: raw, ..Default::default() };
        let r = admit_and_reserve(&self.chain.view, &self.exec, &self.opts, &mut self.journal, &req);
        let o = match &r {
            Ok(a) => admission_outcome(a),
            Err(e) => refusal(e.clone()),
        };
        check_outcome(&mut self.res, s, "invocation", st, &o);
        if o.verdict != Verdict::Admit {
            // Refused / dropped before the model context: no journal effect at all.
            self.res.eq(s, "zero_journal_writes", self.journal.pos() - pos0, 0);
            self.res.eq(s, "zero_closures", self.journal.state().closures.len() - cl0, 0);
            if st.bool_of("dropped_before_model_context") == Some(true) {
                self.res.eq(s, "dropped_before_model_context", self.journal.reservation(&oid_hex(&inv)).is_none(), true);
            }
        }
        if let Some(jw) = st.get("journal_write") {
            check_journal_write(&mut self.res, s, "journal_write", &self.journal, jw);
        }
        if let Some(want) = st.str_of("derived_event_class") {
            self.res.eq(s, "derived_event_class", sl_origin::derive_event_class(&grant).as_str().to_string(), want.to_string());
        }
        // Verified guardian approvals of the admitted grant.
        let mut verified: Option<(Vec<u64>, Vec<String>)> = None;
        if st.has("verified_slots") || st.has("verified_guardians") {
            let ocfg = origin_config(&self.cfg);
            let r = sl_origin::verify_origin_and_status(&self.chain.view, &ocfg, &ob, &OriginOptions::default(), None).and_then(|stt| {
                let ar = sl_origin::verify_guardian_approvals(&self.chain.view, &ocfg, &stt, &grant, &ApprovalOptions::default(), None)?;
                let names: Vec<String> = ar.satisfied_slots.iter().filter_map(|n| stt.slot(*n).and_then(|x| x.guardian.as_ref()).map(|g| g.name.clone())).collect();
                Ok((ar.satisfied_slots.clone(), names))
            });
            match r {
                Ok(v) => verified = Some(v),
                Err(e) => self.res.fail(s, "guardian_approvals", e.to_string()),
            }
            let want_slots: Vec<u64> = st.arr_of("verified_slots").iter().filter_map(Value::as_u64).collect();
            let want_names: Vec<String> = st.arr_of("verified_guardians").iter().filter_map(|x| x.as_str().map(String::from)).collect();
            self.res.eq(s, "verified_slots", verified.as_ref().map(|v| v.0.clone()), Some(want_slots));
            self.res.eq(s, "verified_guardians", verified.as_ref().map(|v| v.1.clone()), Some(want_names));
        }
        if let (Ok(Admission::Reserved(rsv)), Some(rfx)) = (&r, st.get("receipt")) {
            let receipt = obj(rfx).clone();
            let p = sl_core::payload_of(&receipt).clone();
            let sig = util::verify_receipt_signature(&receipt, &self.exec.key, &self.opts.wire());
            self.res.check(s, "receipt:signature", sig.is_ok(), sig.err().unwrap_or_default());
            self.res.eq(s, "receipt:invocation_id", p.str_of("invocation_id").map(String::from), Some(oid_hex(&inv)));
            self.res.eq(s, "receipt:grant_id", p.str_of("grant_id").map(String::from), Some(oid_hex(&grant)));
            self.res.eq(s, "receipt:executor_name", p.str_of("executor_name").map(String::from), Some(self.exec.name.clone()));
            self.res.eq(s, "receipt:outcome", p.str_of("outcome").map(String::from), Some("executed".to_string()));
            self.res.eq(s, "receipt:recorded_at", p.u64_of("recorded_at"), Some(rsv.recorded_at));
            self.res.eq(s, "receipt:tip_height", p.u64_of("tip_height"), self.chain.view.tip_height);
            self.res.eq(s, "receipt:tip_hash", p.str_of("tip_hash").map(String::from), self.chain.raw.str_of("tip_hash").map(String::from));
            let ro_fx = st.get("result_object").cloned().unwrap_or(Value::Null);
            let ro = obj(&ro_fx).clone();
            self.res.eq(s, "receipt:result_sha256", p.str_of("result_sha256").map(String::from), Some(ca_hex(&ro)));
            // AgentGuardianMessageResult and its canonical AuthorityFrame.
            self.res.eq(s, "result:delivered", ro.bool_of("delivered"), Some(true));
            self.res.eq(s, "result:message_sha256", ro.str_of("message_sha256").map(String::from), args.str_of("message_sha256").map(String::from));
            self.res.eq(s, "result:recorded_at", ro.u64_of("recorded_at"), Some(rsv.recorded_at));
            self.res.eq(s, "result:verified_slots", Some(ro.arr_of("verified_slots").to_vec()), Some(st.arr_of("verified_slots").to_vec()));
            self.res.eq(s, "result:verified_guardians", Some(ro.arr_of("verified_guardians").to_vec()), Some(st.arr_of("verified_guardians").to_vec()));
            let gc = sl_core::payload_of(&grant).get("guardian_context").cloned().unwrap_or(Value::Null);
            let mut f = Map::new();
            f.insert("origin_id", args.get("origin_id").cloned().unwrap_or(Value::Null));
            f.insert("subject_ward_name", args.get("subject_ward_name").cloned().unwrap_or(Value::Null));
            f.insert("revision", gc.get("revision").cloned().unwrap_or(Value::Null));
            f.insert("grant_id", Value::from(oid_hex(&grant).as_str()));
            f.insert("invocation_id", Value::from(oid_hex(&inv).as_str()));
            f.insert("channel", args.get("channel").cloned().unwrap_or(Value::Null));
            f.insert("message_sha256", args.get("message_sha256").cloned().unwrap_or(Value::Null));
            let (vs, vg) = verified.clone().unwrap_or_default();
            f.insert("verified_slots", Value::Array(vs.iter().map(|x| Value::from(*x)).collect()));
            f.insert("verified_guardians", Value::Array(vg.iter().map(|x| Value::from(x.as_str())).collect()));
            f.insert("recorded_at", Value::from(rsv.recorded_at));
            let frame = Value::Object(f);
            check_schema(&mut self.res, s, "authority_frame:schema", "schemas/profile-agent.schema.json#/$defs/AuthorityFrame", &frame);
            self.res.eq(s, "result:frame_sha256", ro.str_of("frame_sha256").map(String::from), Some(util::hex(&sl_core::jcs_sha256(&frame))));
            let c = commit_result(&self.exec, &self.opts, &mut self.journal, &receipt, &CommitOptions::default());
            self.res.check(s, "commit_result", c.is_ok(), c.err().map(|e| e.to_string()).unwrap_or_default());
            if let Some(jw) = st.get("settlement_journal_write") {
                check_journal_write(&mut self.res, s, "settlement_journal_write", &self.journal, jw);
            }
        }
        check_head(&mut self.res, s, "journal", &self.journal);
    }

    fn finish(&mut self) {
        let s = "final";
        let want = self.doc.arr_of("steps").iter().flat_map(|st| [st.get("journal_write"), st.get("settlement_journal_write")]).flatten().count() as u64;
        self.res.eq(s, "journal:entries", self.journal.pos(), want);
        if let Err(o) = replay_restart(&self.journal) {
            self.res.fail(s, "restart", format!("{o} ({})", o.detail));
        } else {
            self.res.pass(s, "restart");
        }
    }
}

/// Execute the trace over the loaded vector document.
pub fn run(doc: &Value) -> DirectResult {
    let mut cfg = VerifierConfig::defaults();
    cfg.trusted_origin_issuer_pins = doc.arr_of("trusted_origin_issuer_pins").to_vec();
    let opts = exec_options(&cfg);
    let exec = ExecutorConfig::from_value(doc.get("executor_config").unwrap_or(&Value::Null));
    let chain = ChainState::new(doc.get("initial_chain_state").unwrap_or(&Value::Null));
    let journal = match FencedJournal::from_value(doc.get("initial_journal_state").unwrap_or(&Value::Null)) {
        Ok(j) => j,
        Err(e) => {
            let mut r = DirectResult::default();
            r.fail("setup", "initial_journal_state", e.to_string());
            return r;
        }
    };
    let mut t = Trace { doc, res: DirectResult::default(), cfg, opts, exec, chain, journal };
    util::check_header(&mut t.res, doc, "trace-04-agent-guardian-intake");
    check_fixtures(&mut t.res, doc);
    t.origin();
    for st in doc.arr_of("steps") {
        t.step(st);
    }
    t.finish();
    util::finish(t.res)
}
