//! `vectors/trace-02-guardian-succession-assent.json` — private `origin/1` + `status_seal`,
//! initial slot activation (`0x12`) with guardian assent, fast halt, acyclic Stage 1 (`0x0d`)
//! -> Stage 2 (`0x0e`), roster transition (`0x0f`), ward contract assent via
//! `guardian_approvals[]` + `party_id`, co-tenant same-role coverage, and both positive
//! `name_recovery` continuations (`0x10` cancel restores B1; post-delay recovery promotes B3).
//!
//! The origin bundle is assembled from the trace's fixtures (RUNNERS.md §3.1 keys): `origin`,
//! `origin_anchor_txid`, `name_binding`, `name_binding_txid`, `guardian_records` /
//! `guardian_assents` (stages 0 and 1), `roster_records`, `initial_guardian_disclosures`
//! (`{slot: {salt_hex}}`), `opened_majority_unix` / `majority_salt_hex`, and — for the recovery
//! branches — every `candidate_*` binding as `recovery_bindings` (SPEC-GAP CONF-TR-G3).
//! Stages are evaluated historically (`at_height` = the confirmation height of each stage's
//! transaction, read from the chain state) and live at the tip.
//!
//! Sections and checks:
//! * `fixtures` — every fixture field ([`util::check_fixtures`]);
//! * `anchors` — `0x09` / `0x0c` / `0x12` / `0x0d` / `0x0e` / `0x0f` transactions: exact
//!   `opreturn_hex`, decoded frame action and commitment, confirmation;
//! * `disclosures` — initial guardian, majority and machine-clause openings
//!   (`clause_commit(salt, obj)` = `commitment_hex` = the committed value; the machine clause
//!   verifies through `sl_contracts::verify_machine_clauses`; calendar terms within majority);
//! * `stage0`..`stage2`, `roster` — record linkage (prev outpoints, derived outpoints, spends,
//!   CSV delay, compiled `active_script_pubkey_hex`), and `sl_origin::verify_origin_and_status`
//!   at each stage height: slot phase, outpoint and occupant; at the tip: roster revision /
//!   record / effective height and the retained slot;
//! * `assent_verdicts` — `sl_contracts::verify_assent` verdicts; for the admitted assent the
//!   derived event class, verified revision, slots and guardians;
//! * `co_tenant` — `sl_contracts::verify_contract_assents` verdict and covered `party_id`s;
//! * `branch_a` / `branch_b` — live status on each branch's chain state: active binding id,
//!   active recovery seal (walked from `origin.name_recovery.recovery_seal`, P2WSH of the
//!   binding's `next_recovery_policy`), and the refusal when asserting the cancelled /
//!   superseded binding.

use crate::config::VerifierConfig;
use crate::direct::DirectResult;
use crate::outcome::Outcome;
use crate::runners::origin::origin_config;
use crate::runners::wire::wire_options;
use crate::traces::util::{self, ca_hex, check_anchor, check_fixtures, check_outcome, obj, oid_hex, refusal, ChainState};
use sl_contracts::{AssentOptions, Contract, CoverageOptions, Ctx, OriginBundles};
use sl_core::{Map, Value};
use sl_origin::{Capacity, OriginConfig, OriginOptions, OriginStatus, SlotPhase};

/// `(label, txid, opreturn_hex, action, commitment)` of an asserted anchor.
type AnchorItem<'a> = (&'a str, Option<&'a str>, Option<&'a str>, u8, sl_core::Hash32);

struct Trace<'a> {
    doc: &'a Value,
    res: DirectResult,
    origin_cfg: OriginConfig,
    wire: sl_wire::WireOptions,
    chain: ChainState,
}

fn op_str(v: Option<&Value>) -> Option<String> {
    v.map(|o| format!("{}:{}", o.str_of("txid").unwrap_or_default(), o.u64_of("vout").map(|n| n.to_string()).unwrap_or_default()))
}

fn spent_by(chain: &ChainState, op: Option<&Value>) -> Option<String> {
    let o = op?;
    chain.raw.get("txs")?.get(o.str_of("txid")?)?.get("outputs")?.get(&o.u64_of("vout")?.to_string())?.str_of("spent_by_txid").map(String::from)
}

fn confirmed_height(chain: &ChainState, txid: &str) -> Option<u64> {
    chain.view.tx(txid).and_then(|t| t.confirmed_height)
}

fn payload(fx: Option<&Value>) -> Value {
    fx.map(|f| sl_core::payload_of(obj(f)).clone()).unwrap_or(Value::Null)
}

fn policy_spk(policy: Option<&Value>) -> Option<String> {
    let p = sl_ledger::ScriptPolicy::from_json(policy?).ok()?;
    Some(sl_core::to_hex(&p.script_pubkey()))
}

impl<'a> Trace<'a> {
    fn get(&self, k: &str) -> &'a Value {
        self.doc.get(k).unwrap_or(&Value::Null)
    }

    /// The origin bundle; `recovery` adds every `candidate_*` binding as `recovery_bindings`.
    fn origin_bundle(&self, recovery: bool) -> Value {
        let d = self.doc;
        let mut m = Map::new();
        m.insert("origin", obj(self.get("origin")).clone());
        m.insert("origin_anchor_txid", self.get("origin_anchor_txid").clone());
        m.insert("name_binding", obj(self.get("name_binding")).clone());
        m.insert("name_binding_txid", self.get("name_binding_txid").clone());
        let stages = ["stage_0_initial_activation", "stage_1_appointment"];
        m.insert("guardian_records", Value::Array(stages.iter().filter_map(|s| d.get(s).and_then(|x| x.get("guardian_record")).map(|f| obj(f).clone())).collect()));
        m.insert("guardian_assents", Value::Array(stages.iter().filter_map(|s| d.get(s).and_then(|x| x.get("guardian_assent")).map(|f| obj(f).clone())).collect()));
        if let Some(r) = d.get("roster_transition").and_then(|r| r.get("roster_record")) {
            m.insert("roster_records", Value::Array(vec![obj(r).clone()]));
        }
        let mut disc = Map::new();
        for (k, v) in d.as_object().map(|o| o.iter().collect::<Vec<_>>()).unwrap_or_default() {
            let Some(slot) = k.strip_prefix("initial_guardian_").and_then(|r| r.strip_suffix("_disclosure")) else { continue };
            let mut e = Map::new();
            e.insert("salt_hex", v.get("salt_hex").cloned().unwrap_or(Value::Null));
            disc.insert(slot.to_string(), Value::Object(e));
        }
        m.insert("initial_guardian_disclosures", Value::Object(disc));
        if let Some(md) = d.get("majority_disclosure") {
            if let Some(t) = md.get("majority_obj").and_then(|o| o.get("majority_unix")) {
                m.insert("opened_majority_unix", t.clone());
            }
            if let Some(s) = md.get("salt_hex") {
                m.insert("majority_salt_hex", s.clone());
            }
        }
        if recovery {
            let nr = self.get("name_recovery_positive_traces");
            let cands: Vec<Value> = nr.as_object().map(|o| o.iter().filter(|(k, _)| k.starts_with("candidate_")).map(|(_, f)| obj(f).clone()).collect()).unwrap_or_default();
            m.insert("recovery_bindings", Value::Array(cands));
        }
        Value::Object(m)
    }

    fn status(&self, chain: &ChainState, bundle: &Value, opts: &OriginOptions) -> Result<OriginStatus, sl_chain::Refusal> {
        sl_origin::verify_origin_and_status(&chain.view, &self.origin_cfg, bundle, opts, None)
    }

    fn anchors(&mut self) {
        let s = "anchors";
        let origin = obj(self.get("origin")).clone();
        let binding = obj(self.get("name_binding")).clone();
        let st0 = self.get("stage_0_initial_activation");
        let st1 = self.get("stage_1_appointment");
        let st2 = self.get("stage_2_activation");
        let ro = self.get("roster_transition");
        let rec0 = obj(st0.get("guardian_record").unwrap_or(&Value::Null)).clone();
        let rec1 = obj(st1.get("guardian_record").unwrap_or(&Value::Null)).clone();
        let roster = obj(ro.get("roster_record").unwrap_or(&Value::Null)).clone();
        let items: Vec<AnchorItem<'_>> = vec![
            ("origin(0x09)", self.get("origin_anchor_txid").as_str(), self.get("origin_opreturn_hex").as_str(), 0x09, sl_core::content_addr(&origin)),
            ("name_binding(0x0c)", self.get("name_binding_txid").as_str(), self.get("name_binding_opreturn_hex").as_str(), 0x0c, sl_core::object_id(&binding)),
            ("stage0_activation(0x12)", st0.str_of("activation_txid"), st0.str_of("opreturn_hex"), 0x12, sl_core::content_addr(&rec0)),
            ("stage1_appointment(0x0d)", st1.str_of("anchor_txid"), st1.str_of("opreturn_hex"), 0x0d, sl_core::content_addr(&rec1)),
            ("stage2_activation(0x0e)", st2.str_of("activation_txid"), st2.str_of("opreturn_hex"), 0x0e, sl_core::object_id(&rec1)),
            ("roster(0x0f)", ro.str_of("anchor_txid"), ro.str_of("opreturn_hex"), 0x0f, sl_core::content_addr(&roster)),
        ];
        for (id, txid, hex, action, com) in items {
            match txid {
                Some(t) => check_anchor(&mut self.res, s, id, &self.chain, t, hex, (action, &com)),
                None => self.res.fail(s, id, "missing txid"),
            }
        }
        self.res.eq(s, "name_binding:origin_id", binding.str_of("origin_id").map(String::from), Some(oid_hex(&origin)));
    }

    fn disclosures(&mut self) {
        let s = "disclosures";
        let origin = sl_core::payload_of(obj(self.get("origin"))).clone();
        let gp = origin.get("guardian_policy").cloned().unwrap_or(Value::Null);
        let commit = |salt: Option<&str>, v: &Value| salt.and_then(sl_core::hex32).map(|s| util::hex(&sl_core::clause_commit(&s, v)));
        // Initial guardian disclosures.
        let rec0 = payload(self.get("stage_0_initial_activation").get("guardian_record"));
        for (k, d) in self.doc.as_object().map(|o| o.iter().collect::<Vec<_>>()).unwrap_or_default() {
            let Some(slot) = k.strip_prefix("initial_guardian_").and_then(|r| r.strip_suffix("_disclosure")).and_then(|x| x.parse::<u64>().ok()) else { continue };
            let pin = d.get("name_pin").cloned().unwrap_or(Value::Null);
            let c = commit(d.str_of("salt_hex"), &pin);
            self.res.eq(s, format!("{k}:commitment_hex"), c.clone(), d.str_of("commitment_hex").map(String::from));
            let oc = gp.arr_of("slots").iter().find(|x| x.u64_of("slot") == Some(slot)).and_then(|x| x.str_of("initial_guardian_commitment")).map(String::from);
            self.res.eq(s, format!("{k}:origin_slot_commitment"), c, oc);
            if rec0.u64_of("slot") == Some(slot) {
                self.res.eq(s, format!("{k}:initial_record_guardian"), rec0.get("guardian").map(Value::to_jcs_string), Some(pin.to_jcs_string()));
            }
        }
        // Majority.
        let md = self.get("majority_disclosure");
        let mo = md.get("majority_obj").cloned().unwrap_or(Value::Null);
        let c = commit(md.str_of("salt_hex"), &mo);
        self.res.eq(s, "majority:commitment_hex", c.clone(), md.str_of("commitment_hex").map(String::from));
        self.res.eq(s, "majority:origin_claim", c, origin.get("claims").and_then(|x| x.str_of("majority_commitment")).map(String::from));
        let t = mo.u64_of("majority_unix");
        for k in ["stage_0_initial_activation", "stage_1_appointment"] {
            let rp = payload(self.get(k).get("guardian_record"));
            let term = rp.get("term").cloned().unwrap_or(Value::Null);
            if term.str_of("mode") == Some("calendar") {
                self.res.check(s, format!("{k}:term_within_majority"), term.u64_of("not_after_unix").zip(t).is_some_and(|(a, b)| a <= b), format!("{:?} vs {t:?}", term.u64_of("not_after_unix")));
            }
        }
        // Machine clause 0 of the ward contract.
        let mc = self.get("machine_clause_0_disclosure");
        let clause = mc.get("clause").cloned().unwrap_or(Value::Null);
        let idx = mc.u64_of("index").unwrap_or(u64::MAX);
        let contract = obj(self.get("contract")).clone();
        let c = commit(mc.str_of("salt_hex"), &clause);
        self.res.eq(s, "machine_clause_0:commitment_hex", c.clone(), mc.str_of("commitment_hex").map(String::from));
        self.res.eq(s, "machine_clause_0:contract_commitment", c, contract.arr_of("clause_commitments").get(idx as usize).and_then(|x| x.as_str()).map(String::from));
        self.res.check(s, "machine_clause_0:machine_index", contract.arr_of("machine_clause_indices").iter().any(|x| x.as_u64() == Some(idx)), "index not in machine_clause_indices");
        let mut disc = Map::new();
        let mut e = Map::new();
        e.insert("salt_hex", mc.get("salt_hex").cloned().unwrap_or(Value::Null));
        e.insert("clause", clause.clone());
        disc.insert(idx.to_string(), Value::Object(e));
        let r = Contract::verify(&contract, &self.wire).and_then(|c| sl_contracts::verify_machine_clauses(&c, Some(&Value::Object(disc))));
        self.res.check(s, "machine_clause_0:verify_machine_clauses", r.is_ok(), r.err().map(|e| e.to_string()).unwrap_or_default());
    }

    /// Status at a stage height; returns the slot state of `slot`.
    // SPEC-GAP CONF-TR-G9: stages are evaluated at the confirmation height of their transaction.
    fn stage_status(&mut self, s: &str, h: Option<u64>, slot: u64) -> Option<sl_origin::SlotState> {
        let Some(h) = h else {
            self.res.fail(s, "height", "stage transaction not confirmed in the chain state");
            return None;
        };
        let bundle = self.origin_bundle(false);
        match self.status(&self.chain.clone(), &bundle, &OriginOptions { at_height: Some(h), ..Default::default() }) {
            Ok(st) => {
                self.res.eq(s, format!("status@{h}:capacity"), st.capacity, Capacity::Ward);
                st.slot(slot).cloned()
            }
            Err(e) => {
                self.res.fail(s, format!("status@{h}"), e.to_string());
                None
            }
        }
    }

    fn stages(&mut self) {
        let origin = sl_core::payload_of(obj(self.get("origin"))).clone();
        let gp = origin.get("guardian_policy").cloned().unwrap_or(Value::Null);
        let st0 = self.get("stage_0_initial_activation");
        let st1 = self.get("stage_1_appointment");
        let st2 = self.get("stage_2_activation");
        let rp0 = payload(st0.get("guardian_record"));
        let rp1 = payload(st1.get("guardian_record"));
        let slot = rp0.u64_of("slot").unwrap_or(0);
        let vacant = gp.arr_of("slots").iter().find(|x| x.u64_of("slot") == Some(slot)).and_then(|x| x.get("vacant_utxo")).cloned();
        let chain = self.chain.clone();
        // Stage 0: 0x12 initial activation, then the fast halt.
        let s = "stage0";
        let act = st0.str_of("activation_txid").unwrap_or_default();
        self.res.eq(s, "record:prev_outpoint=vacant_utxo", op_str(rp0.get("prev_outpoint")), op_str(vacant.as_ref()));
        self.res.eq(s, "record:activation_mode", rp0.str_of("activation_mode").map(String::from), Some("initial".into()));
        self.res.eq(s, "vacant_utxo:spent_by_activation", spent_by(&chain, vacant.as_ref()), Some(act.to_string()));
        self.res.eq(s, "derived_active_outpoint", op_str(st0.get("derived_active_outpoint")), Some(format!("{act}:{}", rp0.u64_of("active_vout").unwrap_or(u64::MAX))));
        self.res.eq(s, "active_output:spent_by_halt", spent_by(&chain, st0.get("derived_active_outpoint")), st0.str_of("halt_txid").map(String::from));
        self.res.eq(s, "vacant_after_halt:txid", st0.get("vacant_after_halt").and_then(|o| o.str_of("txid")).map(String::from), st0.str_of("halt_txid").map(String::from));
        let a0 = payload(st0.get("guardian_assent"));
        self.res.eq(s, "assent:target_id", a0.str_of("target_id").map(String::from), st0.get("guardian_record").map(|f| oid_hex(obj(f))));
        self.res.eq(s, "assent:party_name", a0.str_of("party_name").map(String::from), rp0.get("guardian").and_then(|g| g.str_of("name")).map(String::from));
        if let Some(ss) = self.stage_status(s, confirmed_height(&chain, act), slot) {
            self.res.eq(s, "slot:phase@activation", ss.phase, SlotPhase::Active);
            self.res.eq(s, "slot:outpoint@activation", ss.outpoint.as_ref().map(|o| o.key()), op_str(st0.get("derived_active_outpoint")));
            self.res.eq(s, "slot:guardian@activation", ss.guardian.as_ref().map(|g| g.name_pin.to_jcs_string()), rp0.get("guardian").map(Value::to_jcs_string));
        }
        if let Some(ss) = self.stage_status(s, st0.str_of("halt_txid").and_then(|t| confirmed_height(&chain, t)), slot) {
            self.res.eq(s, "slot:phase@halt", ss.phase, SlotPhase::Vacant);
            self.res.eq(s, "slot:outpoint@halt", ss.outpoint.as_ref().map(|o| o.key()), op_str(st0.get("vacant_after_halt")));
            self.res.eq(s, "slot:no_guardian@halt", ss.guardian.is_none(), true);
        }
        // Stage 1: 0x0d appointment into pending_delay.
        let s = "stage1";
        let anc = st1.str_of("anchor_txid").unwrap_or_default();
        self.res.eq(s, "record:prev_outpoint=vacant_after_halt", op_str(rp1.get("prev_outpoint")), op_str(st0.get("vacant_after_halt")));
        self.res.eq(s, "record:activation_mode", rp1.str_of("activation_mode").map(String::from), Some("appointed".into()));
        self.res.eq(s, "record:slot", rp1.u64_of("slot"), Some(slot));
        self.res.eq(s, "vacant_after_halt:spent_by_appointment", spent_by(&chain, st0.get("vacant_after_halt")), Some(anc.to_string()));
        self.res.eq(s, "derived_pending_outpoint", op_str(st1.get("derived_pending_outpoint")), Some(format!("{anc}:{}", rp1.u64_of("pending_vout").unwrap_or(u64::MAX))));
        self.res.eq(s, "record:effective_delay>=appointment_delay", rp1.u64_of("effective_delay_blocks").zip(gp.u64_of("appointment_delay_blocks")).is_some_and(|(a, b)| a >= b), true);
        let a1 = payload(st1.get("guardian_assent"));
        self.res.eq(s, "assent:target_id", a1.str_of("target_id").map(String::from), st1.get("guardian_record").map(|f| oid_hex(obj(f))));
        self.res.eq(s, "assent:party_name", a1.str_of("party_name").map(String::from), rp1.get("guardian").and_then(|g| g.str_of("name")).map(String::from));
        if let Some(ss) = self.stage_status(s, confirmed_height(&chain, anc), slot) {
            self.res.eq(s, "slot:phase@appointment", ss.phase, SlotPhase::PendingDelay);
            self.res.eq(s, "slot:outpoint@appointment", ss.outpoint.as_ref().map(|o| o.key()), op_str(st1.get("derived_pending_outpoint")));
        }
        // Stage 2: 0x0e activation after the delay.
        let s = "stage2";
        let act2 = st2.str_of("activation_txid").unwrap_or_default();
        self.res.eq(s, "pending_output:spent_by_activation", spent_by(&chain, st1.get("derived_pending_outpoint")), Some(act2.to_string()));
        let delay = rp1.get("pending_policy").and_then(|p| p.u64_of("delay_blocks"));
        let input_seq = chain.raw.get("txs").and_then(|t| t.get(act2)).map(|t| t.arr_of("inputs").to_vec()).unwrap_or_default().iter().find(|i| i.str_of("prev_txid") == Some(anc)).and_then(|i| i.u64_of("sequence"));
        self.res.eq(s, "activation_input:csv_sequence", input_seq, delay);
        let (h1, h2) = (confirmed_height(&chain, anc), confirmed_height(&chain, act2));
        self.res.check(s, "activation:after_delay", h1.zip(h2).zip(delay).is_some_and(|((a, b), d)| b >= a + d), format!("{h1:?} -> {h2:?}, delay {delay:?}"));
        self.res.eq(s, "derived_active_outpoint:txid", st2.get("derived_active_outpoint").and_then(|o| o.str_of("txid")).map(String::from), Some(act2.to_string()));
        let out_spk = st2.get("derived_active_outpoint").and_then(|o| chain.raw.get("txs")?.get(o.str_of("txid")?)?.get("outputs")?.get(&o.u64_of("vout")?.to_string())?.str_of("script_pubkey_hex")).map(String::from);
        self.res.eq(s, "active_script_pubkey_hex:output", out_spk, st2.str_of("active_script_pubkey_hex").map(String::from));
        self.res.eq(s, "active_script_pubkey_hex:compiled_active_policy", policy_spk(rp1.get("active_policy")), st2.str_of("active_script_pubkey_hex").map(String::from));
        if let Some(ss) = self.stage_status(s, h2, slot) {
            self.res.eq(s, "slot:phase@activation", ss.phase, SlotPhase::Active);
            self.res.eq(s, "slot:outpoint@activation", ss.outpoint.as_ref().map(|o| o.key()), op_str(st2.get("derived_active_outpoint")));
            self.res.eq(s, "slot:guardian@activation", ss.guardian.as_ref().map(|g| g.name_pin.to_jcs_string()), rp1.get("guardian").map(Value::to_jcs_string));
        }
        // Roster transition 0x0f (revision 2), live at the tip.
        let s = "roster";
        let ro = self.get("roster_transition");
        let rr = payload(ro.get("roster_record"));
        let anc = ro.str_of("anchor_txid").unwrap_or_default();
        let roster_seal = gp.get("roster_seal").cloned();
        self.res.eq(s, "record:prev_roster_outpoint", op_str(rr.get("prev_roster_outpoint")), roster_seal.as_ref().map(|r| format!("{}:{}", r.str_of("txid").unwrap_or_default(), r.u64_of("vout").map(|n| n.to_string()).unwrap_or_default())));
        self.res.eq(s, "roster_seal:spent_by_roster", spent_by(&chain, rr.get("prev_roster_outpoint")), Some(anc.to_string()));
        self.res.eq(s, "record:revision", rr.u64_of("revision"), rr.u64_of("prev_revision").map(|r| r + 1));
        self.res.eq(s, "record:prev_revision", rr.u64_of("prev_revision"), gp.u64_of("revision"));
        let retained = rr.arr_of("slots").iter().find(|x| x.u64_of("slot") == Some(slot)).cloned().unwrap_or(Value::Null);
        self.res.eq(s, "record:retain_active.outpoint", op_str(retained.get("active_outpoint")), op_str(st2.get("derived_active_outpoint")));
        self.res.eq(s, "record:retain_active.guardian_id", retained.str_of("guardian_id").map(String::from), st1.get("guardian_record").map(|f| oid_hex(obj(f))));
        let bundle = self.origin_bundle(false);
        match self.status(&chain, &bundle, &OriginOptions::default()) {
            Ok(st) => {
                self.res.eq(s, "status@tip:capacity", st.capacity, Capacity::Ward);
                let r = st.roster.clone();
                self.res.eq(s, "status@tip:revision", r.as_ref().map(|r| r.revision), rr.u64_of("revision"));
                self.res.eq(s, "status@tip:revision_size", r.as_ref().map(|r| r.revision_size), rr.u64_of("revision_size"));
                self.res.eq(s, "status@tip:record", r.as_ref().and_then(|r| r.record.as_ref()).map(ca_hex), ro.get("roster_record").map(|f| ca_hex(obj(f))));
                let eff = confirmed_height(&chain, anc).zip(rr.u64_of("effective_delay_blocks")).map(|(h, d)| h + d);
                self.res.eq(s, "status@tip:effective_height", r.as_ref().map(|r| r.effective_height), eff);
                let ss = st.slot(slot).cloned();
                self.res.eq(s, "status@tip:slot_phase", ss.as_ref().map(|x| x.phase), Some(SlotPhase::Active));
                self.res.eq(s, "status@tip:slot_outpoint", ss.as_ref().and_then(|x| x.outpoint.as_ref()).map(|o| o.key()), op_str(st2.get("derived_active_outpoint")));
                self.res.eq(s, "status@tip:slot_guardian", ss.as_ref().and_then(|x| x.guardian.as_ref()).map(|g| g.name.clone()), rp1.get("guardian").and_then(|g| g.str_of("name")).map(String::from));
                self.res.eq(s, "status@tip:binding_id", st.binding.as_ref().map(|b| b.binding_id.clone()), Some(oid_hex(obj(self.get("name_binding")))));
                self.res.eq(s, "status@tip:majority_unix", st.majority_unix, self.get("majority_disclosure").get("majority_obj").and_then(|o| o.u64_of("majority_unix")));
            }
            Err(e) => self.res.fail(s, "status@tip", e.to_string()),
        }
    }

    fn ctx_verify<T>(&self, f: impl FnOnce(&Ctx<'_>) -> T) -> T {
        let ctx = Ctx::new(&self.chain.view, &self.origin_cfg, &self.wire);
        f(&ctx)
    }

    fn assents(&mut self) {
        let s = "assent_verdicts";
        let contract = obj(self.get("contract")).clone();
        let bundle = self.origin_bundle(false);
        for item in self.doc.arr_of("assent_verdicts") {
            let id = item.str_of("id").unwrap_or("?").to_string();
            let assent = obj(item.get("assent").unwrap_or(&Value::Null)).clone();
            let r = self.ctx_verify(|ctx| sl_contracts::verify_assent(ctx, &contract, &assent, &OriginBundles::single(Some(&bundle)), &AssentOptions::default(), None));
            let o: Outcome = match &r {
                Ok(_) => Outcome::admit(),
                Err(e) => refusal(e.clone()),
            };
            check_outcome(&mut self.res, s, &id, item, &o);
            if let Some(want) = item.str_of("derived_event_class") {
                self.res.eq(s, format!("{id}:derived_event_class"), sl_origin::derive_event_class(&assent).as_str().to_string(), want.to_string());
            }
            if item.has("verified_slots") || item.has("verified_guardians") || item.has("verified_revision") {
                let v = r.as_ref().ok();
                let ap = v.and_then(|v| v.approvals.clone());
                let st = v.and_then(|v| v.origin.clone());
                if let Some(want) = item.str_of("derived_event_class") {
                    self.res.eq(s, format!("{id}:approvals.class"), ap.as_ref().map(|a| a.class.as_str().to_string()), Some(want.to_string()));
                }
                let slots = ap.as_ref().map(|a| a.satisfied_slots.clone());
                self.res.eq(s, format!("{id}:verified_slots"), slots.clone(), Some(item.arr_of("verified_slots").iter().filter_map(Value::as_u64).collect()));
                let names = slots.map(|ss| ss.iter().filter_map(|n| st.as_ref().and_then(|x| x.slot(*n)).and_then(|x| x.guardian.as_ref()).map(|g| g.name.clone())).collect::<Vec<_>>());
                self.res.eq(s, format!("{id}:verified_guardians"), names, Some(item.arr_of("verified_guardians").iter().filter_map(|x| x.as_str().map(String::from)).collect()));
                self.res.eq(s, format!("{id}:verified_revision"), st.as_ref().and_then(|x| x.roster.as_ref()).map(|r| r.revision), item.u64_of("verified_revision"));
                self.res.eq(s, format!("{id}:guardian_context.revision"), sl_core::payload_of(&assent).get("guardian_context").and_then(|g| g.u64_of("revision")), item.u64_of("verified_revision"));
            }
        }
        // Co-tenant same-role contract: full 1-to-1 party_id coverage.
        let s = "co_tenant";
        let ct = self.get("co_tenant_same_role_contract");
        let c = obj(ct.get("contract").unwrap_or(&Value::Null)).clone();
        let assents: Vec<Value> = ct.arr_of("assents").iter().map(|f| obj(f).clone()).collect();
        let r = self.ctx_verify(|ctx| sl_contracts::verify_contract_assents(ctx, &c, &assents, &OriginBundles::none(), &CoverageOptions::default(), None));
        let o: Outcome = match &r {
            Ok(_) => Outcome::admit(),
            Err(e) => refusal(e.clone()),
        };
        check_outcome(&mut self.res, s, "verify_contract_assents", ct, &o);
        let mut got: Vec<String> = r.as_ref().map(|v| v.iter().map(|a| a.party_id.clone()).collect()).unwrap_or_default();
        got.sort();
        let mut want: Vec<String> = ct.arr_of("expected_covered_party_ids").iter().filter_map(|x| x.as_str().map(String::from)).collect();
        want.sort();
        self.res.eq(s, "expected_covered_party_ids", got, want);
        let roles: Vec<&str> = c.arr_of("parties").iter().filter_map(|p| p.str_of("role")).collect();
        let distinct: std::collections::BTreeSet<&str> = roles.iter().copied().collect();
        self.res.check(s, "same_role_parties", distinct.len() < roles.len(), "no two parties share a role");
    }

    /// The active recovery seal: walk from `origin.name_recovery.recovery_seal` along confirmed
    /// `0x0c` recovery spends to `(T_rec, binding.next_recovery_vout)` until unspent.
    // SPEC-GAP CONF-TR-G6: no verifier API reports the continued recovery seal.
    fn active_recovery_seal(&self, chain: &ChainState, candidates: &[Value]) -> Option<(String, u64, Option<Value>)> {
        let origin = sl_core::payload_of(obj(self.get("origin"))).clone();
        let rs = origin.get("name_recovery").and_then(|n| n.get("recovery_seal")).cloned()?;
        let (mut txid, mut vout) = (rs.str_of("txid")?.to_string(), rs.u64_of("vout")?);
        let mut policy = rs.get("script_policy").cloned();
        for _ in 0..64 {
            let mut op = Map::new();
            op.insert("txid", Value::from(txid.as_str()));
            op.insert("vout", Value::from(vout));
            let Some(next) = spent_by(chain, Some(&Value::Object(op))) else { return Some((txid, vout, policy)) };
            let (action, com) = util::tx_frame(&chain.view, &next)?;
            if action != 0x0c || confirmed_height(chain, &next).is_none() {
                return None;
            }
            let b = candidates.iter().find(|c| sl_core::object_id(c) == com)?;
            txid = next;
            vout = b.u64_of("next_recovery_vout")?;
            policy = b.get("next_recovery_policy").cloned();
        }
        None
    }

    fn branches(&mut self) {
        let nr = self.get("name_recovery_positive_traces");
        let cands: Vec<Value> = nr.as_object().map(|o| o.iter().filter(|(k, _)| k.starts_with("candidate_")).map(|(_, f)| obj(f).clone()).collect()).unwrap_or_default();
        let bundle = self.origin_bundle(true);
        let b1 = oid_hex(obj(self.get("name_binding")));
        for (k, br) in nr.as_object().map(|o| o.iter().filter(|(k, _)| k.starts_with("branch_")).collect::<Vec<_>>()).unwrap_or_default() {
            let s = if k.starts_with("branch_a") { "branch_a" } else { "branch_b" };
            let chain = ChainState::new(br.get("chain_state").unwrap_or(&Value::Null));
            for c in &cands {
                self.res.eq(s, format!("candidate:{}:supersedes_b1", oid_hex(c)), c.str_of("supersedes_binding_id").map(String::from), Some(b1.clone()));
            }
            match self.status(&chain, &bundle, &OriginOptions::default()) {
                Ok(st) => {
                    self.res.eq(s, "active_binding_id", st.binding.as_ref().map(|b| b.binding_id.clone()), br.str_of("expected_active_binding_id").map(String::from));
                    self.res.eq(s, "capacity", st.capacity, Capacity::Ward);
                }
                Err(e) => self.res.fail(s, "active_binding_id", e.to_string()),
            }
            let seal = self.active_recovery_seal(&chain, &cands);
            self.res.eq(s, "active_recovery_seal", seal.as_ref().map(|(t, v, _)| format!("{t}:{v}")), op_str(br.get("expected_active_recovery_seal")));
            let spk = br.get("expected_active_recovery_seal").and_then(|o| chain.raw.get("txs")?.get(o.str_of("txid")?)?.get("outputs")?.get(&o.u64_of("vout")?.to_string())?.str_of("script_pubkey_hex")).map(String::from);
            self.res.eq(s, "active_recovery_seal:script_pubkey", spk, seal.and_then(|(_, _, p)| policy_spk(p.as_ref())));
            for (rk, rv) in br.as_object().map(|o| o.iter().filter(|(k, _)| k.starts_with("expected_") && k.ends_with("_refusal")).collect::<Vec<_>>()).unwrap_or_default() {
                // expected_<what>_<b#>_refusal: assert binding b# (b1 = the initial binding, else candidate_b#).
                // SPEC-GAP CONF-TR-G9
                let tag = rk.trim_end_matches("_refusal").rsplit('_').next().unwrap_or_default();
                let asserted = if tag == "b1" { Some(b1.clone()) } else { nr.get(&format!("candidate_{tag}")).map(|f| oid_hex(obj(f))) };
                let Some(asserted) = asserted else {
                    self.res.fail(s, rk.clone(), format!("unknown binding tag {tag:?}"));
                    continue;
                };
                let r = self.status(&chain, &bundle, &OriginOptions { assert_binding_id: Some(asserted), ..Default::default() });
                let o = match r {
                    Ok(st) => match st.capacity {
                        Capacity::Ward => Outcome::admit_ward(),
                        Capacity::Autonomous => Outcome::admit_autonomous(),
                    },
                    Err(e) => refusal(e),
                };
                util::check_refusal(&mut self.res, s, rk, rv.as_str(), &o);
            }
        }
    }
}

/// Execute the trace over the loaded vector document.
pub fn run(doc: &Value) -> DirectResult {
    let mut cfg = VerifierConfig::defaults();
    cfg.trusted_origin_issuer_pins = doc.arr_of("trusted_origin_issuer_pins").to_vec();
    let mut t = Trace { doc, res: DirectResult::default(), origin_cfg: origin_config(&cfg), wire: wire_options(&cfg), chain: ChainState::new(doc.get("chain_state").unwrap_or(&Value::Null)) };
    util::check_header(&mut t.res, doc, "trace-02-guardian-succession-assent");
    check_fixtures(&mut t.res, doc);
    t.anchors();
    t.disclosures();
    t.stages();
    t.assents();
    t.branches();
    util::finish(t.res)
}
