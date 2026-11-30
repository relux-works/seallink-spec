//! `vectors/trace-01-mail-offline-revoke.json` — `PROFILE-mail-v1` `mail/read` via
//! `executor_ref` and a named recipient (`sets.auth` `AuthEntryProof`) while the issuer is
//! offline, a constraint refusal, a mempool seal spend closure and the exact `GRANT_CLOSED`.
//!
//! Sections and checks:
//! * `fixtures` — every fixture's `canonical_jcs` / `content_addr` / `object_id` /
//!   `signing_digest` / `schema` ([`util::check_fixtures`]);
//! * `ledger` — pins of `ledger_state` / chain state; the issuance prep (`IssuancePrep` equals the
//!   grant's, `grant_id` / `grant_content_addr`) and its `0x01` anchor (`issuance_txid`,
//!   `issuance_opreturn_hex`, typed digest); every `*_name_value` resolves live as the
//!   confirmed value of the name owning the manifest it pins; every manifest is the chain's
//!   cached manifest under its content address; `executor_ref` resolves to the executor's pin
//!   through the issuer manifest; the `recipient_auth_proof` verifies (`verify_set_entry`, auth
//!   set of the recipient name) and enrolls the invocation signer key; the MIME bytes hash and
//!   size match the result and the executor-loaded metadata; `revoke_spend_txid`;
//! * `step1`..`step4` — per step: chain patch, `profile_args_schema` of the arguments, verdict
//!   (`sl_exec::admit_and_reserve`; step 3 `sl_exec::revocation::evaluate_grant_seal`), exact
//!   journal writes (`journal_write`, `settlement_journal_write` via `commit_result`) or zero
//!   writes, and every receipt member (signature under the pinned executor key, ids, outcome,
//!   refusal code, `recorded_at`, tip);
//! * `final` — journal head / continuity and a witness-verified restart.

use crate::config::VerifierConfig;
use crate::direct::DirectResult;
use crate::outcome::Outcome;
use crate::runners::exec::{admission_outcome, exec_options};
use crate::runners::identity::identity_config;
use crate::runners::multistep::replay_restart;
use crate::traces::util::{self, ca_hex, check_anchor, check_fixtures, check_head, check_journal_write, check_outcome, check_schema, obj, oid_hex, refusal, ChainState};
use sl_chain::{resolve_name, FencedJournal, ResolveOptions};
use sl_core::{Map, Value};
use sl_exec::{admit_and_reserve, commit_result, Admission, CommitOptions, ExecOptions, ExecutorConfig, Grant, InvocationRequest};

struct Trace<'a> {
    doc: &'a Value,
    res: DirectResult,
    cfg: VerifierConfig,
    opts: ExecOptions,
    exec: ExecutorConfig,
    chain: ChainState,
    journal: FencedJournal,
    bundle: Value,
}

/// The presentation bundle of the trace's invocations, assembled from its fixtures:
/// `grants = [grant]`, `manifests` (the chain's manifest channel), `recipient_auth_proof`,
/// `recipient_manifest` (SPEC-GAP CONF-TR-G3).
fn bundle_of(doc: &Value) -> Value {
    let ls = doc.get("ledger_state").cloned().unwrap_or(Value::Null);
    let mut m = Map::new();
    m.insert("grants", Value::Array(vec![obj(doc.get("grant").unwrap_or(&Value::Null)).clone()]));
    if let Some(ms) = doc.get("initial_chain_state").and_then(|c| c.get("manifests")) {
        m.insert("manifests", ms.clone());
    }
    if let Some(p) = ls.get("recipient_auth_proof") {
        m.insert("recipient_auth_proof", p.clone());
    }
    if let Some(rm) = ls.get("recipient_manifest") {
        m.insert("recipient_manifest", obj(rm).clone());
    }
    Value::Object(m)
}

impl<'a> Trace<'a> {
    fn new(doc: &'a Value) -> Result<Trace<'a>, String> {
        let cfg = VerifierConfig::defaults();
        let opts = exec_options(&cfg);
        let exec = ExecutorConfig::from_value(doc.get("executor_config").ok_or("missing executor_config")?);
        let chain = ChainState::new(doc.get("initial_chain_state").ok_or("missing initial_chain_state")?);
        let journal = FencedJournal::from_value(doc.get("initial_journal_state").ok_or("missing initial_journal_state")?).map_err(|r| format!("initial_journal_state: {r}"))?;
        Ok(Trace { doc, res: DirectResult::default(), cfg, opts, exec, chain, journal, bundle: bundle_of(doc) })
    }

    fn grant_fx(&self) -> &'a Value {
        self.doc.get("grant").unwrap_or(&Value::Null)
    }

    fn ledger(&mut self) {
        let s = "ledger";
        let doc = self.doc;
        let ls = doc.get("ledger_state").unwrap_or(&Value::Null);
        let pins = (self.cfg.pinned_network.clone(), self.cfg.pinned_genesis.clone());
        for (id, v) in [("ledger_state", ls), ("initial_chain_state", doc.get("initial_chain_state").unwrap_or(&Value::Null))] {
            self.res.eq(s, format!("{id}:network"), v.str_of("network").map(String::from), Some(pins.0.clone()));
            self.res.eq(s, format!("{id}:genesis"), v.str_of("genesis").map(String::from), Some(pins.1.clone()));
        }
        // Issuance prep and its 0x01 anchor.
        let grant = Grant::new(obj(self.grant_fx()).clone());
        let prep = obj(doc.get("issuance").unwrap_or(&Value::Null));
        self.res.eq(s, "issuance:prep", prep.to_jcs_string(), grant.issuance_prep().to_jcs_string());
        self.res.eq(s, "issuance:grant_id", prep.str_of("grant_id").map(String::from), Some(grant.id.clone()));
        self.res.eq(s, "issuance:grant_content_addr", prep.str_of("grant_content_addr").map(String::from), Some(ca_hex(&grant.env)));
        let digest = sl_core::typed_digest("seallink-issuance/1", prep);
        self.res.eq(s, "issuance:typed_digest", util::hex(&digest), util::hex(&grant.issuance_digest()));
        let itx = ls.str_of("issuance_txid").unwrap_or_default().to_string();
        check_anchor(&mut self.res, s, "issuance_anchor", &self.chain, &itx, ls.str_of("issuance_opreturn_hex"), (0x01, &digest));
        // Name values and manifests.
        let manifests: Vec<(&String, &Value)> = ls.as_object().map(|m| m.iter().filter(|(k, _)| k.ends_with("_manifest")).collect()).unwrap_or_default();
        let cached = self.chain.raw.get("manifests").cloned().unwrap_or(Value::Null);
        for (k, fx) in &manifests {
            let m = obj(fx);
            let ca = ca_hex(m);
            self.res.eq(s, format!("{k}:cached"), cached.get(&ca).map(Value::to_jcs_string), Some(m.to_jcs_string()));
        }
        let cc = crate::runners::chain::chain_config(&self.cfg);
        for (k, fx) in ls.as_object().map(|m| m.iter().filter(|(k, _)| k.ends_with("_name_value")).collect::<Vec<_>>()).unwrap_or_default() {
            let nv = obj(fx);
            let mh = nv.get("m").and_then(|m| m.str_of("h")).unwrap_or_default();
            let owner = manifests.iter().find(|(_, mf)| ca_hex(obj(mf)) == mh).and_then(|(_, mf)| obj(mf).str_of("owner"));
            let Some(owner) = owner else {
                self.res.fail(s, format!("{k}:owner"), format!("no manifest fixture with content address {mh}"));
                continue;
            };
            match resolve_name(&self.chain.view, &cc, owner, &ResolveOptions::default()) {
                Ok(r) => self.res.eq(s, format!("{k}:live_value({owner})"), r.value().raw.to_jcs_string(), nv.to_jcs_string()),
                Err(e) => self.res.fail(s, format!("{k}:live_value({owner})"), e.to_string()),
            }
        }
        // executor_ref -> provider pin of the issuer manifest == the executor's own pin.
        let er = grant.executor_ref().cloned().unwrap_or(Value::Null);
        let provider = manifests
            .iter()
            .map(|(_, fx)| obj(fx))
            .find(|m| m.str_of("owner") == er.str_of("provider_of"))
            .and_then(|m| m.arr_of("providers").iter().find(|p| p.str_of("label") == er.str_of("label") && p.str_of("service_type") == er.str_of("service_type")).cloned());
        self.res.eq(s, "executor_ref:provider_pin", provider.and_then(|p| p.get("provider").map(Value::to_jcs_string)), self.exec.pin.as_ref().map(Value::to_jcs_string));
        // recipient_auth_proof (named recipient, sets.auth).
        let proof = ls.get("recipient_auth_proof").cloned().unwrap_or(Value::Null);
        let owner = proof.get("entry").and_then(|e| e.str_of("owner")).unwrap_or_default().to_string();
        self.res.eq(s, "recipient_auth_proof:owner", Some(owner.clone()), grant.recipient().and_then(|r| r.str_of("name")).map(String::from));
        let rm = ls.get("recipient_manifest").map(obj);
        let so = sl_identity::SetEntryOptions { owner: sl_identity::OwnerOptions { owner_manifest: rm, ..Default::default() }, ..Default::default() };
        let r = sl_identity::verify_set_entry(&self.chain.view, &identity_config(&self.cfg), &proof, sl_identity::SetKind::Auth, &owner, None, &so);
        self.res.check(s, "recipient_auth_proof:verify_set_entry", r.is_ok(), r.err().map(|e| e.to_string()).unwrap_or_default());
        let key = proof.get("entry").and_then(|e| e.str_of("key")).map(String::from);
        for st in doc.arr_of("steps") {
            if let Some(inv) = st.get("invocation") {
                let pks = obj(inv).get("signatures").and_then(|x| x.get("policy")).map(|p| p.arr_of("pks").to_vec()).unwrap_or_default();
                self.res.eq(s, format!("step{}:signer_enrolled", st.u64_of("step").unwrap_or(0)), pks.first().and_then(|k| k.as_str().map(String::from)), key.clone());
            }
        }
        // MIME bytes vs the result object and the executor-loaded metadata.
        let mime = ls.str_of("mime_bytes_hex").and_then(sl_core::from_hex).unwrap_or_default();
        let s1 = doc.arr_of("steps").first().cloned().unwrap_or(Value::Null);
        let ro = obj(s1.get("result_object").unwrap_or(&Value::Null));
        self.res.eq(s, "mime:sha256", Some(util::hex(&sl_core::sha256(&mime))), ro.str_of("mime_sha256").map(String::from));
        self.res.eq(s, "mime:size_bytes", Some(mime.len().to_string()), ro.str_of("size_bytes").map(String::from));
        let meta = s1.get("actual_message_meta").cloned().unwrap_or(Value::Null);
        for k in ["size_bytes", "folder", "sender_domain"] {
            self.res.eq(s, format!("actual_message_meta:{k}"), meta.str_of(k).map(String::from), ro.str_of(k).map(String::from));
        }
        let spend = doc.arr_of("steps").iter().find_map(|st| st.str_of("spend_txid")).map(String::from);
        self.res.eq(s, "revoke_spend_txid", ls.str_of("revoke_spend_txid").map(String::from), spend);
    }

    /// Check a receipt fixture's members against the step context. A refused invocation's
    /// receipt is verified standalone (it is never journaled: no reservation exists).
    // SPEC-GAP CONF-TR-G8
    fn check_receipt(&mut self, s: &str, st: &Value, outcome: &str) {
        let Some(rfx) = st.get("receipt") else { return };
        let r = obj(rfx);
        let p = sl_core::payload_of(r);
        let inv = obj(st.get("invocation").unwrap_or(&Value::Null));
        let sig = util::verify_receipt_signature(r, &self.exec.key, &self.opts.wire());
        self.res.check(s, "receipt:signature", sig.is_ok(), sig.err().unwrap_or_default());
        self.res.eq(s, "receipt:invocation_id", p.str_of("invocation_id").map(String::from), Some(oid_hex(inv)));
        self.res.eq(s, "receipt:grant_id", p.str_of("grant_id").map(String::from), Some(oid_hex(obj(self.grant_fx()))));
        self.res.eq(s, "receipt:action", p.str_of("action").map(String::from), sl_core::payload_of(inv).str_of("action").map(String::from));
        self.res.eq(s, "receipt:executor_name", p.str_of("executor_name").map(String::from), Some(self.exec.name.clone()));
        self.res.eq(s, "receipt:outcome", p.str_of("outcome").map(String::from), Some(outcome.to_string()));
        self.res.eq(s, "receipt:refusal_code", p.str_of("refusal_code").map(String::from), st.str_of("expected_refusal").map(String::from));
        self.res.eq(s, "receipt:recorded_at", p.u64_of("recorded_at"), self.chain.view.now);
        self.res.eq(s, "receipt:tip_height", p.u64_of("tip_height"), self.chain.view.tip_height);
        self.res.eq(s, "receipt:tip_hash", p.str_of("tip_hash").map(String::from), self.chain.raw.str_of("tip_hash").map(String::from));
        self.res.eq(s, "receipt:network", p.str_of("network").map(String::from), Some(self.cfg.pinned_network.clone()));
        self.res.eq(s, "receipt:genesis", p.str_of("genesis").map(String::from), Some(self.cfg.pinned_genesis.clone()));
        match st.get("result_object") {
            Some(ro) => self.res.eq(s, "receipt:result_sha256", p.str_of("result_sha256").map(String::from), Some(ca_hex(obj(ro)))),
            None => self.res.eq(s, "receipt:no_result", p.get("result_sha256").is_none(), true),
        }
    }

    fn invoke(&mut self, st: &Value) -> Result<Admission, sl_chain::Refusal> {
        let inv = obj(st.get("invocation").unwrap_or(&Value::Null)).clone();
        let req = InvocationRequest { invocation: Some(&inv), bundle: Some(&self.bundle), actual_message_meta: st.get("actual_message_meta"), ..Default::default() };
        admit_and_reserve(&self.chain.view, &self.exec, &self.opts, &mut self.journal, &req)
    }

    fn step(&mut self, st: &Value) {
        let n = st.u64_of("step").unwrap_or(0);
        let s = format!("step{n}");
        let s = s.as_str();
        if let Some(p) = st.get("chain_patch") {
            self.chain.patch(p);
        }
        if let (Some(schema), Some(inv)) = (st.str_of("profile_args_schema"), st.get("invocation")) {
            let args = sl_core::payload_of(obj(inv)).get("arguments").cloned().unwrap_or(Value::Null);
            check_schema(&mut self.res, s, "arguments:profile_args_schema", schema, &args);
        }
        let (pos0, cl0) = (self.journal.pos(), self.journal.state().closures.len());
        if st.get("invocation").is_some() {
            let r = self.invoke(st);
            let o = match &r {
                Ok(a) => admission_outcome(a),
                Err(e) => refusal(e.clone()),
            };
            check_outcome(&mut self.res, s, "invocation", st, &o);
            if let Some(jw) = st.get("journal_write") {
                check_journal_write(&mut self.res, s, "journal_write", &self.journal, jw);
            }
            if let Ok(Admission::Reserved(rsv)) = &r {
                if let Some(rfx) = st.get("receipt") {
                    self.res.eq(s, "reservation:recorded_at", Some(rsv.recorded_at), sl_core::payload_of(obj(rfx)).u64_of("recorded_at"));
                }
            }
            let outcome = if o.verdict == crate::outcome::Verdict::Admit { "executed" } else { "refused" };
            self.check_receipt(s, st, outcome);
            if let (Ok(Admission::Reserved(_)), Some(rfx)) = (&r, st.get("receipt")) {
                let c = commit_result(&self.exec, &self.opts, &mut self.journal, obj(rfx), &CommitOptions::default());
                self.res.check(s, "commit_result", c.is_ok(), c.err().map(|e| e.to_string()).unwrap_or_default());
                if let Some(jw) = st.get("settlement_journal_write") {
                    check_journal_write(&mut self.res, s, "settlement_journal_write", &self.journal, jw);
                }
            }
            if st.get("journal_write").is_none() && st.get("settlement_journal_write").is_none() {
                self.res.eq(s, "zero_journal_writes", self.journal.pos() - pos0, 0);
                self.res.eq(s, "zero_closures", self.journal.state().closures.len() - cl0, 0);
            }
        } else if let Some(code) = st.str_of("expected_seal_refusal") {
            // Witnessed seal spend of the revocable grant: durable closure, then SEAL_SPENT.
            // SPEC-GAP CONF-TR-G8
            let grant = Grant::new(obj(self.grant_fx()).clone());
            let r = sl_exec::revocation::evaluate_grant_seal(&self.chain.view, &self.opts, &grant, &mut self.journal, None);
            let o: Outcome = match r {
                Ok(_) => Outcome::admit(),
                Err(e) => refusal(e),
            };
            util::check_refusal(&mut self.res, s, "seal:refusal", Some(code), &o);
            if let Some(jw) = st.get("journal_write") {
                check_journal_write(&mut self.res, s, "journal_write", &self.journal, jw);
            }
            let rec = self.journal.state().id_closure(sl_journal::IdKind::Grant, &grant.id).cloned();
            self.res.eq(s, "closure:cause", rec.as_ref().and_then(|c| c.cause.clone()), Some(code.to_string()));
            self.res.eq(s, "closure:spend_txid", rec.as_ref().and_then(|c| c.spend_txid.clone()), st.str_of("spend_txid").map(String::from));
            let seal_spent_by = grant.seal_outpoint().and_then(|(t, v)| self.chain.raw.get("txs")?.get(&t)?.get("outputs")?.get(&v.to_string())?.str_of("spent_by_txid").map(String::from));
            self.res.eq(s, "patch:spent_by_txid", seal_spent_by, st.str_of("spend_txid").map(String::from));
        } else {
            self.res.fail(s, "kind", "step has neither invocation nor expected_seal_refusal");
        }
        check_head(&mut self.res, s, "journal", &self.journal);
    }

    fn finish(&mut self) {
        let s = "final";
        let want = self.doc.arr_of("steps").iter().flat_map(|st| [st.get("journal_write"), st.get("settlement_journal_write")]).flatten().count() as u64;
        self.res.eq(s, "journal:entries", self.journal.pos(), want);
        match replay_restart(&self.journal) {
            Ok(j2) => self.res.eq(s, "restart:closures", j2.state().closures.len(), self.journal.state().closures.len()),
            Err(o) => self.res.fail(s, "restart", format!("{o} ({})", o.detail)),
        }
    }
}

/// Execute the trace over the loaded vector document.
pub fn run(doc: &Value) -> DirectResult {
    let mut t = match Trace::new(doc) {
        Ok(t) => t,
        Err(e) => {
            let mut r = DirectResult::default();
            r.fail("setup", "trace", e);
            return r;
        }
    };
    util::check_header(&mut t.res, doc, "trace-01-mail-offline-revoke");
    check_fixtures(&mut t.res, doc);
    t.ledger();
    for st in doc.arr_of("steps") {
        t.step(st);
    }
    t.finish();
    util::finish(t.res)
}
