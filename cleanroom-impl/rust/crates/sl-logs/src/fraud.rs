//! `verify_log_fraud` (SPEC-05 §6 item 4, `SL-CONT-012`; RUNNERS.md §4.5 `log_fraud`): the three
//! confirmed on-chain fraud modes `revocation_omission`, `illegal_reversion`,
//! `invalid_checkpoint_chain`, with the anti-kill-switch rules, and the durable `LOG_COMPROMISED`
//! closure written only once fraud is completely proven.

use crate::checkpoint::{anchor_checkpoint, verify_log_signer, Checkpoint};
use crate::env::{check_object_chain, frame_err, frame_invalid, hex32_of, outpoint_of, Budget, LogsConfig};
use crate::head::close_log;
use crate::lineage::{authenticate_lineage_with, Lineage};
use crate::logcp::VerifiedCheckpoint;
use crate::records::{check_batch_inclusion, LogScope, RecordKind, StateRecord, REVOCATION_TYPE};
use crate::head::HeadEffect;
use sl_chain::{ChainView, FencedJournal, Outpoint};
use sl_core::{codes, Hash32, Value};
use sl_journal::{RResult, Refusal};
use sl_merkle::log::LogEntryKind;
use sl_merkle::rfc9162::{append_rfc9162_leaf, checkpoint_leaf, empty_root, verify_peaks};
use sl_merkle::smt::{SmtProof, SmtState};

/// Object type.
pub const FRAUD_TYPE: &str = "seallink-log-fraud/1";

/// Refusal codes that make a record signature / policy failure *conclusive* (SPEC-05 §6 item 4
/// rule (iii)); every other failure is transient and refuses the fraud proof with that code.
pub const CONCLUSIVE: &[&str] = &[codes::WIRE_SIGNATURE, codes::NAME_OWNER_MISMATCH, codes::NAME_ROLE_CHANGED, codes::CRED_ISSUER_CLOSED, codes::NAME_NOT_FOUND, codes::NAME_VALUE_INVALID];

/// The fraud mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FraudMode {
    RevocationOmission,
    IllegalReversion,
    InvalidCheckpointChain,
}

/// A proven fraud.
#[derive(Clone, Debug)]
pub struct ProvenFraud {
    pub log_id: Hash32,
    pub role: String,
    pub mode: FraudMode,
    /// Which rule proved it (`2a`, `2b`, `2c`, `3a`..`3d`, `3-genesis`, `3-absent`, `4-seq1`, `4-append`).
    pub rule: &'static str,
    /// `true` iff a new closure entry was written.
    pub closure_written: bool,
}

/// "Not fraud" refusal (`CHAIN_FRAME_INVALID`).
fn not_fraud<T>(d: impl Into<String>) -> RResult<T> {
    frame_err(d)
}

/// A checkpoint of the fraud proof, statically bound and then anchored / signed.
#[derive(Clone, Debug)]
struct FraudCp {
    cp: Checkpoint,
    txid: String,
    height: u64,
}

struct Ctx<'a> {
    view: &'a ChainView,
    cfg: &'a LogsConfig,
    log_id: Hash32,
    gs: Outpoint,
    role: String,
    lineage: Lineage,
}

impl Ctx<'_> {
    /// Static binding of a checkpoint of `log_id` (`CHAIN_FRAME_INVALID`).
    fn bind_own(&self, cp: &Checkpoint, what: &str) -> RResult<()> {
        if cp.log_id != self.log_id {
            return frame_err(format!("{what}.log_id != fraud.log_id"));
        }
        if cp.genesis_seal_outpoint != self.gs {
            return frame_err(format!("{what}.genesis_seal_outpoint != fraud.genesis_seal_outpoint"));
        }
        if cp.role != self.role {
            return frame_err(format!("{what}.role != fraud.role"));
        }
        Ok(())
    }

    /// `log_id` recomputation of a checkpoint of `log_id` under the authenticated lineage.
    fn recompute(&self, cp: &Checkpoint, what: &str) -> RResult<()> {
        let pred = cp.predecessor_log_id.map(|p| (p, self.lineage.pred_term_dr().unwrap_or([0; 32])));
        if cp.expected_log_id(pred)? != self.log_id {
            return frame_err(format!("{what}: log_id does not recompute to fraud.log_id"));
        }
        Ok(())
    }

    /// Anchor (`CRED_ANCHOR_MISSING`), depth (`CHAIN_DEPTH_INSUFFICIENT`), signer at its own
    /// height (refusals propagate; zero journal writes).
    // SPEC-GAP LOGS-G7
    fn anchor(&self, cp: Checkpoint, txid: &str) -> RResult<FraudCp> {
        let a = anchor_checkpoint(self.view, self.cfg, &cp, txid, codes::CRED_ANCHOR_MISSING).map_err(|r| if r.code == codes::CHAIN_FRAME_INVALID { Refusal::new(codes::CRED_ANCHOR_MISSING, r.detail) } else { r })?;
        verify_log_signer(self.view, self.cfg, &cp.issuer, &cp.env, &cp.role, a.height, None)?;
        Ok(FraudCp { cp, txid: txid.to_string(), height: a.height })
    }

    /// A scope with `head` as its head checkpoint and the fraud's lineage.
    fn head_of(&self, f: &FraudCp) -> VerifiedCheckpoint {
        VerifiedCheckpoint {
            cp: f.cp.clone(),
            anchor: crate::checkpoint::Anchored { txid: f.txid.clone(), height: f.height, depth: 0, block_hash: None },
            lineage: self.lineage.clone(),
            walk: None,
            head_effect: HeadEffect::None,
        }
    }

    /// `true` iff `log_id` is the fraud's log or an authenticated predecessor.
    fn in_lineage(&self, log_id: &Hash32) -> bool {
        log_id == &self.log_id || self.lineage.contains(log_id)
    }
}

fn parse_cp(v: Option<&Value>, what: &str) -> RResult<Checkpoint> {
    Checkpoint::parse(v.ok_or_else(|| frame_invalid(format!("{what} missing")))?)
}

fn smt_of(v: Option<&Value>, what: &str, key: &str, root: &Hash32) -> RResult<SmtState> {
    let v = v.ok_or_else(|| frame_invalid(format!("{what} missing")))?;
    let p = SmtProof::from_json(v).map_err(|e| frame_invalid(format!("{what}: {e}")))?;
    if p.key_str != key {
        return frame_err(format!("{what}.key_str != the denial key under test"));
    }
    p.verify_against(root).map_err(|e| frame_invalid(format!("{what}: {e}")))?;
    Ok(p.state)
}

fn record_of(cfg: &LogsConfig, v: Option<&Value>, what: &str, expect: Option<&Hash32>) -> RResult<StateRecord> {
    let v = v.ok_or_else(|| frame_invalid(format!("{what} missing")))?;
    let r = StateRecord::verify_wire(v, cfg).map_err(|e| frame_invalid(format!("{what}: {e}")))?;
    if let Some(e) = expect {
        if &r.content_addr != e {
            return frame_err(format!("SMT leaf value != content_addr({what})"));
        }
    }
    Ok(r)
}

/// Static binding of a record to the log (`log_id` in lineage, role, issuer, key): `true` iff
/// bound.
fn record_bound(ctx: &Ctx<'_>, issuer: (&str, &Outpoint), r: &StateRecord, key: &str) -> bool {
    ctx.in_lineage(&r.log_id) && r.role == ctx.role && (r.issuer_name.as_str(), &r.issuer_registration) == issuer && r.denial_key == key
}

/// Rule (iii): `Ok(true)` iff `rec`'s signature verifies under at least one `(owner_policy,
/// link.<role>)` state active over `[lo, hi]`; `Ok(false)` iff it fails *conclusively* under
/// every one; a transient failure refuses with its code.
fn signature_valid_somewhere(ctx: &Ctx<'_>, rec: &StateRecord, lo: u64, hi: u64) -> RResult<bool> {
    let lineage = ctx.view.lineage_by_registration(&rec.issuer_name, &rec.issuer_registration);
    let mut heights: Vec<u64> = Vec::new();
    let first = lineage.and_then(|l| l.updates.as_ref()).and_then(|u| u.iter().filter_map(|x| x.confirmed_height).min());
    let start = match first {
        Some(f) => lo.max(f).min(hi.max(f)),
        None => lo,
    };
    heights.push(start);
    if let Some(ups) = lineage.and_then(|l| l.updates.as_ref()) {
        for h in ups.iter().filter_map(|u| u.confirmed_height) {
            if h > start && h <= hi && !heights.contains(&h) {
                heights.push(h);
            }
        }
    }
    for h in heights {
        match verify_log_signer(ctx.view, ctx.cfg, &rec.issuer, &rec.env, &rec.role, h, None) {
            Ok(()) => return Ok(true),
            Err(r) if CONCLUSIVE.contains(&r.code) => continue,
            Err(r) => return Err(r.context("fraud record signature (transient)")),
        }
    }
    Ok(false)
}

/// A verified `rec_b_inclusion`: introducing checkpoint `(seq, height)`.
struct IntroCp {
    seq: u64,
    height: u64,
}

/// Rule (i): a supplied `rec_b_inclusion` must be well-formed, belong to `fraud.log_id`, be a
/// confirmed signed checkpoint proven in `cp_b`'s scope whose batch includes `rec_b`
/// (`CHAIN_FRAME_INVALID`, zero writes).
fn verify_rec_b_inclusion(ctx: &Ctx<'_>, scope: &LogScope<'_>, rec: &StateRecord, inc: &Value) -> RResult<IntroCp> {
    let i = crate::records::verify_inclusion(ctx.view, ctx.cfg, scope, rec, inc, Some(&ctx.log_id)).map_err(|r| if crate::env::is_propagated(r.code) { r } else { frame_invalid(format!("rec_b_inclusion: {}", r.detail)) })?;
    Ok(IntroCp { seq: i.checkpoint.seq, height: i.height })
}

/// `verify_log_fraud(...)`: wire pipeline (`WIRE_*`), `(network, genesis)` (`CHAIN_MISMATCH`),
/// static checkpoint binding to `(log_id, genesis_seal_outpoint, role)` (`CHAIN_FRAME_INVALID`),
/// handover lineage, `log_id` recomputation, anchors (`CRED_ANCHOR_MISSING`,
/// `CHAIN_DEPTH_INSUFFICIENT`) and signers (propagated), then the mode rules. A proof that does
/// not establish fraud refuses `CHAIN_FRAME_INVALID` (or a transient code) with zero journal
/// writes; a proven fraud durably records `closure(log, LOG_COMPROMISED)`.
pub fn verify_log_fraud(view: &ChainView, cfg: &LogsConfig, fraud: &Value, journal: Option<&mut FencedJournal>, budget: &mut Budget) -> RResult<ProvenFraud> {
    sl_wire::verify_wire_value(fraud, &cfg.wire_options().expect_type(FRAUD_TYPE)).map_err(Refusal::from)?;
    check_object_chain(view, cfg, fraud)?;
    let log_id = hex32_of(fraud, "log_id").ok_or_else(|| frame_invalid("fraud.log_id"))?;
    let gs = outpoint_of(fraud, "genesis_seal_outpoint").ok_or_else(|| frame_invalid("fraud.genesis_seal_outpoint"))?;
    let role = fraud.str_of("role").unwrap_or_default().to_string();
    let pred_id = hex32_of(fraud, "predecessor_log_id");
    let chain: &[Value] = fraud.get("predecessor_chain").and_then(Value::as_array).map(|a| a.as_slice()).unwrap_or(&[]);
    if pred_id.is_none() && !chain.is_empty() {
        return frame_err("predecessor_chain supplied for a fraud proof without predecessor_log_id");
    }
    let mode = match fraud.str_of("fraud_mode") {
        Some("revocation_omission") => FraudMode::RevocationOmission,
        Some("illegal_reversion") => FraudMode::IllegalReversion,
        _ => FraudMode::InvalidCheckpointChain,
    };
    let mut ctx = Ctx { view, cfg, log_id, gs, role: role.clone(), lineage: Lineage::default() };
    let rule = match mode {
        FraudMode::InvalidCheckpointChain => mode4(&mut ctx, fraud, pred_id, chain, journal.as_deref(), budget)?,
        _ => mode23(&mut ctx, fraud, mode, pred_id, chain, journal.as_deref(), budget)?,
    };
    let lid = sl_core::to_hex(&log_id);
    let closure_written = match journal {
        Some(j) => close_log(j, view, &lid, &role)?,
        None => false,
    };
    Ok(ProvenFraud { log_id, role, mode, rule, closure_written })
}

/// Authenticate the lineage of the fraud's log through `succ` (a checkpoint of `log_id`).
fn auth_lineage(ctx: &mut Ctx<'_>, succ: &Checkpoint, pred_id: Option<Hash32>, chain: &[Value], journal: Option<&FencedJournal>, budget: &mut Budget) -> RResult<()> {
    if succ.predecessor_log_id != pred_id {
        return frame_err("checkpoint predecessor_log_id != fraud.predecessor_log_id");
    }
    ctx.lineage = authenticate_lineage_with(ctx.view, ctx.cfg, succ, chain, journal, budget, false)?;
    Ok(())
}

fn mode4(ctx: &mut Ctx<'_>, f: &Value, pred_id: Option<Hash32>, chain: &[Value], journal: Option<&FencedJournal>, budget: &mut Budget) -> RResult<&'static str> {
    let next = parse_cp(f.get("cp_next"), "cp_next")?;
    ctx.bind_own(&next, "cp_next")?;
    let prev = match f.get("cp_prev") {
        Some(v) => {
            let p = parse_cp(Some(v), "cp_prev")?;
            ctx.bind_own(&p, "cp_prev")?;
            Some(p)
        }
        None => None,
    };
    auth_lineage(ctx, &next, pred_id, chain, journal, budget)?;
    ctx.recompute(&next, "cp_next")?;
    if let Some(p) = &prev {
        ctx.recompute(p, "cp_prev")?;
    }
    let next_txid = f.str_of("cp_next_txid").unwrap_or_default();
    let next = ctx.anchor(next, next_txid)?;
    let c = &next.cp;
    if c.seq == 1 {
        if c.checkpoints_root != empty_root() {
            return Ok("4-seq1-checkpoints-root");
        }
        if c.cumulative_entries_count != c.batch_count {
            return Ok("4-seq1-cumulative");
        }
        if c.predecessor_log_id.is_some() {
            let dr = ctx.lineage.pred_term_dr();
            if c.predecessor_terminal_denials_root != dr || Some(c.denials_root) != dr {
                return Ok("4-seq1-handover");
            }
        }
        return not_fraud("seq == 1 checkpoint satisfies every invalid_checkpoint_chain invariant");
    }
    let prev = prev.ok_or_else(|| frame_invalid("invalid_checkpoint_chain at seq >= 2 requires cp_prev"))?;
    let prev_txid = f.str_of("cp_prev_txid").unwrap_or_default();
    let prev = ctx.anchor(prev, prev_txid)?;
    let k = c.seq;
    if prev.cp.seq + 1 != k || c.prev_checkpoint_id != Some(prev.cp.object_id) || c.prev_log_outpoint != Outpoint::new(prev.txid.as_str(), 1) {
        return not_fraud("cp_prev is not the immediate predecessor of cp_next");
    }
    let peaks: Vec<Hash32> = f.arr_of("peaks").iter().filter_map(|p| p.as_str().and_then(sl_core::hex32)).collect();
    if peaks.len() != f.arr_of("peaks").len() {
        return not_fraud("peaks malformed");
    }
    verify_peaks(&peaks, k - 2, &prev.cp.checkpoints_root).map_err(|e| frame_invalid(format!("peaks do not decompose cp_prev.checkpoints_root: {e}")))?;
    let leaf = checkpoint_leaf(k - 1, &prev.cp.object_id);
    let expected = append_rfc9162_leaf(&peaks, k - 2, &leaf).map_err(|e| frame_invalid(format!("append: {e}")))?;
    if expected != c.checkpoints_root {
        return Ok("4-append");
    }
    if c.cumulative_entries_count != prev.cp.cumulative_entries_count + c.batch_count {
        return Ok("4-cumulative");
    }
    not_fraud("cp_next extends cp_prev correctly")
}

fn mode23(ctx: &mut Ctx<'_>, f: &Value, mode: FraudMode, pred_id: Option<Hash32>, chain: &[Value], journal: Option<&FencedJournal>, budget: &mut Budget) -> RResult<&'static str> {
    let cp_b = parse_cp(f.get("cp_b"), "cp_b")?;
    ctx.bind_own(&cp_b, "cp_b")?;
    let cp_a = match f.get("cp_a") {
        Some(v) => {
            let a = parse_cp(Some(v), "cp_a")?;
            if a.role != ctx.role {
                return frame_err("cp_a.role != fraud.role");
            }
            if a.log_id == ctx.log_id {
                ctx.bind_own(&a, "cp_a")?;
            }
            Some(a)
        }
        None => None,
    };
    auth_lineage(ctx, &cp_b, pred_id, chain, journal, budget)?;
    ctx.recompute(&cp_b, "cp_b")?;
    let issuer = (cp_b.issuer_name.clone(), cp_b.issuer_registration.clone());
    if let Some(a) = &cp_a {
        if a.log_id == ctx.log_id {
            ctx.recompute(a, "cp_a")?;
        } else if !ctx.lineage.contains(&a.log_id) {
            return frame_err("cp_a belongs neither to fraud.log_id nor to an authenticated predecessor");
        }
        if (a.issuer_name.as_str(), &a.issuer_registration) != (issuer.0.as_str(), &issuer.1) {
            return frame_err("cp_a issuer differs from the log issuer");
        }
    }
    let a = match cp_a {
        Some(a) => Some(ctx.anchor(a, f.str_of("cp_a_txid").unwrap_or_default())?),
        None => None,
    };
    let b = ctx.anchor(cp_b, f.str_of("cp_b_txid").unwrap_or_default())?;
    let head = ctx.head_of(&b);
    let scope = LogScope::new(&head);
    // cp_a is cp_b or an ancestor (same log via checkpoints_proof, or a predecessor log).
    if let Some(a) = &a {
        if a.cp.log_id == ctx.log_id && a.cp.seq > b.cp.seq {
            return frame_err("cp_a is after cp_b");
        }
        scope.prove_member(&a.cp, f.get("checkpoints_proof"))?;
    }
    let iss = (issuer.0.as_str(), &issuer.1);
    match mode {
        FraudMode::RevocationOmission => omission(ctx, f, &scope, a.as_ref().expect("schema requires cp_a"), &b, iss),
        _ => reversion(ctx, f, &scope, a.as_ref(), &b, iss),
    }
}

fn omission(ctx: &Ctx<'_>, f: &Value, scope: &LogScope<'_>, a: &FraudCp, b: &FraudCp, iss: (&str, &Outpoint)) -> RResult<&'static str> {
    let rev = record_of(ctx.cfg, f.get("revocation"), "revocation", None)?;
    if rev.kind != RecordKind::Revocation || rev.log_id != a.cp.log_id || !record_bound(ctx, iss, &rev, &rev.denial_key) {
        return not_fraud("revocation is not a record of the log at cp_a");
    }
    check_batch_inclusion(f.get("batch_proof"), LogEntryKind::Revocation, &rev.content_addr, &a.cp.batch_root)?;
    match verify_log_signer(ctx.view, ctx.cfg, &rev.issuer, &rev.env, &rev.role, a.height, None) {
        Ok(()) => {}
        Err(r) if CONCLUSIVE.contains(&r.code) => return not_fraud(format!("revocation is not validly signed at h_a ({r})")),
        Err(r) => return Err(r),
    }
    let st = smt_of(f.get("smt_proof"), "smt_proof", &rev.denial_key, &b.cp.denials_root)?;
    let SmtState::Included(v) = st else { return Ok("2a") };
    let rec_b = record_of(ctx.cfg, f.get("rec_b"), "rec_b", Some(&v))?;
    // SPEC-GAP LOGS-G8
    let inc = match f.get("rec_b_inclusion") {
        Some(i) => {
            let ic = verify_rec_b_inclusion(ctx, scope, &rec_b, i)?;
            let seq_a = if a.cp.log_id == ctx.log_id { Some(a.cp.seq) } else { None };
            if seq_a.is_some_and(|s| ic.seq < s) || ic.seq > b.cp.seq {
                return frame_err("rec_b_inclusion seq outside [seq_a, seq_b]");
            }
            Some(ic)
        }
        None => None,
    };
    if !record_bound(ctx, iss, &rec_b, &rev.denial_key) {
        if rec_b.state_seq < rev.state_seq && !ctx.in_lineage(&rec_b.log_id) {
            return not_fraud("stale rec_b outside the authenticated log lineage");
        }
        return Ok("2c-binding");
    }
    if rec_b.state_seq < rev.state_seq {
        return Ok("2b");
    }
    let (lo, hi) = match &inc {
        Some(i) => (i.height, i.height),
        // SPEC-GAP LOGS-G6: the interval includes h_a itself.
        None => (a.height.min(b.height), b.height),
    };
    if signature_valid_somewhere(ctx, &rec_b, lo, hi)? {
        return not_fraud("cp_b holds a valid record at state_seq >= revocation.state_seq");
    }
    Ok("2c")
}

fn initial_entry_ok(ctx: &Ctx<'_>, iss: (&str, &Outpoint), r: &StateRecord, key: &str) -> bool {
    r.kind == RecordKind::Revocation && r.state_seq == 1 && r.env.get("payload").and_then(|p| p.str_of("type")) == Some(REVOCATION_TYPE) && record_bound(ctx, iss, r, key)
}

fn reversion(ctx: &Ctx<'_>, f: &Value, scope: &LogScope<'_>, a: Option<&FraudCp>, b: &FraudCp, iss: (&str, &Outpoint)) -> RResult<&'static str> {
    let proof_b = f.get("smt_proof_b").ok_or_else(|| frame_invalid("smt_proof_b missing"))?;
    let key = proof_b.str_of("key_str").unwrap_or_default().to_string();
    let st_b = smt_of(Some(proof_b), "smt_proof_b", &key, &b.cp.denials_root)?;
    // Optional rec_b_inclusion (rule (i): verified whenever supplied).
    let rec_b = match st_b {
        SmtState::Included(v) => Some(record_of(ctx.cfg, f.get("rec_b"), "rec_b", Some(&v))?),
        SmtState::Absent => None,
    };
    let inc = match (f.get("rec_b_inclusion"), &rec_b) {
        (Some(i), Some(r)) => Some(verify_rec_b_inclusion(ctx, scope, r, i)?),
        (Some(_), None) => return frame_err("rec_b_inclusion without an included rec_b"),
        _ => None,
    };
    match a {
        None => {
            // Genesis variant: cp_b.seq == 1 without predecessor.
            if b.cp.seq != 1 || b.cp.predecessor_log_id.is_some() {
                return frame_err("illegal_reversion without cp_a requires a genesis seq == 1 cp_b");
            }
            let r = rec_b.ok_or_else(|| frame_invalid("genesis illegal_reversion requires an included rec_b"))?;
            if !initial_entry_ok(ctx, iss, &r, &key) {
                return Ok("3-genesis-invariant");
            }
            let hi = inc.as_ref().map(|i| i.height).unwrap_or(b.height);
            if signature_valid_somewhere(ctx, &r, 0, hi)? {
                return not_fraud("genesis entry is a valid initial revocation");
            }
            Ok("3-genesis-signature")
        }
        Some(a) => {
            let st_a = smt_of(f.get("smt_proof_a"), "smt_proof_a", &key, &a.cp.denials_root)?;
            let same_log = a.cp.log_id == ctx.log_id;
            if same_log && a.cp.seq >= b.cp.seq {
                return frame_err("illegal_reversion requires seq_a < seq_b");
            }
            // Rule (ii): when may signature fraud be evaluated?
            let adjacent = same_log && b.cp.seq == a.cp.seq + 1;
            let inc_ok = match &inc {
                Some(i) if same_log => {
                    if !(a.cp.seq < i.seq && i.seq <= b.cp.seq) {
                        return frame_err("rec_b_inclusion seq_intro must satisfy seq_a < seq_intro <= seq_b");
                    }
                    true
                }
                Some(i) => {
                    if !(1 <= i.seq && i.seq <= b.cp.seq) {
                        return frame_err("rec_b_inclusion seq_intro must satisfy 1 <= seq_intro <= seq_b");
                    }
                    true
                }
                None => false,
            };
            let may_eval_sig = adjacent || b.cp.seq == 1 && b.cp.predecessor_log_id.is_none() || inc_ok;
            // SPEC-GAP LOGS-G6: policies active over [h_a, h_intro] (h_a inclusive).
            let (lo, hi) = (a.height, inc.as_ref().map(|i| i.height).unwrap_or(b.height));
            let lo = lo.min(hi);
            match st_a {
                SmtState::Absent => {
                    if f.get("rec_a").is_some() {
                        return frame_err("rec_a supplied for an absent slot");
                    }
                    let r = rec_b.ok_or_else(|| frame_invalid("absent-slot illegal_reversion requires an included rec_b"))?;
                    if !initial_entry_ok(ctx, iss, &r, &key) {
                        return Ok("3-absent-invariant");
                    }
                    if !may_eval_sig {
                        return not_fraud("signature fraud not evaluable (non-adjacent without rec_b_inclusion)");
                    }
                    if signature_valid_somewhere(ctx, &r, lo, hi)? {
                        return not_fraud("absent-slot entry is a valid initial revocation");
                    }
                    Ok("3-absent-signature")
                }
                SmtState::Included(va) => {
                    let rec_a = record_of(ctx.cfg, f.get("rec_a"), "rec_a", Some(&va))?;
                    let Some(rb) = rec_b else { return Ok("3a") };
                    if rb.content_addr == rec_a.content_addr {
                        return not_fraud("unchanged SMT leaf");
                    }
                    if rb.state_seq <= rec_a.state_seq {
                        return Ok("3b");
                    }
                    if rb.state_seq == rec_a.state_seq + 1 && rb.prev_record_id != Some(rec_a.content_addr) {
                        return Ok("3c");
                    }
                    if !may_eval_sig {
                        return not_fraud("signature fraud not evaluable (non-adjacent without rec_b_inclusion)");
                    }
                    if !record_bound(ctx, iss, &rb, &key) {
                        return Ok("3d-binding");
                    }
                    if signature_valid_somewhere(ctx, &rb, lo, hi)? {
                        return not_fraud("rec_b is a valid successor record");
                    }
                    Ok("3d")
                }
            }
        }
    }
}
