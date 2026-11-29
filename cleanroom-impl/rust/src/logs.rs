//! `0x14 LOG_CHECKPOINT` transparency / denial logs (SPEC-05 §6, SL-CONT-012).
//!
//! Three entry points share one verifier core:
//! - [`verify_log_checkpoint`]: one confirmed checkpoint (optionally as the current log head,
//!   with reorg-safe `log-head` persistence in the `FencedJournal`);
//! - [`verify_log_tracked`]: a `log_tracked` item (credential / notary act / release / later
//!   Gatekeeper tickets) against a presenter-supplied `log_ctx`;
//! - [`verify_log_fraud`]: the 3-mode `seallink-log-fraud/1` proof.
//!
//! Every place where the vectors forced a choice the spec does not state is listed in
//! `gaps/logs.md` (`L-xx` markers below).

use crate::chain::{self, Chain};
use crate::hash::{content_addr, hex, is_hex64, object_id, sha256, tagged, tagged_parts, unhex, unhex32, H32};
use crate::issuer::{verify_issuer_role_at_height, IssuerCheck};
use crate::journal::Journal;
use crate::json::{jcs, Map, Value};
use crate::merkle;
use crate::script::{self, Frame};
use crate::verifier::{Code, VCfg};
use crate::wire;
use std::collections::BTreeSet;

const F: Code = "CHAIN_FRAME_INVALID";
const COMPROMISED: Code = "LOG_COMPROMISED";

/// `P2A` anchor script, never a `0x14` continuation.
pub const P2A_SPK: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];
pub const MAX_PREDECESSOR_HOPS: usize = 64;
pub const CHECKPOINT_TYPE: &str = "seallink-log-checkpoint/1";
pub const REVOCATION_TYPE: &str = "seallink-log-revocation/1";
pub const REINSTATEMENT_TYPE: &str = "seallink-log-reinstatement/1";
pub const FRAUD_TYPE: &str = "seallink-log-fraud/1";

pub const ENTRY_ISSUE: u8 = 0x01;
pub const ENTRY_REVOCATION: u8 = 0x02;
pub const ENTRY_REINSTATEMENT: u8 = 0x03;

// ---------------------------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------------------------

/// `H_tag("seallink-log-entry/1", kind_byte || content_addr)`.
pub fn log_entry_digest(kind: u8, content_addr: &H32) -> H32 {
    tagged_parts("seallink-log-entry/1", &[&[kind], content_addr])
}

/// `batch_root` of a checkpoint with `batch_count == 0`.
pub fn batch_empty_root() -> H32 {
    tagged("seallink-batch-empty/1", b"")
}

/// `checkpoint_state_id = SHA256(JCS(cp.payload minus prev_log_outpoint))`.
pub fn checkpoint_state_id(payload: &Value) -> H32 {
    let mut p = payload.clone();
    p.remove("prev_log_outpoint");
    sha256(&jcs(&p))
}

/// Immutable `log_id` (SPEC-05 §6 item 1). The predecessor pair is included strictly together.
#[allow(clippy::too_many_arguments)]
pub fn compute_log_id(
    network: &str,
    genesis: &str,
    role: &str,
    issuer_name: &str,
    issuer_registration: &Value,
    genesis_seal_outpoint: &Value,
    predecessor: Option<(&str, &H32)>,
) -> H32 {
    let mut m = Map::new();
    m.insert("genesis".into(), Value::s(genesis));
    let mut op = Map::new();
    op.insert("txid".into(), genesis_seal_outpoint.get("txid").cloned().unwrap_or(Value::Null));
    op.insert("vout".into(), genesis_seal_outpoint.get("vout").cloned().unwrap_or(Value::Null));
    m.insert("genesis_seal_outpoint".into(), Value::Obj(op));
    m.insert("issuer_name".into(), Value::s(issuer_name));
    m.insert("issuer_registration".into(), issuer_registration.clone());
    m.insert("network".into(), Value::s(network));
    m.insert("role".into(), Value::s(role));
    if let Some((p, dr)) = predecessor {
        m.insert("predecessor_log_id".into(), Value::s(p));
        m.insert("predecessor_terminal_denials_root".into(), Value::s(&hex(dr)));
    }
    tagged("seallink-log-id/1", &jcs(&Value::Obj(m)))
}

/// `ClosureSubject(subject_kind = "log", log_id, role)`.
pub fn log_subject(log_id: &str, role: &str) -> Value {
    let mut m = Map::new();
    m.insert("subject_kind".into(), Value::s("log"));
    m.insert("log_id".into(), Value::s(log_id));
    m.insert("role".into(), Value::s(role));
    Value::Obj(m)
}

fn outpoint(v: Option<&Value>) -> Option<(String, u64)> {
    let v = v?;
    Some((v.str_at("txid")?.to_string(), v.u64_at("vout")?))
}

fn outpoint_value(txid: &str, vout: u64) -> Value {
    let mut m = Map::new();
    m.insert("txid".into(), Value::s(txid));
    m.insert("vout".into(), Value::Int(vout));
    Value::Obj(m)
}

fn same(a: &Value, b: &Value) -> bool {
    jcs(a) == jcs(b)
}

/// Errors of an embedded proof element (predecessor hop, `prev_checkpoint`, record inclusion)
/// collapse to `CHAIN_FRAME_INVALID`; closures, journal faults and transient / incomplete
/// observations propagate unchanged.
fn proof_err(e: Code) -> Code {
    match e {
        "LOG_COMPROMISED" | "CRED_ISSUER_CLOSED" | "JOURNAL_LOST" | "JOURNAL_FENCED" | "NAME_HISTORY_UNAVAILABLE"
        | "CHAIN_UNHEALTHY" | "ORIGIN_STATUS_INCOMPLETE" => e,
        _ => F,
    }
}

/// Signature / policy failures that count as conclusive for fraud evaluation (§6 item 4).
fn conclusive(e: Code) -> bool {
    matches!(
        e,
        "WIRE_SIGNATURE" | "NAME_OWNER_MISMATCH" | "NAME_ROLE_CHANGED" | "CRED_ISSUER_CLOSED" | "NAME_NOT_FOUND" | "NAME_VALUE_INVALID"
    )
}

// ---------------------------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------------------------

/// An authenticated confirmed checkpoint.
#[derive(Clone, Debug)]
pub struct Cp {
    pub txid: String,
    pub height: u64,
    pub seq: u64,
    pub log_id: String,
    pub role: String,
    pub terminal: bool,
    /// Terminal with `handover_next_policy` (on-chain handover seal at vout 1).
    pub handover: bool,
    pub payload: Value,
    pub object_id: H32,
    pub content_addr: H32,
    pub state_id: H32,
    pub batch_root: H32,
    pub denials_root: H32,
    pub checkpoints_root: H32,
    pub batch_count: u64,
    pub cumulative: u64,
}

#[derive(Clone, Debug)]
pub struct LogIdent {
    pub log_id: String,
    pub role: String,
    pub issuer_name: String,
    pub issuer_registration: Value,
    pub genesis_seal_outpoint: Value,
    pub predecessor_log_id: Option<String>,
}

/// Identity fields of a checkpoint payload (also the shape of the fraud-proof header).
pub fn ident_of(p: &Value) -> Result<LogIdent, Code> {
    Ok(LogIdent {
        log_id: p.str_at("log_id").ok_or(F)?.to_string(),
        role: p.str_at("role").ok_or(F)?.to_string(),
        issuer_name: p.path_str("issuer.name").ok_or(F)?.to_string(),
        issuer_registration: p.path("issuer.registration").cloned().ok_or(F)?,
        genesis_seal_outpoint: p.get("genesis_seal_outpoint").cloned().ok_or(F)?,
        predecessor_log_id: p.str_at("predecessor_log_id").map(|s| s.to_string()),
    })
}

/// One log of an authenticated handover lineage.
#[derive(Clone, Debug)]
pub struct LogNode {
    pub log_id: String,
    pub role: String,
    pub issuer_name: String,
    pub issuer_registration: Value,
    /// `None` for logs known only from a persisted terminal `log-head`.
    pub genesis_seal_outpoint: Option<Value>,
    pub predecessor_log_id: Option<String>,
    /// Authenticated terminal `denials_root` of the predecessor log.
    pub pred_term_dr: Option<H32>,
    /// Presenter-supplied authenticated terminal checkpoint (predecessor logs only).
    pub terminal: Option<Cp>,
    /// Persisted terminal `journal.log_heads[log_id]` (predecessor logs only).
    pub journal_head: Option<Value>,
}

impl LogNode {
    fn from_ident(i: &LogIdent) -> LogNode {
        LogNode {
            log_id: i.log_id.clone(),
            role: i.role.clone(),
            issuer_name: i.issuer_name.clone(),
            issuer_registration: i.issuer_registration.clone(),
            genesis_seal_outpoint: Some(i.genesis_seal_outpoint.clone()),
            predecessor_log_id: i.predecessor_log_id.clone(),
            pred_term_dr: None,
            terminal: None,
            journal_head: None,
        }
    }
}

/// `nodes[0]` is the target log, `nodes[i + 1]` the authenticated predecessor of `nodes[i]`.
#[derive(Clone, Debug)]
pub struct Lineage {
    pub nodes: Vec<LogNode>,
}

impl Lineage {
    pub fn find(&self, log_id: &str) -> Option<usize> {
        self.nodes.iter().position(|n| n.log_id == log_id)
    }
    pub fn ids(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.log_id.clone()).collect()
    }
}

#[derive(Clone, Debug, Default)]
pub struct CheckpointArgs<'a> {
    /// Verify as the current log head (freshness + journal `log-head`).
    pub is_head: bool,
    pub genesis_seal: Option<&'a Value>,
    pub prev_checkpoint: Option<&'a Value>,
    pub prev_checkpoint_txid: Option<&'a str>,
    /// Nearest-first `[{checkpoint, checkpoint_txid}]` terminal checkpoints of predecessor logs.
    pub predecessor_chain: Option<&'a Value>,
    pub required_depth: Option<u64>,
}

/// The item side of a `log_tracked` verification.
#[derive(Clone, Debug)]
pub struct TrackedItem<'a> {
    /// `cred | notary | release`.
    pub role: &'a str,
    /// `item.payload.log_id`.
    pub log_id: &'a str,
    /// The item's `RoleIssuerPin`.
    pub issuer: &'a Value,
    /// `content_addr(item)`; the batch leaf is `0x01 || content_addr`.
    pub content_addr: H32,
    /// Denial key checked in the head `denials_root`, e.g. `cred:<id>|*`.
    pub denial_key: String,
}

#[derive(Clone, Debug)]
pub struct LogPolicy<'a> {
    pub expected_log_id: Option<&'a str>,
    pub heartbeat_max_blocks: Option<u64>,
    pub allow_reinstatement: bool,
    pub required_depth: Option<u64>,
}

/// Result of a successful `log_tracked` verification.
#[derive(Clone, Debug)]
pub struct Tracked {
    /// `h_anchor = h_cp`: confirmation height of the including checkpoint.
    pub h_cp: u64,
    pub h_head: u64,
    pub head_log_id: String,
    pub head_seq: u64,
    pub head_txid: String,
    /// Head log followed by its authenticated predecessors.
    pub lineage: Vec<String>,
    /// The key was reinstated (admitted because `allow_reinstatement`).
    pub reinstated: bool,
}

// ---------------------------------------------------------------------------------------------
// Verifier core
// ---------------------------------------------------------------------------------------------

pub struct LogVerifier<'a> {
    pub cfg: &'a VCfg<'a>,
    pub chain: &'a Value,
    ch: Chain<'a>,
    /// `max(required_depth, operator_min_depth, 1)`.
    pub eff_depth: u64,
    /// Remaining cumulative cold-walk budget (`max_total_0x14_steps`).
    pub steps_left: u64,
}

impl<'a> LogVerifier<'a> {
    pub fn new(cfg: &'a VCfg<'a>, chain: &'a Value, required_depth: Option<u64>) -> LogVerifier<'a> {
        LogVerifier {
            cfg,
            chain,
            ch: Chain::new(chain),
            eff_depth: required_depth.unwrap_or(1).max(cfg.operator_min_depth).max(1),
            steps_left: cfg.max_total_0x14_steps,
        }
    }

    /// Confirmed height of a tx. L-01: unlike `Chain::confirmed_height`, a `block_hash` hint is
    /// NOT cross-checked against `chain.blocks` (the log vectors carry hints that are absent
    /// from `blocks` yet must admit).
    fn tx_height(&self, txid: &str) -> Option<u64> {
        let h = self.ch.tx(txid)?.u64_at("confirmed_height")?;
        if h == 0 || h > self.ch.tip_height() {
            return None;
        }
        Some(h)
    }

    fn out_spk(&self, txid: &str, vout: u64) -> Option<Vec<u8>> {
        self.ch.output(txid, vout)?.str_at("script_pubkey_hex").and_then(unhex)
    }

    /// Commitment of the single zero-value `0x14` frame of a tx, which MUST sit at vout 0.
    fn frame_0x14(&self, tx: &Value) -> Result<Option<H32>, Code> {
        let misplaced = tx
            .arr_at("opreturns")
            .map(|l| {
                l.iter().any(|o| {
                    o.str_at("script_pubkey_hex").and_then(unhex).map(|b| script::is_slnk(&b)).unwrap_or(false)
                        && o.u64_at("vout").map(|v| v != 0).unwrap_or(false)
                })
            })
            .unwrap_or(false);
        let vout0_other = tx
            .get("outputs")
            .and_then(|o| o.get("0"))
            .map(|o0| !o0.str_at("script_pubkey_hex").and_then(unhex).map(|b| script::is_slnk(&b)).unwrap_or(false))
            .unwrap_or(false);
        match chain::single_slnk_frame(self.cfg, tx)? {
            Some(Frame::Known {
                action: 0x14, commitment, ..
            }) => {
                if misplaced || vout0_other {
                    return Err(F);
                }
                Ok(Some(commitment))
            }
            _ => Ok(None),
        }
    }

    /// Confirmed `0x14` anchor committing `content_addr(cp)` at sufficient depth.
    fn anchor(&self, txid: &str, ca: &H32) -> Result<u64, Code> {
        const M: Code = "CRED_ANCHOR_MISSING";
        let tx = self.ch.tx(txid).ok_or(M)?;
        let h = self.tx_height(txid).ok_or(M)?;
        match self.frame_0x14(tx)? {
            Some(c) if c == *ca => {}
            _ => return Err(M),
        }
        if self.ch.depth_of(h) < self.eff_depth {
            return Err("CHAIN_DEPTH_INSUFFICIENT");
        }
        Ok(h)
    }

    /// Canonical `0x14` output layout (§6 item 2).
    fn check_layout(&self, txid: &str, p: &Value) -> Result<(), Code> {
        let tx = self.ch.tx(txid).ok_or(F)?;
        let vouts: Vec<u64> = tx
            .get("outputs")
            .and_then(|o| o.as_obj())
            .map(|m| m.keys().filter_map(|k| k.parse().ok()).collect())
            .unwrap_or_default();
        let o1 = self.out_spk(txid, 1);
        let terminal = p.bool_at("terminal") == Some(true);
        let continuation = if terminal {
            p.get("handover_next_policy")
        } else {
            p.get("next_log_policy")
        };
        match continuation {
            Some(pol) => {
                let comp = script::compile_policy(pol).map_err(|_| F)?;
                match o1 {
                    Some(s) if s == comp.script_pubkey && s != P2A_SPK => Ok(()),
                    _ => Err(F),
                }
            }
            None => {
                if !terminal {
                    return Err(F);
                }
                // permanent end-of-life: OP_RETURN only, or + P2A at vout 1 (+ change at vout 2)
                if vouts.iter().any(|v| *v >= 3) {
                    return Err(F);
                }
                match o1 {
                    None => {
                        if vouts.iter().any(|v| *v == 2) {
                            Err(F)
                        } else {
                            Ok(())
                        }
                    }
                    Some(s) => {
                        if s == P2A_SPK {
                            Ok(())
                        } else {
                            Err(F)
                        }
                    }
                }
            }
        }
    }

    fn node_log_id(&self, n: &LogNode) -> Option<H32> {
        let gso = n.genesis_seal_outpoint.as_ref()?;
        let pred = match (&n.predecessor_log_id, &n.pred_term_dr) {
            (Some(p), Some(dr)) => Some((p.as_str(), dr)),
            (None, None) => None,
            _ => return None,
        };
        Some(compute_log_id(
            &self.cfg.pinned_network,
            &self.cfg.pinned_genesis,
            &n.role,
            &n.issuer_name,
            &n.issuer_registration,
            gso,
            pred,
        ))
    }

    /// Authenticate the handover chain of a log iteratively, bottom-up, exactly once (§6 item 1
    /// and item 2 "Authenticated log handover"), and bind `log_id` unconditionally.
    pub fn build_lineage(&mut self, id: &LogIdent, pred_chain: Option<&Value>, journal: Option<&Journal>) -> Result<Lineage, Code> {
        let entries: &[Value] = match pred_chain {
            None => &[],
            Some(Value::Arr(a)) => a.as_slice(),
            Some(_) => return Err(F),
        };
        if entries.len() > MAX_PREDECESSOR_HOPS {
            return Err(F);
        }
        let mut head = LogNode::from_ident(id);
        let first_pred = match &id.predecessor_log_id {
            None => {
                // a genesis (non-handover) log carries no predecessor chain at all
                if !entries.is_empty() {
                    return Err(F);
                }
                match self.node_log_id(&head) {
                    Some(x) if hex(&x) == id.log_id => {}
                    _ => return Err(F),
                }
                return Ok(Lineage { nodes: vec![head] });
            }
            Some(p) => p.clone(),
        };
        enum Hop<'x> {
            Presented(&'x Value, &'x str),
            Persisted(Value),
        }
        // top-down discovery: presenter-supplied terminal checkpoints first, then persisted
        // terminal log-heads (L-05: persisted ancestors are walked and counted too)
        let mut hops: Vec<(String, Hop)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        seen.insert(id.log_id.clone());
        let mut cur = first_pred;
        let mut ci = 0usize;
        loop {
            if hops.len() >= MAX_PREDECESSOR_HOPS {
                return Err(F);
            }
            if !seen.insert(cur.clone()) {
                return Err(F); // cycle
            }
            if journal.map(|j| j.log_closure(&cur).is_some()).unwrap_or(false) {
                return Err(COMPROMISED);
            }
            let next: Option<String>;
            if ci < entries.len() {
                let e = &entries[ci];
                ci += 1;
                let cp = e.get("checkpoint").filter(|c| c.is_obj()).ok_or(F)?;
                let txid = e.str_at("checkpoint_txid").ok_or(F)?;
                let p = cp.get("payload").filter(|c| c.is_obj()).ok_or(F)?;
                if p.str_at("log_id") != Some(cur.as_str()) {
                    return Err(F);
                }
                next = p.str_at("predecessor_log_id").map(|s| s.to_string());
                hops.push((cur.clone(), Hop::Presented(cp, txid)));
            } else if let Some(lh) = journal.and_then(|j| j.log_heads.get(&cur)) {
                if lh.bool_at("terminal") != Some(true) {
                    return Err(F);
                }
                next = lh.str_at("predecessor_log_id").map(|s| s.to_string());
                hops.push((cur.clone(), Hop::Persisted(lh.clone())));
            } else {
                return Err(F); // unauthenticated handover
            }
            match next {
                Some(n) => cur = n,
                None => break,
            }
        }
        if ci != entries.len() {
            return Err(F); // trailing unused hops
        }
        // bottom-up authentication
        let mut rev: Vec<LogNode> = Vec::new();
        let mut below: Option<H32> = None;
        for (log_id, hop) in hops.iter().rev() {
            let node = match hop {
                Hop::Persisted(lh) => {
                    let dr = lh.str_at("denials_root").and_then(unhex32).ok_or(F)?;
                    let n = LogNode {
                        log_id: log_id.clone(),
                        role: lh.str_at("role").unwrap_or("").to_string(),
                        issuer_name: lh.str_at("issuer_name").unwrap_or("").to_string(),
                        issuer_registration: lh.get("issuer_registration").cloned().unwrap_or(Value::Null),
                        genesis_seal_outpoint: None,
                        predecessor_log_id: lh.str_at("predecessor_log_id").map(|s| s.to_string()),
                        pred_term_dr: below,
                        terminal: None,
                        journal_head: Some(lh.clone()),
                    };
                    below = Some(dr);
                    n
                }
                Hop::Presented(cp, txid) => {
                    let p = cp.get("payload").ok_or(F)?;
                    let mut n = LogNode::from_ident(&ident_of(p)?);
                    n.pred_term_dr = below;
                    let c = self.authenticate(cp, txid, &n, None, true).map_err(proof_err)?;
                    if !c.terminal || !c.handover {
                        return Err(F);
                    }
                    check_invariants(&c, &n, None)?;
                    below = Some(c.denials_root);
                    n.terminal = Some(c);
                    n
                }
            };
            rev.push(node);
        }
        rev.reverse();
        head.pred_term_dr = below;
        let mut nodes = vec![head];
        nodes.extend(rev);
        // successor <-> predecessor linkage: same role and (issuer.name, issuer.registration),
        // and the successor's genesis seal IS the predecessor's on-chain handover seal
        for i in 1..nodes.len() {
            let (succ, pred) = (&nodes[i - 1], &nodes[i]);
            if succ.role != pred.role || succ.issuer_name != pred.issuer_name || !same(&succ.issuer_registration, &pred.issuer_registration) {
                return Err(F);
            }
            if let Some(gso) = &succ.genesis_seal_outpoint {
                let want = match &pred.terminal {
                    Some(t) => Some(outpoint_value(&t.txid, 1)),
                    None => pred.journal_head.as_ref().and_then(|lh| lh.get("handover_next_outpoint").cloned()),
                };
                match want {
                    Some(w) if same(&w, gso) => {}
                    _ => return Err(F),
                }
            }
        }
        match self.node_log_id(&nodes[0]) {
            Some(x) if hex(&x) == id.log_id => {}
            _ => return Err(F),
        }
        Ok(Lineage { nodes })
    }

    /// Authenticate one confirmed checkpoint of `node`'s log: wire, chain pin, unconditional
    /// `log_id` binding, `0x14` anchor + depth, canonical layout, `link.<role>` signature and
    /// `0x0b` cutoff at its own height, and (optionally) the single-use-seal chain walk.
    /// Content invariants (roots / counters) are NOT judged here: fraud proofs need to
    /// authenticate checkpoints that violate them.
    pub fn authenticate(&mut self, cp: &Value, txid: &str, node: &LogNode, stop: Option<&Value>, walk: bool) -> Result<Cp, Code> {
        let wc = wire::WireCfg {
            expected_type: Some(CHECKPOINT_TYPE),
            ..self.cfg.wire()
        };
        wire::verify_object_wire(&wc, cp)?;
        let p = cp.get("payload").filter(|x| x.is_obj()).ok_or(F)?;
        if p.str_at("network") != Some(self.cfg.pinned_network.as_str()) || p.str_at("genesis") != Some(self.cfg.pinned_genesis.as_str()) {
            return Err("CHAIN_MISMATCH");
        }
        let idn = ident_of(p)?;
        if idn.log_id != node.log_id
            || idn.role != node.role
            || idn.issuer_name != node.issuer_name
            || !same(&idn.issuer_registration, &node.issuer_registration)
            || idn.predecessor_log_id != node.predecessor_log_id
        {
            return Err(F);
        }
        match &node.genesis_seal_outpoint {
            Some(g) if same(g, &idn.genesis_seal_outpoint) => {}
            _ => return Err(F),
        }
        match self.node_log_id(node) {
            Some(x) if hex(&x) == idn.log_id => {}
            _ => return Err(F),
        }
        let ca = content_addr(cp);
        let height = self.anchor(txid, &ca)?;
        self.check_layout(txid, p)?;
        let chk = IssuerCheck {
            issuer_pin: p.get("issuer").ok_or(F)?,
            role: &idn.role,
            resolve_at_tip: false,
            anchor_height: height,
            rebind_resolved: false,
        };
        verify_issuer_role_at_height(self.cfg, self.chain, &chk, Some(cp), None)?;
        let terminal = p.bool_at("terminal") == Some(true);
        let c = Cp {
            txid: txid.to_string(),
            height,
            seq: p.u64_at("seq").ok_or(F)?,
            log_id: idn.log_id.clone(),
            role: idn.role.clone(),
            terminal,
            handover: terminal && p.has("handover_next_policy"),
            payload: p.clone(),
            object_id: object_id(cp),
            content_addr: ca,
            state_id: checkpoint_state_id(p),
            batch_root: p.str_at("batch_root").and_then(unhex32).ok_or(F)?,
            denials_root: p.str_at("denials_root").and_then(unhex32).ok_or(F)?,
            checkpoints_root: p.str_at("checkpoints_root").and_then(unhex32).ok_or(F)?,
            batch_count: p.u64_at("batch_count").ok_or(F)?,
            cumulative: p.u64_at("cumulative_entries_count").ok_or(F)?,
        };
        if walk {
            self.walk(&c, node, stop)?;
        }
        Ok(c)
    }

    /// Iterative explicit-stack single-use-seal chain induction back to `genesis_seal_outpoint`
    /// (or to the persisted `ex_head.next_log_outpoint`), under the cumulative step budget.
    /// Every hop is exactly one checkpoint, so the outpoint spent by `cp_s` was created by
    /// `cp_{s-1}` and only `cp_1` may spend the genesis seal (L-06).
    fn walk(&mut self, c: &Cp, node: &LogNode, stop: Option<&Value>) -> Result<(), Code> {
        let gso = outpoint(node.genesis_seal_outpoint.as_ref()).ok_or(F)?;
        let plo = outpoint(c.payload.get("prev_log_outpoint")).ok_or(F)?;
        let tx = self.ch.tx(&c.txid).ok_or(F)?;
        let spends = tx
            .arr_at("inputs")
            .map(|ins| {
                ins.iter()
                    .any(|i| i.str_at("prev_txid") == Some(plo.0.as_str()) && i.u64_at("prev_vout") == Some(plo.1))
            })
            .unwrap_or(false);
        if !spends {
            return Err(F);
        }
        // the seal was spent by another transaction
        if let Some(sp) = self.ch.output(&plo.0, plo.1).and_then(|o| o.str_at("spent_by_txid")) {
            if sp != c.txid {
                return Err(F);
            }
        }
        let stop_at: Option<((String, u64), u64)> = stop
            .filter(|ex| ex.u64_at("max_seq").map(|m| c.seq > m).unwrap_or(false))
            .and_then(|ex| Some((outpoint(ex.get("next_log_outpoint"))?, ex.u64_at("max_seq")?)));
        let mut stack: Vec<((String, u64), u64)> = vec![(plo, c.seq)];
        let mut visited: BTreeSet<String> = BTreeSet::new();
        while let Some((op, spender_seq)) = stack.pop() {
            if op == gso {
                if spender_seq == 1 {
                    return Ok(());
                }
                continue;
            }
            if let (Some((sop, max)), Some(ex)) = (&stop_at, stop) {
                if op == *sop && spender_seq == *max + 1 {
                    if ex.bool_at("terminal") == Some(true) {
                        return Err(F);
                    }
                    let comp = script::compile_policy(ex.get("next_log_policy").unwrap_or(&Value::Null)).map_err(|_| F)?;
                    return match self.out_spk(&op.0, op.1) {
                        Some(s) if s == comp.script_pubkey => Ok(()),
                        _ => Err(F),
                    };
                }
            }
            if spender_seq < 2 || op.1 != 1 {
                continue;
            }
            if !visited.insert(op.0.clone()) {
                continue;
            }
            if self.steps_left == 0 {
                return Err(F);
            }
            self.steps_left -= 1;
            let t = match self.ch.tx(&op.0) {
                Some(t) => t,
                None => continue,
            };
            if self.tx_height(&op.0).is_none() {
                continue;
            }
            if !matches!(self.frame_0x14(t), Ok(Some(_))) {
                continue;
            }
            match self.out_spk(&op.0, 1) {
                Some(s) if s != P2A_SPK => {}
                _ => continue,
            }
            if let Some(ins) = t.arr_at("inputs") {
                for i in ins {
                    if let (Some(pt), Some(pv)) = (i.str_at("prev_txid"), i.u64_at("prev_vout")) {
                        stack.push(((pt.to_string(), pv), spender_seq - 1));
                    }
                }
            }
        }
        Err(F)
    }

    /// Head freshness with maturing-successor grace (§6 item 2).
    fn head_fresh(&self, c: &Cp) -> Result<(), Code> {
        if c.terminal && !c.handover {
            return Ok(());
        }
        let spenders = self.ch.spenders(&c.txid, 1);
        // a spend hint naming a transaction outside the view is a spend by an unknown tx
        if let Some(hint) = self.ch.output(&c.txid, 1).and_then(|o| o.str_at("spent_by_txid")) {
            if !spenders.iter().any(|(sid, _)| *sid == hint) {
                return Err(F);
            }
        }
        if spenders.is_empty() {
            // absent from the UTXO set (or hinted spent) without a known spending tx
            if self.ch.marked_spent(&c.txid, 1) {
                return Err(F);
            }
            return Ok(());
        }
        for (sid, stx) in spenders {
            if !matches!(self.frame_0x14(stx), Ok(Some(_))) {
                return Err(F); // non-0x14 spend
            }
            match self.tx_height(sid) {
                Some(h) => {
                    if self.ch.depth_of(h) >= self.eff_depth {
                        return Err(F); // matured successor: superseded head
                    }
                }
                None => {
                    // neither confirmed nor live in the mempool: no known successor at all
                    if stx.bool_at("in_mempool") != Some(true) && stx.bool_at("mempool") != Some(true) {
                        return Err(F);
                    }
                }
            }
        }
        Ok(())
    }

    fn check_genesis_seal(&self, seal: &Value, node: &LogNode) -> Result<(), Code> {
        let gso = outpoint(node.genesis_seal_outpoint.as_ref()).ok_or(F)?;
        if outpoint(Some(seal)) != Some(gso.clone()) {
            return Err(F);
        }
        let comp = script::compile_policy(seal.get("script_policy").unwrap_or(&Value::Null)).map_err(|_| F)?;
        match self.out_spk(&gso.0, gso.1) {
            Some(s) if script::trailing_spk(&s) == comp.script_pubkey => Ok(()),
            _ => Err(F),
        }
    }

    /// Reorg-safe `log-head` persistence and same-`seq` equivocation detection (§6 item 2).
    fn observe_head(&self, j: &mut Journal, c: &Cp, node: &LogNode, ex: Option<&Value>) -> Result<(), Code> {
        if let Some(ex) = ex {
            let max = ex.u64_at("max_seq").unwrap_or(0);
            if c.seq < max {
                return Err(F); // stale, non-closing
            }
            if c.seq == max {
                if ex.str_at("checkpoint_state_id") != Some(hex(&c.state_id).as_str()) {
                    j.close(
                        self.cfg,
                        log_subject(&c.log_id, &c.role),
                        COMPROMISED,
                        self.ch.now(),
                        Some(self.ch.tip_height()),
                    )?;
                    return Err(COMPROMISED);
                }
                if ex.str_at("checkpoint_txid") == Some(c.txid.as_str()) {
                    return Ok(()); // idempotent re-verification
                }
                // identical state re-anchored (reorg / honest RBF): fall through and update
            } else {
                if ex.bool_at("terminal") == Some(true) {
                    return Err(F);
                }
                if c.seq == max + 1 {
                    let plo = c.payload.get("prev_log_outpoint");
                    if outpoint(plo) != outpoint(ex.get("next_log_outpoint")) || c.payload.str_at("prev_checkpoint_id") != ex.str_at("checkpoint_object_id") {
                        return Err(F);
                    }
                }
            }
        }
        let bh = self
            .ch
            .tx(&c.txid)
            .and_then(|t| t.str_at("block_hash"))
            .filter(|b| is_hex64(b))
            .ok_or("CHAIN_UNHEALTHY")?;
        let mut b = Map::new();
        b.insert("log_id".into(), Value::s(&c.log_id));
        b.insert("role".into(), Value::s(&c.role));
        b.insert("issuer_name".into(), Value::s(&node.issuer_name));
        b.insert("issuer_registration".into(), node.issuer_registration.clone());
        if let Some(p) = &node.predecessor_log_id {
            b.insert("predecessor_log_id".into(), Value::s(p));
        }
        b.insert("max_seq".into(), Value::Int(c.seq));
        b.insert("checkpoint_id".into(), Value::s(&hex(&c.content_addr)));
        b.insert("checkpoint_object_id".into(), Value::s(&hex(&c.object_id)));
        b.insert("checkpoint_state_id".into(), Value::s(&hex(&c.state_id)));
        b.insert("checkpoint_txid".into(), Value::s(&c.txid));
        b.insert("block_hash".into(), Value::s(bh));
        b.insert("confirmed_height".into(), Value::Int(c.height));
        b.insert("denials_root".into(), Value::s(&hex(&c.denials_root)));
        b.insert("checkpoints_root".into(), Value::s(&hex(&c.checkpoints_root)));
        b.insert("terminal".into(), Value::Bool(c.terminal));
        if !c.terminal {
            b.insert("next_log_outpoint".into(), outpoint_value(&c.txid, 1));
            b.insert("next_log_policy".into(), c.payload.get("next_log_policy").cloned().unwrap_or(Value::Null));
        } else if c.handover {
            b.insert("handover_next_outpoint".into(), outpoint_value(&c.txid, 1));
            b.insert(
                "handover_next_policy".into(),
                c.payload.get("handover_next_policy").cloned().unwrap_or(Value::Null),
            );
        }
        j.append(self.cfg, "log-head", Value::Obj(b))
    }

    /// Full checkpoint verification; returns the authenticated lineage and checkpoint.
    pub fn verify_checkpoint(&mut self, cp: &Value, txid: &str, args: &CheckpointArgs, journal: Option<&mut Journal>) -> Result<(Lineage, Cp), Code> {
        let wc = wire::WireCfg {
            expected_type: Some(CHECKPOINT_TYPE),
            ..self.cfg.wire()
        };
        wire::verify_object_wire(&wc, cp)?;
        let p = cp.get("payload").filter(|x| x.is_obj()).ok_or(F)?;
        if p.str_at("network") != Some(self.cfg.pinned_network.as_str()) || p.str_at("genesis") != Some(self.cfg.pinned_genesis.as_str()) {
            return Err("CHAIN_MISMATCH");
        }
        let idn = ident_of(p)?;
        if journal.as_deref().map(|j| j.log_closure(&idn.log_id).is_some()).unwrap_or(false) {
            return Err(COMPROMISED);
        }
        let lin = self.build_lineage(&idn, args.predecessor_chain, journal.as_deref())?;
        let ex = journal.as_deref().and_then(|j| j.log_heads.get(&idn.log_id).cloned());
        let c = self.authenticate(cp, txid, &lin.nodes[0], ex.as_ref(), true)?;
        let prev = match (args.prev_checkpoint, args.prev_checkpoint_txid) {
            (Some(pc), Some(pt)) => Some(self.authenticate(pc, pt, &lin.nodes[0], None, false).map_err(proof_err)?),
            (None, None) => None,
            _ => return Err(F),
        };
        check_invariants(&c, &lin.nodes[0], prev.as_ref())?;
        if let Some(gs) = args.genesis_seal {
            self.check_genesis_seal(gs, &lin.nodes[0])?;
        }
        if args.is_head {
            self.head_fresh(&c)?;
            if let Some(j) = journal {
                self.observe_head(j, &c, &lin.nodes[0], ex.as_ref())?;
            }
        }
        Ok((lin, c))
    }

    /// A checkpoint referenced inside a proof: reuse the already authenticated head / terminal
    /// checkpoint when it is the same object, authenticate it against its lineage log otherwise.
    fn resolve_cp(&mut self, lin: &Lineage, head: &Cp, cp: &Value, txid: &str) -> Result<Cp, Code> {
        let lid = cp.path_str("payload.log_id").ok_or(F)?;
        let idx = lin.find(lid).ok_or(F)?;
        let ca = content_addr(cp);
        if idx == 0 && head.txid == txid && head.content_addr == ca {
            return Ok(head.clone());
        }
        if let Some(t) = &lin.nodes[idx].terminal {
            if t.txid == txid && t.content_addr == ca {
                return Ok(t.clone());
            }
        }
        self.authenticate(cp, txid, &lin.nodes[idx], None, true)
    }

    fn name_update_heights(&self, pin: &Value) -> Vec<u64> {
        let name = pin.str_at("name").unwrap_or("");
        let reg = pin.get("registration");
        let mut out = Vec::new();
        let mut scan = |rec: &Value| {
            if let Some(r) = reg {
                if !rec.get("registration").map(|x| same(x, r)).unwrap_or(false) {
                    return;
                }
            }
            if let Some(us) = rec.arr_at("updates") {
                out.extend(us.iter().filter_map(|u| u.u64_at("confirmed_height")));
            }
        };
        if let Some(r) = self.chain.get("names").and_then(|n| n.get(name)) {
            scan(r);
        }
        if let Some(a) = self.chain.get("name_registrations").and_then(|n| n.get(name)).and_then(|a| a.as_arr()) {
            for r in a {
                scan(r);
            }
        }
        out
    }

    /// Evaluation heights covering every `(owner_policy, link.<role>)` state active across
    /// `[lo, hi]` (L-17: the state active AT `lo` is included).
    fn policy_window(&self, pin: &Value, lo: u64, hi: u64) -> Vec<u64> {
        let ups = self.name_update_heights(pin);
        let first = ups.iter().min().copied();
        let mut hs: BTreeSet<u64> = BTreeSet::new();
        hs.insert(lo.min(hi));
        hs.insert(hi);
        for h in ups {
            if h > lo && h <= hi {
                hs.insert(h);
            }
        }
        hs.into_iter().filter(|h| first.map(|f| *h >= f).unwrap_or(true)).collect()
    }

    /// `Ok(true)`: the record verifies under a policy active at one of `heights`;
    /// `Ok(false)`: it fails conclusively at every height; `Err`: transient / incomplete.
    fn record_sig_valid(&self, rec: &Value, role: &str, heights: &[u64]) -> Result<bool, Code> {
        let pin = match rec.path("payload.issuer") {
            Some(p) => p,
            None => return Ok(false),
        };
        for h in heights {
            let chk = IssuerCheck {
                issuer_pin: pin,
                role,
                resolve_at_tip: false,
                anchor_height: *h,
                rebind_resolved: false,
            };
            match verify_issuer_role_at_height(self.cfg, self.chain, &chk, Some(rec), None) {
                Ok(_) => return Ok(true),
                Err(e) if conclusive(e) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// Structural validity of an SMT state record for `(role, key)` inside the lineage.
    fn record_struct_ok(&self, rec: &Value, lin: &Lineage, role: &str, key: &str) -> bool {
        let p = match rec.get("payload") {
            Some(p) => p,
            None => return false,
        };
        p.str_at("role") == Some(role)
            && p.str_at("denial_key") == Some(key)
            && p.str_at("log_id").map(|l| lin.find(l).is_some()).unwrap_or(false)
            && p.path_str("issuer.name") == Some(lin.nodes[0].issuer_name.as_str())
            && p.path("issuer.registration").map(|r| same(r, &lin.nodes[0].issuer_registration)).unwrap_or(false)
            && p.str_at("network") == Some(self.cfg.pinned_network.as_str())
            && p.str_at("genesis") == Some(self.cfg.pinned_genesis.as_str())
    }

    /// `StateRecordInclusion`: the record entered `batch_root` (`0x02` / `0x03`) of a checkpoint
    /// of the lineage at or before `head`. Returns the introducing checkpoint.
    fn record_inclusion(&mut self, lin: &Lineage, head: &Cp, rec: &Value, inc: &Value) -> Result<Cp, Code> {
        let cp = inc.get("checkpoint").filter(|c| c.is_obj()).ok_or(F)?;
        let txid = inc.str_at("checkpoint_txid").ok_or(F)?;
        let bp = inc.get("batch_proof").filter(|c| c.is_obj()).ok_or(F)?;
        let c = self.resolve_cp(lin, head, cp, txid).map_err(proof_err)?;
        prove_in_lineage(lin, head, &c, inc.opt("checkpoints_proof"))?;
        let kind = record_kind(rec).ok_or(F)?;
        check_batch_proof(bp, &log_entry_digest(kind, &content_addr(rec)), &c.batch_root)?;
        Ok(c)
    }
}

/// Entry kind byte of a state record.
pub fn record_kind(rec: &Value) -> Option<u8> {
    match rec.path_str("payload.type") {
        Some(REVOCATION_TYPE) => Some(ENTRY_REVOCATION),
        Some(REINSTATEMENT_TYPE) => Some(ENTRY_REINSTATEMENT),
        _ => None,
    }
}

/// Content invariants of one checkpoint (three roots, counters, handover denials inheritance).
fn check_invariants(c: &Cp, node: &LogNode, prev: Option<&Cp>) -> Result<(), Code> {
    let p = &c.payload;
    if c.batch_count == 0 && c.batch_root != batch_empty_root() {
        return Err(F);
    }
    if c.seq == 1 {
        if c.checkpoints_root != merkle::ckpt_empty() || c.cumulative != c.batch_count {
            return Err(F);
        }
        if p.has("prev_checkpoint_id") {
            return Err(F);
        }
        match (&node.predecessor_log_id, &node.pred_term_dr) {
            (Some(_), Some(dr)) => {
                if p.str_at("predecessor_terminal_denials_root") != Some(hex(dr).as_str()) || c.denials_root != *dr {
                    return Err(F);
                }
            }
            (None, None) => {
                if p.has("predecessor_terminal_denials_root") {
                    return Err(F);
                }
            }
            _ => return Err(F),
        }
    } else {
        let pid = p.str_at("prev_checkpoint_id").and_then(unhex32).ok_or(F)?;
        if p.has("predecessor_terminal_denials_root") {
            return Err(F);
        }
        if c.seq == 2 && c.checkpoints_root != merkle::ckpt_leaf(0, &pid) {
            return Err(F);
        }
        if let Some(pv) = prev {
            if pv.log_id != c.log_id || pv.seq + 1 != c.seq || pv.terminal || pv.object_id != pid {
                return Err(F);
            }
            if outpoint(p.get("prev_log_outpoint")) != Some((pv.txid.clone(), 1)) {
                return Err(F);
            }
            if c.cumulative != pv.cumulative + c.batch_count {
                return Err(F);
            }
            // the previous root is a single peak exactly when its tree size is a power of two
            let size = c.seq - 2;
            if size.count_ones() == 1 {
                let leaf = merkle::ckpt_leaf(size, &pid);
                match merkle::append_peaks(&[pv.checkpoints_root], size, &leaf) {
                    Some(pk) if merkle::root_from_peaks(&pk) == c.checkpoints_root => {}
                    _ => return Err(F),
                }
            }
        }
    }
    Ok(())
}

/// `cp` is the anchor checkpoint of its lineage log (`head` for the target log, the terminal
/// checkpoint for a predecessor log) or is proven inside that anchor's RFC 9162
/// `checkpoints_root` at `leaf_index = seq - 1`, `tree_size = anchor.seq - 1`.
fn prove_in_lineage(lin: &Lineage, head: &Cp, cp: &Cp, proof: Option<&Value>) -> Result<(), Code> {
    let idx = lin.find(&cp.log_id).ok_or(F)?;
    let (a_seq, a_oid, a_root) = if idx == 0 {
        (head.seq, head.object_id, head.checkpoints_root)
    } else if let Some(t) = &lin.nodes[idx].terminal {
        (t.seq, t.object_id, t.checkpoints_root)
    } else if let Some(lh) = &lin.nodes[idx].journal_head {
        (
            lh.u64_at("max_seq").ok_or(F)?,
            lh.str_at("checkpoint_object_id").and_then(unhex32).ok_or(F)?,
            lh.str_at("checkpoints_root").and_then(unhex32).ok_or(F)?,
        )
    } else {
        return Err(F);
    };
    if cp.seq == a_seq {
        return if cp.object_id == a_oid { Ok(()) } else { Err(F) };
    }
    if cp.seq > a_seq || cp.seq == 0 {
        return Err(F);
    }
    let pr = proof.filter(|x| x.is_obj()).ok_or(F)?;
    let (li, ts) = (pr.u64_at("leaf_index").ok_or(F)?, pr.u64_at("tree_size").ok_or(F)?);
    if li != cp.seq - 1 || ts != a_seq - 1 {
        return Err(F);
    }
    let mut path = Vec::new();
    for h in pr.arr_at("hashes").ok_or(F)? {
        path.push(h.as_str().and_then(unhex32).ok_or(F)?);
    }
    match merkle::rfc9162_inclusion(&merkle::ckpt_leaf(cp.seq - 1, &cp.object_id), li, ts, &path) {
        Some(r) if r == a_root => Ok(()),
        _ => Err(F),
    }
}

fn check_batch_proof(bp: &Value, leaf: &H32, root: &H32) -> Result<(), Code> {
    if bp.str_at("leaf_digest") != Some(hex(leaf).as_str()) || bp.str_at("root") != Some(hex(root).as_str()) {
        return Err(F);
    }
    match merkle::verify_wire_proof(bp) {
        Some(r) if r == *root => Ok(()),
        _ => Err(F),
    }
}

/// A verified canonical `SmtProof` against `root`.
struct Smt {
    key: String,
    /// `Some(value)` for `"included"`.
    value: Option<H32>,
}

fn check_smt(proof: &Value, root: &H32) -> Result<Smt, Code> {
    if !proof.is_obj() {
        return Err(F);
    }
    let key = proof.str_at("key_str").ok_or(F)?;
    if proof.str_at("root") != Some(hex(root).as_str()) {
        return Err(F);
    }
    let bitmap = proof.str_at("bitmap_hex").and_then(unhex32).ok_or(F)?;
    let mut sibs = Vec::new();
    for s in proof.arr_at("siblings").ok_or(F)? {
        sibs.push(s.as_str().and_then(unhex32).ok_or(F)?);
    }
    let value = match proof.str_at("state") {
        Some("included") => Some(proof.str_at("value").and_then(unhex32).ok_or(F)?),
        Some("absent") => {
            if proof.has("value") {
                return Err(F);
            }
            None
        }
        _ => return Err(F),
    };
    match merkle::smt_root_from_proof(&merkle::smt_key(key), value.as_ref(), &bitmap, &sibs) {
        Some(r) if r == *root => Ok(Smt {
            key: key.to_string(),
            value,
        }),
        _ => Err(F),
    }
}

// ---------------------------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------------------------

/// Wire pipeline of a standalone log object, its `(network, genesis)` pin and one consistent
/// chain observation, in that order.
fn precheck(cfg: &VCfg, chain: &Value, obj: &Value, ty: &str, header: Option<&Value>) -> Result<(), Code> {
    let wc = wire::WireCfg {
        expected_type: Some(ty),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, obj)?;
    let h = header.ok_or(F)?;
    if h.str_at("network") != Some(cfg.pinned_network.as_str()) || h.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return Err("CHAIN_MISMATCH");
    }
    chain::check_chain_observation(cfg, chain, cfg.risk_class)
}

/// `verify_log_checkpoint(...)` (RUNNERS.md §4.5).
pub fn verify_log_checkpoint(cfg: &VCfg, chain: &Value, cp: &Value, txid: &str, args: &CheckpointArgs, journal: Option<&mut Journal>) -> Result<Cp, Code> {
    precheck(cfg, chain, cp, CHECKPOINT_TYPE, cp.get("payload"))?;
    let mut v = LogVerifier::new(cfg, chain, args.required_depth);
    v.verify_checkpoint(cp, txid, args, journal).map(|(_, c)| c)
}

/// State of one denial key in the head `denials_root`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Absent,
    /// `"included"` at a valid `seallink-log-revocation/1`.
    Revoked,
    /// `"included"` at a valid `seallink-log-reinstatement/1`.
    Reinstated,
}

/// An authenticated current log head with its handover lineage: the reusable building block
/// for every `log_tracked` consumer (credentials, notary acts, releases, Gatekeeper tickets).
/// The caller has already established one consistent chain observation.
pub struct LogSession<'a> {
    v: LogVerifier<'a>,
    pub lineage: Lineage,
    pub head: Cp,
}

impl<'a> LogSession<'a> {
    /// Authenticate `head` as the current log head (freshness, ancestor seal chain, handover
    /// `predecessor_chain`, durable closures, journal `log-head` observation).
    pub fn open(
        cfg: &'a VCfg<'a>,
        chain: &'a Value,
        head: &Value,
        head_txid: &str,
        predecessor_chain: Option<&Value>,
        required_depth: Option<u64>,
        journal: Option<&mut Journal>,
    ) -> Result<LogSession<'a>, Code> {
        if !head.is_obj() {
            return Err(F);
        }
        let mut v = LogVerifier::new(cfg, chain, required_depth);
        let args = CheckpointArgs {
            is_head: true,
            predecessor_chain,
            required_depth,
            ..Default::default()
        };
        let (lineage, head) = v.verify_checkpoint(head, head_txid, &args, journal)?;
        Ok(LogSession { v, lineage, head })
    }

    /// `log_id` is the head log or an authenticated predecessor in its handover chain
    /// (the `expected_log_id` shadow-log pin).
    pub fn has_log(&self, log_id: &str) -> bool {
        self.lineage.find(log_id).is_some()
    }

    /// The item entered `batch_root` (`0x01 || content_addr`) of `checkpoint`, which is the head
    /// / a predecessor terminal checkpoint or is proven under it by `checkpoints_proof`.
    /// Returns the including checkpoint (`h_anchor = h_cp = .height`).
    pub fn inclusion(
        &mut self,
        item: &TrackedItem,
        checkpoint: &Value,
        checkpoint_txid: &str,
        batch_proof: Option<&Value>,
        checkpoints_proof: Option<&Value>,
    ) -> Result<Cp, Code> {
        // the item belongs to the head log or to an authenticated predecessor of it, and was
        // issued by that log's issuer under that log's role
        let idx = self.lineage.find(item.log_id).ok_or(F)?;
        let node = &self.lineage.nodes[idx];
        if node.role != item.role
            || item.issuer.str_at("name") != Some(node.issuer_name.as_str())
            || !item.issuer.get("registration").map(|r| same(r, &node.issuer_registration)).unwrap_or(false)
        {
            return Err(F);
        }
        if !checkpoint.is_obj() || checkpoint.path_str("payload.log_id") != Some(item.log_id) {
            return Err(F);
        }
        let incl = self.v.resolve_cp(&self.lineage, &self.head, checkpoint, checkpoint_txid)?;
        prove_in_lineage(&self.lineage, &self.head, &incl, checkpoints_proof)?;
        let bp = batch_proof.filter(|b| b.is_obj()).ok_or(F)?;
        check_batch_proof(bp, &log_entry_digest(ENTRY_ISSUE, &item.content_addr), &incl.batch_root)?;
        Ok(incl)
    }

    /// Heartbeat freshness of the head; it stops only at a permanent end-of-life terminal.
    pub fn heartbeat(&self, max_blocks: Option<u64>) -> Result<(), Code> {
        if let Some(max) = max_blocks {
            let eol = self.head.terminal && !self.head.handover;
            if !eol && self.v.ch.tip_height().saturating_sub(self.head.height) > max {
                return Err("CRED_WINDOW_CLOSED"); // L-12 / L-13
            }
        }
        Ok(())
    }

    /// Canonical SMT denial proof of `key` against the head `denials_root`. An `"included"`
    /// leaf must commit a valid state record of the lineage, signed under `link.<role>` (and
    /// before any `0x0b` cutoff) at its introducing checkpoint height (`state_record_inclusion`)
    /// or at `h_head`.
    pub fn denial(
        &mut self,
        role: &str,
        key: &str,
        smt_proof: Option<&Value>,
        state_record: Option<&Value>,
        state_record_inclusion: Option<&Value>,
    ) -> Result<Denial, Code> {
        let smt = check_smt(smt_proof.ok_or(F)?, &self.head.denials_root)?;
        if smt.key != key {
            return Err(F);
        }
        let value = match smt.value {
            Some(x) => x,
            None => {
                return if state_record.is_some() { Err(F) } else { Ok(Denial::Absent) };
            }
        };
        let rec = state_record.filter(|r| r.is_obj()).ok_or(F)?;
        if content_addr(rec) != value {
            return Err(F); // L-14
        }
        let kind = record_kind(rec).ok_or(F)?;
        let ty = if kind == ENTRY_REVOCATION { REVOCATION_TYPE } else { REINSTATEMENT_TYPE };
        let wc = wire::WireCfg {
            expected_type: Some(ty),
            ..self.v.cfg.wire()
        };
        wire::verify_object_wire(&wc, rec)?;
        if !self.v.record_struct_ok(rec, &self.lineage, role, key) {
            return Err(F);
        }
        let h_intro = match state_record_inclusion {
            Some(inc) => {
                if !inc.is_obj() {
                    return Err(F);
                }
                self.v.record_inclusion(&self.lineage, &self.head, rec, inc)?.height
            }
            None => self.head.height,
        };
        let chk = IssuerCheck {
            issuer_pin: rec.path("payload.issuer").ok_or(F)?,
            role,
            resolve_at_tip: false,
            anchor_height: h_intro,
            rebind_resolved: false,
        };
        verify_issuer_role_at_height(self.v.cfg, self.v.chain, &chk, Some(rec), None)?;
        Ok(if kind == ENTRY_REVOCATION { Denial::Revoked } else { Denial::Reinstated })
    }
}

/// Verify a `log_tracked` item against a presenter-supplied `log_ctx` (SPEC-05 §4.2 step 4 /
/// §5 item 3 step 2 / §7): inclusion at `h_anchor = h_cp`, ancestor chain, heartbeat, durable
/// log closure and the canonical SMT denial proof.
///
/// `log_ctx = {checkpoint, checkpoint_txid, batch_proof, checkpoints_proof?, head_checkpoint?,
/// head_checkpoint_txid?, smt_proof, state_record?, state_record_inclusion?,
/// predecessor_chain?}`; without `head_checkpoint` the including checkpoint is the head.
pub fn verify_log_tracked(
    cfg: &VCfg,
    chain: &Value,
    item: &TrackedItem,
    log_ctx: Option<&Value>,
    pol: &LogPolicy,
    journal: Option<&mut Journal>,
) -> Result<Tracked, Code> {
    // a fraud-closed log blocks 100% of its items, even without any proof material
    if journal.as_deref().map(|j| j.log_closure(item.log_id).is_some()).unwrap_or(false) {
        return Err(COMPROMISED);
    }
    let ctx = log_ctx.filter(|c| c.is_obj()).ok_or(F)?;
    let incl_env = ctx.get("checkpoint").filter(|c| c.is_obj()).ok_or(F)?;
    let incl_txid = ctx.str_at("checkpoint_txid").ok_or(F)?;
    let (head_env, head_txid) = match ctx.opt("head_checkpoint") {
        Some(h) => (h, ctx.str_at("head_checkpoint_txid").ok_or(F)?),
        None => (incl_env, incl_txid),
    };
    let mut s = LogSession::open(cfg, chain, head_env, head_txid, ctx.opt("predecessor_chain"), pol.required_depth, journal)?;
    if let Some(exp) = pol.expected_log_id {
        if !s.has_log(exp) {
            return Err(F);
        }
    }
    let incl = s.inclusion(item, incl_env, incl_txid, ctx.get("batch_proof"), ctx.opt("checkpoints_proof"))?;
    s.heartbeat(pol.heartbeat_max_blocks)?;
    let denial = s.denial(
        item.role,
        &item.denial_key,
        ctx.get("smt_proof"),
        ctx.opt("state_record"),
        ctx.opt("state_record_inclusion"),
    )?;
    // non-closing: zero durable closure, so a later reinstatement stays admissible
    if denial == Denial::Revoked || (denial == Denial::Reinstated && !pol.allow_reinstatement) {
        return Err("LOG_ENTRY_REVOKED");
    }
    Ok(Tracked {
        h_cp: incl.height,
        h_head: s.head.height,
        head_log_id: s.head.log_id.clone(),
        head_seq: s.head.seq,
        head_txid: s.head.txid.clone(),
        lineage: s.lineage.ids(),
        reinstated: denial == Denial::Reinstated,
    })
}

/// `verify_log_fraud(...)`: `Ok(())` means the fraud is completely proven and (when a journal
/// is supplied) the durable `ClosureSubject(log)` / `LOG_COMPROMISED` closure was written.
/// An unproven proof refuses `CHAIN_FRAME_INVALID` with ZERO journal mutations.
pub fn verify_log_fraud(cfg: &VCfg, chain: &Value, fraud: &Value, journal: Option<&mut Journal>) -> Result<(), Code> {
    precheck(cfg, chain, fraud, FRAUD_TYPE, Some(fraud))?;
    let mode = fraud.str_at("fraud_mode").ok_or(F)?;
    let (tk, tt) = if mode == "invalid_checkpoint_chain" {
        ("cp_next", "cp_next_txid")
    } else {
        ("cp_b", "cp_b_txid")
    };
    let target = fraud.get(tk).filter(|c| c.is_obj()).ok_or(F)?;
    let target_txid = fraud.str_at(tt).ok_or(F)?;
    // the fraud header names the log; the issuer identity is the target checkpoint's, bound
    // into `log_id` by the unconditional recomputation
    let idn = LogIdent {
        log_id: fraud.str_at("log_id").ok_or(F)?.to_string(),
        role: fraud.str_at("role").ok_or(F)?.to_string(),
        issuer_name: target.path_str("payload.issuer.name").ok_or(F)?.to_string(),
        issuer_registration: target.path("payload.issuer.registration").cloned().ok_or(F)?,
        genesis_seal_outpoint: fraud.get("genesis_seal_outpoint").cloned().ok_or(F)?,
        predecessor_log_id: fraud.str_at("predecessor_log_id").map(|s| s.to_string()),
    };
    let mut v = LogVerifier::new(cfg, chain, None);
    let lin = v.build_lineage(&idn, fraud.opt("predecessor_chain"), journal.as_deref())?;
    let cp_b = v.authenticate(target, target_txid, &lin.nodes[0], None, true)?;
    let proven = match mode {
        "revocation_omission" => fraud_omission(&mut v, &lin, &cp_b, fraud)?,
        "illegal_reversion" => fraud_reversion(&mut v, &lin, &cp_b, fraud)?,
        "invalid_checkpoint_chain" => fraud_chain(&mut v, &lin, &cp_b, fraud)?,
        _ => return Err(F),
    };
    if !proven {
        return Err(F);
    }
    if let Some(j) = journal {
        let ch = Chain::new(chain);
        j.close(cfg, log_subject(&idn.log_id, &idn.role), COMPROMISED, ch.now(), Some(ch.tip_height()))?;
    }
    Ok(())
}

/// A validated optional `rec_b_inclusion`: `(seq_intro, h_intro)`. Rule (i): it MUST belong to
/// the target `log_id`; anything malformed refuses the whole proof.
fn rec_b_inclusion(v: &mut LogVerifier, lin: &Lineage, cp_b: &Cp, fraud: &Value, rec_b: Option<&Value>) -> Result<Option<(u64, u64)>, Code> {
    let inc = match fraud.opt("rec_b_inclusion") {
        Some(i) => i,
        None => return Ok(None),
    };
    if !inc.is_obj() {
        return Err(F);
    }
    let rec = rec_b.ok_or(F)?;
    if inc.path_str("checkpoint.payload.log_id") != Some(cp_b.log_id.as_str()) {
        return Err(F);
    }
    let c = v.record_inclusion(lin, cp_b, rec, inc)?;
    Ok(Some((c.seq, c.height)))
}

/// Mode 2 `revocation_omission`.
fn fraud_omission(v: &mut LogVerifier, lin: &Lineage, cp_b: &Cp, fraud: &Value) -> Result<bool, Code> {
    let role = cp_b.role.clone();
    let cp_a_env = fraud.get("cp_a").filter(|c| c.is_obj()).ok_or(F)?;
    let cp_a = v.resolve_cp(lin, cp_b, cp_a_env, fraud.str_at("cp_a_txid").ok_or(F)?)?;
    // cp_b is cp_a or a descendant of it (same log or across the authenticated handover)
    prove_in_lineage(lin, cp_b, &cp_a, fraud.opt("checkpoints_proof"))?;
    let same_log = cp_a.log_id == cp_b.log_id;
    let rev = fraud.get("revocation").filter(|r| r.is_obj()).ok_or(F)?;
    if record_kind(rev) != Some(ENTRY_REVOCATION) {
        return Err(F);
    }
    let key = rev.path_str("payload.denial_key").ok_or(F)?.to_string();
    if !v.record_struct_ok(rev, lin, &role, &key) || rev.path_str("payload.log_id") != Some(cp_a.log_id.as_str()) {
        return Err(F);
    }
    let bp = fraud.get("batch_proof").filter(|b| b.is_obj()).ok_or(F)?;
    check_batch_proof(bp, &log_entry_digest(ENTRY_REVOCATION, &content_addr(rev)), &cp_a.batch_root)?;
    // only a revocation genuinely issued under link.<role> at h_a obliges later checkpoints
    if !v.record_sig_valid(rev, &role, &[cp_a.height])? {
        return Err(F);
    }
    let smt = check_smt(fraud.get("smt_proof").ok_or(F)?, &cp_b.denials_root)?;
    if smt.key != key {
        return Err(F);
    }
    let rec_b = fraud.opt("rec_b");
    let inc = rec_b_inclusion(v, lin, cp_b, fraud, rec_b)?;
    if let Some((seq_i, _)) = inc {
        // L-18: seq_a <= seq_intro <= seq_b (1 <= seq_intro for a cross-handover cp_a)
        if seq_i > cp_b.seq || (same_log && seq_i < cp_a.seq) {
            return Err(F);
        }
    }
    let value = match smt.value {
        None => return Ok(true), // (2a) absent
        Some(x) => x,
    };
    let rec_b = rec_b.filter(|r| r.is_obj()).ok_or(F)?;
    if content_addr(rec_b) != value {
        return Err(F);
    }
    if value == content_addr(rev) {
        return Ok(false); // the revocation itself is the committed state
    }
    if record_kind(rec_b).is_none() || !v.record_struct_ok(rec_b, lin, &role, &key) {
        return Ok(true); // issuer / role / log lineage fails conclusively
    }
    let (sb, sr) = (
        rec_b.path_u64("payload.state_seq").ok_or(F)?,
        rev.path_u64("payload.state_seq").ok_or(F)?,
    );
    if sb < sr {
        return Ok(true); // (2b) stale record
    }
    // (2c) newer record: fraud only when it fails conclusively
    let pin = rec_b.path("payload.issuer").ok_or(F)?;
    let heights = match inc {
        Some((_, h)) => v.policy_window(pin, cp_a.height.min(h), h),
        None => v.policy_window(pin, cp_a.height, cp_b.height),
    };
    Ok(!v.record_sig_valid(rec_b, &role, &heights)?)
}

/// Mode 3 `illegal_reversion`.
fn fraud_reversion(v: &mut LogVerifier, lin: &Lineage, cp_b: &Cp, fraud: &Value) -> Result<bool, Code> {
    let role = cp_b.role.clone();
    let smt_b = check_smt(fraud.get("smt_proof_b").ok_or(F)?, &cp_b.denials_root)?;
    let key = smt_b.key.clone();
    let rec_b = fraud.opt("rec_b");
    let inc = rec_b_inclusion(v, lin, cp_b, fraud, rec_b)?;
    // rec_b committed by cp_b (None when the slot is absent in cp_b)
    let committed_b: Option<&Value> = match smt_b.value {
        None => None,
        Some(val) => {
            let r = rec_b.filter(|r| r.is_obj()).ok_or(F)?;
            if content_addr(r) != val {
                return Err(F);
            }
            Some(r)
        }
    };
    // initial-entry invariants that need no signature evaluation
    let initial_struct_bad = |v: &LogVerifier, r: &Value| -> bool {
        record_kind(r) != Some(ENTRY_REVOCATION) || r.path_u64("payload.state_seq") != Some(1) || !v.record_struct_ok(r, lin, &role, &key)
    };
    let cp_a_env = match fraud.opt("cp_a") {
        None => {
            // genesis seq == 1 of a non-handover log: implicit predecessor SMT_EMPTY_ROOT
            if cp_b.seq != 1 || lin.nodes[0].predecessor_log_id.is_some() || fraud.opt("smt_proof_a").is_some() || fraud.opt("rec_a").is_some() {
                return Err(F);
            }
            let r = match committed_b {
                Some(r) => r,
                None => return Ok(false),
            };
            if initial_struct_bad(v, r) {
                return Ok(true);
            }
            if let Some((seq_i, _)) = inc {
                if seq_i != 1 {
                    return Err(F);
                }
            }
            // every policy active across [h_0, h_b]
            let h0 = outpoint(lin.nodes[0].genesis_seal_outpoint.as_ref())
                .and_then(|(t, _)| v.tx_height(&t))
                .unwrap_or(cp_b.height);
            let pin = r.path("payload.issuer").ok_or(F)?;
            let heights = v.policy_window(pin, h0.min(cp_b.height), cp_b.height);
            return Ok(!v.record_sig_valid(r, &role, &heights)?);
        }
        Some(c) => c,
    };
    if !cp_a_env.is_obj() {
        return Err(F);
    }
    let cp_a = v.resolve_cp(lin, cp_b, cp_a_env, fraud.str_at("cp_a_txid").ok_or(F)?)?;
    prove_in_lineage(lin, cp_b, &cp_a, fraud.opt("checkpoints_proof"))?;
    let same_log = cp_a.log_id == cp_b.log_id;
    if same_log && cp_a.seq >= cp_b.seq {
        return Err(F);
    }
    let smt_a = check_smt(fraud.get("smt_proof_a").ok_or(F)?, &cp_a.denials_root)?;
    if smt_a.key != key {
        return Err(F);
    }
    if let Some((seq_i, _)) = inc {
        // rule (ii): seq_a < seq_intro <= seq_b within log_id, 1 <= seq_intro <= seq_b across
        // a handover
        if seq_i > cp_b.seq || seq_i == 0 || (same_log && seq_i <= cp_a.seq) {
            return Err(F);
        }
    }
    // signature fraud may only be evaluated for adjacent same-log checkpoints or with a
    // validly verified rec_b_inclusion (anti-kill-switch rule (ii))
    let sig_window: Option<(u64, u64)> = match inc {
        Some((_, h)) => Some((cp_a.height.min(h), h)),
        None if same_log && cp_b.seq == cp_a.seq + 1 => Some((cp_a.height, cp_b.height)),
        None => None,
    };
    let sig_fraud = |v: &LogVerifier, r: &Value| -> Result<bool, Code> {
        match sig_window {
            Some((lo, hi)) => {
                let pin = r.path("payload.issuer").ok_or(F)?;
                let heights = v.policy_window(pin, lo, hi);
                Ok(!v.record_sig_valid(r, &role, &heights)?)
            }
            None => Ok(false),
        }
    };
    match smt_a.value {
        None => {
            // absent-slot transition
            if fraud.opt("rec_a").is_some() {
                return Err(F);
            }
            let r = match committed_b {
                Some(r) => r,
                None => return Ok(false),
            };
            // a record for another key / role / issuer / log lineage is invalid whenever it
            // entered the slot
            if record_kind(r).is_none() || !v.record_struct_ok(r, lin, &role, &key) {
                return Ok(true);
            }
            // L-20: `type` / `state_seq` are "initial-entry" invariants only when rec_b is
            // provably the FIRST record of the slot (adjacent checkpoints, or introduced right
            // after cp_a). Across a wider gap a lawful revoke(1) -> reinstate(2) is
            // indistinguishable, so it is never treated as fraud.
            let first_entry = same_log && (cp_b.seq == cp_a.seq + 1 || inc.map(|(s, _)| s == cp_a.seq + 1).unwrap_or(false));
            if first_entry && initial_struct_bad(v, r) {
                return Ok(true);
            }
            sig_fraud(v, r)
        }
        Some(val_a) => {
            let rec_a = fraud.get("rec_a").filter(|r| r.is_obj()).ok_or(F)?;
            if content_addr(rec_a) != val_a {
                return Err(F);
            }
            let r = match committed_b {
                Some(r) => r,
                None => return Ok(true), // (3a) deletion back to absent
            };
            if content_addr(r) == val_a {
                return Ok(false); // unchanged leaf
            }
            let (sa, sb) = (
                rec_a.path_u64("payload.state_seq").ok_or(F)?,
                r.path_u64("payload.state_seq").ok_or(F)?,
            );
            if sb <= sa {
                return Ok(true); // (3b) rollback / substitution
            }
            if sb == sa + 1 && r.path_str("payload.prev_record_id") != Some(hex(&val_a).as_str()) {
                return Ok(true); // (3c) broken adjacency
            }
            sig_fraud(v, r) // (3d)
        }
    }
}

/// Mode 4 `invalid_checkpoint_chain`.
fn fraud_chain(v: &mut LogVerifier, lin: &Lineage, cp_next: &Cp, fraud: &Value) -> Result<bool, Code> {
    let node = &lin.nodes[0];
    if cp_next.seq == 1 {
        if cp_next.checkpoints_root != merkle::ckpt_empty() || cp_next.cumulative != cp_next.batch_count {
            return Ok(true);
        }
        if let Some(dr) = &node.pred_term_dr {
            let claimed = cp_next.payload.str_at("predecessor_terminal_denials_root");
            if claimed != Some(hex(dr).as_str()) || cp_next.denials_root != *dr {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    let prev_env = fraud.get("cp_prev").filter(|c| c.is_obj()).ok_or(F)?;
    let prev = v.authenticate(prev_env, fraud.str_at("cp_prev_txid").ok_or(F)?, node, None, false)?;
    // cp_prev is THE predecessor on the single-use-seal chain
    if prev.seq + 1 != cp_next.seq || outpoint(cp_next.payload.get("prev_log_outpoint")) != Some((prev.txid.clone(), 1)) {
        return Err(F);
    }
    let size = cp_next.seq - 2;
    let mut peaks = Vec::new();
    if let Some(pk) = fraud.opt("peaks") {
        for h in pk.as_arr().ok_or(F)? {
            peaks.push(h.as_str().and_then(unhex32).ok_or(F)?);
        }
    }
    if peaks.len() != size.count_ones() as usize || merkle::root_from_peaks(&peaks) != prev.checkpoints_root {
        return Err(F);
    }
    let leaf = merkle::ckpt_leaf(size, &prev.object_id);
    let next_peaks = merkle::append_peaks(&peaks, size, &leaf).ok_or(F)?;
    Ok(merkle::root_from_peaks(&next_peaks) != cp_next.checkpoints_root || cp_next.cumulative != prev.cumulative + cp_next.batch_count)
}
