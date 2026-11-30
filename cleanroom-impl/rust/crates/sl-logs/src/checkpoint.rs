//! `seallink-log-checkpoint/1` (SPEC-05 §6 items 1–2, `SL-CONT-012`): parsing, `0x14` anchoring
//! and output layout, the three roots, issuer binding, the iterative `log_seal` single-use-seal
//! chain walk, and head freshness.

use crate::env::{check_chain_binding, confirmed_tx, depth, frame_err, frame_invalid, hex32_of, on_chain, outpoint_of, Budget, LogsConfig};
use crate::head::LogHead;
use sl_chain::{slnk_frame, ChainView, FencedJournal, Outpoint, Tx};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult, Refusal};
use sl_ledger::{is_p2a, ScriptPolicy, SlnkFrame};
use sl_merkle::log::{batch_empty_root, checkpoint_state_id, LogIdParams, LogPredecessor};
use sl_merkle::rfc9162;

/// Object type of a checkpoint.
pub const CHECKPOINT_TYPE: &str = "seallink-log-checkpoint/1";
/// `0x14 LOG_CHECKPOINT` action byte.
pub const ACTION_LOG_CHECKPOINT: u8 = 0x14;

/// A wire-valid, parsed `seallink-log-checkpoint/1`.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    /// The full signed envelope.
    pub env: Value,
    /// `checkpoint_id = content_addr(cp)`.
    pub checkpoint_id: Hash32,
    /// `object_id(cp.payload)`.
    pub object_id: Hash32,
    /// `checkpoint_state_id = SHA256(JCS(payload minus prev_log_outpoint))`.
    pub state_id: Hash32,
    pub network: String,
    pub genesis: String,
    pub role: String,
    /// `payload.issuer` (`RoleIssuerPin`).
    pub issuer: Value,
    pub issuer_name: String,
    pub issuer_registration: Outpoint,
    pub log_id: Hash32,
    pub genesis_seal_outpoint: Outpoint,
    pub seq: u64,
    pub prev_checkpoint_id: Option<Hash32>,
    pub predecessor_log_id: Option<Hash32>,
    pub predecessor_terminal_denials_root: Option<Hash32>,
    pub prev_log_outpoint: Outpoint,
    pub terminal: bool,
    pub next_log_policy: Option<Value>,
    pub handover_next_policy: Option<Value>,
    pub batch_count: u64,
    pub cumulative_entries_count: u64,
    pub batch_root: Hash32,
    pub denials_root: Hash32,
    pub checkpoints_root: Hash32,
}

impl Checkpoint {
    /// SPEC-01 §7 pipeline (`expected_type = seallink-log-checkpoint/1`) then [`Checkpoint::parse`].
    /// Refusals are the pipeline's `WIRE_*` codes.
    pub fn verify_wire(env: &Value, cfg: &LogsConfig) -> RResult<Checkpoint> {
        let opts = cfg.wire_options().expect_type(CHECKPOINT_TYPE);
        sl_wire::verify_wire_value(env, &opts).map_err(Refusal::from)?;
        Checkpoint::parse(env)
    }

    /// Parse an envelope that already passed the wire pipeline (`WIRE_MEMBER` if a member the
    /// schema guarantees is missing).
    pub fn parse(env: &Value) -> RResult<Checkpoint> {
        let p = env.get("payload").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "checkpoint without payload"))?;
        let bad = |m: &str| Refusal::new(codes::WIRE_MEMBER, format!("checkpoint payload.{m} missing or malformed"));
        let s = |k: &str| p.str_of(k).map(String::from).ok_or_else(|| bad(k));
        let h = |k: &str| hex32_of(p, k).ok_or_else(|| bad(k));
        let issuer = p.get("issuer").cloned().ok_or_else(|| bad("issuer"))?;
        Ok(Checkpoint {
            checkpoint_id: sl_core::content_addr(env),
            object_id: sl_core::object_id(env),
            state_id: checkpoint_state_id(p).map_err(|_| bad("payload"))?,
            network: s("network")?,
            genesis: s("genesis")?,
            role: s("role")?,
            issuer_name: issuer.str_of("name").map(String::from).ok_or_else(|| bad("issuer.name"))?,
            issuer_registration: outpoint_of(&issuer, "registration").ok_or_else(|| bad("issuer.registration"))?,
            issuer,
            log_id: h("log_id")?,
            genesis_seal_outpoint: outpoint_of(p, "genesis_seal_outpoint").ok_or_else(|| bad("genesis_seal_outpoint"))?,
            seq: p.u64_of("seq").ok_or_else(|| bad("seq"))?,
            prev_checkpoint_id: hex32_of(p, "prev_checkpoint_id"),
            predecessor_log_id: hex32_of(p, "predecessor_log_id"),
            predecessor_terminal_denials_root: hex32_of(p, "predecessor_terminal_denials_root"),
            prev_log_outpoint: outpoint_of(p, "prev_log_outpoint").ok_or_else(|| bad("prev_log_outpoint"))?,
            terminal: p.bool_of("terminal").ok_or_else(|| bad("terminal"))?,
            next_log_policy: p.get("next_log_policy").cloned(),
            handover_next_policy: p.get("handover_next_policy").cloned(),
            batch_count: p.u64_of("batch_count").ok_or_else(|| bad("batch_count"))?,
            cumulative_entries_count: p.u64_of("cumulative_entries_count").ok_or_else(|| bad("cumulative_entries_count"))?,
            batch_root: h("batch_root")?,
            denials_root: h("denials_root")?,
            checkpoints_root: h("checkpoints_root")?,
            env: env.clone(),
        })
    }

    /// The payload.
    pub fn payload(&self) -> &Value {
        sl_core::payload_of(&self.env)
    }
    /// Hex `log_id`.
    pub fn log_id_hex(&self) -> String {
        sl_core::to_hex(&self.log_id)
    }
    /// `true` for a handover terminal (`handover_next_policy` present).
    pub fn is_handover(&self) -> bool {
        self.terminal && self.handover_next_policy.is_some()
    }
    /// `true` iff `vout 1` carries a continuation seal (non-terminal or handover terminal).
    pub fn has_continuation(&self) -> bool {
        !self.terminal || self.handover_next_policy.is_some()
    }
    /// The continuation policy at `vout 1` (`next_log_policy` or `handover_next_policy`).
    pub fn continuation_policy(&self) -> Option<&Value> {
        if self.terminal {
            self.handover_next_policy.as_ref()
        } else {
            self.next_log_policy.as_ref()
        }
    }
    /// `(issuer.name, issuer.registration)`.
    pub fn issuer_id(&self) -> (&str, &Outpoint) {
        (&self.issuer_name, &self.issuer_registration)
    }

    /// `log_id` recomputed from this checkpoint's own fields and `predecessor` (the authenticated
    /// `(predecessor_log_id, pred_term_dr)` when the log hands over).
    pub fn expected_log_id(&self, predecessor: Option<(Hash32, Hash32)>) -> RResult<Hash32> {
        let bad = |m: &str| frame_invalid(format!("log_id preimage: {m} malformed"));
        let genesis = sl_core::hex32(&self.genesis).ok_or_else(|| bad("genesis"))?;
        let op = |o: &Outpoint| -> RResult<sl_merkle::log::Outpoint> { Ok(sl_merkle::log::Outpoint { txid: sl_core::hex32(&o.txid).ok_or_else(|| bad("outpoint"))?, vout: o.vout }) };
        let params = LogIdParams {
            genesis,
            genesis_seal_outpoint: op(&self.genesis_seal_outpoint)?,
            issuer_name: self.issuer_name.clone(),
            issuer_registration: op(&self.issuer_registration)?,
            network: self.network.clone(),
            role: self.role.clone(),
            predecessor: predecessor.map(|(log_id, terminal_denials_root)| LogPredecessor { log_id, terminal_denials_root }),
        };
        Ok(params.log_id())
    }

    /// Root invariants checkable from this checkpoint alone (`CHAIN_FRAME_INVALID`):
    /// `batch_count == 0 <=> batch_root == H_tag(batch-empty)`; at `seq == 1` the empty
    /// `checkpoints_root` and `cumulative_entries_count == batch_count`; at `seq == 2`
    /// `checkpoints_root == C_0 = leaf(1, prev_checkpoint_id)`; `cumulative >= batch_count`.
    pub fn check_roots(&self) -> RResult<()> {
        let empty_batch = batch_empty_root();
        if (self.batch_count == 0) != (self.batch_root == empty_batch) {
            return frame_err(format!("batch_count {} inconsistent with batch_root", self.batch_count));
        }
        if self.cumulative_entries_count < self.batch_count {
            return frame_err("cumulative_entries_count < batch_count");
        }
        if self.seq == 1 {
            if self.checkpoints_root != rfc9162::empty_root() {
                return frame_err("seq == 1 checkpoint with non-empty checkpoints_root");
            }
            if self.cumulative_entries_count != self.batch_count {
                return frame_err("seq == 1 checkpoint with cumulative_entries_count != batch_count");
            }
            if self.prev_log_outpoint != self.genesis_seal_outpoint {
                return frame_err("seq == 1 checkpoint must spend genesis_seal_outpoint");
            }
        } else if self.seq == 2 {
            let Some(prev) = self.prev_checkpoint_id else { return frame_err("seq >= 2 without prev_checkpoint_id") };
            if self.checkpoints_root != rfc9162::checkpoints_root(&[prev]) {
                return frame_err("seq == 2 checkpoints_root != C_0");
            }
        }
        if self.predecessor_terminal_denials_root.is_some() && self.predecessor_log_id.is_none() {
            return frame_err("predecessor_terminal_denials_root without predecessor_log_id");
        }
        Ok(())
    }
}

/// `(network, genesis)` binding of a checkpoint (`CHAIN_MISMATCH`).
pub fn check_object_chain_cp(view: &ChainView, cfg: &LogsConfig, cp: &Checkpoint) -> RResult<()> {
    check_chain_binding(view, cfg, Some(&cp.network), Some(&cp.genesis))
}

/// A checkpoint transaction confirmed on the active chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchored {
    pub txid: String,
    pub height: u64,
    pub depth: u64,
    pub block_hash: Option<String>,
}

/// The `0x14` frame of a transaction at `vout 0` (`Ok(None)` if the transaction carries no
/// `SLNK` frame or a frame of another action).
pub fn log_frame(tx: &Tx) -> RResult<Option<[u8; 32]>> {
    let Some(lf) = slnk_frame(tx)? else { return Ok(None) };
    match lf.frame {
        SlnkFrame::Standard { action: ACTION_LOG_CHECKPOINT, commitment, .. } => {
            if lf.vout != 0 {
                return frame_err(format!("tx {}: 0x14 OP_RETURN at vout {} (must be vout 0)", tx.txid, lf.vout));
            }
            if tx.outputs.contains_key(&0) {
                return frame_err(format!("tx {}: vout 0 is not the 0x14 OP_RETURN", tx.txid));
            }
            Ok(Some(commitment))
        }
        _ => Ok(None),
    }
}

/// `true` iff `tx` carries a well-formed `0x14` frame at `vout 0`.
pub fn is_log_tx(tx: &Tx) -> bool {
    matches!(log_frame(tx), Ok(Some(_)))
}

/// Locate and verify the anchoring transaction of `cp`: confirmed on the active chain
/// (`missing_code`, e.g. `CRED_ANCHOR_MISSING`), a single zero-value `0x14` frame at `vout 0`
/// committing `content_addr(cp)` (`CHAIN_FRAME_INVALID`), and depth
/// `>= max(required_depth, operator_min_depth)` (`CHAIN_DEPTH_INSUFFICIENT`).
pub fn anchor_checkpoint(view: &ChainView, cfg: &LogsConfig, cp: &Checkpoint, txid: &str, missing_code: &'static str) -> RResult<Anchored> {
    let tx = confirmed_tx(view, txid).ok_or_else(|| Refusal::new(missing_code, format!("checkpoint tx {txid} not confirmed on the active chain")))?;
    let commitment = log_frame(tx)?.ok_or_else(|| frame_invalid(format!("tx {txid} carries no 0x14 LOG_CHECKPOINT frame")))?;
    if commitment != cp.checkpoint_id {
        return frame_err(format!("tx {txid}: 0x14 commitment != content_addr(checkpoint)"));
    }
    let d = depth(view, tx);
    let eff = cfg.effective_depth();
    if d < eff {
        return refuse(codes::CHAIN_DEPTH_INSUFFICIENT, format!("checkpoint tx {txid} depth {d} < {eff}"));
    }
    Ok(Anchored { txid: txid.to_string(), height: tx.confirmed_height.unwrap_or(0), depth: d, block_hash: tx.block_hash.clone() })
}

/// Issuer binding of a log object (checkpoint or state record) at its own confirmation height
/// `h`: `issuer.owner_policy` against the writer-verified history at `h`, `link.<role>` equal to
/// the presented `role_policy`, signatures under it, and the `0x0b` cutoff at `h`.
pub fn verify_log_signer(view: &ChainView, cfg: &LogsConfig, issuer: &Value, env: &Value, role: &str, h: u64, journal: Option<&mut FencedJournal>) -> RResult<()> {
    let check = crate::signer::SignerCheck { pin: issuer, env, role, at: Some(h), compromise_height: h };
    crate::signer::verify_signer(view, cfg, &check, journal).map(|_| ())
}

fn policy_spk(v: &Value, what: &str) -> RResult<Vec<u8>> {
    let p = ScriptPolicy::from_json(v).map_err(|e| frame_invalid(format!("{what}: {e}")))?;
    Ok(p.compile().map_err(|e| frame_invalid(format!("{what}: {e}")))?.script_pubkey)
}

/// Canonical `0x14` output layout (SPEC-05 §6 item 2): non-terminal → `vout 1 ==
/// compile(next_log_policy)`; handover terminal → `vout 1 == compile(handover_next_policy)`
/// (never `P2A`); EOL terminal → no outputs besides `vout 0`, or `vout 1 = P2A` plus an optional
/// `vout 2` change output (`CHAIN_FRAME_INVALID`).
pub fn check_layout(view: &ChainView, cp: &Checkpoint, txid: &str) -> RResult<()> {
    let tx = view.tx(txid).ok_or_else(|| frame_invalid(format!("checkpoint tx {txid} unknown")))?;
    match cp.continuation_policy() {
        Some(pol) => {
            let out = tx.outputs.get(&1).ok_or_else(|| frame_invalid(format!("tx {txid}: continuation vout 1 missing")))?;
            let spk = out.script_pubkey.bytes().ok_or_else(|| frame_invalid(format!("tx {txid}: vout 1 script unreadable")))?;
            if is_p2a(spk) {
                return frame_err(format!("tx {txid}: P2A at vout 1 cannot continue a 0x14 log"));
            }
            if spk != policy_spk(pol, "continuation policy")?.as_slice() {
                return frame_err(format!("tx {txid}: vout 1 != compile(continuation policy)"));
            }
        }
        None => {
            let keys: Vec<u64> = tx.outputs.keys().copied().collect();
            let p2a_at_1 = tx.outputs.get(&1).and_then(|o| o.script_pubkey.bytes()).is_some_and(is_p2a);
            let ok = match keys.as_slice() {
                [] => true,
                [1] | [1, 2] => p2a_at_1,
                _ => false,
            };
            if !ok {
                return frame_err(format!("tx {txid}: end-of-life terminal checkpoint carries outputs {keys:?} (allowed: none, or vout 1 = P2A + optional vout 2)"));
            }
        }
    }
    Ok(())
}

/// Where the backwards `log_seal` walk ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalkEnd {
    /// Reached `genesis_seal_outpoint` after `hops` intermediate `0x14` transactions.
    Genesis { hops: u64 },
    /// Reached the persisted head's `next_log_outpoint` after `hops` transactions.
    Head { hops: u64 },
}

/// The input of `tx` that continues the log: the one spending `genesis`, `stop`, or a
/// `vout 1` of a `0x14` transaction.
fn continuation_input<'a>(view: &ChainView, tx: &'a Tx, genesis: &Outpoint, stop: Option<&Outpoint>) -> Option<&'a Outpoint> {
    let prevs: Vec<&Outpoint> = tx.inputs.iter().filter_map(|i| i.prev.as_ref()).collect();
    if let Some(p) = prevs.iter().find(|p| **p == genesis || Some(**p) == stop) {
        return Some(p);
    }
    prevs.iter().find(|p| p.vout == 1 && view.tx(&p.txid).is_some_and(is_log_tx)).copied().or_else(|| prevs.first().copied())
}

/// Iterative explicit-loop `log_seal` walk (SPEC-05 §6 item 2): the checkpoint transaction must
/// spend `prev_log_outpoint` (and be its recorded spender); every intermediate outpoint must be
/// `vout 1` of a confirmed `0x14` transaction (never `P2A`), until `genesis_seal_outpoint` or the
/// persisted head's `next_log_outpoint` (`!terminal`, exact txid, `checkpoint_id`, and
/// `compile(next_log_policy)`) is reached. Each step consumes one unit of `budget`.
pub fn walk_seal_chain(view: &ChainView, cp: &Checkpoint, txid: &str, ex_head: Option<&LogHead>, budget: &mut Budget) -> RResult<WalkEnd> {
    let tx = view.tx(txid).ok_or_else(|| frame_invalid(format!("checkpoint tx {txid} unknown")))?;
    let mut cur = cp.prev_log_outpoint.clone();
    if tx.input_spending(&cur).is_none() {
        return frame_err(format!("checkpoint tx {txid} does not spend prev_log_outpoint {cur}"));
    }
    if let Some(sb) = view.output(&cur).and_then(|o| o.spent_by_txid.as_deref()) {
        if sb != txid {
            return frame_err(format!("prev_log_outpoint {cur} spent by {sb}, not by checkpoint tx {txid}"));
        }
    }
    let genesis = cp.genesis_seal_outpoint.clone();
    let stop = ex_head.filter(|h| h.max_seq.is_some_and(|m| m < cp.seq)).and_then(|h| h.next_log_outpoint.clone());
    let mut hops = 0u64;
    loop {
        if let (Some(h), Some(s)) = (ex_head, stop.as_ref()) {
            if &cur == s {
                h.check_continuation_at(view, &cur)?;
                let max = h.max_seq.unwrap_or(0);
                if hops + max + 1 != cp.seq {
                    return frame_err(format!("walk reached persisted head seq {max} after {hops} hops, checkpoint seq {}", cp.seq));
                }
                // seq == max_seq + 1: prev_checkpoint_id = object_id(cp_{seq-1}.payload) is the
                // persisted head's checkpoint_object_id.
                // SPEC-GAP LOGS-G3
                if hops == 0 && cp.prev_checkpoint_id.map(|p| sl_core::to_hex(&p)) != h.checkpoint_object_id {
                    return frame_err("prev_checkpoint_id != persisted head checkpoint_object_id");
                }
                return Ok(WalkEnd::Head { hops });
            }
        }
        if cur == genesis {
            if hops + 1 != cp.seq {
                return frame_err(format!("walk reached genesis_seal_outpoint after {hops} hops, checkpoint seq {}", cp.seq));
            }
            return Ok(WalkEnd::Genesis { hops });
        }
        budget.step()?;
        hops += 1;
        if cur.vout != 1 {
            return frame_err(format!("log seal walk: {cur} is not vout 1 of a 0x14 checkpoint transaction"));
        }
        let t = confirmed_tx(view, &cur.txid).ok_or_else(|| frame_invalid(format!("log seal walk: {} not a confirmed active-chain transaction", cur.txid)))?;
        if t.outputs.get(&1).and_then(|o| o.script_pubkey.bytes()).is_some_and(is_p2a) {
            return frame_err(format!("log seal walk: {cur} is a P2A output"));
        }
        if log_frame(t)?.is_none() {
            return frame_err(format!("log seal walk: {} is not a 0x14 transaction", cur.txid));
        }
        let next = continuation_input(view, t, &genesis, stop.as_ref()).ok_or_else(|| frame_invalid(format!("log seal walk: {} has no inputs", cur.txid)))?;
        cur = next.clone();
    }
}

/// `seq == 1` genesis seal check against an optional presented `genesis_seal` (`Seal`):
/// its outpoint equals `genesis_seal_outpoint` and the confirmed output script equals
/// `compile(script_policy)` (`CHAIN_FRAME_INVALID`).
pub fn check_genesis_seal(view: &ChainView, cp: &Checkpoint, genesis_seal: &Value) -> RResult<()> {
    let op = Outpoint::from_value(genesis_seal).ok_or_else(|| frame_invalid("genesis_seal outpoint malformed"))?;
    if op != cp.genesis_seal_outpoint {
        return frame_err(format!("genesis_seal {op} != genesis_seal_outpoint {}", cp.genesis_seal_outpoint));
    }
    let spk = policy_spk(genesis_seal.get("script_policy").unwrap_or(&Value::Null), "genesis_seal.script_policy")?;
    let tx = confirmed_tx(view, &op.txid).ok_or_else(|| frame_invalid("genesis seal transaction not confirmed"))?;
    let out = tx.outputs.get(&op.vout).and_then(|o| o.script_pubkey.bytes()).ok_or_else(|| frame_invalid("genesis seal output unknown"))?;
    if out != spk.as_slice() {
        return frame_err("genesis seal output script != compile(genesis_seal.script_policy)");
    }
    Ok(())
}

/// Head freshness (SPEC-05 §6 item 2): for a checkpoint with a `vout 1` continuation verified as
/// the current head, `(cp_txid, 1)` must not be spent by a matured (`depth >= required_depth`)
/// or non-`0x14` transaction, nor be `absent_from_utxo` without a known spender; a spend by a
/// mempool or maturing `0x14` successor is tolerated (`CHAIN_FRAME_INVALID`).
pub fn check_head_fresh(view: &ChainView, cfg: &LogsConfig, cp: &Checkpoint, txid: &str) -> RResult<()> {
    if !cp.has_continuation() {
        return Ok(());
    }
    let op = Outpoint::new(txid, 1);
    let spends = view.spends_of(&op);
    let absent = view.output(&op).is_some_and(|o| o.absent_from_utxo);
    if spends.is_empty() {
        if absent {
            return frame_err(format!("head continuation {op} absent from the UTXO set without a known spender"));
        }
        return Ok(());
    }
    let eff = cfg.effective_depth();
    for s in &spends {
        let Some(t) = s.tx else {
            return frame_err(format!("head continuation {op} spent by unknown tx {}", s.txid));
        };
        if !is_log_tx(t) {
            return frame_err(format!("head continuation {op} spent by non-0x14 tx {}", t.txid));
        }
        if on_chain(view, t) {
            if depth(view, t) >= eff {
                return frame_err(format!("superseded head: {op} spent by matured 0x14 successor {}", t.txid));
            }
        } else if !t.in_mempool {
            return frame_err(format!("head continuation {op} spent by tx {} neither confirmed nor in the mempool", t.txid));
        }
    }
    Ok(())
}

/// Cross-check an optional presented `prev_checkpoint` (seq - 1): wire-valid, `object_id ==
/// prev_checkpoint_id`, same log, `seq - 1`, non-terminal, anchored by
/// `prev_log_outpoint.txid` (when `prev_txid` is given it must equal it), and
/// `cumulative_entries_count == prev + batch_count` (`CHAIN_FRAME_INVALID`).
pub fn check_prev_checkpoint(view: &ChainView, cfg: &LogsConfig, cp: &Checkpoint, prev: &Value, prev_txid: Option<&str>) -> RResult<()> {
    let pc = Checkpoint::verify_wire(prev, cfg).map_err(|r| frame_invalid(format!("prev_checkpoint: {r}")))?;
    if cp.prev_checkpoint_id != Some(pc.object_id) {
        return frame_err("prev_checkpoint_id != object_id(prev_checkpoint.payload)");
    }
    if pc.log_id != cp.log_id || pc.seq + 1 != cp.seq || pc.terminal {
        return frame_err("prev_checkpoint is not the non-terminal seq - 1 checkpoint of this log");
    }
    if cp.cumulative_entries_count != pc.cumulative_entries_count + cp.batch_count {
        return frame_err("cumulative_entries_count != prev + batch_count");
    }
    if let Some(t) = prev_txid {
        if t != cp.prev_log_outpoint.txid {
            return frame_err("prev_checkpoint_txid != prev_log_outpoint.txid");
        }
    }
    let tx = confirmed_tx(view, &cp.prev_log_outpoint.txid).ok_or_else(|| frame_invalid("prev checkpoint tx not confirmed"))?;
    if log_frame(tx)? != Some(pc.checkpoint_id) {
        return frame_err("prev checkpoint tx does not commit content_addr(prev_checkpoint)");
    }
    if cp.seq >= 2 {
        let expect = if pc.seq == 1 { Some(rfc9162::checkpoints_root(&[pc.object_id])) } else { None };
        if let Some(e) = expect {
            if e != cp.checkpoints_root {
                return frame_err("checkpoints_root != MTH([C_0])");
            }
        }
    }
    Ok(())
}
