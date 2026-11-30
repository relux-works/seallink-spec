//! Persisted `0x14` log heads (`JournalEntry(kind = "log-head")`, SPEC-05 §6 item 2 "Reorg-safe
//! journal persistence", SPEC-06 §6 item 1): parsing, the same-`seq` equivocation / honest-RBF /
//! stale-head rules, and durable persistence.

use crate::checkpoint::{log_frame, Anchored, Checkpoint};
use crate::env::{frame_err, frame_invalid, hex32_of, on_chain, outpoint_of};
use sl_chain::{ChainView, FencedJournal, Outpoint};
use sl_core::{codes, Map, Value};
use sl_journal::{refuse, ClosureSubject, RResult};
use sl_ledger::ScriptPolicy;

/// A persisted log head (lenient: snapshot bodies may omit members).
#[derive(Clone, Debug, PartialEq)]
pub struct LogHead {
    pub body: Value,
    pub log_id: String,
    pub role: Option<String>,
    pub issuer_name: Option<String>,
    pub issuer_registration: Option<Outpoint>,
    pub predecessor_log_id: Option<String>,
    pub max_seq: Option<u64>,
    pub checkpoint_id: Option<String>,
    pub checkpoint_object_id: Option<String>,
    pub checkpoint_state_id: Option<String>,
    pub checkpoint_txid: Option<String>,
    pub block_hash: Option<String>,
    pub confirmed_height: Option<u64>,
    pub denials_root: Option<String>,
    pub checkpoints_root: Option<String>,
    pub terminal: Option<bool>,
    pub next_log_outpoint: Option<Outpoint>,
    pub next_log_policy: Option<Value>,
    pub handover_next_outpoint: Option<Outpoint>,
    pub handover_next_policy: Option<Value>,
}

impl LogHead {
    /// Parse a `log-head` body (`log_id` defaults to the map key).
    pub fn from_body(key: &str, b: &Value) -> LogHead {
        let s = |k: &str| b.str_of(k).map(String::from);
        LogHead {
            body: b.clone(),
            log_id: s("log_id").unwrap_or_else(|| key.to_string()),
            role: s("role"),
            issuer_name: s("issuer_name"),
            issuer_registration: outpoint_of(b, "issuer_registration"),
            predecessor_log_id: s("predecessor_log_id"),
            max_seq: b.u64_of("max_seq"),
            checkpoint_id: s("checkpoint_id"),
            checkpoint_object_id: s("checkpoint_object_id"),
            checkpoint_state_id: s("checkpoint_state_id"),
            checkpoint_txid: s("checkpoint_txid"),
            block_hash: s("block_hash"),
            confirmed_height: b.u64_of("confirmed_height"),
            denials_root: s("denials_root"),
            checkpoints_root: s("checkpoints_root"),
            terminal: b.bool_of("terminal"),
            next_log_outpoint: outpoint_of(b, "next_log_outpoint"),
            next_log_policy: b.get("next_log_policy").cloned(),
            handover_next_outpoint: outpoint_of(b, "handover_next_outpoint"),
            handover_next_policy: b.get("handover_next_policy").cloned(),
        }
    }

    /// The persisted head of `log_id_hex` in `journal`, if any.
    pub fn lookup(journal: Option<&FencedJournal>, log_id_hex: &str) -> Option<LogHead> {
        journal?.state().log_heads.get(log_id_hex).map(|b| LogHead::from_body(log_id_hex, b))
    }

    /// `true` iff the persisted head is terminal.
    pub fn is_terminal(&self) -> bool {
        self.terminal == Some(true)
    }

    /// The walk reached `cur == next_log_outpoint`: the head must be non-terminal, `cur.txid`
    /// must be the head's `checkpoint_txid`, the transaction must commit `checkpoint_id`, and its
    /// `vout 1` script must equal `compile(next_log_policy)` (`CHAIN_FRAME_INVALID`).
    pub fn check_continuation_at(&self, view: &ChainView, cur: &Outpoint) -> RResult<()> {
        if self.is_terminal() {
            return frame_err("persisted log head is terminal: the log cannot advance");
        }
        if self.checkpoint_txid.as_deref() != Some(cur.txid.as_str()) {
            return frame_err("persisted head next_log_outpoint does not match its checkpoint_txid");
        }
        let tx = view.tx(&cur.txid).filter(|t| on_chain(view, t)).ok_or_else(|| frame_invalid("persisted head checkpoint tx not on the active chain"))?;
        let commit = log_frame(tx)?.map(|c| sl_core::to_hex(&c));
        if commit.is_none() || commit != self.checkpoint_id {
            return frame_err("persisted head checkpoint_id does not match the 0x14 commitment");
        }
        let pol = self.next_log_policy.as_ref().ok_or_else(|| frame_invalid("persisted head without next_log_policy"))?;
        let spk = ScriptPolicy::from_json(pol).and_then(|p| p.compile()).map_err(|e| frame_invalid(format!("persisted next_log_policy: {e}")))?.script_pubkey;
        let out = tx.outputs.get(&1).and_then(|o| o.script_pubkey.bytes()).ok_or_else(|| frame_invalid("persisted head continuation output unknown"))?;
        if out != spk.as_slice() {
            return frame_err("persisted head vout 1 != compile(next_log_policy)");
        }
        Ok(())
    }
}

/// What a verification did to the persisted head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadEffect {
    /// No journal, or not persisted.
    None,
    /// Identical head already persisted (zero writes).
    Unchanged,
    /// A new head was persisted.
    Persisted,
    /// A reorged / RBF-replaced head with identical `checkpoint_state_id` was re-anchored.
    Reanchored,
}

/// The `log-head` entry body for a verified checkpoint.
pub fn head_body(cp: &Checkpoint, a: &Anchored, block_hash: &str) -> Value {
    let mut m = Map::new();
    let hx = sl_core::to_hex;
    m.insert("log_id", Value::from(cp.log_id_hex()));
    m.insert("role", Value::from(cp.role.as_str()));
    m.insert("issuer_name", Value::from(cp.issuer_name.as_str()));
    m.insert("issuer_registration", cp.issuer_registration.to_value());
    if let Some(p) = &cp.predecessor_log_id {
        m.insert("predecessor_log_id", Value::from(hx(p)));
    }
    m.insert("max_seq", Value::from(cp.seq));
    m.insert("checkpoint_id", Value::from(hx(&cp.checkpoint_id)));
    m.insert("checkpoint_object_id", Value::from(hx(&cp.object_id)));
    m.insert("checkpoint_state_id", Value::from(hx(&cp.state_id)));
    m.insert("checkpoint_txid", Value::from(a.txid.as_str()));
    m.insert("block_hash", Value::from(block_hash));
    m.insert("confirmed_height", Value::from(a.height));
    m.insert("denials_root", Value::from(hx(&cp.denials_root)));
    m.insert("checkpoints_root", Value::from(hx(&cp.checkpoints_root)));
    m.insert("terminal", Value::Bool(cp.terminal));
    if !cp.terminal {
        m.insert("next_log_outpoint", Outpoint::new(a.txid.as_str(), 1).to_value());
        m.insert("next_log_policy", cp.next_log_policy.clone().unwrap_or(Value::Null));
    } else if let Some(p) = &cp.handover_next_policy {
        m.insert("handover_next_outpoint", Outpoint::new(a.txid.as_str(), 1).to_value());
        m.insert("handover_next_policy", p.clone());
    }
    Value::Object(m)
}

/// Durable `LOG_COMPROMISED` closure of `log_id` (idempotent).
pub fn close_log(journal: &mut FencedJournal, view: &ChainView, log_id_hex: &str, role: &str) -> RResult<bool> {
    let subject = ClosureSubject::Log { log_id: log_id_hex.to_string(), role: Some(role.to_string()) };
    journal.record_closure(subject, codes::LOG_COMPROMISED, view.now.unwrap_or(0), view.tip_height, None)
}

/// `true` iff `log_id_hex` carries a durable closure in `journal`.
pub fn log_closed(journal: Option<&FencedJournal>, log_id_hex: &str) -> bool {
    journal.is_some_and(|j| j.state().log_closure(log_id_hex).is_some())
}

/// Compare a verified head checkpoint against the persisted head and persist it:
///
/// * `seq < max_seq`: stale head, non-closing `CHAIN_FRAME_INVALID`;
/// * `seq == max_seq` with a different `checkpoint_state_id`: durable `LOG_COMPROMISED` closure
///   written, then `LOG_COMPROMISED`;
/// * `seq == max_seq`, same state, same txid: unchanged (zero writes);
/// * `seq == max_seq`, same state, different txid whose persisted transaction left the active
///   chain (reorg / honest RBF): atomically re-anchor the head;
/// * `seq > max_seq` (linkage already proven by the walk) or no head: persist (a missing
///   `block_hash` refuses `CHAIN_UNHEALTHY`).
// SPEC-GAP LOGS-G16
pub fn apply_head(journal: &mut FencedJournal, view: &ChainView, cp: &Checkpoint, a: &Anchored, persist: bool) -> RResult<HeadEffect> {
    let lid = cp.log_id_hex();
    let ex = LogHead::lookup(Some(journal), &lid);
    if let Some(h) = &ex {
        let max = h.max_seq.unwrap_or(0);
        if cp.seq < max {
            return frame_err(format!("stale checkpoint seq {} < persisted max_seq {max}", cp.seq));
        }
        if cp.seq == max {
            if h.checkpoint_state_id.as_deref() != Some(sl_core::to_hex(&cp.state_id).as_str()) {
                close_log(journal, view, &lid, &cp.role)?;
                return refuse(codes::LOG_COMPROMISED, format!("same-seq {} equivocation: checkpoint_state_id differs from the persisted head", cp.seq));
            }
            if h.checkpoint_txid.as_deref() == Some(a.txid.as_str()) {
                return Ok(HeadEffect::Unchanged);
            }
            // SPEC-GAP LOGS-G11
            let orphaned = h.checkpoint_txid.as_deref().is_none_or(|t| view.tx(t).is_none_or(|tx| !on_chain(view, tx)));
            if !orphaned {
                return Ok(HeadEffect::Unchanged);
            }
            if !persist {
                return Ok(HeadEffect::None);
            }
            write_head(journal, cp, a)?;
            return Ok(HeadEffect::Reanchored);
        }
    }
    if !persist {
        return Ok(HeadEffect::None);
    }
    write_head(journal, cp, a)?;
    Ok(HeadEffect::Persisted)
}

fn write_head(journal: &mut FencedJournal, cp: &Checkpoint, a: &Anchored) -> RResult<()> {
    let bh = a.block_hash.as_deref().filter(|b| sl_core::is_lower_hex(b, 64)).ok_or_else(|| sl_journal::Refusal::new(codes::CHAIN_UNHEALTHY, format!("checkpoint tx {} without a verified block_hash", a.txid)))?;
    journal.append("log-head", head_body(cp, a, bh))?;
    Ok(())
}

/// `hex32` of a persisted head member.
pub fn head_hex32(h: &LogHead, key: &str) -> Option<[u8; 32]> {
    hex32_of(&h.body, key)
}
