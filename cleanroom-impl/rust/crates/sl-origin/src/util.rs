//! Shared helpers: refusal mapping, embedded-object wire verification, seal spend observation,
//! output script checks, policy / `NamePin` comparisons.

use crate::types::OriginConfig;
use sl_chain::{refuse, ChainView, Outpoint, RResult, Refusal, Tx, TxInput};
use sl_core::{codes, Value};
use sl_ledger::{BranchKeySpec, ScriptPolicy};

/// `Refusal` with `code` keeping the original diagnostic.
pub(crate) fn recode(r: Refusal, code: &'static str) -> Refusal {
    Refusal::new(code, format!("{}: {}", r.code, r.detail))
}

/// Map every refusal except the codes in `keep` to `code`.
pub(crate) fn map_except(r: Refusal, keep: &[&str], code: &'static str) -> Refusal {
    if keep.iter().any(|k| r.is(k)) {
        r
    } else {
        recode(r, code)
    }
}

/// Lowercase hex of a 32-byte digest.
pub(crate) fn hex(h: &[u8; 32]) -> String {
    sl_core::to_hex(h)
}

/// `id(obj)` hex.
pub(crate) fn id_hex(v: &Value) -> String {
    hex(&sl_core::object_id(v))
}

/// `content_addr(obj)` hex.
pub(crate) fn ca_hex(v: &Value) -> String {
    hex(&sl_core::content_addr(v))
}

/// SPEC-01 §7 pipeline on an embedded object with an expected type.
pub(crate) fn wire(cfg: &OriginConfig, v: &Value, expected_type: &str) -> RResult<()> {
    let mut o = sl_wire::WireOptions::with_modules(cfg.enabled_modules.iter().cloned());
    o.expected_type = Some(expected_type.to_string());
    o.allowed_fido2_origins = cfg.allowed_fido2_origins.clone();
    sl_wire::verify_wire_value(v, &o).map(|_| ()).map_err(|e| Refusal::new(e.code, e.detail))
}

/// `payload.network` / `payload.genesis` equal the pinned values (`CHAIN_MISMATCH`).
pub(crate) fn check_network(cfg: &OriginConfig, payload: &Value, what: &str) -> RResult<()> {
    if payload.str_of("network") != Some(cfg.chain.pinned_network.as_str()) || payload.str_of("genesis") != Some(cfg.chain.pinned_genesis.as_str()) {
        return refuse(codes::CHAIN_MISMATCH, format!("{what}: network/genesis != pinned"));
    }
    Ok(())
}

/// Parse an outpoint member.
pub(crate) fn outpoint_of(v: &Value, key: &str) -> Option<Outpoint> {
    v.get(key).and_then(Outpoint::from_value)
}

/// Parse a `ScriptPolicy` member.
pub(crate) fn policy_of(v: &Value, key: &str) -> Option<ScriptPolicy> {
    v.get(key).and_then(|p| ScriptPolicy::from_json(p).ok())
}

/// Canonical equality of two `ScriptPolicy` JSON values (both must parse).
pub(crate) fn same_policy(a: &ScriptPolicy, b: &ScriptPolicy) -> bool {
    a.canonical_jcs() == b.canonical_jcs()
}

/// Canonical bytes of a `BranchKeySpec` JSON value (`None` if malformed).
pub(crate) fn spec_jcs(v: &Value) -> Option<Vec<u8>> {
    BranchKeySpec::from_json(v).ok().map(|s| s.canonical_jcs())
}

/// `true` iff two `BranchKeySpec` values are canonically equal.
pub(crate) fn same_spec(a: &Value, b: &Value) -> bool {
    matches!((spec_jcs(a), spec_jcs(b)), (Some(x), Some(y)) if x == y)
}

/// `true` iff `policy` is `both_of_2(x, y)` (unordered pair).
pub(crate) fn is_both_of_2(policy: &ScriptPolicy, x: &Value, y: &Value) -> bool {
    let ScriptPolicy::BothOf2 { a, b } = policy else { return false };
    let (Some(x), Some(y)) = (spec_jcs(x), spec_jcs(y)) else { return false };
    let (a, b) = (a.canonical_jcs(), b.canonical_jcs());
    (a == x && b == y) || (a == y && b == x)
}

/// If `policy` is `either_of_2(guardian_seal_pk, disposer)` (unordered), the guardian key spec.
pub(crate) fn either_of_2_other(policy: &ScriptPolicy, disposer: &Value) -> Option<BranchKeySpec> {
    let ScriptPolicy::EitherOf2 { a, b } = policy else { return None };
    let d = spec_jcs(disposer)?;
    if a.canonical_jcs() == d {
        Some(b.clone())
    } else if b.canonical_jcs() == d {
        Some(a.clone())
    } else {
        None
    }
}

/// `NamePin` equality on `(name, registration, owner_policy)` (canonical policy).
pub(crate) fn same_name_pin(a: &Value, b: &Value) -> bool {
    if a.str_of("name").is_none() || a.str_of("name") != b.str_of("name") {
        return false;
    }
    match (outpoint_of(a, "registration"), outpoint_of(b, "registration")) {
        (Some(x), Some(y)) if x == y => {}
        _ => return false,
    }
    matches!((policy_of(a, "owner_policy"), policy_of(b, "owner_policy")), (Some(x), Some(y)) if same_policy(&x, &y))
}

/// The output `(txid, vout)` script bytes, if reported and well-formed.
pub(crate) fn output_script<'a>(tx: &'a Tx, vout: u64) -> Option<&'a [u8]> {
    tx.outputs.get(&vout).and_then(|o| o.script_pubkey.bytes())
}

/// `true` iff `tx.outputs[vout]` exists and equals `compile(policy)`.
pub(crate) fn output_matches(tx: &Tx, vout: u64, policy: &ScriptPolicy) -> bool {
    output_script(tx, vout).is_some_and(|s| s == policy.script_pubkey().as_slice())
}

/// Observed spend of a seal outpoint at an evaluation point.
#[derive(Clone, Debug)]
pub(crate) enum SpendObs<'a> {
    /// No spend at or below the evaluation height (and none pending for live evaluation).
    Unspent,
    /// Confirmed on the active chain at `height <= eval_h`.
    Confirmed { tx: &'a Tx, height: u64, input: Option<&'a TxInput> },
    /// Spent in the mempool, absent from the UTXO set with an unknown spender, or spent by an
    /// unknown transaction: inconclusive.
    Pending { detail: String },
}

/// Observe the spend of `op` at `eval_h` (`live`: mempool and `absent_from_utxo` count).
pub(crate) fn observe_spend<'a>(view: &'a ChainView, op: &Outpoint, eval_h: u64, live: bool) -> SpendObs<'a> {
    let spends = view.spends_of(op);
    let mut best: Option<(&Tx, u64)> = None;
    let mut later_confirmed = false;
    let mut pending: Option<String> = None;
    for s in &spends {
        match s.tx {
            Some(t) if view.is_confirmed(t) => {
                let h = t.confirmed_height.unwrap_or(0);
                if h <= eval_h {
                    if best.is_none_or(|(_, bh)| h < bh) {
                        best = Some((t, h));
                    }
                } else {
                    later_confirmed = true;
                }
            }
            Some(t) => {
                if live && pending.is_none() {
                    pending = Some(format!("{op} spent by unconfirmed {}", t.txid));
                }
            }
            None => {
                if pending.is_none() {
                    pending = Some(format!("{op} spent by unknown transaction {}", s.txid));
                }
            }
        }
    }
    if let Some((tx, height)) = best {
        let input = tx.input_spending(op).map(|(_, i)| i);
        return SpendObs::Confirmed { tx, height, input };
    }
    if let Some(d) = pending {
        return SpendObs::Pending { detail: d };
    }
    let absent = view.output(op).is_some_and(|o| o.absent_from_utxo);
    if absent && !later_confirmed {
        return SpendObs::Pending { detail: format!("{op} absent from the UTXO set with unknown spender") };
    }
    SpendObs::Unspent
}

/// Creation of a declared seal: the creating transaction is confirmed on the active chain at
/// `<= eval_h` and its output matches `compile(policy)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Creation {
    Ok { height: u64 },
    /// Creating transaction or output unknown / unconfirmed / after `eval_h`.
    Missing(String),
    /// Output exists but its script differs from `compile(policy)`.
    ScriptMismatch(String),
}

/// Check a seal's creation.
pub(crate) fn seal_creation(view: &ChainView, op: &Outpoint, policy: &ScriptPolicy, eval_h: u64) -> Creation {
    let Some(tx) = view.tx(&op.txid) else { return Creation::Missing(format!("{op}: creating transaction unknown")) };
    if !view.is_confirmed(tx) {
        return Creation::Missing(format!("{op}: creating transaction not confirmed"));
    }
    let h = tx.confirmed_height.unwrap_or(0);
    if h > eval_h {
        return Creation::Missing(format!("{op}: created at {h} > evaluation height {eval_h}"));
    }
    let Some(spk) = output_script(tx, op.vout) else { return Creation::Missing(format!("{op}: output unknown")) };
    if spk != policy.script_pubkey().as_slice() {
        return Creation::ScriptMismatch(format!("{op}: output script != compile(script_policy)"));
    }
    Creation::Ok { height: h }
}

/// Every 32-byte x-coordinate of a policy.
pub(crate) fn xcoords(p: &ScriptPolicy) -> Vec<[u8; 32]> {
    p.all_keys().iter().map(|k| k.x_only()).collect()
}

/// `true` iff two policies share any x-coordinate.
pub(crate) fn share_xcoord(a: &ScriptPolicy, b: &ScriptPolicy) -> bool {
    let xa = xcoords(a);
    xcoords(b).iter().any(|x| xa.contains(x))
}

/// Parse a 64-hex string into 32 bytes.
pub(crate) fn hex32(s: &str) -> Option<[u8; 32]> {
    sl_core::hex32(s)
}
