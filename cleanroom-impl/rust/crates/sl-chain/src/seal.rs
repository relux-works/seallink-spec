//! UTXO seals: the three-valued revocable seal state (SPEC-02 §6.1, `SL-LDGR-011`) and
//! branch-aware single-use attribution (§6.2, `SL-LDGR-012`).

use crate::config::ChainConfig;
use crate::observe::check_node_readable;
use crate::view::{ChainView, Outpoint, Spend};
use sl_core::{codes, Value};
use sl_journal::{refuse, ClosureSubject, FencedJournal, RResult, Refusal};
use sl_ledger::{scan_slnk_outputs, ScriptPolicy, SlnkFrame, SpendPath};

/// A parsed `Seal` `{txid, vout, script_policy}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    pub outpoint: Outpoint,
    pub policy: ScriptPolicy,
}

impl Seal {
    /// Parse a `Seal`: the `script_policy` must be a valid `ScriptPolicy` (`WIRE_KEY` /
    /// `CHAIN_SCRIPT_UNSUPPORTED`); a malformed outpoint refuses `SEAL_UNAVAILABLE`.
    pub fn from_value(v: &Value) -> RResult<Seal> {
        let policy = ScriptPolicy::from_json(v.get("script_policy").unwrap_or(&Value::Null))?;
        let outpoint = Outpoint::from_value(v).ok_or_else(|| Refusal::new(codes::SEAL_UNAVAILABLE, "seal outpoint malformed"))?;
        Ok(Seal { outpoint, policy })
    }
}

/// Observed spend of a seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealSpend {
    /// Spending txid (`None` for `absent_from_utxo` without a known spender).
    pub spend_txid: Option<String>,
    /// The spend is confirmed on the active chain (else mempool / hint only).
    pub confirmed: bool,
    /// Confirmation depth of the spend (0 if unconfirmed).
    pub depth: u64,
    /// The spending transaction's `SLNK` frame, if any and well-formed (e.g. `0x0a`, `0x05`,
    /// `0x08`, `0x11`).
    pub frame: Option<SlnkFrame>,
}

/// SPEC-02 §6.1 seal state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealState {
    /// Confirmed at `>= effective_depth`, script matches, unspent at tip and in mempool.
    Unspent { confirmed_height: u64, depth: u64 },
    /// A valid spend witnessed (mempool or block) or the output is absent from the UTXO set:
    /// a permanent closure MUST be written before refusing `SEAL_SPENT`.
    Revoked(SealSpend),
    /// Unknown / unconfirmed / too shallow / inconclusive: refuse without closure.
    Unavailable(Refusal),
}

impl SealState {
    /// `Unspent -> Ok`, `Revoked -> SEAL_SPENT`, `Unavailable -> its refusal`.
    pub fn into_result(self) -> RResult<(u64, u64)> {
        match self {
            SealState::Unspent { confirmed_height, depth } => Ok((confirmed_height, depth)),
            SealState::Revoked(s) => refuse(codes::SEAL_SPENT, format!("seal spent by {:?}", s.spend_txid)),
            SealState::Unavailable(r) => Err(r),
        }
    }
}

fn spend_info(view: &ChainView, spends: &[Spend<'_>]) -> SealSpend {
    let best = spends.iter().find(|s| s.tx.is_some()).or_else(|| spends.first());
    match best {
        None => SealSpend { spend_txid: None, confirmed: false, depth: 0, frame: None },
        Some(s) => {
            let frame = s.tx.and_then(|t| {
                let refs = crate::view::opreturn_refs(&t.opreturns);
                scan_slnk_outputs(&refs).ok().flatten().map(|lf| lf.frame)
            });
            SealSpend {
                spend_txid: Some(s.txid.clone()),
                confirmed: s.tx.is_some_and(|t| view.is_confirmed(t)),
                depth: s.tx.map(|t| view.depth(t)).unwrap_or(0),
                frame,
            }
        }
    }
}

/// Creation-transaction checks shared by both seal kinds: the creating transaction exists and
/// is confirmed on the active chain, the output exists, and its `scriptPubKey` equals
/// `compile(script_policy)` (`SEAL_UNAVAILABLE` / `CHAIN_SCRIPT_UNSUPPORTED`).
fn creation(view: &ChainView, seal: &Seal) -> RResult<(u64, u64)> {
    let unavailable = |d: &str| Refusal::new(codes::SEAL_UNAVAILABLE, d.to_string());
    let tx = view.tx(&seal.outpoint.txid).ok_or_else(|| unavailable("seal creation transaction unknown"))?;
    if !view.is_confirmed(tx) {
        return Err(unavailable("seal creation transaction not confirmed on the active chain"));
    }
    let out = tx.outputs.get(&seal.outpoint.vout).ok_or_else(|| unavailable("seal output unknown"))?;
    let spk = out.script_pubkey.bytes().ok_or_else(|| unavailable("seal output script unreadable"))?;
    seal.policy.check_matches_script_pubkey(spk)?;
    Ok((tx.confirmed_height.unwrap_or(0), view.depth(tx)))
}

/// `evaluate_seal(seal, chain, required_depth)` for every revocable seal (grant, contract,
/// credential, guardian slot, device, member, auth, row stop coin), with
/// `effective_depth = max(required_depth, operator_min_depth)`.
///
/// Order: reading node readable (`CHAIN_UNHEALTHY`), seal / policy parse
/// (`CHAIN_SCRIPT_UNSUPPORTED`), creation tx + script match, spend (`Revoked`, regardless of
/// creation depth), then depth (`SEAL_UNAVAILABLE`).
pub fn evaluate_seal(view: &ChainView, cfg: &ChainConfig, seal: &Value, required_depth: u64) -> RResult<SealState> {
    check_node_readable(view)?;
    let seal = Seal::from_value(seal)?;
    Ok(evaluate_parsed_seal(view, cfg, &seal, required_depth))
}

/// [`evaluate_seal`] for an already parsed seal (no node precheck).
pub fn evaluate_parsed_seal(view: &ChainView, cfg: &ChainConfig, seal: &Seal, required_depth: u64) -> SealState {
    let (h, depth) = match creation(view, seal) {
        Ok(x) => x,
        Err(r) => return SealState::Unavailable(r),
    };
    let spends = view.spends_of(&seal.outpoint);
    let absent = view.output(&seal.outpoint).is_some_and(|o| o.absent_from_utxo);
    if !spends.is_empty() || absent {
        return SealState::Revoked(spend_info(view, &spends));
    }
    // SPEC-GAP CHAIN-G12
    let eff = cfg.effective_depth(required_depth);
    if depth < eff {
        return SealState::Unavailable(Refusal::new(codes::SEAL_UNAVAILABLE, format!("seal depth {depth} < effective depth {eff}")));
    }
    SealState::Unspent { confirmed_height: h, depth }
}

/// [`evaluate_seal`] with the fenced journal: a persisted closure of the seal refuses
/// `SEAL_SPENT`; a newly observed spend durably writes `closure(seal, SEAL_SPENT)` *before*
/// refusing (SPEC-02 §6.1; a failed closure write refuses with the journal error).
pub fn evaluate_seal_journaled(view: &ChainView, cfg: &ChainConfig, seal: &Value, required_depth: u64, journal: &mut FencedJournal) -> RResult<(u64, u64)> {
    check_node_readable(view)?;
    let s = Seal::from_value(seal)?;
    if journal.state().seal_closure(&s.outpoint.txid, s.outpoint.vout).is_some() {
        return refuse(codes::SEAL_SPENT, "seal closed in journal");
    }
    match evaluate_parsed_seal(view, cfg, &s, required_depth) {
        SealState::Revoked(sp) => {
            let now = view.now.unwrap_or(0);
            journal.record_closure(
                ClosureSubject::Seal { txid: s.outpoint.txid.clone(), vout: s.outpoint.vout },
                codes::SEAL_SPENT,
                now,
                view.tip_height,
                sp.spend_txid.as_deref(),
            )?;
            refuse(codes::SEAL_SPENT, format!("seal spent by {:?}", sp.spend_txid))
        }
        st => st.into_result(),
    }
}

// ---------------------------------------------------------------------------
// Single-use seals
// ---------------------------------------------------------------------------

/// SPEC-02 §6.2 single-use state (`consumed` is decided by the caller from the journal's
/// `single_use_consumed` index).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SingleUseState {
    /// Unspent: grantee must spend branch 0 first (`SEAL_UNAVAILABLE`, no closure).
    AwaitingSpend,
    /// Issuer branch, spend without a valid `0x11`, or absent with unknown branch:
    /// closing `SEAL_SPENT` (`closing = true`); or a foreign / mismatched `0x11` presentation:
    /// non-closing `SEAL_SPENT` (`closing = false`, anti-DoS).
    Revoked { closing: bool, spend: SealSpend },
    /// Matching grantee `0x11` spend below `effective_depth` (`CHAIN_DEPTH_INSUFFICIENT`).
    PendingConfirm { use_txid: String, depth: u64 },
    /// Matching grantee `0x11` spend at `>= effective_depth`: execute at most once.
    ReadyOnce { use_txid: String, use_height: u64, depth: u64 },
}

impl SingleUseState {
    /// `ReadyOnce -> Ok(use_txid)`; other states -> their refusal.
    pub fn into_result(self) -> RResult<String> {
        match self {
            SingleUseState::ReadyOnce { use_txid, .. } => Ok(use_txid),
            SingleUseState::AwaitingSpend => refuse(codes::SEAL_UNAVAILABLE, "single-use seal awaiting grantee spend"),
            SingleUseState::Revoked { closing, spend } => refuse(codes::SEAL_SPENT, format!("single-use seal revoked by {:?} (closing: {closing})", spend.spend_txid)),
            SingleUseState::PendingConfirm { depth, .. } => refuse(codes::CHAIN_DEPTH_INSUFFICIENT, format!("0x11 use at depth {depth}")),
        }
    }
    /// `true` iff a permanent `closure(cause = SEAL_SPENT)` must be written.
    pub fn is_closing(&self) -> bool {
        matches!(self, SingleUseState::Revoked { closing: true, .. })
    }
}

/// `evaluate_single_use_seal(seal, use_txid, invocation_content_addr, required_depth, chain)`.
///
/// Order: reading node readable (`CHAIN_UNHEALTHY`), policy parse and `single_use_1_of_2`
/// template (`CHAIN_SCRIPT_UNSUPPORTED`), creation tx (`SEAL_UNAVAILABLE`), then the branch
/// table: the spending input's witness selects issuer (`Revoked`, closing) or grantee; a grantee
/// spend needs `SIGHASH_ALL` and an `OP_RETURN 0x11` frame, else `Revoked` (closing); a `0x11`
/// whose spend txid differs from `use_txid` or whose commitment differs from
/// `invocation_content_addr` is foreign (`Revoked`, non-closing); otherwise depth decides
/// `PendingConfirm` / `ReadyOnce`.
pub fn evaluate_single_use_seal(view: &ChainView, cfg: &ChainConfig, seal: &Value, use_txid: Option<&str>, invocation_content_addr: &[u8; 32], required_depth: u64) -> RResult<SingleUseState> {
    check_node_readable(view)?;
    let seal = Seal::from_value(seal)?;
    let ScriptPolicy::SingleUse1of2 { .. } = seal.policy else {
        return refuse(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("single-use seal requires single_use_1_of_2, got {}", seal.policy.kind()));
    };
    creation(view, &seal)?;
    let spends = view.spends_of(&seal.outpoint);
    let absent = view.output(&seal.outpoint).is_some_and(|o| o.absent_from_utxo);
    if spends.is_empty() && !absent {
        return Ok(SingleUseState::AwaitingSpend);
    }
    let info = spend_info(view, &spends);
    let closing = |spend: SealSpend| Ok(SingleUseState::Revoked { closing: true, spend });
    // The attributable spend: a known spending transaction with the spending input's witness.
    let Some(sp) = spends.iter().find(|s| s.witness().is_some()) else {
        return closing(info);
    };
    let witness = sp.witness().unwrap_or_default();
    let Some(m) = seal.policy.match_witness(witness) else {
        return closing(info);
    };
    match m.path {
        SpendPath::Issuer => return closing(info),
        SpendPath::Grantee => {}
        _ => return closing(info),
    }
    if !m.signature_indices.iter().all(|i| witness.get(*i).is_some_and(|s| sl_ledger::is_strict_der_sighash_all(s))) {
        return closing(info);
    }
    let tx = sp.tx.expect("witness implies tx");
    let frame = scan_slnk_outputs(&crate::view::opreturn_refs(&tx.opreturns)).ok().flatten();
    let Some(SlnkFrame::Standard { action: 0x11, commitment, .. }) = frame.map(|f| f.frame) else {
        return closing(info);
    };
    let spend = SealSpend { spend_txid: Some(tx.txid.clone()), confirmed: view.is_confirmed(tx), depth: view.depth(tx), frame: None };
    // SPEC-GAP CHAIN-G13
    if use_txid.is_some_and(|u| u != tx.txid) || &commitment != invocation_content_addr {
        return Ok(SingleUseState::Revoked { closing: false, spend });
    }
    let eff = cfg.effective_depth(required_depth);
    if !spend.confirmed || spend.depth < eff {
        return Ok(SingleUseState::PendingConfirm { use_txid: tx.txid.clone(), depth: spend.depth });
    }
    Ok(SingleUseState::ReadyOnce { use_txid: tx.txid.clone(), use_height: tx.confirmed_height.unwrap_or(0), depth: spend.depth })
}
