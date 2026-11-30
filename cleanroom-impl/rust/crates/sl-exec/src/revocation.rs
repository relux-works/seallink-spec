//! SPEC-06 §4 Step 10a–10c: grant validity windows, `window_only` opt-in, issuance anchors
//! (`0x01` / `0x02`, recency, Witness Profile `W`, exact linkage, depth) and the revocable /
//! single-use seal state machines (SPEC-02 §5–6).

use crate::action::ActionProfile;
use crate::chain::PathEntry;
use crate::config::ExecOptions;
use crate::delegation::RowBinding;
use crate::grant::Grant;
use sl_chain::{check_depth, check_recency, confirmed_anchor, evaluate_seal, evaluate_single_use_seal, ChainView, HexField, Outpoint, ResolvedName, SealState, SingleUseState, Tx};
use sl_core::{codes, Value};
use sl_journal::{refuse, ClosureSubject, FencedJournal, IdKind, RResult, Refusal};
use sl_ledger::{AnchorInput, AnchoredSeal, WitnessInput};

/// A verified issuance anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuanceAnchor {
    pub txid: String,
    pub height: u64,
    pub depth: u64,
    /// `0x01` or `0x02`.
    pub action: u8,
}

/// Height of the presented issuance anchor if it is confirmed on the active chain.
pub fn anchor_height_hint(view: &ChainView, entry: &PathEntry) -> Option<u64> {
    entry.issuance_txid.as_deref().and_then(|t| view.confirmed_tx(t)).and_then(|t| t.confirmed_height)
}

/// Step 10a: half-open height window `[not_before_height, not_after_height)` at the tip,
/// `not_after_height <= issuer_name_expiry_at_issuance` for sealed grants (the root issuer's
/// name state in effect at the issuance anchor height), and the calendar cutoff
/// `now < not_after_unix` — all `GRANT_WINDOW_CLOSED`.
// SPEC-GAP EXEC-G6
pub fn check_window(view: &ChainView, opts: &ExecOptions, grant: &Grant, now: u64, issuer: Option<&ResolvedName>, anchor_height: Option<u64>) -> RResult<()> {
    let closed = |m: String| refuse(codes::GRANT_WINDOW_CLOSED, m);
    let tip = view.tip_height.unwrap_or(0);
    if tip < grant.not_before_height() || tip >= grant.not_after_height() {
        return closed(format!("tip {tip} outside [{}, {})", grant.not_before_height(), grant.not_after_height()));
    }
    if grant.revocation_mode() == Some("seal") {
        if let (Some(iss), Some(a)) = (issuer, anchor_height) {
            if let Some(s) = iss.state_at(a) {
                let expiry = s.height.saturating_add(opts.chain.name_expiry_blocks());
                if grant.not_after_height() > expiry {
                    return closed(format!("not_after_height {} > issuer name expiry at issuance {expiry}", grant.not_after_height()));
                }
            }
        }
    }
    if let Some(u) = grant.not_after_unix() {
        if now >= u {
            return closed(format!("now {now} >= not_after_unix {u}"));
        }
    }
    Ok(())
}

/// Step 10b: a `window_only` grant needs explicit executor opt-in for an action that does not
/// require a seal (`GRANT_SEAL_REQUIRED`).
pub fn check_window_only(opts: &ExecOptions, grant: &Grant, action: Option<&ActionProfile>) -> RResult<()> {
    if !grant.is_window_only() {
        return Ok(());
    }
    if !opts.allow_window_only {
        return refuse(codes::GRANT_SEAL_REQUIRED, "window_only grant refused by executor policy");
    }
    if action.is_none_or(|a| a.raw.bool_of("require_seal").unwrap_or(true)) {
        return refuse(codes::GRANT_SEAL_REQUIRED, "action requires a seal-revocable grant");
    }
    Ok(())
}

fn input_script_sig(h: &HexField) -> &[u8] {
    match h {
        HexField::Bytes(b) => b,
        _ => &[],
    }
}

/// Witness Profile `W` over the reported inputs of `tx` (`CHAIN_TX_CONSTRUCTION`). With
/// `require_inputs`, a transaction reporting no inputs fails.
// SPEC-GAP EXEC-G7
pub fn check_tx_profile_w(view: &ChainView, tx: &Tx, require_inputs: bool) -> RResult<()> {
    if tx.inputs.is_empty() && !require_inputs {
        return Ok(());
    }
    let empty: Vec<Vec<u8>> = Vec::new();
    let spks: Vec<Option<Vec<u8>>> = tx.inputs.iter().map(|i| i.prev.as_ref().and_then(|p| view.output(p)).and_then(|o| o.script_pubkey.bytes().map(<[u8]>::to_vec))).collect();
    let inputs: Vec<WitnessInput<'_>> = tx
        .inputs
        .iter()
        .zip(spks.iter())
        .map(|(i, spk)| WitnessInput { script_sig: input_script_sig(&i.script_sig), witness: i.witness.as_deref().unwrap_or(&empty), prevout_script_pubkey: spk.as_deref() })
        .collect();
    sl_ledger::check_profile_w(&inputs).map_err(|e| Refusal::from(e).context(format!("tx {}", tx.txid)))
}

/// Step 10c issuance anchor of one grant:
/// 1. presenter-named confirmed anchor with one well-formed `SLNK` frame; action `0x01`, or
///    `0x02` for root grants only; exact `typed_digest(seallink-issuance/1)` commitment, or for
///    `0x02` a `batch_proof` whose leaf is that digest and whose root is the commitment
///    (`CHAIN_FRAME_INVALID`);
/// 2. `recent_block` recency `R < A <= R + K` (`CHAIN_RECENCY_INVALID`);
/// 3. construction `W`, Witness Profile `W` on `T` and `A`, exact linkage
///    `(seal_txid, seal_vout + 1)` (plus the parent row coin for a child) and funding inputs
///    confirmed `< anchor_height` (`CHAIN_TX_CONSTRUCTION`);
/// 4. anchor depth `>= max(min_depth, operator_min_depth)` (`CHAIN_DEPTH_INSUFFICIENT`).
pub fn verify_issuance_anchor(view: &ChainView, opts: &ExecOptions, grant: &Grant, entry: &PathEntry, row: Option<&RowBinding>) -> RResult<IssuanceAnchor> {
    let frame_invalid = |m: String| Refusal::new(codes::CHAIN_FRAME_INVALID, m);
    let txid = entry.issuance_txid.as_deref().ok_or_else(|| frame_invalid(format!("grant {}: proof_path entry names no issuance_txid", grant.id)))?;
    let a = confirmed_anchor(view, txid, codes::CHAIN_FRAME_INVALID)?;
    let digest = grant.issuance_digest();
    let is_child = !grant.is_root();
    match a.action() {
        0x01 => a.expect(&[0x01], &digest)?,
        0x02 if !is_child => {
            let bp = entry.batch_proof.as_ref().ok_or_else(|| frame_invalid("0x02 batch anchor without batch_proof".into()))?;
            let proof = sl_merkle::proof::MerkleProof::from_json(bp).map_err(|e| frame_invalid(format!("batch_proof malformed: {e}")))?;
            if proof.steps.len() > 16 {
                return Err(frame_invalid("batch_proof has more than 16 steps".into()));
            }
            if proof.leaf_digest != digest {
                return Err(frame_invalid("batch_proof leaf_digest != typed_digest(seallink-issuance/1)".into()));
            }
            let commitment = a.commitment().ok_or_else(|| frame_invalid("0x02 frame without commitment".into()))?;
            sl_merkle::batch::verify_batch_proof(&proof, &commitment).map_err(|e| frame_invalid(format!("batch_proof does not verify: {e}")))?;
        }
        0x02 => return Err(frame_invalid("0x02 batch issuance is root-grant-only (depth-2 child requires 0x01)".into())),
        other => return Err(frame_invalid(format!("issuance anchor carries action 0x{other:02x}"))),
    }
    let rb = grant.recent_block().unwrap_or_default();
    check_recency(view, rb, a.height, opts.grant_recency_blocks)?;
    let construction = grant.revocation().and_then(|r| r.str_of("construction")).unwrap_or("W");
    sl_ledger::check_construction_profile(construction).map_err(Refusal::from)?;
    let (seal_txid, seal_vout) = grant.seal_outpoint().ok_or_else(|| Refusal::new(codes::CHAIN_TX_CONSTRUCTION, "grant seal outpoint missing"))?;
    // SPEC-GAP EXEC-G7: an unknown / unconfirmed seal-creation tx `T` is a seal-state question
    // (`SEAL_UNAVAILABLE` below), not a construction failure.
    let t_confirmed = view.confirmed_tx(&seal_txid).is_some();
    if let Some(t) = view.tx(&seal_txid).filter(|_| t_confirmed) {
        check_tx_profile_w(view, t, false)?;
    }
    check_tx_profile_w(view, a.tx, true)?;
    if !t_confirmed {
        check_depth(&opts.chain, a.depth, grant.min_depth())?;
        return Ok(IssuanceAnchor { txid: a.tx.txid.clone(), height: a.height, depth: a.depth, action: a.action() });
    }
    let inputs: Vec<AnchorInput<String>> = a
        .tx
        .inputs
        .iter()
        .filter_map(|i| i.prev.as_ref())
        .map(|p| AnchorInput { txid: p.txid.clone(), vout: p.vout as u32, prev_confirmed_height: view.confirmed_tx(&p.txid).and_then(|t| t.confirmed_height) })
        .collect();
    let link_spk = view.output(&Outpoint::new(seal_txid.clone(), seal_vout + 1)).and_then(|o| o.script_pubkey.bytes());
    let seals = [AnchoredSeal { seal_txid: seal_txid.clone(), seal_vout: seal_vout as u32, linkage_script_pubkey: link_spk }];
    let row_coin = row.map(|r| (&r.row_coin.txid, r.row_coin.vout as u32));
    sl_ledger::check_w_linkage(&inputs, &seals, row_coin, a.height).map_err(|e| Refusal::from(e).context(format!("anchor {}", a.tx.txid)))?;
    check_depth(&opts.chain, a.depth, grant.min_depth())?;
    Ok(IssuanceAnchor { txid: a.tx.txid.clone(), height: a.height, depth: a.depth, action: a.action() })
}

/// Single-use evaluation context (the request being authorized).
#[derive(Clone, Copy, Debug)]
pub struct SingleUseCtx<'a> {
    /// `invocation_id` (hex).
    pub invocation_id: &'a str,
    /// `content_addr(invocation)`.
    pub invocation_content_addr: [u8; 32],
    /// Presenter-delivered `use_txid` (`None` = derive from the observed branch-0 spend).
    pub use_txid: Option<&'a str>,
}

fn close_grant(view: &ChainView, journal: &mut FencedJournal, grant: &Grant, spend_txid: Option<&str>) -> RResult<()> {
    journal.record_closure(ClosureSubject::Id { kind: Some(IdKind::Grant), id: grant.id.clone() }, codes::SEAL_SPENT, view.now.unwrap_or(0), view.tip_height, spend_txid)?;
    Ok(())
}

/// Step 10c seal state at `required_depth = max(grant.min_depth, operator_min_depth)`.
///
/// * revocable (SPEC-02 §6.1): `revoked` -> durable grant closure + `SEAL_SPENT`;
///   `unavailable` -> `SEAL_UNAVAILABLE` (or `CHAIN_SCRIPT_UNSUPPORTED` / `CHAIN_UNHEALTHY`);
/// * single-use (SPEC-02 §6.2): `awaiting_spend` -> `SEAL_UNAVAILABLE`; closing `revoked` ->
///   durable closure + `SEAL_SPENT`; foreign `0x11` -> `SEAL_SPENT` without closure (anti-DoS);
///   `pending_confirm` -> `CHAIN_DEPTH_INSUFFICIENT`; `ready_once` already consumed by a
///   different `invocation_id` -> `INVOKE_REPLAY`. Returns the attributed `use_txid`.
///
/// Without a [`SingleUseCtx`] a single-use grant refuses `SEAL_UNAVAILABLE`.
// SPEC-GAP EXEC-G8
pub fn evaluate_grant_seal(view: &ChainView, opts: &ExecOptions, grant: &Grant, journal: &mut FencedJournal, single_use: Option<SingleUseCtx<'_>>) -> RResult<Option<String>> {
    let Some(seal) = grant.seal() else { return Ok(None) };
    let depth = grant.min_depth();
    if !grant.is_single_use() {
        return match evaluate_seal(view, &opts.chain, seal, depth)? {
            SealState::Unspent { .. } => Ok(None),
            SealState::Revoked(sp) => {
                close_grant(view, journal, grant, sp.spend_txid.as_deref())?;
                refuse(codes::SEAL_SPENT, format!("grant {} seal spent by {:?}", grant.id, sp.spend_txid))
            }
            SealState::Unavailable(r) => Err(r),
        };
    }
    let Some(su) = single_use else {
        return refuse(codes::SEAL_UNAVAILABLE, "single-use grant evaluated without an invocation");
    };
    match evaluate_single_use_seal(view, &opts.chain, seal, su.use_txid, &su.invocation_content_addr, depth)? {
        SingleUseState::AwaitingSpend => refuse(codes::SEAL_UNAVAILABLE, "single-use seal awaiting grantee spend"),
        SingleUseState::Revoked { closing: true, spend } => {
            close_grant(view, journal, grant, spend.spend_txid.as_deref())?;
            refuse(codes::SEAL_SPENT, format!("single-use seal revoked by {:?}", spend.spend_txid))
        }
        SingleUseState::Revoked { closing: false, spend } => refuse(codes::SEAL_SPENT, format!("foreign 0x11 presentation ({:?}); no closure", spend.spend_txid)),
        SingleUseState::PendingConfirm { depth, .. } => refuse(codes::CHAIN_DEPTH_INSUFFICIENT, format!("0x11 use at depth {depth}")),
        SingleUseState::ReadyOnce { use_txid, .. } => {
            if let Some((inv, _)) = journal.state().single_use_consumed.get(&grant.id) {
                if inv != su.invocation_id {
                    return refuse(codes::INVOKE_REPLAY, "single-use grant already consumed by another invocation");
                }
            }
            Ok(Some(use_txid))
        }
    }
}

/// `true` iff `v` is a JSON object (helper for optional presented objects).
pub fn is_obj(v: Option<&Value>) -> bool {
    v.is_some_and(Value::is_object)
}
