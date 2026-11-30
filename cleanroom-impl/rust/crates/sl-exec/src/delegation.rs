//! SPEC-06 §3 / §4 Step 9: bounded depth-2 re-delegation (`SL-GRNT-009..011`): grouped rows,
//! R8.5 whole-parent budget, R8.6 pairwise disjointness and row-coin spends, stop coins,
//! delegation-key signatures and mechanical child narrowing.

use crate::chain::GrantChain;
use crate::config::ExecOptions;
use crate::grant::{jcs_eq, opt_jcs_eq, Grant};
use sl_chain::{evaluate_seal, ChainView, Outpoint, SealState};
use sl_core::{codes, Value};
use sl_journal::{refuse, ClosureSubject, FencedJournal, RResult, Refusal};
use std::collections::BTreeMap;

/// The parent row a depth-2 child occupies.
#[derive(Clone, Debug, PartialEq)]
pub struct RowBinding {
    pub parent_grant_id: String,
    /// Global 1-based ordinal.
    pub ordinal: u64,
    /// Index of the group in `delegate.groups`.
    pub group: usize,
    /// The group's `template`.
    pub template: Value,
    /// The row coin `(range.txid, first + offset)` and its `P2WPKH` policy.
    pub row_coin: Outpoint,
    pub row_policy: Value,
    /// Stop coin `(stop_txid, stop_first + offset)` and its policy, if the range declares one.
    pub stop_coin: Option<(Outpoint, Value)>,
    /// `template.notary_mode`.
    pub notary_mode: String,
}

/// `(kind, resource, unit, window)` quota identity.
pub type QuotaTuple = (String, String, String, String);

/// The identity tuple of a `Quota` object.
pub fn quota_tuple(q: &Value) -> Option<QuotaTuple> {
    Some((q.str_of("kind")?.to_string(), q.str_of("resource")?.to_string(), q.str_of("unit")?.to_string(), q.str_of("window")?.to_string()))
}

fn quota_max(q: &Value) -> Option<u128> {
    q.str_of("max").and_then(sl_core::parse_uint64_str).map(u128::from)
}

/// `sum over capabilities sharing q of int(max)` for every quota tuple of `caps`.
fn caps_by_tuple(caps: &[Value]) -> BTreeMap<QuotaTuple, u128> {
    let mut m: BTreeMap<QuotaTuple, u128> = BTreeMap::new();
    for c in caps {
        for q in c.arr_of("quotas") {
            if let (Some(t), Some(mx)) = (quota_tuple(q), quota_max(q)) {
                *m.entry(t).or_insert(0) += mx;
            }
        }
    }
    m
}

/// R8.5 whole-parent aggregate budget (`GRANT_CHILD_WIDER`): for every quota tuple `q` of any
/// group template, a pool entry must exist, `pool_max(q) <= root_cap(q)` whenever the root grant
/// itself carries `q`, and `sum_g rows(g) * cap(g, q) <= pool_max(q)` (exact arithmetic).
// SPEC-GAP EXEC-G4
pub fn check_pool_budget(root: &Grant) -> RResult<()> {
    let Some(d) = root.delegate() else { return Ok(()) };
    let wider = |m: String| refuse(codes::GRANT_CHILD_WIDER, m);
    let mut pools: BTreeMap<QuotaTuple, u128> = BTreeMap::new();
    for p in d.arr_of("pools") {
        if let (Some(t), Some(mx)) = (quota_tuple(p), quota_max(p)) {
            pools.entry(t).or_insert(mx);
        }
    }
    let root_caps = caps_by_tuple(root.capabilities());
    let mut demand: BTreeMap<QuotaTuple, u128> = BTreeMap::new();
    for g in d.arr_of("groups") {
        let rows: u128 = g.arr_of("ranges").iter().filter_map(|r| r.u64_of("count")).map(u128::from).sum();
        let caps = caps_by_tuple(g.get("template").map(|t| t.arr_of("capabilities")).unwrap_or(&[]));
        for (q, cap) in caps {
            let e = demand.entry(q).or_insert(0);
            *e = match rows.checked_mul(cap).and_then(|x| e.checked_add(x)) {
                Some(v) => v,
                None => return wider("R8.5 aggregate overflows".into()),
            };
        }
    }
    for (q, need) in &demand {
        let Some(pool) = pools.get(q) else {
            return wider(format!("no delegate.pools entry for quota {q:?}"));
        };
        if let Some(rc) = root_caps.get(q) {
            if pool > rc {
                return wider(format!("pool_max {pool} > root cap {rc} for {q:?}"));
            }
        }
        if need > pool {
            return wider(format!("sum rows * cap = {need} > pool_max {pool} for {q:?}"));
        }
    }
    Ok(())
}

/// One half-open outpoint interval `[start, end)` on a txid.
type Interval = (String, u64, u64, &'static str);

/// R8.6: every `(txid, vout)` across all row ranges and stop-coin ranges of all groups, plus the
/// parent's own seal and its linkage output `(seal_txid, seal_vout + 1)`, are pairwise disjoint
/// (and `first + count <= 2^32`) — `GRANT_ROW_INVALID`.
pub fn check_row_disjointness(root: &Grant) -> RResult<()> {
    let Some(d) = root.delegate() else { return Ok(()) };
    let invalid = |m: String| refuse(codes::GRANT_ROW_INVALID, m);
    let mut iv: Vec<Interval> = Vec::new();
    const LIMIT: u64 = 1 << 32;
    for g in d.arr_of("groups") {
        for r in g.arr_of("ranges") {
            let (Some(t), Some(first), Some(count)) = (r.str_of("txid"), r.u64_of("first"), r.u64_of("count")) else {
                return invalid("malformed row range".into());
            };
            if first + count > LIMIT {
                return invalid(format!("row range {t}:{first}+{count} exceeds 2^32"));
            }
            iv.push((t.to_string(), first, first + count, "row"));
            if let (Some(st), Some(sf)) = (r.str_of("stop_txid"), r.u64_of("stop_first")) {
                if sf + count > LIMIT {
                    return invalid(format!("stop range {st}:{sf}+{count} exceeds 2^32"));
                }
                iv.push((st.to_string(), sf, sf + count, "stop"));
            }
        }
    }
    if let Some((t, v)) = root.seal_outpoint() {
        iv.push((t, v, v + 2, "seal+linkage"));
    }
    iv.sort();
    for w in iv.windows(2) {
        if w[0].0 == w[1].0 && w[1].1 < w[0].2 {
            return invalid(format!("{} range {}:{}..{} overlaps {} range starting at {}", w[0].3, w[0].0, w[0].1, w[0].2, w[1].3, w[1].1));
        }
    }
    Ok(())
}

/// Resolve the row of `ordinal` (global 1-based, signed group/range order) in `root.delegate`
/// (`GRANT_ROW_INVALID` if out of range).
pub fn locate_row(root: &Grant, ordinal: u64) -> RResult<RowBinding> {
    let d = root.delegate().ok_or_else(|| Refusal::new(codes::GRANT_NOT_DELEGABLE, "root carries no delegate"))?;
    let mut o = ordinal;
    if o == 0 {
        return refuse(codes::GRANT_ROW_INVALID, "ordinal 0");
    }
    for (gi, g) in d.arr_of("groups").iter().enumerate() {
        for r in g.arr_of("ranges") {
            let count = r.u64_of("count").unwrap_or(0);
            if o <= count {
                let off = o - 1;
                let first = r.u64_of("first").unwrap_or(0);
                let row_coin = Outpoint::new(r.str_of("txid").unwrap_or_default(), first + off);
                let stop_coin = match (r.str_of("stop_txid"), r.u64_of("stop_first"), r.get("stop_script_policy")) {
                    (Some(st), Some(sf), Some(sp)) => Some((Outpoint::new(st, sf + off), sp.clone())),
                    _ => None,
                };
                let template = g.get("template").cloned().unwrap_or(Value::Null);
                let notary_mode = template.str_of("notary_mode").unwrap_or("none").to_string();
                return Ok(RowBinding {
                    parent_grant_id: root.id.clone(),
                    ordinal,
                    group: gi,
                    template,
                    row_coin,
                    row_policy: r.get("script_policy").cloned().unwrap_or(Value::Null),
                    stop_coin,
                    notary_mode,
                });
            }
            o -= count;
        }
    }
    refuse(codes::GRANT_ROW_INVALID, format!("ordinal {ordinal} outside every row range"))
}

/// The row coin must exist as a confirmed output matching its `P2WPKH` policy, created at or
/// before `parent.recent_block` (`GRANT_ROW_INVALID`; a missing creation tx fails closed).
pub fn check_row_coin(view: &ChainView, root: &Grant, row: &RowBinding) -> RResult<()> {
    let invalid = |m: String| refuse(codes::GRANT_ROW_INVALID, m);
    let Some(tx) = view.tx(&row.row_coin.txid) else {
        return invalid(format!("row coin creation tx {} unavailable", row.row_coin.txid));
    };
    if !view.is_confirmed(tx) {
        return invalid("row coin creation tx not confirmed on the active chain".into());
    }
    let r_h = root.recent_block().and_then(|h| view.block_height(h));
    match (tx.confirmed_height, r_h) {
        (Some(h), Some(r)) if h <= r => {}
        (h, r) => return invalid(format!("row coin confirmed at {h:?} after parent.recent_block {r:?}")),
    }
    let Some(out) = tx.outputs.get(&row.row_coin.vout) else {
        return invalid(format!("row coin output {} unknown", row.row_coin));
    };
    let Some(spk) = out.script_pubkey.bytes() else { return invalid("row coin script unreadable".into()) };
    let pol = sl_ledger::ScriptPolicy::from_json(&row.row_policy).map_err(|e| Refusal::new(codes::GRANT_ROW_INVALID, format!("row script_policy: {e}")))?;
    if pol.check_matches_script_pubkey(spk).is_err() {
        return invalid(format!("row coin {} script does not match range script_policy", row.row_coin));
    }
    Ok(())
}

/// The child's individual `0x01` issuance anchor must spend the exact row coin
/// (`GRANT_ROW_INVALID`). The child's own linkage output `(child_seal_txid, child_seal_vout + 1)`
/// is verified with Witness Profile `W` at Step 10c (`CHAIN_TX_CONSTRUCTION`).
// SPEC-GAP EXEC-G5
pub fn check_child_anchor_spends(view: &ChainView, _child: &Grant, anchor_txid: Option<&str>, row: &RowBinding) -> RResult<()> {
    let Some(a) = anchor_txid.and_then(|t| view.tx(t)) else {
        return refuse(codes::GRANT_ROW_INVALID, "child issuance anchor unavailable: row coin spend unverifiable");
    };
    if a.input_spending(&row.row_coin).is_none() {
        return refuse(codes::GRANT_ROW_INVALID, format!("child anchor {} does not spend row coin {}", a.txid, row.row_coin));
    }
    Ok(())
}

/// Live stop coin (`notary_mode = "optional_stop"` or any range declaring stop coins):
/// unavailable -> `SEAL_UNAVAILABLE`; spent -> durable `row` closure + `GRANT_ROW_STOPPED`.
pub fn check_stop_coin(view: &ChainView, opts: &ExecOptions, row: &RowBinding, journal: &mut FencedJournal) -> RResult<()> {
    let Some((op, pol)) = &row.stop_coin else { return Ok(()) };
    let seal = sl_core::obj! { "txid" => op.txid.as_str(), "vout" => op.vout, "script_policy" => pol.clone() };
    match evaluate_seal(view, &opts.chain, &seal, 1)? {
        SealState::Unspent { .. } => Ok(()),
        SealState::Unavailable(r) => Err(Refusal::new(codes::SEAL_UNAVAILABLE, format!("stop coin {op}: {}", r.detail))),
        SealState::Revoked(sp) => {
            journal.record_closure(
                ClosureSubject::Row { grant_id: row.parent_grant_id.clone(), ordinal: row.ordinal },
                codes::GRANT_ROW_STOPPED,
                view.now.unwrap_or(0),
                view.tip_height,
                sp.spend_txid.as_deref(),
            )?;
            refuse(codes::GRANT_ROW_STOPPED, format!("stop coin {op} spent"))
        }
    }
}

/// The child envelope's `signatures.policy` must equal `{"m":1,"pks":[parent.delegate.key]}`
/// (`WIRE_SIGNATURE`; the signatures themselves were verified at Step 3a).
pub fn check_child_signer(root: &Grant, child: &Grant) -> RResult<()> {
    let key = root.delegate().and_then(|d| d.str_of("key")).unwrap_or_default();
    let expected = sl_chain::single_key_policy(key);
    match child.signature_policy() {
        Some(p) if jcs_eq(p, &expected) => Ok(()),
        _ => refuse(codes::WIRE_SIGNATURE, "child signatures.policy != parent.delegate.key"),
    }
}

/// Presence rank under the total order `omitted (0) < up (2) < uv (3)`.
pub fn presence_rank(p: Option<&str>) -> u8 {
    match p {
        Some("uv") => 3,
        Some("up") => 2,
        Some("declared") => 1,
        _ => 0,
    }
}

/// Owner-policy canonical equality of two `NamePin`-like objects `(name, registration, owner_policy)`.
pub fn name_pin_eq(a: &Value, b: &Value) -> bool {
    let canon = |v: &Value| v.get("owner_policy").and_then(|p| sl_ledger::ScriptPolicy::from_json(p).ok()).map(|p| p.canonical_jcs());
    a.str_of("name").is_some() && a.str_of("name") == b.str_of("name") && opt_jcs_eq(a.get("registration"), b.get("registration")) && canon(a).is_some() && canon(a) == canon(b)
}

/// Child-within-parent mechanical narrowing (`SL-GRNT-010`, `GRANT_CHILD_WIDER`), except the
/// `member_class` membership proof (returned as `true` = "membership proof still required").
pub fn check_child_narrowing(root: &Grant, child: &Grant, row: &RowBinding) -> RResult<bool> {
    let wider = |m: &str| refuse(codes::GRANT_CHILD_WIDER, m.to_string());
    let d = root.delegate().cloned().unwrap_or(Value::Null);
    let t = &row.template;
    if child.genesis() != root.genesis() {
        return wider("child genesis != parent genesis");
    }
    if child.contract_id() != root.contract_id() {
        return wider("child contract_id != parent contract_id");
    }
    if !opt_jcs_eq(child.executor(), t.get("executor")) || child.executor().is_none() {
        return wider("child executor != template.executor");
    }
    if child.revocation_mode() != Some("seal") {
        return wider("child revocation.mode != seal");
    }
    let csk = d.str_of("child_seal_key");
    let sp = child.seal().and_then(|s| s.get("script_policy"));
    let issuer_key = match sp.and_then(|p| p.str_of("kind")) {
        Some("key") => sp.and_then(|p| p.str_of("pk")),
        Some("branch") if sp.and_then(|p| p.str_of("template")) == Some("single_use_1_of_2") => sp.and_then(|p| p.get("keys")).and_then(|k| k.str_of("issuer")),
        _ => None,
    };
    if issuer_key.is_none() || issuer_key != csk {
        return wider("child seal issuer branch not controlled by parent.delegate.child_seal_key");
    }
    if child.not_before_height() < root.not_before_height() || child.not_after_height() > root.not_after_height() {
        return wider("child window not within parent window");
    }
    if child.min_depth() < root.min_depth() {
        return wider("child min_depth < parent min_depth");
    }
    if let Some(pu) = root.not_after_unix() {
        match child.not_after_unix() {
            Some(cu) if cu <= pu => {}
            _ => return wider("child not_after_unix absent or later than parent's"),
        }
    }
    let tcaps = t.arr_of("capabilities");
    if !sl_wire::capabilities_narrow(child.capabilities(), tcaps) {
        return wider("child capabilities do not narrow the row template");
    }
    let rule = t.get("recipient_rule").cloned().unwrap_or(Value::Null);
    let rec = child.recipient().cloned().unwrap_or(Value::Null);
    match rule.str_of("mode") {
        Some("exact_key") => {
            if rec.str_of("mode") != Some("key") {
                return wider("recipient_rule exact_key requires recipient.mode = key");
            }
            if rec.str_of("alg") != rule.str_of("alg") || rec.str_of("key") != rule.str_of("key") || rec.str_of("rp_id") != rule.str_of("rp_id") {
                return wider("child recipient key != recipient_rule.exact_key");
            }
            if presence_rank(rec.str_of("presence")) < presence_rank(rule.str_of("presence")) {
                return wider("child recipient presence weaker than recipient_rule");
            }
            Ok(false)
        }
        Some("exact_name") => {
            if rec.str_of("mode") != Some("name") || !name_pin_eq(&rec, &rule) {
                return wider("child recipient != recipient_rule.exact_name");
            }
            if presence_rank(rec.str_of("min_presence")) < presence_rank(rule.str_of("min_presence")) {
                return wider("child recipient min_presence weaker than recipient_rule");
            }
            Ok(false)
        }
        Some("member_class") => {
            if rec.str_of("mode") != Some("name") {
                return wider("recipient_rule member_class requires recipient.mode = name");
            }
            if presence_rank(rec.str_of("min_presence")) < presence_rank(rule.str_of("min_presence")) {
                return wider("child recipient min_presence weaker than recipient_rule");
            }
            Ok(true)
        }
        _ => wider("unknown recipient_rule"),
    }
}

/// Convenience: the row binding of a delegated chain (`None` for a root-only chain).
pub fn row_of(chain: &GrantChain) -> RResult<Option<RowBinding>> {
    let Some(child) = chain.child() else { return Ok(None) };
    let (_, ord) = child.parent().ok_or_else(|| Refusal::new(codes::GRANT_NOT_DELEGABLE, "child without parent"))?;
    locate_row(chain.root(), ord).map(Some)
}
