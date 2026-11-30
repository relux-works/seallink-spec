//! The deterministic name-binding automaton (SPEC-04 §5.1, §6, §6.1): `dual_party_delayed`
//! `0x0c` recovery with `0x10` cancels and burns, `0x13` voluntary rebind (known / unknown
//! preimage, stall, intercept, Step 3 activation) and authenticated emancipation, evaluated
//! per ascending event height in the 5-subphase order `1 -> 2 -> 3 -> 4 -> 4b` under the
//! `MAX_AUTOMATON_STEPS` budget.

use crate::engine::{check_firstupdate, frame_parts, profile_w_ok, Bind, Ctx, Spine, A_BINDING, A_CANCEL, A_REBIND};
use crate::types::{BindingMode, RebindOutcome, RecoveryOutcome};
use crate::util::{self, observe_spend, SpendObs};
use sl_chain::{refuse, HexField, Lineage, NameValue, Outpoint, RResult, Refusal, Tx};
use sl_core::{codes, Value};
use sl_ledger::ScriptPolicy;
use std::collections::BTreeSet;

/// Namecoin Binding Profile v1 `voluntary_rebind_max_delay_blocks`.
pub(crate) const VOLUNTARY_REBIND_MAX_DELAY: u64 = 35_000;
/// Minimum voluntary / unknown-preimage delay.
pub(crate) const MIN_REBIND_DELAY: u64 = 144;
/// `nVersion = 0x7100` (Namecoin name transactions).
pub(crate) const NAMECOIN_TX_VERSION: u64 = 0x7100;

/// One confirmed update of a lineage (lenient, authorship computed along the chain).
#[derive(Clone, Debug)]
pub(crate) struct Upd {
    pub height: u64,
    pub block_time: Option<u64>,
    pub txid: Option<String>,
    pub outpoint: Option<Outpoint>,
    pub prev: Option<Outpoint>,
    pub policy: Option<ScriptPolicy>,
    /// Owner-authored (`SIGHASH_ALL` under the previous step's policy; `updates[0]`:
    /// self-funded).
    pub authored: bool,
    /// Owner-authored and the policy is unchanged.
    pub self_update: bool,
    /// Parsed name value (`None` if unparseable).
    pub value: Option<NameValue>,
    /// Raw value bytes are exactly `{}`.
    pub value_is_empty_object: bool,
    /// `(action, commitment)` of a well-formed standard frame of an owner-authored update.
    pub frame: Option<(u8, [u8; 32])>,
    /// Owner-authored update with a malformed `SLNK` frame (`CHAIN_FRAME_INVALID`) or a critical
    /// forward-only `0x15..0x1f` frame (`ORIGIN_STATUS_INCOMPLETE`), in effect from its height.
    pub frame_err: Option<Refusal>,
    pub version: Option<u64>,
}

/// A lineage scan: its confirmed updates below `first_error_height`.
#[derive(Clone, Debug)]
pub(crate) struct Lin<'a> {
    pub lineage: &'a Lineage,
    pub upds: Vec<Upd>,
}

impl Lin<'_> {
    /// `true` iff the history is complete strictly below height `b` (no truncation before `b`).
    pub(crate) fn complete_below(&self, b: u64) -> bool {
        if !self.lineage.history_truncated && self.lineage.first_error_height.is_none() {
            return true;
        }
        matches!(self.lineage.first_error_height, Some(f) if f >= b)
    }
}

/// Scan a lineage (`None` if `name` has no lineage with `reg`).
pub(crate) fn scan<'a>(ctx: &Ctx<'a>, name: &str, reg: &Outpoint) -> Option<Lin<'a>> {
    let lineage = ctx.view.lineage_by_registration(name, reg)?;
    let mut upds: Vec<Upd> = Vec::new();
    let tip = ctx.view.tip_height.unwrap_or(0);
    for (i, u) in lineage.updates.as_deref().unwrap_or(&[]).iter().enumerate() {
        let Some(h) = u.confirmed_height.filter(|h| *h <= tip) else { continue };
        if lineage.first_error_height.is_some_and(|f| h >= f) {
            break;
        }
        let policy = u.owner_policy.policy().cloned();
        let prev_upd = upds.last();
        let authored = if i == 0 {
            u.firstupdate_self_funded == Some(true)
        } else {
            match prev_upd.and_then(|p| p.policy.clone()) {
                Some(pp) => sl_chain::authored_by_previous(u, &pp) && u.prev_input.as_ref().and_then(|p| p.outpoint.as_ref()) == prev_upd.and_then(|p| p.outpoint.as_ref()),
                None => false,
            }
        };
        let self_update = authored && i > 0 && matches!((prev_upd.and_then(|p| p.policy.as_ref()), &policy), (Some(a), Some(b)) if util::same_policy(a, b));
        let (value, empty) = match &u.output_script {
            HexField::Bytes(b) => match sl_ledger::parse_name_output(b) {
                Ok(ns) => (NameValue::parse(&ns.value).ok(), ns.value == b"{}"),
                Err(_) => (None, false),
            },
            _ => (None, false),
        };
        let (frame, frame_err) = if !authored {
            (None, None)
        } else if !sl_chain::opreturns_well_formed(&u.opreturns) {
            (None, Some(Refusal::new(codes::CHAIN_FRAME_INVALID, format!("{name} update at {h}: malformed OP_RETURN hex"))))
        } else {
            match sl_ledger::evaluate_name_history_slnk(&sl_chain::opreturn_refs(&u.opreturns), h, None, true) {
                Ok(f) => (f.and_then(|lf| frame_parts(&lf.frame)), None),
                Err(e) => (None, Some(Refusal::from(e).context(format!("{name} update at {h}")))),
            }
        };
        upds.push(Upd {
            height: h,
            block_time: u.block_time,
            txid: u.txid.clone(),
            outpoint: u.outpoint(),
            prev: u.prev_input.as_ref().and_then(|p| p.outpoint.clone()),
            policy,
            authored,
            self_update,
            value,
            value_is_empty_object: empty,
            frame,
            frame_err,
            version: u.version,
        });
    }
    Some(Lin { lineage, upds })
}

/// A pending `0x0c` recovery.
#[derive(Clone, Debug)]
struct RecPending {
    /// Candidate index (`None` = withheld preimage).
    cand: Option<usize>,
    cid: [u8; 32],
    h_rec: u64,
    deadline: u64,
    /// Binding (index) active when the recovery opened (its lineage carries `0x10` cancels).
    from: usize,
}

/// `0x13` state.
#[derive(Clone, Debug)]
enum Rebind {
    None,
    Pending { cand: usize, h_13: u64, deadline: u64, h_offer: u64, b1: usize },
    Unknown { cid: [u8; 32], h_13: u64, deadline: u64, b1: usize },
    Stalled { cid: [u8; 32] },
    Awaiting { cand: usize, h_mature: u64, b1: usize },
}

/// Outcome of the automaton at the evaluation height.
#[derive(Clone, Debug)]
pub(crate) struct AutoOutcome {
    /// Index into the binding table of the effective binding.
    pub active: usize,
    pub active_since: u64,
    pub binds: Vec<Bind>,
    pub superseded: BTreeSet<String>,
    /// Ids that refuse `RECOVERY_FORBIDDEN` when asserted (pending / cancelled candidates).
    pub forbidden: BTreeSet<String>,
    pub recovery_burned: bool,
    pub recovery_outcome: Option<RecoveryOutcome>,
    pub rebind_outcome: Option<RebindOutcome>,
    /// State-4 emancipation height (wards).
    pub emancipated_at: Option<u64>,
    /// The active binding entered through `0x13` Step 3.
    pub voluntary_active: bool,
    /// Fail-closed result at the evaluation height (pending windows, stalls, ...).
    pub refusal: Option<Refusal>,
}

/// The automaton.
struct Auto<'c, 'a> {
    ctx: &'c Ctx<'a>,
    spine: &'c Spine,
    binds: Vec<Bind>,
    /// Binding index -> lineage scan (`None` = no lineage).
    lins: Vec<Option<Lin<'a>>>,
    active: usize,
    active_since: u64,
    superseded: BTreeSet<String>,
    forbidden: BTreeSet<String>,
    rec_seal: Option<Outpoint>,
    rec_seal_pending: bool,
    rec_burned: bool,
    rec: Option<RecPending>,
    rec_unknown_matured: bool,
    rec_outcome: Option<RecoveryOutcome>,
    rebind: Rebind,
    rebind_outcome: Option<RebindOutcome>,
    emancipated_at: Option<u64>,
    /// Active recovery binding promoted after the State-3 trigger (Path 2 candidate).
    post_trigger_rec: Option<(usize, Trigger)>,
    /// Owner policies of childhood (pre-trigger) recovery bindings.
    childhood: Vec<ScriptPolicy>,
    voluntary_active: bool,
    heights: BTreeSet<u64>,
    fail: Option<Refusal>,
}

/// Which State-3 trigger an emancipation path satisfied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trigger {
    Capacity(u64),
    Majority(u64),
}

/// Run the automaton from the verified initial binding.
pub(crate) fn run(ctx: &Ctx<'_>, spine: &Spine, initial: Bind, h_bind: u64) -> RResult<AutoOutcome> {
    for key in ["recovery_bindings", "voluntary_rebind_bindings"] {
        if let Some(v) = ctx.bundle.get(key) {
            if !v.is_array() {
                return refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("origin_bundle.{key} is not a list"));
            }
        }
    }
    // SPEC-GAP ORIG-G17: presenting recovery candidates under mode = "none" is an attempted
    // recovery (RECOVERY_FORBIDDEN).
    if !ctx.dual && !ctx.bundle.arr_of("recovery_bindings").is_empty() {
        return refuse(codes::RECOVERY_FORBIDDEN, "recovery bindings presented under name_recovery.mode = none");
    }
    let mut binds = vec![initial];
    for key in ["recovery_bindings", "voluntary_rebind_bindings"] {
        for v in ctx.bundle.arr_of(key) {
            if v.is_object() {
                binds.push(Bind::parse(ctx.cfg, v));
            }
        }
    }
    let lins = binds.iter().map(|b| b.registration.as_ref().and_then(|r| scan(ctx, &b.name, r))).collect();
    let mut a = Auto {
        ctx,
        spine,
        binds,
        lins,
        active: 0,
        active_since: h_bind,
        superseded: BTreeSet::new(),
        forbidden: BTreeSet::new(),
        rec_seal: if ctx.dual { util::outpoint_of(ctx.nr, "recovery_seal") } else { None },
        rec_seal_pending: false,
        rec_burned: false,
        rec: None,
        rec_unknown_matured: false,
        rec_outcome: None,
        rebind: Rebind::None,
        rebind_outcome: None,
        emancipated_at: None,
        post_trigger_rec: None,
        childhood: Vec::new(),
        voluntary_active: false,
        heights: BTreeSet::new(),
        fail: None,
    };
    a.seed_heights(h_bind);
    a.schedule_rec_seal()?;
    // SPEC-GAP ORIG-G24: one automaton step = one event height at which >= 1 transition
    // applies (heights with no relevant transition are free).
    let budget = ctx.cfg.max_automaton_steps;
    let mut steps = 0u64;
    let mut from = h_bind;
    while let Some(h) = a.heights.range(from..).next().copied() {
        if h > ctx.eval_h {
            break;
        }
        if a.step(h)? {
            steps += 1;
            if steps > budget {
                return refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("binding automaton exceeded max_automaton_steps {budget}"));
            }
        }
        if a.fail.is_some() {
            break;
        }
        from = h + 1;
    }
    a.finish()
}

impl<'c, 'a> Auto<'c, 'a> {
    fn seed_heights(&mut self, h_bind: u64) {
        let eval = self.ctx.eval_h;
        for l in self.lins.iter().flatten() {
            for u in &l.upds {
                if u.height >= h_bind && u.height <= eval {
                    self.heights.insert(u.height);
                }
            }
        }
        if let Some((h, _)) = &self.spine.capacity {
            self.heights.insert(*h);
        }
    }

    fn add_height(&mut self, h: u64) {
        if h <= self.ctx.eval_h {
            self.heights.insert(h);
        }
    }

    /// Schedule the spend of the current recovery seal.
    fn schedule_rec_seal(&mut self) -> RResult<()> {
        self.rec_seal_pending = false;
        let Some(seal) = self.rec_seal.clone() else { return Ok(()) };
        match observe_spend(self.ctx.view, &seal, self.ctx.eval_h, self.ctx.live) {
            SpendObs::Unspent => {}
            SpendObs::Pending { .. } => self.rec_seal_pending = true,
            SpendObs::Confirmed { height, .. } => self.add_height(height),
        }
        Ok(())
    }

    fn is_ward(&self) -> bool {
        self.ctx.gp.is_some()
    }

    fn autonomous_at(&self, h: u64) -> bool {
        !self.is_ward() || self.emancipated_at.is_some_and(|e| e <= h)
    }

    /// One event height through the five subphases; `Ok(true)` iff any transition applied.
    fn step(&mut self, h: u64) -> RResult<bool> {
        let mut changed = false;
        changed |= self.phase1(h);
        changed |= self.phase2(h)?;
        if self.fail.is_some() {
            return Ok(true);
        }
        changed |= self.cancels(h, false)?;
        changed |= self.phase4(h)?;
        changed |= self.cancels(h, true)?;
        Ok(changed)
    }

    // ---------------- Phase 1: emancipation and Step 3 ----------------

    fn phase1(&mut self, h: u64) -> bool {
        let mut changed = false;
        if self.is_ward() && self.emancipated_at.is_none() {
            if let Some(e) = self.try_emancipate(h) {
                self.emancipated_at = Some(e);
                changed = true;
            }
        }
        if let Rebind::Awaiting { cand, h_mature, b1 } = self.rebind.clone() {
            if self.step3_activation(cand, h_mature, h).is_some() {
                self.promote_voluntary(cand, b1, h);
                changed = true;
            }
        }
        changed
    }

    /// Emancipation completed at or before `h` (Path 1 cooperative handover, or Path 2 governed
    /// recovery promoted post-trigger with a subject self-update).
    fn try_emancipate(&self, h: u64) -> Option<u64> {
        // Path 2. SPEC-GAP ORIG-G19: any confirmed subject self-update under B_rec.owner_policy
        // at <= h qualifies (also one confirmed before h_rec / h_promo); emancipation takes
        // effect at max(h_promo, H_self).
        if let Some((idx, trig)) = self.post_trigger_rec {
            if idx == self.active {
                let b = &self.binds[idx];
                let lin = self.lins[idx].as_ref()?;
                let self_upd = lin.upds.iter().find(|u| u.height <= h && u.self_update && u.policy.as_ref().is_some_and(|p| util::same_policy(p, b.policy())));
                if self_upd.is_some() && self.disjoint(b.policy(), trig, Some(idx)) {
                    return Some(h);
                }
            }
        }
        // Path 1.
        let (h_cap, k) = self.spine.capacity.as_ref()?;
        if *h_cap > h {
            return None;
        }
        let lin = self.lins[self.active].as_ref()?;
        let xfer = lin.upds.iter().position(|u| u.height >= *h_cap && u.height <= h && u.authored && u.policy.as_ref().is_some_and(|p| util::same_policy(p, k)))?;
        let self_upd = lin.upds.iter().skip(xfer + 1).find(|u| u.height <= h && u.self_update && u.policy.as_ref().is_some_and(|p| util::same_policy(p, k)))?;
        let _ = self_upd;
        if !self.disjoint(k, Trigger::Capacity(*h_cap), None) {
            return None;
        }
        Some(h)
    }

    /// SL-ORIG-011 mandatory x-coordinate disjointness of the emancipated policy.
    /// `exclude`: the governed-recovery binding being emancipated (its own updates are the
    /// subject's, not guardian updates).
    fn disjoint(&self, k: &ScriptPolicy, trig: Trigger, exclude: Option<usize>) -> bool {
        let mut pre: Vec<ScriptPolicy> = Vec::new();
        if let Some(p) = self.ctx.p.get("claims").and_then(|c| util::policy_of(c, "intended_owner_policy")) {
            pre.push(p);
        }
        pre.extend(self.childhood.iter().cloned());
        // SPEC-GAP ORIG-G6: "pre-trigger guardian update" = every update on a binding the ward
        // held (initial, superseded, current) confirmed before the trigger (`h < h_cap`, or
        // block_time missing / `< T`), excluding the post-trigger B_rec being emancipated.
        let mut held: Vec<usize> = vec![0];
        held.extend(self.superseded_indices());
        held.push(self.active);
        held.sort();
        held.dedup();
        held.retain(|i| Some(*i) != exclude);
        for i in held {
            let Some(lin) = self.lins[i].as_ref() else { continue };
            for u in &lin.upds {
                let pre_trigger = match trig {
                    Trigger::Capacity(hc) => u.height < hc,
                    // A missing block_time counts as pre-majority (SL-ORIG-011).
                    Trigger::Majority(t) => u.block_time.is_none_or(|bt| bt < t),
                };
                if pre_trigger {
                    if let Some(p) = &u.policy {
                        pre.push(p.clone());
                    }
                }
            }
        }
        !pre.iter().any(|p| util::share_xcoord(p, k))
    }

    fn superseded_indices(&self) -> Vec<usize> {
        self.binds.iter().enumerate().filter(|(_, b)| self.superseded.contains(&b.id)).map(|(i, _)| i).collect()
    }

    // ---------------- Phase 2: maturities ----------------

    fn phase2(&mut self, h: u64) -> RResult<bool> {
        let mut changed = false;
        if let Some(r) = self.rec.clone() {
            if r.deadline == h {
                self.check_window(r.from, r.deadline)?;
                self.rec = None;
                changed = true;
                match r.cand {
                    Some(c) => self.promote_recovery(c, h),
                    None => {
                        self.rec_unknown_matured = true;
                        self.fail = Some(Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, "matured 0x0c recovery with withheld preimage"));
                    }
                }
            }
        }
        match self.rebind.clone() {
            Rebind::Pending { cand, h_13, deadline, h_offer, b1 } if deadline == h => {
                changed = true;
                self.check_window(b1, deadline)?;
                match self.b2_invariance(cand, h_offer, deadline) {
                    Tri::Valid => {
                        // SPEC-GAP ORIG-G13: B_2 supersedes B_1 at maturity (outcome `promoted`);
                        // recovery and further 0x13 attempts then address B_2.
                        self.rebind = Rebind::Awaiting { cand, h_mature: deadline, b1 };
                        self.superseded.insert(self.binds[b1].id.clone());
                        self.active = cand;
                        self.active_since = h;
                        self.voluntary_active = true;
                        self.rebind_outcome = Some(RebindOutcome::Promoted);
                        if self.step3_activation(cand, deadline, h).is_some() {
                            self.promote_voluntary(cand, b1, h);
                        }
                    }
                    Tri::Invalid(_) => {
                        self.rebind = Rebind::None;
                        self.rebind_outcome = Some(RebindOutcome::AbortedB2Invalid);
                        self.forbidden.insert(self.binds[cand].id.clone());
                    }
                    Tri::Incomplete(d) => {
                        self.fail = Some(Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, format!("0x13 at {h_13}: B_2 history {d}")));
                    }
                }
            }
            Rebind::Unknown { cid, deadline, .. } if deadline == h => {
                self.rebind = Rebind::Stalled { cid };
                changed = true;
            }
            _ => {}
        }
        Ok(changed)
    }

    fn promote_recovery(&mut self, c: usize, h: u64) {
        let old = self.active;
        self.superseded.insert(self.binds[old].id.clone());
        self.active = c;
        self.active_since = h;
        self.voluntary_active = false;
        self.rec_outcome = Some(RecoveryOutcome::Promoted);
        if self.is_ward() && self.emancipated_at.is_none() {
            match self.post_trigger(h) {
                Some(trig) => {
                    self.post_trigger_rec = Some((c, trig));
                    if let Some(e) = self.try_emancipate(h) {
                        self.emancipated_at = Some(e);
                    }
                }
                None => {
                    if let Some(p) = self.binds[c].owner_policy.clone() {
                        self.childhood.push(p);
                    }
                }
            }
        }
    }

    /// The State-3 trigger a promotion at `h` satisfies (`h >= h_cap`, or BIP-113
    /// `block_times[h] >= T`).
    fn post_trigger(&self, h: u64) -> Option<Trigger> {
        if let Some((hc, _)) = &self.spine.capacity {
            if h >= *hc {
                return Some(Trigger::Capacity(*hc));
            }
        }
        let t = self.ctx.majority?;
        let bt = self.ctx.view.block_time(h)?;
        (bt >= t).then_some(Trigger::Majority(t))
    }

    fn promote_voluntary(&mut self, cand: usize, b1: usize, h: u64) {
        self.superseded.insert(self.binds[b1].id.clone());
        self.active = cand;
        self.active_since = h;
        self.voluntary_active = true;
        self.rebind = Rebind::None;
    }

    /// The window `[start, deadline)` of the cancel-source lineage of binding `b` must be
    /// fully observable (`first_error_height >= deadline`).
    fn check_window(&self, b: usize, deadline: u64) -> RResult<()> {
        match &self.lins[b] {
            Some(l) if l.complete_below(deadline) => Ok(()),
            Some(_) => refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("{}: history truncated inside the cancel window", self.binds[b].name)),
            None => refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("{}: history unavailable", self.binds[b].name)),
        }
    }

    // ---------------- Phases 3 / 4b: cancels ----------------

    /// `0x10` frames at height `h` on binding `b`'s lineage committing `cid`, with their block times.
    fn cancel_frames(&self, b: usize, h: u64, cid: &[u8; 32]) -> Vec<Option<u64>> {
        let Some(l) = &self.lins[b] else { return Vec::new() };
        l.upds.iter().filter(|u| u.height == h && u.frame == Some((A_CANCEL, *cid))).map(|u| u.block_time).collect()
    }

    /// SL-ORIG-014 non-retroactive State-3 lockout of a recovery-cancel at `(h, bt)`.
    fn locked_out(&self, h: u64, bt: Option<u64>) -> bool {
        if !self.is_ward() || self.emancipated_at.is_some_and(|e| e < h) {
            return false;
        }
        if let Some(t) = self.ctx.majority {
            // SL-ORIG-014: a missing cancel block_time fails closed as locked out.
            if bt.is_none_or(|bt| bt >= t) {
                return true;
            }
        }
        if let Some((hc, _)) = &self.spine.capacity {
            if h >= *hc {
                return true;
            }
        }
        false
    }

    fn cancels(&mut self, h: u64, same_block: bool) -> RResult<bool> {
        let opened = |start: u64| if same_block { start == h } else { start < h };
        let mut changed = false;
        if let Some(r) = self.rec.clone() {
            if opened(r.h_rec) && h < r.deadline {
                let frames = self.cancel_frames(r.from, h, &r.cid);
                if frames.iter().any(|bt| !self.locked_out(h, *bt)) {
                    self.rec = None;
                    self.rec_outcome = Some(RecoveryOutcome::CancelledRestored);
                    if let Some(c) = r.cand {
                        self.forbidden.insert(self.binds[c].id.clone());
                    }
                    changed = true;
                } else if same_block {
                    // Same-block window start: the cancel source must be observable at h.
                    self.check_window(r.from, h + 1)?;
                }
            }
        }
        match self.rebind.clone() {
            Rebind::Pending { cand, h_13, deadline, b1, .. } if opened(h_13) && h < deadline => {
                let id = self.binds[cand].id32;
                if !self.cancel_frames(b1, h, &id).is_empty() || !self.cancel_frames(cand, h, &id).is_empty() {
                    self.rebind = Rebind::None;
                    self.rebind_outcome = Some(RebindOutcome::CancelledRestored);
                    self.forbidden.insert(self.binds[cand].id.clone());
                    changed = true;
                }
            }
            Rebind::Unknown { cid, h_13, deadline, b1 } if opened(h_13) && h < deadline && !self.cancel_frames(b1, h, &cid).is_empty() => {
                self.rebind = Rebind::None;
                self.rebind_outcome = Some(RebindOutcome::CancelledRestored);
                changed = true;
            }
            _ => {}
        }
        Ok(changed)
    }

    // ---------------- Phase 4: proposals ----------------

    fn phase4(&mut self, h: u64) -> RResult<bool> {
        let mut changed = self.recovery_proposal(h)?;
        changed |= self.rebind_proposals(h)?;
        Ok(changed)
    }

    fn recovery_proposal(&mut self, h: u64) -> RResult<bool> {
        let Some(seal) = self.rec_seal.clone() else { return Ok(false) };
        let SpendObs::Confirmed { tx, height, .. } = observe_spend(self.ctx.view, &seal, self.ctx.eval_h, self.ctx.live) else {
            return Ok(false);
        };
        if height != h {
            return Ok(false);
        }
        self.ctx.check_depth(tx, "recovery_seal spend")?;
        if self.rec.is_some() {
            // SPEC-GAP ORIG-G8: no 0x0c can be valid while a recovery is pending (it could
            // supersede neither B_k nor the not-yet-active B_{k+1}): a confirmed spend of the
            // continued recovery seal during the window is a provably malformed spend and burns
            // the recovery line; the pending recovery itself is unaffected.
            self.rec_burned = true;
            self.rec_seal = None;
            return Ok(true);
        }
        match self.classify_recovery(tx, &seal, h)? {
            Err(_burn) => {
                self.rec_burned = true;
                self.rec_seal = None;
            }
            Ok((cand, cid, next)) => {
                let from = self.active;
                self.rec = Some(RecPending { cand, cid, h_rec: h, deadline: h + self.rec_delay(), from });
                if let Some(c) = cand {
                    self.forbidden.insert(self.binds[c].id.clone());
                }
                self.add_height(h + self.rec_delay());
                if !matches!(self.rebind, Rebind::None) {
                    self.rebind = Rebind::None;
                    self.rebind_outcome = Some(RebindOutcome::InterceptedBy0x0c);
                }
                self.rec_seal = Some(next);
                self.schedule_rec_seal()?;
            }
        }
        Ok(true)
    }

    fn rec_delay(&self) -> u64 {
        self.ctx.nr.u64_of("delay_blocks").unwrap_or(0)
    }

    /// Classify a confirmed recovery-seal spend: `Ok(Ok((candidate, commitment, next_seal)))`
    /// opens a pending recovery; `Ok(Err(reason))` burns the recovery line.
    #[allow(clippy::type_complexity)]
    fn classify_recovery(&self, tx: &Tx, seal: &Outpoint, h: u64) -> RResult<Result<(Option<usize>, [u8; 32], Outpoint), String>> {
        // SPEC-GAP ORIG-G9: a Profile-W violating recovery spend burns the recovery line
        // (vector D14-B10) instead of refusing CHAIN_TX_CONSTRUCTION.
        if !profile_w_ok(self.ctx, tx, seal) {
            return Ok(Err("recovery spend violates Witness Profile W".into()));
        }
        let Some((A_BINDING, cid)) = self.ctx.frame(tx).and_then(|f| frame_parts(&f)) else {
            return Ok(Err("recovery_seal spent without a 0x0c frame".into()));
        };
        let nr = self.ctx.nr;
        let (d, a) = (nr.get("disposer_pk").unwrap_or(&Value::Null), nr.get("arbiter_pk").unwrap_or(&Value::Null));
        let cand = self.binds.iter().position(|b| b.id32 == cid && b.mode == Some(BindingMode::Recovery));
        let Some(c) = cand else {
            // Withheld preimage: the unique both_of_2(disposer, arbiter) continuation output.
            let outs: Vec<u64> = tx
                .outputs
                .iter()
                .filter(|(_, o)| {
                    o.script_pubkey.bytes().is_some_and(|spk| {
                        self.ctx.nr.get("recovery_seal").and_then(|s| util::policy_of(s, "script_policy")).is_some_and(|p| util::is_both_of_2(&p, d, a) && spk == p.script_pubkey().as_slice())
                    })
                })
                .map(|(v, _)| *v)
                .collect();
            return Ok(match outs.as_slice() {
                [v] => Ok((None, cid, Outpoint::new(tx.txid.clone(), *v))),
                _ => Err("withheld-preimage 0x0c without a unique both_of_2 continuation output".into()),
            });
        };
        let b = &self.binds[c];
        let active = &self.binds[self.active];
        if !b.wire_ok || util::check_network(self.ctx.cfg, &b.v, "recovery binding").is_err() {
            return Ok(Err("recovery candidate fails the wire pipeline / network".into()));
        }
        if b.seq != active.seq + 1 || b.v.str_of("origin_id") != Some(self.ctx.origin_id.as_str()) {
            return Ok(Err("recovery candidate seq / origin_id invalid".into()));
        }
        let sup = b.v.str_of("supersedes_binding_id").unwrap_or("");
        let stalled = match &self.rebind {
            Rebind::Stalled { cid } | Rebind::Unknown { cid, .. } => Some(util::hex(cid)),
            _ => None,
        };
        let sup_ok = sup == active.id || stalled.as_deref() == Some(sup) || matches!(&self.rebind, Rebind::Awaiting { b1, .. } if self.binds[*b1].id == sup);
        if !sup_ok {
            return Ok(Err("recovery candidate supersedes_binding_id != id(active binding)".into()));
        }
        let next_vout = b.v.u64_of("next_recovery_vout").unwrap_or(u64::MAX);
        let next_pol = util::policy_of(&b.v, "next_recovery_policy");
        match &next_pol {
            Some(p) if util::is_both_of_2(p, d, a) && util::output_matches(tx, next_vout, p) => {}
            _ => return Ok(Err("recovery continuation output != both_of_2(disposer_pk, arbiter_pk)".into())),
        }
        // Mandatory complete target lineage.
        let reg = b.reg().clone();
        let Some(lineage) = self.ctx.view.lineage_by_registration(&b.name, &reg) else {
            return refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("0x0c target {} has no confirmed history", b.name));
        };
        if lineage.history_truncated || lineage.first_error_height.is_some() {
            return refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("0x0c target {} history truncated", b.name));
        }
        let Some(u0) = lineage.updates.as_ref().and_then(|u| u.first()) else {
            return refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("0x0c target {} has no confirmed history", b.name));
        };
        // SPEC-GAP ORIG-G10: a target-lineage violation burns the recovery line (vector
        // D14-B10) rather than refusing ORIGIN_BINDING_INVALID.
        if let Err(e) = check_firstupdate(self.ctx, b, u0, h) {
            return Ok(Err(e));
        }
        Ok(Ok((Some(c), cid, Outpoint::new(tx.txid.clone(), next_vout))))
    }

    fn rebind_proposals(&mut self, h: u64) -> RResult<bool> {
        let b1 = self.active;
        let frames: Vec<(usize, [u8; 32])> = match &self.lins[b1] {
            Some(l) => l.upds.iter().enumerate().filter(|(_, u)| u.height == h).filter_map(|(i, u)| match u.frame {
                Some((A_REBIND, c)) => Some((i, c)),
                _ => None,
            })
            .collect(),
            None => Vec::new(),
        };
        let mut changed = false;
        for (ui, cid) in frames {
            // Inert unless the origin is autonomous (State 4) at h.
            if !self.autonomous_at(h) {
                continue;
            }
            if self.rec.is_some() {
                // SPEC-GAP ORIG-G18: same-block 0x0c beats 0x13 (processed first in Phase 4): the
                // 0x13 is rejected (an earlier-opened 0x13 is `intercepted_by_0x0c`).
                self.rebind_outcome = Some(RebindOutcome::Rejected);
                changed = true;
                continue;
            }
            match self.rebind.clone() {
                Rebind::Awaiting { .. } | Rebind::Pending { .. } => {
                    self.rebind_outcome = Some(RebindOutcome::Rejected);
                    changed = true;
                    continue;
                }
                Rebind::Unknown { cid: c0, .. } => {
                    self.rebind = Rebind::Stalled { cid: c0 };
                    changed = true;
                    continue;
                }
                Rebind::Stalled { .. } => continue,
                Rebind::None => {}
            }
            let cand = self.binds.iter().position(|b| b.id32 == cid && b.mode == Some(BindingMode::Voluntary));
            match cand {
                None => {
                    let min_d = if self.ctx.dual { MIN_REBIND_DELAY.max(self.rec_delay()) } else { MIN_REBIND_DELAY };
                    if min_d > VOLUNTARY_REBIND_MAX_DELAY {
                        // SPEC-GAP ORIG-G21: the unknown preimage cannot satisfy the voluntary delay
                        // bounds: ignored, reported as outcome `rejected`.
                        self.rebind_outcome = Some(RebindOutcome::Rejected);
                        changed = true;
                        continue;
                    }
                    self.rebind = Rebind::Unknown { cid, h_13: h, deadline: h + min_d, b1 };
                    self.add_height(h + min_d);
                    changed = true;
                }
                Some(c) => {
                    changed = true;
                    match self.validate_rebind(c, b1, ui, h) {
                        Ok((d, h_offer)) => {
                            self.rebind = Rebind::Pending { cand: c, h_13: h, deadline: h + d, h_offer, b1 };
                            self.forbidden.insert(self.binds[c].id.clone());
                            self.add_height(h + d);
                        }
                        // SPEC-GAP ORIG-G22: an incomplete B_2 history at proposal fails closed
                        // (not a deterministic rejection).
                        Err(Tri::Incomplete(d)) => {
                            self.fail = Some(Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, format!("0x13 at {h}: B_2 history {d}")));
                            return Ok(true);
                        }
                        Err(_) => self.rebind_outcome = Some(RebindOutcome::Rejected),
                    }
                }
            }
        }
        Ok(changed)
    }

    /// Preconditions of a presented `0x13` preimage `B_2` (SPEC-04 §6.1 items 1–2). Returns
    /// `(delay_blocks, h_offer)`.
    fn validate_rebind(&self, c: usize, b1: usize, ui: usize, h_13: u64) -> Result<(u64, u64), Tri> {
        self.validate_rebind_inner(c, b1, ui, h_13).map_err(|e| match e {
            Tri::Valid => Tri::Invalid(String::new()),
            t => t,
        })
    }

    fn validate_rebind_inner(&self, c: usize, b1: usize, ui: usize, h_13: u64) -> Result<(u64, u64), Tri> {
        let x = |s: &str| Tri::Invalid(s.to_string());
        let b2 = &self.binds[c];
        let a = &self.binds[b1];
        if !b2.wire_ok || util::check_network(self.ctx.cfg, &b2.v, "voluntary binding").is_err() {
            return Err(x("B_2 fails the wire pipeline / network"));
        }
        if b2.seq != a.seq + 1 || b2.v.str_of("origin_id") != Some(self.ctx.origin_id.as_str()) || b2.v.str_of("supersedes_binding_id") != Some(a.id.as_str()) {
            return Err(x("B_2 seq / origin_id / supersedes_binding_id invalid"));
        }
        let d = b2.v.u64_of("delay_blocks").unwrap_or(0);
        let lo = if self.ctx.dual { MIN_REBIND_DELAY.max(self.rec_delay()) } else { MIN_REBIND_DELAY };
        if d < lo || d > VOLUNTARY_REBIND_MAX_DELAY {
            return Err(Tri::Invalid(format!("B_2 delay_blocks {d} outside [{lo}, {VOLUNTARY_REBIND_MAX_DELAY}]")));
        }
        // T_rebind: the B_1 update carrying 0x13.
        let l1 = self.lins[b1].as_ref().ok_or_else(|| Tri::Incomplete("B_1 history unavailable".into()))?;
        let u = &l1.upds[ui];
        let prev = ui.checked_sub(1).map(|i| &l1.upds[i]).ok_or_else(|| x("0x13 on updates[0]"))?;
        if !matches!((&u.policy, &prev.policy), (Some(x), Some(y)) if util::same_policy(x, y)) {
            return Err(x("T_rebind changes B_1's owner_policy"));
        }
        if !u.value_is_empty_object {
            return Err(x("T_rebind does not write value {}"));
        }
        let t_rebind = u.txid.as_deref().and_then(|t| self.ctx.view.tx(t));
        if !version_ok(u.version, t_rebind) {
            return Err(x("T_rebind nVersion != 0x7100"));
        }
        let consent = util::outpoint_of(&b2.v, "consent_outpoint").ok_or_else(|| x("consent_outpoint"))?;
        if let Some(t) = t_rebind {
            if !t.inputs.is_empty() && (t.input_spending(&consent).is_none() || u.prev.as_ref().is_some_and(|p| t.input_spending(p).is_none())) {
                return Err(x("T_rebind does not spend B_1's name output and consent_utxo"));
            }
        }
        // B_1's policy at its anchor index equals the binding's owner_policy.
        let anchor_ok = match a.mode {
            Some(BindingMode::Voluntary) => true,
            _ => l1.upds.first().and_then(|u0| u0.policy.as_ref()).is_some_and(|p| util::same_policy(p, a.policy())),
        };
        if !anchor_ok {
            return Err(x("B_1 policy at its anchor index != binding owner_policy"));
        }
        // T_offer on B_2.
        let l2 = self.lins[c].as_ref().ok_or_else(|| Tri::Incomplete("unavailable".into()))?;
        let offer_idx = l2.upds.iter().position(|x| x.txid.as_deref() == Some(consent.txid.as_str())).ok_or_else(|| x("T_offer is not an update of B_2"))?;
        let offer = &l2.upds[offer_idx];
        let h_offer = offer.height;
        if h_offer >= h_13 {
            return Err(x("T_offer not strictly before T_rebind"));
        }
        if !offer.authored {
            return Err(x("T_offer not owner-authored"));
        }
        let t_offer = self.ctx.view.tx(&consent.txid);
        if !version_ok(offer.version, t_offer) {
            return Err(x("T_offer nVersion != 0x7100"));
        }
        let consent_ok = t_offer.is_some_and(|t| util::output_matches(t, consent.vout, b2.policy()));
        if !consent_ok {
            return Err(x("consent_utxo not locked to compile(B_2.owner_policy)"));
        }
        match self.b2_invariance(c, h_offer, h_13) {
            Tri::Valid => {}
            t => return Err(t),
        }
        Ok((d, h_offer))
    }

    /// Three-valued `B_2` invariance over `[h_offer, until]` (SPEC-04 §6.1 Step 3): owner
    /// policy unchanged and owner-authored from `T_offer` on, no `link.origin` before
    /// `h_13 + D`, never expired, history complete.
    fn b2_invariance(&self, c: usize, h_offer: u64, until: u64) -> Tri {
        let b2 = &self.binds[c];
        let Some(l2) = &self.lins[c] else { return Tri::Incomplete("unavailable".into()) };
        if !l2.complete_below(until + 1) {
            return Tri::Incomplete("truncated".into());
        }
        let deadline = match &self.rebind {
            Rebind::Pending { deadline, .. } => *deadline,
            _ => u64::MAX,
        };
        let exp = self.ctx.cfg.chain.name_expiry_blocks();
        let Some(u0) = l2.upds.first() else { return Tri::Incomplete("no updates".into()) };
        if u0.height >= h_offer {
            return Tri::Invalid("B_2 NAME_FIRSTUPDATE not before T_offer".into());
        }
        let mut last_h = u0.height;
        for u in l2.upds.iter().filter(|u| u.height <= until) {
            if u.height.saturating_sub(last_h) >= exp {
                return Tri::Invalid(format!("B_2 expired before {}", u.height));
            }
            last_h = u.height;
            if u.height < h_offer {
                continue;
            }
            if !u.authored || !u.policy.as_ref().is_some_and(|p| util::same_policy(p, b2.policy())) {
                return Tri::Invalid(format!("B_2 owner_policy / authorship changed at {}", u.height));
            }
            if u.height < deadline && u.value.as_ref().is_some_and(|v| v.origin.is_some()) {
                return Tri::Invalid(format!("B_2 carries link.origin at {} before activation", u.height));
            }
        }
        if until.saturating_sub(last_h) >= exp {
            return Tri::Invalid(format!("B_2 expired at {until}"));
        }
        Tri::Valid
    }

    /// Step 3: the owner-authored `B_2` update at `h_mature <= h_act <= h` writing
    /// `link.origin = origin_id` (continuing un-expired).
    fn step3_activation(&self, c: usize, h_mature: u64, h: u64) -> Option<u64> {
        let b2 = &self.binds[c];
        let l2 = self.lins[c].as_ref()?;
        let exp = self.ctx.cfg.chain.name_expiry_blocks();
        let mut prev_h: Option<u64> = None;
        for u in &l2.upds {
            if u.height > h {
                break;
            }
            let gap_ok = prev_h.is_none_or(|p| u.height.saturating_sub(p) < exp);
            if u.height >= h_mature && gap_ok && u.authored && u.policy.as_ref().is_some_and(|p| util::same_policy(p, b2.policy())) && u.value.as_ref().and_then(|v| v.origin.as_deref()) == Some(self.ctx.origin_id.as_str()) {
                return Some(u.height);
            }
            prev_h = Some(u.height);
        }
        None
    }

    // ---------------- Final state ----------------

    fn finish(mut self) -> RResult<AutoOutcome> {
        let eval = self.ctx.eval_h;
        let mut refusal = self.fail.take();
        if refusal.is_none() {
            if let Some(r) = &self.rec {
                if !self.lins[r.from].as_ref().is_some_and(|l| l.complete_below(eval + 1)) {
                    refusal = Some(Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, format!("{}: history truncated inside the cancel window", self.binds[r.from].name)));
                } else if r.cand.is_none() {
                    refusal = Some(Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, "pending 0x0c recovery with withheld preimage"));
                } else {
                    refusal = Some(Refusal::new(codes::RECOVERY_FORBIDDEN, format!("0x0c recovery pending until {}", r.deadline)));
                }
            }
        }
        if refusal.is_none() {
            refusal = match &self.rebind {
                Rebind::Pending { deadline, b1, .. } => {
                    if !self.lins[*b1].as_ref().is_some_and(|l| l.complete_below(eval + 1)) {
                        Some(Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, "B_1 history truncated inside the 0x13 cancel window"))
                    } else {
                        Some(Refusal::new(codes::RECOVERY_FORBIDDEN, format!("0x13 voluntary rebind pending until {deadline}")))
                    }
                }
                Rebind::Unknown { .. } => Some(Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, "0x13 with withheld preimage pending")),
                Rebind::Stalled { .. } => Some(Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, "unknown_rebind_stalled")),
                Rebind::Awaiting { .. } => Some(Refusal::new(codes::ORIGIN_BINDING_INVALID, "B_2 awaiting Step 3 activation (link.origin)")),
                Rebind::None => None,
            };
        }
        if refusal.is_none() && self.rec_seal_pending && !self.rec_burned {
            refusal = Some(Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, "recovery_seal spent in the mempool or absent with unknown spender"));
        }
        Ok(AutoOutcome {
            active: self.active,
            active_since: self.active_since,
            binds: self.binds,
            superseded: self.superseded,
            forbidden: self.forbidden,
            recovery_burned: self.rec_burned,
            recovery_outcome: self.rec_outcome,
            rebind_outcome: self.rebind_outcome,
            emancipated_at: self.emancipated_at,
            voluntary_active: self.voluntary_active,
            refusal,
        })
    }
}

/// Three-valued status (the strings are diagnostics).
#[derive(Debug)]
pub(crate) enum Tri {
    Valid,
    #[allow(dead_code)]
    Invalid(String),
    Incomplete(String),
}

/// `nVersion == 0x7100` from the name update (or its transaction when reported).
fn version_ok(update_version: Option<u64>, tx: Option<&Tx>) -> bool {
    let v = update_version.or_else(|| tx.and_then(|t| t.version));
    v == Some(NAMECOIN_TX_VERSION) && tx.and_then(|t| t.version).is_none_or(|tv| tv == NAMECOIN_TX_VERSION)
}
