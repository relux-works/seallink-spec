//! Name resolution and history walks (SPEC-02 §2, §3.2–3.3, §5.2; SPEC-03 §1; `SL-LDGR-005`,
//! `SL-LDGR-007`, `SL-LDGR-010`, `SL-IDEN-002..004`, `SL-ORIG-003`, `SL-ORIG-017`).

use crate::config::ChainConfig;
use crate::value::{check_disjointness, DisclosedKeys, NameValue};
use crate::view::{opreturn_refs, opreturns_well_formed, ChainView, HexField, Lineage, NameUpdate, OwnerPolicyField, Outpoint};
use sl_core::{codes, Value};
use sl_journal::{refuse, RResult, Refusal};
use sl_ledger::{evaluate_name_history_slnk, parse_name_output, scan_slnk_outputs, LocatedFrame, NameOp, ScriptPolicy, SlnkFrame};

/// `0x13 VOLUNTARY_REBIND`.
pub const ACTION_VOLUNTARY_REBIND: u8 = 0x13;
/// `0x10 RECOVERY_CANCEL`.
pub const ACTION_RECOVERY_CANCEL: u8 = 0x10;

/// Options of [`resolve_name`] (`name_resolve` runner inputs and RUNNERS.md §2 defaults).
#[derive(Clone, Debug)]
pub struct ResolveOptions {
    /// Historical evaluation height (`None` = live at tip).
    pub at_height: Option<u64>,
    /// Pinned registration outpoint (`NAME_OWNER_MISMATCH` if the name's live lineage differs
    /// and no lineage with this registration exists).
    pub expected_registration: Option<Outpoint>,
    /// Pinned owner policy (raw JSON; invalid => `CHAIN_SCRIPT_UNSUPPORTED`; mismatch =>
    /// `NAME_OWNER_MISMATCH`).
    pub expected_owner_policy: Option<Value>,
    /// `require_writer` (default `true`): target value must be writer-verified.
    pub require_writer: bool,
    /// `require_history` (default `true`): every historical update must parse cleanly.
    pub require_history: bool,
    /// `max_history_steps` override (default: [`ChainConfig::max_history_steps`]).
    pub max_history_steps: Option<u64>,
    /// Collect owner-authored `0x13` frames in [`ResolvedName::rebind_frames`] instead of
    /// refusing `ORIGIN_STATUS_INCOMPLETE` (for callers that resolve them through the subject's
    /// `origin_bundle`, SPEC-04 §6.1).
    pub defer_rebind_frames: bool,
    /// Role-policy preimages and disclosed keys for SL-IDEN-003 disjointness.
    pub disclosed: DisclosedKeys,
}

impl Default for ResolveOptions {
    fn default() -> Self {
        ResolveOptions {
            at_height: None,
            expected_registration: None,
            expected_owner_policy: None,
            require_writer: true,
            require_history: true,
            max_history_steps: None,
            defer_rebind_frames: false,
            disclosed: DisclosedKeys::default(),
        }
    }
}

/// One walked, verified history step (a confirmed `NAME_FIRSTUPDATE` / `NAME_UPDATE`).
#[derive(Clone, Debug, PartialEq)]
pub struct HistoryStep {
    /// Index in the lineage's `updates[]`.
    pub index: usize,
    /// The name output `(txid, vout)`.
    pub outpoint: Outpoint,
    pub height: u64,
    /// BIP-113 `mediantime` of the confirming block, if reported.
    pub block_time: Option<u64>,
    pub owner_policy: ScriptPolicy,
    pub value: NameValue,
    /// The spent previous name output (`None` for `updates[0]`).
    pub spent_prev: Option<Outpoint>,
    /// Authored by the owner policy active immediately prior with strict `SIGHASH_ALL`
    /// (`updates[0]`: `firstupdate_self_funded == true`). `SLNK` frames in non-authored updates
    /// are inert.
    pub owner_authored: bool,
    /// Owner-authored *and* `owner_policy` unchanged (a self-update).
    pub self_update: bool,
    /// `writer_verified` state after this step (SL-LDGR-007): `true` after a self-funded
    /// `FIRSTUPDATE` or a clean self-update; `false` after a transfer or a non-authored update.
    pub writer_verified: bool,
    /// The step's well-formed, in-effect `SLNK` frame of a known action (owner-authored only).
    pub frame: Option<LocatedFrame>,
}

/// Result of [`resolve_name`].
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedName {
    pub name: String,
    pub registration: Outpoint,
    /// `at_height` or the tip height.
    pub eval_height: u64,
    /// `true` for live (tip) evaluation.
    pub live: bool,
    /// Walked steps `updates[0..=target]`.
    pub steps: Vec<HistoryStep>,
    /// `last update height + D` (name live at `H` iff `H < expires_at`).
    pub expires_at: u64,
    /// Distinct effective `link.origin` ids (owner-authored values, self-funded `FIRSTUPDATE`,
    /// or a confirmed `0x0c` in `registered_bindings`).
    pub origin_ids: Vec<String>,
    /// Owner-authored `0x13` frames `(height, commitment)` (only with `defer_rebind_frames`).
    pub rebind_frames: Vec<(u64, [u8; 32])>,
}

impl ResolvedName {
    /// The target (latest walked) step.
    pub fn target(&self) -> &HistoryStep {
        self.steps.last().expect("resolved name has at least one step")
    }
    /// Current owner policy.
    pub fn owner_policy(&self) -> &ScriptPolicy {
        &self.target().owner_policy
    }
    /// Current name value.
    pub fn value(&self) -> &NameValue {
        &self.target().value
    }
    /// `writer_verified` at the target.
    pub fn writer_verified(&self) -> bool {
        self.target().writer_verified
    }
    /// The state in effect at height `h` (latest step with `height <= h`).
    pub fn state_at(&self, h: u64) -> Option<&HistoryStep> {
        self.steps.iter().rev().find(|s| s.height <= h)
    }
    /// `true` iff `(name, registration, canonical owner_policy)` equals the given pin.
    pub fn matches_pin(&self, name: &str, registration: &Outpoint, owner_policy: &ScriptPolicy) -> bool {
        self.name == name && &self.registration == registration && self.owner_policy().canonical_jcs() == owner_policy.canonical_jcs()
    }
}

/// Owner-authorship of `cur` given the previous step's `(outpoint, owner_policy)`: the spent
/// name output is the previous one, every signature is `SIGHASH_ALL`, and the spending witness
/// satisfied the previous owner policy.
pub fn authored_by_previous(cur: &NameUpdate, prev_owner: &ScriptPolicy) -> bool {
    let Some(pi) = &cur.prev_input else { return false };
    pi.sighash_all() && matches!(&pi.witness_policy, OwnerPolicyField::Policy(w) if w.canonical_jcs() == prev_owner.canonical_jcs())
}

/// The update's parsed name script, checked against the queried name and its owner policy.
/// `Err` carries a diagnostic; the caller picks the refusal code (target vs historical update).
fn parse_update(name: &str, u: &NameUpdate) -> Result<(ScriptPolicy, Vec<u8>), String> {
    let spk = match &u.output_script {
        HexField::Bytes(b) => b,
        HexField::Missing => return Err("output_script_hex missing".into()),
        HexField::NotString => return Err("output_script_hex is not a string".into()),
        HexField::BadHex => return Err("output_script_hex is not hex".into()),
    };
    let ns = match parse_name_output(spk) {
        Ok(ns) => ns,
        Err(e) => match parse_long_value_update(spk) {
            // A value longer than the 520-byte push grammar but within Namecoin consensus
            // MAX_VALUE_LENGTH is a name *value* defect (NAME_VALUE_INVALID), not a script one.
            Some(ns) => ns,
            None => return Err(e.to_string()),
        },
    };
    if ns.op == NameOp::NameNew {
        return Err("OP_NAME_NEW output carries no name value".into());
    }
    if ns.name != name.as_bytes() {
        return Err(format!("name script names {:?}, not {name:?}", String::from_utf8_lossy(&ns.name)));
    }
    let pol = match &u.owner_policy {
        OwnerPolicyField::Policy(p) => p.clone(),
        OwnerPolicyField::Unsupported => return Err("owner_policy is unsupported_script".into()),
        OwnerPolicyField::UnknownSpk(_) => return Err("owner_policy unknown (unknown_unspent_spk)".into()),
        OwnerPolicyField::Missing => return Err("owner_policy missing".into()),
        OwnerPolicyField::Invalid(e) => return Err(format!("owner_policy invalid: {e}")),
    };
    if !pol.is_owner_policy() {
        return Err(format!("owner_policy template {:?} is not an OwnerScriptPolicy", pol.template()));
    }
    pol.check_matches_script_pubkey(&ns.trailing_script_pubkey).map_err(|e| e.to_string())?;
    Ok((pol, ns.value))
}

/// Namecoin consensus value ceiling (`nc28.0` `MAX_VALUE_LENGTH`).
pub const NAMECOIN_MAX_VALUE_LENGTH: usize = 1023;

/// Re-parse a `NAME_FIRSTUPDATE` / `NAME_UPDATE` script whose *value* push is a minimal
/// `OP_PUSHDATA2` of `521..=1023` bytes (valid under Namecoin consensus, beyond the SealLink
/// 520-byte grammar). Every other byte must follow the exact SPEC-02 §3.2 grammar; the result
/// is then refused by the 520-byte name value rule (`NAME_VALUE_INVALID`).
// SPEC-GAP CHAIN-G4
fn parse_long_value_update(spk: &[u8]) -> Option<sl_ledger::NameScript> {
    let op = *spk.first()?;
    let nargs = match op {
        0x52 => 3,
        0x53 => 2,
        _ => return None,
    };
    let mut pos = 1usize;
    let mut args: Vec<&[u8]> = Vec::new();
    for i in 0..nargs {
        let b = *spk.get(pos)?;
        let (len, hdr) = match b {
            0x00 => (0usize, 1usize),
            0x01..=0x4b => (b as usize, 1),
            0x4c => (*spk.get(pos + 1)? as usize, 2),
            0x4d => (u16::from_le_bytes([*spk.get(pos + 1)?, *spk.get(pos + 2)?]) as usize, 3),
            _ => return None,
        };
        let data = spk.get(pos + hdr..pos + hdr + len)?;
        let is_value = i == nargs - 1;
        // Only the value may exceed 520 bytes, and then only as a minimal OP_PUSHDATA2.
        let long = len > 520;
        if long && !(is_value && b == 0x4d && len <= NAMECOIN_MAX_VALUE_LENGTH) {
            return None;
        }
        if !long && sl_ledger::script::push_data(data) != spk[pos..pos + hdr + len] {
            return None;
        }
        args.push(data);
        pos += hdr + len;
    }
    let cleanup: &[u8] = if op == 0x52 { &[0x6d, 0x6d] } else { &[0x6d, 0x75] };
    if spk.get(pos..pos + 2)? != cleanup {
        return None;
    }
    let trailing = &spk[pos + 2..];
    if !(sl_ledger::policy::is_p2wpkh(trailing) || sl_ledger::policy::is_p2wsh(trailing)) {
        return None;
    }
    let (name, rand, value) = if op == 0x52 { (args[0], args[1], args[2]) } else { (args[0], &[][..], args[1]) };
    Some(sl_ledger::NameScript {
        op: if op == 0x52 { NameOp::NameFirstUpdate } else { NameOp::NameUpdate },
        hash20: None,
        name: name.to_vec(),
        rand: rand.to_vec(),
        value: value.to_vec(),
        trailing_script_pubkey: trailing.to_vec(),
        prefix_len: pos + 2,
    })
}

/// Select the lineage: by `expected_registration` among every registration of `name`
/// (`NAME_OWNER_MISMATCH` if the name exists under another registration only), else the live
/// `names[name]` (`NAME_NOT_FOUND`).
pub fn select_lineage<'a>(view: &'a ChainView, name: &str, expected_registration: Option<&Outpoint>) -> RResult<&'a Lineage> {
    match expected_registration {
        Some(reg) => match view.lineage_by_registration(name, reg) {
            Some(l) => Ok(l),
            None if !view.lineages(name).is_empty() => refuse(codes::NAME_OWNER_MISMATCH, format!("{name}: no lineage with registration {reg}")),
            None => refuse(codes::NAME_NOT_FOUND, format!("{name} not found")),
        },
        None => view.lineage(name).ok_or_else(|| Refusal::new(codes::NAME_NOT_FOUND, format!("{name} not found"))),
    }
}

/// `resolve_name(chain, name, ...)`: walk the confirmed update chain of one registration up to
/// the evaluation height and return its verified state.
///
/// Refusal order:
/// 1. `expected_owner_policy` invalid (`CHAIN_SCRIPT_UNSUPPORTED`); lineage (`NAME_NOT_FOUND`,
///    `NAME_OWNER_MISMATCH` for a foreign registration);
/// 2. structural history (`NAME_HISTORY_UNAVAILABLE`): `history_truncated`, evaluation at or
///    after `first_error_height`, no updates at the evaluation height, `updates[0]` not at the
///    registration outpoint, more than `max_history_steps` updates, broken `prev_input` chain;
/// 3. per update, oldest first: name script / owner policy (target update
///    `CHAIN_SCRIPT_UNSUPPORTED`, historical update `NAME_HISTORY_UNAVAILABLE`), name value
///    (`WIRE_DUPLICATE` / `NAME_VALUE_INVALID`), `SLNK` frames of owner-authored updates
///    (`CHAIN_FRAME_INVALID`, `ORIGIN_STATUS_INCOMPLETE` for `0x15..0x1f` and unresolved `0x13`);
/// 4. two distinct effective `link.origin` ids (`ORIGIN_UNVERIFIED`); SL-IDEN-003 disjointness
///    of the target value (`NAME_VALUE_INVALID`);
/// 5. liveness (`NAME_EXPIRED`), writer verification (`NAME_WRITER_UNVERIFIED`), pinned owner
///    policy (`NAME_OWNER_MISMATCH`).
pub fn resolve_name(view: &ChainView, cfg: &ChainConfig, name: &str, opts: &ResolveOptions) -> RResult<ResolvedName> {
    let expected_owner = match &opts.expected_owner_policy {
        None => None,
        Some(v) => Some(ScriptPolicy::from_json(v).map_err(|e| Refusal::new(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("expected_owner_policy: {e}")))?),
    };
    let lineage = select_lineage(view, name, opts.expected_registration.as_ref())?;
    let unavailable = |d: String| Refusal::new(codes::NAME_HISTORY_UNAVAILABLE, format!("{name}: {d}"));
    let registration = lineage.registration.clone().ok_or_else(|| unavailable("lineage registration missing".into()))?;
    if lineage.history_truncated {
        return Err(unavailable("history truncated".into()));
    }
    let updates = lineage.updates.as_deref().ok_or_else(|| unavailable("updates missing".into()))?;
    let tip = view.tip_height.ok_or_else(|| unavailable("tip height unknown".into()))?;
    let eval = opts.at_height.unwrap_or(tip);
    if let Some(feh) = lineage.first_error_height {
        if eval >= feh {
            return Err(unavailable(format!("evaluation height {eval} >= first_error_height {feh}")));
        }
    }
    // Updates confirmed at or below the evaluation height (and below first_error_height).
    let mut walk: Vec<&NameUpdate> = Vec::new();
    let mut last_h = 0u64;
    for u in updates {
        let h = u.confirmed_height.ok_or_else(|| unavailable(format!("updates[{}] without confirmed_height", u.index)))?;
        if h < last_h {
            return Err(unavailable("updates are not in height order".into()));
        }
        last_h = h;
        if h <= eval && lineage.first_error_height.is_none_or(|f| h < f) {
            walk.push(u);
        }
    }
    if walk.is_empty() {
        return Err(unavailable(format!("no confirmed update at or below height {eval}")));
    }
    if walk[0].outpoint().as_ref() != Some(&registration) {
        return Err(unavailable("updates[0] is not the registration outpoint".into()));
    }
    let max_steps = opts.max_history_steps.unwrap_or(cfg.max_history_steps);
    if walk.len() as u64 > max_steps {
        return Err(unavailable(format!("{} updates exceed max_history_steps {max_steps}", walk.len())));
    }
    if opts.require_history {
        for i in 1..walk.len() {
            let ok = walk[i].prev_input.as_ref().and_then(|p| p.outpoint.as_ref()) == walk[i - 1].outpoint().as_ref();
            if !ok {
                return Err(unavailable(format!("updates[{i}].prev_input does not spend updates[{}]", i - 1)));
            }
        }
    }
    // Per-update walk.
    let last = walk.len() - 1;
    let mut steps: Vec<HistoryStep> = Vec::with_capacity(walk.len());
    let mut rebind_frames = Vec::new();
    for (i, u) in walk.iter().enumerate() {
        let (owner_policy, value_bytes) = match parse_update(name, u) {
            Ok(x) => x,
            // SPEC-GAP CHAIN-G7
            Err(d) if i == last => return refuse(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("{name} updates[{}]: {d}", u.index)),
            Err(d) => return Err(unavailable(format!("unparseable historical update {}: {d}", u.index))),
        };
        let value = NameValue::parse(&value_bytes).map_err(|r| r.context(format!("{name} updates[{}]", u.index)))?;
        // SPEC-GAP CHAIN-G8
        let (owner_authored, self_update) = if i == 0 {
            let a = u.firstupdate_self_funded == Some(true);
            (a, a)
        } else {
            let prev = &steps[i - 1];
            let a = authored_by_previous(u, &prev.owner_policy);
            (a, a && prev.owner_policy.canonical_jcs() == owner_policy.canonical_jcs())
        };
        let h = u.confirmed_height.unwrap_or(0);
        let frame = if owner_authored && !opreturns_well_formed(&u.opreturns) {
            return refuse(codes::CHAIN_FRAME_INVALID, format!("{name} updates[{}]: malformed OP_RETURN hex", u.index));
        } else {
            evaluate_name_history_slnk(&opreturn_refs(&u.opreturns), h, opts.at_height, owner_authored).map_err(|e| Refusal::from(e).context(format!("{name} updates[{}]", u.index)))?
        };
        if let Some(lf) = &frame {
            if lf.frame.action() == ACTION_VOLUNTARY_REBIND {
                if !opts.defer_rebind_frames {
                    return refuse(codes::ORIGIN_STATUS_INCOMPLETE, format!("{name}: unresolved 0x13 VOLUNTARY_REBIND at height {h}"));
                }
                rebind_frames.push((h, lf.frame.commitment().unwrap_or([0; 32])));
            }
        }
        steps.push(HistoryStep {
            index: u.index,
            outpoint: u.outpoint().expect("walked update has an outpoint"),
            height: h,
            block_time: u.block_time,
            owner_policy,
            value,
            spent_prev: u.prev_input.as_ref().and_then(|p| p.outpoint.clone()),
            owner_authored,
            self_update,
            writer_verified: self_update,
            frame,
        });
    }
    // Effective origin ids.
    let mut origin_ids: Vec<String> = Vec::new();
    for s in steps.iter().filter(|s| s.owner_authored) {
        if let Some(o) = &s.value.origin {
            if !origin_ids.contains(o) {
                origin_ids.push(o.clone());
            }
        }
    }
    if let Some(o) = view.registered_binding(&registration) {
        if !origin_ids.iter().any(|x| x == o) {
            origin_ids.push(o.to_string());
        }
    }
    // SPEC-GAP CHAIN-G9
    if origin_ids.len() > 1 {
        return refuse(codes::ORIGIN_UNVERIFIED, format!("{name}: registration history carries {} distinct origin ids", origin_ids.len()));
    }
    let target = steps.last().expect("non-empty walk");
    check_disjointness(&target.value, Some(&target.owner_policy), &opts.disclosed)?;
    let expires_at = target.height.saturating_add(cfg.name_expiry_blocks());
    if eval >= expires_at || (opts.at_height.is_none() && lineage.expired == Some(true)) {
        return refuse(codes::NAME_EXPIRED, format!("{name} expired at height {expires_at} (evaluated at {eval})"));
    }
    if opts.require_writer && !target.writer_verified {
        return refuse(codes::NAME_WRITER_UNVERIFIED, format!("{name}: value at height {} not authored by the current owner_policy", target.height));
    }
    if let Some(exp) = &expected_owner {
        if exp.canonical_jcs() != target.owner_policy.canonical_jcs() {
            return refuse(codes::NAME_OWNER_MISMATCH, format!("{name}: owner_policy != pinned owner_policy"));
        }
    }
    Ok(ResolvedName { name: name.to_string(), registration, eval_height: eval, live: opts.at_height.is_none(), steps, expires_at, origin_ids, rebind_frames })
}

/// A lenient full-history step (no refusals) used for retroactive scans (`0x0b` breaks,
/// `0x10` cancels) over the **entire** confirmed history of a registration, independent of
/// any evaluation height.
#[derive(Clone, Debug, PartialEq)]
pub struct RawStep {
    pub index: usize,
    pub outpoint: Option<Outpoint>,
    pub height: Option<u64>,
    pub block_time: Option<u64>,
    pub owner_policy: Option<ScriptPolicy>,
    pub spent_prev: Option<Outpoint>,
    pub owner_authored: bool,
    /// Well-formed `SLNK` frame of an owner-authored update (malformed frames are skipped:
    /// they act forward-only and never affect earlier facts).
    pub frame: Option<SlnkFrame>,
}

/// Lenient scan of every confirmed update of `lineage` (authorship computed along the chain).
pub fn raw_history(view: &ChainView, lineage: &Lineage) -> Vec<RawStep> {
    let mut out: Vec<RawStep> = Vec::new();
    let Some(updates) = lineage.updates.as_deref() else { return out };
    for (i, u) in updates.iter().enumerate() {
        let confirmed = u.confirmed_height.is_some_and(|h| view.tip_height.is_none_or(|t| h <= t));
        if !confirmed {
            continue;
        }
        let owner_policy = u.owner_policy.policy().cloned();
        let owner_authored = if i == 0 {
            u.firstupdate_self_funded == Some(true)
        } else {
            match out.last().and_then(|p: &RawStep| p.owner_policy.clone()) {
                Some(prev) => {
                    authored_by_previous(u, &prev) && u.prev_input.as_ref().and_then(|p| p.outpoint.as_ref()) == out.last().and_then(|p| p.outpoint.as_ref())
                }
                None => false,
            }
        };
        let frame = if owner_authored {
            scan_slnk_outputs(&opreturn_refs(&u.opreturns))
                .ok()
                .flatten()
                .filter(|lf| lf.frame.check_confirmed_height(u.confirmed_height.unwrap_or(0)).is_ok())
                .map(|lf| lf.frame)
        } else {
            None
        };
        out.push(RawStep {
            index: u.index,
            outpoint: u.outpoint(),
            height: u.confirmed_height,
            block_time: u.block_time,
            owner_policy,
            spent_prev: u.prev_input.as_ref().and_then(|p| p.outpoint.clone()),
            owner_authored,
            frame,
        });
    }
    out
}
