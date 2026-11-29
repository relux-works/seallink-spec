//! Origin certificates, status spine, name binding, roster and guardian slots (SPEC-04).
//!
//! INTERFACE CONTRACT shared with every other verifier module: `OriginView`, `SlotView`,
//! `OriginOpts` and `verify_origin_and_status`. Fields may be ADDED; existing ones keep their
//! meaning.
//!
//! Layout of this module:
//!   1. small helpers (outpoints, pins, Witness Profile `W`)
//!   2. `Ctx`: the ChainView as of the evaluation height (`eval_h`)
//!   3. lenient name-lineage loader (per-update authorship / frame facts)
//!   4. status spine walk (SPEC-04 §2.1 item 6)
//!   5. roster revisions and per-slot state machine (SPEC-04 §3.4, §3.5)
//!   6. the binding automaton: `0x0c` recovery, `0x10` cancel, `0x13` voluntary rebind,
//!      emancipation (SPEC-04 §5.1, §6, §6.1)
//!   7. `verify_origin_and_status`: preamble, initial binding, final admission state

use crate::chain::{self, Chain};
use crate::crypto;
use crate::hash::{clause_commit, content_addr, hex, is_envelope, object_id, unhex};
use crate::issuer::{verify_issuer_role_at_height, IssuerCheck};
use crate::journal::{subj_id, Journal};
use crate::json::{jcs, Map, Value};
use crate::names;
use crate::origin_static::{both_of_2, either_of_2, guardian_policy_consistency, origin_structure};
use crate::script::{self, Frame};
use crate::verifier::{Code, VCfg};
use crate::wire::{self, WireCfg};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq)]
pub struct SlotView {
    pub slot: u64,
    /// `initial_vacant | vacant | pending_delay | active | vetoed | contested_burned | closed`
    pub state: String,
    /// Active (or pending) guardian `NamePin` when known.
    pub guardian: Option<Value>,
    /// `id(seallink-guardian/1)` of the record occupying the slot.
    pub guardian_id: Option<String>,
    /// Current slot UTXO.
    pub outpoint: Option<(String, u64)>,
    pub term: Option<Value>,
    pub activated_height: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OriginView {
    pub origin_id: String,
    /// `person | agent | organization`
    pub origin_class: String,
    /// `"ward"` or `"autonomous"` at the evaluation point.
    pub capacity: &'static str,
    /// Ward admission state 1..4 (SPEC-04 §5.1); 4 for origins without `guardian_policy`.
    pub state: u8,
    /// Anchor height of the `0x09` origin transaction.
    pub h_origin: u64,
    /// Active `seallink-name-binding/1` at the evaluation point.
    pub binding: Value,
    pub binding_id: String,
    pub name: String,
    pub registration: (String, u64),
    /// Effective owner policy of the active binding (emancipated policy once in State 4).
    pub owner_policy: Value,
    /// Latest effective roster revision (1 when no roster transition happened).
    pub revision: u64,
    pub revision_size: u64,
    pub quorums: Option<Value>,
    pub slots: Vec<SlotView>,
    /// Opened `majority_unix` when the origin carries `claims.majority_commitment`.
    pub majority_unix: Option<u64>,
    pub recovery_burned: bool,
    /// Outcome of the most recent `0x0c` recovery proposal: `promoted | cancelled_restored`.
    pub recovery_outcome: Option<String>,
    /// Outcome of the most recent `0x13` voluntary rebind: `promoted | cancelled_restored |
    /// rejected | aborted_b2_invalid | intercepted_by_0x0c`.
    pub rebind_outcome: Option<String>,
    /// Ids of bindings that were active once and have been superseded by a promotion.
    pub superseded_binding_ids: Vec<String>,
    /// Height at which a ward origin completed authenticated State-4 emancipation.
    pub emancipated_height: Option<u64>,
    /// Evaluation height the view was computed for.
    pub eval_height: u64,
    /// Live `name_recovery.recovery_seal` outpoint after the binding automaton (None once burned
    /// or for origins without dual-control name recovery).
    pub recovery_seal: Option<(String, u64)>,
}

#[derive(Clone, Debug, Default)]
pub struct OriginOpts {
    /// Historical evaluation height (`None` = live tip).
    pub at_height: Option<u64>,
    pub at_time: Option<u64>,
    /// Only prove historical origin existence + trusted issuance (`h_origin <= at_height`).
    pub historical_existence_only: bool,
    /// The caller relies on this exact `id(seallink-name-binding/1)` being the admitted binding
    /// (`ORIGIN_BINDING_INVALID` when superseded, `RECOVERY_FORBIDDEN` otherwise).
    pub assert_binding_id: Option<String>,
}

const INC: Code = "ORIGIN_STATUS_INCOMPLETE";
const UNV: Code = "ORIGIN_UNVERIFIED";
const BND: Code = "ORIGIN_BINDING_INVALID";
const SCRIPT: Code = "CHAIN_SCRIPT_UNSUPPORTED";
/// Status / roster / slot walk bound: 256 transitions (<= 257 seals).
const WALK_BOUND: usize = 256;
/// Namecoin name-operation transaction version.
const NAME_NVERSION: u64 = 0x7100;
const MIN_REBIND_DELAY: u64 = 144;
/// Longest assent validity window (SPEC-05 §2.2: 72 hours).
const ASSENT_MAX_WINDOW_S: u64 = 259_200;

// ---------------------------------------------------------------------------------------------
// 1. helpers
// ---------------------------------------------------------------------------------------------

fn outpoint(v: &Value) -> Option<(String, u64)> {
    Some((v.str_at("txid")?.to_string(), v.u64_at("vout")?))
}

/// The `NamePin` part (`name`, `registration`, `owner_policy`) of a pin / `RoleIssuerPin`.
fn name_pin_of(v: &Value) -> Option<Value> {
    let mut m = Map::new();
    for k in ["name", "registration", "owner_policy"] {
        m.insert(k.to_string(), v.get(k)?.clone());
    }
    Some(Value::Obj(m))
}

fn pin_eq(a: &Value, b: &Value) -> bool {
    match (name_pin_of(a), name_pin_of(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

fn spk_of(policy: &Value) -> Option<Vec<u8>> {
    script::compile_policy(policy).ok().map(|c| c.script_pubkey)
}

/// 32-byte x-coordinates of every key of a `ScriptPolicy` (SL-LDGR-004 disjointness domain).
fn xcoords(policy: &Value) -> Vec<Vec<u8>> {
    script::compile_policy(policy)
        .map(|c| c.keys.iter().filter(|k| k.len() == 33).map(|k| k[1..].to_vec()).collect())
        .unwrap_or_default()
}

/// `network` / `genesis` of an object payload against the local pin.
fn chain_pin(cfg: &VCfg, p: &Value) -> Result<(), Code> {
    if let Some(n) = p.str_at("network") {
        if n != cfg.pinned_network {
            return Err("CHAIN_MISMATCH");
        }
    }
    if let Some(g) = p.str_at("genesis") {
        if g != cfg.pinned_genesis {
            return Err("CHAIN_MISMATCH");
        }
    }
    Ok(())
}

fn wire_typed(cfg: &VCfg, obj: &Value, ty: &str) -> Result<(), Code> {
    let w = WireCfg {
        expected_type: Some(ty),
        ..cfg.wire()
    };
    wire::verify_object_wire(&w, obj).map(|_| ())
}

fn tx_out_spk(tx: &Value, vout: u64) -> Option<Vec<u8>> {
    tx.get("outputs")?.get(&vout.to_string())?.str_at("script_pubkey_hex").and_then(unhex)
}

/// Reverse uniqueness (SL-ORIG-003 item 4): the local `registered_bindings` index already
/// maps this registration outpoint to a different `origin_id`.
fn bound_elsewhere(cv: &Value, reg: &(String, u64), oid: &str) -> bool {
    cv.opt("registered_bindings")
        .and_then(|m| m.str_at(&format!("{}:{}", reg.0, reg.1)))
        .map(|o| o != oid)
        .unwrap_or(false)
}

fn link_origin(v: &Option<Value>) -> Option<&str> {
    v.as_ref().and_then(|x| x.path_str("link.origin"))
}

/// A witness signature item: strict DER followed by exactly `SIGHASH_ALL`.
fn sig_item_ok(item: &[u8]) -> bool {
    match item.split_last() {
        Some((&0x01, der)) => crypto::parse_der_bip66(der).is_some(),
        _ => false,
    }
}

fn witness_items(input: &Value) -> Option<Result<Vec<Vec<u8>>, ()>> {
    let w = input.arr_at("witness")?;
    let mut items = Vec::new();
    for x in w {
        match x.as_str().and_then(unhex) {
            Some(b) => items.push(b),
            None => return Some(Err(())),
        }
    }
    Some(Ok(items))
}

/// Witness Profile `W` (SPEC-02 §5.1) over one input. `None`: the snapshot carries no witness.
/// Every stack item except the last (public key on P2WPKH, witnessScript on P2WSH) that is not
/// an empty/one-byte branch selector must be a strict-DER `SIGHASH_ALL` signature.
fn input_profile_w(input: &Value) -> Option<bool> {
    let items = match witness_items(input)? {
        Ok(i) => i,
        Err(()) => return Some(false),
    };
    if items.len() < 2 {
        return Some(false);
    }
    let sigs: Vec<&Vec<u8>> = items[..items.len() - 1].iter().filter(|i| i.len() > 1).collect();
    Some(!sigs.is_empty() && sigs.iter().all(|i| sig_item_ok(i)))
}

/// `false` only on a provable Witness Profile `W` violation.
fn tx_profile_w(tx: &Value) -> bool {
    match tx.arr_at("inputs") {
        Some(ins) => ins.iter().all(|i| input_profile_w(i).unwrap_or(true)),
        None => true,
    }
}

fn issuer_check(cfg: &VCfg, cv: &Value, pin: &Value, h: u64, env: &Value, journal: Option<&mut Journal>) -> Result<(), Code> {
    let chk = IssuerCheck {
        issuer_pin: pin,
        role: "cred",
        resolve_at_tip: false,
        anchor_height: h,
        rebind_resolved: false,
    };
    verify_issuer_role_at_height(cfg, cv, &chk, Some(env), journal).map(|_| ())
}

// ---------------------------------------------------------------------------------------------
// 2. chain context as of eval_h
// ---------------------------------------------------------------------------------------------

struct Ctx<'a> {
    cfg: &'a VCfg<'a>,
    cv: &'a Value,
    c: Chain<'a>,
    eval_h: u64,
    live: bool,
}

enum Spend<'a> {
    Unspent,
    Confirmed(&'a str, &'a Value, u64),
    /// Only an unconfirmed spend is known (live evaluation).
    Mempool,
    /// Gone from the UTXO set without an attributable spending transaction.
    Unknown,
}

enum SealSt {
    Ok,
    Missing,
    Script,
}

impl<'a> Ctx<'a> {
    fn conf(&self, txid: &str) -> Option<u64> {
        self.c.confirmed_height(txid).filter(|h| *h <= self.eval_h)
    }

    fn depth(&self, h: u64) -> Result<(), Code> {
        if self.c.depth_of(h) < self.cfg.operator_min_depth {
            return Err("CHAIN_DEPTH_INSUFFICIENT");
        }
        Ok(())
    }

    fn out_spk(&self, txid: &str, vout: u64) -> Option<Vec<u8>> {
        self.conf(txid)?;
        self.c.output(txid, vout)?.str_at("script_pubkey_hex").and_then(unhex)
    }

    /// A declared seal: confirmed at `<= eval_h` and locked by its compiled `ScriptPolicy`.
    fn seal(&self, seal: &Value) -> SealSt {
        let (txid, vout) = match outpoint(seal) {
            Some(o) => o,
            None => return SealSt::Missing,
        };
        let spk = match self.out_spk(&txid, vout) {
            Some(s) => s,
            None => return SealSt::Missing,
        };
        match seal.get("script_policy").and_then(spk_of) {
            Some(want) if want == spk => SealSt::Ok,
            _ => SealSt::Script,
        }
    }

    fn spend(&self, txid: &str, vout: u64) -> Spend<'a> {
        self.spend_upto(txid, vout, self.eval_h)
    }

    /// The spend of an outpoint as observable at height `limit`: the earliest confirmed
    /// spender wins; spends confirmed later are not yet visible.
    fn spend_upto(&self, txid: &str, vout: u64, limit: u64) -> Spend<'a> {
        let mut best: Option<(&'a str, &'a Value, u64)> = None;
        let mut later = false;
        let mut unconfirmed = false;
        for (id, tx) in self.c.spenders(txid, vout) {
            match self.c.confirmed_height(id) {
                Some(h) if h <= limit => {
                    if best.map(|b| (h, id) < (b.2, b.0)).unwrap_or(true) {
                        best = Some((id, tx, h));
                    }
                }
                Some(_) => later = true,
                None => unconfirmed = true,
            }
        }
        if let Some((id, tx, h)) = best {
            return Spend::Confirmed(id, tx, h);
        }
        if later {
            return Spend::Unspent;
        }
        if unconfirmed {
            return if self.live && limit >= self.eval_h { Spend::Mempool } else { Spend::Unspent };
        }
        if self.c.marked_spent(txid, vout) {
            return Spend::Unknown;
        }
        Spend::Unspent
    }

    fn block_time(&self, h: u64) -> Option<u64> {
        self.cv.get("block_times").and_then(|b| b.u64_at(&h.to_string()))
    }
}

// ---------------------------------------------------------------------------------------------
// 3. name lineages
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Fr {
    None,
    /// Malformed / duplicated / non-zero-value / reserved SLNK frame.
    Bad,
    Act(u8, [u8; 32]),
    /// Critical forward-only reserved action (0x15..0x1f).
    Fwd,
}

#[derive(Clone, Debug)]
struct LU {
    txid: String,
    vout: u64,
    h: u64,
    bt: Option<u64>,
    op: String,
    version: Option<u64>,
    pol: Value,
    /// The declared owner policy compiles to the trailing output script of this name output.
    pol_ok: bool,
    value: Option<Value>,
    /// Exact canonical value `{}`.
    raw_empty: bool,
    /// Zero-length value push (no name value at all).
    raw_none: bool,
    /// Spends the previous name output under its owner policy with `SIGHASH_ALL` only.
    signed_all: bool,
    /// `signed_all` and the owner policy is unchanged (a self-update of the previous owner).
    authored: bool,
    frame: Fr,
}

#[derive(Clone, Debug)]
struct Lin {
    ups: Vec<LU>,
    /// History is reliable for every height `<= complete_to` (`u64::MAX`: fully complete).
    complete_to: u64,
}

fn frame_of(cfg: &VCfg, u: &Value) -> Fr {
    let mut found = Fr::None;
    let mut n = 0;
    for (spk, value) in Chain::opreturns(u) {
        if !script::is_slnk(&spk) {
            continue;
        }
        n += 1;
        if n > 1 || value != 0 {
            return Fr::Bad;
        }
        found = match script::decode_opreturn(cfg.reg, &spk) {
            Ok(Frame::Known { action, commitment, .. }) => Fr::Act(action, commitment),
            Ok(Frame::CriticalForwardOnly { .. }) => Fr::Fwd,
            Ok(_) => Fr::None,
            Err(_) => Fr::Bad,
        };
    }
    found
}

/// The lineage of exactly `(name, registration)`; never another registration of the spelling.
fn load_lineage(cx: &Ctx, name: &str, reg: &(String, u64)) -> Option<Lin> {
    let mut cands: Vec<&Value> = Vec::new();
    if let Some(p) = cx.cv.get("names").and_then(|n| n.get(name)) {
        cands.push(p);
    }
    if let Some(a) = cx.cv.get("name_registrations").and_then(|n| n.get(name)).and_then(|a| a.as_arr()) {
        cands.extend(a.iter());
    }
    let rec = cands
        .into_iter()
        .find(|l| l.get("registration").and_then(outpoint).map(|o| &o == reg).unwrap_or(false))?;
    let feh = rec.u64_at("first_error_height");
    let truncated = rec.bool_at("history_truncated") == Some(true);
    let mut complete_to = match feh {
        Some(f) => f.saturating_sub(1),
        None if truncated => 0,
        None => u64::MAX,
    };
    let all = match rec.arr_at("updates") {
        Some(a) => a,
        None => {
            return Some(Lin {
                ups: Vec::new(),
                complete_to: 0,
            })
        }
    };
    let tip = cx.c.tip_height();
    let mut ups: Vec<LU> = Vec::new();
    for u in all {
        let h = match u.u64_at("confirmed_height") {
            Some(h) => h,
            None => {
                complete_to = 0;
                break;
            }
        };
        // Updates at or beyond first_error_height are corrupt and never indexed.
        if feh.map(|f| h >= f).unwrap_or(false) || h > tip {
            continue;
        }
        let parsed = u
            .str_at("output_script_hex")
            .and_then(unhex)
            .and_then(|b| script::parse_name_output(&b).ok())
            .filter(|n| n.op != "NAME_NEW" && n.name.as_deref() == Some(name.as_bytes()));
        let pol = u.get("owner_policy").cloned().unwrap_or(Value::Null);
        let (op, pol_ok, value, raw_empty, raw_none) = match &parsed {
            Some(n) => {
                let raw = n.value.clone().unwrap_or_default();
                (
                    n.op.to_string(),
                    spk_of(&pol).map(|s| s == n.trailing).unwrap_or(false),
                    names::parse_name_value(cx.cfg, &raw, &pol).ok(),
                    raw == b"{}",
                    raw.is_empty(),
                )
            }
            None => (String::new(), false, None, false, false),
        };
        let (signed_all, authored) = match ups.last() {
            None => {
                let sf = u.bool_at("firstupdate_self_funded") == Some(true);
                (sf, sf)
            }
            Some(prev) => {
                let pi = u.get("prev_input");
                let linked = pi
                    .map(|p| p.str_at("txid") == Some(prev.txid.as_str()) && p.u64_at("vout") == Some(prev.vout))
                    .unwrap_or(false);
                let wp_ok = pi.and_then(|p| p.get("witness_policy")).map(|w| *w == prev.pol).unwrap_or(false);
                let sh = pi
                    .and_then(|p| p.arr_at("sighash_bytes"))
                    .map(|a| !a.is_empty() && a.iter().all(|x| x.as_u64() == Some(1)))
                    .unwrap_or(false);
                let s = linked && wp_ok && sh;
                (s, s && pol == prev.pol)
            }
        };
        ups.push(LU {
            txid: u.str_at("txid").unwrap_or("").to_string(),
            vout: u.u64_at("vout").unwrap_or(0),
            h,
            bt: u.u64_at("block_time"),
            op,
            version: u.u64_at("version"),
            pol,
            pol_ok,
            value,
            raw_empty,
            raw_none,
            signed_all,
            authored,
            frame: frame_of(cx.cfg, u),
        });
    }
    if ups.len() as u64 > cx.cfg.max_history_steps {
        complete_to = 0;
    }
    // The lineage head must be the pinned registration outpoint itself.
    if let Some(first) = ups.first() {
        if first.txid != reg.0 || first.vout != reg.1 {
            return None;
        }
    }
    Some(Lin { ups, complete_to })
}

// ---------------------------------------------------------------------------------------------
// 4. status spine
// ---------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn verify_status_record(
    cx: &Ctx,
    rec: &Value,
    ty: &str,
    authority: &Value,
    spent: &(String, u64),
    h: u64,
    oid: &str,
    journal: Option<&mut Journal>,
) -> Result<(), Code> {
    let rp = rec.get("payload").ok_or(INC)?;
    chain_pin(cx.cfg, rp)?;
    wire_typed(cx.cfg, rec, ty).map_err(|_| INC)?;
    if rp.str_at("origin_id") != Some(oid) {
        return Err(INC);
    }
    let iss = rp.get("issuer").ok_or(INC)?;
    if !pin_eq(iss, authority) {
        return Err(INC);
    }
    if rp.get("status_prev_outpoint").and_then(outpoint).as_ref() != Some(spent) {
        return Err(INC);
    }
    issuer_check(cx.cfg, cx.cv, iss, h, rec, journal).map_err(|e| if e == "CRED_ISSUER_CLOSED" { e } else { INC })
}

/// Walk the status spine from `origin.status_seal`. `Ok(Some((h_cap, subject_new_owner_policy)))`
/// once a `capacity/1` continued the spine; `Err(SUBJECT_ENDED)` on a verified `end/1`.
fn walk_status(
    cx: &Ctx,
    bundle: &Value,
    p: &Value,
    oid: &str,
    mut journal: Option<&mut Journal>,
) -> Result<Option<(u64, Value)>, Code> {
    let issuer = p.get("issuer").ok_or(UNV)?;
    let cap_auth = p.opt("capacity_authority").unwrap_or(issuer);
    let end_auth = p.opt("end_authority").unwrap_or(cap_auth);
    let mut cur = p.get("status_seal").and_then(outpoint).ok_or(INC)?;
    let mut cap: Option<(u64, Value)> = None;
    let end_rec = bundle.opt("end_record").filter(|r| r.is_obj());
    let cap_rec = bundle.opt("capacity_record").filter(|r| r.is_obj());
    for _ in 0..=WALK_BOUND {
        let (txid, tx, h) = match cx.spend(&cur.0, cur.1) {
            Spend::Unspent => return Ok(cap),
            Spend::Mempool | Spend::Unknown => return Err(INC),
            Spend::Confirmed(txid, tx, h) => (txid, tx, h),
        };
        cx.depth(h)?;
        let commitment = match chain::single_slnk_frame(cx.cfg, tx) {
            Ok(Some(Frame::Known {
                action: 0x09, commitment, ..
            })) => commitment,
            _ => return Err(INC),
        };
        if let Some(rec) = end_rec.filter(|r| content_addr(r) == commitment) {
            verify_status_record(cx, rec, "seallink-end/1", end_auth, &cur, h, oid, journal.as_deref_mut())?;
            if let Some(j) = journal.as_deref_mut() {
                j.close(cx.cfg, subj_id("origin", oid), "SUBJECT_ENDED", cx.c.now(), Some(h))?;
            }
            return Err("SUBJECT_ENDED");
        }
        if let Some(rec) = cap_rec.filter(|r| content_addr(r) == commitment) {
            if cap.is_some() {
                return Err(INC);
            }
            verify_status_record(cx, rec, "seallink-capacity/1", cap_auth, &cur, h, oid, journal.as_deref_mut())?;
            let rp = rec.get("payload").ok_or(INC)?;
            let nv = rp.u64_at("next_status_vout").ok_or(INC)?;
            let want = rp.get("next_status_policy").and_then(spk_of).ok_or(INC)?;
            if tx_out_spk(tx, nv) != Some(want) {
                return Err(INC);
            }
            let subject = rp.get("subject_new_owner_policy").ok_or(INC)?.clone();
            cap = Some((h, subject));
            cur = (txid.to_string(), nv);
            continue;
        }
        return Err(INC);
    }
    Err(INC)
}

// ---------------------------------------------------------------------------------------------
// 5. roster revisions and guardian slots
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Roster {
    revision: u64,
    size: u64,
    disposer: Value,
    arbiter: Value,
    challenger: Value,
    quorums: Option<Value>,
    seal: (String, u64),
    /// Payload of this revision (the "previous revision" of the next SL-ORIG-016 check).
    pol: Value,
}

#[derive(Clone)]
struct Slot {
    slot: u64,
    state: &'static str,
    outpoint: Option<(String, u64)>,
    guardian: Option<Value>,
    guardian_id: Option<String>,
    term: Option<Value>,
    activated: Option<u64>,
    /// Earliest valid appointment height (`new_vacant` outputs wait for the roster to take effect).
    min_app_h: u64,
    /// Pending Stage-1 appointment: `(h_app, delay_blocks, record index)`.
    pend: Option<(u64, u64, usize)>,
}

impl Slot {
    fn clear(&mut self) {
        self.guardian = None;
        self.guardian_id = None;
        self.term = None;
        self.activated = None;
        self.pend = None;
    }
    fn burn(&mut self) {
        self.clear();
        self.state = "contested_burned";
    }
    fn view(&self) -> SlotView {
        SlotView {
            slot: self.slot,
            state: self.state.to_string(),
            guardian: self.guardian.clone(),
            guardian_id: self.guardian_id.clone(),
            outpoint: self.outpoint.clone(),
            term: self.term.clone(),
            activated_height: self.activated,
        }
    }
}

struct GCtx<'a> {
    cx: &'a Ctx<'a>,
    bundle: &'a Value,
    gp: &'a Value,
    oid: &'a str,
    /// NamePin authorised to sign `guardian/1` and `guardian-roster/1`.
    authority: &'a Value,
    majority: Option<u64>,
    app_delay: u64,
    records: Vec<&'a Value>,
}

impl<'a> GCtx<'a> {
    /// Issuer-signed `seallink-guardian/1` valid at its anchor height, with the incoming
    /// guardian's assent and a term inside the majority ceiling.
    fn record_ok(&self, rec: &Value, h: u64) -> bool {
        let cfg = self.cx.cfg;
        let rp = match rec.get("payload") {
            Some(p) => p,
            None => return false,
        };
        let iss = match rp.get("issuer") {
            Some(i) => i,
            None => return false,
        };
        if chain_pin(cfg, rp).is_err()
            || wire_typed(cfg, rec, "seallink-guardian/1").is_err()
            || rp.str_at("origin_id") != Some(self.oid)
            || !pin_eq(iss, self.authority)
            || issuer_check(cfg, self.cx.cv, iss, h, rec, None).is_err()
        {
            return false;
        }
        // SL-ORIG-016 item 4: calendar terms never outlive the opened majority.
        if let (Some("calendar"), Some(t)) = (rp.path_str("term.mode"), self.majority) {
            if !rp.path_u64("term.not_after_unix").map(|x| x <= t).unwrap_or(false) {
                return false;
            }
        }
        // Incoming guardian assent (`target_type = seallink-guardian/1`): a well-formed,
        // non-degenerate (`issued_at < expires_at`, at most 72 h) `seallink-assent/1` signed
        // under the guardian's own `link.grant` policy as resolved at the anchor height.
        let id = hex(&object_id(rec));
        let guardian = match rp.get("guardian") {
            Some(g) => g,
            None => return false,
        };
        let gname = guardian.str_at("name");
        self.bundle
            .opt("guardian_assents")
            .and_then(|a| a.as_arr())
            .map(|a| {
                a.iter().any(|x| {
                    let ap = match x.get("payload") {
                        Some(p) => p,
                        None => return false,
                    };
                    if ap.str_at("target_type") != Some("seallink-guardian/1")
                        || ap.str_at("target_id") != Some(id.as_str())
                        || ap.str_at("party_name") != gname
                        || chain_pin(cfg, ap).is_err()
                        || wire_typed(cfg, x, "seallink-assent/1").is_err()
                    {
                        return false;
                    }
                    match (ap.u64_at("issued_at"), ap.u64_at("expires_at")) {
                        (Some(i), Some(e)) if i < e && e - i <= ASSENT_MAX_WINDOW_S => {}
                        _ => return false,
                    }
                    let policy = match x.path("signatures.policy") {
                        Some(p) => p,
                        None => return false,
                    };
                    let mut pin = guardian.clone();
                    pin.set("role_policy", policy.clone());
                    let chk = IssuerCheck {
                        issuer_pin: &pin,
                        role: "grant",
                        resolve_at_tip: false,
                        anchor_height: h,
                        rebind_resolved: false,
                    };
                    verify_issuer_role_at_height(cfg, self.cx.cv, &chk, Some(x), None).is_ok()
                })
            })
            .unwrap_or(false)
    }

    /// The opened `(salt_i, initial_guardian_NamePin)` equals the slot commitment.
    fn disclosure_ok(&self, slot: u64, rp: &Value) -> bool {
        let want = self
            .gp
            .arr_at("slots")
            .and_then(|s| s.iter().find(|x| x.u64_at("slot") == Some(slot)))
            .and_then(|s| s.str_at("initial_guardian_commitment"));
        let d = self.bundle.opt("initial_guardian_disclosures").and_then(|m| m.get(&slot.to_string()));
        let guardian = rp.get("guardian");
        match (want, d, guardian) {
            (Some(want), Some(d), Some(g)) => {
                let pin = d.get("name_pin").unwrap_or(g);
                let salt = match d.str_at("salt_hex").and_then(unhex) {
                    Some(s) => s,
                    None => return false,
                };
                pin == g && hex(&clause_commit(&salt, &jcs(pin))) == want
            }
            _ => false,
        }
    }

    /// Stage-2 input: BIP-68 relative lock, exact `[sig, "", "", witnessScript]` witness.
    fn stage2_input_ok(&self, tx: &Value, op: &(String, u64), delay: u64, pending_policy: &Value) -> bool {
        let ins = match tx.arr_at("inputs") {
            Some(i) => i,
            None => return true, // the snapshot carries no input data
        };
        let i = match ins
            .iter()
            .find(|i| i.str_at("prev_txid") == Some(op.0.as_str()) && i.u64_at("prev_vout") == Some(op.1))
        {
            Some(i) => i,
            None => return false,
        };
        match i.u64_at("sequence") {
            Some(seq) if seq & (1 << 31) == 0 && seq & (1 << 22) == 0 && (seq & 0xffff) >= delay => {}
            _ => return false,
        }
        let items = match witness_items(i) {
            Some(Ok(w)) => w,
            _ => return false,
        };
        let ws = match script::compile_policy(pending_policy) {
            Ok(c) => c.witness_script,
            Err(_) => return false,
        };
        items.len() == 4 && sig_item_ok(&items[0]) && items[1].is_empty() && items[2].is_empty() && items[3] == ws
    }

    /// One confirmed spend of the slot UTXO (complete slot transition table, SPEC-04 §3.4).
    fn slot_step(&self, s: &mut Slot, r: &Roster, txid: &str, tx: &Value, h: u64) {
        let frame = chain::single_slnk_frame(self.cx.cfg, tx).ok().flatten();
        let vacant_spk = spk_of(&both_of_2(&r.disposer, &r.arbiter));
        let op = match s.outpoint.clone() {
            Some(o) => o,
            None => return,
        };
        let out0 = tx_out_spk(tx, 0);
        let to_vacant = out0.is_some() && out0 == vacant_spk;
        match s.state {
            "initial_vacant" | "vacant" => {
                let (action, commitment) = match frame {
                    Some(Frame::Known { action, commitment, .. }) if action == 0x12 || action == 0x0d => (action, commitment),
                    _ => return s.burn(),
                };
                let (idx, rec) = match self.records.iter().enumerate().find(|(_, x)| content_addr(x) == commitment) {
                    Some((i, r)) => (i, *r),
                    None => return s.burn(),
                };
                let rp = match rec.get("payload") {
                    Some(p) => p,
                    None => return s.burn(),
                };
                let ap = match rp.get("active_policy") {
                    Some(a) => a,
                    None => return s.burn(),
                };
                // active_policy == either_of_2(guardian_seal_pk, active_roster.disposer_pk)
                let gpk = match (ap.path("keys.a"), ap.path("keys.b")) {
                    (Some(a), Some(b)) if *a == r.disposer => b,
                    (Some(a), Some(b)) if *b == r.disposer => a,
                    _ => return s.burn(),
                };
                if *ap != either_of_2(gpk, &r.disposer)
                    || rp.u64_at("slot") != Some(s.slot)
                    || rp.get("prev_outpoint").and_then(outpoint).as_ref() != Some(&op)
                    || !self.record_ok(rec, h)
                {
                    return s.burn();
                }
                if action == 0x12 {
                    let vout = rp.u64_at("active_vout");
                    let ok = s.state == "initial_vacant"
                        && r.revision == 1
                        && rp.str_at("activation_mode") == Some("initial")
                        && rp.u64_at("revision") == Some(1)
                        && self.disclosure_ok(s.slot, rp)
                        && vout.and_then(|v| tx_out_spk(tx, v)).is_some()
                        && vout.and_then(|v| tx_out_spk(tx, v)) == spk_of(ap);
                    if !ok {
                        return s.burn();
                    }
                    s.state = "active";
                    s.outpoint = Some((txid.to_string(), vout.unwrap_or(0)));
                    s.activated = Some(h);
                } else {
                    let delay = rp.u64_at("effective_delay_blocks").unwrap_or(0);
                    let pp = rp.get("pending_policy");
                    let vout = rp.u64_at("pending_vout");
                    let pp_ok = pp
                        .map(|p| {
                            p.str_at("template") == Some("guardian_slot_pending")
                                && p.path("keys.disposer") == Some(&r.disposer)
                                && p.path("keys.challenger") == Some(&r.challenger)
                                && p.path("keys.guardian") == Some(gpk)
                                && p.u64_at("delay_blocks") == Some(delay)
                        })
                        .unwrap_or(false);
                    let ok = rp.str_at("activation_mode") == Some("appointed")
                        && rp.u64_at("revision") == Some(r.revision)
                        && h >= s.min_app_h
                        && delay >= self.app_delay
                        && pp_ok
                        && vout.and_then(|v| tx_out_spk(tx, v)).is_some()
                        && vout.and_then(|v| tx_out_spk(tx, v)) == pp.and_then(spk_of);
                    if !ok {
                        return s.burn();
                    }
                    s.state = "pending_delay";
                    s.outpoint = Some((txid.to_string(), vout.unwrap_or(0)));
                    s.pend = Some((h, delay, idx));
                }
                s.guardian = rp.get("guardian").cloned();
                s.guardian_id = Some(hex(&object_id(rec)));
                s.term = rp.get("term").cloned();
            }
            "pending_delay" => {
                let (h_app, delay, idx) = match s.pend {
                    Some(p) => p,
                    None => return s.burn(),
                };
                let rec = self.records[idx];
                let rp = rec.get("payload");
                let is_0e = matches!(frame, Some(Frame::Known { action: 0x0e, commitment, .. }) if commitment == object_id(rec));
                let activates = is_0e
                    && h >= h_app + delay
                    && rp.and_then(|p| p.get("pending_policy")).map(|pp| self.stage2_input_ok(tx, &op, delay, pp)).unwrap_or(false)
                    && out0.is_some()
                    && out0 == rp.and_then(|p| p.get("active_policy")).and_then(spk_of);
                if activates {
                    s.state = "active";
                    s.outpoint = Some((txid.to_string(), 0));
                    s.activated = Some(h);
                    s.pend = None;
                } else if to_vacant {
                    // vetoed and cleanly recreated as a vacant slot
                    s.clear();
                    s.state = "vacant";
                    s.outpoint = Some((txid.to_string(), 0));
                } else {
                    s.burn();
                }
            }
            "active" => {
                if to_vacant {
                    s.clear();
                    s.state = "vacant";
                    s.outpoint = Some((txid.to_string(), 0));
                } else {
                    s.burn();
                }
            }
            _ => {}
        }
    }

    /// Follow one slot's UTXO chain up to height `limit`.
    fn trace_slot(&self, s: &mut Slot, r: &Roster, limit: u64) -> Result<(), Code> {
        for _ in 0..WALK_BOUND {
            if matches!(s.state, "contested_burned" | "closed") {
                return Ok(());
            }
            let op = match &s.outpoint {
                Some(o) => o.clone(),
                None => return Ok(()),
            };
            match self.cx.spend_upto(&op.0, op.1, limit) {
                Spend::Unspent => return Ok(()),
                Spend::Mempool => {
                    // Fast halt: first mempool observation ends an active guardian's authority;
                    // unconfirmed transitions of vacant / pending slots are ignored.
                    if s.state == "active" {
                        s.state = "contested_burned";
                    }
                    return Ok(());
                }
                Spend::Unknown => {
                    s.state = "contested_burned";
                    return Ok(());
                }
                Spend::Confirmed(txid, tx, h) => {
                    if self.cx.depth(h).is_err() {
                        if s.state == "active" {
                            s.state = "contested_burned";
                        }
                        return Ok(());
                    }
                    self.slot_step(s, r, txid, tx, h);
                }
            }
        }
        Err(INC)
    }

    /// Walk roster revisions from `origin.guardian_policy` and trace every slot to `eval_h`.
    fn walk(&self) -> Result<(Roster, Vec<Slot>), Code> {
        let cx = self.cx;
        let gp = self.gp;
        let mut r = Roster {
            revision: gp.u64_at("revision").unwrap_or(1),
            size: gp.u64_at("revision_size").ok_or(UNV)?,
            disposer: gp.get("disposer_pk").ok_or(UNV)?.clone(),
            arbiter: gp.get("arbiter_pk").ok_or(UNV)?.clone(),
            challenger: gp.get("challenger_pk").ok_or(UNV)?.clone(),
            quorums: gp.get("quorums").cloned(),
            seal: gp.get("roster_seal").and_then(outpoint).ok_or(INC)?,
            pol: gp.clone(),
        };
        let mut slots: Vec<Slot> = Vec::new();
        for s in gp.arr_at("slots").ok_or(UNV)? {
            slots.push(Slot {
                slot: s.u64_at("slot").ok_or(UNV)?,
                state: "initial_vacant",
                outpoint: s.get("vacant_utxo").and_then(outpoint),
                guardian: None,
                guardian_id: None,
                term: None,
                activated: None,
                min_app_h: 0,
                pend: None,
            });
        }
        let recs: &[Value] = match self.bundle.opt("roster_records") {
            None => &[],
            Some(Value::Arr(a)) => a,
            Some(_) => return Err(INC),
        };
        let mut exhausted = true;
        for _ in 0..=WALK_BOUND {
            let (txid, tx, h) = match cx.spend(&r.seal.0, r.seal.1) {
                Spend::Unspent | Spend::Mempool => {
                    exhausted = false;
                    break;
                }
                Spend::Unknown => return Err(INC),
                Spend::Confirmed(txid, tx, h) => (txid, tx, h),
            };
            cx.depth(h)?;
            let commitment = match chain::single_slnk_frame(cx.cfg, tx) {
                Ok(Some(Frame::Known {
                    action: 0x0f, commitment, ..
                })) => commitment,
                _ => return Err(INC),
            };
            let rec = recs.iter().find(|x| x.is_obj() && content_addr(x) == commitment).ok_or(INC)?;
            let rp = rec.get("payload").ok_or(INC)?;
            chain_pin(cx.cfg, rp)?;
            wire_typed(cx.cfg, rec, "seallink-guardian-roster/1")?;
            if rp.str_at("origin_id") != Some(self.oid) {
                return Err(INC);
            }
            let iss = rp.get("issuer").ok_or(INC)?;
            if !pin_eq(iss, self.authority) {
                return Err(INC);
            }
            issuer_check(cx.cfg, cx.cv, iss, h, rec, None).map_err(|e| match e {
                "CRED_ISSUER_CLOSED" | "WIRE_SIGNATURE" => e,
                _ => INC,
            })?;
            if rp.u64_at("prev_revision") != Some(r.revision)
                || rp.u64_at("revision") != Some(r.revision + 1)
                || rp.get("prev_roster_outpoint").and_then(outpoint).as_ref() != Some(&r.seal)
            {
                return Err(INC);
            }
            guardian_policy_consistency(rp, Some(&r.pol))?;
            let eff_delay = rp.u64_at("effective_delay_blocks").ok_or(INC)?;
            if eff_delay < self.app_delay {
                return Err(INC);
            }
            let next_vout = rp.u64_at("next_roster_vout").ok_or(INC)?;
            let want = rp.get("next_roster_policy").and_then(spk_of).ok_or(INC)?;
            if tx_out_spk(tx, next_vout) != Some(want) {
                return Err(INC);
            }
            // Revision R is traced strictly up to roster_eff_h (never eval_h).
            let eff_h = h + eff_delay;
            let snap_h = eff_h.min(cx.eval_h);
            for s in slots.iter_mut() {
                self.trace_slot(s, &r, snap_h)?;
            }
            if eff_h > cx.eval_h {
                // Confirmed but not yet effective: revision R stays the effective roster.
                return Ok((r, slots));
            }
            let next = Roster {
                revision: r.revision + 1,
                size: rp.u64_at("revision_size").ok_or(INC)?,
                disposer: rp.get("disposer_pk").ok_or(INC)?.clone(),
                arbiter: rp.get("arbiter_pk").ok_or(INC)?.clone(),
                challenger: rp.get("challenger_pk").ok_or(INC)?.clone(),
                quorums: rp.get("quorums").cloned(),
                seal: (txid.to_string(), next_vout),
                pol: rp.clone(),
            };
            let mut used: BTreeSet<(String, u64)> = BTreeSet::new();
            let mut new_slots: Vec<Slot> = Vec::new();
            for e in rp.arr_at("slots").ok_or(INC)? {
                let n = e.u64_at("slot").ok_or(INC)?;
                let slot = match e.str_at("action") {
                    Some("retain_active") => {
                        let op = e.get("active_outpoint").and_then(outpoint).ok_or(INC)?;
                        let old = slots
                            .iter()
                            .find(|s| s.state == "active" && s.outpoint.as_ref() == Some(&op))
                            .ok_or(INC)?;
                        if e.str_at("guardian_id") != old.guardian_id.as_deref() || !used.insert(op) {
                            return Err(INC);
                        }
                        Slot { slot: n, ..old.clone() }
                    }
                    Some("retain_vacant") => {
                        let op = e.get("vacant_outpoint").and_then(outpoint).ok_or(INC)?;
                        let old = slots
                            .iter()
                            .find(|s| matches!(s.state, "vacant" | "initial_vacant") && s.outpoint.as_ref() == Some(&op))
                            .ok_or(INC)?;
                        if !used.insert(op) {
                            return Err(INC);
                        }
                        Slot {
                            slot: n,
                            state: "vacant",
                            ..old.clone()
                        }
                    }
                    Some("new_vacant") => {
                        let v = e.u64_at("new_vacant_vout").ok_or(INC)?;
                        let want = e.get("new_vacant_policy").and_then(spk_of).ok_or(INC)?;
                        if tx_out_spk(tx, v) != Some(want) || v == next_vout {
                            return Err(INC);
                        }
                        Slot {
                            slot: n,
                            state: "vacant",
                            outpoint: Some((txid.to_string(), v)),
                            guardian: None,
                            guardian_id: None,
                            term: None,
                            activated: None,
                            min_app_h: eff_h,
                            pend: None,
                        }
                    }
                    _ => return Err(INC),
                };
                new_slots.push(slot);
            }
            r = next;
            slots = new_slots;
        }
        if exhausted {
            return Err(INC);
        }
        for s in slots.iter_mut() {
            self.trace_slot(s, &r, cx.eval_h)?;
        }
        Ok((r, slots))
    }
}

// ---------------------------------------------------------------------------------------------
// 6. binding automaton
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum BKind {
    Initial,
    Recovery,
    Voluntary,
}

struct Bind {
    v: Value,
    id: [u8; 32],
    idhex: String,
    kind: BKind,
    name: String,
    reg: (String, u64),
    pol: Value,
    seq: u64,
    wire_ok: bool,
    lin: Option<Lin>,
    /// Index of the update anchoring the binding: `updates[0]` (0x0c) or `offer_idx` (0x13).
    anchor_idx: usize,
    promoted_at: Option<u64>,
    /// A recovery binding promoted at/after an emancipation trigger (Path B candidate).
    post_trigger: bool,
}

fn make_bind(cx: &Ctx, v: &Value) -> Option<Bind> {
    if !v.is_obj() {
        return None;
    }
    let kind = match v.str_at("binding_mode") {
        Some("initial") => BKind::Initial,
        Some("recovery") => BKind::Recovery,
        Some("voluntary") => BKind::Voluntary,
        _ => return None,
    };
    let name = v.str_at("name")?.to_string();
    let reg = v.get("registration").and_then(outpoint)?;
    let id = object_id(v);
    Some(Bind {
        id,
        idhex: hex(&id),
        kind,
        pol: v.get("owner_policy")?.clone(),
        seq: v.u64_at("seq")?,
        wire_ok: chain_pin(cx.cfg, v).is_ok() && wire_typed(cx.cfg, v, "seallink-name-binding/1").is_ok(),
        lin: load_lineage(cx, &name, &reg),
        name,
        reg,
        v: v.clone(),
        anchor_idx: 0,
        promoted_at: None,
        post_trigger: false,
    })
}

#[derive(Clone)]
struct Pend {
    /// `None`: the presenter withheld the preimage of the on-chain commitment.
    cand: Option<usize>,
    commitment: [u8; 32],
    start: u64,
    deadline: u64,
    offer_idx: usize,
}

enum Tri {
    Valid,
    Invalid,
    Incomplete,
}

struct Auto<'a> {
    cx: &'a Ctx<'a>,
    oid: String,
    binds: Vec<Bind>,
    by_id: BTreeMap<[u8; 32], usize>,
    expiry: u64,
    max_rebind: u64,
    // name_recovery
    nr_dual: bool,
    nr_delay: u64,
    rec_policy: Option<Value>,
    rseal: Option<(String, u64)>,
    burned: bool,
    // admission state
    ward: bool,
    cap: Option<(u64, Value)>,
    majority: Option<u64>,
    intended: Value,
    emancipated: Option<u64>,
    /// Lineages of bindings that were active under guardianship (pre-trigger key material).
    pre_lineages: Vec<usize>,
    /// Recovery bindings promoted before any emancipation trigger ("childhood 0x0c").
    childhood: Vec<usize>,
    // bindings
    active: usize,
    /// `(offer_idx, deadline)` while the active binding entered through `0x13`.
    vol: Option<(usize, u64)>,
    activated: Option<u64>,
    superseded: Vec<usize>,
    pend_rec: Option<Pend>,
    pend_13: Option<Pend>,
    /// `unknown_rebind_stalled`: commitment of the unknown-preimage `0x13`.
    stalled: Option<[u8; 32]>,
    unknown_rec_matured: bool,
    recovery_outcome: Option<&'static str>,
    rebind_outcome: Option<&'static str>,
    steps: u64,
}

impl<'a> Auto<'a> {
    fn state4(&self) -> bool {
        !self.ward || self.emancipated.is_some()
    }

    /// A block at `(h, bt)` lies at/after an emancipation trigger (capacity anchor height, or
    /// BIP-113 block time `>= T`; a missing block time is pre-trigger).
    fn post_trigger(&self, h: u64, bt: Option<u64>) -> bool {
        self.cap.as_ref().map(|c| h >= c.0).unwrap_or(false)
            || matches!((self.majority, bt), (Some(t), Some(b)) if b >= t)
    }

    fn need_complete(&self, i: usize, through: u64) -> Result<(), Code> {
        match &self.binds[i].lin {
            Some(l) if l.complete_to >= through => Ok(()),
            _ => Err(INC),
        }
    }

    /// x-coordinates of `intended_owner_policy`, every pre-trigger guardian update and every
    /// childhood `0x0c` owner policy.
    fn pre_trigger_x(&self) -> BTreeSet<Vec<u8>> {
        let mut s: BTreeSet<Vec<u8>> = xcoords(&self.intended).into_iter().collect();
        for &i in &self.childhood {
            s.extend(xcoords(&self.binds[i].pol));
        }
        let mut lins = self.pre_lineages.clone();
        let a = &self.binds[self.active];
        if !(a.kind == BKind::Recovery && a.post_trigger) {
            lins.push(self.active);
        }
        for i in lins {
            if let Some(l) = &self.binds[i].lin {
                for u in &l.ups {
                    if u.h <= self.cx.eval_h && !self.post_trigger(u.h, u.bt) {
                        s.extend(xcoords(&u.pol));
                    }
                }
            }
        }
        s
    }

    /// Phase 1: authenticated State-4 emancipation as of height `hh` (SPEC-04 §5.1).
    fn try_emancipate(&mut self, hh: u64) -> bool {
        if !self.ward || self.emancipated.is_some() {
            return false;
        }
        let b = &self.binds[self.active];
        let lin = match &b.lin {
            Some(l) => l,
            None => return false,
        };
        let pre = self.pre_trigger_x();
        let disjoint = |pol: &Value| {
            let x = xcoords(pol);
            !x.is_empty() && !x.iter().any(|k| pre.contains(k))
        };
        let mut found: Option<u64> = None;
        // Path A: capacity/1 + transfer to subject_new_owner_policy + subject self-update.
        if let Some((h_cap, subject)) = &self.cap {
            if *h_cap <= hh && disjoint(subject) {
                let mut transferred = false;
                for u in lin.ups.iter().skip(1) {
                    if u.h > hh {
                        break;
                    }
                    if !transferred {
                        transferred = u.h >= *h_cap && u.signed_all && u.pol_ok && u.pol == *subject;
                    } else if u.authored && u.pol == *subject {
                        found = Some(u.h);
                        break;
                    } else if u.pol != *subject {
                        transferred = false;
                    }
                }
            }
        }
        // Path B: governed 0x0c recovery promoted at/after the trigger + subject self-update.
        if found.is_none() && b.kind == BKind::Recovery && b.post_trigger && disjoint(&b.pol) {
            let h_self = lin.ups.iter().skip(1).filter(|u| u.h <= hh && u.authored && u.pol == b.pol).map(|u| u.h).min();
            if let (Some(hs), Some(hp)) = (h_self, b.promoted_at) {
                found = Some(hs.max(hp));
            }
        }
        match found {
            Some(h) if h <= hh => {
                self.emancipated = Some(h);
                true
            }
            _ => false,
        }
    }

    /// Phase 1: Step 3 activation of a matured voluntary binding.
    fn try_activate(&mut self, hh: u64) -> bool {
        let (offer_idx, deadline) = match self.vol {
            Some(v) if self.activated.is_none() => v,
            _ => return false,
        };
        let b = &self.binds[self.active];
        let lin = match &b.lin {
            Some(l) => l,
            None => return false,
        };
        for i in (offer_idx + 1)..lin.ups.len() {
            let u = &lin.ups[i];
            if u.h > hh {
                break;
            }
            if u.h >= deadline
                && u.authored
                && u.pol == b.pol
                && link_origin(&u.value) == Some(self.oid.as_str())
                && u.h.saturating_sub(lin.ups[i - 1].h) < self.expiry
            {
                self.activated = Some(u.h);
                return true;
            }
        }
        false
    }

    /// Owner-authored malformed frames on the active binding are fatal from their own height.
    fn check_active_frames(&self, hh: u64) -> Result<(), Code> {
        if let Some(l) = &self.binds[self.active].lin {
            for u in l.ups.iter().filter(|u| u.h == hh && u.signed_all) {
                match u.frame {
                    Fr::Bad => return Err("CHAIN_FRAME_INVALID"),
                    Fr::Fwd => return Err(INC),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// `B_2` invariance over `[h_offer, until]` (three-valued, SPEC-04 §6.1 Step 3).
    fn b2_check(&self, i: usize, offer_idx: usize, until: u64, at_deadline: bool) -> Tri {
        let b = &self.binds[i];
        let lin = match &b.lin {
            Some(l) => l,
            None => return Tri::Incomplete,
        };
        if lin.complete_to < until.min(self.cx.eval_h) {
            return Tri::Incomplete;
        }
        let mut last_h = None;
        for (k, u) in lin.ups.iter().enumerate() {
            if u.h > until {
                break;
            }
            // un-expired across every consecutive pair of updates
            if let Some(p) = last_h {
                if u.h.saturating_sub(p) >= self.expiry {
                    return Tri::Invalid;
                }
            }
            last_h = Some(u.h);
            if k < offer_idx {
                continue;
            }
            // A zero-length value carries no `link.origin`; any other value must be a valid
            // SealLink name value so that the absence of `link.origin` is established.
            if !u.pol_ok || u.pol != b.pol || (u.value.is_none() && !u.raw_none) {
                return Tri::Invalid;
            }
            if k > offer_idx && !u.authored {
                return Tri::Invalid;
            }
            if link_origin(&u.value).is_some() {
                // link.origin may first appear at Step 3 (h_act >= h_13 + D), never earlier
                if !(at_deadline && u.h == until && link_origin(&u.value) == Some(self.oid.as_str())) {
                    return Tri::Invalid;
                }
            }
        }
        match last_h {
            Some(h) if until < h + self.expiry => Tri::Valid,
            _ => Tri::Invalid,
        }
    }

    fn version_ok(&self, u: &LU) -> bool {
        let txv = self.cx.c.tx(&u.txid).and_then(|t| t.u64_at("version"));
        match (u.version, txv) {
            (Some(a), Some(b)) => a == NAME_NVERSION && b == NAME_NVERSION,
            (Some(a), None) | (None, Some(a)) => a == NAME_NVERSION,
            (None, None) => false,
        }
    }

    fn min_rebind_delay(&self) -> u64 {
        if self.nr_dual {
            self.nr_delay.max(MIN_REBIND_DELAY)
        } else {
            MIN_REBIND_DELAY
        }
    }

    /// Preconditions of a presented `0x13` preimage. `Ok(Some(offer_idx))` when the rebind
    /// opens, `Ok(None)` when it is deterministically rejected.
    fn rebind_preconditions(&self, i: usize, idx: usize, u: &LU, hh: u64) -> Result<Option<usize>, Code> {
        let a = &self.binds[self.active];
        let b2 = &self.binds[i];
        let alin = match &a.lin {
            Some(l) => l,
            None => return Ok(None),
        };
        // presented preimage
        if !b2.wire_ok
            || b2.v.str_at("origin_id") != Some(self.oid.as_str())
            || b2.seq != a.seq + 1
            || b2.v.str_at("supersedes_binding_id") != Some(a.idhex.as_str())
        {
            return Ok(None);
        }
        let delay = match b2.v.u64_at("delay_blocks") {
            Some(d) if d >= self.min_rebind_delay() && d <= self.max_rebind => d,
            _ => return Ok(None),
        };
        let _ = delay;
        // T_rebind: nVersion 0x7100, value "{}", compile(eff_pol_1) preserved, Profile W
        if idx == 0 || !self.version_ok(u) || !u.raw_empty || !u.authored || !u.pol_ok {
            return Ok(None);
        }
        if alin.ups.get(a.anchor_idx).map(|x| x.pol != a.pol).unwrap_or(true) {
            return Ok(None);
        }
        let consent = match b2.v.get("consent_outpoint").and_then(outpoint) {
            Some(c) => c,
            None => return Ok(None),
        };
        let rebind_tx = self.cx.c.tx(&u.txid);
        let spends_consent = rebind_tx
            .and_then(|t| t.arr_at("inputs"))
            .map(|ins| {
                ins.iter()
                    .any(|x| x.str_at("prev_txid") == Some(consent.0.as_str()) && x.u64_at("prev_vout") == Some(consent.1))
            })
            .unwrap_or(false)
            || self.cx.c.output(&consent.0, consent.1).and_then(|o| o.str_at("spent_by_txid")) == Some(u.txid.as_str());
        if !spends_consent || rebind_tx.map(|t| !tx_profile_w(t)).unwrap_or(false) {
            return Ok(None);
        }
        // consent_utxo: non-name native SegWit output locked to compile(B_2.owner_policy)
        match (self.cx.out_spk(&consent.0, consent.1), spk_of(&b2.pol)) {
            (Some(x), Some(y)) if x == y => {}
            _ => return Ok(None),
        }
        // B_2 lineage: T_offer and invariance on [h_offer, h_13]
        let l2 = match &b2.lin {
            Some(l) => l,
            None => return Err(INC),
        };
        if l2.complete_to < hh.min(self.cx.eval_h) {
            return Err(INC);
        }
        let offer_idx = match l2.ups.iter().position(|x| x.txid == consent.0) {
            Some(k) if k > 0 => k,
            _ => return Ok(None),
        };
        let off = &l2.ups[offer_idx];
        if off.h >= hh || !self.version_ok(off) || !off.authored || off.pol != b2.pol {
            return Ok(None);
        }
        if l2.ups[0].op != "NAME_FIRSTUPDATE" || l2.ups[0].h >= hh {
            return Ok(None);
        }
        match self.b2_check(i, offer_idx, hh, false) {
            Tri::Valid => Ok(Some(offer_idx)),
            Tri::Invalid => Ok(None),
            Tri::Incomplete => Err(INC),
        }
    }

    /// Phase 4: one owner-authored `0x13` frame on the active binding of a State-4 origin.
    fn on_rebind(&mut self, idx: usize, u: &LU, hh: u64) -> Result<(), Code> {
        let commitment = match u.frame {
            Fr::Act(0x13, c) => c,
            _ => return Ok(()),
        };
        if let Some(p) = &self.pend_13 {
            if p.cand.is_none() {
                // anti-decoy: a second 0x13 while an unknown preimage is pending stalls at once
                self.stalled = Some(p.commitment);
                self.pend_13 = None;
            }
            return Ok(());
        }
        if self.stalled.is_some() {
            return Ok(());
        }
        // a pending 0x0c (same-block Phase 4 or earlier) or an un-activated B_2 forbids 0x13
        if self.pend_rec.is_some() || (self.vol.is_some() && self.activated.is_none()) {
            self.rebind_outcome = Some("rejected");
            return Ok(());
        }
        let cand = self.by_id.get(&commitment).copied().filter(|i| self.binds[*i].kind == BKind::Voluntary);
        match cand {
            None => {
                let min_d = self.min_rebind_delay();
                if min_d > self.max_rebind {
                    // no valid voluntary delay exists on this ledger profile: ignored
                    self.rebind_outcome = Some("rejected");
                    return Ok(());
                }
                let deadline = hh + min_d;
                self.need_complete(self.active, (deadline - 1).min(self.cx.eval_h))?;
                self.pend_13 = Some(Pend {
                    cand: None,
                    commitment,
                    start: hh,
                    deadline,
                    offer_idx: 0,
                });
            }
            Some(i) => match self.rebind_preconditions(i, idx, u, hh)? {
                None => self.rebind_outcome = Some("rejected"),
                Some(offer_idx) => {
                    let deadline = hh + self.binds[i].v.u64_at("delay_blocks").unwrap_or(0);
                    self.need_complete(self.active, (deadline - 1).min(self.cx.eval_h))?;
                    self.pend_13 = Some(Pend {
                        cand: Some(i),
                        commitment,
                        start: hh,
                        deadline,
                        offer_idx,
                    });
                }
            },
        }
        Ok(())
    }

    fn rebind_proposals(&mut self, hh: u64) -> Result<bool, Code> {
        let act = self.active;
        let cands: Vec<(usize, LU)> = match &self.binds[act].lin {
            Some(l) => l
                .ups
                .iter()
                .enumerate()
                .filter(|(_, u)| u.h == hh && u.signed_all && matches!(u.frame, Fr::Act(0x13, _)))
                .map(|(i, u)| (i, u.clone()))
                .collect(),
            None => Vec::new(),
        };
        let mut touched = false;
        for (idx, u) in cands {
            // A 0x13 confirmed while the origin is not yet State 4 is semantically inert.
            if self.active != act || !self.state4() {
                continue;
            }
            touched = true;
            self.on_rebind(idx, &u, hh)?;
        }
        Ok(touched)
    }

    fn burn(&mut self) {
        self.burned = true;
        self.rseal = None;
    }

    /// One confirmed spend of the live `recovery_seal` (recovery seal transition table, §6).
    fn on_recovery(&mut self, txid: &str, tx: &Value, h: u64) -> Result<(), Code> {
        let commitment = match chain::single_slnk_frame(self.cx.cfg, tx) {
            Ok(Some(Frame::Known {
                action: 0x0c, commitment, ..
            })) => commitment,
            _ => {
                self.burn();
                return Ok(());
            }
        };
        if !tx_profile_w(tx) {
            self.burn();
            return Ok(());
        }
        let both_spk = self.rec_policy.as_ref().and_then(spk_of);
        let cand = self.by_id.get(&commitment).copied().filter(|i| self.binds[*i].kind == BKind::Recovery);
        let next_vout = match cand {
            None => {
                // withheld preimage: the unique both_of_2(disposer, arbiter) continuation output
                let mut outs: Vec<u64> = Vec::new();
                if let Some(Value::Obj(o)) = tx.get("outputs") {
                    for (k, x) in o {
                        let spk = x.str_at("script_pubkey_hex").and_then(unhex);
                        if spk.is_some() && spk == both_spk {
                            if let Ok(v) = k.parse::<u64>() {
                                outs.push(v);
                            }
                        }
                    }
                }
                if outs.len() != 1 || self.pend_rec.is_some() {
                    self.burn();
                    return Ok(());
                }
                outs[0]
            }
            Some(i) => {
                let a = &self.binds[self.active];
                let b = &self.binds[i];
                let sup = b.v.str_at("supersedes_binding_id");
                let sup_ok = sup == Some(a.idhex.as_str()) || self.stalled.map(|c| sup == Some(hex(&c).as_str())).unwrap_or(false);
                let nv = b.v.u64_at("next_recovery_vout");
                let cont_ok = match (nv, b.v.get("next_recovery_policy")) {
                    (Some(v), Some(pol)) => {
                        self.rec_policy.as_ref() == Some(pol) && tx_out_spk(tx, v).is_some() && tx_out_spk(tx, v) == both_spk
                    }
                    _ => false,
                };
                if self.pend_rec.is_some()
                    || !b.wire_ok
                    || b.v.str_at("origin_id") != Some(self.oid.as_str())
                    || b.seq != a.seq + 1
                    || !sup_ok
                    || !cont_ok
                {
                    self.burn();
                    return Ok(());
                }
                // mandatory complete target lineage
                let lin = b.lin.as_ref().ok_or(INC)?;
                if lin.complete_to < (h + self.nr_delay).min(self.cx.eval_h) {
                    return Err(INC);
                }
                let fu = lin.ups.first().ok_or(INC)?;
                if fu.op != "NAME_FIRSTUPDATE" || fu.h > h {
                    self.burn();
                    return Ok(());
                }
                if !fu.pol_ok
                    || fu.pol != b.pol
                    || link_origin(&fu.value) != Some(self.oid.as_str())
                    || bound_elsewhere(self.cx.cv, &b.reg, &self.oid)
                {
                    return Err(BND);
                }
                nv.unwrap_or(0)
            }
        };
        // a valid 0x0c intercepts a pending 0x13 cleanly (no recovery_burned)
        if self.pend_13.take().is_some() {
            self.rebind_outcome = Some("intercepted_by_0x0c");
        }
        if cand.is_some() {
            self.stalled = None;
        }
        let deadline = h + self.nr_delay;
        self.need_complete(self.active, (deadline - 1).min(self.cx.eval_h))?;
        self.pend_rec = Some(Pend {
            cand,
            commitment,
            start: h,
            deadline,
            offer_idx: 0,
        });
        self.rseal = Some((txid.to_string(), next_vout));
        Ok(())
    }

    fn recovery_spends(&mut self, hh: u64) -> Result<bool, Code> {
        let mut touched = false;
        for _ in 0..WALK_BOUND {
            if self.burned {
                break;
            }
            let seal = match &self.rseal {
                Some(s) => s.clone(),
                None => break,
            };
            let (txid, tx, h) = match self.cx.spend(&seal.0, seal.1) {
                Spend::Confirmed(t, x, h) if h <= hh => (t, x, h),
                _ => break,
            };
            touched = true;
            self.on_recovery(txid, tx, h)?;
        }
        Ok(touched)
    }

    fn next_recovery_height(&self) -> Option<u64> {
        if self.burned {
            return None;
        }
        let seal = self.rseal.as_ref()?;
        match self.cx.spend(&seal.0, seal.1) {
            Spend::Confirmed(_, _, h) => Some(h),
            _ => None,
        }
    }

    /// Non-retroactive State-3 lockout of the former guardians' `0x10` veto, evaluated at the
    /// cancel's own `(height, block_time)`.
    fn locked_out(&self, hh: u64, bt: Option<u64>) -> bool {
        if !self.ward {
            return false;
        }
        if self.emancipated.map(|he| he < hh).unwrap_or(false) {
            return false;
        }
        if let Some(t) = self.majority {
            if !bt.map(|b| b < t).unwrap_or(false) {
                return true;
            }
        }
        self.cap.as_ref().map(|c| hh >= c.0).unwrap_or(false)
    }

    fn has_cancel(&self, i: usize, hh: u64, c: &[u8; 32], lockout: bool) -> bool {
        match &self.binds[i].lin {
            Some(l) => l.ups.iter().any(|u| {
                u.h == hh
                    && u.signed_all
                    && matches!(&u.frame, Fr::Act(0x10, x) if x == c)
                    && !(lockout && self.locked_out(hh, u.bt))
            }),
            None => false,
        }
    }

    /// Phases 3 / 4b: owner `0x10` cancels inside the half-open window `[start, deadline)`.
    fn apply_cancels(&mut self, hh: u64) -> bool {
        let mut touched = false;
        if let Some(p) = self.pend_rec.clone() {
            if hh >= p.start && hh < p.deadline && self.has_cancel(self.active, hh, &p.commitment, true) {
                self.pend_rec = None;
                self.recovery_outcome = Some("cancelled_restored");
                touched = true;
            }
        }
        if let Some(p) = self.pend_13.clone() {
            if hh >= p.start && hh < p.deadline {
                let hit = self.has_cancel(self.active, hh, &p.commitment, false)
                    || p.cand.map(|i| self.has_cancel(i, hh, &p.commitment, false)).unwrap_or(false);
                if hit {
                    self.pend_13 = None;
                    self.rebind_outcome = Some("cancelled_restored");
                    touched = true;
                }
            }
        }
        touched
    }

    /// Phase 2: mature pending transitions at their deadline.
    fn mature(&mut self, hh: u64) -> Result<bool, Code> {
        let mut touched = false;
        if self.pend_rec.as_ref().map(|p| hh >= p.deadline).unwrap_or(false) {
            let p = self.pend_rec.take().unwrap();
            touched = true;
            match p.cand {
                None => self.unknown_rec_matured = true,
                Some(i) => {
                    let post = self.post_trigger(p.deadline, self.cx.block_time(p.deadline));
                    let old = self.active;
                    if self.ward && self.emancipated.is_none() {
                        self.pre_lineages.push(old);
                        if !post {
                            self.childhood.push(i);
                        }
                    }
                    self.binds[i].promoted_at = Some(p.deadline);
                    self.binds[i].post_trigger = post;
                    self.binds[i].anchor_idx = 0;
                    self.superseded.push(old);
                    self.active = i;
                    self.vol = None;
                    self.activated = None;
                    self.recovery_outcome = Some("promoted");
                }
            }
        }
        if self.pend_13.as_ref().map(|p| hh >= p.deadline).unwrap_or(false) {
            let p = self.pend_13.take().unwrap();
            touched = true;
            match p.cand {
                None => self.stalled = Some(p.commitment),
                Some(i) => match self.b2_check(i, p.offer_idx, p.deadline, true) {
                    Tri::Incomplete => return Err(INC),
                    Tri::Invalid => self.rebind_outcome = Some("aborted_b2_invalid"),
                    Tri::Valid => {
                        self.superseded.push(self.active);
                        self.binds[i].anchor_idx = p.offer_idx;
                        self.binds[i].promoted_at = Some(p.deadline);
                        self.active = i;
                        self.vol = Some((p.offer_idx, p.deadline));
                        self.activated = None;
                        self.rebind_outcome = Some("promoted");
                    }
                },
            }
        }
        Ok(touched)
    }

    /// One event height: deterministic subphase order 1 -> 2 -> 3 -> 4 -> 4b.
    fn process(&mut self, hh: u64) -> Result<(), Code> {
        // Phase 1
        let mut touched = self.cap.as_ref().map(|c| c.0 == hh).unwrap_or(false);
        touched |= self.try_emancipate(hh);
        touched |= self.try_activate(hh);
        self.check_active_frames(hh)?;
        // Phase 2
        touched |= self.mature(hh)?;
        touched |= self.try_emancipate(hh);
        touched |= self.try_activate(hh);
        // Phase 3: 0x0c intercept of an earlier-opened 0x13, then cancels
        if self.stalled.is_some() || self.pend_13.as_ref().map(|p| p.start < hh).unwrap_or(false) {
            touched |= self.recovery_spends(hh)?;
        }
        touched |= self.apply_cancels(hh);
        // Phase 4: new proposals, 0x0c strictly before 0x13
        touched |= self.recovery_spends(hh)?;
        touched |= self.rebind_proposals(hh)?;
        // Phase 4b: same-block cancels
        touched |= self.apply_cancels(hh);
        if touched {
            self.steps += 1;
            if self.steps > self.cx.cfg.max_automaton_steps {
                return Err(INC);
            }
        }
        Ok(())
    }

    fn run(&mut self) -> Result<(), Code> {
        let eval_h = self.cx.eval_h;
        let mut heights: BTreeSet<u64> = BTreeSet::new();
        heights.insert(eval_h);
        if let Some((h, _)) = &self.cap {
            heights.insert(*h);
        }
        for b in &self.binds {
            if let Some(l) = &b.lin {
                heights.extend(l.ups.iter().map(|u| u.h).filter(|h| *h <= eval_h));
            }
        }
        let mut last: Option<u64> = None;
        loop {
            let after = |h: u64| last.map(|l| h > l).unwrap_or(true);
            let mut next: Option<u64> = heights.iter().copied().find(|h| after(*h));
            let dynamic = [
                self.pend_rec.as_ref().map(|p| p.deadline),
                self.pend_13.as_ref().map(|p| p.deadline),
                self.next_recovery_height(),
            ];
            for h in dynamic.into_iter().flatten() {
                let h = match last {
                    Some(l) if h <= l => l + 1,
                    _ => h,
                };
                next = Some(next.map(|n| n.min(h)).unwrap_or(h));
            }
            match next {
                Some(h) if h <= eval_h => {
                    self.process(h)?;
                    last = Some(h);
                }
                _ => break,
            }
        }
        Ok(())
    }

    /// Post-loop termination checks (decoupled from the step budget).
    fn finish(&self, assert_binding_id: Option<&str>) -> Result<(), Code> {
        if let Some(p) = &self.pend_rec {
            return Err(if p.cand.is_none() { INC } else { "RECOVERY_FORBIDDEN" });
        }
        if self.unknown_rec_matured {
            return Err(INC);
        }
        if let Some(p) = &self.pend_13 {
            return Err(if p.cand.is_none() { INC } else { "RECOVERY_FORBIDDEN" });
        }
        if self.stalled.is_some() {
            return Err(INC);
        }
        // an unconfirmed / unattributed spend of the live recovery seal is never a burn
        if !self.burned {
            if let Some(seal) = &self.rseal {
                if matches!(self.cx.spend(&seal.0, seal.1), Spend::Mempool | Spend::Unknown) {
                    return Err(INC);
                }
            }
        }
        let eval_h = self.cx.eval_h;
        self.need_complete(self.active, eval_h)?;
        let b = &self.binds[self.active];
        if let (Some((offer_idx, _)), Some(lin)) = (self.vol, &b.lin) {
            // Step 3 confirmed, and B_2 stays writer-verified and un-expired through eval_h
            if self.activated.is_none() {
                return Err(BND);
            }
            let mut prev = lin.ups[offer_idx].h;
            for u in lin.ups.iter().skip(offer_idx + 1).filter(|u| u.h <= eval_h) {
                if !u.signed_all || u.h.saturating_sub(prev) >= self.expiry {
                    return Err(BND);
                }
                prev = u.h;
            }
            if eval_h >= prev + self.expiry {
                return Err(BND);
            }
        }
        // the bound registration itself must still be live at eval_h
        if let Some(last) = b.lin.as_ref().and_then(|l| l.ups.iter().rfind(|u| u.h <= eval_h)) {
            if eval_h >= last.h + self.expiry {
                return Err(BND);
            }
        }
        if let Some(a) = assert_binding_id {
            if a != b.idhex {
                return Err(if self.superseded.iter().any(|i| self.binds[*i].idhex == a) {
                    BND
                } else {
                    "RECOVERY_FORBIDDEN"
                });
            }
        }
        Ok(())
    }

    /// Current writer-authorised owner policy of the active binding.
    fn effective_policy(&self) -> Value {
        let b = &self.binds[self.active];
        let mut pol = b.pol.clone();
        if let Some(l) = &b.lin {
            for (i, u) in l.ups.iter().enumerate() {
                if u.h > self.cx.eval_h {
                    break;
                }
                if i > b.anchor_idx && u.signed_all && u.pol_ok {
                    pol = u.pol.clone();
                }
            }
        }
        pol
    }
}

// ---------------------------------------------------------------------------------------------
// 7. entry point
// ---------------------------------------------------------------------------------------------

/// Static consistency of the initial binding with the origin claims.
fn initial_binding_static(cfg: &VCfg, nb: &Value, p: &Value, oid: &str) -> Result<(), Code> {
    if !nb.is_obj() {
        return Err(BND);
    }
    chain_pin(cfg, nb)?;
    wire_typed(cfg, nb, "seallink-name-binding/1").map_err(|_| BND)?;
    if nb.str_at("binding_mode") != Some("initial")
        || nb.u64_at("seq") != Some(1)
        || nb.str_at("origin_id") != Some(oid)
        || nb.get("name") != p.path("claims.intended_name")
        || nb.get("owner_policy") != p.path("claims.intended_owner_policy")
    {
        return Err(BND);
    }
    Ok(())
}

/// Verify an `origin_bundle` (RUNNERS.md §3.1) entirely against confirmed chain state and
/// return the subject's status. Refusals per SPEC-04 (`ORIGIN_UNVERIFIED`,
/// `ORIGIN_BINDING_INVALID`, `ORIGIN_STATUS_INCOMPLETE`, `SUBJECT_ENDED`, `RECOVERY_FORBIDDEN`,
/// `GUARDIAN_TRANSFER_PENDING`, `GUARDIAN_TIME_BOUNDARY`, ...).
pub fn verify_origin_and_status(
    cfg: &VCfg,
    chain: &Value,
    bundle: &Value,
    journal: Option<&mut Journal>,
    opts: &OriginOpts,
) -> Result<OriginView, Code> {
    let mut journal = journal;
    let tip = Chain::new(chain).tip_height();
    let cx = Ctx {
        cfg,
        cv: chain,
        c: Chain::new(chain),
        eval_h: opts.at_height.map(|h| h.min(tip)).unwrap_or(tip),
        live: opts.at_height.is_none(),
    };

    // ---- origin certificate (SL-ORIG-002) ----------------------------------------------------
    let origin = bundle.opt("origin").filter(|o| is_envelope(o)).ok_or(UNV)?;
    let p = origin.get("payload").ok_or(UNV)?;
    chain_pin(cfg, p)?;
    wire_typed(cfg, origin, "seallink-origin/1")?;
    origin_structure(p)?;
    let oid = hex(&object_id(origin));
    let class = p.str_at("origin_class").ok_or(UNV)?.to_string();
    let issuer = p.get("issuer").ok_or(UNV)?;
    // complete NamePin equality against the local trust pins (never a bare name string)
    if !cfg.trusted_origin_issuer_pins.iter().any(|t| pin_eq(t, issuer)) {
        return Err(UNV);
    }
    let anchor_txid = bundle.opt("origin_anchor_txid").and_then(|v| v.as_str()).ok_or(UNV)?;
    let h_origin = cx.c.confirmed_height(anchor_txid).ok_or(UNV)?;
    if h_origin > cx.eval_h {
        return Err(UNV);
    }
    match chain::single_slnk_frame(cfg, cx.c.tx(anchor_txid).ok_or(UNV)?) {
        Ok(Some(Frame::Known {
            action: 0x09, commitment, ..
        })) if commitment == content_addr(origin) => {}
        Err(e) => return Err(e),
        _ => return Err(UNV),
    }
    cx.depth(h_origin)?;
    // issuer link.cred at h_origin, bounded by 0x0b
    issuer_check(cfg, chain, issuer, h_origin, origin, journal.as_deref_mut()).map_err(|e| match e {
        "CRED_ISSUER_CLOSED" | "WIRE_SIGNATURE" => e,
        _ => UNV,
    })?;
    // Durable origin closure. A historical evaluation strictly below the closure's recorded
    // height is decided by the status spine itself (the end may postdate `at_height`).
    if let Some(cl) = journal.as_deref().and_then(|j| j.id_closure("origin", &oid)) {
        let later = matches!((opts.at_height, cl.body.u64_at("observed_height")), (Some(ah), Some(oh)) if oh > ah);
        if !later {
            return Err("SUBJECT_ENDED");
        }
    }
    let gp = p.opt("guardian_policy");
    let ward = gp.is_some();
    // opened majority (SL-WIRE-014 salted commitment)
    let mut majority: Option<u64> = None;
    if let Some(mc) = p.path_str("claims.majority_commitment") {
        let t = bundle.opt("opened_majority_unix").and_then(|v| v.as_u64()).ok_or(INC)?;
        let salt = bundle.opt("majority_salt_hex").and_then(|v| v.as_str()).ok_or(INC)?;
        let salt = unhex(salt).ok_or(UNV)?;
        let mut m = Map::new();
        m.insert("majority_unix".to_string(), Value::Int(t));
        if hex(&clause_commit(&salt, &jcs(&Value::Obj(m)))) != mc {
            return Err(UNV);
        }
        majority = Some(t);
    }

    // ---- binding_seal and the initial binding (SL-ORIG-003) ----------------------------------
    match cx.seal(p.get("binding_seal").ok_or(UNV)?) {
        SealSt::Ok => {}
        SealSt::Missing => return Err(BND),
        SealSt::Script => return Err(SCRIPT),
    }
    let status_seal_state = cx.seal(p.get("status_seal").ok_or(UNV)?);
    let nb = bundle.opt("name_binding");

    let mk_view = |b: &Bind, capacity: &'static str, owner_policy: Value| OriginView {
        origin_id: oid.clone(),
        origin_class: class.clone(),
        capacity,
        state: if capacity == "ward" { 1 } else { 4 },
        h_origin,
        binding: b.v.clone(),
        binding_id: b.idhex.clone(),
        name: b.name.clone(),
        registration: b.reg.clone(),
        owner_policy,
        revision: 1,
        revision_size: gp.and_then(|g| g.u64_at("revision_size")).unwrap_or(0),
        quorums: gp.and_then(|g| g.get("quorums")).cloned(),
        slots: Vec::new(),
        majority_unix: majority,
        recovery_burned: false,
        recovery_outcome: None,
        rebind_outcome: None,
        superseded_binding_ids: Vec::new(),
        emancipated_height: None,
        eval_height: cx.eval_h,
        recovery_seal: None,
    };

    if opts.historical_existence_only {
        // Historical existence: trusted issuance plus confirmed binding / status seals.
        match status_seal_state {
            SealSt::Ok => {}
            SealSt::Missing => return Err(INC),
            SealSt::Script => return Err(SCRIPT),
        }
        let b = match nb {
            Some(nb) => {
                initial_binding_static(cfg, nb, p, &oid)?;
                make_bind(&cx, nb).ok_or(BND)?
            }
            None => {
                // No binding presented: describe the intended registration only.
                let mut m = Map::new();
                m.insert("name".to_string(), p.path("claims.intended_name").cloned().unwrap_or(Value::Null));
                m.insert(
                    "owner_policy".to_string(),
                    p.path("claims.intended_owner_policy").cloned().unwrap_or(Value::Null),
                );
                Bind {
                    v: Value::Obj(m),
                    id: [0u8; 32],
                    idhex: String::new(),
                    kind: BKind::Initial,
                    name: p.path_str("claims.intended_name").unwrap_or("").to_string(),
                    reg: (String::new(), 0),
                    pol: p.path("claims.intended_owner_policy").cloned().unwrap_or(Value::Null),
                    seq: 1,
                    wire_ok: false,
                    lin: None,
                    anchor_idx: 0,
                    promoted_at: None,
                    post_trigger: false,
                }
            }
        };
        let pol = b.pol.clone();
        return Ok(mk_view(&b, if ward { "ward" } else { "autonomous" }, pol));
    }

    let nb = nb.ok_or(BND)?;
    initial_binding_static(cfg, nb, p, &oid)?;
    let b1 = make_bind(&cx, nb).ok_or(BND)?;
    if bound_elsewhere(chain, &b1.reg, &oid) {
        return Err(BND);
    }
    let bind_txid = bundle.opt("name_binding_txid").and_then(|v| v.as_str()).ok_or(BND)?;
    let h_bind = cx.c.confirmed_height(bind_txid).ok_or(BND)?;
    if h_bind > cx.eval_h || h_bind <= h_origin {
        return Err(BND);
    }
    cx.depth(h_bind)?;
    let bind_tx = cx.c.tx(bind_txid).ok_or(BND)?;
    match chain::single_slnk_frame(cfg, bind_tx) {
        Ok(Some(Frame::Known {
            action: 0x0c, commitment, ..
        })) if commitment == b1.id => {}
        _ => return Err(BND),
    }
    // the 0x0c transaction itself spends binding_seal
    let bseal = p.get("binding_seal").and_then(outpoint).ok_or(UNV)?;
    if !cx.c.spenders(&bseal.0, bseal.1).iter().any(|(id, _)| *id == bind_txid) {
        return Err(BND);
    }
    if !tx_profile_w(bind_tx) {
        return Err("CHAIN_TX_CONSTRUCTION");
    }
    {
        // the exact registration, with its FIRSTUPDATE after the origin and before the binding
        let lin = b1.lin.as_ref().ok_or(BND)?;
        let fu = lin.ups.first().ok_or(BND)?;
        if fu.op != "NAME_FIRSTUPDATE"
            || fu.h <= h_origin
            || fu.h > h_bind
            || !fu.pol_ok
            || fu.pol != b1.pol
            || link_origin(&fu.value) != Some(oid.as_str())
        {
            return Err(BND);
        }
    }

    // ---- status spine (capacity/1, end/1) -----------------------------------------------------
    match status_seal_state {
        SealSt::Ok => {}
        SealSt::Missing => return Err(INC),
        SealSt::Script => return Err(SCRIPT),
    }
    let cap = walk_status(&cx, bundle, p, &oid, journal)?;

    // ---- roster revisions and guardian slots --------------------------------------------------
    let authority = p.opt("capacity_authority").unwrap_or(issuer);
    let mut roster: Option<Roster> = None;
    let mut slots: Vec<Slot> = Vec::new();
    if let Some(gp) = gp {
        match cx.seal(gp.get("roster_seal").ok_or(UNV)?) {
            SealSt::Ok => {}
            SealSt::Missing => return Err(INC),
            SealSt::Script => return Err(SCRIPT),
        }
        for s in gp.arr_at("slots").ok_or(UNV)? {
            let v = s.get("vacant_utxo").and_then(outpoint).ok_or(INC)?;
            let want = spk_of(&both_of_2(gp.get("disposer_pk").ok_or(UNV)?, gp.get("arbiter_pk").ok_or(UNV)?));
            match cx.out_spk(&v.0, v.1) {
                None => return Err(INC),
                Some(spk) if Some(&spk) != want.as_ref() => return Err(SCRIPT),
                _ => {}
            }
        }
        let g = GCtx {
            cx: &cx,
            bundle,
            gp,
            oid: &oid,
            authority,
            majority,
            app_delay: gp.u64_at("appointment_delay_blocks").unwrap_or(0),
            records: bundle
                .opt("guardian_records")
                .and_then(|a| a.as_arr())
                .map(|a| a.iter().filter(|x| x.is_obj()).collect())
                .unwrap_or_default(),
        };
        let (r, s) = g.walk()?;
        roster = Some(r);
        slots = s;
    }

    // ---- name_recovery ------------------------------------------------------------------------
    let nr = p.get("name_recovery").ok_or(UNV)?;
    let nr_dual = nr.str_at("mode") == Some("dual_party_delayed");
    let rec_list: &[Value] = match bundle.opt("recovery_bindings") {
        None => &[],
        Some(Value::Arr(a)) => a,
        Some(_) => return Err(INC),
    };
    let vol_list: &[Value] = match bundle.opt("voluntary_rebind_bindings") {
        None => &[],
        Some(Value::Arr(a)) => a,
        Some(_) => return Err(INC),
    };
    if !nr_dual && !rec_list.is_empty() {
        return Err("RECOVERY_FORBIDDEN");
    }
    let mut rseal = None;
    let mut rec_policy = None;
    if nr_dual {
        let seal = nr.get("recovery_seal").ok_or(UNV)?;
        match cx.seal(seal) {
            SealSt::Ok => {}
            SealSt::Missing => return Err(INC),
            SealSt::Script => return Err(SCRIPT),
        }
        rseal = outpoint(seal);
        rec_policy = Some(both_of_2(nr.get("disposer_pk").ok_or(UNV)?, nr.get("arbiter_pk").ok_or(UNV)?));
    }

    // ---- binding automaton --------------------------------------------------------------------
    let mut binds = vec![b1];
    for v in rec_list.iter().chain(vol_list.iter()) {
        if let Some(b) = make_bind(&cx, v) {
            if b.kind != BKind::Initial {
                binds.push(b);
            }
        }
    }
    let by_id: BTreeMap<[u8; 32], usize> = binds.iter().enumerate().skip(1).map(|(i, b)| (b.id, i)).collect();
    let profile = cfg.profile();
    let mut auto = Auto {
        cx: &cx,
        oid: oid.clone(),
        binds,
        by_id,
        expiry: profile.as_ref().map(|x| x.name_expiry_blocks).unwrap_or(36000),
        max_rebind: profile.as_ref().map(|x| x.voluntary_rebind_max_delay_blocks).unwrap_or(35000),
        nr_dual,
        nr_delay: nr.u64_at("delay_blocks").unwrap_or(0),
        rec_policy,
        rseal,
        burned: false,
        ward,
        cap,
        majority,
        intended: p.path("claims.intended_owner_policy").cloned().unwrap_or(Value::Null),
        emancipated: None,
        pre_lineages: Vec::new(),
        childhood: Vec::new(),
        active: 0,
        vol: None,
        activated: None,
        superseded: Vec::new(),
        pend_rec: None,
        pend_13: None,
        stalled: None,
        unknown_rec_matured: false,
        recovery_outcome: None,
        rebind_outcome: None,
        steps: 0,
    };
    auto.run()?;
    auto.finish(opts.assert_binding_id.as_deref())?;

    // ---- presentation card ---------------------------------------------------------------------
    let active = &auto.binds[auto.active];
    if let Some(card) = bundle.opt("card") {
        if !card.is_obj() || card.str_at("kind") != Some(class.as_str()) || card.str_at("name") != Some(active.name.as_str()) {
            return Err(UNV);
        }
    }

    // ---- ward admission state (SL-ORIG-010 / SL-ORIG-011) -------------------------------------
    let state4 = auto.state4();
    if !state4 {
        // (b) confirmed capacity/1 before the authenticated handover completes
        if auto.cap.is_some() {
            return Err("GUARDIAN_TRANSFER_PENDING");
        }
        if let Some(t) = majority {
            const TB: Code = "GUARDIAN_TIME_BOUNDARY";
            let (lo, hi, mtp) = match opts.at_time {
                Some(x) => (x, x, Some(x)),
                None => {
                    let iv = chain.opt("credible_utc_interval").and_then(|v| v.as_arr()).ok_or(TB)?;
                    match (iv.first().and_then(|x| x.as_u64()), iv.get(1).and_then(|x| x.as_u64())) {
                        (Some(lo), Some(hi)) if iv.len() == 2 && lo <= hi => {
                            (lo, hi, chain.opt("tip_median_time_past").and_then(|v| v.as_u64()))
                        }
                        _ => return Err(TB),
                    }
                }
            };
            // (a) calendar majority: guardian authority ceases unconditionally
            if lo >= t {
                return Err("GUARDIAN_TRANSFER_PENDING");
            }
            if hi >= t || !mtp.map(|m| m < t).unwrap_or(false) {
                return Err(TB);
            }
        }
    }

    let mut view = mk_view(active, if state4 { "autonomous" } else { "ward" }, auto.effective_policy());
    if let Some(r) = &roster {
        view.revision = r.revision;
        view.revision_size = r.size;
        view.quorums = r.quorums.clone();
    }
    view.slots = slots
        .iter()
        .map(|s| {
            let mut v = s.view();
            if state4 {
                // completed emancipation permanently closes every guardianship slot
                v.state = "closed".to_string();
            }
            v
        })
        .collect();
    view.recovery_burned = auto.burned;
    view.recovery_outcome = auto.recovery_outcome.map(|s| s.to_string());
    view.rebind_outcome = auto.rebind_outcome.map(|s| s.to_string());
    view.superseded_binding_ids = auto.superseded.iter().map(|i| auto.binds[*i].idhex.clone()).collect();
    view.emancipated_height = auto.emancipated;
    view.recovery_seal = auto.rseal.clone();
    Ok(view)
}
