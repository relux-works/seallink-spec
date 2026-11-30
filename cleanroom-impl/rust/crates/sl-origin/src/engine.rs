//! The `verify_origin_and_status` engine: certificate, declared seals, majority disclosure,
//! initial binding, status spine; then roster / slots ([`crate::roster`]), the binding
//! automaton ([`crate::automaton`]) and the admission state ([`crate::admission`]).

use crate::types::{BindingMode, OriginConfig, OriginOptions};
use crate::util::{self, observe_spend, seal_creation, Creation, SpendObs};
use sl_chain::{refuse, verify_issuer_role_at_height, ChainView, FencedJournal, IssuerRoleOptions, Outpoint, RResult, Refusal, Tx};
use sl_core::{codes, Value};
use sl_ledger::ScriptPolicy;

/// `0x09 CREDENTIAL_OR_ORIGIN_ANCHOR`.
pub(crate) const A_ORIGIN: u8 = 0x09;
/// `0x0c NAME_BINDING`.
pub(crate) const A_BINDING: u8 = 0x0c;
/// `0x0d GUARDIAN_APPOINTMENT`.
pub(crate) const A_APPOINT: u8 = 0x0d;
/// `0x0e GUARDIAN_ACTIVATION`.
pub(crate) const A_ACTIVATE: u8 = 0x0e;
/// `0x0f GUARDIAN_ROSTER_TRANSITION`.
pub(crate) const A_ROSTER: u8 = 0x0f;
/// `0x10 RECOVERY_CANCEL`.
pub(crate) const A_CANCEL: u8 = 0x10;
/// `0x12 GUARDIAN_INITIAL_ACTIVATION`.
pub(crate) const A_INITIAL: u8 = 0x12;
/// `0x13 VOLUNTARY_REBIND`.
pub(crate) const A_REBIND: u8 = 0x13;

/// Slot / roster / status walk bound: 256 transitions (`<= 257` seals).
pub(crate) const WALK_BOUND: usize = 256;

/// One parsed `seallink-name-binding/1` (initial binding or presented candidate).
#[derive(Clone, Debug)]
pub(crate) struct Bind {
    pub v: Value,
    pub id: String,
    pub id32: [u8; 32],
    pub seq: u64,
    pub mode: Option<BindingMode>,
    pub name: String,
    pub registration: Option<Outpoint>,
    pub owner_policy: Option<ScriptPolicy>,
    /// Passed the wire pipeline (closed schema).
    pub wire_ok: bool,
}

impl Bind {
    pub(crate) fn parse(cfg: &OriginConfig, v: &Value) -> Bind {
        let id32 = sl_core::object_id(v);
        Bind {
            id: util::hex(&id32),
            id32,
            seq: v.u64_of("seq").unwrap_or(0),
            mode: v.str_of("binding_mode").and_then(BindingMode::parse),
            name: v.str_of("name").unwrap_or("").to_string(),
            registration: util::outpoint_of(v, "registration"),
            owner_policy: util::policy_of(v, "owner_policy"),
            wire_ok: util::wire(cfg, v, "seallink-name-binding/1").is_ok(),
            v: v.clone(),
        }
    }
    pub(crate) fn policy(&self) -> &ScriptPolicy {
        self.owner_policy.as_ref().expect("validated binding has an owner policy")
    }
    pub(crate) fn reg(&self) -> &Outpoint {
        self.registration.as_ref().expect("validated binding has a registration")
    }
}

/// The status spine outcome at the evaluation height.
#[derive(Clone, Debug, Default)]
pub(crate) struct Spine {
    /// Confirmed `capacity/1` transition: `(h_cap, subject_new_owner_policy)`.
    pub capacity: Option<(u64, ScriptPolicy)>,
}

/// Verification context shared by every stage.
pub(crate) struct Ctx<'a> {
    pub view: &'a ChainView,
    pub cfg: &'a OriginConfig,
    pub bundle: &'a Value,
    pub opts: &'a OriginOptions,
    pub journal: Option<&'a mut FencedJournal>,
    pub eval_h: u64,
    pub live: bool,
    pub origin: &'a Value,
    pub p: &'a Value,
    pub origin_id: String,
    pub h_origin: u64,
    pub class: String,
    pub gp: Option<&'a Value>,
    pub nr: &'a Value,
    pub dual: bool,
    /// Opened `majority_unix` (only when `claims.majority_commitment` is present).
    pub majority: Option<u64>,
}

impl<'a> Ctx<'a> {
    /// `max(required_depth, operator_min_depth)`.
    pub(crate) fn depth(&self) -> u64 {
        self.cfg.effective_depth()
    }

    /// Confirmation depth check (`CHAIN_DEPTH_INSUFFICIENT`).
    pub(crate) fn check_depth(&self, tx: &Tx, what: &str) -> RResult<()> {
        let d = self.view.depth(tx);
        if d < self.depth() {
            return refuse(codes::CHAIN_DEPTH_INSUFFICIENT, format!("{what}: depth {d} < {}", self.depth()));
        }
        Ok(())
    }

    /// `issuer.role_policy` (`link.cred`) of a signed record at its anchor height, bounded by
    /// `0x0b` (`verify_issuer_role_at_height`).
    pub(crate) fn issuer_role(&mut self, record: &Value, h: u64) -> RResult<()> {
        let issuer = sl_core::payload_of(record).get("issuer").cloned().unwrap_or(Value::Null);
        verify_issuer_role_at_height(self.view, &self.cfg.chain, &issuer, record, "cred", h, self.journal.as_deref_mut(), &IssuerRoleOptions::new()).map(|_| ())
    }

    /// `origin.issuer` / `origin.capacity_authority` (records other than status-spine ones).
    pub(crate) fn is_governance_issuer(&self, issuer: &Value) -> bool {
        self.p.get("issuer").is_some_and(|i| util::same_name_pin(i, issuer)) || self.p.get("capacity_authority").is_some_and(|c| util::same_name_pin(c, issuer))
    }

    /// The `SLNK` frame of a transaction (`None` if absent or malformed).
    pub(crate) fn frame(&self, tx: &Tx) -> Option<sl_ledger::SlnkFrame> {
        sl_chain::slnk_frame(tx).ok().flatten().map(|f| f.frame)
    }
}

/// `(action, commitment)` of a standard frame.
pub(crate) fn frame_parts(f: &sl_ledger::SlnkFrame) -> Option<(u8, [u8; 32])> {
    match f {
        sl_ledger::SlnkFrame::Standard { action, commitment, .. } => Some((*action, *commitment)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Certificate
// ---------------------------------------------------------------------------

/// Origin certificate (SPEC-04 §2.1): bundle shape, trusted issuer pins, wire pipeline,
/// network, `NamePin` trust, `0x09` anchor, `link.cred` at `h_origin`.
pub(crate) fn verify_cert<'a>(view: &'a ChainView, cfg: &'a OriginConfig, bundle: &'a Value, opts: &'a OriginOptions, journal: Option<&'a mut FencedJournal>) -> RResult<Ctx<'a>> {
    if !bundle.is_object() {
        return refuse(codes::ORIGIN_UNVERIFIED, "origin_bundle is not an object");
    }
    for (i, pin) in cfg.trusted_origin_issuer_pins.iter().enumerate() {
        sl_chain::validate_name_pin(pin).map_err(|d| Refusal::new(codes::ORIGIN_UNVERIFIED, format!("trusted_origin_issuer_pins[{i}]: {d}")))?;
    }
    let origin = match bundle.get("origin") {
        Some(o) if o.is_object() => o,
        _ => return refuse(codes::ORIGIN_UNVERIFIED, "origin_bundle.origin missing"),
    };
    util::wire(cfg, origin, "seallink-origin/1")?;
    let p = sl_core::payload_of(origin);
    util::check_network(cfg, p, "seallink-origin/1")?;
    let issuer = p.get("issuer").cloned().unwrap_or(Value::Null);
    if !cfg.trusted_origin_issuer_pins.iter().any(|pin| util::same_name_pin(pin, &issuer)) {
        return refuse(codes::ORIGIN_UNVERIFIED, "origin issuer NamePin is not in trusted_origin_issuer_pins");
    }
    let tip = view.tip_height.ok_or_else(|| Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, "tip height unknown"))?;
    let eval_h = opts.at_height.unwrap_or(tip);
    let live = opts.at_height.is_none();
    let origin_id = util::id_hex(origin);
    let ca = sl_core::content_addr(origin);
    let anchor_txid = bundle.str_of("origin_anchor_txid").unwrap_or("");
    let anchor = sl_chain::confirmed_anchor(view, anchor_txid, codes::ORIGIN_UNVERIFIED).map_err(|r| util::recode(r, codes::ORIGIN_UNVERIFIED))?;
    if anchor.action() != A_ORIGIN || anchor.commitment() != Some(ca) {
        return refuse(codes::ORIGIN_UNVERIFIED, "origin 0x09 anchor does not commit content_addr(origin)");
    }
    let h_origin = anchor.height;
    if h_origin > eval_h {
        return refuse(codes::ORIGIN_UNVERIFIED, format!("origin anchored at {h_origin} > evaluation height {eval_h}"));
    }
    let mut ctx = Ctx {
        view,
        cfg,
        bundle,
        opts,
        journal,
        eval_h,
        live,
        origin,
        p,
        origin_id,
        h_origin,
        class: p.str_of("origin_class").unwrap_or("").to_string(),
        gp: p.get("guardian_policy"),
        nr: p.get("name_recovery").unwrap_or(&Value::Null),
        dual: p.get("name_recovery").and_then(|n| n.str_of("mode")) == Some("dual_party_delayed"),
        majority: None,
    };
    ctx.check_depth(anchor.tx, "origin 0x09 anchor")?;
    // SPEC-GAP ORIG-G1: issuer resolution failures (name missing / re-registered / history) are
    // ORIGIN_UNVERIFIED; WIRE_SIGNATURE and CRED_ISSUER_CLOSED keep their codes.
    ctx.issuer_role(origin, h_origin).map_err(|r| util::map_except(r, &[codes::WIRE_SIGNATURE, codes::CRED_ISSUER_CLOSED], codes::ORIGIN_UNVERIFIED))?;
    Ok(ctx)
}

// ---------------------------------------------------------------------------
// Declared seals and majority disclosure
// ---------------------------------------------------------------------------

/// Creation of every declared seal confirmed at `<= eval_h` with its compiled script
/// (`binding_seal` -> `ORIGIN_BINDING_INVALID`; `status_seal`, `roster_seal`, `recovery_seal`
/// -> `ORIGIN_STATUS_INCOMPLETE`; script mismatch -> `CHAIN_SCRIPT_UNSUPPORTED`).
pub(crate) fn verify_seals(ctx: &Ctx<'_>) -> RResult<()> {
    let mut seals: Vec<(&str, &Value, &'static str)> = vec![];
    if let Some(s) = ctx.p.get("binding_seal") {
        seals.push(("binding_seal", s, codes::ORIGIN_BINDING_INVALID));
    }
    if let Some(s) = ctx.p.get("status_seal") {
        seals.push(("status_seal", s, codes::ORIGIN_STATUS_INCOMPLETE));
    }
    if let Some(s) = ctx.gp.and_then(|g| g.get("roster_seal")) {
        seals.push(("roster_seal", s, codes::ORIGIN_STATUS_INCOMPLETE));
    }
    if let Some(s) = ctx.nr.get("recovery_seal") {
        seals.push(("recovery_seal", s, codes::ORIGIN_STATUS_INCOMPLETE));
    }
    // Declared slot vacant UTXOs: `both_of_2(disposer_pk, arbiter_pk)` (SPEC-04 §2.1 item 4,
    // §3.1 item 1). SPEC-GAP ORIG-G25: an unconfirmed / unknown vacant_utxo leaves that slot
    // without authority (its walk never activates) instead of refusing the whole origin; a
    // confirmed vacant_utxo with another script refuses CHAIN_SCRIPT_UNSUPPORTED.
    if let Some(gp) = ctx.gp {
        let vacant = sl_core::obj! {
            "kind" => "branch",
            "template" => "both_of_2",
            "keys" => sl_core::obj! { "a" => gp.get("disposer_pk").cloned().unwrap_or(Value::Null), "b" => gp.get("arbiter_pk").cloned().unwrap_or(Value::Null) }
        };
        let swapped = sl_core::obj! {
            "kind" => "branch",
            "template" => "both_of_2",
            "keys" => sl_core::obj! { "a" => gp.get("arbiter_pk").cloned().unwrap_or(Value::Null), "b" => gp.get("disposer_pk").cloned().unwrap_or(Value::Null) }
        };
        if let Ok(pol) = ScriptPolicy::from_json(&vacant).or_else(|_| ScriptPolicy::from_json(&swapped)) {
            for s in gp.arr_of("slots") {
                let Some(op) = util::outpoint_of(s, "vacant_utxo") else { continue };
                if let Creation::ScriptMismatch(d) = seal_creation(ctx.view, &op, &pol, ctx.eval_h) {
                    return refuse(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("slot {} vacant_utxo: {d}", s.u64_of("slot").unwrap_or(0)));
                }
            }
        }
    }
    for (what, s, missing) in seals {
        let (Some(op), Some(pol)) = (Outpoint::from_value(s), util::policy_of(s, "script_policy")) else {
            return refuse(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("{what} malformed"));
        };
        match seal_creation(ctx.view, &op, &pol, ctx.eval_h) {
            Creation::Ok { .. } => {}
            Creation::Missing(d) => return refuse(missing, format!("{what}: {d}")),
            Creation::ScriptMismatch(d) => return refuse(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("{what}: {d}")),
        }
    }
    Ok(())
}

/// `claims.majority_commitment` opening (`ORIGIN_STATUS_INCOMPLETE` if withheld,
/// `ORIGIN_UNVERIFIED` on mismatch). A presented opening without a commitment is ignored.
pub(crate) fn verify_majority(ctx: &mut Ctx<'_>) -> RResult<()> {
    let Some(commit) = ctx.p.get("claims").and_then(|c| c.str_of("majority_commitment")) else {
        return Ok(());
    };
    let (Some(t), Some(salt)) = (ctx.bundle.u64_of("opened_majority_unix"), ctx.bundle.str_of("majority_salt_hex")) else {
        return refuse(codes::ORIGIN_STATUS_INCOMPLETE, "majority_commitment present but opening withheld");
    };
    let Some(salt) = util::hex32(salt) else {
        return refuse(codes::ORIGIN_UNVERIFIED, "majority_salt_hex is not 32-byte hex");
    };
    let opened = sl_core::obj! { "majority_unix" => t };
    if util::hex(&sl_core::clause_commit(&salt, &opened)) != commit {
        return refuse(codes::ORIGIN_UNVERIFIED, "majority opening does not match claims.majority_commitment");
    }
    ctx.majority = Some(t);
    Ok(())
}

// ---------------------------------------------------------------------------
// Initial binding
// ---------------------------------------------------------------------------

/// The initial `0x0c` binding (SPEC-04 §2.2) and its target registration.
pub(crate) fn verify_initial_binding(ctx: &Ctx<'_>) -> RResult<(Bind, u64)> {
    let bad = |d: String| Refusal::new(codes::ORIGIN_BINDING_INVALID, d);
    let v = match ctx.bundle.get("name_binding") {
        Some(v) if v.is_object() => v,
        _ => return Err(bad("origin_bundle.name_binding missing".into())),
    };
    util::wire(ctx.cfg, v, "seallink-name-binding/1")?;
    util::check_network(ctx.cfg, v, "seallink-name-binding/1")?;
    let b = Bind::parse(ctx.cfg, v);
    if b.mode != Some(BindingMode::Initial) || b.seq != 1 {
        return Err(bad("name_binding is not the initial (seq = 1) binding".into()));
    }
    if v.str_of("origin_id") != Some(ctx.origin_id.as_str()) {
        return Err(bad("name_binding.origin_id != id(origin)".into()));
    }
    let claims = ctx.p.get("claims").unwrap_or(&Value::Null);
    let intended = util::policy_of(claims, "intended_owner_policy");
    if claims.str_of("intended_name") != Some(b.name.as_str()) || !matches!((&intended, &b.owner_policy), (Some(x), Some(y)) if util::same_policy(x, y)) {
        return Err(bad("name_binding name / owner_policy != claims.intended_name / intended_owner_policy".into()));
    }
    // The 0x0c anchor spending binding_seal.
    let txid = ctx.bundle.str_of("name_binding_txid").unwrap_or("");
    let tx = ctx.view.confirmed_tx(txid).ok_or_else(|| bad(format!("0x0c anchor {txid} not confirmed")))?;
    let frame = ctx.frame(tx).and_then(|f| frame_parts(&f));
    if frame != Some((A_BINDING, b.id32)) {
        return Err(bad("name_binding_txid does not carry 0x0c committing id(name_binding)".into()));
    }
    let seal = util::outpoint_of(ctx.p, "binding_seal").ok_or_else(|| bad("binding_seal malformed".into()))?;
    let h_bind = tx.confirmed_height.unwrap_or(0);
    let spends_seal = match observe_spend(ctx.view, &seal, u64::MAX, false) {
        SpendObs::Confirmed { tx: t, .. } => t.txid == tx.txid,
        _ => false,
    } || tx.input_spending(&seal).is_some();
    if !spends_seal {
        return Err(bad("0x0c anchor does not spend origin.binding_seal".into()));
    }
    if h_bind <= ctx.h_origin {
        return Err(bad(format!("initial binding confirmed at {h_bind} <= h_origin {}", ctx.h_origin)));
    }
    if h_bind > ctx.eval_h {
        return Err(bad(format!("initial binding confirmed at {h_bind} > evaluation height {}", ctx.eval_h)));
    }
    ctx.check_depth(tx, "initial 0x0c binding")?;
    check_profile_w(ctx, tx, &seal, "binding_seal")?;
    // Target registration.
    let reg = b.reg().clone();
    let lineage = ctx.view.lineage_by_registration(&b.name, &reg).ok_or_else(|| bad(format!("{} registration {reg} not found", b.name)))?;
    let u0 = lineage.updates.as_ref().and_then(|u| u.first()).ok_or_else(|| bad(format!("{}: no confirmed NAME_FIRSTUPDATE", b.name)))?;
    check_firstupdate(ctx, &b, u0, h_bind).map_err(bad)?;
    let h_fu = u0.confirmed_height.unwrap_or(0);
    if h_fu <= ctx.h_origin {
        return Err(bad(format!("{}: NAME_FIRSTUPDATE at {h_fu} <= h_origin {}", b.name, ctx.h_origin)));
    }
    // SPEC-GAP ORIG-G7: a registration already bound to another origin (registered_bindings)
    // refuses ORIGIN_BINDING_INVALID (SL-ORIG-003 item 4), not ORIGIN_UNVERIFIED (§2.1 item 3).
    if let Some(o) = ctx.view.registered_binding(&reg) {
        if o != ctx.origin_id {
            return Err(bad(format!("registration {reg} already bound to origin {o}")));
        }
    }
    Ok((b, h_bind))
}

/// `updates[0]` of a bound registration: `NAME_FIRSTUPDATE` at the registration outpoint,
/// confirmed at `<= h_limit`, trailing script == `compile(binding.owner_policy)`, value commits
/// `link.origin == origin_id` (SL-ORIG-003 item 3).
pub(crate) fn check_firstupdate(ctx: &Ctx<'_>, b: &Bind, u0: &sl_chain::NameUpdate, h_limit: u64) -> Result<(), String> {
    if u0.op.as_deref() != Some("NAME_FIRSTUPDATE") || u0.outpoint().as_ref() != b.registration.as_ref() {
        return Err(format!("{}: updates[0] is not the NAME_FIRSTUPDATE of the registration", b.name));
    }
    let h = u0.confirmed_height.ok_or_else(|| format!("{}: NAME_FIRSTUPDATE unconfirmed", b.name))?;
    if h > h_limit {
        return Err(format!("{}: NAME_FIRSTUPDATE at {h} > {h_limit}", b.name));
    }
    let spk = u0.output_script.bytes().ok_or_else(|| format!("{}: NAME_FIRSTUPDATE script unreadable", b.name))?;
    let ns = sl_ledger::parse_name_output(spk).map_err(|e| format!("{}: NAME_FIRSTUPDATE script: {e}", b.name))?;
    if ns.name != b.name.as_bytes() || b.policy().check_matches_script_pubkey(&ns.trailing_script_pubkey).is_err() {
        return Err(format!("{}: NAME_FIRSTUPDATE trailing script != compile(owner_policy)", b.name));
    }
    let value = sl_chain::NameValue::parse(&ns.value).map_err(|r| format!("{}: NAME_FIRSTUPDATE value: {r}", b.name))?;
    if value.origin.as_deref() != Some(ctx.origin_id.as_str()) {
        return Err(format!("{}: NAME_FIRSTUPDATE does not commit link.origin == origin_id", b.name));
    }
    Ok(())
}

/// Witness Profile `W` of the input of `tx` spending `seal` (when the adapter reports it).
pub(crate) fn profile_w_ok(ctx: &Ctx<'_>, tx: &Tx, seal: &Outpoint) -> bool {
    let Some((_, input)) = tx.input_spending(seal) else { return true };
    let Some(witness) = input.witness.as_deref() else { return false };
    let script_sig = match &input.script_sig {
        sl_chain::HexField::Bytes(b) => b.as_slice(),
        sl_chain::HexField::Missing => &[],
        _ => return false,
    };
    let prev_spk = ctx.view.tx(&seal.txid).and_then(|t| util::output_script(t, seal.vout));
    sl_ledger::witness::check_profile_w_input(&sl_ledger::witness::WitnessInput { script_sig, witness, prevout_script_pubkey: prev_spk }).is_ok()
}

/// Profile `W` on a `binding_seal` spend (`CHAIN_TX_CONSTRUCTION`, SPEC-04 §6 item 2).
fn check_profile_w(ctx: &Ctx<'_>, tx: &Tx, seal: &Outpoint, what: &str) -> RResult<()> {
    if !profile_w_ok(ctx, tx, seal) {
        return refuse(codes::CHAIN_TX_CONSTRUCTION, format!("{what} spend violates Witness Profile W"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Status spine
// ---------------------------------------------------------------------------

/// Walk the status spine from `origin.status_seal` (SPEC-04 §2.1 item 6): `capacity/1`
/// continues, `end/1` terminates (`SUBJECT_ENDED`), anything else is `incomplete`.
pub(crate) fn walk_status(ctx: &mut Ctx<'_>) -> RResult<Spine> {
    let incomplete = |d: String| Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, d);
    let mut cur = util::outpoint_of(ctx.p, "status_seal").ok_or_else(|| incomplete("status_seal malformed".into()))?;
    let mut spine = Spine::default();
    let cap_rec = ctx.bundle.get("capacity_record").filter(|v| v.is_object()).cloned();
    let end_rec = ctx.bundle.get("end_record").filter(|v| v.is_object()).cloned();
    for _ in 0..=WALK_BOUND {
        match observe_spend(ctx.view, &cur, ctx.eval_h, ctx.live) {
            SpendObs::Unspent => return Ok(spine),
            SpendObs::Pending { detail } => return Err(incomplete(format!("status_seal: {detail}"))),
            SpendObs::Confirmed { tx, height, .. } => {
                ctx.check_depth(tx, "status_seal spend")?;
                let Some((A_ORIGIN, com)) = ctx.frame(tx).and_then(|f| frame_parts(&f)) else {
                    return Err(incomplete("status_seal spent without a 0x09 frame".into()));
                };
                if let Some(e) = end_rec.as_ref().filter(|e| sl_core::content_addr(e) == com) {
                    verify_status_record(ctx, e, "seallink-end/1", &cur, height)?;
                    if let Some(j) = ctx.journal.as_deref_mut() {
                        let subject = sl_journal::ClosureSubject::Id { kind: Some(sl_journal::IdKind::Origin), id: ctx.origin_id.clone() };
                        j.record_closure(subject, codes::SUBJECT_ENDED, ctx.view.now.unwrap_or(0), ctx.view.tip_height, Some(&tx.txid))?;
                    }
                    return refuse(codes::SUBJECT_ENDED, format!("seallink-end/1 confirmed at {height}"));
                }
                match cap_rec.as_ref().filter(|c| sl_core::content_addr(c) == com) {
                    Some(c) if spine.capacity.is_none() => {
                        verify_status_record(ctx, c, "seallink-capacity/1", &cur, height)?;
                        let cp = sl_core::payload_of(c);
                        let next_vout = cp.u64_of("next_status_vout").unwrap_or(u64::MAX);
                        let next_pol = util::policy_of(cp, "next_status_policy").ok_or_else(|| incomplete("capacity next_status_policy invalid".into()))?;
                        if !util::output_matches(tx, next_vout, &next_pol) {
                            return Err(incomplete("capacity/1 next_status_vout output != compile(next_status_policy)".into()));
                        }
                        let k = util::policy_of(cp, "subject_new_owner_policy").ok_or_else(|| incomplete("capacity subject_new_owner_policy invalid".into()))?;
                        spine.capacity = Some((height, k));
                        cur = Outpoint::new(tx.txid.clone(), next_vout);
                    }
                    _ => return Err(incomplete("status_seal 0x09 spend matches neither capacity/1 nor end/1".into())),
                }
            }
        }
    }
    Err(incomplete("status spine walk bound exhausted".into()))
}

/// A `capacity/1` / `end/1` record against the spent status seal (SPEC-04 §2.1 item 6).
fn verify_status_record(ctx: &mut Ctx<'_>, rec: &Value, ty: &str, spent: &Outpoint, h: u64) -> RResult<()> {
    let incomplete = |d: String| Refusal::new(codes::ORIGIN_STATUS_INCOMPLETE, format!("{ty}: {d}"));
    util::wire(ctx.cfg, rec, ty).map_err(|r| util::map_except(r, &[], codes::ORIGIN_STATUS_INCOMPLETE))?;
    let rp = sl_core::payload_of(rec);
    util::check_network(ctx.cfg, rp, ty)?;
    if rp.str_of("origin_id") != Some(ctx.origin_id.as_str()) {
        return Err(incomplete("origin_id != id(origin)".into()));
    }
    let issuer = rp.get("issuer").unwrap_or(&Value::Null);
    let authority = match ty {
        "seallink-end/1" => ctx.p.get("end_authority").or_else(|| ctx.p.get("capacity_authority")).or_else(|| ctx.p.get("issuer")),
        _ => ctx.p.get("capacity_authority").or_else(|| ctx.p.get("issuer")),
    };
    if !authority.is_some_and(|a| util::same_name_pin(a, issuer)) {
        return Err(incomplete("issuer != designated authority NamePin".into()));
    }
    if util::outpoint_of(rp, "status_prev_outpoint").as_ref() != Some(spent) {
        return Err(incomplete("status_prev_outpoint != spent status_seal".into()));
    }
    // SPEC-GAP ORIG-G2: every issuer-role failure of a status record is ORIGIN_STATUS_INCOMPLETE
    // except CRED_ISSUER_CLOSED (vectors: stranger-signed capacity / end).
    ctx.issuer_role(rec, h).map_err(|r| util::map_except(r, &[codes::CRED_ISSUER_CLOSED], codes::ORIGIN_STATUS_INCOMPLETE))
}
