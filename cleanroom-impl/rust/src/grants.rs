//! Universal grants and the deterministic 12-step invocation admission pipeline with the atomic
//! Phase-1 reservation (SPEC-06 §1–§4, SL-GRNT-001..012; SPEC-02 §4–§6; SPEC-05 §2; SPEC-07 §1;
//! PROFILE-mail-v1 §4; PROFILE-agent-v1 §4–§6).
//!
//! The step functions are public so the bearer-session and federation verifiers can re-run the
//! backing-grant part of the pipeline.

use crate::chain::{self, Chain, SealState, SingleUse};
use crate::constraints::{self, parse_u64_str};
use crate::contracts::{self, AssentOpts};
use crate::guardian::{self, Eval};
use crate::hash::{clause_commit, content_addr, hex, object_id, sha256, signing_digest, typed_digest, unhex};
use crate::issuer;
use crate::journal::{subj_id, Journal};
use crate::json::{jcs, Map, Value};
use crate::merkle;
use crate::names::{self, ResolveOpts, Resolved, Update};
use crate::origin::OriginView;
use crate::script::{self, Frame};
use crate::sets::{self, Present, SetReq};
use crate::verifier::{Code, VCfg, RECENCY_K};
use crate::wire::{self, verify_sigset, SigCtx, WireCfg};

pub struct InvReq<'a> {
    pub invocation: &'a Value,
    pub bundle: &'a Value,
    pub exec: &'a Value,
    pub actual_message_meta: Option<&'a Value>,
    pub raw_message: Option<Vec<u8>>,
    pub use_txid: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Admission {
    /// Phase-1 `reservation` entry appended (`admit_and_reserve`).
    Reserved { invocation_id: String, grant_id: String },
    /// Identical `invocation_id` with a stored terminal receipt: zero writes, cached receipt.
    Cached(Value),
    /// Unsettled reservation (or `uncertain` settlement) exists for this `invocation_id`.
    Uncertain,
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Obj(m)
}

fn sha_hex(v: &Value) -> String {
    hex(&sha256(&jcs(v)))
}

pub fn grant_id(g: &Value) -> String {
    hex(&object_id(g))
}

/// Action profile: the registry entry, else an explicit local extension profile.
pub fn action_profile<'a>(cfg: &'a VCfg<'_>, exec: &'a Value, action: &str) -> Option<&'a Value> {
    cfg.reg
        .actions
        .get(action)
        .map(|p| &p.raw)
        .or_else(|| exec.get("action_profiles").and_then(|m| m.get(action)))
}

fn pflag(p: Option<&Value>, k: &str) -> bool {
    p.and_then(|p| p.bool_at(k)).unwrap_or(false)
}

pub fn block_height(c: &Value, hash: &str) -> Option<u64> {
    match c.get("blocks").and_then(|b| b.get(hash)) {
        Some(Value::Int(h)) => Some(*h),
        Some(o @ Value::Obj(_)) => o.u64_at("height"),
        _ => None,
    }
}

fn wire_typed(cfg: &VCfg, v: &Value, ty: &'static str) -> Result<(), Code> {
    let wc = WireCfg {
        expected_type: Some(ty),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, v).map(|_| ())
}

fn chain_pin(cfg: &VCfg, payload: &Value) -> Result<(), Code> {
    if payload.str_at("network") != Some(cfg.pinned_network.as_str()) || payload.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return Err("CHAIN_MISMATCH");
    }
    Ok(())
}

// ---- grant path ---------------------------------------------------------------------------

pub struct GrantPath<'a> {
    pub root: &'a Value,
    pub child: Option<&'a Value>,
    pub root_id: String,
    pub child_id: Option<String>,
    pub root_entry: &'a Value,
    pub child_entry: Option<&'a Value>,
}

impl<'a> GrantPath<'a> {
    pub fn rp(&self) -> &'a Value {
        self.root.get("payload").unwrap_or(&Value::Null)
    }
    pub fn leaf(&self) -> &'a Value {
        self.child.unwrap_or(self.root)
    }
    pub fn lp(&self) -> &'a Value {
        self.leaf().get("payload").unwrap_or(&Value::Null)
    }
    pub fn leaf_id(&self) -> &str {
        self.child_id.as_deref().unwrap_or(&self.root_id)
    }
    pub fn ordinal(&self) -> Option<u64> {
        self.child.and_then(|c| c.path_u64("payload.parent.ordinal"))
    }
}

/// Step 3a (grants): locate every `proof_path` grant in the presented bundle and wire-check it.
pub fn load_path<'a>(cfg: &VCfg, grants: &'a [Value], proof_path: &'a [Value]) -> Result<GrantPath<'a>, Code> {
    for g in grants {
        wire_typed(cfg, g, "seallink-grant/1")?;
        chain_pin(cfg, g.get("payload").unwrap_or(&Value::Null))?;
    }
    let find = |e: &Value| -> Result<&'a Value, Code> {
        let gid = e.str_at("grant_id").ok_or("WIRE_MEMBER")?;
        grants.iter().find(|g| grant_id(g) == gid).ok_or("WIRE_MEMBER")
    };
    let root_entry = proof_path.first().ok_or("WIRE_MEMBER")?;
    let root = find(root_entry)?;
    let (child, child_entry) = match proof_path.get(1) {
        Some(e) => (Some(find(e)?), Some(e)),
        None => (None, None),
    };
    Ok(GrantPath {
        root,
        child,
        root_id: grant_id(root),
        child_id: child.map(grant_id),
        root_entry,
        child_entry,
    })
}

// ---- step 3b / 3c --------------------------------------------------------------------------

/// Step 3b: `invocation.signatures.policy` equals the `key` / `group` recipient, with the
/// authenticator-asserted presence flags the recipient demands.
pub fn keyed_recipient_auth(cfg: &VCfg, envelope: &Value, rec: &Value) -> Result<(), Code> {
    const E: Code = "WIRE_SIGNATURE";
    let ss = envelope.get("signatures").ok_or(E)?;
    let expected = match rec.str_at("mode") {
        Some("key") => sets::key_spec_policy(rec),
        Some("group") => rec.get("threshold").cloned().ok_or(E)?,
        _ => return Err(E),
    };
    if ss.get("policy").map(|p| jcs(p) != jcs(&expected)).unwrap_or(true) {
        return Err(E);
    }
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: rec.str_at("presence") == Some("uv"),
    };
    let payload = envelope.get("payload").ok_or(E)?;
    if !verify_sigset(ss, &signing_digest(payload), &sctx) {
        return Err(E);
    }
    Ok(())
}

/// Step 3c: local journal replay / crash-recovery lookup.
pub fn replay_check(j: &Journal, inv_id: &str, nonce: &str) -> Result<Option<Admission>, Code> {
    if let Some(s) = j.settlements.get(inv_id) {
        if s.str_at("outcome") == Some("uncertain") {
            return Ok(Some(Admission::Uncertain));
        }
        let rs = s.str_at("receipt_sha256").unwrap_or("");
        return match j.receipt_store.get(rs) {
            Some(r) if hex(&content_addr(r)) == rs => Ok(Some(Admission::Cached(r.clone()))),
            _ => Err("INVOKE_REPLAY"),
        };
    }
    if j.reservations.contains_key(inv_id) {
        return Ok(Some(Admission::Uncertain));
    }
    if let Some(n) = j.nonces.get(&("invocation".to_string(), nonce.to_string())) {
        if n.str_at("invocation_id") != Some(inv_id) {
            return Err("INVOKE_REPLAY");
        }
    }
    Ok(None)
}

// ---- step 6 --------------------------------------------------------------------------------

/// Step 6: durable closure check, 6a -> 6b -> 6c -> 6d.
pub fn step6_closures(c: &Value, j: &Journal, path: &GrantPath, inv_id: Option<&str>, contract: Option<&Value>) -> Result<(), Code> {
    let mut ids = vec![path.root_id.as_str()];
    if let Some(cid) = path.child_id.as_deref() {
        ids.push(cid);
    }
    for gid in &ids {
        if let Some(cl) = j.id_closure("grant", gid) {
            return Err(if cl.cause == "SINGLE_USE_CONSUMED" { "INVOKE_REPLAY" } else { "GRANT_CLOSED" });
        }
        if let Some(owner) = j.single_use.get(*gid) {
            if Some(owner.as_str()) != inv_id {
                return Err("INVOKE_REPLAY");
            }
        }
    }
    if let Some(ord) = path.ordinal() {
        if j.row_closure(&path.root_id, ord).is_some() {
            return Err("GRANT_ROW_STOPPED");
        }
    }
    let rp = path.rp();
    if let Some(iss) = rp.get("issuer") {
        if let Some(rpol) = iss.get("role_policy") {
            let ph = sha_hex(rpol);
            let reg_key = format!(
                "{}:{}",
                iss.path_str("registration.txid").unwrap_or(""),
                iss.path_u64("registration.vout").unwrap_or(0)
            );
            let rb = rp.str_at("recent_block").and_then(|h| block_height(c, h));
            let cls = j.role_closures(iss.str_at("name").unwrap_or(""), &reg_key, "grant");
            let policy_match = |cl: &crate::journal::Closure| match cl.subject.as_ref().and_then(|s| s.str_at("policy_sha256")) {
                Some(p) => p == ph,
                None => cl.subject.is_some() || cl.key.ends_with(&ph),
            };
            if cls.iter().any(|cl| cl.cause == "CRED_ISSUER_CLOSED" && policy_match(cl)) {
                return Err("CRED_ISSUER_CLOSED");
            }
            let epoch = |cl: &crate::journal::Closure| match (cl.subject.as_ref().and_then(|s| s.u64_at("retired_before_height")), rb) {
                (Some(r), Some(rbh)) => rbh < r,
                _ => true,
            };
            if cls.iter().any(|cl| cl.cause == "NAME_ROLE_CHANGED" && policy_match(cl) && epoch(cl)) {
                return Err("NAME_ROLE_CHANGED");
            }
        }
    }
    if let Some(cid) = rp.str_at("contract_id") {
        if j.id_closure("contract", cid).is_some() {
            return Err("SEAL_SPENT");
        }
    }
    if let Some(fid) = contract.and_then(|k| k.str_at("framework_id")) {
        if j.id_closure("contract", fid).is_some() || j.id_closure("framework", fid).is_some() {
            return Err("SEAL_SPENT");
        }
    }
    for g in [Some(path.root), path.child].into_iter().flatten() {
        if let Some(seal) = g.path("payload.revocation.seal") {
            if j.seal_closure(seal.str_at("txid").unwrap_or(""), seal.u64_at("vout").unwrap_or(0)).is_some() {
                return Err("SEAL_SPENT");
            }
        }
    }
    Ok(())
}

// ---- step 7 --------------------------------------------------------------------------------

pub struct IssuerCtx {
    pub r: Resolved,
    pub origin: Option<OriginView>,
    pub ward: bool,
}

fn role_hash(u: &Update, role: &str) -> Option<String> {
    u.value.get("link").and_then(|l| l.get(role)).and_then(names::role_policy_hash)
}

/// Live `link.<role>` verification of an autonomous signer: `0x0b` compromise status, policy
/// hash continuity `recent_block..tip` (durable closure only once the signature authenticates
/// against the historical policy), then exact policy equality.
pub fn role_live(
    cfg: &VCfg,
    j: &mut Journal,
    r: &Resolved,
    role: &str,
    role_policy: &Value,
    sig_policy: &Value,
    rb: Option<u64>,
) -> Result<(), Code> {
    let ph = sha_hex(role_policy);
    let sig_ph = sha_hex(sig_policy);
    if let Some(hc) = issuer::compromise_cutoff(cfg, r, role, role_policy) {
        j.close_role(cfg, r, role, &ph, "CRED_ISSUER_CLOSED", Some(hc), None)?;
        return Err("CRED_ISSUER_CLOSED");
    }
    let cur = role_hash(r.target(), role);
    if let Some(rb) = rb {
        let live: Vec<&Update> = r.updates.iter().take(r.idx + 1).collect();
        let base = live.iter().filter(|u| u.height <= rb).last().and_then(|u| role_hash(u, role));
        if let Some(dev) = live.iter().filter(|u| u.height > rb).find(|u| role_hash(u, role) != base) {
            // Authenticate the signature against the HISTORICAL policy before any durable
            // closure: a forged object citing an old `recent_block` is a signature failure.
            return match base.as_deref() {
                Some(b) if b == sig_ph => {
                    j.close_role(cfg, r, role, &sig_ph, "NAME_ROLE_CHANGED", None, Some(dev.height))?;
                    Err("NAME_ROLE_CHANGED")
                }
                Some(_) => Err("WIRE_SIGNATURE"),
                None => Err("NAME_ROLE_CHANGED"),
            };
        }
    }
    let cur = cur.ok_or("NAME_ROLE_CHANGED")?;
    for m in &r.mempool {
        if !m.prev_signed_all {
            continue;
        }
        if role_hash(m, role).as_deref() != Some(cur.as_str()) {
            if cur == sig_ph {
                j.close_role(cfg, r, role, &cur, "NAME_ROLE_CHANGED", None, Some(r.tip + 1))?;
            }
            return Err("NAME_ROLE_CHANGED");
        }
    }
    if j.role_closed(r, role, &cur, rb) {
        return Err("NAME_ROLE_CHANGED");
    }
    if cur != ph || ph != sig_ph {
        return Err("WIRE_SIGNATURE");
    }
    Ok(())
}

fn has_bundle_for(p: &Present, oid: &str) -> bool {
    p.origin_bundle
        .and_then(|b| b.get("origin"))
        .map(|o| hex(&object_id(o)) == oid)
        .unwrap_or(false)
        || p.origin_bundles_by_oid.and_then(|m| m.get(oid)).is_some()
}

/// Resolve a pinned actor live and run the universal origin gate. A confirmed `0x13` on the
/// lineage is only passable through that actor's own presented origin bundle (SL-ORIG-017).
pub fn resolve_actor(cfg: &VCfg, c: &Value, j: &mut Journal, pin: &Value, p: &Present) -> Result<(Resolved, Option<OriginView>), Code> {
    let name = pin.str_at("name").ok_or("NAME_NOT_FOUND")?;
    let opts = ResolveOpts {
        expected_registration: pin.get("registration"),
        expected_owner_policy: pin.get("owner_policy"),
        ..ResolveOpts::live()
    };
    let (r, pending) = match names::resolve_name(cfg, c, name, &opts) {
        Err("ORIGIN_STATUS_INCOMPLETE") => {
            let o2 = ResolveOpts {
                rebind_resolved: true,
                ..opts
            };
            let r = names::resolve_name(cfg, c, name, &o2)?;
            match sets::bound_origin_id(c, &r) {
                Some(oid) if has_bundle_for(p, &oid) => {}
                None if p.origin_bundle.is_some() => {}
                _ => return Err("ORIGIN_STATUS_INCOMPLETE"),
            }
            (r, true)
        }
        x => (x?, false),
    };
    let mut jo = Some(&mut *j);
    let origin = sets::origin_gate(cfg, c, &r, p, &mut jo, false, None)?;
    if pending && origin.is_none() {
        return Err("ORIGIN_STATUS_INCOMPLETE");
    }
    Ok((r, origin))
}

/// Step 7: root issuer identity (7a), origin detection and guardianship (7b).
pub fn step7_issuer(cfg: &VCfg, c: &Value, j: &mut Journal, path: &GrantPath, p: &Present) -> Result<IssuerCtx, Code> {
    let root = path.root;
    let rp = path.rp();
    let iss = rp.get("issuer").ok_or("GRANT_NOT_DELEGABLE")?;
    let name = iss.str_at("name").unwrap_or("");
    let (r, origin) = resolve_actor(cfg, c, j, iss, p)?;
    let rb = rp.str_at("recent_block").and_then(|h| block_height(c, h));
    let ward = origin.as_ref().map(|v| v.capacity == "ward").unwrap_or(false);
    if ward {
        if !(rp.has("guardian_context") && root.has("guardian_approvals")) {
            return Err("WARD_AUTONOMOUS_FORBIDDEN");
        }
        let mut jo = Some(&mut *j);
        guardian::verify_guardian_approvals(cfg, c, &mut jo, origin.as_ref().unwrap(), root, name, Eval::Tip, rb)?;
    } else {
        match (iss.get("role_policy"), root.path("signatures.policy")) {
            (Some(rpol), Some(sp)) => role_live(cfg, j, &r, "grant", rpol, sp, rb)?,
            _ => return Err("WIRE_SIGNATURE"),
        }
    }
    Ok(IssuerCtx { r, origin, ward })
}

// ---- step 8 --------------------------------------------------------------------------------

pub struct ContractCtx<'a> {
    pub contract: &'a Value,
    pub framework: Option<&'a Value>,
}

fn party_dup(a: &Value, b: &Value) -> bool {
    if let (Some(x), Some(y)) = (a.get("name_pin"), b.get("name_pin")) {
        if jcs(x) == jcs(y) {
            return true;
        }
    }
    if let (Some(x), Some(y)) = (a.str_at("ward_origin_id"), b.str_at("ward_origin_id")) {
        if x == y {
            return true;
        }
    }
    if a.get("name_pin").is_none() && b.get("name_pin").is_none() {
        if let (Some(x), Some(y)) = (a.get("signing_policy"), b.get("signing_policy")) {
            return jcs(x) == jcs(y);
        }
    }
    false
}

fn pin_of(v: &Value) -> Value {
    obj(vec![
        ("name", v.get("name").cloned().unwrap_or(Value::Null)),
        ("owner_policy", v.get("owner_policy").cloned().unwrap_or(Value::Null)),
        ("registration", v.get("registration").cloned().unwrap_or(Value::Null)),
    ])
}

fn party_is_issuer(party: &Value, iss: &Value, ictx: &IssuerCtx) -> bool {
    if let Some(w) = party.str_at("ward_origin_id") {
        return ictx.ward && ictx.origin.as_ref().map(|o| o.origin_id == w).unwrap_or(false);
    }
    if let Some(np) = party.get("name_pin") {
        return jcs(np) == jcs(&pin_of(iss));
    }
    match (party.get("signing_policy"), iss.get("role_policy")) {
        (Some(a), Some(b)) => jcs(a) == jcs(b),
        _ => false,
    }
}

fn party_is_recipient(party: &Value, rec: &Value) -> bool {
    match rec.str_at("mode") {
        Some("name") => party.get("name_pin").map(|np| jcs(np) == jcs(&pin_of(rec))).unwrap_or(false),
        Some("key") => party
            .get("signing_policy")
            .map(|sp| jcs(sp) == jcs(&sets::key_spec_policy(rec)))
            .unwrap_or(false),
        Some("group") => match (party.get("signing_policy"), rec.get("threshold")) {
            (Some(a), Some(b)) => jcs(a) == jcs(b),
            _ => false,
        },
        _ => false,
    }
}

fn contract_seal(cfg: &VCfg, c: &Value, j: &mut Journal, doc: &Value, id: &str) -> Result<(), Code> {
    let seal = doc.get("seal").ok_or("CONTRACT_SEAL_MISSING")?;
    let ch = Chain::new(c);
    let txid = seal.str_at("txid").unwrap_or("");
    let vout = seal.u64_at("vout").unwrap_or(0);
    // conclusive absence / script mismatch vs. inconclusive read
    let comp = script::compile_policy(seal.get("script_policy").unwrap_or(&Value::Null)).map_err(|_| "CONTRACT_SEAL_MISSING")?;
    let tx = ch.tx(txid).ok_or("CONTRACT_SEAL_MISSING")?;
    let _ = tx;
    match ch.output(txid, vout).and_then(|o| o.str_at("script_pubkey_hex")).and_then(unhex) {
        Some(spk) if script::trailing_spk(&spk) == comp.script_pubkey => {}
        _ => return Err("CONTRACT_SEAL_MISSING"),
    }
    match chain::seal_state(cfg, c, seal, cfg.operator_min_depth)? {
        SealState::Unspent => Ok(()),
        SealState::Revoked => {
            j.close(cfg, subj_id("contract", id), "SEAL_SPENT", c.u64_at("now").unwrap_or(0), c.u64_at("tip_height"))?;
            Err("SEAL_SPENT")
        }
    }
}

/// Machine-clause completeness and narrowing (SPEC-05 §2.1 item 3).
pub fn machine_clauses(cfg: &VCfg, contract: &Value, disclosed: Option<&Value>, grants: &[&Value]) -> Result<(), Code> {
    const T: Code = "CONTRACT_TERMS_MISMATCH";
    let idxs = match contract.arr_at("machine_clause_indices") {
        Some(i) if !i.is_empty() => i,
        _ => return Ok(()),
    };
    let commits = contract.arr_at("clause_commitments").ok_or(T)?;
    let mut caps: Vec<&Value> = Vec::new();
    let mut terms: Vec<&Value> = Vec::new();
    for i in idxs {
        let i = i.as_u64().ok_or(T)?;
        let d = disclosed.and_then(|m| m.get(&i.to_string())).ok_or(T)?;
        let clause = d.get("clause").ok_or(T)?;
        let salt = d.str_at("salt_hex").or(d.str_at("salt")).and_then(unhex).ok_or(T)?;
        let want = commits.get(i as usize).and_then(|x| x.as_str()).ok_or(T)?;
        if hex(&clause_commit(&salt, &jcs(clause))) != want {
            return Err(T);
        }
        wire::verify_fragment(cfg.reg, "schemas/contract.schema.json#/$defs/ClauseObject", clause).map_err(|_| T)?;
        let mt = clause.get("machine_terms").ok_or(T)?;
        terms.push(mt);
        if let Some(cs) = mt.arr_at("capabilities") {
            caps.extend(cs.iter());
        }
    }
    for g in grants {
        let gp = g.get("payload").unwrap_or(&Value::Null);
        for gc in gp.arr_at("capabilities").map(|a| a.as_slice()).unwrap_or(&[]) {
            if !caps.iter().any(|mc| constraints::capability_narrows(gc, mc)) {
                return Err(T);
            }
        }
        for mt in &terms {
            if let Some(nb) = mt.u64_at("not_before_height") {
                if gp.u64_at("not_before_height").unwrap_or(0) < nb {
                    return Err(T);
                }
            }
            if let Some(na) = mt.u64_at("not_after_height") {
                if gp.u64_at("not_after_height").unwrap_or(u64::MAX) > na {
                    return Err(T);
                }
            }
        }
    }
    for mt in &terms {
        if let Some(cs) = mt.str_at("config_sha256") {
            if contract.str_at("config_sha256") != Some(cs) {
                return Err("CONTRACT_CONFIG_MISMATCH");
            }
        }
    }
    Ok(())
}

/// Step 8: contract and framework checks. `Ok(None)` for a unilateral grant.
#[allow(clippy::too_many_arguments)]
pub fn step8_contract<'a>(
    cfg: &VCfg,
    c: &Value,
    j: &mut Journal,
    path: &GrantPath,
    ictx: &IssuerCtx,
    bundle: &'a Value,
    p: &Present,
    requires_contract: bool,
) -> Result<Option<ContractCtx<'a>>, Code> {
    const T: Code = "CONTRACT_TERMS_MISMATCH";
    let rp = path.rp();
    let cid = match rp.str_at("contract_id") {
        Some(c) => c,
        None => {
            if requires_contract {
                return Err("GRANT_CONTRACT_REQUIRED");
            }
            return Ok(None);
        }
    };
    let contract = bundle.opt("contract").filter(|k| k.is_obj()).ok_or("CONTRACT_NOT_PRESENTED")?;
    if contracts::contract_id(contract) != cid {
        return Err("CONTRACT_ID_MISMATCH");
    }
    let mut framework = None;
    let fid = contract.str_at("framework_id");
    if let Some(fid) = fid {
        let fw = bundle.opt("framework_contract").filter(|k| k.is_obj()).ok_or("CONTRACT_NOT_PRESENTED")?;
        if contracts::contract_id(fw) != fid {
            return Err("CONTRACT_ID_MISMATCH");
        }
        if fw.has("framework_id") {
            return Err(T);
        }
        framework = Some(fw);
    }
    if j.id_closure("contract", cid).is_some() {
        return Err("SEAL_SPENT");
    }
    if let Some(fid) = fid {
        if j.id_closure("contract", fid).is_some() || j.id_closure("framework", fid).is_some() {
            return Err("SEAL_SPENT");
        }
    }
    // party assents, evaluated at the 0x07 contract anchor when one is presented
    let empty: Vec<Value> = Vec::new();
    let assents = bundle.arr_at("contract_assents").unwrap_or(&empty);
    let mut ao = AssentOpts::default();
    if let Some(atx) = bundle.opt("contract_anchor_txid").and_then(|x| x.as_str()) {
        let h = contracts::frame_commits(cfg, c, atx, &[0x07], cid).ok_or("CHAIN_FRAME_INVALID")?;
        ao.anchor_height = Some(h);
        ao.anchor_time = Chain::new(c).tx(atx).and_then(|t| t.u64_at("block_time"));
        ao.contract_anchor_txid = Some(atx);
    }
    {
        let mut jo = Some(&mut *j);
        contracts::verify_contract_assents(cfg, c, &mut jo, assents, contract, &ao, bundle.opt("assent_anchors"), p)?;
    }
    contract_seal(cfg, c, j, contract, cid)?;
    if let (Some(fw), Some(fid)) = (framework, fid) {
        contract_seal(cfg, c, j, fw, fid)?;
    }
    let mut gs = vec![path.root];
    if let Some(ch) = path.child {
        gs.push(ch);
    }
    machine_clauses(cfg, contract, bundle.opt("disclosed_clauses"), &gs)?;
    // distinct parties + grant participant binding
    let parties = contract.arr_at("parties").ok_or(T)?;
    for (i, a) in parties.iter().enumerate() {
        if parties.iter().skip(i + 1).any(|b| party_dup(a, b)) {
            return Err(T);
        }
    }
    let iss = rp.get("issuer").ok_or(T)?;
    let rec = rp.get("recipient").ok_or(T)?;
    let ii = parties.iter().position(|x| party_is_issuer(x, iss, ictx)).ok_or(T)?;
    if !parties.iter().enumerate().any(|(k, x)| k != ii && party_is_recipient(x, rec)) {
        return Err(T);
    }
    // window nesting grant ⊆ contract ⊆ framework
    let nests = |nb: u64, na: Option<u64>, outer: &Value| -> bool {
        let w = outer.get("window").unwrap_or(&Value::Null);
        if nb < w.u64_at("not_before_height").unwrap_or(0) {
            return false;
        }
        match (w.u64_at("not_after_height"), na) {
            (Some(o), Some(i)) => i <= o,
            (Some(_), None) => false,
            _ => true,
        }
    };
    for g in &gs {
        let gp = g.get("payload").unwrap_or(&Value::Null);
        if !nests(gp.u64_at("not_before_height").unwrap_or(0), gp.u64_at("not_after_height"), contract) {
            return Err(T);
        }
    }
    if let Some(fw) = framework {
        let w = contract.get("window").unwrap_or(&Value::Null);
        if !nests(w.u64_at("not_before_height").unwrap_or(0), w.u64_at("not_after_height"), fw) {
            return Err(T);
        }
    }
    let now = chain::decision_now(c);
    for d in [Some(contract), framework].into_iter().flatten() {
        if let Some(nu) = d.path_u64("window.not_after_unix") {
            if now >= nu {
                return Err("GRANT_WINDOW_CLOSED");
            }
        }
    }
    Ok(Some(ContractCtx { contract, framework }))
}

// ---- step 9 --------------------------------------------------------------------------------

pub struct RowCtx<'a> {
    pub ordinal: u64,
    pub template: &'a Value,
    pub row_coin: (String, u64),
}

type QKey = (String, String, String, String);

fn qkey(q: &Value) -> QKey {
    (
        q.str_at("kind").unwrap_or("").to_string(),
        q.str_at("resource").unwrap_or("").to_string(),
        q.str_at("unit").unwrap_or("").to_string(),
        q.str_at("window").unwrap_or("").to_string(),
    )
}

fn qmax(q: &Value) -> Option<u128> {
    q.str_at("max").and_then(parse_u64_str).map(|x| x as u128)
}

/// Sum of the ceilings for `k` across a capability list.
fn caps_quota(caps: Option<&Vec<Value>>, k: &QKey) -> Option<u128> {
    let mut sum: Option<u128> = None;
    for cap in caps.map(|a| a.as_slice()).unwrap_or(&[]) {
        for q in cap.arr_at("quotas").map(|a| a.as_slice()).unwrap_or(&[]) {
            if &qkey(q) == k {
                sum = Some(sum.unwrap_or(0) + qmax(q).unwrap_or(u128::MAX / 4));
            }
        }
    }
    sum
}

/// R8.5 whole-parent aggregate budget.
pub fn r85_pool(rp: &Value) -> Result<(), Code> {
    const W: Code = "GRANT_CHILD_WIDER";
    let del = rp.get("delegate").ok_or("GRANT_NOT_DELEGABLE")?;
    let groups = del.arr_at("groups").ok_or(W)?;
    let mut keys: Vec<QKey> = Vec::new();
    for g in groups {
        for cap in g.path("template.capabilities").and_then(|x| x.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) {
            for q in cap.arr_at("quotas").map(|a| a.as_slice()).unwrap_or(&[]) {
                let k = qkey(q);
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
    }
    for k in &keys {
        let pool = del
            .arr_at("pools")
            .and_then(|ps| ps.iter().find(|q| &qkey(q) == k))
            .and_then(qmax)
            .ok_or(W)?;
        if let Some(rc) = caps_quota(rp.arr_at("capabilities"), k) {
            if pool > rc {
                return Err(W);
            }
        }
        let mut total: u128 = 0;
        for g in groups {
            let rows: u128 = g
                .arr_at("ranges")
                .map(|rs| rs.iter().map(|r| r.u64_at("count").unwrap_or(0) as u128).sum())
                .unwrap_or(0);
            let cap = caps_quota(g.path("template.capabilities").and_then(|x| x.as_arr()), k).unwrap_or(0);
            total = total.checked_add(rows.checked_mul(cap).ok_or(W)?).ok_or(W)?;
            if total > u64::MAX as u128 {
                return Err(W);
            }
        }
        if total > pool {
            return Err(W);
        }
    }
    Ok(())
}

/// R8.6 pairwise disjointness of every row / stop coin, the parent seal and its linkage output.
pub fn r86_disjoint(rp: &Value) -> Result<(), Code> {
    const E: Code = "GRANT_ROW_INVALID";
    let mut iv: Vec<(String, u64, u64)> = Vec::new();
    for g in rp.path("delegate.groups").and_then(|x| x.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) {
        for r in g.arr_at("ranges").map(|a| a.as_slice()).unwrap_or(&[]) {
            let (first, count) = (r.u64_at("first").ok_or(E)?, r.u64_at("count").ok_or(E)?);
            if first + count > 1u64 << 32 {
                return Err(E);
            }
            iv.push((r.str_at("txid").unwrap_or("").to_string(), first, first + count));
            if let Some(st) = r.str_at("stop_txid") {
                let sf = r.u64_at("stop_first").ok_or(E)?;
                if sf + count > 1u64 << 32 {
                    return Err(E);
                }
                iv.push((st.to_string(), sf, sf + count));
            }
        }
    }
    if let Some(seal) = rp.path("revocation.seal") {
        let (t, v) = (seal.str_at("txid").unwrap_or("").to_string(), seal.u64_at("vout").unwrap_or(0));
        iv.push((t.clone(), v, v + 1));
        iv.push((t, v + 1, v + 2));
    }
    iv.sort();
    for w in iv.windows(2) {
        if w[0].0 == w[1].0 && w[1].1 < w[0].2 {
            return Err(E);
        }
    }
    Ok(())
}

fn presence_ok(child: Option<&str>, rule: Option<&str>) -> bool {
    let rank = |p: Option<&str>| match p {
        Some("up") => 2,
        Some("uv") => 3,
        _ => 0,
    };
    rank(child) >= rank(rule)
}

/// Hook for `required_act` notary verification; installed by the notary work stream.
pub type NotaryGate = fn(&VCfg, &Value, &mut Journal, &Value, &Value, &Value, &str, &str, u64) -> Result<(), Code>;

fn inputs_of(tx: &Value) -> Vec<(String, u64)> {
    tx.arr_at("inputs")
        .map(|ins| {
            ins.iter()
                .map(|i| (i.str_at("prev_txid").unwrap_or("").to_string(), i.u64_at("prev_vout").unwrap_or(u64::MAX)))
                .collect()
        })
        .unwrap_or_default()
}

/// Step 9: bounded depth-2 re-delegation. `Ok(None)` for a root-only path.
#[allow(clippy::too_many_arguments)]
pub fn step9_delegation<'a>(
    cfg: &VCfg,
    c: &'a Value,
    j: &mut Journal,
    path: &GrantPath<'a>,
    bundle: &'a Value,
    p: &Present<'a>,
    notary: Option<NotaryGate>,
) -> Result<Option<RowCtx<'a>>, Code> {
    const W: Code = "GRANT_CHILD_WIDER";
    const R: Code = "GRANT_ROW_INVALID";
    let rp = path.rp();
    let child = match path.child {
        Some(ch) => ch,
        None => {
            if rp.has("parent") {
                return Err("GRANT_NOT_DELEGABLE");
            }
            return Ok(None);
        }
    };
    let cp = child.get("payload").unwrap_or(&Value::Null);
    let del = rp.get("delegate").ok_or("GRANT_NOT_DELEGABLE")?;
    if cp.path_str("parent.grant_id") != Some(path.root_id.as_str()) || cp.has("delegate") || rp.has("parent") {
        return Err("GRANT_NOT_DELEGABLE");
    }
    r85_pool(rp)?;
    r86_disjoint(rp)?;
    // ordinal -> (group, range, index)
    let ordinal = cp.path_u64("parent.ordinal").ok_or(R)?;
    let mut cur = 0u64;
    let mut hit: Option<(&'a Value, &'a Value, u64)> = None;
    'outer: for g in del.arr_at("groups").map(|a| a.as_slice()).unwrap_or(&[]) {
        for r in g.arr_at("ranges").map(|a| a.as_slice()).unwrap_or(&[]) {
            let n = r.u64_at("count").unwrap_or(0);
            if ordinal > cur && ordinal <= cur + n {
                hit = Some((g, r, ordinal - cur - 1));
                break 'outer;
            }
            cur += n;
        }
    }
    let (group, range, idx) = hit.ok_or(R)?;
    let template = group.get("template").ok_or(R)?;
    let ch = Chain::new(c);
    let row_txid = range.str_at("txid").unwrap_or("");
    let row_vout = range.u64_at("first").unwrap_or(0) + idx;
    let row_h = ch.confirmed_height(row_txid).ok_or(R)?;
    let rb = rp.str_at("recent_block").and_then(|h| block_height(c, h));
    if rb.map(|rb| row_h > rb).unwrap_or(false) {
        return Err(R);
    }
    let comp = script::compile_policy(range.get("script_policy").unwrap_or(&Value::Null)).map_err(|_| R)?;
    match ch.output(row_txid, row_vout).and_then(|o| o.str_at("script_pubkey_hex")).and_then(unhex) {
        Some(spk) if spk == comp.script_pubkey => {}
        _ => return Err(R),
    }
    // the child's individual 0x01 anchor spends the exact row coin AND its own linkage output
    let ce = path.child_entry.ok_or(R)?;
    let atx_id = ce.str_at("issuance_txid").ok_or("CHAIN_FRAME_INVALID")?;
    let atx = ch.tx(atx_id).ok_or("CHAIN_FRAME_INVALID")?;
    match chain::single_slnk_frame(cfg, atx) {
        Ok(Some(Frame::Known { action: 0x01, .. })) => {}
        Err(e) => return Err(e),
        _ => return Err("CHAIN_FRAME_INVALID"),
    }
    let ins = inputs_of(atx);
    if !ins.iter().any(|(t, v)| t == row_txid && *v == row_vout) {
        return Err(R);
    }
    // (the child's own `(seal_txid, seal_vout + 1)` linkage is enforced at Step 10c)
    // stop coin
    if let Some(stx) = range.str_at("stop_txid") {
        let stop = obj(vec![
            ("txid", Value::s(stx)),
            ("vout", Value::Int(range.u64_at("stop_first").unwrap_or(0) + idx)),
            ("script_policy", range.get("stop_script_policy").cloned().unwrap_or(Value::Null)),
        ]);
        match chain::seal_state(cfg, c, &stop, cfg.operator_min_depth) {
            Ok(SealState::Unspent) => {}
            Ok(SealState::Revoked) => {
                let subj = obj(vec![
                    ("subject_kind", Value::s("row")),
                    ("grant_id", Value::s(&path.root_id)),
                    ("ordinal", Value::Int(ordinal)),
                ]);
                j.close(cfg, subj, "GRANT_ROW_STOPPED", c.u64_at("now").unwrap_or(0), c.u64_at("tip_height"))?;
                return Err("GRANT_ROW_STOPPED");
            }
            Err(_) => return Err("SEAL_UNAVAILABLE"),
        }
    }
    // notary act
    if template.str_at("notary_mode") == Some("required_act") {
        let act = bundle.opt("notary_act").filter(|a| a.is_obj()).ok_or("NOTARY_REQUIRED")?;
        let cid = path.child_id.as_deref().unwrap_or("");
        match notary {
            Some(gate) => gate(cfg, c, j, bundle, act, del, template.str_at("notary_name").unwrap_or(""), cid, ordinal)?,
            None => {
                let binding = obj(vec![
                    ("parent_grant_id", Value::s(&path.root_id)),
                    ("child_grant_id", Value::s(cid)),
                    ("ordinal", Value::Int(ordinal)),
                ]);
                let args = crate::credentials::NotaryArgs {
                    anchor_txid: bundle.opt("notary_anchor_txid").and_then(|x| x.as_str()),
                    origin_bundle: None,
                    withdrawal_doc: bundle.opt("notary_withdrawal_doc"),
                    log_ctx: bundle.opt("notary_log_ctx"),
                    expected_log_id: None,
                    heartbeat_max_blocks: None,
                    required_depth: None,
                    expected_notary_name: template.str_at("notary_name"),
                    allowed_notaries: del.get("notaries"),
                    expected_child_binding: Some(&binding),
                    contract_obj: None,
                };
                match crate::credentials::verify_notary_act(cfg, c, act, &args, Some(&mut *j)) {
                    Ok(_) => {}
                    // revocation / log-compromise verdicts keep their own code
                    Err(e @ ("LOG_COMPROMISED" | "LOG_ENTRY_REVOKED" | "CRED_REVOKED_FOR_CAUSE")) => return Err(e),
                    Err(_) => return Err("NOTARY_REQUIRED"),
                }
            }
        }
    }
    // child signed by the delegation key
    let want = names::one_of_one(del.str_at("key").unwrap_or(""));
    if child.path("signatures.policy").map(|sp| jcs(sp) != jcs(&want)).unwrap_or(true) {
        return Err("WIRE_SIGNATURE");
    }
    // mechanical narrowing
    if cp.str_at("genesis") != rp.str_at("genesis") || cp.get("contract_id").map(jcs) != rp.get("contract_id").map(jcs) {
        return Err(W);
    }
    if cp.get("executor").map(jcs) != template.get("executor").map(jcs) {
        return Err(W);
    }
    let csk = del.str_at("child_seal_key");
    let rev = cp.get("revocation").unwrap_or(&Value::Null);
    let pol = rev.path("seal.script_policy").unwrap_or(&Value::Null);
    let issuer_key = match pol.str_at("kind") {
        Some("key") => pol.str_at("pk"),
        Some("branch") => pol.path_str("keys.issuer"),
        _ => None,
    };
    if rev.str_at("mode") != Some("seal") || issuer_key.is_none() || issuer_key != csk {
        return Err(W);
    }
    let (cnb, cna) = (cp.u64_at("not_before_height").unwrap_or(0), cp.u64_at("not_after_height").unwrap_or(u64::MAX));
    if cnb < rp.u64_at("not_before_height").unwrap_or(0) || cna > rp.u64_at("not_after_height").unwrap_or(0) {
        return Err(W);
    }
    if cp.u64_at("min_depth").unwrap_or(1) < rp.u64_at("min_depth").unwrap_or(1) {
        return Err(W);
    }
    if let Some(pu) = rp.u64_at("not_after_unix") {
        match cp.u64_at("not_after_unix") {
            Some(cu) if cu <= pu => {}
            _ => return Err(W),
        }
    }
    let tcaps = template.arr_at("capabilities").ok_or(W)?;
    for cc in cp.arr_at("capabilities").map(|a| a.as_slice()).unwrap_or(&[]) {
        if !tcaps.iter().any(|tc| constraints::capability_narrows(cc, tc)) {
            return Err(W);
        }
    }
    let rule = template.get("recipient_rule").ok_or(W)?;
    let rec = cp.get("recipient").ok_or(W)?;
    match rule.str_at("mode") {
        Some("exact_key") => {
            if rec.str_at("mode") != Some("key")
                || rec.get("alg").map(jcs) != rule.get("alg").map(jcs)
                || rec.str_at("key") != rule.str_at("key")
                || rec.str_at("rp_id") != rule.str_at("rp_id")
                || !presence_ok(rec.str_at("presence"), rule.str_at("presence"))
            {
                return Err(W);
            }
        }
        Some("exact_name") => {
            if rec.str_at("mode") != Some("name")
                || jcs(&pin_of(rec)) != jcs(&pin_of(rule))
                || !presence_ok(rec.str_at("min_presence"), rule.str_at("min_presence"))
            {
                return Err(W);
            }
        }
        Some("member_class") => {
            if rec.str_at("mode") != Some("name") || !presence_ok(rec.str_at("min_presence"), rule.str_at("min_presence")) {
                return Err(W);
            }
            let ops = rule.arr_at("operators").ok_or(W)?;
            let want = pin_of(rec);
            let proofs: Vec<&Value> = match bundle.opt("member_proofs") {
                Some(Value::Arr(a)) => a.iter().collect(),
                Some(Value::Obj(m)) => m.values().collect(),
                _ => vec![],
            };
            let mut ok = false;
            for pr in proofs {
                let wrapper = pr.get("proof").filter(|x| x.has("entry")).unwrap_or(pr);
                let owner = wrapper.path_str("head.owner").unwrap_or("");
                let op = match ops.iter().find(|o| o.str_at("name") == Some(owner)) {
                    Some(o) => o,
                    None => continue,
                };
                let mut jo = Some(&mut *j);
                let req = SetReq {
                    set_kind: "members",
                    owner_name: owner,
                    owner_manifest: pr.get("operator_manifest"),
                    expected_registration: op.get("registration"),
                    expected_owner_policy: op.get("owner_policy"),
                    required_depth: cfg.operator_min_depth,
                    codes: sets::GENERIC,
                    forbid_ward: false,
                    skip_seal: false,
                    owner: None,
                };
                if let Ok(se) = sets::verify_set_entry(cfg, c, &mut jo, wrapper, req, p) {
                    if jcs(&pin_of(se.entry)) == jcs(&want) {
                        ok = true;
                        break;
                    }
                }
            }
            if !ok {
                return Err(W);
            }
        }
        _ => return Err(W),
    }
    Ok(Some(RowCtx {
        ordinal,
        template,
        row_coin: (row_txid.to_string(), row_vout),
    }))
}

// ---- step 10 -------------------------------------------------------------------------------

/// `typed_digest(seallink-issuance/1)` of a grant (SPEC-06 §1.4).
pub fn issuance_digest(g: &Value) -> [u8; 32] {
    let gp = g.get("payload").unwrap_or(&Value::Null);
    let mut v = vec![
        ("type", Value::s("seallink-issuance/1")),
        ("genesis", gp.get("genesis").cloned().unwrap_or(Value::Null)),
        ("grant_id", Value::s(&grant_id(g))),
        ("grant_content_addr", Value::s(&hex(&content_addr(g)))),
    ];
    if let Some(cid) = gp.get("contract_id") {
        v.push(("contract_id", cid.clone()));
    }
    typed_digest(&obj(v))
}

/// Witness Profile `W` shape of every input the adapter projected (SPEC-02 §5.1).
fn w_inputs_ok(tx: &Value) -> bool {
    let ins = match tx.arr_at("inputs") {
        Some(i) => i,
        None => return true,
    };
    if ins.is_empty() {
        return false;
    }
    for i in ins {
        if i.str_at("script_sig_hex").map(|s| !s.is_empty()).unwrap_or(false) {
            return false;
        }
        let wit: Vec<Vec<u8>> = i
            .arr_at("witness")
            .map(|w| w.iter().filter_map(|x| x.as_str().and_then(unhex)).collect())
            .unwrap_or_default();
        if wit.is_empty() {
            return false;
        }
        let p2wpkh = wit.len() == 2 && wit[1].len() == 33;
        let sigs: &[Vec<u8>] = if p2wpkh { &wit[..1] } else { &wit[..wit.len() - 1] };
        for s in sigs {
            if !p2wpkh && s.len() <= 1 {
                continue; // multisig dummy / branch selector
            }
            if s.last() != Some(&0x01) || crate::crypto::parse_der_bip66(&s[..s.len() - 1]).is_none() {
                return false;
            }
        }
    }
    true
}

/// Step 10c (anchor part): issuance frame, preimage / Merkle proof, recency, `W` construction
/// and linkage, anchor depth. Returns the anchor height.
pub fn verify_issuance(cfg: &VCfg, c: &Value, g: &Value, entry: &Value, is_child: bool, row_coin: Option<&(String, u64)>) -> Result<u64, Code> {
    const F: Code = "CHAIN_FRAME_INVALID";
    const X: Code = "CHAIN_TX_CONSTRUCTION";
    let gp = g.get("payload").unwrap_or(&Value::Null);
    let ch = Chain::new(c);
    let atx_id = entry.str_at("issuance_txid").ok_or(F)?;
    let atx = ch.tx(atx_id).ok_or(F)?;
    let a_h = ch.confirmed_height(atx_id).ok_or(F)?;
    let digest = issuance_digest(g);
    match chain::single_slnk_frame(cfg, atx)? {
        Some(Frame::Known { action: 0x01, commitment, .. }) => {
            if commitment != digest {
                return Err(F);
            }
        }
        Some(Frame::Known { action: 0x02, commitment, .. }) => {
            if is_child {
                return Err(F);
            }
            let proof = entry.get("batch_proof").ok_or(F)?;
            if proof.str_at("leaf_digest") != Some(hex(&digest).as_str()) || merkle::verify_wire_proof(proof) != Some(commitment) {
                return Err(F);
            }
        }
        _ => return Err(F),
    }
    let rb = gp.str_at("recent_block").and_then(|h| block_height(c, h)).ok_or("CHAIN_RECENCY_INVALID")?;
    if !(rb < a_h && a_h <= rb + RECENCY_K) {
        return Err("CHAIN_RECENCY_INVALID");
    }
    let rev = gp.get("revocation").unwrap_or(&Value::Null);
    if rev.str_at("construction") != Some("W") {
        return Err(X);
    }
    let seal = rev.get("seal").ok_or(X)?;
    let (st, sv) = (seal.str_at("txid").unwrap_or(""), seal.u64_at("vout").unwrap_or(0));
    if !w_inputs_ok(atx) || ch.tx(st).map(|t| !w_inputs_ok(t)).unwrap_or(false) {
        return Err(X);
    }
    let ins = inputs_of(atx);
    if !ins.iter().any(|(t, v)| t == st && *v == sv + 1) {
        return Err(X);
    }
    // A projected linkage output must be native SegWit v0. An output map that omits it is a
    // partial adapter projection, not proof of absence (SPEC-GAPS G-048).
    if let Some(o) = ch.output(st, sv + 1) {
        match o.str_at("script_pubkey_hex").and_then(unhex) {
            Some(spk) if script::is_segwit_v0_spk(&spk) => {}
            _ => return Err(X),
        }
    }
    for (t, v) in &ins {
        let linkage = t == st && *v == sv + 1;
        let row = row_coin.map(|(rt, rv)| rt == t && rv == v).unwrap_or(false);
        match ch.confirmed_height(t) {
            // an unconfirmed / unknown seal-creation tx is the seal state machine's verdict
            None if linkage => {}
            Some(h) if (linkage || row) && h <= a_h => {}
            Some(h) if h < a_h => {}
            _ => return Err(X),
        }
    }
    let need = gp.u64_at("min_depth").unwrap_or(1).max(cfg.operator_min_depth);
    if ch.depth_of(a_h) < need {
        return Err("CHAIN_DEPTH_INSUFFICIENT");
    }
    Ok(a_h)
}

/// Step 10c (seal part). `Ok(Some(use_txid))` for a `ready_once` single-use seal.
pub fn grant_seal(
    cfg: &VCfg,
    c: &Value,
    j: &mut Journal,
    g: &Value,
    gid: &str,
    use_txid: Option<&str>,
    inv_content_addr: Option<&str>,
) -> Result<Option<String>, Code> {
    let gp = g.get("payload").unwrap_or(&Value::Null);
    let rev = gp.get("revocation").unwrap_or(&Value::Null);
    let seal = rev.get("seal").ok_or("SEAL_UNAVAILABLE")?;
    let depth = gp.u64_at("min_depth").unwrap_or(1).max(cfg.operator_min_depth);
    let spend = Chain::new(c).spender_txid(seal.str_at("txid").unwrap_or(""), seal.u64_at("vout").unwrap_or(0));
    let close = |j: &mut Journal| {
        j.close_with(
            cfg,
            subj_id("grant", gid),
            "SEAL_SPENT",
            chain::decision_now(c),
            c.u64_at("tip_height"),
            spend,
        )
    };
    if rev.str_at("kind") == Some("single_use") {
        return match chain::single_use_state(cfg, c, seal, use_txid, inv_content_addr.unwrap_or(""), depth)? {
            SingleUse::ReadyOnce { use_txid } => Ok(Some(use_txid)),
            SingleUse::Revoked => {
                close(j)?;
                Err("SEAL_SPENT")
            }
            SingleUse::RevokedNonClosing => Err("SEAL_SPENT"),
        };
    }
    match chain::seal_state(cfg, c, seal, depth)? {
        SealState::Unspent => Ok(None),
        SealState::Revoked => {
            close(j)?;
            Err("SEAL_SPENT")
        }
    }
}

/// Step 10a height / calendar window of one grant.
pub fn grant_window(c: &Value, gp: &Value) -> Result<(), Code> {
    let tip = c.u64_at("tip_height").unwrap_or(0);
    if tip < gp.u64_at("not_before_height").unwrap_or(0) || tip >= gp.u64_at("not_after_height").unwrap_or(0) {
        return Err("GRANT_WINDOW_CLOSED");
    }
    if let Some(nu) = gp.u64_at("not_after_unix") {
        if chain::decision_now(c) >= nu {
            return Err("GRANT_WINDOW_CLOSED");
        }
    }
    Ok(())
}

/// Step 10 a–c over the whole path. Returns `(root_anchor_height, ready_once use_txid)`.
#[allow(clippy::too_many_arguments)]
pub fn step10_window_seal(
    cfg: &VCfg,
    c: &Value,
    j: &mut Journal,
    path: &GrantPath,
    ictx: &IssuerCtx,
    row: Option<&RowCtx>,
    require_seal: bool,
    use_txid: Option<&str>,
    inv_content_addr: Option<&str>,
) -> Result<Option<String>, Code> {
    let rp = path.rp();
    let window_only = rp.path_str("revocation.mode") == Some("window_only");
    let root_anchor = if window_only {
        Err("CHAIN_FRAME_INVALID")
    } else {
        verify_issuance(cfg, c, path.root, path.root_entry, false, None)
    };
    // 10a
    grant_window(c, rp)?;
    if let Some(ch) = path.child {
        grant_window(c, ch.get("payload").unwrap_or(&Value::Null))?;
    }
    if let Ok(a_h) = root_anchor {
        let exp_blocks = cfg.profile().map(|p| p.name_expiry_blocks).unwrap_or(36000);
        let last = ictx.r.updates.iter().filter(|u| u.height <= a_h).map(|u| u.height).max();
        if let Some(l) = last {
            if rp.u64_at("not_after_height").unwrap_or(0) > l + exp_blocks {
                return Err("GRANT_WINDOW_CLOSED");
            }
        }
    }
    // 10b
    if window_only {
        if !cfg.allow_window_only || require_seal {
            return Err("GRANT_SEAL_REQUIRED");
        }
        if rp.u64_at("not_after_height").unwrap_or(0).saturating_sub(rp.u64_at("not_before_height").unwrap_or(0)) > 12 {
            return Err("GRANT_SEAL_REQUIRED");
        }
        return Ok(None);
    }
    // 10c
    root_anchor?;
    let root_use = grant_seal(cfg, c, j, path.root, &path.root_id, if path.child.is_none() { use_txid } else { None }, inv_content_addr)?;
    if let (Some(ch), Some(ce)) = (path.child, path.child_entry) {
        verify_issuance(cfg, c, ch, ce, true, row.map(|r| &r.row_coin))?;
        return grant_seal(cfg, c, j, ch, path.child_id.as_deref().unwrap_or(""), use_txid, inv_content_addr);
    }
    Ok(root_use)
}

fn provider_entry<'a>(man: &'a Value, service_type: &str, label: &str) -> Option<&'a Value> {
    man.arr_at("providers")?
        .iter()
        .find(|e| e.str_at("service_type") == Some(service_type) && e.str_at("label") == Some(label))
}

/// Step 10d: concrete `executor` equality or dynamic `executor_ref` resolution.
pub fn step10d_executor(cfg: &VCfg, c: &Value, j: &mut Journal, path: &GrantPath, ictx: &IssuerCtx, exec: &Value, p: &Present) -> Result<(), Code> {
    let lp = path.lp();
    let is_me = |name: Option<&str>, key: Option<&str>| name == exec.str_at("name") && key == exec.str_at("key") && name.is_some();
    let er = match lp.get("executor_ref") {
        Some(er) => er,
        None => {
            let e = lp.get("executor").unwrap_or(&Value::Null);
            if !is_me(e.str_at("name"), e.str_at("key")) {
                return Err("GRANT_EXECUTOR_MISMATCH");
            }
            return Ok(());
        }
    };
    let caps = lp.arr_at("capabilities").map(|a| a.as_slice()).unwrap_or(&[]);
    let forbidden = lp.has("delegate")
        || lp.path_str("revocation.kind") == Some("single_use")
        || caps.iter().any(|cap| {
            cap.has("quotas") || {
                let pr = cap.str_at("action").and_then(|a| action_profile(cfg, exec, a));
                pflag(pr, "external_mutation") || !pflag(pr, "allows_executor_ref")
            }
        });
    if forbidden {
        return Err("GRANT_EXECUTOR_REF_FORBIDDEN");
    }
    if er.str_at("provider_of") != Some(ictx.r.name.as_str()) {
        return Err("GRANT_TARGET_UNAUTHORIZED");
    }
    let man = names::resolve_manifest(cfg, c, &ictx.r, p.manifests, None, Some(&mut *j))?;
    let pe = provider_entry(man, er.str_at("service_type").unwrap_or(""), er.str_at("label").unwrap_or("")).ok_or("SERVICE_PROVIDER_UNBOUND")?;
    let pin = pe.get("provider").ok_or("SERVICE_PROVIDER_UNBOUND")?;
    let (pr, _) = resolve_actor(cfg, c, j, pin, p)?;
    let pman = names::resolve_manifest(cfg, c, &pr, p.manifests, None, Some(&mut *j))?;
    if !is_me(Some(pr.name.as_str()), pman.path_str("service.receipt_key")) {
        return Err("GRANT_EXECUTOR_MISMATCH");
    }
    Ok(())
}

// ---- step 11 -------------------------------------------------------------------------------

/// Step 11a: named recipient via chain-anchored `sets.auth` `AuthEntryProof`.
pub fn named_recipient_auth(cfg: &VCfg, c: &Value, j: &mut Journal, envelope: &Value, rec: &Value, bundle: &Value, p: &Present) -> Result<(), Code> {
    const E: Code = "WIRE_SIGNATURE";
    let (r, origin) = resolve_actor(cfg, c, j, rec, p)?;
    let direct = bundle.opt("recipient_manifest");
    // manifest first: a name without a confirmed `m` pin has no `sets.auth` at all
    names::resolve_manifest(cfg, c, &r, p.manifests, direct, None)?;
    let proof = bundle.opt("recipient_auth_proof").ok_or(E)?;
    let req = SetReq {
        set_kind: "auth",
        owner_name: rec.str_at("name").unwrap_or(""),
        owner_manifest: direct,
        expected_registration: rec.get("registration"),
        expected_owner_policy: rec.get("owner_policy"),
        required_depth: cfg.operator_min_depth,
        codes: sets::AUTH,
        forbid_ward: false,
        skip_seal: true,
        owner: Some((r, origin)),
    };
    let mut jo = Some(&mut *j);
    let se = sets::verify_set_entry(cfg, c, &mut jo, proof, req, p)?;
    let ss = envelope.get("signatures").ok_or(E)?;
    if ss.get("policy").map(|pol| jcs(pol) != jcs(&sets::key_spec_policy(se.entry))).unwrap_or(true) {
        return Err(E);
    }
    if let Some(seal) = se.entry.get("seal") {
        sets::check_seal(cfg, c, &mut jo, seal, cfg.operator_min_depth)?;
    }
    let ep = se.entry.str_at("presence");
    if sets::presence_rank(ep) < sets::presence_rank(rec.str_at("min_presence")) {
        return Err(E);
    }
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: ep == Some("uv") || rec.str_at("min_presence") == Some("uv"),
    };
    let payload = envelope.get("payload").ok_or(E)?;
    if !verify_sigset(ss, &signing_digest(payload), &sctx) {
        return Err(E);
    }
    Ok(())
}

/// Step 11d: target syntax and root-issuer authority over the target resource.
#[allow(clippy::too_many_arguments)]
pub fn target_authority(
    cfg: &VCfg,
    c: &Value,
    j: &mut Journal,
    prof: &Value,
    target: &str,
    path: &GrantPath,
    ictx: &IssuerCtx,
    exec: &Value,
    p: &Present,
) -> Result<(), Code> {
    const U: Code = "GRANT_TARGET_UNAUTHORIZED";
    let pat = prof.str_at("target_pattern").or(prof.str_at("target_regex")).ok_or(U)?;
    let re = regex::Regex::new(pat).map_err(|_| U)?;
    let caps = re.captures(target).ok_or(U)?;
    let g1 = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let g2 = caps.get(2).map(|m| m.as_str()).unwrap_or("");
    match prof.str_at("target_authority").unwrap_or("none") {
        "mailbox_owner" => {
            if g1 != ictx.r.name {
                return Err(U);
            }
            const B: Code = "SERVICE_PROVIDER_UNBOUND";
            let pin = exec.get("pin").filter(|x| x.is_obj() && x.has("registration") && x.has("owner_policy")).ok_or(B)?;
            let man = names::resolve_manifest(cfg, c, &ictx.r, p.manifests, None, Some(&mut *j)).map_err(|_| B)?;
            let service_type = prof.str_at("service_type").unwrap_or("mail");
            match provider_entry(man, service_type, g2).and_then(|e| e.get("provider")) {
                Some(pp) if jcs(pp) == jcs(pin) => Ok(()),
                _ => Err(B),
            }
        }
        "station_host" => {
            if Some(g1) != exec.str_at("name") {
                return Err(U);
            }
            let iss = path.rp().get("issuer").map(pin_of).ok_or(U)?;
            let bound = exec
                .get("station_slot_bindings")
                .and_then(|m| m.get(target))
                .and_then(|l| l.as_arr())
                .map(|l| l.iter().any(|x| jcs(x) == jcs(&iss)))
                .unwrap_or(false);
            if bound || ictx.r.name == g1 {
                Ok(())
            } else {
                Err(U)
            }
        }
        "pinned_ward" => {
            let pinned = exec.str_at("pinned_ward_origin_id").ok_or("ORIGIN_UNVERIFIED")?;
            if g1 != pinned {
                return Err(U);
            }
            if !ictx.ward {
                return Err("WARD_AUTONOMOUS_FORBIDDEN");
            }
            if ictx.origin.as_ref().map(|o| o.origin_id.as_str()) != Some(pinned) {
                return Err(U);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Step 11e: the capability matching `(action, target)` whose `where` predicates all hold.
#[allow(clippy::too_many_arguments)]
pub fn match_capability<'a>(
    lp: &'a Value,
    action: &str,
    target: &str,
    args: &Value,
    meta: Option<&Value>,
    raw_message: Option<&[u8]>,
    ictx: &IssuerCtx,
    exec: &Value,
) -> Result<&'a Value, Code> {
    const E: Code = "INVOKE_CONSTRAINT_FAILED";
    if action == "agent/guardian-message" {
        let rev = ictx.origin.as_ref().map(|o| o.revision);
        if args.u64_at("revision") != rev {
            return Err("GUARDIAN_QUORUM_UNMET");
        }
        if args.str_at("origin_id") != exec.str_at("pinned_ward_origin_id") || args.str_at("subject_ward_name") != Some(ictx.r.name.as_str()) {
            return Err(E);
        }
        match raw_message {
            Some(m) if Some(hex(&sha256(m)).as_str()) == args.str_at("message_sha256") => {}
            _ => return Err(E),
        }
    }
    let caps = lp.arr_at("capabilities").map(|a| a.as_slice()).unwrap_or(&[]);
    'cap: for cap in caps.iter().filter(|cap| cap.str_at("action") == Some(action) && cap.str_at("target") == Some(target)) {
        if let Some(Value::Obj(w)) = cap.get("where") {
            for (k, pred) in w {
                if !constraints::matches(pred, args.get(k)) {
                    // server-observed metadata may stand in for an argument the caller omitted
                    let server = action == "mail/read" && args.get(k).is_none() && matches!(k.as_str(), "folder" | "sender_domain" | "max_bytes");
                    if !server {
                        continue 'cap;
                    }
                }
            }
            if action == "mail/read" {
                for (k, field) in [("folder", "folder"), ("sender_domain", "sender_domain"), ("max_bytes", "size_bytes")] {
                    if let Some(pred) = w.get(k) {
                        let m = meta.ok_or(E)?;
                        if !constraints::matches(pred, m.get(field)) {
                            continue 'cap;
                        }
                    }
                }
            }
        }
        return Ok(cap);
    }
    Err(E)
}

// ---- step 12 -------------------------------------------------------------------------------

/// Profile-defined maximum debit of one quota for this invocation (`registry/constraints.json`).
pub fn quota_debit(q: &Value, action: &str, args: &Value) -> Result<u128, Code> {
    const E: Code = "QUOTA_EXCEEDED";
    let arg = |names: &[&str], default: Option<u64>| -> Result<u128, Code> {
        for n in names {
            match args.get(n) {
                Some(Value::Str(s)) => return parse_u64_str(s).map(|x| x as u128).ok_or(E),
                Some(Value::Int(i)) => return Ok(*i as u128),
                Some(_) => return Err(E),
                None => {}
            }
        }
        default.map(|d| d as u128).ok_or(E)
    };
    match q.str_at("kind").unwrap_or("") {
        "seallink/count" => {
            let zero = action == "agent/session" && q.str_at("unit") == Some("starts") && matches!(args.str_at("op"), Some("checkpoint") | Some("halt"));
            Ok(if zero { 0 } else { 1 })
        }
        "seallink/bytes" => arg(&["size_bytes", "max_output_bytes", "max_bytes"], Some(1)),
        "seallink/duration" => arg(&["max_duration_sec", "max_wall_sec"], Some(1)),
        "seallink/coins" => arg(&["amount"], None),
        "seallink/cost" => arg(&["max_cost"], None),
        "seallink/tokens" => arg(&["max_tokens"], None),
        _ => Err(E),
    }
}

pub fn bucket_id(window: &str, anchor_h: u64, tip: u64, now: u64) -> String {
    if let Some(n) = window.strip_prefix("blocks:").and_then(|s| s.parse::<u64>().ok()) {
        let k = tip.saturating_sub(anchor_h) / n.max(1);
        return format!("blk:{}", anchor_h + k * n);
    }
    if let Some(s) = window.strip_prefix("seconds:").and_then(|s| s.parse::<u64>().ok()) {
        return format!("sec:{}", now / s.max(1) * s);
    }
    "term".to_string()
}

fn qkey_str(q: &Value) -> String {
    let (k, r, u, w) = qkey(q);
    format!("{}|{}|{}|{}", k, r, u, w)
}

fn line(account: &str, gid: &str, ordinal: Option<u64>, q: &Value, bucket: &str, amount: u128) -> Value {
    let mut v = vec![
        ("account", Value::s(account)),
        ("grant_id", Value::s(gid)),
        ("quota_kind", q.get("kind").cloned().unwrap_or(Value::Null)),
        ("resource", q.get("resource").cloned().unwrap_or(Value::Null)),
        ("unit", q.get("unit").cloned().unwrap_or(Value::Null)),
        ("window", q.get("window").cloned().unwrap_or(Value::Null)),
        ("bucket_id", Value::s(bucket)),
        ("amount", Value::s(&amount.to_string())),
    ];
    if let Some(o) = ordinal {
        v.push(("row_ordinal", Value::Int(o)));
    }
    obj(v)
}

/// Required-quota presence, per-account ceilings and the canonical `reservations[]` lines.
#[allow(clippy::too_many_arguments)]
pub fn build_reservations(
    c: &Value,
    j: &Journal,
    path: &GrantPath,
    row: Option<&RowCtx>,
    prof: Option<&Value>,
    cap: &Value,
    action: &str,
    target: &str,
    args: &Value,
) -> Result<Vec<Value>, Code> {
    const E: Code = "QUOTA_EXCEEDED";
    let quotas = cap.arr_at("quotas").map(|a| a.as_slice()).unwrap_or(&[]);
    for rq in prof.and_then(|p| p.arr_at("required_quotas")).map(|a| a.as_slice()).unwrap_or(&[]) {
        let want_res = match rq.str_at("resource") {
            Some("{target}") => Some(target),
            o => o,
        };
        if !quotas
            .iter()
            .any(|q| q.str_at("kind") == rq.str_at("kind") && q.str_at("unit") == rq.str_at("unit") && (want_res.is_none() || q.str_at("resource") == want_res))
        {
            return Err(E);
        }
    }
    let now = chain::decision_now(c);
    let tip = c.u64_at("tip_height").unwrap_or(0);
    let lp = path.lp();
    let rp = path.rp();
    let mut out = Vec::new();
    for q in quotas {
        let debit = quota_debit(q, action, args)?;
        let max = qmax(q).ok_or(E)?;
        let window = q.str_at("window").unwrap_or("term");
        let qk = qkey_str(q);
        if window.starts_with("seconds:") {
            if j.quota_watermarks.get(&qk).map(|w| *w > now).unwrap_or(false) {
                return Err("QUOTA_CLOCK_REGRESSION");
            }
        }
        let b_own = bucket_id(window, lp.u64_at("not_before_height").unwrap_or(0), tip, now);
        if j.used(&format!("own:{}", path.leaf_id()), &qk, &b_own) + debit > max {
            return Err(E);
        }
        out.push(line("own", path.leaf_id(), None, q, &b_own, debit));
        if let Some(r) = row {
            let row_cap = caps_quota(r.template.arr_at("capabilities"), &qkey(q)).unwrap_or(max);
            let b_row = bucket_id(window, rp.u64_at("not_before_height").unwrap_or(0), tip, now);
            if j.used(&format!("row:{}:{}", path.root_id, r.ordinal), &qk, &b_row) + debit > row_cap {
                return Err(E);
            }
            out.push(line("row", &path.root_id, Some(r.ordinal), q, &b_row, debit));
        }
    }
    Ok(out)
}

// ---- the pipeline --------------------------------------------------------------------------

pub fn present_of(bundle: &Value) -> Present<'_> {
    Present {
        manifests: bundle.opt("manifests"),
        origin_bundle: bundle.opt("origin_bundle"),
        origin_bundles_by_oid: bundle.opt("origin_bundles_by_oid"),
    }
}

/// Full `SPEC-06 §4` admission (`admit_and_reserve`).
pub fn verify_invocation(cfg: &VCfg, c: &Value, j: &mut Journal, req: &InvReq, notary: Option<NotaryGate>) -> Result<Admission, Code> {
    let inv = req.invocation;
    let bundle = req.bundle;
    let exec = req.exec;
    // 1. invocation wire + closed profile argument schema
    wire_typed(cfg, inv, "seallink-invocation/1")?;
    let ip = inv.get("payload").ok_or("WIRE_MEMBER")?;
    let action = ip.str_at("action").unwrap_or("");
    let target = ip.str_at("target").unwrap_or("");
    let args = ip.get("arguments").ok_or("WIRE_MEMBER")?;
    let prof = action_profile(cfg, exec, action);
    if let Some(schema) = prof.and_then(|p| p.str_at("args_schema")) {
        wire::verify_fragment(cfg.reg, schema, args)?;
    }
    // 2. early local request checks
    let now = c.u64_at("now").unwrap_or(0);
    let (iat, exp) = (ip.u64_at("iat").unwrap_or(0), ip.u64_at("exp").unwrap_or(0));
    if !(iat <= now && now < exp) {
        return Err("INVOKE_TIME_INVALID");
    }
    if ip.path_str("executor.name") != exec.str_at("name") || ip.path_str("executor.key") != exec.str_at("key") {
        return Err("GRANT_EXECUTOR_MISMATCH");
    }
    // 3a. presented bundle wire
    let empty: Vec<Value> = Vec::new();
    let grants = bundle.arr_at("grants").unwrap_or(&empty);
    let path = load_path(cfg, grants, ip.arr_at("proof_path").ok_or("WIRE_MEMBER")?)?;
    for k in ["contract", "framework_contract"] {
        if let Some(d) = bundle.opt(k) {
            wire_typed(cfg, d, "seallink-contract/1")?;
        }
    }
    if let Some(Value::Obj(ms)) = bundle.opt("manifests") {
        for m in ms.values() {
            wire_typed(cfg, m, "seallink-manifest/1")?;
        }
    }
    let p = present_of(bundle);
    let inv_id = hex(&object_id(inv));
    let inv_ca = hex(&content_addr(inv));
    let nonce = ip.str_at("nonce").unwrap_or("");
    let rec = path.lp().get("recipient").unwrap_or(&Value::Null);
    let named = rec.str_at("mode") == Some("name");
    // 3b / 3c
    if !named {
        keyed_recipient_auth(cfg, inv, rec)?;
        if let Some(a) = replay_check(j, &inv_id, nonce)? {
            return Ok(a);
        }
    }
    // 4. consistent chain observation
    let risk = prof.and_then(|p| p.u64_at("risk_class")).unwrap_or(1);
    chain::check_chain_observation(cfg, c, risk)?;
    chain_pin(cfg, ip)?;
    for g in [Some(path.root), path.child].into_iter().flatten() {
        chain_pin(cfg, g.get("payload").unwrap_or(&Value::Null))?;
    }
    for k in ["contract", "framework_contract"] {
        if let Some(d) = bundle.opt(k) {
            chain_pin(cfg, d)?;
        }
    }
    // 5. journal continuity
    j.check_partition(cfg)?;
    j.check_continuity()?;
    // 6. durable closures
    step6_closures(c, j, &path, Some(&inv_id), bundle.opt("contract"))?;
    // 7. issuer identity, origin, guardianship
    let ictx = step7_issuer(cfg, c, j, &path, &p)?;
    // 8. contract / framework
    let cctx = step8_contract(cfg, c, j, &path, &ictx, bundle, &p, pflag(prof, "requires_contract"))?;
    if action == "agent/session" && args.str_at("op") == Some("start") {
        if let Some(k) = &cctx {
            let want = k.contract.str_at("config_sha256");
            if want.is_none() || want != exec.str_at("runtime_config_sha256") || want != args.str_at("config_sha256") {
                return Err("CONTRACT_CONFIG_MISMATCH");
            }
        }
    }
    // 9. re-delegation
    let row = step9_delegation(cfg, c, j, &path, bundle, &p, notary)?;
    // 10. window, revocation seal, executor binding
    let ready_use = step10_window_seal(cfg, c, j, &path, &ictx, row.as_ref(), pflag(prof, "require_seal"), req.use_txid, Some(&inv_ca))?;
    step10d_executor(cfg, c, j, &path, &ictx, exec, &p)?;
    // 11a. named recipient, then the deferred replay check
    if named {
        named_recipient_auth(cfg, c, j, inv, rec, bundle, &p)?;
        if let Some(a) = replay_check(j, &inv_id, nonce)? {
            return Ok(a);
        }
    }
    // 11b. action registered, supported by this executor, present in the grant
    let supported = exec
        .arr_at("actions")
        .map(|a| a.iter().any(|x| x.as_str() == Some(action)))
        .unwrap_or(true);
    let lp = path.lp();
    let in_grant = lp
        .arr_at("capabilities")
        .map(|cs| cs.iter().any(|cap| cap.str_at("action") == Some(action)))
        .unwrap_or(false);
    let prof = match prof {
        Some(p) if supported && in_grant => p,
        _ => return Err("INVOKE_ACTION_DENIED"),
    };
    // 11c. text-vs-effect
    if prof.bool_at("mechanical").unwrap_or(true) && (lp.has("terms_text") || path.rp().has("terms_text")) {
        return Err("GRANT_TEXT_FORBIDDEN");
    }
    // 11d. target authority
    target_authority(cfg, c, j, prof, target, &path, &ictx, exec, &p)?;
    // 11e. target match, server-side checks, where predicates
    let cap = match_capability(lp, action, target, args, req.actual_message_meta, req.raw_message.as_deref(), &ictx, exec)?;
    // 12. pre-effect recheck + atomic reservation
    if c.get("rebracket_tip").is_some() {
        chain::check_rebracket(cfg, c, risk)?;
    }
    let dnow = chain::decision_now(c);
    if dnow >= exp {
        return Err("INVOKE_TIME_INVALID");
    }
    let mut cal: Vec<&Value> = vec![lp, path.rp()];
    if let Some(k) = &cctx {
        cal.push(k.contract.get("window").unwrap_or(&Value::Null));
        if let Some(fw) = k.framework {
            cal.push(fw.get("window").unwrap_or(&Value::Null));
        }
    }
    if cal.iter().any(|d| d.u64_at("not_after_unix").map(|nu| dnow >= nu).unwrap_or(false)) {
        return Err("GRANT_WINDOW_CLOSED");
    }
    let lines = build_reservations(c, j, &path, row.as_ref(), Some(prof), cap, action, target, args)?;
    let mut body = vec![
        ("invocation_id", Value::s(&inv_id)),
        ("grant_id", Value::s(path.leaf_id())),
        ("action", Value::s(action)),
        ("nonce", Value::s(nonce)),
        ("expires_at", Value::Int(exp)),
        ("recorded_at", Value::Int(dnow)),
        ("reservations", Value::Arr(lines)),
    ];
    if let Some(u) = &ready_use {
        body.push(("single_use", Value::Bool(true)));
        body.push(("use_txid", Value::s(u)));
    }
    j.append(cfg, "reservation", obj(body))?;
    Ok(Admission::Reserved {
        invocation_id: inv_id,
        grant_id: path.leaf_id().to_string(),
    })
}

// ---- Phase 2: commit_result ------------------------------------------------------------------

pub struct CommitReq<'a> {
    pub receipt_env: &'a Value,
    pub exec: &'a Value,
    /// Caller-side expected grant id, when the caller tracks one.
    pub grant_id: Option<&'a str>,
    /// Server-metered actual usage keyed by `kind|resource|unit|window`.
    pub actual_quota_usage: Option<&'a Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Commit {
    /// ONE terminal (or `uncertain`) `settlement` entry appended.
    Settled,
    /// Identical receipt already settled: zero writes.
    Idempotent,
}

type LineKey = (String, u64, String, String, String, String);

fn res_key(l: &Value) -> LineKey {
    (
        l.str_at("account").unwrap_or("").to_string(),
        l.u64_at("row_ordinal").unwrap_or(0),
        l.str_at("quota_kind").unwrap_or("").to_string(),
        l.str_at("resource").unwrap_or("").to_string(),
        l.str_at("unit").unwrap_or("").to_string(),
        l.str_at("window").unwrap_or("").to_string(),
    )
}

fn set_key(l: &Value) -> LineKey {
    (
        l.str_at("account").unwrap_or("").to_string(),
        l.u64_at("row_ordinal").unwrap_or(0),
        l.str_at("kind").unwrap_or("").to_string(),
        l.str_at("resource").unwrap_or("").to_string(),
        l.str_at("unit").unwrap_or("").to_string(),
        l.str_at("window").unwrap_or("").to_string(),
    )
}

fn amt(l: &Value, k: &str) -> Option<u128> {
    l.str_at(k).and_then(parse_u64_str).map(|x| x as u128)
}

/// Phase 2 (`commit_result`, SPEC-06 §2.2 item 3): verify the signed receipt, reconcile
/// `settlements[]` 1-to-1 against the durable Phase-1 reservation in three passes, persist the
/// receipt blob FIRST, then append ONE atomic `settlement` entry.
pub fn commit_result(cfg: &VCfg, j: &mut Journal, req: &CommitReq) -> Result<Commit, Code> {
    const M: Code = "WIRE_MEMBER";
    let env = req.receipt_env;
    wire_typed(cfg, env, "seallink-receipt/1")?;
    let rp = env.get("payload").ok_or(M)?;
    let want = names::one_of_one(req.exec.str_at("key").unwrap_or(""));
    let ss = env.get("signatures").ok_or("WIRE_SIGNATURE")?;
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: false,
    };
    if ss.get("policy").map(|p| jcs(p) != jcs(&want)).unwrap_or(true) || !verify_sigset(ss, &signing_digest(rp), &sctx) {
        return Err("WIRE_SIGNATURE");
    }
    chain_pin(cfg, rp)?;
    if rp.str_at("executor_name") != req.exec.str_at("name") {
        return Err("GRANT_EXECUTOR_MISMATCH");
    }
    let inv_id = rp.str_at("invocation_id").unwrap_or("");
    let res = j.reservations.get(inv_id).cloned().ok_or("INVOKE_REPLAY")?;
    let receipt_sha = hex(&content_addr(env));
    let outcome = rp.str_at("outcome").unwrap_or("");
    let prior = j.settlements.get(inv_id).cloned();
    if let Some(prev) = &prior {
        if prev.str_at("receipt_sha256") == Some(receipt_sha.as_str()) {
            return Ok(Commit::Idempotent);
        }
        if prev.str_at("outcome") != Some("uncertain") || outcome == "uncertain" {
            return Err("INVOKE_REPLAY");
        }
    }
    let gid = res.str_at("grant_id").unwrap_or("");
    if rp.str_at("grant_id") != Some(gid) || req.grant_id.map(|g| g != gid).unwrap_or(false) {
        return Err(M);
    }
    if rp.str_at("action") != res.str_at("action") {
        return Err(M);
    }
    // Pass 0: structural 1-to-1 key pairing
    let empty: Vec<Value> = Vec::new();
    let rl = res.arr_at("reservations").unwrap_or(&empty);
    let sl = rp.arr_at("settlements").unwrap_or(&empty);
    if sl.len() != rl.len() {
        return Err(M);
    }
    let mut pairs: Vec<(&Value, &Value)> = Vec::new();
    let mut seen: Vec<LineKey> = Vec::new();
    for s in sl {
        let k = set_key(s);
        if seen.contains(&k) {
            return Err(M);
        }
        let r = rl.iter().find(|r| res_key(r) == k).ok_or(M)?;
        seen.push(k);
        pairs.push((s, r));
    }
    let qk = |r: &Value| {
        format!(
            "{}|{}|{}|{}",
            r.str_at("quota_kind").unwrap_or(""),
            r.str_at("resource").unwrap_or(""),
            r.str_at("unit").unwrap_or(""),
            r.str_at("window").unwrap_or("")
        )
    };
    let actual = |r: &Value| -> Option<u128> {
        req.actual_quota_usage.and_then(|a| a.get(&qk(r))).and_then(|v| match v {
            Value::Int(i) => Some(*i as u128),
            Value::Str(s) => parse_u64_str(s).map(|x| x as u128),
            _ => None,
        })
    };
    if let Some(Value::Obj(a)) = req.actual_quota_usage {
        if a.keys().any(|k| !rl.iter().any(|r| &qk(r) == k)) {
            return Err(M);
        }
    }
    // Pass 1: global overrun
    for (s, r) in &pairs {
        let reserved = amt(r, "amount").ok_or(M)?;
        if amt(s, "settled").ok_or(M)? > reserved || actual(r).map(|a| a > reserved).unwrap_or(false) {
            return Err("QUOTA_EXCEEDED");
        }
    }
    // Pass 2: exact arithmetic and meter conservation
    for (s, r) in &pairs {
        let reserved = amt(r, "amount").ok_or(M)?;
        let (sr, st, rel) = (amt(s, "reserved").ok_or(M)?, amt(s, "settled").ok_or(M)?, amt(s, "released").ok_or(M)?);
        if sr != reserved || st + rel != reserved {
            return Err(M);
        }
        if outcome == "uncertain" && rel != 0 {
            return Err(M);
        }
        if outcome != "uncertain" && actual(r).map(|a| a != st).unwrap_or(false) {
            return Err(M);
        }
        // own / row lines of one quota meter the same effect
        if pairs.iter().any(|(s2, r2)| qk(r2) == qk(r) && amt(s2, "settled") != Some(st)) {
            return Err(M);
        }
    }
    // receipt-first persistence, then ONE atomic settlement entry
    j.receipt_store.insert(receipt_sha.clone(), env.clone());
    let lines: Vec<Value> = pairs
        .iter()
        .map(|(s, r)| {
            let mut v = vec![
                ("account", r.get("account").cloned().unwrap_or(Value::Null)),
                ("grant_id", r.get("grant_id").cloned().unwrap_or(Value::Null)),
                ("quota_kind", r.get("quota_kind").cloned().unwrap_or(Value::Null)),
                ("resource", r.get("resource").cloned().unwrap_or(Value::Null)),
                ("unit", r.get("unit").cloned().unwrap_or(Value::Null)),
                ("window", r.get("window").cloned().unwrap_or(Value::Null)),
                ("bucket_id", r.get("bucket_id").cloned().unwrap_or(Value::Null)),
                ("settled", s.get("settled").cloned().unwrap_or(Value::Null)),
                ("released", s.get("released").cloned().unwrap_or(Value::Null)),
            ];
            if let Some(o) = r.get("row_ordinal") {
                v.push(("row_ordinal", o.clone()));
            }
            obj(v)
        })
        .collect();
    let mut body = vec![
        ("invocation_id", Value::s(inv_id)),
        ("grant_id", Value::s(gid)),
        ("outcome", Value::s(outcome)),
        ("receipt_sha256", Value::s(&receipt_sha)),
        ("recorded_at", rp.get("recorded_at").cloned().unwrap_or(Value::Int(0))),
        ("settlements", Value::Arr(lines)),
    ];
    if res.bool_at("single_use") == Some(true) && prior.is_none() {
        body.push(("single_use_consumed", Value::Bool(true)));
        body.push(("use_txid", res.get("use_txid").cloned().unwrap_or(Value::Null)));
        body.push(("closes_grant_id", Value::s(gid)));
    }
    j.append(cfg, "settlement", obj(body))?;
    Ok(Commit::Settled)
}
