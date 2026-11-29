//! N-party contracts: symmetric assent, termination statements, violation verdicts
//! (SPEC-05 §2–§3).

use crate::chain::{self, single_slnk_frame, Chain};
use crate::guardian::{self, Eval};
use crate::hash::{content_addr, hex, object_id, signing_digest};
use crate::issuer;
use crate::journal::Journal;
use crate::json::{jcs, Map, Value};
use crate::merkle;
use crate::names::{self, ResolveOpts};
use crate::origin::{self, OriginOpts};
use crate::script::Frame;
use crate::sets::{bound_origin_id, Present};
use crate::verifier::{Code, VCfg};
use crate::wire::{self, verify_sigset, SigCtx, WireCfg};

pub const MAX_ASSENT_TTL: u64 = 259_200;

fn wire_typed(cfg: &VCfg, obj: &Value, ty: &'static str) -> Result<(), Code> {
    let wc = WireCfg {
        expected_type: Some(ty),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, obj).map(|_| ())
}

fn chain_pin(cfg: &VCfg, payload: &Value) -> Result<(), Code> {
    if payload.str_at("network") != Some(cfg.pinned_network.as_str()) || payload.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return Err("CHAIN_MISMATCH");
    }
    Ok(())
}

pub fn contract_id(contract: &Value) -> String {
    hex(&object_id(contract))
}

fn bundle_by_oid<'a>(p: &Present<'a>, oid: &str) -> Option<&'a Value> {
    if let Some(b) = p.origin_bundle {
        if b.get("origin").map(|o| hex(&object_id(o)) == oid).unwrap_or(false) {
            return Some(b);
        }
    }
    p.origin_bundles_by_oid.and_then(|m| m.get(oid))
}

/// A confirmed frame of `action` committing `commitment` in tx `txid`; returns its height.
pub fn frame_commits(cfg: &VCfg, c: &Value, txid: &str, actions: &[u8], commitment: &str) -> Option<u64> {
    let ch = Chain::new(c);
    let h = ch.confirmed_height(txid)?;
    match single_slnk_frame(cfg, ch.tx(txid)?) {
        Ok(Some(Frame::Known { action, commitment: cm, .. })) if actions.contains(&action) && hex(&cm) == commitment => Some(h),
        _ => None,
    }
}

#[derive(Default, Clone, Copy)]
pub struct AssentOpts<'a> {
    pub anchor_height: Option<u64>,
    pub anchor_time: Option<u64>,
    pub assent_anchor_txid: Option<&'a str>,
    pub assent_batch_proof: Option<&'a Value>,
    pub contract_anchor_txid: Option<&'a str>,
}

/// `verify_assent` for `target_type = "seallink-contract/1"`.
pub fn verify_assent(
    cfg: &VCfg,
    c: &Value,
    journal: &mut Option<&mut Journal>,
    assent: &Value,
    contract: &Value,
    o: &AssentOpts,
    p: &Present,
) -> Result<(), Code> {
    const A: Code = "CONTRACT_ASSENT_INVALID";
    wire_typed(cfg, assent, "seallink-assent/1")?;
    wire_typed(cfg, contract, "seallink-contract/1")?;
    let payload = assent.get("payload").ok_or("WIRE_MEMBER")?;
    chain_pin(cfg, payload)?;
    chain_pin(cfg, contract)?;
    if payload.str_at("target_type") != Some("seallink-contract/1") || payload.str_at("target_id") != Some(contract_id(contract).as_str()) {
        return Err(A);
    }
    let party = contract
        .arr_at("parties")
        .and_then(|ps| ps.iter().find(|x| x.str_at("party_id") == payload.str_at("party_id")))
        .ok_or(A)?;
    if party.str_at("role") != payload.str_at("party_role") {
        return Err(A);
    }
    // freshness against the anchor block time (anchored) or the decision clock (live)
    let t = match (o.anchor_height, o.anchor_time) {
        (Some(_), None) => return Err("CHAIN_FRAME_INVALID"),
        (_, Some(t)) => t,
        (None, None) => chain::decision_now(c),
    };
    let (iat, exp) = (payload.u64_at("issued_at").unwrap_or(0), payload.u64_at("expires_at").unwrap_or(0));
    if !(iat <= t && t < exp) || exp - iat > MAX_ASSENT_TTL || t - iat > MAX_ASSENT_TTL {
        return Err(A);
    }
    let tip = c.u64_at("tip_height").unwrap_or(0);
    let eval_h = o.anchor_height.unwrap_or(tip);
    let eval = match o.anchor_height {
        Some(h) => Eval::Height(h),
        None => Eval::Tip,
    };
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: false,
    };
    if let Some(woid) = party.str_at("ward_origin_id") {
        // ---- ward party ------------------------------------------------------------------
        let bundle = bundle_by_oid(p, woid).or(p.origin_bundle).ok_or("ORIGIN_UNVERIFIED")?;
        let oo = OriginOpts {
            at_height: o.anchor_height,
            at_time: o.anchor_time,
            ..Default::default()
        };
        let view = origin::verify_origin_and_status(cfg, c, bundle, journal.as_deref_mut(), &oo).map_err(|e| match e {
            // an invalid bundle never yields a verified ward
            "WIRE_MEMBER" | "WIRE_TYPE" | "WIRE_SIGNATURE" | "WIRE_KEY" | "CRED_ANCHOR_MISSING" => "ORIGIN_UNVERIFIED",
            o => o,
        })?;
        if view.origin_id != woid {
            return Err("ORIGIN_UNVERIFIED");
        }
        let pin = party.get("name_pin").ok_or(A)?;
        if pin.str_at("name") != Some(view.name.as_str())
            || pin.path_str("registration.txid") != Some(view.registration.0.as_str())
            || pin.path_u64("registration.vout") != Some(view.registration.1)
        {
            return Err("ORIGIN_BINDING_INVALID");
        }
        if view.capacity != "ward" {
            // adult capacity against a ward-mode party (no static signing_policy)
            return Err(A);
        }
        if !payload.has("guardian_context") || !assent.has("guardian_approvals") {
            return Err("WARD_AUTONOMOUS_FORBIDDEN");
        }
        guardian::verify_guardian_approvals(cfg, c, journal, &view, assent, &view.name, eval, None)?;
        if let Some(pn) = payload.str_at("party_name") {
            if pn != view.name {
                return Err(A);
            }
        }
        if let Some(h_anchor) = o.anchor_height {
            // mandatory on-chain ward assent binding at or before h_anchor
            let ca = hex(&content_addr(assent));
            let mut bound = false;
            if let (Some(ao), Some(ctx)) = (contract.get("assent_output"), o.contract_anchor_txid) {
                let ch = Chain::new(c);
                let spent = ch
                    .spenders(ao.str_at("txid").unwrap_or(""), ao.u64_at("vout").unwrap_or(0))
                    .iter()
                    .any(|(id, _)| *id == ctx);
                if spent && frame_commits(cfg, c, ctx, &[0x07], &contract_id(contract)).map(|h| h <= h_anchor).unwrap_or(false) {
                    bound = true;
                }
            }
            if !bound {
                if let Some(atx) = o.assent_anchor_txid {
                    if let Some(h) = frame_commits(cfg, c, atx, &[0x01], &ca) {
                        bound = h <= h_anchor;
                    } else if let Some(bp) = o.assent_batch_proof {
                        if bp.str_at("leaf_digest") == Some(ca.as_str()) {
                            if let Some(root) = merkle::verify_wire_proof(bp) {
                                bound = frame_commits(cfg, c, atx, &[0x02], &hex(&root)).map(|h| h <= h_anchor).unwrap_or(false);
                            }
                        }
                    }
                }
            }
            if !bound {
                return Err(A);
            }
        }
    } else {
        // ---- autonomous party ----------------------------------------------------------
        let sp = party.get("signing_policy").ok_or(A)?;
        if assent.has("guardian_approvals") || payload.has("guardian_context") {
            return Err("GUARDIAN_QUORUM_UNMET");
        }
        if let Some(pin) = party.get("name_pin") {
            let name = pin.str_at("name").unwrap_or("");
            if let Some(pn) = payload.str_at("party_name") {
                if pn != name {
                    return Err(A);
                }
            }
            let opts = ResolveOpts {
                at_height: o.anchor_height,
                expected_registration: pin.get("registration"),
                expected_owner_policy: pin.get("owner_policy"),
                require_writer: true,
                require_history: true,
                rebind_resolved: p.origin_bundle.is_some() || p.origin_bundles_by_oid.is_some(),
                skip_expiry: false,
            };
            let r = names::resolve_name(cfg, c, name, &opts)?;
            // history-based origin detection: a ward may not masquerade as an autonomous party
            if let Some(oid) = bound_origin_id(c, &r) {
                let bundle = bundle_by_oid(p, &oid).ok_or("ORIGIN_UNVERIFIED")?;
                let oo = OriginOpts {
                    at_height: o.anchor_height,
                    at_time: o.anchor_time,
                    ..Default::default()
                };
                let view = origin::verify_origin_and_status(cfg, c, bundle, journal.as_deref_mut(), &oo)?;
                if view.name != r.name || view.registration != (r.reg_txid.clone(), r.reg_vout) || jcs(&view.owner_policy) != jcs(r.owner_policy()) {
                    return Err("ORIGIN_BINDING_INVALID");
                }
                if view.capacity == "ward" {
                    return Err("WARD_AUTONOMOUS_FORBIDDEN");
                }
            }
            let recent = None;
            let pol = names::resolve_role_policy(cfg, &r, "grant", Some(sp), recent, None).map_err(|_| A)?;
            if let Some(hc) = issuer::compromise_cutoff(cfg, &r, "grant", &pol) {
                if eval_h >= hc {
                    return Err("CRED_ISSUER_CLOSED");
                }
            }
        }
        let ss = assent.get("signatures").ok_or("WIRE_SIGNATURE")?;
        if ss.get("policy").map(|x| jcs(x) != jcs(sp)).unwrap_or(true) {
            return Err("WIRE_SIGNATURE");
        }
        if !verify_sigset(ss, &signing_digest(payload), &sctx) {
            return Err("WIRE_SIGNATURE");
        }
    }
    Ok(())
}

/// Full multi-party coverage: every `party_id` covered exactly once by a valid assent.
#[allow(clippy::too_many_arguments)]
pub fn verify_contract_assents(
    cfg: &VCfg,
    c: &Value,
    journal: &mut Option<&mut Journal>,
    assents: &[Value],
    contract: &Value,
    o: &AssentOpts,
    assent_anchors: Option<&Value>,
    p: &Present,
) -> Result<(), Code> {
    const A: Code = "CONTRACT_ASSENT_INVALID";
    wire_typed(cfg, contract, "seallink-contract/1")?;
    let parties = contract.arr_at("parties").ok_or("WIRE_MEMBER")?;
    let mut seen: Vec<&str> = Vec::new();
    for a in assents {
        let pid = a.path_str("payload.party_id").ok_or(A)?;
        if seen.contains(&pid) {
            return Err(A);
        }
        seen.push(pid);
    }
    if parties.iter().any(|x| !seen.contains(&x.str_at("party_id").unwrap_or(""))) || seen.len() != parties.len() {
        return Err(A);
    }
    for a in assents {
        let pid = a.path_str("payload.party_id").unwrap_or("");
        let mut oo = *o;
        if let Some(anc) = assent_anchors.and_then(|m| m.get(pid)) {
            match anc {
                Value::Str(s) => oo.assent_anchor_txid = Some(s.as_str()),
                Value::Obj(_) => {
                    oo.assent_anchor_txid = anc.str_at("txid").or(anc.str_at("anchor_txid"));
                    oo.assent_batch_proof = anc.get("batch_proof");
                }
                _ => {}
            }
        }
        verify_assent(cfg, c, journal, a, contract, &oo, p).map_err(|e| match e {
            "WIRE_SIGNATURE" => A,
            o => o,
        })?;
    }
    Ok(())
}

fn one_of_one(k: &str) -> Value {
    let mut m = Map::new();
    m.insert("m".into(), Value::Int(1));
    m.insert("pks".into(), Value::Arr(vec![Value::s(k)]));
    Value::Obj(m)
}

/// `verify_termination` (SPEC-05 §2.3 item 3).
pub fn verify_termination(
    cfg: &VCfg,
    c: &Value,
    journal: &mut Option<&mut Journal>,
    termination: &Value,
    contract: &Value,
    spend_txid: Option<&str>,
    p: &Present,
) -> Result<(), Code> {
    const S: Code = "WIRE_SIGNATURE";
    wire_typed(cfg, termination, "seallink-termination/1")?;
    wire_typed(cfg, contract, "seallink-contract/1")?;
    let payload = termination.get("payload").ok_or("WIRE_MEMBER")?;
    chain_pin(cfg, payload)?;
    if payload.str_at("contract_id") != Some(contract_id(contract).as_str()) {
        return Err("CONTRACT_ID_MISMATCH");
    }
    let branch = payload.str_at("termination_branch").unwrap_or("");
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: false,
    };
    let digest = signing_digest(payload);
    if termination.has("guardian_approvals") {
        if branch == "arbiter" {
            return Err(S);
        }
        let gc = payload.get("guardian_context").ok_or(S)?;
        let oid = gc.str_at("origin_id").unwrap_or("");
        let party = contract
            .arr_at("parties")
            .and_then(|ps| ps.iter().find(|x| x.str_at("ward_origin_id") == Some(oid)))
            .ok_or(S)?;
        let _ = party;
        let bundle = bundle_by_oid(p, oid).ok_or("ORIGIN_UNVERIFIED")?;
        let view = origin::verify_origin_and_status(cfg, c, bundle, journal.as_deref_mut(), &OriginOpts::default())?;
        if view.capacity != "ward" {
            return Err("GUARDIAN_QUORUM_UNMET");
        }
        guardian::verify_guardian_approvals(cfg, c, journal, &view, termination, &view.name, Eval::Tip, None)?;
    } else {
        let ss = termination.get("signatures").ok_or(S)?;
        let pol = ss.get("policy").ok_or(S)?;
        let allowed: Vec<Value> = if branch == "arbiter" {
            let mut v = Vec::new();
            if let Some(a) = contract.get("arbiter_signing_policy") {
                v.push(a.clone());
            }
            if let Some(k) = contract.path_str("moderation.moderator_key") {
                v.push(one_of_one(k));
            }
            v
        } else {
            contract
                .arr_at("parties")
                .map(|ps| ps.iter().filter_map(|x| x.get("signing_policy").cloned()).collect())
                .unwrap_or_default()
        };
        if !allowed.iter().any(|a| jcs(a) == jcs(pol)) {
            return Err(S);
        }
        if !verify_sigset(ss, &digest, &sctx) {
            return Err(S);
        }
    }
    // The 0x08 frame travels inside the confirmed contract-seal spend. SPEC-GAPS G-026: the
    // admit vectors present a `spend_txid` transaction without any inputs, so seal-spend linkage
    // cannot be required; only the frame commitment is checked.
    // `spend_txid` itself is optional evidence (d13-m10-termination-by-contract-arbiter-admit).
    match spend_txid {
        None => Ok(()),
        Some(st) if frame_commits(cfg, c, st, &[0x08], &hex(&digest)).is_some() => Ok(()),
        Some(_) => Err("CHAIN_FRAME_INVALID"),
    }
}

/// `verify_verdict` (SPEC-05 §3): moderator-signed chained violation verdict.
pub fn verify_verdict(cfg: &VCfg, c: &Value, verdict: &Value, contract: &Value, anchor_txid: Option<&str>, prev: Option<&Value>) -> Result<(), Code> {
    const T: Code = "CONTRACT_TERMS_MISMATCH";
    wire_typed(cfg, verdict, "seallink-verdict/1")?;
    wire_typed(cfg, contract, "seallink-contract/1")?;
    let payload = verdict.get("payload").ok_or("WIRE_MEMBER")?;
    chain_pin(cfg, payload)?;
    if payload.str_at("contract_id") != Some(contract_id(contract).as_str()) {
        return Err("CONTRACT_ID_MISMATCH");
    }
    let md = contract.get("moderation").ok_or(T)?;
    if payload.str_at("rules_sha256") != md.str_at("rules_sha256") {
        return Err(T);
    }
    let ss = verdict.get("signatures").ok_or("WIRE_SIGNATURE")?;
    let want = one_of_one(md.str_at("moderator_key").unwrap_or(""));
    if ss.get("policy").map(|x| jcs(x) != jcs(&want)).unwrap_or(true) {
        return Err("WIRE_SIGNATURE");
    }
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: false,
    };
    let digest = signing_digest(payload);
    if !verify_sigset(ss, &digest, &sctx) {
        return Err("WIRE_SIGNATURE");
    }
    let ordinal = payload.u64_at("ordinal").unwrap_or(0);
    if ordinal >= 2 {
        let pv = prev.ok_or(T)?;
        wire_typed(cfg, pv, "seallink-verdict/1")?;
        if payload.str_at("prev_verdict_id") != Some(hex(&object_id(pv)).as_str())
            || pv.path_u64("payload.ordinal") != Some(ordinal - 1)
            || pv.path_str("payload.contract_id") != payload.str_at("contract_id")
        {
            return Err(T);
        }
    }
    // the 0x03 anchor is optional evidence; when presented it must commit this verdict
    match anchor_txid {
        None => Ok(()),
        Some(tx) if frame_commits(cfg, c, tx, &[0x03], &hex(&digest)).is_some() => Ok(()),
        Some(_) => Err("CHAIN_FRAME_INVALID"),
    }
}
