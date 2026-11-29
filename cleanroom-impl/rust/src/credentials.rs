//! Verifiable credentials (SPEC-05 §4), general notary acts (§5) and release records (§7).
//!
//! Each verifier runs its deterministic order (`SL-CONT-010`, §5 item 3) over one consistent
//! chain observation. `log_tracked` lifecycles delegate to [`crate::logs::verify_log_tracked`].
//! Origin-bound paths call the shared `origin::verify_origin_and_status` interface only.

use crate::chain::{self, Chain, SealState};
use crate::hash::{content_addr, hex, object_id, tagged, typed_digest, H32};
use crate::issuer::{verify_issuer_role_at_height, IssuerCheck};
use crate::journal::{subj_id, subj_seal, Journal};
use crate::json::{jcs, Map, Value};
use crate::logs::{self, LogPolicy, TrackedItem};
use crate::names::{self, ResolveOpts, Resolved};
use crate::origin::{self, OriginOpts};
use crate::script::Frame;
use crate::verifier::{Code, VCfg};
use crate::wire;

/// `OP_RETURN` actions (registry/opreturn-actions.json) used by this module.
const ACT_NOTARY_ANCHOR: u8 = 0x04;
const ACT_NOTARY_WITHDRAW: u8 = 0x05;
const ACT_SIGNED_FORM_ANCHOR: u8 = 0x09;
const ACT_CRED_WITHDRAW: u8 = 0x0a;

/// `target_id = H_tag("seallink-artifact-id/1", JCS({"digest", "scheme"}))`, `params` excluded.
pub fn artifact_target_id(ai: &Value) -> H32 {
    let mut m = Map::new();
    m.insert("digest".into(), ai.get("digest").cloned().unwrap_or(Value::Null));
    m.insert("scheme".into(), ai.get("scheme").cloned().unwrap_or(Value::Null));
    tagged("seallink-artifact-id/1", &jcs(&Value::Obj(m)))
}

#[derive(Clone, Debug, Default)]
pub struct CredentialArgs<'a> {
    pub anchor_txid: Option<&'a str>,
    /// Verifier-supported `credential_kind` list; `None` = every kind is supported.
    pub supported_kinds: Option<&'a Value>,
    /// Subject origin bundle (`subject.mode = "origin"`, or a rebound `subject.name_pin`).
    pub origin_bundle: Option<&'a Value>,
    /// Issuer origin bundle (resolves a pending `0x13` on the issuer lineage).
    pub issuer_origin_bundle: Option<&'a Value>,
    pub withdrawal_doc: Option<&'a Value>,
    pub log_ctx: Option<&'a Value>,
    pub expected_log_id: Option<&'a str>,
    pub heartbeat_max_blocks: Option<u64>,
    pub required_depth: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct NotaryArgs<'a> {
    pub anchor_txid: Option<&'a str>,
    /// Notary origin bundle (resolves a pending `0x13` on the notary lineage).
    pub origin_bundle: Option<&'a Value>,
    pub withdrawal_doc: Option<&'a Value>,
    pub log_ctx: Option<&'a Value>,
    pub expected_log_id: Option<&'a str>,
    pub heartbeat_max_blocks: Option<u64>,
    pub required_depth: Option<u64>,
    /// `parent.delegate.notary_name` when configured.
    pub expected_notary_name: Option<&'a str>,
    /// `parent.delegate.notaries[]` exact `NamePin` membership.
    pub allowed_notaries: Option<&'a Value>,
    /// `{parent_grant_id, child_grant_id, ordinal}` required by a parent grant.
    pub expected_child_binding: Option<&'a Value>,
    /// Optional `seallink-contract/1` cross-checked against a `contract-ruling`.
    pub contract_obj: Option<&'a Value>,
}

#[derive(Clone, Debug, Default)]
pub struct ReleaseArgs<'a> {
    pub anchor_txid: Option<&'a str>,
    pub origin_bundle: Option<&'a Value>,
    pub log_ctx: Option<&'a Value>,
    pub expected_log_id: Option<&'a str>,
    pub heartbeat_max_blocks: Option<u64>,
    pub required_depth: Option<u64>,
}

/// A verified credential / notary act / release.
#[derive(Clone, Debug)]
pub struct Verified {
    /// `id = object_id(payload)` (hex).
    pub id: String,
    pub lifecycle: String,
    /// `h_anchor` (`0x09` / `0x04` confirmation height, or `h_cp` for `log_tracked`).
    pub h_anchor: u64,
    pub issuer: Resolved,
}

fn eff_depth(cfg: &VCfg, required_depth: Option<u64>) -> u64 {
    required_depth.unwrap_or(1).max(cfg.operator_min_depth).max(1)
}

/// Presenter-supplied confirmed signed-form anchor committing `content_addr(obj)`.
fn anchor_height(cfg: &VCfg, c: &Value, txid: Option<&str>, action: u8, ca: &H32, depth: u64) -> Result<u64, Code> {
    const M: Code = "CRED_ANCHOR_MISSING";
    let ch = Chain::new(c);
    let txid = txid.ok_or(M)?;
    let tx = ch.tx(txid).ok_or(M)?;
    let h = ch.confirmed_height(txid).ok_or(M)?;
    match chain::single_slnk_frame(cfg, tx)? {
        Some(Frame::Known {
            action: a, commitment, ..
        }) if a == action && commitment == *ca => {}
        _ => return Err(M),
    }
    if ch.depth_of(h) < depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT");
    }
    Ok(h)
}

fn chain_pin(cfg: &VCfg, c: &Value, p: &Value) -> Result<(), Code> {
    if p.str_at("network") != Some(cfg.pinned_network.as_str()) || p.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return Err("CHAIN_MISMATCH");
    }
    chain::check_chain_observation(cfg, c, cfg.risk_class)
}

/// A persisted durable closure cause as a refusal code.
fn closure_code(cause: &str) -> Code {
    match cause {
        "SEAL_SPENT" => "SEAL_SPENT",
        "NAME_ROLE_CHANGED" => "NAME_ROLE_CHANGED",
        "SUBJECT_ENDED" => "SUBJECT_ENDED",
        "CRED_ISSUER_CLOSED" => "CRED_ISSUER_CLOSED",
        "GRANT_CLOSED" => "GRANT_CLOSED",
        "LOG_COMPROMISED" => "LOG_COMPROMISED",
        _ => "CRED_REVOKED_FOR_CAUSE",
    }
}

/// Issuer `link.<role>` history walk, policy match, signature and `0x0b` cutoff. A supplied
/// origin bundle of the issuer is consulted only when its lineage carries a `0x13` rebind that
/// cannot be judged without it (L-29).
#[allow(clippy::too_many_arguments)]
fn issuer_role(
    cfg: &VCfg,
    c: &Value,
    pin: &Value,
    role: &str,
    at_tip: bool,
    h_anchor: u64,
    env: &Value,
    bundle: Option<&Value>,
    journal: &mut Option<&mut Journal>,
) -> Result<Resolved, Code> {
    let mut chk = IssuerCheck {
        issuer_pin: pin,
        role,
        resolve_at_tip: at_tip,
        anchor_height: h_anchor,
        rebind_resolved: false,
    };
    match verify_issuer_role_at_height(cfg, c, &chk, Some(env), journal.as_deref_mut()) {
        Err("ORIGIN_STATUS_INCOMPLETE") if bundle.is_some() => {
            let opts = OriginOpts {
                at_height: if at_tip { None } else { Some(h_anchor) },
                at_time: None,
                historical_existence_only: !at_tip,
                ..Default::default()
            };
            let view = origin::verify_origin_and_status(cfg, c, bundle.unwrap(), journal.as_deref_mut(), &opts)?;
            if Some(view.name.as_str()) != pin.str_at("name") {
                return Err("ORIGIN_BINDING_INVALID");
            }
            chk.rebind_resolved = true;
            verify_issuer_role_at_height(cfg, c, &chk, Some(env), journal.as_deref_mut())
        }
        r => r,
    }
}

/// Lifecycle step shared by all three object types: `0x09` / `0x04` anchor or `0x14` log.
#[allow(clippy::too_many_arguments)]
fn anchor_or_log(
    cfg: &VCfg,
    c: &Value,
    env: &Value,
    p: &Value,
    issuer: &Value,
    role: &str,
    key_prefix: &str,
    action: u8,
    anchor_txid: Option<&str>,
    log_ctx: Option<&Value>,
    expected_log_id: Option<&str>,
    heartbeat_max_blocks: Option<u64>,
    required_depth: Option<u64>,
    journal: &mut Option<&mut Journal>,
) -> Result<u64, Code> {
    let ca = content_addr(env);
    if p.str_at("lifecycle") == Some("log_tracked") {
        let item = TrackedItem {
            role,
            log_id: p.str_at("log_id").ok_or("CHAIN_FRAME_INVALID")?,
            issuer,
            content_addr: ca,
            denial_key: format!("{}:{}|*", key_prefix, hex(&object_id(env))),
        };
        let pol = LogPolicy {
            expected_log_id,
            heartbeat_max_blocks,
            allow_reinstatement: cfg.allow_reinstatement,
            required_depth,
        };
        Ok(logs::verify_log_tracked(cfg, c, &item, log_ctx, &pol, journal.as_deref_mut())?.h_cp)
    } else {
        anchor_height(cfg, c, anchor_txid, action, &ca, eff_depth(cfg, required_depth))
    }
}

/// Persisted journal closure of the object, then (revocable) the on-chain seal state with the
/// for-cause withdrawal attribution (`withdraw_action` = `0x0a` credentials / `0x05` acts).
#[allow(clippy::too_many_arguments)]
fn closure_and_seal(
    cfg: &VCfg,
    c: &Value,
    id: &str,
    seal: Option<&Value>,
    withdraw_action: u8,
    withdrawal_doc: Option<&Value>,
    required_depth: Option<u64>,
    journal: &mut Option<&mut Journal>,
) -> Result<(), Code> {
    if let Some(cl) = journal.as_deref().and_then(|j| j.id_closure("credential", id)) {
        return Err(closure_code(&cl.cause));
    }
    let seal = match seal {
        Some(s) => s,
        None => return Ok(()),
    };
    let ch = Chain::new(c);
    let (stxid, svout) = (
        seal.str_at("txid").ok_or("SEAL_UNAVAILABLE")?,
        seal.u64_at("vout").ok_or("SEAL_UNAVAILABLE")?,
    );
    if let Some(cl) = journal.as_deref().and_then(|j| j.seal_closure(stxid, svout)) {
        return Err(closure_code(&cl.cause));
    }
    match chain::seal_state(cfg, c, seal, eff_depth(cfg, required_depth))? {
        SealState::Unspent => Ok(()),
        SealState::Revoked => {
            let mut cause: Option<H32> = None;
            for (_sid, stx) in ch.spenders(stxid, svout) {
                if let Ok(Some(Frame::Known {
                    action, commitment, ..
                })) = chain::single_slnk_frame(cfg, stx)
                {
                    if action == withdraw_action {
                        cause = Some(commitment);
                    }
                }
            }
            match cause {
                Some(commitment) => {
                    // an off-chain cause record is optional; when presented it must be the one
                    // the on-chain frame commits to, for exactly this object
                    if let Some(doc) = withdrawal_doc {
                        wire::verify_fragment(cfg.reg, "schemas/credential.schema.json#/$defs/CredentialWithdrawal", doc)?;
                        if doc.str_at("credential_id") != Some(id)
                            || doc.str_at("genesis") != Some(cfg.pinned_genesis.as_str())
                            || typed_digest(doc) != commitment
                        {
                            return Err("CHAIN_FRAME_INVALID");
                        }
                    }
                    if let Some(j) = journal.as_deref_mut() {
                        j.close(cfg, subj_id("credential", id), "CRED_REVOKED_FOR_CAUSE", ch.now(), Some(ch.tip_height()))?;
                    }
                    Err("CRED_REVOKED_FOR_CAUSE")
                }
                None => {
                    if let Some(j) = journal.as_deref_mut() {
                        j.close(cfg, subj_seal(stxid, svout), "SEAL_SPENT", ch.now(), Some(ch.tip_height()))?;
                    }
                    Err("SEAL_SPENT")
                }
            }
        }
    }
}

/// `verify_credential(...)` — SPEC-05 §4.2 steps 1–8.
pub fn verify_credential(cfg: &VCfg, c: &Value, cred: &Value, a: &CredentialArgs, journal: Option<&mut Journal>) -> Result<Verified, Code> {
    let mut journal = journal;
    // 1. wire pipeline
    let wc = wire::WireCfg {
        expected_type: Some("seallink-credential/1"),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, cred)?;
    let p = cred.get("payload").ok_or("WIRE_MEMBER")?;
    // 2. supported credential_kind
    if let Some(kinds) = a.supported_kinds {
        let kind = p.str_at("credential_kind").unwrap_or("");
        if !kinds.as_arr().map(|l| l.iter().any(|k| k.as_str() == Some(kind))).unwrap_or(false) {
            return Err("WIRE_TYPE");
        }
    }
    // 3. chain / genesis
    chain_pin(cfg, c, p)?;
    let id = hex(&object_id(cred));
    let lifecycle = p.str_at("lifecycle").unwrap_or("").to_string();
    let revocable = lifecycle == "revocable";
    let issuer_pin = p.get("issuer").ok_or("WIRE_MEMBER")?;
    // 4. anchor (eternal / revocable) or 0x14 log inclusion + denial proof (log_tracked)
    let h_anchor = anchor_or_log(
        cfg,
        c,
        cred,
        p,
        issuer_pin,
        "cred",
        "cred",
        ACT_SIGNED_FORM_ANCHOR,
        a.anchor_txid,
        a.log_ctx,
        a.expected_log_id,
        a.heartbeat_max_blocks,
        a.required_depth,
        &mut journal,
    )?;
    // 5. subject: historical at h_anchor (eternal / log_tracked), live at tip (revocable)
    let subject = p.get("subject").ok_or("WIRE_MEMBER")?;
    match subject.str_at("mode") {
        Some("name") => {
            let pin = subject.get("name_pin").ok_or("NAME_NOT_FOUND")?;
            let name = pin.str_at("name").ok_or("NAME_NOT_FOUND")?;
            let mut opts = ResolveOpts {
                at_height: if revocable { None } else { Some(h_anchor) },
                expected_registration: pin.get("registration"),
                expected_owner_policy: pin.get("owner_policy"),
                require_writer: true,
                require_history: true,
                rebind_resolved: false,
                skip_expiry: false,
            };
            match names::resolve_name(cfg, c, name, &opts) {
                Err("ORIGIN_STATUS_INCOMPLETE") if a.origin_bundle.is_some() => {
                    // a rebound subject lineage: the verified origin decides which binding
                    // the pinned name carries at the evaluation point (SL-ORIG-017)
                    let oo = OriginOpts {
                        at_height: opts.at_height,
                        at_time: None,
                        historical_existence_only: !revocable,
                        ..Default::default()
                    };
                    let view = origin::verify_origin_and_status(cfg, c, a.origin_bundle.unwrap(), journal.as_deref_mut(), &oo)?;
                    let reg_ok = pin.path_str("registration.txid") == Some(view.registration.0.as_str())
                        && pin.path_u64("registration.vout") == Some(view.registration.1);
                    if view.name != name || !reg_ok || pin.get("owner_policy").map(|o| jcs(o) != jcs(&view.owner_policy)).unwrap_or(true) {
                        return Err("ORIGIN_BINDING_INVALID");
                    }
                    opts.rebind_resolved = true;
                    names::resolve_name(cfg, c, name, &opts)?;
                }
                r => {
                    r?;
                }
            }
        }
        Some("origin") => {
            let bundle = a.origin_bundle.ok_or("ORIGIN_UNVERIFIED")?;
            let oo = OriginOpts {
                at_height: if revocable { None } else { Some(h_anchor) },
                at_time: None,
                historical_existence_only: !revocable,
                ..Default::default()
            };
            let view = origin::verify_origin_and_status(cfg, c, bundle, journal.as_deref_mut(), &oo)?;
            if Some(view.origin_id.as_str()) != subject.str_at("origin_id") || (!revocable && view.h_origin > h_anchor) {
                return Err("ORIGIN_UNVERIFIED");
            }
        }
        _ => {}
    }
    // 6. issuer link.cred + 0x0b cutoff
    let issuer = issuer_role(cfg, c, issuer_pin, "cred", revocable, h_anchor, cred, a.issuer_origin_bundle, &mut journal)?;
    // 7. height window and calendar window
    let ch = Chain::new(c);
    let tip = ch.tip_height();
    let nb = p.u64_at("not_before_height").unwrap_or(0);
    if tip < nb || p.u64_at("not_after_height").map(|na| tip >= na).unwrap_or(false) {
        return Err("CRED_WINDOW_CLOSED");
    }
    if p.u64_at("not_after_unix").map(|na| chain::decision_now(c) >= na).unwrap_or(false) {
        return Err("CRED_WINDOW_CLOSED");
    }
    // 8. persisted closure, then the revocable seal
    let seal = if revocable { p.get("revocation_seal") } else { None };
    closure_and_seal(cfg, c, &id, seal, ACT_CRED_WITHDRAW, a.withdrawal_doc, a.required_depth, &mut journal)?;
    Ok(Verified {
        id,
        lifecycle,
        h_anchor,
        issuer,
    })
}

/// `verify_notary_act(...)` — SPEC-05 §5 item 3 steps 1–5.
pub fn verify_notary_act(cfg: &VCfg, c: &Value, act: &Value, a: &NotaryArgs, journal: Option<&mut Journal>) -> Result<Verified, Code> {
    let mut journal = journal;
    // 1. wire pipeline (+ act-kind cross-fields) and network / genesis
    let wc = wire::WireCfg {
        expected_type: Some("seallink-notary/1"),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, act)?;
    let p = act.get("payload").ok_or("WIRE_MEMBER")?;
    let details = p.get("details").ok_or("WIRE_MEMBER")?;
    let kind = p.str_at("act_kind").unwrap_or("");
    if kind == "artifact-notarization" {
        let want = details.get("artifact_identity").map(|ai| hex(&artifact_target_id(ai)));
        if want.as_deref() != p.str_at("target_sha256") {
            return Err("WIRE_MEMBER");
        }
    }
    if kind == "contract-ruling" {
        if let Some(co) = a.contract_obj {
            let cw = wire::WireCfg {
                expected_type: Some("seallink-contract/1"),
                ..cfg.wire()
            };
            wire::verify_object_wire(&cw, co)?;
            if Some(hex(&object_id(co)).as_str()) != details.str_at("contract_id") {
                return Err("CONTRACT_ID_MISMATCH");
            }
            let n = crate::hash::payload_of(co).arr_at("clause_commitments").map(|x| x.len() as u64).unwrap_or(0);
            if let Some(idx) = details.arr_at("disclosed_clause_indices") {
                if idx.iter().any(|i| i.as_u64().map(|x| x >= n).unwrap_or(true)) {
                    return Err("WIRE_INTEGER"); // L-23
                }
            }
        }
    }
    chain_pin(cfg, c, p)?;
    let id = hex(&object_id(act));
    let lifecycle = p.str_at("lifecycle").unwrap_or("").to_string();
    let revocable = lifecycle == "revocable";
    let pin = p.get("notary").ok_or("WIRE_MEMBER")?;
    // 2. 0x04 anchor or 0x14 log
    let h_anchor = anchor_or_log(
        cfg,
        c,
        act,
        p,
        pin,
        "notary",
        "act",
        ACT_NOTARY_ANCHOR,
        a.anchor_txid,
        a.log_ctx,
        a.expected_log_id,
        a.heartbeat_max_blocks,
        a.required_depth,
        &mut journal,
    )?;
    // 3. link.notary + 0x0b cutoff
    let issuer = issuer_role(cfg, c, pin, "notary", revocable, h_anchor, act, a.origin_bundle, &mut journal)?;
    // 4. persisted closure, then the revocable notary seal
    let seal = if revocable { p.get("notary_seal") } else { None };
    closure_and_seal(cfg, c, &id, seal, ACT_NOTARY_WITHDRAW, a.withdrawal_doc, a.required_depth, &mut journal)?;
    // 5. parent-grant requirements
    const N: Code = "NOTARY_REQUIRED";
    if let Some(name) = a.expected_notary_name {
        if pin.str_at("name") != Some(name) {
            return Err(N);
        }
    }
    if let Some(allowed) = a.allowed_notaries {
        let mut np = Map::new();
        for k in ["name", "owner_policy", "registration"] {
            np.insert(k.to_string(), pin.get(k).cloned().unwrap_or(Value::Null));
        }
        let me = jcs(&Value::Obj(np));
        if !allowed.as_arr().map(|l| l.iter().any(|x| jcs(x) == me)).unwrap_or(false) {
            return Err(N);
        }
    }
    if let Some(b) = a.expected_child_binding {
        let ok = kind == "child-within-parent"
            && ["parent_grant_id", "child_grant_id", "ordinal"]
                .iter()
                .all(|k| b.get(k).is_some() && b.get(k).map(jcs) == details.get(k).map(jcs));
        if !ok {
            return Err(N);
        }
    }
    Ok(Verified {
        id,
        lifecycle,
        h_anchor,
        issuer,
    })
}

/// `verify_release(...)` — SPEC-05 §7.
pub fn verify_release(cfg: &VCfg, c: &Value, rel: &Value, a: &ReleaseArgs, journal: Option<&mut Journal>) -> Result<Verified, Code> {
    let mut journal = journal;
    let wc = wire::WireCfg {
        expected_type: Some("seallink-release/1"),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, rel)?;
    let p = rel.get("payload").ok_or("WIRE_MEMBER")?;
    let want = p.get("artifact_identity").map(|ai| hex(&artifact_target_id(ai)));
    if want.as_deref() != p.str_at("target_sha256") {
        return Err("WIRE_MEMBER");
    }
    chain_pin(cfg, c, p)?;
    let id = hex(&object_id(rel));
    let lifecycle = p.str_at("lifecycle").unwrap_or("").to_string();
    let pin = p.get("issuer").ok_or("WIRE_MEMBER")?;
    let h_anchor = anchor_or_log(
        cfg,
        c,
        rel,
        p,
        pin,
        "release",
        "rel",
        ACT_SIGNED_FORM_ANCHOR,
        a.anchor_txid,
        a.log_ctx,
        a.expected_log_id,
        a.heartbeat_max_blocks,
        a.required_depth,
        &mut journal,
    )?;
    let issuer = issuer_role(cfg, c, pin, "release", false, h_anchor, rel, a.origin_bundle, &mut journal)?;
    Ok(Verified {
        id,
        lifecycle,
        h_anchor,
        issuer,
    })
}
