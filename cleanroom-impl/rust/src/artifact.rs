//! `PROFILE-artifact-v1` §2 — Artifact Gatekeeper over `seallink-ticket/1` (optional module
//! `artifact-notarization`, `SL-ARTF-001..004`).
//!
//! The Gatekeeper is a policy layer on top of the core verifiers: releases go through
//! [`crate::credentials::verify_release`], notarizations through
//! [`crate::credentials::verify_notary_act`], and every `target:<target_id>|*` veto proof through
//! [`crate::logs::LogSession`]. Its own job is the closed `GatekeeperPolicy` (trusted notaries /
//! release issuers, `m`-of-`n` quorum, `release_floor`, deny-wins) and the mapping of core
//! refusals onto `TICKET_PROOF_INVALID` / `ARTIFACT_POLICY_DENIED`.
//!
//! Vector-forced choices are listed in `gaps/artifact.md` (`AT-xx`).

use crate::chain::{self, Chain};
use crate::credentials::{self, artifact_target_id, NotaryArgs, ReleaseArgs};
use crate::hash::{hex, is_hex64, object_id};
use crate::issuer::{verify_issuer_role_at_height, IssuerCheck};
use crate::journal::Journal;
use crate::json::{jcs, Map, Value};
use crate::logs::{Denial, LogSession, REVOCATION_TYPE};
use crate::verifier::{Code, VCfg};
use crate::wire;
use std::collections::BTreeSet;

const DENIED: Code = "ARTIFACT_POLICY_DENIED";
const INVALID: Code = "TICKET_PROOF_INVALID";

pub const TICKET_TYPE: &str = "seallink-ticket/1";
pub const POLICY_SCHEMA: &str = "schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy";

/// Outcome of an admitted ticket.
#[derive(Clone, Debug)]
pub struct TicketVerdict {
    /// Canonical `target_id` (hex).
    pub target_id: String,
    /// `id(seallink-release/1)` when a release was verified.
    pub release_id: Option<String>,
    /// Names of the trusted notaries whose notarization verified.
    pub notaries: Vec<String>,
    /// Trusted notaries proven absent-and-not-vetoing by an `absent_notary_proof`.
    pub absent_notaries: Vec<String>,
}

/// Map a core refusal raised while checking a ticket proof onto the Gatekeeper codes (AT-03).
/// Log compromise, `0x0b` issuer closure and chain mismatch propagate unconditionally; journal
/// faults and transient / incomplete observations keep their own code; an active denial, a
/// durable closure or a stale log head is a policy denial; everything else is an invalid proof.
fn map_proof(e: Code) -> Code {
    match e {
        "LOG_COMPROMISED" | "CRED_ISSUER_CLOSED" | "CHAIN_MISMATCH" => e,
        "JOURNAL_LOST" | "JOURNAL_FENCED" | "NAME_HISTORY_UNAVAILABLE" | "ORIGIN_STATUS_INCOMPLETE" | "CHAIN_UNHEALTHY"
        | "CHAIN_OBSERVATION_VOID" | "CHAIN_NODE_DISAGREEMENT" | "CHAIN_CLOCK_ERROR" | "CHAIN_TIP_STALE" => e,
        "LOG_ENTRY_REVOKED" | "CRED_REVOKED_FOR_CAUSE" | "SEAL_SPENT" | "CRED_WINDOW_CLOSED" => DENIED,
        _ => INVALID,
    }
}

/// `(name, registration)` identity of a pin: trust survives cold `owner_policy` rotation.
fn pin_key(pin: Option<&Value>) -> Option<String> {
    let p = pin?;
    Some(format!(
        "{}|{}:{}",
        p.str_at("name")?,
        p.path_str("registration.txid")?,
        p.path_u64("registration.vout")?
    ))
}

/// Re-key ticket proof members into the `log_ctx` container of `verify_log_tracked`.
fn log_ctx(src: &Value, keys: &[(&str, &str)]) -> Value {
    let mut m = Map::new();
    for (to, from) in keys {
        if let Some(v) = src.opt(from) {
            m.insert((*to).to_string(), v.clone());
        }
    }
    Value::Obj(m)
}

const NOTARIZATION_CTX: [(&str, &str); 10] = [
    ("checkpoint", "checkpoint"),
    ("checkpoint_txid", "checkpoint_txid"),
    ("batch_proof", "batch_proof"),
    ("checkpoints_proof", "checkpoints_proof"),
    ("head_checkpoint", "head_checkpoint"),
    ("head_checkpoint_txid", "head_checkpoint_txid"),
    ("predecessor_chain", "predecessor_chain"),
    ("smt_proof", "act_smt_proof"),
    ("state_record", "act_state_record"),
    ("state_record_inclusion", "act_state_inclusion"),
];

const RELEASE_CTX: [(&str, &str); 10] = [
    ("checkpoint", "release_checkpoint"),
    ("checkpoint_txid", "release_checkpoint_txid"),
    ("batch_proof", "release_batch_proof"),
    ("checkpoints_proof", "release_checkpoints_proof"),
    ("head_checkpoint", "release_head_checkpoint"),
    ("head_checkpoint_txid", "release_head_checkpoint_txid"),
    ("predecessor_chain", "release_predecessor_chain"),
    ("smt_proof", "release_smt_proof"),
    ("state_record", "release_state_record"),
    ("state_record_inclusion", "release_state_inclusion"),
];

/// The origin bundle (if any) whose active or candidate binding names `name` (AT-12).
fn bundle_for<'a>(bundles: Option<&'a Value>, name: Option<&str>) -> Option<&'a Value> {
    let name = name?;
    let binds = |b: &Value, key: &str| -> bool {
        b.get(key)
            .map(|x| crate::hash::payload_of(x).str_at("name") == Some(name))
            .unwrap_or(false)
    };
    let list = |b: &Value, key: &str| -> bool {
        b.arr_at(key)
            .map(|l| l.iter().any(|x| crate::hash::payload_of(x).str_at("name") == Some(name)))
            .unwrap_or(false)
    };
    bundles?
        .as_obj()?
        .values()
        .find(|b| binds(b, "name_binding") || list(b, "recovery_bindings") || list(b, "voluntary_rebind_bindings"))
}

/// Canonical artifact identity against `registry/artifact-schemes.json` (`SL-ARTF-002`): a
/// registered `decided` scheme with its digest pattern and fixed params, or a custom
/// reverse-DNS scheme.
pub fn check_artifact_identity(cfg: &VCfg, ai: &Value) -> Result<(), Code> {
    const M: Code = "WIRE_MEMBER";
    let reg = &cfg.reg.artifact_schemes;
    let scheme = ai.str_at("scheme").ok_or(M)?;
    let digest = ai.str_at("digest").ok_or(M)?;
    let matches = |pat: &str, s: &str| regex::Regex::new(pat).map(|r| r.is_match(s)).unwrap_or(false);
    let entry = reg.arr_at("schemes").and_then(|l| l.iter().find(|e| e.str_at("scheme") == Some(scheme)));
    match entry {
        Some(e) => {
            if e.str_at("status") != Some("decided") {
                return Err(M);
            }
            let ok = match e.str_at("digest_pattern") {
                Some(p) => matches(p, digest),
                None => is_hex64(digest),
            };
            if !ok {
                return Err(M);
            }
            if let Some(fp) = e.get("fixed_params") {
                if !ai.get("params").map(|p| jcs(p) == jcs(fp)).unwrap_or(false) {
                    return Err(M);
                }
            }
        }
        None => {
            let pat = reg.str_at("custom_scheme_regex").ok_or(M)?;
            if !matches(pat, scheme) || !is_hex64(digest) {
                return Err(M);
            }
        }
    }
    Ok(())
}

/// One trusted notarization of the ticket.
struct Present<'a> {
    tn: usize,
    entry: &'a Value,
    act: &'a Value,
    act_key: String,
}

fn verdict_is(act_payload: &Value, claim: Option<&str>, verdict: &str) -> bool {
    act_payload
        .path("details.claims")
        .and_then(|c| c.as_arr())
        .map(|l| {
            l.iter()
                .any(|c| c.str_at("verdict") == Some(verdict) && claim.map(|id| c.str_at("claim_id") == Some(id)).unwrap_or(true))
        })
        .unwrap_or(false)
}

/// Provisional gossip deny-wins (§2 item 2): a wire-valid `seallink-log-revocation/1` signed by
/// the LIVE `link.<role>` of a trusted notary / the ticket's trusted release issuer and
/// targeting this artifact, one of its trusted acts, or its release.
#[allow(clippy::too_many_arguments)]
fn gossip_denies(
    cfg: &VCfg,
    chain: &Value,
    rev: &Value,
    target_key: &str,
    trusted_notaries: &BTreeSet<String>,
    present: &[Present],
    release: Option<(&str, String)>,
) -> bool {
    let wc = wire::WireCfg {
        expected_type: Some(REVOCATION_TYPE),
        ..cfg.wire()
    };
    if wire::verify_object_wire(&wc, rev).is_err() {
        return false;
    }
    let p = match rev.get("payload") {
        Some(p) => p,
        None => return false,
    };
    if p.str_at("network") != Some(cfg.pinned_network.as_str()) || p.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return false;
    }
    let (key, role) = (p.str_at("denial_key").unwrap_or(""), p.str_at("role").unwrap_or(""));
    let issuer = match pin_key(p.get("issuer")) {
        Some(k) => k,
        None => return false,
    };
    let relevant = match role {
        "notary" => {
            (key == target_key && trusted_notaries.contains(&issuer))
                || present
                    .iter()
                    .any(|pr| pr.act_key == key && pin_key(pr.act.path("payload.notary")).as_deref() == Some(issuer.as_str()))
        }
        "release" => release.map(|(iss, rel_key)| iss == issuer && rel_key == key).unwrap_or(false),
        _ => false,
    };
    if !relevant {
        return false;
    }
    let chk = IssuerCheck {
        issuer_pin: p.get("issuer").unwrap_or(&Value::Null),
        role,
        resolve_at_tip: true,
        anchor_height: Chain::new(chain).tip_height(),
        rebind_resolved: false,
    };
    verify_issuer_role_at_height(cfg, chain, &chk, Some(rev), None).is_ok()
}

/// `verify_artifact_ticket(...)` — `PROFILE-artifact-v1` §2 items 1–4.
///
/// `origin_bundles_by_oid` resolves a pending `0x13` on a notary / release-issuer lineage;
/// `provisional_revocations` is the gossip list of item 2.
#[allow(clippy::too_many_arguments)]
pub fn verify_artifact_ticket(
    cfg: &VCfg,
    chain: &Value,
    policy: &Value,
    ticket: &Value,
    journal: Option<&mut Journal>,
    origin_bundles_by_oid: Option<&Value>,
    provisional_revocations: Option<&Value>,
) -> Result<TicketVerdict, Code> {
    let mut journal = journal;
    // Wire ingress: Step 7b module gate (`ACTION_UNSUPPORTED`, zero journal writes) and the
    // closed `ArtifactTicket` schema.
    let wc = wire::WireCfg {
        expected_type: Some(TICKET_TYPE),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, ticket)?;
    // 1. journal continuity FIRST, then one consistent chain observation, then the policy
    if let Some(j) = journal.as_deref() {
        j.check_continuity()?;
    }
    chain::check_chain_observation(cfg, chain, cfg.risk_class)?;
    wire::verify_fragment(cfg.reg, POLICY_SCHEMA, policy)?;
    if policy.u64_at("bootstrap_expires_at").map(|exp| chain::decision_now(chain) >= exp).unwrap_or(false) {
        return Err(DENIED);
    }
    let empty: Vec<Value> = Vec::new();
    let tns = policy.arr_at("trusted_notaries").unwrap_or(&empty);
    let mut tn_keys: Vec<String> = Vec::new();
    let mut tn_set: BTreeSet<String> = BTreeSet::new();
    for tn in tns {
        let k = pin_key(tn.get("notary_pin")).ok_or(DENIED)?;
        if !tn_set.insert(k.clone()) {
            return Err(DENIED); // duplicate (name, registration)
        }
        tn_keys.push(k);
    }
    let hardened = policy.str_at("mode") == Some("hardened");
    let mut g = cfg.clone();
    g.allow_reinstatement = policy.bool_at("allow_reinstatement") == Some(true);
    let g = &g;
    // the ticket itself: chain pin and canonical artifact identity
    if ticket.str_at("network") != Some(cfg.pinned_network.as_str()) || ticket.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return Err("CHAIN_MISMATCH");
    }
    let ai = ticket.get("artifact_identity").ok_or(INVALID)?;
    check_artifact_identity(cfg, ai)?;
    let target_id = hex(&artifact_target_id(ai));
    if ticket.str_at("target_sha256") != Some(target_id.as_str()) {
        return Err(INVALID);
    }
    let target_key = format!("target:{}|*", target_id);
    // classify notarizations: untrusted third parties are skipped before anything is inspected
    let mut present: Vec<Present> = Vec::new();
    let mut present_tn: BTreeSet<usize> = BTreeSet::new();
    let mut duplicate = false;
    for entry in ticket.arr_at("notarizations").unwrap_or(&empty) {
        let act = match entry.get("notary_act") {
            Some(a) => a,
            None => continue,
        };
        let idx = match pin_key(act.path("payload.notary")).and_then(|k| tn_keys.iter().position(|x| *x == k)) {
            Some(i) => i,
            None => continue,
        };
        if !present_tn.insert(idx) {
            duplicate = true;
        }
        present.push(Present {
            tn: idx,
            entry,
            act,
            act_key: format!("act:{}|*", hex(&object_id(act))),
        });
    }
    let release = ticket.opt("release");
    let release_ref = release.and_then(|r| Some((pin_key(r.path("payload.issuer"))?, format!("rel:{}|*", hex(&object_id(r))))));
    // 2. provisional gossip deny-wins, before any durable log-head is touched
    if let Some(list) = provisional_revocations.and_then(|v| v.as_arr()) {
        let trusted_release = |iss: &str| {
            policy
                .arr_at("trusted_release_issuers")
                .map(|l| l.iter().any(|e| pin_key(e.get("issuer_pin")).as_deref() == Some(iss)))
                .unwrap_or(false)
        };
        let rel = release_ref
            .as_ref()
            .filter(|(iss, _)| trusted_release(iss))
            .map(|(iss, key)| (iss.as_str(), key.clone()));
        for rev in list {
            if gossip_denies(g, chain, rev, &target_key, &tn_set, &present, rel.clone()) {
                return Err(DENIED);
            }
        }
    }
    // 3. release verification and release_floor
    let mut release_id = None;
    if release.is_some() || policy.bool_at("require_release") == Some(true) {
        let rel = release.ok_or(DENIED)?;
        let rp = rel.get("payload").ok_or(INVALID)?;
        if rp.str_at("target_sha256") != Some(target_id.as_str()) {
            return Err(INVALID);
        }
        let issuer_key = pin_key(rp.get("issuer"));
        let tri = policy
            .arr_at("trusted_release_issuers")
            .and_then(|l| l.iter().find(|e| issuer_key.is_some() && pin_key(e.get("issuer_pin")) == issuer_key))
            .ok_or(DENIED)?;
        let product = rp.str_at("product_id").ok_or(DENIED)?;
        let prefix_ok = tri
            .arr_at("allowed_product_prefixes")
            .map(|l| l.iter().any(|p| p.as_str().map(|p| p.ends_with('/') && product.starts_with(p)).unwrap_or(false)))
            .unwrap_or(false);
        if !prefix_ok {
            return Err(DENIED);
        }
        let log_tracked = rp.str_at("lifecycle") == Some("log_tracked");
        let pinned = tri.str_at("log_id");
        // an issuer without a pinned log authorizes eternal 0x09 releases only; a log_tracked
        // release must sit in the pinned log or in a log handed over from / to it
        let needs_lineage = if log_tracked {
            let pin = pinned.ok_or(DENIED)?;
            if rp.str_at("log_id") == Some(pin) {
                false
            } else if ticket.opt("release_predecessor_chain").is_some() {
                true
            } else {
                return Err(DENIED);
            }
        } else {
            false
        };
        if let Some(floor) = policy.get("release_floor").and_then(|f| f.u64_at(product)) {
            if rp.u64_at("release_seq").map(|s| s < floor).unwrap_or(true) {
                return Err(DENIED);
            }
        }
        let ctx = log_ctx(ticket, &RELEASE_CTX);
        let args = ReleaseArgs {
            anchor_txid: ticket.opt("release_anchor_txid").and_then(|v| v.as_str()),
            origin_bundle: bundle_for(origin_bundles_by_oid, rp.path_str("issuer.name")),
            log_ctx: if log_tracked { Some(&ctx) } else { None },
            expected_log_id: None,
            heartbeat_max_blocks: tri.u64_at("heartbeat_max_blocks"),
            required_depth: None,
        };
        let v = credentials::verify_release(g, chain, rel, &args, journal.as_deref_mut()).map_err(map_proof)?;
        if needs_lineage {
            let (head, head_txid) = match ticket.opt("release_head_checkpoint") {
                Some(h) => (h, ticket.str_at("release_head_checkpoint_txid")),
                None => (ticket.get("release_checkpoint").ok_or(INVALID)?, ticket.str_at("release_checkpoint_txid")),
            };
            let s = LogSession::open(
                g,
                chain,
                head,
                head_txid.ok_or(INVALID)?,
                ticket.opt("release_predecessor_chain"),
                None,
                journal.as_deref_mut(),
            )
            .map_err(map_proof)?;
            if !pinned.map(|p| s.has_log(p)).unwrap_or(false) {
                return Err(DENIED);
            }
        }
        release_id = Some(v.id);
    }
    // 4. trusted notarizations
    if duplicate {
        return Err(INVALID);
    }
    let mut absent: Vec<(usize, &Value)> = Vec::new();
    let mut absent_logs: BTreeSet<&str> = BTreeSet::new();
    for pr in ticket.arr_at("absent_notary_proofs").unwrap_or(&empty) {
        let lid = pr.str_at("log_id").ok_or(INVALID)?;
        if !absent_logs.insert(lid) {
            return Err(INVALID); // duplicate log_id
        }
        if let Some(i) = tns.iter().position(|tn| tn.str_at("log_id") == Some(lid)) {
            if present_tn.contains(&i) {
                return Err(INVALID); // the same notary both present and "absent"
            }
            absent.push((i, pr));
        }
    }
    let mut notaries = Vec::new();
    for pr in &present {
        let tn = &tns[pr.tn];
        let p = pr.act.get("payload").ok_or(INVALID)?;
        if p.str_at("network") != Some(cfg.pinned_network.as_str()) || p.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
            return Err("CHAIN_MISMATCH");
        }
        let details_target = p.path("details.artifact_identity").map(|x| hex(&artifact_target_id(x)));
        if p.str_at("act_kind") != Some("artifact-notarization")
            || p.str_at("target_sha256") != Some(target_id.as_str())
            || details_target.as_deref() != Some(target_id.as_str())
        {
            return Err(INVALID);
        }
        let log_tracked = p.str_at("lifecycle") == Some("log_tracked");
        let pinned = tn.str_at("log_id");
        // a notary pinned to a log is only trusted through that log (its `target:` veto lives
        // there)
        if pinned.is_some() && !log_tracked {
            return Err(INVALID);
        }
        let ctx = log_ctx(pr.entry, &NOTARIZATION_CTX);
        let args = NotaryArgs {
            anchor_txid: pr.entry.opt("anchor_txid").and_then(|v| v.as_str()),
            origin_bundle: bundle_for(origin_bundles_by_oid, p.path_str("notary.name")),
            withdrawal_doc: None,
            log_ctx: if log_tracked { Some(&ctx) } else { None },
            expected_log_id: if log_tracked { pinned } else { None },
            heartbeat_max_blocks: tn.u64_at("heartbeat_max_blocks"),
            required_depth: None,
            expected_notary_name: None,
            allowed_notaries: None,
            expected_child_binding: None,
            contract_obj: None,
        };
        credentials::verify_notary_act(g, chain, pr.act, &args, journal.as_deref_mut()).map_err(map_proof)?;
        if log_tracked {
            // the `target:<target_id>|*` veto against the same fresh head
            let (head, head_txid) = match pr.entry.opt("head_checkpoint") {
                Some(h) => (h, pr.entry.str_at("head_checkpoint_txid")),
                None => (pr.entry.get("checkpoint").ok_or(INVALID)?, pr.entry.str_at("checkpoint_txid")),
            };
            let mut s = LogSession::open(
                g,
                chain,
                head,
                head_txid.ok_or(INVALID)?,
                pr.entry.opt("predecessor_chain"),
                None,
                journal.as_deref_mut(),
            )
            .map_err(map_proof)?;
            let d = s
                .denial(
                    "notary",
                    &target_key,
                    pr.entry.get("target_smt_proof"),
                    pr.entry.opt("target_state_record"),
                    pr.entry.opt("target_state_inclusion"),
                )
                .map_err(map_proof)?;
            if d == Denial::Revoked || (d == Denial::Reinstated && !g.allow_reinstatement) {
                return Err(DENIED);
            }
        }
        notaries.push(p.path_str("notary.name").unwrap_or("").to_string());
    }
    // global deny-wins: any trusted `fail`, regardless of entry order or reached quorum
    if present.iter().any(|pr| verdict_is(crate::hash::payload_of(pr.act), None, "fail")) {
        return Err(DENIED);
    }
    // trusted notaries with a pinned log that did not notarize: their `target:` veto
    let mut absent_notaries = Vec::new();
    for (i, tn) in tns.iter().enumerate() {
        let pinned = match tn.str_at("log_id") {
            Some(p) => p,
            None => continue,
        };
        if present_tn.contains(&i) {
            continue;
        }
        let pr = match absent.iter().find(|(k, _)| *k == i) {
            Some((_, pr)) => *pr,
            None => {
                if hardened {
                    return Err(INVALID); // mandatory in hardened mode
                }
                continue;
            }
        };
        if journal.as_deref().map(|j| j.log_closure(pinned).is_some()).unwrap_or(false) {
            return Err("LOG_COMPROMISED");
        }
        let head = pr.get("head_checkpoint").ok_or(INVALID)?;
        let head_txid = pr.str_at("head_checkpoint_txid").ok_or(INVALID)?;
        let mut s = LogSession::open(g, chain, head, head_txid, pr.opt("predecessor_chain"), None, journal.as_deref_mut()).map_err(map_proof)?;
        // the head must belong to THIS notary's pinned log (or a log handed over from it)
        let node = &s.lineage.nodes[0];
        let node_key = format!(
            "{}|{}:{}",
            node.issuer_name,
            node.issuer_registration.str_at("txid").unwrap_or(""),
            node.issuer_registration.u64_at("vout").unwrap_or(u64::MAX)
        );
        if !s.has_log(pinned) || node.role != "notary" || node_key != tn_keys[i] {
            return Err(INVALID);
        }
        s.heartbeat(tn.u64_at("heartbeat_max_blocks")).map_err(map_proof)?;
        let d = s
            .denial(
                "notary",
                &target_key,
                pr.get("target_smt_proof"),
                pr.opt("target_state_record"),
                pr.opt("target_state_inclusion"),
            )
            .map_err(map_proof)?;
        if d == Denial::Revoked || (d == Denial::Reinstated && !g.allow_reinstatement) {
            return Err(DENIED);
        }
        absent_notaries.push(tn.path_str("notary_pin.name").unwrap_or("").to_string());
    }
    // quorum: distinct trusted `pass` votes per required claim (or per notarization when no
    // claim is required); `inconclusive` abstains
    let m = policy.u64_at("quorum_m").unwrap_or(0) as usize;
    let required = policy.arr_at("required_claims").unwrap_or(&empty);
    let votes = |claim: Option<&str>| {
        present
            .iter()
            .filter(|pr| verdict_is(crate::hash::payload_of(pr.act), claim, "pass"))
            .count()
    };
    if required.is_empty() {
        if m >= 1 && votes(None) < m {
            return Err(DENIED);
        }
    } else {
        for c in required {
            if votes(c.as_str()) < m {
                return Err(DENIED);
            }
        }
    }
    Ok(TicketVerdict {
        target_id,
        release_id,
        notaries,
        absent_notaries,
    })
}
