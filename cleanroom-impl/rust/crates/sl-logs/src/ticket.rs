//! `verify_artifact_ticket` — the PROFILE-artifact-v1 §2 Gatekeeper (`SL-ARTF-001..004`;
//! RUNNERS.md §4.5 `artifact_ticket`): `seallink-ticket/1` against a closed `GatekeeperPolicy`.

use crate::checkpoint::Checkpoint;
use crate::env::{check_object_chain, frame_invalid, hex32_of, Budget, LogsConfig};
use crate::item::{check_denial, DenialCheck, DenialState};
use crate::logcp::{verify_log_checkpoint, CheckpointRequest};
use crate::notary::{act_denial_key, target_denial_key, verify_notary_act, NotaryRequest};
use crate::records::{LogScope, StateRecord};
use crate::release::{release_denial_key, verify_release, ReleaseRequest};
use crate::signer::{verify_signer, SignerCheck};
use sl_chain::{check_chain_observation, ChainView, FencedJournal, Outpoint};
use sl_core::{codes, Hash32, Map, Value};
use sl_journal::{refuse, RResult, Refusal};
use std::collections::{BTreeMap, BTreeSet};

/// Object type.
pub const TICKET_TYPE: &str = "seallink-ticket/1";
/// Module tag.
pub const ARTIFACT_MODULE: &str = "artifact-notarization";

/// An admitted ticket.
#[derive(Clone, Debug)]
pub struct AdmittedTicket {
    pub target_id: Hash32,
    /// Trusted notaries (`name`) that counted.
    pub voters: Vec<String>,
    pub release_seq: Option<u64>,
}

fn denied<T>(d: impl Into<String>) -> RResult<T> {
    refuse(codes::ARTIFACT_POLICY_DENIED, d)
}

fn proof_invalid(d: impl Into<String>) -> Refusal {
    Refusal::new(codes::TICKET_PROOF_INVALID, d)
}

/// Gatekeeper mapping of a nested verification refusal: `LOG_COMPROMISED`, `CRED_ISSUER_CLOSED`,
/// `CHAIN_MISMATCH` and journal codes propagate; active revocation / withdrawal / closure /
/// stale heartbeat deny (`ARTIFACT_POLICY_DENIED`); every other proof defect refuses
/// `TICKET_PROOF_INVALID`.
// SPEC-GAP LOGS-G9
pub fn map_gatekeeper(r: Refusal) -> Refusal {
    match r.code {
        codes::LOG_COMPROMISED | codes::CRED_ISSUER_CLOSED | codes::CHAIN_MISMATCH | codes::JOURNAL_LOST | codes::JOURNAL_FENCED => r,
        codes::LOG_ENTRY_REVOKED | codes::CRED_REVOKED_FOR_CAUSE | codes::SEAL_SPENT | codes::CRED_WINDOW_CLOSED | codes::ARTIFACT_POLICY_DENIED => Refusal::new(codes::ARTIFACT_POLICY_DENIED, format!("{}: {}", r.code, r.detail)),
        _ => Refusal::new(codes::TICKET_PROOF_INVALID, format!("{}: {}", r.code, r.detail)),
    }
}

/// `(name, registration)` of a `NamePin`.
fn pin_id(v: &Value) -> Option<(String, Outpoint)> {
    Some((v.str_of("name")?.to_string(), v.get("registration").and_then(Outpoint::from_value)?))
}

/// One `trusted_notaries[]` entry.
#[derive(Clone, Debug)]
struct TrustedNotary {
    id: (String, Outpoint),
    log_id: Option<Hash32>,
    heartbeat: Option<u64>,
}

/// One `trusted_release_issuers[]` entry.
#[derive(Clone, Debug)]
struct TrustedIssuer {
    id: (String, Outpoint),
    prefixes: Vec<String>,
    log_id: Option<Hash32>,
    heartbeat: Option<u64>,
}

/// Build a `log_ctx`-shaped object from prefixed ticket members (`release_checkpoint`, ...) or a
/// `NotarizationTicketEntry` (`act_smt_proof` -> `smt_proof`, ...).
fn log_ctx_of(src: &Value, prefix: &str, smt: &str, record: &str, inclusion: &str) -> Value {
    let mut m = Map::new();
    for k in ["checkpoint", "checkpoint_txid", "batch_proof", "head_checkpoint", "head_checkpoint_txid", "checkpoints_proof", "predecessor_chain"] {
        if let Some(v) = src.get(&format!("{prefix}{k}")) {
            m.insert(k, v.clone());
        }
    }
    for (from, to) in [(smt, "smt_proof"), (record, "state_record"), (inclusion, "state_record_inclusion")] {
        if let Some(v) = src.get(from) {
            m.insert(to, v.clone());
        }
    }
    Value::Object(m)
}

/// `verify_artifact_ticket(policy, ticket, ...)` in the PROFILE-artifact-v1 §2 order:
///
/// 1. journal continuity (`JOURNAL_LOST` / `JOURNAL_FENCED`), chain observation (`CHAIN_*`);
///    ticket wire pipeline (Step 7b `ACTION_UNSUPPORTED` without `artifact-notarization`,
///    `WIRE_*`); closed `GatekeeperPolicy` (`WIRE_MEMBER`); `bootstrap_expires_at` and duplicate
///    trusted notaries (`ARTIFACT_POLICY_DENIED`); `(network, genesis)` (`CHAIN_MISMATCH`);
///    canonical `target_id` (`TICKET_PROOF_INVALID`);
/// 2. provisional gossip deny-wins (`ARTIFACT_POLICY_DENIED`, zero writes);
/// 3. release: presence, target, trusted issuer, `/`-segment product prefix, pinned `log_id`,
///    `release_floor`, `verify_release` (mapped by [`map_gatekeeper`]);
/// 4. notarizations: untrusted entries skipped first; duplicates (`TICKET_PROOF_INVALID`); per
///    trusted entry `(network, genesis)`, `act_kind`, targets, pinned `log_id`,
///    `verify_notary_act` with the `target:` veto; absent-notary proofs (mandatory in
///    `hardened`); global `fail` veto and the quorum rule (`ARTIFACT_POLICY_DENIED`).
#[allow(clippy::too_many_arguments)]
pub fn verify_artifact_ticket(view: &ChainView, cfg: &LogsConfig, policy: &Value, ticket: &Value, provisional_revocations: &[Value], mut journal: Option<&mut FencedJournal>, budget: &mut Budget) -> RResult<AdmittedTicket> {
    if let Some(j) = journal.as_deref() {
        j.check_continuity()?;
    }
    // SPEC-GAP LOGS-G10
    check_chain_observation(view, &cfg.chain, cfg.risk_class)?;
    sl_wire::verify_wire_value(ticket, &cfg.wire_options().expect_type(TICKET_TYPE)).map_err(Refusal::from)?;
    sl_core::schemas().validate("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", policy).map_err(|e| Refusal::new(codes::WIRE_MEMBER, format!("GatekeeperPolicy: {e}")))?;
    let mode = policy.str_of("mode").unwrap_or("standard");
    let allow_reinstatement = policy.bool_of("allow_reinstatement").unwrap_or(cfg.allow_reinstatement);
    if let Some(exp) = policy.u64_of("bootstrap_expires_at") {
        if view.now.is_none_or(|n| n >= exp) {
            return denied(format!("bootstrap window expired at {exp}"));
        }
    }
    let mut trusted: Vec<TrustedNotary> = Vec::new();
    for t in policy.arr_of("trusted_notaries") {
        let id = t.get("notary_pin").and_then(pin_id).ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "trusted_notaries[].notary_pin"))?;
        if trusted.iter().any(|x| x.id == id) {
            return denied(format!("duplicate trusted notary {}", id.0));
        }
        trusted.push(TrustedNotary { id, log_id: hex32_of(t, "log_id"), heartbeat: t.u64_of("heartbeat_max_blocks") });
    }
    let issuers: Vec<TrustedIssuer> = policy
        .arr_of("trusted_release_issuers")
        .iter()
        .filter_map(|t| {
            Some(TrustedIssuer {
                id: t.get("issuer_pin").and_then(pin_id)?,
                prefixes: t.arr_of("allowed_product_prefixes").iter().filter_map(|p| p.as_str().map(String::from)).collect(),
                log_id: hex32_of(t, "log_id"),
                heartbeat: t.u64_of("heartbeat_max_blocks"),
            })
        })
        .collect();
    check_object_chain(view, cfg, ticket)?;
    let target_id = crate::notary::check_artifact_target(ticket.get("artifact_identity"), ticket.str_of("target_sha256")).map_err(|r| proof_invalid(r.detail))?;
    let tkey = target_denial_key(&target_id);
    let notarizations = ticket.arr_of("notarizations");
    let release = ticket.get("release");

    // 2. Provisional gossip deny-wins.
    let trusted_of = |n: &Value| -> Option<&TrustedNotary> { pin_id(n).and_then(|id| trusted.iter().find(|t| t.id == id)) };
    let mut deny_keys: BTreeSet<String> = BTreeSet::new();
    deny_keys.insert(tkey.clone());
    for e in notarizations {
        if let Some(a) = e.get("notary_act") {
            if a.get("payload").and_then(|p| p.get("notary")).and_then(&trusted_of).is_some() {
                deny_keys.insert(act_denial_key(&sl_core::object_id(a)));
            }
        }
    }
    if let Some(r) = release {
        deny_keys.insert(release_denial_key(&sl_core::object_id(r)));
    }
    for g in provisional_revocations {
        if provisional_denies(view, cfg, g, &deny_keys, &trusted, &issuers) {
            return denied("provisional gossip revocation (deny-wins)");
        }
    }

    // 3. Release.
    let require_release = policy.bool_of("require_release") == Some(true);
    let mut release_seq = None;
    match release {
        None if require_release => return denied("policy requires a release record"),
        None => {}
        Some(rel) => {
            let p = rel.get("payload").ok_or_else(|| proof_invalid("release without payload"))?;
            if hex32_of(p, "target_sha256") != Some(target_id) {
                return Err(proof_invalid("release.target_sha256 != ticket target_id"));
            }
            let iid = p.get("issuer").and_then(pin_id).ok_or_else(|| proof_invalid("release issuer pin"))?;
            let ti = issuers.iter().find(|t| t.id == iid).ok_or_else(|| Refusal::new(codes::ARTIFACT_POLICY_DENIED, format!("release issuer {} not trusted", iid.0)))?;
            let product = p.str_of("product_id").unwrap_or_default();
            if !ti.prefixes.iter().any(|pre| product.starts_with(pre.as_str())) {
                return denied(format!("product_id {product:?} outside allowed_product_prefixes"));
            }
            let log_tracked = p.str_of("lifecycle") == Some("log_tracked");
            if log_tracked && ti.log_id.is_none() {
                return denied("log_tracked release from an issuer without a pinned log_id");
            }
            let seq = p.u64_of("release_seq").unwrap_or(0);
            if let Some(floor) = policy.get("release_floor").and_then(|f| f.u64_of(product)) {
                if seq < floor {
                    return denied(format!("release_seq {seq} < release_floor {floor}"));
                }
            }
            let ctx = log_ctx_of(ticket, "release_", "release_smt_proof", "release_state_record", "release_state_inclusion");
            let req = ReleaseRequest {
                release: Some(rel),
                anchor_txid: ticket.str_of("release_anchor_txid"),
                log_ctx: if log_tracked { Some(&ctx) } else { None },
                expected_log_id: if log_tracked { ti.log_id } else { None },
                heartbeat_max_blocks: ti.heartbeat,
                allow_reinstatement: Some(allow_reinstatement),
            };
            let v = verify_release(view, cfg, &req, journal.as_deref_mut(), budget).map_err(map_gatekeeper)?;
            release_seq = Some(v.release_seq);
        }
    }

    // 4. Notarizations.
    let mut seen: BTreeSet<(String, Outpoint)> = BTreeSet::new();
    let mut entries: Vec<(&Value, &TrustedNotary)> = Vec::new();
    for e in notarizations {
        let Some(n) = e.get("notary_act").and_then(|a| a.get("payload")).and_then(|p| p.get("notary")) else { continue };
        let Some(t) = trusted_of(n) else { continue };
        if !seen.insert(t.id.clone()) {
            return Err(proof_invalid(format!("duplicate notarization by trusted notary {}", t.id.0)));
        }
        entries.push((e, t));
    }
    let absent = ticket.arr_of("absent_notary_proofs");
    let mut absent_by_log: BTreeMap<Hash32, &Value> = BTreeMap::new();
    for a in absent {
        let lid = hex32_of(a, "log_id").ok_or_else(|| proof_invalid("absent_notary_proof.log_id"))?;
        if absent_by_log.insert(lid, a).is_some() {
            return Err(proof_invalid("duplicate log_id in absent_notary_proofs[]"));
        }
        if let Some(t) = trusted.iter().find(|t| t.log_id == Some(lid)) {
            if seen.contains(&t.id) {
                return Err(proof_invalid(format!("trusted notary {} both present and absent", t.id.0)));
            }
        }
    }
    let mut pass_by_claim: BTreeMap<String, BTreeSet<(String, Outpoint)>> = BTreeMap::new();
    let mut any_pass: BTreeSet<(String, Outpoint)> = BTreeSet::new();
    let mut fail_veto = false;
    for (e, t) in &entries {
        let act = e.get("notary_act").expect("filtered");
        let p = act.get("payload").ok_or_else(|| proof_invalid("notary act without payload"))?;
        check_object_chain(view, cfg, act)?;
        if p.str_of("act_kind") != Some("artifact-notarization") {
            return Err(proof_invalid("trusted notarization is not an artifact-notarization"));
        }
        let details = p.get("details");
        let ident_tid = details.and_then(|d| d.get("artifact_identity")).and_then(|i| sl_merkle::artifact::artifact_target_id_of(i).ok());
        if hex32_of(p, "target_sha256") != Some(target_id) || ident_tid != Some(target_id) {
            return Err(proof_invalid("trusted notarization targets another artifact"));
        }
        let log_tracked = p.str_of("lifecycle") == Some("log_tracked");
        if let Some(pin) = &t.log_id {
            if !log_tracked {
                return Err(proof_invalid("notary with a pinned log_id presented a non-log_tracked act"));
            }
            let alid = hex32_of(p, "log_id");
            if alid != Some(*pin) && !e.get("predecessor_chain").is_some_and(|c| c.is_array()) {
                return Err(proof_invalid("notarization log_id != pinned trusted_notaries[].log_id"));
            }
        }
        let ctx = log_ctx_of(e, "", "act_smt_proof", "act_state_record", "act_state_inclusion");
        let extra = vec![DenialCheck { key: tkey.clone(), proof: e.get("target_smt_proof"), record: e.get("target_state_record"), inclusion: e.get("target_state_inclusion"), required: false }];
        let req = NotaryRequest {
            notary: Some(act),
            anchor_txid: e.str_of("anchor_txid"),
            log_ctx: if log_tracked { Some(&ctx) } else { None },
            expected_log_id: t.log_id,
            heartbeat_max_blocks: t.heartbeat,
            extra_denials: if log_tracked { extra } else { Vec::new() },
            allow_reinstatement: Some(allow_reinstatement),
            ..Default::default()
        };
        verify_notary_act(view, cfg, &req, journal.as_deref_mut(), budget).map_err(map_gatekeeper)?;
        for c in details.map(|d| d.arr_of("claims")).unwrap_or(&[]) {
            match c.str_of("verdict") {
                Some("pass") => {
                    any_pass.insert(t.id.clone());
                    pass_by_claim.entry(c.str_of("claim_id").unwrap_or_default().to_string()).or_default().insert(t.id.clone());
                }
                Some("fail") => fail_veto = true,
                _ => {}
            }
        }
    }
    // Absent trusted notaries with a pinned log_id.
    for t in &trusted {
        let Some(lid) = t.log_id else { continue };
        if seen.contains(&t.id) {
            continue;
        }
        match absent_by_log.get(&lid) {
            None if mode == "hardened" => return Err(proof_invalid(format!("hardened mode: absent_notary_proof missing for trusted notary {}", t.id.0))),
            None => {}
            Some(a) => verify_absent(view, cfg, t, &lid, a, &tkey, allow_reinstatement, journal.as_deref_mut(), budget)?,
        }
    }
    if fail_veto {
        return denied("a trusted notary emitted verdict \"fail\" (global deny-wins)");
    }
    let quorum = policy.u64_of("quorum_m").unwrap_or(0) as usize;
    let required: Vec<String> = policy.arr_of("required_claims").iter().filter_map(|c| c.as_str().map(String::from)).collect();
    if required.is_empty() {
        if quorum >= 1 && any_pass.len() < quorum {
            return denied(format!("{} distinct trusted pass notarizations < quorum_m {quorum}", any_pass.len()));
        }
    } else {
        for c in &required {
            let n = pass_by_claim.get(c).map(|s| s.len()).unwrap_or(0);
            if n < quorum {
                return denied(format!("claim {c}: {n} trusted pass votes < quorum_m {quorum}"));
            }
        }
    }
    Ok(AdmittedTicket { target_id, voters: any_pass.into_iter().map(|(n, _)| n).collect(), release_seq })
}

/// A provisional revocation denies iff it is wire-valid, targets one of `keys`, and is signed by
/// a trusted notary's (`notary`) or trusted release issuer's (`release`) live `link.<role>`.
fn provisional_denies(view: &ChainView, cfg: &LogsConfig, g: &Value, keys: &BTreeSet<String>, trusted: &[TrustedNotary], issuers: &[TrustedIssuer]) -> bool {
    let Ok(rec) = StateRecord::verify_wire(g, cfg) else { return false };
    if rec.kind != crate::records::RecordKind::Revocation || !keys.contains(&rec.denial_key) {
        return false;
    }
    let id = (rec.issuer_name.clone(), rec.issuer_registration.clone());
    let trusted_signer = match rec.role.as_str() {
        "notary" => trusted.iter().any(|t| t.id == id),
        "release" => issuers.iter().any(|t| t.id == id),
        _ => false,
    };
    if !trusted_signer {
        return false;
    }
    let check = SignerCheck { pin: &rec.issuer, env: &rec.env, role: &rec.role, at: None, compromise_height: view.tip_height.unwrap_or(0) };
    verify_signer(view, cfg, &check, None).is_ok()
}

/// Absent-notary proof: a fresh head checkpoint of the pinned log by that notary, its
/// heartbeat, and `target:<target_id>|*` not revoked in `denials_root`.
#[allow(clippy::too_many_arguments)]
fn verify_absent(view: &ChainView, cfg: &LogsConfig, t: &TrustedNotary, lid: &Hash32, a: &Value, tkey: &str, allow_reinstatement: bool, journal: Option<&mut FencedJournal>, budget: &mut Budget) -> RResult<()> {
    let head = a.get("head_checkpoint").ok_or_else(|| proof_invalid("absent_notary_proof.head_checkpoint"))?;
    let txid = a.str_of("head_checkpoint_txid").ok_or_else(|| proof_invalid("absent_notary_proof.head_checkpoint_txid"))?;
    let cp = Checkpoint::verify_wire(head, cfg).map_err(|r| proof_invalid(format!("absent head checkpoint: {r}")))?;
    if (cp.issuer_name.clone(), cp.issuer_registration.clone()) != t.id || cp.role != "notary" {
        return Err(proof_invalid("absent_notary_proof head checkpoint belongs to another notary"));
    }
    let chain: &[Value] = a.get("predecessor_chain").and_then(Value::as_array).map(|v| v.as_slice()).unwrap_or(&[]);
    let req = CheckpointRequest { predecessor_chain: chain, ..CheckpointRequest::head(head, txid) };
    let mut journal = journal;
    let v = verify_log_checkpoint(view, cfg, &req, journal.as_deref_mut(), budget).map_err(map_gatekeeper)?;
    if !LogScope::new(&v).contains(lid) {
        return Err(proof_invalid("absent_notary_proof head is not the pinned log"));
    }
    if let Some(hb) = t.heartbeat {
        let age = view.tip_height.unwrap_or(0).saturating_sub(v.anchor.height);
        if !v.cp.terminal && age > hb {
            return denied(format!("absent notary head age {age} > heartbeat_max_blocks {hb}"));
        }
    }
    let d = DenialCheck { key: tkey.to_string(), proof: a.get("target_smt_proof"), record: a.get("target_state_record"), inclusion: a.get("target_state_inclusion"), required: true };
    let st = check_denial(view, cfg, &LogScope::new(&v), &d, journal).map_err(map_gatekeeper)?;
    if st.denied(allow_reinstatement) {
        return denied(format!("{tkey} revoked in absent notary log"));
    }
    if matches!(st, DenialState::Unchecked) {
        return Err(map_gatekeeper(frame_invalid("absent notary target proof missing")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gatekeeper_mapping() {
        let m = |c: &'static str| map_gatekeeper(Refusal::new(c, "")).code;
        assert_eq!(m(codes::LOG_ENTRY_REVOKED), codes::ARTIFACT_POLICY_DENIED);
        assert_eq!(m(codes::CRED_REVOKED_FOR_CAUSE), codes::ARTIFACT_POLICY_DENIED);
        assert_eq!(m(codes::CRED_WINDOW_CLOSED), codes::ARTIFACT_POLICY_DENIED);
        assert_eq!(m(codes::LOG_COMPROMISED), codes::LOG_COMPROMISED);
        assert_eq!(m(codes::CRED_ISSUER_CLOSED), codes::CRED_ISSUER_CLOSED);
        assert_eq!(m(codes::CHAIN_MISMATCH), codes::CHAIN_MISMATCH);
        assert_eq!(m(codes::CRED_ANCHOR_MISSING), codes::TICKET_PROOF_INVALID);
        assert_eq!(m(codes::CHAIN_FRAME_INVALID), codes::TICKET_PROOF_INVALID);
    }
}
