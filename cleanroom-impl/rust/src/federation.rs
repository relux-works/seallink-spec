//! Federated Screening & Progressive PII Disclosure (SPEC-07 §3, SL-SERV-004) — optional module
//! `federated-screening`.
//!
//! Both phases run the issuer-authenticated backing-grant part of the SPEC-06 §4 pipeline
//! (durable closures, `link.grant` continuity / `0x0b` / ward status, window, `0x01`/`0x02`
//! anchor + Witness `W` linkage, live seal, contract binding) through the public step functions
//! of `grants.rs`; only the phase gates and the federation-specific refusal mapping live here.

use crate::chain::{self, Chain, SealState};
use crate::contracts;
use crate::grants::{self, GrantPath};
use crate::hash::{hex, is_hex64, sha256, unhex};
use crate::identity::{self, OwnerCmdReq};
use crate::journal::{subj_id, Journal};
use crate::json::{jcs, Value};
use crate::origin::{self, OriginOpts};
use crate::script;
use crate::sets::Present;
use crate::verifier::{Code, VCfg};
use crate::wire::{self, WireCfg};

const DENIED: Code = "FEDERATION_POLICY_DENIED";

/// Route-hop roles that can never carry Contour A PII (SPEC-07 §3 Phase 2).
const FORBIDDEN_HOP_ROLES: [&str; 3] = ["screening_agent", "hub", "relay"];

fn wire_typed(cfg: &VCfg, v: &Value, ty: &'static str) -> Result<(), Code> {
    let wc = WireCfg {
        expected_type: Some(ty),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, v).map(|_| ())
}

/// Durable closure check for the backing grant: grant, issuer role (cause-keyed and
/// cutoff / epoch scoped), bound contract, revocation seal.
fn durable_closures(c: &Value, j: &Journal, path: &GrantPath) -> Result<(), Code> {
    if j.id_closure("grant", &path.root_id).is_some() {
        return Err("GRANT_CLOSED");
    }
    let gp = path.rp();
    if let Some(iss) = gp.get("issuer") {
        if let Some(rpol) = iss.get("role_policy") {
            let ph = hex(&sha256(&jcs(rpol)));
            let reg_key = format!(
                "{}:{}",
                iss.path_str("registration.txid").unwrap_or(""),
                iss.path_u64("registration.vout").unwrap_or(0)
            );
            let tip = c.u64_at("tip_height").unwrap_or(0);
            let rb = gp.str_at("recent_block").and_then(|h| grants::block_height(c, h));
            let mut role_changed = false;
            for cl in j.role_closures(iss.str_at("name").unwrap_or(""), &reg_key, "grant") {
                let s = cl.subject.as_ref();
                if let Some(p) = s.and_then(|s| s.str_at("policy_sha256")) {
                    if p != ph {
                        continue;
                    }
                }
                match cl.cause.as_str() {
                    // live authority is evaluated at the tip: closed from `cutoff_height` on
                    "CRED_ISSUER_CLOSED" => {
                        if s.and_then(|s| s.u64_at("cutoff_height")).map(|hc| tip >= hc).unwrap_or(true) {
                            return Err("CRED_ISSUER_CLOSED");
                        }
                    }
                    // a grant of the retired epoch (`recent_block < retired_before_height`)
                    "NAME_ROLE_CHANGED" => {
                        role_changed |= match (s.and_then(|s| s.u64_at("retired_before_height")), rb) {
                            (Some(r), Some(rbh)) => rbh < r,
                            _ => true,
                        };
                    }
                    _ => {}
                }
            }
            if role_changed {
                return Err("NAME_ROLE_CHANGED");
            }
        }
    }
    if let Some(cid) = gp.str_at("contract_id") {
        if j.id_closure("contract", cid).is_some() {
            return Err("SEAL_SPENT");
        }
    }
    if let Some(seal) = gp.path("revocation.seal") {
        if j.seal_closure(seal.str_at("txid").unwrap_or(""), seal.u64_at("vout").unwrap_or(0)).is_some() {
            return Err("SEAL_SPENT");
        }
    }
    Ok(())
}

/// Confirmed contract / framework seal with exact compiled `ScriptPolicy` (SPEC-05 §2.3).
fn contract_seal(cfg: &VCfg, c: &Value, j: &mut Journal, doc: &Value, id: &str) -> Result<(), Code> {
    const MISSING: Code = "CONTRACT_SEAL_MISSING";
    let seal = doc.get("seal").ok_or(MISSING)?;
    let ch = Chain::new(c);
    let txid = seal.str_at("txid").unwrap_or("");
    let vout = seal.u64_at("vout").unwrap_or(0);
    let comp = script::compile_policy(seal.get("script_policy").unwrap_or(&Value::Null)).map_err(|_| MISSING)?;
    match ch.output(txid, vout).and_then(|o| o.str_at("script_pubkey_hex")).and_then(unhex) {
        Some(spk) if script::trailing_spk(&spk) == comp.script_pubkey => {}
        _ => return Err(MISSING),
    }
    match chain::seal_state(cfg, c, seal, cfg.operator_min_depth)? {
        SealState::Unspent => Ok(()),
        SealState::Revoked => {
            j.close(cfg, subj_id("contract", id), "SEAL_SPENT", c.u64_at("now").unwrap_or(0), c.u64_at("tip_height"))?;
            Err("SEAL_SPENT")
        }
    }
}

/// `contract_id` / `framework_id` verification of the backing grant with the SPEC-06 §4 Step 8
/// codes named by SPEC-07 §3 (presentation, id, closures, live seals, disclosed machine
/// clauses, window nesting and calendar cutoff).
fn contract_binding_spec(cfg: &VCfg, c: &Value, j: &mut Journal, path: &GrantPath, peer_ctx: &Value) -> Result<(), Code> {
    const T: Code = "CONTRACT_TERMS_MISMATCH";
    let gp = path.rp();
    let cid = match gp.str_at("contract_id") {
        Some(c) => c,
        None => return Ok(()),
    };
    let contract = peer_ctx.opt("contract").filter(|k| k.is_obj()).ok_or("CONTRACT_NOT_PRESENTED")?;
    wire_typed(cfg, contract, "seallink-contract/1")?;
    if contracts::contract_id(contract) != cid {
        return Err("CONTRACT_ID_MISMATCH");
    }
    let fid = contract.str_at("framework_id");
    let mut framework = None;
    if let Some(fid) = fid {
        let fw = peer_ctx.opt("framework_contract").filter(|k| k.is_obj()).ok_or("CONTRACT_NOT_PRESENTED")?;
        wire_typed(cfg, fw, "seallink-contract/1")?;
        if contracts::contract_id(fw) != fid {
            return Err("CONTRACT_ID_MISMATCH");
        }
        if fw.has("framework_id") {
            return Err(T);
        }
        framework = Some(fw);
    }
    for d in [Some(contract), framework].into_iter().flatten() {
        if d.str_at("network") != Some(cfg.pinned_network.as_str()) || d.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
            return Err("CHAIN_MISMATCH");
        }
    }
    if j.id_closure("contract", cid).is_some() {
        return Err("SEAL_SPENT");
    }
    if let Some(fid) = fid {
        if j.id_closure("contract", fid).is_some() || j.id_closure("framework", fid).is_some() {
            return Err("SEAL_SPENT");
        }
    }
    contract_seal(cfg, c, j, contract, cid)?;
    if let (Some(fw), Some(fid)) = (framework, fid) {
        contract_seal(cfg, c, j, fw, fid)?;
    }
    grants::machine_clauses(cfg, contract, peer_ctx.opt("disclosed_clauses"), &[path.root])?;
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
    if !nests(gp.u64_at("not_before_height").unwrap_or(0), gp.u64_at("not_after_height"), contract) {
        return Err(T);
    }
    if let Some(fw) = framework {
        let w = contract.get("window").unwrap_or(&Value::Null);
        if !nests(w.u64_at("not_before_height").unwrap_or(0), w.u64_at("not_after_height"), fw) {
            return Err(T);
        }
    }
    let now = chain::decision_now(c);
    for d in [Some(contract), framework].into_iter().flatten() {
        if d.path_u64("window.not_after_unix").map(|nu| now >= nu).unwrap_or(false) {
            return Err("GRANT_WINDOW_CLOSED");
        }
    }
    Ok(())
}

/// Federation-facing refusal of the contract binding: every non-seal failure of the bound
/// contract / framework is a policy denial (gaps/federation.md FD-03); wire, chain-pin and
/// seal-state codes keep their identity.
fn contract_binding(cfg: &VCfg, c: &Value, j: &mut Journal, path: &GrantPath, peer_ctx: &Value) -> Result<(), Code> {
    contract_binding_spec(cfg, c, j, path, peer_ctx).map_err(|e| match e {
        "GRANT_WINDOW_CLOSED" => DENIED,
        e if e.starts_with("CONTRACT_") => DENIED,
        e => e,
    })
}

/// Phase 1 gate: pinned local trust policy, verified peer identity binding, bounded grant.
fn screening_gate(peer_ctx: &Value, policy: &Value, gp: &Value) -> Result<(), Code> {
    let peer = peer_ctx.str_at("peer_id").ok_or(DENIED)?;
    let trusted = policy
        .arr_at("trusted_peers")
        .map(|a| a.iter().any(|x| x.as_str() == Some(peer)))
        .unwrap_or(false);
    if !trusted {
        return Err(DENIED);
    }
    if let Some(min) = policy.opt("peer_min_tier") {
        match (min.as_u64(), peer_ctx.opt("peer_tier").and_then(|t| t.as_u64())) {
            (Some(min), Some(t)) if t >= min => {}
            _ => return Err(DENIED),
        }
    }
    let rec = gp.get("recipient").ok_or(DENIED)?;
    if rec.str_at("mode") == Some("name") && rec.str_at("name") != Some(peer) {
        return Err(DENIED);
    }
    // explicit per-peer quotas: every capability of a screening grant is bounded
    let caps = gp.arr_at("capabilities").ok_or(DENIED)?;
    if caps.is_empty() || caps.iter().any(|cap| cap.arr_at("quotas").map(|q| q.is_empty()).unwrap_or(true)) {
        return Err(DENIED);
    }
    Ok(())
}

/// Phase 2 gate: exact named recipient, Contour A single direct hop, single-use L2
/// `approve-pii-disclosure` owner command with a durable anti-replay nonce.
#[allow(clippy::too_many_arguments)]
fn pii_gate<'a>(
    cfg: &VCfg,
    c: &'a Value,
    j: &mut Journal,
    path: &GrantPath,
    issuer_name: &str,
    peer_ctx: &'a Value,
    policy: &Value,
    p: &Present<'a>,
) -> Result<(), Code> {
    let gp = path.rp();
    let rec = gp.get("recipient").ok_or(DENIED)?;
    if rec.str_at("mode") != Some("name") {
        return Err(DENIED);
    }
    let rname = rec.str_at("name").ok_or(DENIED)?;
    if policy.opt("pii_contour").map(|pc| pc.as_str() != Some("A")).unwrap_or(false) {
        return Err(DENIED);
    }
    if policy.path("peer_policies").and_then(|m| m.get(rname)).and_then(|pp| pp.bool_at("allow_pii")) == Some(false) {
        return Err(DENIED);
    }
    // Contour A: one direct hop from the vault to the exact authorized recipient
    let hops = peer_ctx.arr_at("route_hops").ok_or(DENIED)?;
    if hops.len() != 1 || hops[0].str_at("actor") != Some(rname) {
        return Err(DENIED);
    }
    if hops[0].str_at("role").map(|r| FORBIDDEN_HOP_ROLES.contains(&r)).unwrap_or(false) {
        return Err(DENIED);
    }
    let fields = peer_ctx.str_at("fields_sha256").filter(|f| is_hex64(f)).ok_or(DENIED)?;
    let cmd = peer_ctx.opt("approval_command").filter(|x| x.is_obj()).ok_or(DENIED)?;
    wire_typed(cfg, cmd, "seallink-owner-command/1")?;
    let cp = cmd.get("payload").ok_or(DENIED)?;
    if cp.str_at("command") != Some("approve-pii-disclosure") || cp.u64_at("level") != Some(2) {
        return Err(DENIED);
    }
    let args = cp.get("arguments").ok_or(DENIED)?;
    if args.str_at("grant_id") != Some(path.root_id.as_str())
        || args.str_at("recipient_name") != Some(rname)
        || args.str_at("route_mode") != Some("direct")
        || args.str_at("fields_sha256") != Some(fields)
        || cp.str_at("owner") != Some(issuer_name)
    {
        return Err(DENIED);
    }
    let req = OwnerCmdReq {
        command: cmd,
        device_proof: peer_ctx.opt("device_proof"),
        owner_manifest: None,
        is_foreign_service: false,
        expected_target_executor: gp.path_str("executor.name"),
        read_only: false,
    };
    let mut jo = Some(&mut *j);
    identity::verify_owner_command(cfg, c, &mut jo, &req, p).map(|_| ())
}

/// `verify_federation_disclosure` (SPEC-07 §3).
pub fn verify_federation_disclosure<'a>(
    cfg: &VCfg,
    chain_view: Option<&'a Value>,
    journal: Option<&mut Journal>,
    grant: &Value,
    peer_ctx: &'a Value,
    policy: &Value,
) -> Result<(), Code> {
    if !cfg.modules.has("federated-screening") {
        return Err("ACTION_UNSUPPORTED");
    }
    // presented grant: wire pipeline + (network, genesis) pin, bound to its issuance anchor
    let mut entry = Value::obj();
    entry.set("grant_id", Value::s(&grants::grant_id(grant)));
    for k in ["issuance_txid", "batch_proof"] {
        if let Some(v) = peer_ctx.opt(k) {
            entry.set(k, v.clone());
        }
    }
    let presented = [grant.clone()];
    let proof_path = [entry];
    let path = grants::load_path(cfg, &presented, &proof_path)?;
    // BOTH live ChainView and FencedJournal are mandatory
    let (c, j) = match (chain_view, journal) {
        (Some(c), Some(j)) => (c, j),
        _ => return Err(DENIED),
    };
    chain::check_chain_observation(cfg, c, cfg.risk_class)?;
    j.check_partition(cfg)?;
    j.check_continuity()?;
    let phase = peer_ctx.str_at("phase").unwrap_or("");
    if !matches!(phase, "screening" | "pii_disclosure") {
        return Err(DENIED);
    }
    // grant shape: root grant, concrete executor, dedicated revocable UTXO seal
    let gp = path.rp();
    if gp.has("executor_ref") || !gp.has("executor") || gp.has("parent") {
        return Err(DENIED);
    }
    if gp.path_str("revocation.mode") != Some("seal") || gp.path_str("revocation.kind") != Some("revocable") {
        return Err(DENIED);
    }
    durable_closures(c, j, &path)?;
    // mandatory recent_block on the active chain
    gp.str_at("recent_block")
        .and_then(|h| grants::block_height(c, h))
        .ok_or("CHAIN_RECENCY_INVALID")?;
    let p = Present {
        manifests: peer_ctx.opt("manifests"),
        origin_bundle: peer_ctx.opt("origin_bundle"),
        origin_bundles_by_oid: peer_ctx.opt("origin_bundles_by_oid"),
    };
    // issuer link.grant continuity, 0x0b, origin / ward status
    let ictx = grants::step7_issuer(cfg, c, j, &path, &p)?;
    if ictx.origin.is_none() {
        // A presented origin bundle that does not belong to the issuer's registration is
        // still verified and MUST bind this issuer (never silently ignored).
        if let Some(b) = p.origin_bundle {
            let view = origin::verify_origin_and_status(cfg, c, b, Some(&mut *j), &OriginOpts::default())?;
            if view.name != ictx.r.name || view.registration != (ictx.r.reg_txid.clone(), ictx.r.reg_vout) {
                return Err("ORIGIN_BINDING_INVALID");
            }
        }
    }
    if ictx.ward && phase == "pii_disclosure" {
        // guardian-quorum PII disclosure is deferred to a post-v1.0 SLIP
        return Err("WARD_AUTONOMOUS_FORBIDDEN");
    }
    // height / calendar window and issuer-expiry bound, then the live issuance anchor
    grants::grant_window(c, gp)?;
    let anchor = grants::verify_issuance(cfg, c, path.root, path.root_entry, false, None).map_err(|e| match e {
        // `recent_block` is already known to be on the active chain: an anchor outside
        // `(R, R + K]` is an invalid live issuance anchor (gaps/federation.md FD-04)
        "CHAIN_RECENCY_INVALID" => "CHAIN_FRAME_INVALID",
        e => e,
    });
    if let Ok(a_h) = anchor {
        let exp_blocks = cfg.profile().map(|pr| pr.name_expiry_blocks).unwrap_or(36000);
        if let Some(last) = ictx.r.updates.iter().filter(|u| u.height <= a_h).map(|u| u.height).max() {
            if gp.u64_at("not_after_height").unwrap_or(0) > last + exp_blocks {
                return Err("GRANT_WINDOW_CLOSED");
            }
        }
    }
    anchor?;
    grants::grant_seal(cfg, c, j, path.root, &path.root_id, None, None)?;
    // the grant's concrete executor is this (isolated vault) executor when one is configured
    if let Some(le) = policy.opt("local_executor") {
        if le.str_at("name") != gp.path_str("executor.name") || le.str_at("key") != gp.path_str("executor.key") {
            return Err("GRANT_EXECUTOR_MISMATCH");
        }
    }
    contract_binding(cfg, c, j, &path, peer_ctx)?;
    if phase == "screening" {
        screening_gate(peer_ctx, policy, gp)
    } else {
        pii_gate(cfg, c, j, &path, &ictx.r.name, peer_ctx, policy, &p)
    }
}
