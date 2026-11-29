//! Ward non-autonomy and slot-bound guardian quorum approvals (SPEC-04 §3.1, §3.3; SPEC-01 §4.2
//! rule 5), plus verifier-derived `GuardianEventClass`.

use crate::hash::{hex, sha256, signing_digest, unhex};
use crate::issuer;
use crate::journal::Journal;
use crate::json::{jcs, Value};
use crate::names::{self, ResolveOpts};
use crate::origin::OriginView;
use crate::registry::Registry;
use crate::verifier::{Code, VCfg};
use crate::wire::{approval_digest, quorum_required, verify_sigset, SigCtx, EVENT_CLASSES};

pub fn class_rank(c: &str) -> usize {
    EVENT_CLASSES.iter().position(|x| *x == c).unwrap_or(2)
}

/// Verifier-derived event class of a carrier payload (SPEC-04 §3.1 item 2).
pub fn derive_event_class(reg: &Registry, payload: &Value) -> &'static str {
    match payload.str_at("type").unwrap_or("") {
        "seallink-assent/1" => {
            if payload.str_at("target_type") == Some("seallink-migration/1") {
                "custody_change"
            } else {
                "contract_assent"
            }
        }
        "seallink-termination/1" | "seallink-statement/1" => "contract_assent",
        "seallink-grant/1" => {
            if payload.has("delegate") {
                return "custody_change";
            }
            let mut rank = 0usize;
            let single_use = payload.path_str("revocation.kind") == Some("single_use");
            if payload.has("contract_id") {
                rank = rank.max(2);
            }
            if single_use {
                rank = rank.max(1);
            }
            for cap in payload.arr_at("capabilities").map(|a| a.as_slice()).unwrap_or(&[]) {
                if cap.has("quotas") {
                    rank = rank.max(1);
                }
                let r = match cap.str_at("action").and_then(|a| reg.action(a)) {
                    Some(p) => class_rank(p.s("guardian_event_class")),
                    None => 2, // unknown/custom action fails closed to contract_assent
                };
                rank = rank.max(r);
            }
            EVENT_CLASSES[rank]
        }
        _ => "contract_assent",
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Eval {
    /// Live object: latest effective roster + guardians' live `link.grant` at tip.
    Tip,
    /// Anchored historical object: roster / guardians at `h_anchor`.
    Height(u64),
}

/// SPEC-04 §3.3 steps 2–6 for an envelope carrying `payload.guardian_context` +
/// `guardian_approvals[]`. `view` MUST have been evaluated at the same point as `eval`.
#[allow(clippy::too_many_arguments)]
pub fn verify_guardian_approvals(
    cfg: &VCfg,
    c: &Value,
    journal: &mut Option<&mut Journal>,
    view: &OriginView,
    envelope: &Value,
    ward_name: &str,
    eval: Eval,
    recent_block_height: Option<u64>,
) -> Result<(), Code> {
    let payload = envelope.get("payload").ok_or("WARD_AUTONOMOUS_FORBIDDEN")?;
    let gc = payload.get("guardian_context").ok_or("WARD_AUTONOMOUS_FORBIDDEN")?;
    let approvals = envelope.arr_at("guardian_approvals").ok_or("WARD_AUTONOMOUS_FORBIDDEN")?;
    // 2. origin / ward binding
    if gc.str_at("origin_id") != Some(view.origin_id.as_str()) || gc.str_at("ward_name") != Some(ward_name) {
        return Err("ORIGIN_UNVERIFIED");
    }
    // 3. revision
    let rev = gc.u64_at("revision").unwrap_or(0);
    if rev != view.revision || approvals.iter().any(|a| a.u64_at("revision") != Some(rev)) {
        return Err("GUARDIAN_QUORUM_UNMET");
    }
    let now = crate::chain::decision_now(c);
    let tip = c.u64_at("tip_height").unwrap_or(0);
    let eval_h = match eval {
        Eval::Tip => tip,
        Eval::Height(h) => h,
    };
    // 4. Pass 1 — every slot state before any signature / 0x0b check
    let mut guardians: Vec<(String, String)> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    let mut resolved = Vec::new();
    for a in approvals {
        let slot_no = a.u64_at("slot").ok_or("GUARDIAN_INACTIVE")?;
        let slot = view.slots.iter().find(|s| s.slot == slot_no).ok_or("GUARDIAN_INACTIVE")?;
        if slot.state != "active" {
            return Err("GUARDIAN_INACTIVE");
        }
        if let (Some(j), Some((t, v))) = (journal.as_deref(), slot.outpoint.as_ref()) {
            if j.slot_closure(&view.origin_id, slot_no, t, *v).is_some() {
                return Err("GUARDIAN_INACTIVE");
            }
        }
        let pin = slot.guardian.as_ref().ok_or("GUARDIAN_INACTIVE")?;
        if pin.str_at("name") != a.str_at("guardian_name") {
            return Err("GUARDIAN_INACTIVE");
        }
        if let Some(term) = &slot.term {
            if term.str_at("mode") == Some("calendar") {
                if let Some(na) = term.u64_at("not_after_unix") {
                    if now >= na {
                        return Err("GUARDIAN_INACTIVE");
                    }
                }
                // `ceiling_height` is an exclusive failsafe ceiling (SPEC-GAPS G-046)
                if let Some(ch) = term.u64_at("ceiling_height") {
                    if eval_h >= ch {
                        return Err("GUARDIAN_INACTIVE");
                    }
                }
            }
        }
        let opts = ResolveOpts {
            at_height: match eval {
                Eval::Tip => None,
                Eval::Height(h) => Some(h),
            },
            expected_registration: pin.get("registration"),
            expected_owner_policy: pin.get("owner_policy"),
            require_writer: true,
            require_history: true,
            rebind_resolved: false,
            skip_expiry: false,
        };
        let g = names::resolve_name(cfg, c, pin.str_at("name").unwrap_or(""), &opts).map_err(|_| "GUARDIAN_INACTIVE")?;
        // a guardian whose live name carries no `link.grant` cannot approve (Pass 1)
        if g.value().path("link.grant").is_none() {
            return Err("GUARDIAN_INACTIVE");
        }
        // link.grant continuity back to recent_block for live objects
        if eval == Eval::Tip {
            if let Some(rb) = recent_block_height {
                let pol = a.path("signatures.policy");
                match names::resolve_role_policy(cfg, &g, "grant", pol, Some(rb), None) {
                    Ok(_) | Err("WIRE_SIGNATURE") => {}
                    Err(_) => return Err("GUARDIAN_INACTIVE"),
                }
            }
        }
        // pairwise-distinct guardians; a registration outpoint identifies exactly one name, so a
        // repeated registration is the same guardian whatever name it is presented under
        let gid = (String::new(), g.reg_key());
        if guardians.contains(&gid) {
            return Err("GUARDIAN_INACTIVE");
        }
        guardians.push(gid);
        for s in a.path("signatures.sigs").and_then(|x| x.as_arr()).map(|x| x.as_slice()).unwrap_or(&[]) {
            let pk = s.str_at("pk").unwrap_or("").to_string();
            if keys.contains(&pk) {
                return Err("GUARDIAN_INACTIVE");
            }
            keys.push(pk);
        }
        resolved.push((a, g));
    }
    // 5. Pass 2 — policy equality, 0x0b cutoff, slot-bound signatures
    let digest = signing_digest(payload);
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: false,
    };
    let mut satisfied = 0u64;
    for (a, g) in &resolved {
        let ss = a.get("signatures").ok_or("WIRE_SIGNATURE")?;
        let pol = ss.get("policy").ok_or("WIRE_SIGNATURE")?;
        names::resolve_role_policy(cfg, g, "grant", Some(pol), None, None).map_err(|e| match e {
            "NAME_ROLE_CHANGED" | "NAME_VALUE_INVALID" => "WIRE_SIGNATURE",
            o => o,
        })?;
        let mut cutoff = issuer::compromise_cutoff(cfg, g, "grant", pol);
        if let Some(j) = journal.as_deref() {
            let ph = hex(&sha256(&jcs(pol)));
            for cl in j.role_closures(&g.name, &g.reg_key(), "grant") {
                if cl.cause == "CRED_ISSUER_CLOSED"
                    && cl.subject.as_ref().and_then(|s| s.str_at("policy_sha256")).map(|p| p == ph).unwrap_or(true)
                {
                    let hc = cl.subject.as_ref().and_then(|s| s.u64_at("cutoff_height")).unwrap_or(0);
                    cutoff = Some(cutoff.map(|x| x.min(hc)).unwrap_or(hc));
                }
            }
        }
        if let Some(hc) = cutoff {
            if eval_h >= hc {
                return Err("CRED_ISSUER_CLOSED");
            }
        }
        let slot = a.u64_at("slot").unwrap_or(0) as u32;
        let ad = approval_digest(&digest, slot, a.str_at("guardian_name").unwrap_or(""));
        if !verify_sigset(ss, &ad, &sctx) {
            return Err("WIRE_SIGNATURE");
        }
        satisfied += 1;
    }
    // 6. event class + threshold against revision_size
    let derived = derive_event_class(cfg.reg, payload);
    if gc.str_at("event_class") != Some(derived) {
        return Err("GUARDIAN_QUORUM_UNMET");
    }
    let q = view.quorums.as_ref().and_then(|q| q.get(derived)).ok_or("GUARDIAN_QUORUM_UNMET")?;
    let need = quorum_required(q, view.revision_size).ok_or("GUARDIAN_QUORUM_UNMET")?;
    if satisfied < need {
        return Err("GUARDIAN_QUORUM_UNMET");
    }
    let _ = unhex;
    Ok(())
}
