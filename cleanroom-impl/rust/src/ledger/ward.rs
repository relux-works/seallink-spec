use super::*;
use crate::{name, origin, trace::Journal, wire};
use std::collections::HashSet;

const INACTIVE: &str = "GUARDIAN_INACTIVE";
const QUORUM: &str = "GUARDIAN_QUORUM_UNMET";

/// The caller has already checked the ward envelope's typed-wire signatures and authenticated its active origin.
/// Evaluate signatory eligibility before checking any signatory's authoritative role or compromise status.
pub fn ward_approvals(
    i: &Value,
    env: &Value,
    status: &origin::Status,
    class: &str,
    at: Option<u64>,
    now: u64,
    mods: &[&str],
) -> Result<(), String> {
    let gc = &env["payload"]["guardian_context"];
    let approvals = env["guardian_approvals"]
        .as_array()
        .ok_or("WARD_AUTONOMOUS_FORBIDDEN")?;
    if gc["origin_id"].as_str() != Some(&status.oid) || gc["ward_name"] != status.binding["name"] {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    let g = &status.roster;
    if gc["revision"] != g["revision"] || approvals.iter().any(|a| a["revision"] != g["revision"]) {
        return Err(QUORUM.into());
    }
    let c = &i["chain"];
    let h = at.or(c["tip_height"].as_u64()).ok_or(UNHEALTHY)?;
    let journal = if let Some(seed) = i.get("journal") {
        Some(
            Journal::from_seed(
                seed,
                c["network"].as_str().ok_or(UNHEALTHY)?,
                c["genesis"].as_str().ok_or(UNHEALTHY)?,
            )?
            .0,
        )
    } else {
        None
    };
    let mut guardians = HashSet::new();
    let mut regs = HashSet::new();
    let mut keys = HashSet::new();
    let mut eligible = Vec::new();
    for a in approvals {
        let slot = a["slot"].as_u64().ok_or(INACTIVE)?.to_string();
        let record = &status.slot_records[&slot]["payload"];
        let guardian = &record["guardian"];
        let n = guardian["name"].as_str().ok_or(INACTIVE)?;
        let live = &status.slot_seals[&slot];
        let subject = json!({"subject_kind":"guardian_slot","origin_id":status.oid,"slot":a["slot"],"outpoint":{"txid":live["txid"],"vout":live["vout"]}});
        if status.slots[&slot] != "active"
            || journal.as_ref().is_some_and(|j| j.is_closed(&subject))
            || a["guardian_name"] != n
            || !guardians.insert(n)
            || !regs.insert(wire::jcs(&guardian["registration"]))
        {
            return Err(INACTIVE.into());
        }
        if record["term"]["mode"] == "calendar" {
            let until = record["term"]["not_after_unix"].as_u64().ok_or(INACTIVE)?;
            let ceiling = record["term"]["ceiling_height"].as_u64().ok_or(INACTIVE)?;
            if now >= until
                || h >= ceiling
                || i["origin_bundle"]["opened_majority_unix"]
                    .as_u64()
                    .is_some_and(|m| until > m)
            {
                return Err(INACTIVE.into());
            }
        }
        for sig in a["signatures"]["sigs"].as_array().ok_or(INACTIVE)? {
            if !keys.insert(sig["pk"].as_str().ok_or(INACTIVE)?) {
                return Err(INACTIVE.into());
            }
        }
        let head = name::resolve(
            c,
            n,
            &guardian["registration"],
            &guardian["owner_policy"],
            at,
            true,
        )
        .map_err(|_| INACTIVE)?;
        if let Some(oid) = head["historical_origin"].as_str() {
            let mut req = i.clone();
            req["origin_bundle"] = i["origin_bundles_by_oid"].get(oid).ok_or(INACTIVE)?.clone();
            if let Some(at) = at {
                req["at_height"] = json!(at);
                req["at_time"] = json!(now)
            }
            let owned = origin::verify(&req, mods).map_err(|e| {
                if e.starts_with("unimplemented") {
                    e
                } else {
                    INACTIVE.into()
                }
            })?;
            if owned.ward
                || owned.oid != oid
                || !super::contracts::pin_matches(guardian, &owned.binding)
            {
                return Err(INACTIVE.into());
            }
        }
        eligible.push((a, guardian, head));
    }
    for (a, guardian, head) in eligible {
        let policy = &a["signatures"]["policy"];
        name::check_break(&head, &c["genesis"], "grant", policy, h)?;
        let mut req = json!({"chain":c,"name":guardian["name"],"expected_registration":guardian["registration"],"expected_owner_policy":guardian["owner_policy"],"check_role":"grant","presented_role_policy":policy});
        if let Some(at) = at {
            req["at_height"] = json!(at)
        }
        if env["payload"]["type"] == "seallink-grant/1" {
            let hash = env["payload"]["recent_block"].as_str().ok_or(INACTIVE)?;
            req["recent_block_height"] = c["blocks"].get(hash).ok_or(INACTIVE)?.clone();
        }
        if let Err(reason) = name::run_name(&req, mods) {
            return Err(
                if reason == "WIRE_SIGNATURE" || reason == "NAME_ROLE_CHANGED" {
                    "WIRE_SIGNATURE".into()
                } else {
                    reason
                },
            );
        }
    }
    let q = &g["quorums"][class];
    let width = g["revision_size"].as_u64().ok_or(QUORUM)?;
    let num = q["num"].as_u64().ok_or(QUORUM)?;
    let den = q["den"].as_u64().filter(|v| *v > 0).ok_or(QUORUM)?;
    let threshold = width
        .checked_mul(num)
        .ok_or(QUORUM)?
        .div_ceil(den)
        .max(q["min"].as_u64().ok_or(QUORUM)?);
    if gc["event_class"] != class || (approvals.len() as u64) < threshold {
        return Err(QUORUM.into());
    }
    Ok(())
}
