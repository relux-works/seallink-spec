//! §4.2 name / issuer runners and the §4.6 journal-only runners.

use super::{inputs, RunnerFn};
use crate::chain;
use crate::hash::unhex32;
use crate::journal::Journal;
use crate::json::Value;
use crate::names::{self, ResolveOpts};
use crate::registry::Registry;
use crate::verifier::{Code, Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("name_resolve", name_resolve);
    m.insert("continuity", continuity);
    m.insert("replay_journal_tamper", replay_journal_tamper);
    m.insert("journal_cas_fence", journal_cas_fence);
    m.insert("journal_entry_wire", journal_entry_wire);
    m.insert("init_verifier", init_verifier);
    m.insert("issuer_role", issuer_role);
}

/// Optional `journal` input -> seeded journal (continuity is checked by the caller).
pub fn journal_of(cfg: &VCfg, inp: &Value) -> Result<Option<Journal>, Code> {
    match inp.opt("journal") {
        Some(seed) => Journal::from_seed(cfg, seed).map(Some),
        None => Ok(None),
    }
}

fn name_resolve(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let chain_v = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        let name = inp.str_at("name").ok_or("NAME_NOT_FOUND")?;
        let mut journal = journal_of(&cfg, inp)?;
        if let Some(j) = &journal {
            j.check_continuity()?;
        }
        chain::check_chain_observation(&cfg, chain_v, cfg.risk_class)?;
        let opts = ResolveOpts {
            at_height: inp.opt("at_height").and_then(|v| v.as_u64()),
            expected_registration: inp.opt("expected_registration"),
            expected_owner_policy: inp.opt("expected_owner_policy"),
            require_writer: inp.opt("require_writer").and_then(|v| v.as_bool()).unwrap_or(true),
            require_history: inp.opt("require_history").and_then(|v| v.as_bool()).unwrap_or(true),
            rebind_resolved: false,
            skip_expiry: false,
        };
        let res = names::resolve_name(&cfg, chain_v, name, &opts)?;
        if let Some(role) = inp.opt("check_role").and_then(|v| v.as_str()) {
            names::resolve_role_policy(
                &cfg,
                &res,
                role,
                inp.opt("presented_role_policy"),
                inp.opt("recent_block_height").and_then(|v| v.as_u64()),
                journal.as_mut(),
            )?;
        }
        if inp.opt("check_manifest").and_then(|v| v.as_bool()) == Some(true) {
            let man = names::resolve_manifest(&cfg, chain_v, &res, inp.opt("manifests"), None, journal.as_mut())?;
            // explicit head persistence (multi-step `manifest` operations)
            if inp.opt("persist_manifest_head").and_then(|v| v.as_bool()) == Some(true) {
                if let Some(j) = journal.as_mut() {
                    j.record_manifest(&cfg, &res, man, &crate::hash::hex(&crate::hash::content_addr(man)))?;
                }
            }
        }
        Ok(())
    })();
    Outcome::from_result(r)
}

fn continuity(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = Journal::from_seed(&cfg, inp.get("journal").unwrap_or(&Value::Null)).and_then(|j| j.check_continuity());
    Outcome::from_result(r)
}

fn replay_journal_tamper(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let entries: Vec<Value> = inp.arr_at("entries").cloned().unwrap_or_default();
    let witness = match (
        inp.opt("witness_pos").and_then(|v| v.as_u64()),
        inp.opt("witness_commitment").and_then(|v| v.as_str()).and_then(unhex32),
    ) {
        (Some(p), Some(c)) => Some((p, c)),
        _ => None,
    };
    let r = Journal::replay(
        &cfg,
        inp.str_at("journal_id").unwrap_or(""),
        &entries,
        inp.opt("receipt_store"),
        witness,
        inp.opt("require_witness").and_then(|v| v.as_bool()).unwrap_or(true),
        inp.opt("write_token_active").and_then(|v| v.as_bool()).unwrap_or(true),
    )
    .and_then(|j| j.check_continuity());
    Outcome::from_result(r)
}

/// Two replicas share one external witness; B fences (token 2); stale A (token 1) appends.
fn journal_cas_fence(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let mut a = Journal::new(inp.str_at("journal_id").unwrap_or(""));
    a.active_token = 2; // replica B advanced the shared witness' write_token
    let body = crate::json::parse(
        br#"{"expires_at":1795220300,"invocation_id":"0000000000000000000000000000000000000000000000000000000000000001","nonce":"0000000000000000000000000000000000000000000000000000000000000002","scope":"invocation"}"#,
    )
    .unwrap();
    Outcome::from_result(a.append(&cfg, "nonce", body))
}

fn journal_entry_wire(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let mut j = Journal::new(inp.str_at("journal_id").unwrap_or(""));
    let kind = inp.str_at("kind").unwrap_or("");
    let body = inp.get("body").cloned().unwrap_or(Value::Null);
    let before = (j.pos, j.commitment);
    match j.append(&cfg, kind, body) {
        Err(c) => {
            if (j.pos, j.commitment) != before || !j.entries.is_empty() {
                return Outcome::harness("append mutated state before refusing");
            }
            Outcome::refuse(c)
        }
        Ok(()) => {
            let bytes = crate::json::jcs(&j.entries[0]);
            if bytes.len() > 65536 {
                return Outcome::harness("entry exceeds 65536 bytes");
            }
            if let Some(n) = inp.opt("expect_exact_bytes").and_then(|v| v.as_u64()) {
                if bytes.len() as u64 != n {
                    return Outcome::harness("expect_exact_bytes");
                }
            }
            if inp.opt("expect_gt_16384").and_then(|v| v.as_bool()) == Some(true) && bytes.len() <= 16384 {
                return Outcome::harness("expect_gt_16384");
            }
            Outcome::from_result(crate::wire::verify_wire_bytes(&cfg.wire(), &bytes))
        }
    }
}

/// Verifier constructor pin validation: every trusted origin issuer pin must be a full NamePin.
fn init_verifier(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    Outcome::from_result(validate_pins(&cfg, inp.get("trusted_origin_issuer_pins")))
}

pub fn validate_pins(cfg: &VCfg, pins: Option<&Value>) -> Result<(), Code> {
    if crate::verifier::ledger_profile(&cfg.pinned_network).is_none() {
        return Err("CHAIN_MISMATCH");
    }
    if let Some(Value::Arr(a)) = pins {
        for p in a {
            if crate::wire::verify_fragment(cfg.reg, "schemas/common.schema.json#/$defs/NamePin", p).is_err() {
                return Err("ORIGIN_UNVERIFIED");
            }
        }
    } else if pins.map(|p| !p.is_null()).unwrap_or(false) {
        return Err("ORIGIN_UNVERIFIED");
    }
    Ok(())
}

fn issuer_role(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let chain_v = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        let mut journal = journal_of(&cfg, inp)?;
        if let Some(j) = &journal {
            j.check_continuity()?;
        }
        chain::check_chain_observation(&cfg, chain_v, cfg.risk_class)?;
        let chk = crate::issuer::IssuerCheck {
            issuer_pin: inp.get("issuer_pin").ok_or("NAME_NOT_FOUND")?,
            role: inp.str_at("role").unwrap_or(""),
            resolve_at_tip: inp.opt("resolve_at_tip").and_then(|v| v.as_bool()).unwrap_or(false),
            anchor_height: inp.u64_at("anchor_height").unwrap_or(0),
            rebind_resolved: false,
        };
        crate::issuer::verify_issuer_role_at_height(&cfg, chain_v, &chk, inp.get("envelope"), journal.as_mut())?;
        Ok(())
    })();
    Outcome::from_result(r)
}
