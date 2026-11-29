//! §4.2 set / statement runners and §4.3 authentication & owner-control runners.

use super::names_r::journal_of;
use super::{inputs, RunnerFn};
use crate::chain;
use crate::hash::unhex;
use crate::identity::{self, AuthReq, OwnerCmdReq, StatementReq, UpgradeReq};
use crate::journal::Journal;
use crate::json::{jcs, Value};
use crate::registry::Registry;
use crate::sets::{self, Present, SetReq};
use crate::verifier::{Code, Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("set_entry", set_entry);
    m.insert("member_entry_proof", member_entry_proof);
    m.insert("cert_entry_proof", cert_entry_proof);
    m.insert("statement", statement);
    m.insert("auth_challenge", auth_challenge);
    m.insert("auth_upgrade", auth_upgrade);
    m.insert("owner_command", owner_command);
}

pub fn present<'a>(inp: &'a Value) -> Present<'a> {
    Present {
        manifests: inp.opt("manifests"),
        origin_bundle: inp.opt("origin_bundle"),
        origin_bundles_by_oid: inp.opt("origin_bundles_by_oid"),
    }
}

/// Common prelude: optional journal continuity, then one consistent chain observation.
pub fn prelude(cfg: &VCfg, inp: &Value) -> Result<Option<Journal>, Code> {
    let journal = journal_of(cfg, inp)?;
    if let Some(j) = &journal {
        j.check_partition(cfg)?;
        j.check_continuity()?;
    }
    let c = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
    chain::check_chain_observation(cfg, c, cfg.risk_class)?;
    Ok(journal)
}

fn set_entry(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let kind = inp.str_at("set_kind").unwrap_or("");
        crate::merkle::set_depth(kind).ok_or("WIRE_MEMBER")?;
        let proof = inp.get("entry_proof").ok_or("WIRE_MEMBER")?;
        sets::wire_check_proof(&cfg, proof, kind)?;
        let mut journal = prelude(&cfg, inp)?;
        let c = inp.get("chain").unwrap();
        let mut j = journal.as_mut();
        sets::verify_set_entry(
            &cfg,
            c,
            &mut j,
            proof,
            SetReq {
                set_kind: kind,
                owner_name: inp.str_at("owner_name").unwrap_or(""),
                owner_manifest: inp.opt("owner_manifest"),
                expected_registration: inp.opt("expected_registration"),
                expected_owner_policy: inp.opt("expected_owner_policy"),
                required_depth: inp.opt("required_depth").and_then(|v| v.as_u64()).unwrap_or(1),
                codes: sets::GENERIC,
                forbid_ward: false,
                skip_seal: false,
                owner: None,
            },
            &present(inp),
        )?;
        Ok(())
    })();
    Outcome::from_result(r)
}

fn member_entry_proof(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let proof = inp.get("member_proof").ok_or("WIRE_MEMBER")?;
        sets::wire_check_proof(&cfg, proof, "members")?;
        let mut journal = prelude(&cfg, inp)?;
        let c = inp.get("chain").unwrap();
        let mut j = journal.as_mut();
        let se = sets::verify_set_entry(
            &cfg,
            c,
            &mut j,
            proof,
            SetReq {
                set_kind: "members",
                owner_name: inp.str_at("operator_name").unwrap_or(""),
                owner_manifest: inp.opt("operator_manifest"),
                expected_registration: inp.opt("expected_registration"),
                expected_owner_policy: inp.opt("expected_owner_policy"),
                required_depth: inp.opt("required_depth").and_then(|v| v.as_u64()).unwrap_or(1),
                codes: sets::GENERIC,
                forbid_ward: false,
                skip_seal: true,
                owner: None,
            },
            &present(inp),
        )?;
        let pin = inp.get("member_pin").ok_or("MANIFEST_MISMATCH")?;
        for k in ["name", "registration", "owner_policy"] {
            if se.entry.get(k).map(jcs) != pin.get(k).map(jcs) {
                return Err("MANIFEST_MISMATCH");
            }
        }
        if let Some(seal) = se.entry.get("seal") {
            let rd = inp.opt("required_depth").and_then(|v| v.as_u64()).unwrap_or(1);
            sets::check_seal(&cfg, c, &mut j, seal, rd)?;
        }
        Ok(())
    })();
    Outcome::from_result(r)
}

fn stmt_req<'a>(inp: &'a Value, cfg: &VCfg) -> StatementReq<'a> {
    let private_body = match (
        inp.opt("private_body_hex").and_then(|v| v.as_str()).and_then(unhex),
        inp.opt("private_body_salt_hex").and_then(|v| v.as_str()).and_then(unhex),
    ) {
        (Some(b), Some(s)) => Some((b, s)),
        _ => None,
    };
    StatementReq {
        statement: inp.get("statement").unwrap_or(&Value::Null),
        device_proof: inp.opt("device_proof"),
        owner_manifest: inp.opt("owner_manifest"),
        expected_policy: inp.opt("expected_policy"),
        is_foreign_service: cfg.is_foreign_service,
        private_body,
        receipt_signer: None,
    }
}

fn cert_entry_proof(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let proof = inp.get("cert_proof").ok_or("WIRE_MEMBER")?;
        let req = stmt_req(inp, &cfg);
        // wire checks precede any ledger work
        let wc = crate::wire::WireCfg {
            expected_type: Some("seallink-statement/1"),
            ..cfg.wire()
        };
        crate::wire::verify_object_wire(&wc, req.statement)?;
        sets::wire_check_proof(&cfg, proof, "certs")?;
        let mut journal = prelude(&cfg, inp)?;
        let c = inp.get("chain").unwrap();
        let mut j = journal.as_mut();
        identity::verify_cert_entry_proof(&cfg, c, &mut j, proof, inp.opt("owner_manifest"), &req, &present(inp))
    })();
    Outcome::from_result(r)
}

fn statement(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let req = stmt_req(inp, &cfg);
        let wc = crate::wire::WireCfg {
            expected_type: Some("seallink-statement/1"),
            ..cfg.wire()
        };
        crate::wire::verify_object_wire(&wc, req.statement)?;
        let mut journal = prelude(&cfg, inp)?;
        let c = inp.get("chain").unwrap();
        let mut j = journal.as_mut();
        identity::verify_statement(&cfg, c, &mut j, &req, &present(inp))
    })();
    Outcome::from_result(r)
}

fn auth_challenge(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let c = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        let mut journal = Journal::from_seed(&cfg, inp.get("journal").unwrap_or(&Value::Null))?;
        let req = AuthReq {
            envelope: inp.get("challenge").unwrap_or(&Value::Null),
            service_id: inp.str_at("service_id").unwrap_or(""),
            auth_proof: inp.opt("auth_proof"),
            expected_audience: inp.opt("expected_audience").and_then(|v| v.as_str()),
            expected_channel_binding: inp.opt("expected_channel_binding").and_then(|v| v.as_str()),
            expected_registration: inp.opt("expected_registration"),
            expected_rp_id: inp.opt("expected_rp_id").and_then(|v| v.as_str()),
        };
        identity::verify_auth_challenge(&cfg, c, &mut journal, &req, &present(inp))
    })();
    Outcome::from_result(r)
}

fn auth_upgrade(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let c = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        let mut journal = match inp.opt("journal") {
            Some(s) => Journal::from_seed(&cfg, s)?,
            None => Journal::new(""),
        };
        let req = UpgradeReq {
            auth: AuthReq {
                envelope: inp.get("upgrade").unwrap_or(&Value::Null),
                service_id: inp.str_at("expected_service_id").unwrap_or(""),
                auth_proof: inp.opt("auth_proof"),
                expected_audience: inp.opt("expected_audience").and_then(|v| v.as_str()),
                expected_channel_binding: inp.opt("expected_channel_binding").and_then(|v| v.as_str()),
                expected_registration: None,
                expected_rp_id: inp.opt("expected_rp_id").and_then(|v| v.as_str()),
            },
            expected_account_id: inp.opt("expected_account_id").and_then(|v| v.as_str()),
            expected_provisional_auth_pubkey: inp.str_at("expected_provisional_auth_pubkey").unwrap_or(""),
            expected_provisional_auth_alg: inp.opt("expected_provisional_auth_alg").and_then(|v| v.as_str()).unwrap_or("bip340"),
            expected_provisional_rp_id: inp.opt("expected_provisional_rp_id").and_then(|v| v.as_str()),
        };
        identity::verify_auth_upgrade(&cfg, c, &mut journal, &req, &present(inp))
    })();
    Outcome::from_result(r)
}

fn owner_command(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), Code> {
        let c = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        let mut journal = journal_of(&cfg, inp)?;
        let mut j = journal.as_mut();
        let req = OwnerCmdReq {
            command: inp.get("command").unwrap_or(&Value::Null),
            device_proof: inp.opt("device_proof"),
            owner_manifest: inp.opt("owner_manifest"),
            is_foreign_service: cfg.is_foreign_service,
            expected_target_executor: inp.opt("expected_target_executor").and_then(|v| v.as_str()),
            read_only: false,
        };
        identity::verify_owner_command(&cfg, c, &mut j, &req, &present(inp)).map(|_| ())
    })();
    Outcome::from_result(r)
}
