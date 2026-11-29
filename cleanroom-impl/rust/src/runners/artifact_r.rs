//! §4.5 `artifact_ticket` (PROFILE-artifact-v1 Gatekeeper) and §4.4 `historical_rereg`.

use super::names_r::journal_of;
use super::{inputs, RunnerFn};
use crate::artifact;
use crate::json::Value;
use crate::names::{self, ResolveOpts};
use crate::registry::Registry;
use crate::verifier::{Code, Outcome, VCfg};
use std::collections::BTreeMap;

pub fn register(m: &mut BTreeMap<&'static str, RunnerFn>) {
    m.insert("artifact_ticket", artifact_ticket);
    m.insert("historical_rereg", historical_rereg);
}

fn artifact_ticket(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let mut journal = match journal_of(&cfg, inp) {
        Ok(j) => j,
        Err(e) => return Outcome::refuse(e),
    };
    let r = (|| -> Result<(), Code> {
        let chain_v = inp.get("chain").ok_or("CHAIN_UNHEALTHY")?;
        artifact::verify_artifact_ticket(
            &cfg,
            chain_v,
            inp.get("policy").unwrap_or(&Value::Null),
            inp.get("ticket").unwrap_or(&Value::Null),
            journal.as_mut(),
            inp.opt("origin_bundles_by_oid"),
            inp.opt("provisional_revocations"),
        )
        .map(|_| ())
    })();
    if inp.opt("expect_zero_writes").and_then(|v| v.as_bool()) == Some(true) && journal.as_ref().map(|j| j.writes != 0).unwrap_or(false) {
        return Outcome::harness("postcondition expect_zero_writes");
    }
    Outcome::from_result(r)
}

/// One ChainView, four simultaneous facts (RUNNERS.md §4.4 `historical_rereg`).
fn historical_rereg(reg: &Registry, case: &Value) -> Outcome {
    let inp = inputs(case);
    let cfg = VCfg::from_case(reg, case);
    let r = (|| -> Result<(), String> {
        let c = inp.get("chain").ok_or("chain")?;
        let name = inp.str_at("name").ok_or("name")?;
        // 1. the new holder resolves live
        let new = ResolveOpts {
            expected_registration: inp.opt("new_registration"),
            expected_owner_policy: inp.opt("new_owner_policy"),
            ..ResolveOpts::live()
        };
        names::resolve_name(&cfg, c, name, &new).map_err(|e| format!("new holder: {}", e))?;
        // 2. the old holder is no longer the live owner
        let old = ResolveOpts {
            expected_registration: inp.opt("old_registration"),
            expected_owner_policy: inp.opt("old_owner_policy"),
            ..ResolveOpts::live()
        };
        match names::resolve_name(&cfg, c, name, &old) {
            Err("NAME_OWNER_MISMATCH") => {}
            other => return Err(format!("old holder live: {:?} want NAME_OWNER_MISMATCH", other.err())),
        }
        // 3. the old holder's historical eternal credential still verifies
        let cred = |doc: Option<&Value>, anchor: Option<&Value>| -> Result<(), Code> {
            let args = crate::credentials::CredentialArgs {
                anchor_txid: anchor.and_then(|a| a.as_str()),
                ..Default::default()
            };
            crate::credentials::verify_credential(&cfg, c, doc.unwrap_or(&Value::Null), &args, None).map(|_| ())
        };
        cred(inp.opt("old_credential"), inp.opt("old_anchor_txid")).map_err(|e| format!("old eternal credential: {}", e))?;
        // 4. a credential anchored after the old registration expired is refused
        match cred(inp.opt("post_expiry_credential"), inp.opt("post_expiry_anchor_txid")) {
            Err("NAME_EXPIRED") => Ok(()),
            other => Err(format!("post-expiry credential: {:?} want NAME_EXPIRED", other.err())),
        }
    })();
    match r {
        Ok(()) => Outcome::admit(),
        Err(m) => Outcome::harness(&m),
    }
}
