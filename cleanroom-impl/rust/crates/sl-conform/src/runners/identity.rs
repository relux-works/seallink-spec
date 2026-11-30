//! Runners for SPEC-03 identity, custody, sets, auth & owner control (sl-identity),
//! RUNNERS.md §4.2 / §4.3: `set_entry`, `cert_entry_proof`, `member_entry_proof`, `statement`,
//! `auth_challenge`, `auth_upgrade`, `owner_command`.

use crate::case::Case;
use crate::config::VerifierConfig;
use crate::outcome::Outcome;
use crate::registry::Registry;
use crate::runners::chain::{chain_config, journal_input, refusal};
use sl_chain::{ChainView, FencedJournal, Outpoint};
use sl_core::Value;
use sl_identity::{
    parse_set_kind, verify_auth_challenge, verify_auth_upgrade, verify_cert_entry_proof, verify_member_entry_proof, verify_owner_command, verify_set_entry, verify_statement, AuthChallengeOptions, AuthUpgradeOptions,
    CertEntryOptions, IdentityConfig, OriginInputs, OwnerCommandOptions, OwnerOptions, PrivateBody, SetEntryOptions, StatementOptions,
};

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("set_entry", run_set_entry);
    reg.register("cert_entry_proof", run_cert_entry_proof);
    reg.register("member_entry_proof", run_member_entry_proof);
    reg.register("statement", run_statement);
    reg.register("auth_challenge", run_auth_challenge);
    reg.register("auth_upgrade", run_auth_upgrade);
    reg.register("owner_command", run_owner_command);
}

/// The SPEC-03 verifier configuration of a case (RUNNERS.md §2 defaults + overrides).
pub fn identity_config(cfg: &VerifierConfig) -> IdentityConfig {
    IdentityConfig {
        chain: chain_config(cfg),
        risk_class: cfg.risk_class,
        enabled_modules: cfg.enabled_modules.clone(),
        allowed_fido2_origins: cfg.allowed_fido2_origins.clone(),
        is_foreign_service: cfg.is_foreign_service,
        trusted_origin_issuer_pins: cfg.trusted_origin_issuer_pins.clone(),
        required_depth: cfg.required_depth,
        max_automaton_steps: cfg.max_automaton_steps,
    }
}

fn view(case: &Case) -> ChainView {
    ChainView::from_value(case.input("chain").unwrap_or(&Value::Null))
}

fn origin_inputs(case: &Case) -> OriginInputs<'_> {
    OriginInputs { origin_bundle: case.input("origin_bundle").filter(|v| !v.is_null()), origin_bundles_by_oid: case.input("origin_bundles_by_oid").filter(|v| !v.is_null()) }
}

/// Owner options from the case: `manifest_key` (`owner_manifest` / `operator_manifest`),
/// `manifests`, origin material, `expected_owner_policy`, `expected_registration`.
fn owner_options<'a>(case: &'a Case, manifest_key: &str) -> Result<OwnerOptions<'a>, Outcome> {
    let expected_registration = match case.input("expected_registration") {
        None | Some(Value::Null) => None,
        Some(v) => Some(Outpoint::from_value(v).ok_or_else(|| Outcome::harness_error("expected_registration: malformed outpoint"))?),
    };
    Ok(OwnerOptions {
        expected_registration,
        expected_owner_policy: case.input("expected_owner_policy").cloned(),
        owner_manifest: case.input(manifest_key).filter(|v| !v.is_null()),
        manifests: case.input("manifests").filter(|v| !v.is_null()),
        // SPEC-GAP IDEN-G14
        record_manifest_head: false,
        origin: origin_inputs(case),
    })
}

/// Runner `journal` input, or a fresh journal for verifiers that always write.
// SPEC-GAP IDEN-G13
fn journal_or_fresh(case: &Case) -> Result<FencedJournal, Outcome> {
    match journal_input(case) {
        Ok(Some(j)) => Ok(j),
        Ok(None) => Ok(FencedJournal::new([0u8; 32])),
        Err(r) => Err(refusal(r)),
    }
}

fn private_body(case: &Case) -> Result<Option<PrivateBody>, Outcome> {
    match (case.input_str("private_body_hex"), case.input_str("private_body_salt_hex")) {
        (None, None) => Ok(None),
        (Some(b), Some(s)) => {
            let body = sl_core::from_hex(b).ok_or_else(|| Outcome::harness_error("private_body_hex: not hex"))?;
            let salt = sl_core::hex32(s).ok_or_else(|| Outcome::harness_error("private_body_salt_hex: not hex64"))?;
            Ok(Some(PrivateBody { body, salt }))
        }
        _ => Err(Outcome::harness_error("private_body_hex and private_body_salt_hex must be given together")),
    }
}

macro_rules! tryo {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(o) => return o,
        }
    };
}

macro_rules! req {
    ($case:expr, $k:expr) => {
        match $case.require($k) {
            Ok(v) => v,
            Err(e) => return Outcome::harness_error(e),
        }
    };
}

/// `set_entry`: unified chain-anchored `verify_set_entry(entry_proof, set_kind, owner_name, chain, ...)`.
fn run_set_entry(case: &Case) -> Outcome {
    let cfg = identity_config(&case.config());
    let view = view(case);
    let ep = req!(case, "entry_proof");
    let Some(kind) = case.input_str("set_kind") else { return Outcome::harness_error("set_kind: expected string") };
    let Some(owner_name) = case.input_str("owner_name") else { return Outcome::harness_error("owner_name: expected string") };
    let kind = match parse_set_kind(kind) {
        Ok(k) => k,
        Err(r) => return refusal(r),
    };
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let opts = SetEntryOptions { owner: tryo!(owner_options(case, "owner_manifest")), observe: true, ..Default::default() };
    match verify_set_entry(&view, &cfg, ep, kind, owner_name, journal.as_mut(), &opts) {
        Ok(e) => Outcome::admit().with_detail(format!("{} entry of {} (seal {:?})", kind.as_str(), e.resolved.name, e.seal)),
        Err(r) => refusal(r),
    }
}

fn statement_options<'a>(case: &'a Case) -> Result<StatementOptions<'a>, Outcome> {
    Ok(StatementOptions {
        owner: owner_options(case, "owner_manifest")?,
        device_proof: case.input("device_proof").filter(|v| !v.is_null()),
        expected_policy: case.input("expected_policy").filter(|v| !v.is_null()),
        private_body: private_body(case)?,
    })
}

/// `cert_entry_proof`: `verify_cert_entry_proof(cert_proof, statement, chain, ...)`.
fn run_cert_entry_proof(case: &Case) -> Outcome {
    let cfg = identity_config(&case.config());
    let view = view(case);
    let (cp, st) = (req!(case, "cert_proof"), req!(case, "statement"));
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let opts = CertEntryOptions { owner: tryo!(owner_options(case, "owner_manifest")), statement: tryo!(statement_options(case)) };
    match verify_cert_entry_proof(&view, &cfg, cp, st, journal.as_mut(), &opts) {
        Ok(v) => Outcome::admit().with_detail(format!("{} statement {} by {:?}", v.statement.statement_kind, v.statement.statement_id, v.statement.signer)),
        Err(r) => refusal(r),
    }
}

/// `member_entry_proof`: `verify_member_entry_proof(...)` (`verify_set_entry("members")` +
/// `NamePin` equality + `operator_min_depth`).
fn run_member_entry_proof(case: &Case) -> Outcome {
    let cfg = identity_config(&case.config());
    let view = view(case);
    let (mp, pin) = (req!(case, "member_proof"), req!(case, "member_pin"));
    let Some(op) = case.input_str("operator_name") else { return Outcome::harness_error("operator_name: expected string") };
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let opts = SetEntryOptions { owner: tryo!(owner_options(case, "operator_manifest")), observe: true, ..Default::default() };
    match verify_member_entry_proof(&view, &cfg, mp, pin, op, journal.as_mut(), &opts) {
        Ok(e) => Outcome::admit().with_detail(format!("member {:?} of {}", e.entry.str_of("name"), e.resolved.name)),
        Err(r) => refusal(r),
    }
}

/// `statement`: `verify_statement(...)`.
fn run_statement(case: &Case) -> Outcome {
    let cfg = identity_config(&case.config());
    let view = view(case);
    let st = req!(case, "statement");
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let opts = tryo!(statement_options(case));
    match verify_statement(&view, &cfg, st, journal.as_mut(), &opts) {
        Ok(v) => Outcome::admit().with_detail(format!("{} by {:?} ({})", v.statement_kind, v.signer, v.issuer.name)),
        Err(r) => refusal(r),
    }
}

/// `auth_challenge`: `verify_auth_challenge(...)` (`forbid_ward = true`, FIDO2 gating,
/// `expected_rp_id`, durable nonce).
fn run_auth_challenge(case: &Case) -> Outcome {
    let cfg = identity_config(&case.config());
    let view = view(case);
    let ch = req!(case, "challenge");
    let Some(service_id) = case.input_str("service_id") else { return Outcome::harness_error("service_id: expected string") };
    let mut journal = tryo!(journal_or_fresh(case));
    let opts = AuthChallengeOptions {
        expected_audience: case.input_str("expected_audience"),
        expected_channel_binding: case.input_str("expected_channel_binding"),
        expected_rp_id: case.input_str("expected_rp_id"),
        auth_proof: case.input("auth_proof").filter(|v| !v.is_null()),
        owner: tryo!(owner_options(case, "owner_manifest")),
        read_only: false,
    };
    let before = journal.writes();
    match verify_auth_challenge(&view, &cfg, ch, service_id, &mut journal, &opts) {
        Ok(v) => {
            if let Some(exp) = case.input("expect_registration").filter(|v| !v.is_null()) {
                let got = v.registration.as_ref().map(Outpoint::to_value);
                if got.as_ref().map(Value::to_jcs) != Some(exp.to_jcs()) {
                    return Outcome::harness_error(format!("expect_registration {exp} != verified {got:?}"));
                }
            }
            if journal.writes() <= before {
                return Outcome::harness_error("admitted challenge did not durably consume its nonce");
            }
            Outcome::admit().with_detail(format!("{} {} name {:?}", v.auth_alg, v.auth_pubkey, v.name))
        }
        Err(r) => refusal(r),
    }
}

/// `auth_upgrade`: `verify_auth_upgrade(...)` (`forbid_ward = true`, verifier-issued nonce,
/// provisional `rp_id` continuity).
fn run_auth_upgrade(case: &Case) -> Outcome {
    let vc = case.config();
    let cfg = identity_config(&vc);
    let view = view(case);
    let up = req!(case, "upgrade");
    let Some(service_id) = case.input_str("expected_service_id") else { return Outcome::harness_error("expected_service_id: expected string") };
    let Some(pk) = case.input_str("expected_provisional_auth_pubkey") else { return Outcome::harness_error("expected_provisional_auth_pubkey: expected string") };
    let mut journal = match journal_input(case) {
        Ok(j) => j,
        Err(r) => return refusal(r),
    };
    let opts = AuthUpgradeOptions {
        expected_service_id: service_id,
        provisional_auth_alg: &vc.expected_provisional_auth_alg,
        provisional_auth_pubkey: pk,
        provisional_rp_id: case.input_str("expected_provisional_rp_id"),
        expected_account_id: case.input_str("expected_account_id"),
        expected_audience: case.input_str("expected_audience"),
        expected_channel_binding: case.input_str("expected_channel_binding"),
        expected_rp_id: case.input_str("expected_rp_id"),
        auth_proof: case.input("auth_proof").filter(|v| !v.is_null()),
        owner: tryo!(owner_options(case, "owner_manifest")),
        read_only: false,
    };
    match verify_auth_upgrade(&view, &cfg, up, journal.as_mut(), &opts) {
        Ok(v) => Outcome::admit().with_detail(format!("{:?} {:?}", v.name, v.registration)),
        Err(r) => refusal(r),
    }
}

/// `owner_command`: `verify_owner_command(...)` (`forbid_ward = true`, `is_foreign_service` ->
/// `DEVICE_UNAUTHORIZED`, `operator_min_depth`).
fn run_owner_command(case: &Case) -> Outcome {
    let cfg = identity_config(&case.config());
    let view = view(case);
    let cmd = req!(case, "command");
    let mut journal = tryo!(journal_or_fresh(case));
    let opts = OwnerCommandOptions { expected_target_executor: case.input_str("expected_target_executor"), owner: tryo!(owner_options(case, "owner_manifest")), read_only: false };
    match verify_owner_command(&view, &cfg, cmd, case.input("device_proof").filter(|v| !v.is_null()), &mut journal, &opts) {
        Ok(v) => Outcome::admit().with_detail(format!("{} L{} by {}", v.command, v.level, v.owner)),
        Err(r) => refusal(r),
    }
}

#[cfg(test)]
mod tests {
    use crate::case::{load_cases, CaseSuite};

    /// Diagnostic dump of every identity-runner case (`SL_IDENTITY_FILTER` = id substring).
    #[test]
    #[ignore]
    fn dump_identity_details() {
        let mut reg = crate::registry::Registry::new();
        super::register(&mut reg);
        let filter = std::env::var("SL_IDENTITY_FILTER").unwrap_or_default();
        for suite in CaseSuite::ALL {
            for c in load_cases(suite).expect("cases") {
                let Some(run) = reg.get(&c.runner) else { continue };
                if !c.id.contains(&filter) {
                    continue;
                }
                let o = run(&c);
                let mark = if c.expected.matches(&o) { "ok  " } else { "FAIL" };
                println!("{mark} {} [{}] want {} got {} :: {}", c.id, c.runner, c.expected, o, o.detail);
            }
        }
    }
}
