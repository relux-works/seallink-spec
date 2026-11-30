//! sl-chain against the `vectors/security-conformance.json` cases of its own runners, driven
//! directly through the public API (independent of the `sl-conform` harness). Run with
//! `--nocapture` to see every case's diagnostic.

use sl_chain::*;
use sl_core::Value;

fn cfg_of(inputs: &Value) -> ChainConfig {
    ChainConfig {
        pinned_network: inputs.str_of("pinned_network").unwrap_or("main").into(),
        pinned_genesis: inputs.str_of("pinned_genesis").unwrap_or(MAINNET_GENESIS).into(),
        require_observation_bracket: inputs.bool_of("require_observation_bracket").unwrap_or(true),
        operator_min_depth: inputs.u64_of("operator_min_depth").unwrap_or(1),
        max_history_steps: inputs.u64_of("max_history_steps").unwrap_or(4096),
        ..Default::default()
    }
}

fn run(case: &Value) -> Result<String, Refusal> {
    let i = case.get("inputs").unwrap();
    let cfg = cfg_of(i);
    let view = ChainView::from_value(i.get("chain").unwrap_or(&Value::Null));
    let depth = i.u64_of("required_depth").unwrap_or(cfg.operator_min_depth.max(1));
    let mut journal = match i.get("journal") {
        Some(j) => Some(FencedJournal::from_value(j)?),
        None => None,
    };
    match case.str_of("runner").unwrap() {
        "chain_obs" => {
            let rc = i.u64_of("risk_class").unwrap_or(1);
            let o = if i.bool_of("rebracket") == Some(true) { check_rebracket(&view, &cfg, rc)? } else { check_chain_observation(&view, &cfg, rc)? };
            Ok(format!("tip_age {}", o.tip_age))
        }
        "seal" => evaluate_seal(&view, &cfg, i.get("seal").unwrap(), depth)?.into_result().map(|x| format!("{x:?}")),
        "single_use_seal" => {
            let ca = sl_core::hex32(i.str_of("invocation_content_addr").unwrap()).unwrap();
            evaluate_single_use_seal(&view, &cfg, i.get("seal").unwrap(), i.str_of("use_txid"), &ca, depth)?.into_result()
        }
        "name_resolve" => {
            let opts = ResolveOptions {
                at_height: i.u64_of("at_height"),
                expected_registration: i.get("expected_registration").and_then(Outpoint::from_value),
                expected_owner_policy: i.get("expected_owner_policy").cloned(),
                require_writer: i.bool_of("require_writer").unwrap_or(true),
                ..Default::default()
            };
            let r = resolve_name(&view, &cfg, i.str_of("name").unwrap(), &opts)?;
            if let Some(role) = i.str_of("check_role") {
                let ro = RoleOptions { recent_block_height: i.u64_of("recent_block_height"), presented_role_policy: i.get("presented_role_policy").cloned(), ..Default::default() };
                let w = journal.is_some();
                resolve_role_policy(&view, &r, role, &ro, journal.as_mut(), w)?;
            }
            if i.bool_of("check_manifest") == Some(true) {
                resolve_manifest(&view, &r, i.get("manifests"), journal.as_mut(), true)?;
            }
            Ok(format!("{} at {} writer {}", r.name, r.target().height, r.writer_verified()))
        }
        "issuer_role" => {
            let o = IssuerRoleOptions::new();
            let r = verify_issuer_role_at_height(&view, &cfg, i.get("issuer_pin").unwrap(), i.get("envelope").unwrap(), i.str_of("role").unwrap(), i.u64_of("anchor_height").unwrap(), journal.as_mut(), &o)?;
            Ok(r.role.policy_sha256)
        }
        "init_verifier" => validate_verifier_config(&cfg, i.arr_of("trusted_origin_issuer_pins")).map(|_| "ok".into()),
        _ => unreachable!(),
    }
}

#[test]
fn chain_runner_cases() {
    let doc = sl_core::load_vector("security-conformance").unwrap();
    let mut fails = Vec::new();
    let mut n = 0;
    for c in doc.arr_of("cases") {
        let runner = c.str_of("runner").unwrap();
        if !["chain_obs", "seal", "single_use_seal", "name_resolve", "issuer_role", "init_verifier"].contains(&runner) {
            continue;
        }
        n += 1;
        let want = c.get("expected_refusal").and_then(Value::as_str);
        let got = run(c);
        let got_code = got.as_ref().err().map(|r| r.code);
        println!("{:<70} want {:<26} got {:?}", c.str_of("id").unwrap(), want.unwrap_or("ADMIT"), got);
        if got_code != want {
            fails.push(c.str_of("id").unwrap().to_string());
        }
    }
    assert_eq!(n, 109);
    assert!(fails.is_empty(), "failures: {fails:?}");
}
