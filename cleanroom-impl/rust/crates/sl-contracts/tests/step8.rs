//! SPEC-06 §4 Step 8 ([`check_contract_binding`]) over every contract-bound `invocation` case of
//! the runner-dispatched suites. A case whose expected refusal is a Step 8 code must refuse with
//! exactly that code here; every other case (ADMIT, or a refusal from another step) must pass
//! Step 8. The bundle is consumed the way `sl-exec` presents it.

use sl_chain::{ChainConfig, ChainView, FencedJournal};
use sl_contracts::*;
use sl_core::{codes, Value};
use sl_origin::OriginConfig;
use sl_wire::WireOptions;

/// Codes Step 8 can produce for these vectors.
const STEP8: &[&str] = &[
    codes::GRANT_CONTRACT_REQUIRED,
    codes::CONTRACT_NOT_PRESENTED,
    codes::CONTRACT_ID_MISMATCH,
    codes::CHAIN_MISMATCH,
    codes::CHAIN_FRAME_INVALID,
    codes::CONTRACT_ASSENT_INVALID,
    codes::CONTRACT_SEAL_MISSING,
    codes::CONTRACT_TERMS_MISMATCH,
    codes::GRANT_WINDOW_CLOSED,
    codes::CONTRACT_CONFIG_MISMATCH,
];

/// `SEAL_SPENT` cases produced by a later step (the recipient's `sets.auth` entry seal, Step 11a).
const LATER_SEAL_SPENT: &[&str] = &["d16-q5-name-recipient-spent-auth-seal-refuse"];

fn step8(inputs: &Value, module: &str) -> Result<(), sl_journal::Refusal> {
    let mut chain = ChainConfig::default();
    if let Some(d) = inputs.u64_of("operator_min_depth") {
        chain.operator_min_depth = d;
    }
    let mut mods: std::collections::BTreeSet<String> = std::iter::once("core".to_string()).collect();
    match inputs.get("enabled_modules") {
        Some(Value::Array(a)) => mods = a.iter().filter_map(|m| m.as_str().map(String::from)).collect(),
        _ if module != "core" => {
            mods.insert(module.to_string());
        }
        _ => {}
    }
    let ocfg = OriginConfig { trusted_origin_issuer_pins: inputs.arr_of("trusted_origin_issuer_pins").to_vec(), enabled_modules: mods.clone(), ..OriginConfig::new(chain, vec![]) };
    let wire = WireOptions { enabled_modules: mods, ..WireOptions::default() };
    let view = ChainView::from_value(&inputs["chain"]);
    let ctx = Ctx::new(&view, &ocfg, &wire);
    let mut journal = match inputs.get("journal") {
        Some(j) if j.is_object() => Some(FencedJournal::from_value(j)?),
        _ => None,
    };
    let b = &inputs["bundle"];
    let grants: Vec<&Value> = b.arr_of("grants").iter().collect();
    let inv = sl_core::payload_of(&inputs["invocation"]);
    let args = inv.get("arguments").unwrap_or(&Value::Null);
    let leaf = grants.last().map(|g| sl_core::payload_of(g));
    // The executor requests the runtime configuration check when it launches a configured agent
    // (PROFILE-agent-v1 §6: `agent/session` with `op = "start"`).
    let launches = inv.str_of("action") == Some("agent/session") && args.str_of("op") == Some("start") && leaf.is_some();
    let runtime_config = launches.then(|| RuntimeConfigCheck { runtime_config_sha256: inputs["executor_cfg"].str_of("runtime_config_sha256"), arguments_config_sha256: args.str_of("config_sha256") });
    let bundles = OriginBundles::from_inputs(b.get("origin_bundle"), b.get("origin_bundles_by_oid"), None);
    let input = ContractBindingInput {
        grants: &grants,
        requires_contract: None,
        presentation: ContractPresentation {
            contract: b.get("contract"),
            framework_contract: b.get("framework_contract"),
            assents: b.arr_of("contract_assents"),
            disclosed_clauses: b.get("disclosed_clauses"),
            contract_anchor_txid: b.str_of("contract_anchor_txid"),
            assent_anchors: b.get("assent_anchors"),
        },
        now: view.now.unwrap_or(0),
        runtime_config,
        write_closures: true,
    };
    check_contract_binding(&ctx, &bundles, &input, journal.as_mut()).map(|_| ())
}

#[test]
fn step8_over_contract_bound_invocations() {
    let mut failures = Vec::new();
    let mut n = 0;
    for suite in ["security-conformance", "refusal-coverage-matrix"] {
        let doc = sl_core::load_vector(suite).unwrap();
        for c in doc.arr_of("cases").iter().filter(|c| c.str_of("runner") == Some("invocation")) {
            let inputs = &c["inputs"];
            let b = &inputs["bundle"];
            let bound = b.arr_of("grants").iter().any(|g| sl_core::payload_of(g).has("contract_id"));
            if !bound && !b.has("contract") {
                continue;
            }
            n += 1;
            let id = c.str_of("id").or_else(|| c.str_of("code")).unwrap_or("?");
            let want = c.str_of("expected_refusal");
            let in_step8 = want.is_some_and(|w| STEP8.contains(&w) || (w == codes::SEAL_SPENT && !LATER_SEAL_SPENT.contains(&id)));
            let got = step8(inputs, c.str_of("module").unwrap_or("core"));
            let ok = match (&got, in_step8) {
                (Ok(()), false) => true,
                (Err(r), true) => Some(r.code) == want,
                _ => false,
            };
            if !ok {
                failures.push(format!("{suite} {id}: want {want:?} (step8: {in_step8}) got {got:?}"));
            }
        }
    }
    eprintln!("step8: {}/{n} contract-bound invocation cases consistent", n - failures.len());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
