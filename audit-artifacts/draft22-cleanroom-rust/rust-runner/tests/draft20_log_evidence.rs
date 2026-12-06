//! Differential controls use copies; the corpus on disk is always read-only.
use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::sync::LazyLock;
static CASES: LazyLock<Value> = LazyLock::new(|| {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/security-conformance.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
});
fn input(id: &str) -> Value {
    let case = CASES["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    let mut i = case["inputs"].clone();
    i["enabled_modules"] = json!(["core", "artifact-notarization"]);
    i
}
#[test]
fn notary_cause_requires_indexed_anchor_and_committed_document() {
    // Removing only the real funding output prevents the fixture's revocation.
    let mut i = input("d20-fix16-notary-0x05-withdrawal-doc-valid-revoked-for-cause");
    assert_eq!(
        dispatch("notary_act", &i),
        Err("CRED_REVOKED_FOR_CAUSE".into())
    );
    let mut missing = i.clone();
    let tid = i["anchor_txid"].as_str().unwrap();
    missing["chain"]["txs"][tid]["outputs"]
        .as_object_mut()
        .unwrap()
        .remove("0");
    assert_eq!(
        dispatch("notary_act", &missing),
        Err("CRED_ANCHOR_MISSING".into())
    );
    i["withdrawal_doc"]["cause_sha256"] = json!("ab".repeat(32));
    assert_eq!(
        dispatch("notary_act", &i),
        Err("CHAIN_FRAME_INVALID".into())
    );
}

#[test]
fn indexed_checkpoints_reach_authenticated_counts_and_ancestral_freeze() {
    // The shipped indexed anchors reach signed count and freeze checks.
    for (id, why) in [
        (
            "d20-fix10-non-reorg-jump-count-reset-refuse",
            "LOG_COMPROMISED",
        ),
        (
            "d20-fix10-reorg-seq-plus-1-cumulative-count-mismatch-refuse",
            "LOG_COMPROMISED",
        ),
        (
            "d20-fix11-0x0b-log-seal-propagates-across-handover-l1-to-l2-refuse",
            "CRED_ISSUER_CLOSED",
        ),
    ] {
        let i = input(id);
        assert_eq!(dispatch("log_checkpoint", &i), Err(why.into()), "{id}");
    }
}

#[test]
fn handover_raw_fraud_binds_successor_and_anchor_stays_local() {
    // Identical anchored invalid bytes close the derived successor only; changing
    // only the claimed target to the honest terminal predecessor fails.
    let mut i = input("d20-dec1-mode4-terminal-handover-raw-hex-closes-l2-admit");
    assert_eq!(dispatch("log_fraud", &i), Ok("ADMIT"));
    i["fraud"]["log_id"] = i["fraud"]["cp_prev"]["payload"]["log_id"].clone();
    assert_eq!(dispatch("log_fraud", &i), Err("CHAIN_FRAME_INVALID".into()));
    // A valid verifier-owned anchor is inadmissible when inserted into an untrusted log context.
    let mut n = input("d19-mc5-sri-cross-handover-tea-admit");
    assert_eq!(dispatch("notary_act", &n), Ok("ADMIT"));
    n["log_ctx"]["trusted_epoch_anchor"] = n
        .as_object_mut()
        .unwrap()
        .remove("trusted_epoch_anchor")
        .unwrap();
    assert_eq!(
        dispatch("notary_act", &n),
        Err("CHAIN_FRAME_INVALID".into())
    );
}

#[test]
fn legacy_registrar_authenticates_registration_but_never_writer() {
    // A verified witnessless registrar establishes the registration; it cannot discharge require_writer.
    let mut i = input("d20-dec9-tier2-legacy-firstupdate-no-witness-commit-admit");
    assert_eq!(dispatch("tier2_name_history", &i), Ok("ADMIT"));
    i["require_writer"] = json!(true);
    assert_eq!(
        dispatch("tier2_name_history", &i),
        Err("NAME_WRITER_UNVERIFIED".into())
    );
}

#[test]
fn consistency_path_binds_both_roots_and_lengths() {
    // A real jump succeeds; a removed or appended sibling and either wrong coordinate cannot advance it.
    let i = input("d21-fix02-log-jump-with-consistency-proof-admit");
    assert_eq!(dispatch("log_checkpoint", &i), Ok("ADMIT"));
    for k in ["first", "second", "truncate", "extend"] {
        let mut bad = i.clone();
        let p = &mut bad["head_consistency_proof"];
        match k {
            "first" | "second" => p[k] = json!(p[k].as_u64().unwrap() + 1),
            "truncate" => {
                p["hashes"].as_array_mut().unwrap().pop();
            }
            _ => p["hashes"]
                .as_array_mut()
                .unwrap()
                .push(json!("00".repeat(32))),
        }
        assert_eq!(
            dispatch("log_checkpoint", &bad),
            Err("CHAIN_FRAME_INVALID".into())
        );
    }
}

#[test]
fn log_fraud_and_ticket_apply_the_one_mib_transport_boundary() {
    // At exactly 1 MiB, an intentionally incomplete object reaches closed-schema
    // rejection. An additional byte rejects at the registered size limit instead.
    for typ in ["seallink-log-fraud/1", "seallink-ticket/1"] {
        let cfg = json!({"expected_type":typ,"enabled_modules":["core","artifact-notarization"]});
        let mut obj = json!({"type":typ,"padding":""});
        let n = 1_048_576 - seallink_cleanroom::primitives::jcs(&obj).len();
        for (len, code) in [(n, "WIRE_MEMBER"), (n + 1, "WIRE_SIZE")] {
            obj["padding"] = json!("a".repeat(len));
            let bytes = seallink_cleanroom::primitives::jcs(&obj);
            assert_eq!(
                seallink_cleanroom::wire::verify(&bytes, &cfg),
                Err(code.to_string())
            );
        }
    }
}
