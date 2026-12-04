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
fn add_indexed_frames(i: &mut Value) {
    for tx in i["chain"]["txs"].as_object_mut().unwrap().values_mut() {
        if let Some(script) = tx["opreturn_hex"].as_str().map(str::to_owned) {
            if matches!(script.get(12..14), Some("04" | "05" | "14"))
                && tx["outputs"].get("0").is_none()
            {
                tx["outputs"]["0"] = json!({"value_sat":0,"script_pubkey_hex":script});
            }
        }
    }
}

#[test]
fn notary_cause_requires_indexed_anchor_and_committed_document() {
    // The pinned fixture lacks its zero-value indexed anchor. Restoring those outputs
    // permits reaching withdrawal authentication; a changed document cannot revoke for cause.
    let mut i = input("d20-fix16-notary-0x05-withdrawal-doc-valid-revoked-for-cause");
    assert_eq!(
        dispatch("notary_act", &i),
        Err("CRED_ANCHOR_MISSING".into())
    );
    add_indexed_frames(&mut i);
    assert_eq!(
        dispatch("notary_act", &i),
        Err("CRED_REVOKED_FOR_CAUSE".into())
    );
    i["withdrawal_doc"]["cause_sha256"] = json!("ab".repeat(32));
    assert_eq!(
        dispatch("notary_act", &i),
        Err("CHAIN_FRAME_INVALID".into())
    );
}

#[test]
fn indexed_checkpoints_reach_authenticated_counts_and_ancestral_freeze() {
    // These are controls on the audited defect, not replacement conformance rows:
    // indexed vout 0 lets a real checkpoint reach its later normative rejection site.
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
        let mut i = input(id);
        assert_eq!(
            dispatch("log_checkpoint", &i),
            Err("CHAIN_FRAME_INVALID".into()),
            "{id}"
        );
        add_indexed_frames(&mut i);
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
