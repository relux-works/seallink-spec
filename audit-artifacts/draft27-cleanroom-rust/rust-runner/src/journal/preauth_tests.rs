//! Observe successful journal appends and witness advances, including on temporary
//! journals. This also catches writes that a later clone/discard would conceal.
use serde_json::{json, Value};
use std::{cell::RefCell, fs::File, io::BufReader, path::Path};

thread_local! {
    static OBSERVED: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

pub(super) fn on_commit(kind: &str) {
    OBSERVED.with_borrow_mut(|probe| {
        if let Some(kinds) = probe {
            kinds.push(kind.to_owned());
        }
    });
}

fn dispatch_observed(case: &Value) -> (crate::Outcome, Vec<String>) {
    let mut inputs = case["inputs"].clone();
    let module = &case["module"];
    if inputs.get("enabled_modules").is_none() {
        inputs["enabled_modules"] = if module == "core" {
            json!(["core"])
        } else {
            json!(["core", module])
        };
    }
    if inputs.get("journal").is_none() {
        inputs["journal"] = json!({"journal_id":"ab".repeat(32)});
    }
    OBSERVED.set(Some(Vec::new()));
    let result = crate::dispatch(case["runner"].as_str().unwrap(), &inputs);
    let written = OBSERVED.take().unwrap();
    (result, written)
}

#[test]
fn authentication_failures_never_append_entries_or_advance_witness() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/security-cases.json");
    let suite: Value = serde_json::from_reader(BufReader::new(File::open(path).unwrap())).unwrap();
    let case = |id: &str| {
        suite["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == id)
            .unwrap()
    };
    // Positive control for both the observer and the real persistent entrypoints.
    let (result, writes) = dispatch_observed(case(
        "d19-mc6-stmt-deferred-sh-idempotent-via-migration-admit",
    ));
    assert_eq!(result, Ok("ADMIT"));
    assert!(writes.iter().any(|kind| kind == "migration-applied"));
    let (result, writes) = dispatch_observed(case("d16-h07-verify-set-entry-auth-admit"));
    assert_eq!(result, Ok("ADMIT"));
    assert!(writes.iter().any(|kind| kind == "manifest-head"));

    let mut inputs = case("d16-h07-verify-set-entry-auth-admit")["inputs"].clone();
    inputs["journal"] = json!({"journal_id":"ab".repeat(32)});
    let mut impossible_postcondition = inputs.clone();
    impossible_postcondition["expect_zero_writes"] = true.into();
    let observed = crate::observed(crate::dispatch("set_entry", &impossible_postcondition));
    assert_eq!(observed["verdict"], "ADMIT");
    assert!(observed["assertion_error"]
        .as_str()
        .unwrap()
        .contains("1 entries"));
    let mut journal = super::Journal::from_seed(&inputs["journal"], &inputs).unwrap();
    let mut missing_proof = inputs.clone();
    missing_proof.as_object_mut().unwrap().remove("entry_proof");
    assert_eq!(
        crate::identity::durable("set_entry", &missing_proof, &mut journal),
        Err("MANIFEST_MISMATCH".into())
    );
    assert_eq!(journal.pos, 0);
    let seal = &inputs["entry_proof"]["entry"]["seal"];
    let txid = seal["txid"].as_str().unwrap().to_owned();
    let vout = seal["vout"].as_u64().unwrap().to_string();
    let mut spent = inputs.clone();
    spent["chain"]["txs"][&txid]["outputs"][&vout]["absent_from_utxo"] = json!(true);
    assert_eq!(
        crate::identity::durable("set_entry", &spent, &mut journal),
        Err("SEAL_SPENT".into())
    );
    assert_eq!(journal.pos, 1);
    assert_eq!(journal.entries()[0]["kind"], "closure");
    let mut replayed = super::reopen_trace(&journal, &inputs).unwrap();
    assert_eq!(
        crate::identity::durable("set_entry", &inputs, &mut replayed),
        Err("SEAL_SPENT".into())
    );
    assert_eq!(replayed.head, journal.head);

    for (id, refusal) in [
        ("d19-mc2-set-proof-leaf-mismatch", Some("MANIFEST_MISMATCH")),
        (
            "bnd-auth-named-wrong-key-with-valid-seal-refuse",
            Some("AUTH_KEY_UNPINNED"),
        ),
        (
            "d19-mc3-ward-approval-bad-guardian-sig-refuse",
            Some("WIRE_SIGNATURE"),
        ),
        (
            "d13-m10-termination-by-ward-stranger-guardian-sig-refuse",
            Some("WIRE_SIGNATURE"),
        ),
        (
            "d16-q5-name-recipient-missing-auth-proof-refuse",
            Some("AUTH_KEY_UNPINNED"),
        ),
        ("d8-2a-session-open-forged-backing-grant-refuse", None),
        (
            "d21-fix28-fed-forged-grant-sig-refuse",
            Some("WIRE_SIGNATURE"),
        ),
        (
            "d22-fix05-preauth-auth-challenge-unpinned-zero-writes-refuse",
            None,
        ),
        (
            "d22-fix05-preauth-log-checkpoint-forged-sig-zero-writes-refuse",
            None,
        ),
    ] {
        let (result, writes) = dispatch_observed(case(id));
        // The lifecycle and sequence runners assert each inner refusal and admit the trace.
        let expected = refusal.map_or(Ok("ADMIT"), |s: &str| Err(s.to_owned()));
        assert_eq!(result, expected, "{id}");
        assert!(writes.is_empty(), "{id} appended {writes:?}");
    }
}

#[test]
fn incoherent_materialized_confirmation_cannot_advance_store_or_witness() {
    let bad_chain =
        json!({"tip_height":5,"txs":{"orphan":{"confirmed_height":4,"block_hash":"unmapped"}}});
    let mut journal =
        super::Journal::from_seed(&json!({"journal_id":"aa".repeat(32)}), &json!({})).unwrap();
    let genesis_head = journal.head.clone();
    let body = json!({"scope":"auth","invocation_id":"11".repeat(32),"nonce":"ff".repeat(32),"expires_at":120});
    journal.observe_chain(&bad_chain);
    let refused = Err("CHAIN_OBSERVATION_VOID".to_owned());
    assert_eq!(journal.append("nonce", &body), refused);
    let mut plan = journal.plan();
    plan.append("nonce", &body).unwrap();
    assert_eq!(journal.commit_plan(&plan), refused);
    assert_eq!(journal.pos, 0);
    assert_eq!(journal.witness.pos, 0);
    assert_eq!(journal.witness.head, genesis_head);

    journal.observe_chain(&Value::Null);
    journal.append("nonce", &body).unwrap();
    assert_eq!(journal.witness.pos, 1);
}
