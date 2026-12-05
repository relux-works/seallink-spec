use seallink_cleanroom::{
    canonical::{emit_row, evaluate, floor},
    primitives::jcs,
    Row,
};
use serde_json::{json, Value};
// The refusal comes from execution. Changing the oracle flips only ok, not the result.
#[test]
fn refused_case_has_one_exact_canonical_encoding() {
    let v = json!({"cases":[{"id":"a<&>","module":"core","runner":"opreturn_decode","inputs":{"script_pubkey_hex":"6a"},"expected_verdict":"ADMIT","expected_refusal":null}]});
    let row = evaluate("security-conformance", &v).unwrap().pop().unwrap();
    let result = emit_row("security-conformance", &row).unwrap();
    assert_eq!(jcs(&json!(result)),br#"{"id":"a<&>","ok":false,"refusal_code":"CHAIN_FRAME_INVALID","suite":"security-conformance.json","verdict":"REFUSE"}"#);
}
// No admissible §7 row exists for a host assertion or a missing implementation.
#[test]
fn harness_diagnostics_never_become_refusal_codes() {
    for r in [
        Row::unknown("n", "not implemented"),
        Row::check(
            "n",
            json!({"verdict":"REFUSE","refusal":"ASSERTION: missing audit evidence"}),
            Value::Null,
        ),
    ] {
        assert!(emit_row("security-conformance", &r).is_err());
    }
}
// Suite order comes from the floor. Direct arrays retain fixture order even when IDs sort differently.
#[test]
fn order_and_negative_predicate_values() {
    let f = floor().unwrap();
    assert_eq!(f.len(), 9);
    assert!(f.windows(2).all(|p| p[0] < p[1]));
    let v = json!({"predicate_matches":[{"id":"z","pred":{"eq":"a"},"arg":"x","expected":false},{"id":"a","pred":{"eq":"a"},"arg":"a","expected":true}]});
    let rows = evaluate("constraints-and-schemas", &v).unwrap();
    assert_eq!(
        rows.iter().map(|r| &r.id[..]).collect::<Vec<_>>(),
        ["predicate_matches#z", "predicate_matches#a"]
    );
    assert!(rows.iter().all(|r| r.status == "pass"));
}

// Exercise the actual manifest-head builder and append both outputs through the
// closed JournalEntry wire schema. This control does not validate name history.
#[test]
fn empty_manifest_heads_omit_sets_and_populated_heads_preserve_them() {
    use seallink_cleanroom::{identity::manifest_body, journal::Journal, origin::Resolved};
    let anchor = json!("ab".repeat(32));
    let r = Resolved {
        origin_capacity: None,
        anchoring_txid: anchor.clone(),
        registration: json!({"txid":"11".repeat(32),"vout":0}),
        owner_policy: Value::Null,
        value: Value::Null,
        height: 1,
        manifest: None,
    };
    let i = json!({"journal":{"journal_id":"56".repeat(32)}});
    let pin = json!({"seq":1,"sha256":"34".repeat(32)});
    for (sets, has_sets) in [(json!({}), false), (json!({"auth":pin}), true)] {
        let m = json!({"seq":1,"owner":"id/alice","sets":sets});
        let body = manifest_body(&i, &r, &m, &anchor).unwrap().unwrap();
        assert_eq!(body.get("sets").is_some(), has_sets);
        if has_sets {
            assert_eq!(body["sets"], sets);
        }
        assert!(body.get("removed_sets").is_none());
        let mut journal = Journal::from_seed(&i["journal"], &i).unwrap();
        journal.append("manifest-head", &body).unwrap();
    }
}

// An expected Tier-2 envelope admits a larger parse budget; the registered type and Step 6
// still gate it. Payload type cannot inherit a registered type from the envelope.
#[test]
fn wire_type_and_preparse_budget_are_independent() {
    use seallink_cleanroom::wire::verify;
    let tier = json!({"expected_type":"seallink-tier2-name-history/1"});
    let large = format!(r#"{{"pad":"{}"}}"#, "a".repeat(1_048_576));
    assert_eq!(verify(large.as_bytes(), &tier), Err("WIRE_TYPE".into()));
    assert_eq!(
        verify(large.as_bytes(), &json!({})),
        Err("WIRE_SIZE".into())
    );
    assert_eq!(
        verify(
            br#"{"payload":{},"type":"seallink-name-value/1"}"#,
            &json!({})
        ),
        Err("WIRE_TYPE".into())
    );
    assert_eq!(
        verify(
            br#"{"payload":1,"type":"seallink-name-value/1"}"#,
            &json!({})
        ),
        Err("WIRE_MEMBER".into())
    );
}

// The carrier schema closes JournalSeed; a corrupt-log-head fixture is a separate,
// explicitly modeled ABI alternative. Accepting every object would invalidate the audit.
#[test]
fn journal_seed_has_a_closed_boundary() {
    let schema = "schemas/runner-contract.schema.json#/$defs/JournalSeed";
    let mut seed = json!({"journal_id":"ab".repeat(32)});
    assert!(seallink_cleanroom::wire::schema(schema, &seed).is_ok());
    seed["injected_index"] = json!({});
    assert_eq!(
        seallink_cleanroom::wire::schema(schema, &seed),
        Err("WIRE_MEMBER".into())
    );
}

// The claim commitment cannot be inferred from its unhashed ClaimObject alone.
// A distinct 32-byte salt and a matching digest are needed for the normative extra check.
#[test]
fn claim_requires_its_own_salted_commitment() {
    use seallink_cleanroom::primitives::{jcs, tagged};
    let mut v: Value = serde_json::from_str(include_str!("data/wire-jcs-and-hashes.json")).unwrap();
    let check = |doc: &Value| {
        evaluate("wire-jcs-and-hashes", doc)
            .unwrap()
            .into_iter()
            .find(|r| r.id == "claim_obj_golden#0")
            .unwrap()
            .status
    };
    assert_eq!(check(&v), "fail");
    let g = &mut v["claim_obj_golden"];
    let mut preimage = vec![42u8; 32];
    g["salt_hex"] = json!(hex::encode(&preimage));
    preimage.extend(jcs(&g["claim_obj"]));
    g["commitment_hex"] = json!(hex::encode(tagged("seallink-clause/1", &preimage)));
    assert_eq!(check(&v), "pass");
    v["claim_obj_golden"]["salt_hex"] = json!("ab".repeat(32));
    assert_eq!(check(&v), "fail");
}
