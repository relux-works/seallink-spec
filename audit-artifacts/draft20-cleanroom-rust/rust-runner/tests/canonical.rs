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
