//! `vectors/constraints-and-schemas.json` — Phase A: Constraint Algebra, Step 8/9a/9b fixtures, guardian policy consistency.
//!
//! One [`Check`](crate::direct::Check) per vector item:
//! * `predicate_matches` / `predicate_narrowing`: `sl_wire::algebra` (each predicate is also
//!   schema-valid `ConstraintPredicate` and passes the Step 9b.5 operand rules);
//! * `negative_schema_fixtures` / `negative_semantic_fixtures`: the full SPEC-01 §7 pipeline
//!   (`sl_wire::verify_wire_value`, core-only) followed, for objects the wire layer admits, by
//!   the grant-level mechanical text ban (`GRANT_TEXT_FORBIDDEN`, SPEC-06 §4 step 11c);
//! * `negative_guardian_consistency_fixtures`: `sl_wire::guardian::check_guardian_consistency`
//!   (SPEC-04 §3.2 `SL-ORIG-016`, with `prev_roster` for roster transitions).

use crate::direct::wire_suite::{check_rule, code_of, opts};
use crate::direct::DirectResult;
use sl_core::Value;
use sl_wire::algebra::Predicate;

fn item_id(it: &Value, i: usize) -> String {
    it.str_of("id").map(String::from).unwrap_or_else(|| i.to_string())
}

/// Parse + schema-validate + Step 9b.5-check one predicate.
fn predicate(v: &Value) -> Result<Predicate, String> {
    sl_core::schemas().validate("schemas/common.schema.json#/$defs/ConstraintPredicate", v).map_err(|e| format!("schema: {e}"))?;
    let p = Predicate::from_value(v).map_err(|e| e.to_string())?;
    p.check_semantics().map_err(|e| e.to_string())?;
    Ok(p)
}

/// Execute the suite over the loaded vector document.
pub fn run(doc: &Value) -> DirectResult {
    let mut res = DirectResult::default();
    predicate_matches(doc, &mut res);
    predicate_narrowing(doc, &mut res);
    fixtures(doc, "negative_schema_fixtures", &mut res);
    fixtures(doc, "negative_semantic_fixtures", &mut res);
    guardian(doc, &mut res);
    res
}

fn predicate_matches(doc: &Value, res: &mut DirectResult) {
    const S: &str = "predicate_matches";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let r = (|| -> Result<(), String> {
            let p = predicate(&it["pred"])?;
            let want = it.bool_of("expected").ok_or("expected")?;
            let got = p.matches(it.get("arg"));
            if got != want {
                return Err(format!("{} match: want {want}, got {got}", p.op()));
            }
            // A missing argument never matches (INVOKE_CONSTRAINT_FAILED).
            if p.matches(None) {
                return Err("missing argument matched".into());
            }
            Ok(())
        })();
        res.result(S, item_id(it, i), r);
    }
}

fn predicate_narrowing(doc: &Value, res: &mut DirectResult) {
    const S: &str = "predicate_narrowing";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let r = (|| -> Result<(), String> {
            let c = predicate(&it["child"])?;
            let p = predicate(&it["parent"])?;
            let want = it.bool_of("expected").ok_or("expected")?;
            let got = c.narrows(&p);
            if got != want {
                return Err(format!("{} <= {}: want {want}, got {got}", c.op(), p.op()));
            }
            // Reflexivity: every predicate narrows itself.
            if !p.narrows(&p) || !c.narrows(&c) {
                return Err("narrowing is not reflexive".into());
            }
            Ok(())
        })();
        res.result(S, item_id(it, i), r);
    }
}

/// Full wire pipeline, then (if admitted) the grant mechanical text ban.
fn evaluate(obj: &Value) -> String {
    match sl_wire::verify_wire_value(obj, &opts(&["core"])) {
        Err(e) => e.code.to_string(),
        Ok(w) if w.type_name == "seallink-grant/1" => code_of(&sl_wire::grant::check_text_ban(obj, None)),
        Ok(_) => "ADMIT".into(),
    }
}

fn fixtures(doc: &Value, section: &'static str, res: &mut DirectResult) {
    for (i, it) in doc.arr_of(section).iter().enumerate() {
        let r = (|| -> Result<(), String> {
            let obj = &it["object"];
            let want = it.str_of("expected_refusal").ok_or("expected_refusal")?;
            let schema = it.str_of("schema").ok_or("schema")?;
            let schema_ok = sl_core::schemas().is_valid(schema, obj);
            // Step 8 fixtures violate their schema; semantic fixtures are schema-valid.
            if schema_ok != (want != "WIRE_MEMBER") {
                return Err(format!("schema {schema} validity {schema_ok} inconsistent with {want}"));
            }
            let got = evaluate(obj);
            if got != want {
                return Err(format!("want {want}, got {got}"));
            }
            Ok(())
        })();
        res.result(section, item_id(it, i), r);
    }
}

fn guardian(doc: &Value, res: &mut DirectResult) {
    const S: &str = "negative_guardian_consistency_fixtures";
    for (i, it) in doc.arr_of(S).iter().enumerate() {
        let id = item_id(it, i);
        let want = it.str_of("expected_refusal").unwrap_or("?");
        let got = code_of(&sl_wire::check_guardian_consistency(&it["guardian_policy"], it.get("prev_roster")));
        let mut rule_res = DirectResult::default();
        check_rule(&mut rule_res, S, "rule", &it["rule"]);
        let rule_ok = rule_res.checks.iter().all(|c| c.pass);
        res.check(S, id, got == want && rule_ok, format!("want {want}, got {got}, rule cited {rule_ok}"));
    }
}
