//! Every `wire_raw` (matrix) and `raw_wire` (security) vector case through the pipeline, with
//! the exact expected outcome. `--nocapture` prints each case's refusal detail.

use sl_core::Value;
use sl_wire::{verify_wire_bytes, verify_wire_value, WireOptions};

fn opts(c: &Value) -> WireOptions {
    let i = &c["inputs"];
    let mut o = match i.get("enabled_modules") {
        Some(Value::Array(a)) => WireOptions::with_modules(a.iter().filter_map(|m| m.as_str())),
        _ => WireOptions::with_modules(["core", c.str_of("module").unwrap_or("core")]),
    };
    o.expected_type = i.str_of("expected_type").map(String::from);
    o.max_wire_bytes = i.u64_of("max_wire_bytes").map(|n| n as usize);
    o.max_bytes_override = i.u64_of("max_bytes_override").or(i.u64_of("max_bytes")).map(|n| n as usize);
    o
}

#[test]
fn wire_runner_cases() {
    let mut fails = Vec::new();
    let mut n = 0;
    for f in ["refusal-coverage-matrix", "security-conformance"] {
        let d = sl_core::load_vector(f).unwrap();
        for c in d.arr_of("cases") {
            let r = c.str_of("runner").unwrap();
            if r != "raw_wire" && r != "wire_raw" {
                continue;
            }
            n += 1;
            let i = &c["inputs"];
            let o = opts(c);
            let res = if let Some(h) = i.str_of("raw_hex").or(i.str_of("raw_bytes_hex")) {
                verify_wire_bytes(&sl_core::from_hex(h).unwrap(), &o)
            } else if let Some(s) = i.str_of("raw_bytes_utf8") {
                verify_wire_bytes(s.as_bytes(), &o)
            } else {
                verify_wire_value(&i["object"], &o)
            };
            let id = c.str_of("id").or(c.str_of("code")).unwrap();
            let want = c.str_of("expected_refusal").unwrap_or("ADMIT");
            let (got, detail) = match &res {
                Ok(w) => ("ADMIT", w.type_name.clone()),
                Err(e) => (e.code, e.detail.chars().take(200).collect()),
            };
            println!("{id} | want {want} | {got} | {detail}");
            if got != want {
                fails.push(format!("{id}: want {want} got {got} ({detail})"));
            }
        }
    }
    assert_eq!(n, 113, "wire runner case count");
    assert!(fails.is_empty(), "{fails:#?}");
}

#[test]
fn constraint_and_guardian_fixtures() {
    let d = sl_core::load_vector("constraints-and-schemas").unwrap();
    for it in d.arr_of("predicate_matches") {
        let p = sl_wire::Predicate::from_value(&it["pred"]).unwrap();
        assert_eq!(Some(p.matches(it.get("arg"))), it.bool_of("expected"), "{}", it["id"]);
    }
    for it in d.arr_of("predicate_narrowing") {
        assert_eq!(sl_wire::predicate_narrows(&it["child"], &it["parent"]).ok(), it.bool_of("expected"), "{}", it["id"]);
    }
    for it in d.arr_of("negative_guardian_consistency_fixtures") {
        let got = sl_wire::check_guardian_consistency(&it["guardian_policy"], it.get("prev_roster")).unwrap_err().code;
        assert_eq!(Some(got), it.str_of("expected_refusal"), "{}", it["id"]);
    }
    for sec in ["negative_schema_fixtures", "negative_semantic_fixtures"] {
        for it in d.arr_of(sec) {
            let got = match verify_wire_value(&it["object"], &WireOptions::default()) {
                Err(e) => e.code,
                Ok(_) => sl_wire::grant::check_text_ban(&it["object"], None).err().map(|e| e.code).unwrap_or("ADMIT"),
            };
            assert_eq!(Some(got), it.str_of("expected_refusal"), "{}", it["id"]);
        }
    }
}
