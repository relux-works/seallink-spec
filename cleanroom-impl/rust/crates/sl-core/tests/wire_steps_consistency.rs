//! Consistency of SPEC-01 Steps 1–5 with every raw-wire case of the runner suites.
//!
//! Steps 1–5 run first, so: if `parse_wire` refuses, the case's expected refusal must
//! equal ours; if it accepts, the expected refusal must not be a code that only
//! Steps 1–5 can produce. (The full Steps 6–9b verdicts are sl-wire's runners.)

use sl_core::*;

const STEP_1_5_ONLY: &[&str] = &["WIRE_JSON", "WIRE_DUPLICATE", "WIRE_VALUE", "WIRE_NUMBER", "WIRE_NOT_CANONICAL"];

fn check(id: &str, got: Result<(), WireError>, want: Option<&str>, fails: &mut Vec<String>) -> bool {
    match got {
        Err(e) => {
            if Some(e.code) != want {
                fails.push(format!("{id}: steps1-5 refused {} ({}) but case expects {:?}", e.code, e.detail, want));
            }
            true
        }
        Ok(()) => {
            if let Some(w) = want {
                if STEP_1_5_ONLY.contains(&w) {
                    fails.push(format!("{id}: steps1-5 accepted but case expects {w}"));
                }
            }
            false
        }
    }
}

#[test]
fn raw_cases_agree_with_steps_1_to_5() {
    let mut fails = Vec::new();
    let mut checked = 0;
    let mut refused_here = 0;

    let m = load_vector("refusal-coverage-matrix").unwrap();
    for c in m.arr_of("cases") {
        if c.str_of("runner") != Some("wire_raw") {
            continue;
        }
        let inp = &c["inputs"];
        let bytes = from_hex(inp.str_of("raw_hex").unwrap()).unwrap();
        let opts = WireParseOptions { max_bytes: inp.u64_of("max_bytes").map(|v| v as usize).unwrap_or(MAX_WIRE_BYTES), ..Default::default() };
        let id = format!("matrix/{}", c.str_of("code").unwrap());
        checked += 1;
        if check(&id, parse_wire_with(&bytes, &opts).map(|_| ()), c.str_of("expected_refusal"), &mut fails) {
            refused_here += 1;
        }
    }

    let s = load_vector("security-conformance").unwrap();
    for c in s.arr_of("cases") {
        if c.str_of("runner") != Some("raw_wire") {
            continue;
        }
        let inp = &c["inputs"];
        let id = c.str_of("id").unwrap().to_string();
        let want = c.str_of("expected_refusal");
        let res = if let Some(h) = inp.str_of("raw_bytes_hex") {
            parse_wire(&from_hex(h).unwrap()).map(|_| ())
        } else if let Some(u) = inp.str_of("raw_bytes_utf8") {
            parse_wire(u.as_bytes()).map(|_| ())
        } else {
            check_value(&inp["object"], LfContext::Typed)
        };
        checked += 1;
        if check(&id, res, want, &mut fails) {
            refused_here += 1;
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
    eprintln!("raw-wire cases consistent with Steps 1-5: {checked}/{checked} ({refused_here} decided at Steps 1-5)");
}
