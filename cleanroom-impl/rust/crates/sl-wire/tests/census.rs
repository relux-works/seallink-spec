//! Diagnostic census: run the pipeline (all modules enabled) on every registered-type object
//! embedded anywhere in `vectors/*.json` and print refusals found inside cases whose expected
//! verdict is not REFUSE (`cargo test -p sl-wire --test census -- --ignored --nocapture`).

use sl_core::Value;
use sl_wire::{verify_wire_value, WireOptions};
use std::collections::BTreeMap;

fn typed(v: &Value) -> Option<&str> {
    if let Some(t) = v.str_of("type") {
        // A bare payload of a signed type is not a wire object.
        return sl_core::registry().object_type(t).filter(|o| !o.signed).map(|_| t);
    }
    let t = v.get("payload").and_then(|p| p.str_of("type"))?;
    sl_core::registry().object_type(t).map(|_| t)
}

fn walk<'a>(v: &'a Value, path: String, out: &mut Vec<(String, &'a Value)>) {
    match v {
        Value::Object(m) => {
            if typed(v).is_some() {
                out.push((path.clone(), v));
            }
            for (k, x) in m.iter() {
                walk(x, format!("{path}/{k}"), out);
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                walk(x, format!("{path}/{i}"), out);
            }
        }
        _ => {}
    }
}

#[test]
#[ignore]
fn census() {
    let mut o = WireOptions::with_modules(["core", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"]);
    o.verify_signatures = std::env::var("CENSUS_NOSIG").is_err();
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0;
    for f in [
        "security-conformance",
        "refusal-coverage-matrix",
        "trace-01-mail-offline-revoke",
        "trace-02-guardian-succession-assent",
        "trace-03-delegation-pool-single-use",
        "trace-04-agent-guardian-intake",
    ] {
        let d = sl_core::load_vector(f).unwrap();
        let cases: Vec<(String, String, &Value)> = if d.get("cases").is_some() {
            d.arr_of("cases")
                .iter()
                .map(|c| {
                    let id = c.str_of("id").or(c.str_of("code")).unwrap_or("?").to_string();
                    let ev = c.str_of("expected_verdict").unwrap_or("REFUSE").to_string();
                    (format!("{id}[{}:{}]", c.str_of("runner").unwrap_or(""), c.str_of("expected_refusal").unwrap_or("-")), ev, &c["inputs"])
                })
                .collect()
        } else {
            vec![(f.to_string(), "TRACE".to_string(), &d)]
        };
        for (id, ev, inputs) in cases {
            let mut objs = Vec::new();
            walk(inputs, String::new(), &mut objs);
            for (p, v) in objs {
                total += 1;
                if let Err(e) = verify_wire_value(v, &o) {
                    *tally.entry(e.code.to_string()).or_default() += 1;
                    if ev != "REFUSE" || std::env::var("CENSUS_ALL").is_ok() {
                        println!("{f} {id} {ev} {p} {} | {} | {}", typed(v).unwrap(), e.code, e.detail.chars().take(200).collect::<String>());
                    }
                }
            }
        }
    }
    println!("total typed objects {total}; refusals {tally:?}");
}
