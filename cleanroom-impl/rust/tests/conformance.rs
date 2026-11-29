use cleanroom::harness::{SUITES, run};
use std::path::Path;

// Demonstrates the observed verdict/case accounting against all nine locked revision suites,
// including suites after a failure. Returning a refusal for an unimplemented call is not success.
#[test]
fn every_published_suite() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut failures = Vec::new();
    for suite in SUITES {
        match run(&root, Some(suite)) {
            Ok(s) => {
                let r = &s[suite];
                println!("{suite}: {} passed, {} failed", r.passed, r.failed);
                if r.failed > 0 {
                    for (id, e) in r.failures.iter().take(3) {
                        eprintln!("  {id}: {e}");
                    }
                    failures.push(suite.to_owned());
                }
            }
            Err(e) => failures.push(format!("{suite}: {e:#}")),
        }
    }
    assert!(
        failures.is_empty(),
        "nonconforming suites: {}",
        failures.join(", ")
    );
}
