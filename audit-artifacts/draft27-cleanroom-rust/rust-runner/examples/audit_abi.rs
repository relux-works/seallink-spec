//! Independent Draft 2020-12 runner input check. Never used to generate conformance outcomes.
use seallink_cleanroom::{wire::schema, SECURITY_SHARDS};
use serde_json::Value;
use std::{io::BufReader, path::PathBuf};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("../../../vectors"));
    let mut bad = 0;
    let cases = std::iter::once(("refusal-coverage-matrix", "MatrixCase")).chain(
        SECURITY_SHARDS
            .into_iter()
            .map(|suite| (suite, "SecurityCase")),
    );
    for (name, def) in cases {
        let v: Value = serde_json::from_reader(BufReader::new(std::fs::File::open(
            dir.join(format!("{name}.json")),
        )?))?;
        let rows = v["cases"].as_array().ok_or("missing cases")?;
        let mut errors = 0;
        for r in rows {
            if let Err(e) = schema(
                &format!("schemas/runner-contract.schema.json#/$defs/{def}"),
                r,
            ) {
                println!("{name}\t{}\t{e}", r.get("id").unwrap_or(&r["code"]));
                errors += 1;
            }
        }
        eprintln!(
            "{name}: {} of {} conform to {def}",
            rows.len() - errors,
            rows.len()
        );
        bad += errors;
    }
    if bad > 0 {
        std::process::exit(1)
    }
    Ok(())
}
