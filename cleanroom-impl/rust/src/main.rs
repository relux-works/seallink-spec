use seallink_cleanroom::{dispatch, observed, run_suite, SUITES};
use serde_json::{json, Value};
use std::{
    env,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
fn evaluate() -> Result<bool, String> {
    let mut args = env::args().skip(1);
    let mut directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    let mut selected = None;
    let mut ndjson = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vectors" => {
                directory = PathBuf::from(args.next().ok_or("missing vector directory")?)
            }
            "--suite" => selected = Some(args.next().ok_or("missing suite stem")?),
            "--json" => ndjson = true,
            "--eval" => {
                let runner = args.next().ok_or("missing runner")?;
                let inputs: Value =
                    serde_json::from_reader(io::stdin().lock()).map_err(|e| e.to_string())?;
                let actual = observed(dispatch(&runner, &inputs));
                println!("{actual}");
                return Ok(actual.get("error").is_none());
            }
            "--help" | "-h" => {
                println!("seallink-cleanroom [--json] [--suite STEM] [--vectors DIR]\nseallink-cleanroom --eval RUNNER < inputs.json");
                return Ok(true);
            }
            _ => return Err(format!("unknown option {arg}")),
        }
    }
    if let Some(ref name) = selected {
        if !SUITES.contains(&name.as_str()) {
            return Err(format!("unknown suite {name}"));
        }
    }
    let mut ok = true;
    let mut out = BufWriter::new(io::stdout().lock());
    for suite in SUITES {
        if selected.as_deref().is_some_and(|s| s != suite) {
            continue;
        }
        let path = directory.join(format!("{suite}.json"));
        let input = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let value =
            serde_json::from_slice(&input).map_err(|e| format!("{}: {e}", path.display()))?;
        let rows = run_suite(suite, &value)?;
        if rows.is_empty() {
            return Err(format!("empty suite {suite}"));
        }
        let ids: std::collections::BTreeSet<_> = rows.iter().map(|r| r.id.as_str()).collect();
        if ids.len() != rows.len() {
            return Err(format!("duplicate case ID in {suite}"));
        }
        if suite == "security-conformance" && (value["total_cases"] != 2405 || rows.len() != 2405) {
            return Err("incomplete draft.19 security case inventory".into());
        }
        if suite == "refusal-coverage-matrix" {
            let codes: Value =
                serde_json::from_str(include_str!("../../../registry/refusal-codes.json"))
                    .map_err(|e| e.to_string())?;
            let registered: std::collections::BTreeSet<_> = codes["codes"]
                .as_array()
                .ok_or("missing registry codes")?
                .iter()
                .filter_map(|v| v["code"].as_str())
                .collect();
            if registered != ids {
                return Err("matrix IDs differ from registered refusal codes".into());
            }
        }
        let mut pass = 0;
        let mut unknown = 0;
        let total = rows.len();
        for row in rows {
            pass += usize::from(row.status == "pass");
            unknown += usize::from(row.status == "unimplemented");
            if ndjson {
                let mut obj = json!(row);
                obj["suite"] = json!(suite);
                writeln!(out, "{obj}").map_err(|e| e.to_string())?;
            }
        }
        ok &= pass == total;
        if !ndjson {
            writeln!(
                out,
                "{suite}  {pass}/{total} passed, {} mismatches, {unknown} unimplemented",
                total - pass - unknown
            )
            .map_err(|e| e.to_string())?;
        }
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(ok)
}
fn main() -> ExitCode {
    match evaluate() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => 1.into(),
        Err(e) => {
            eprintln!("{e}");
            2.into()
        }
    }
}
