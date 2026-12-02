use seallink_conformance::{case, constraints, ledger, trace, wire, Check};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    env,
    fs::File,
    path::{Path, PathBuf},
    process::ExitCode,
};

const SUITES: &[(&str, &str)] = &[
    ("wire", "wire-jcs-and-hashes"),
    ("ledger", "ledger-scripts-and-opreturn"),
    ("constraints", "constraints-and-schemas"),
    ("refusal-coverage-matrix", "refusal-coverage-matrix"),
    ("security-conformance", "security-conformance"),
    ("trace-01", "trace-01-mail-offline-revoke"),
    ("trace-02", "trace-02-guardian-succession-assent"),
    ("trace-03", "trace-03-delegation-pool-single-use"),
    ("trace-04", "trace-04-agent-guardian-intake"),
];

fn vectors(dir: &Path, suite: &str, stem: &str) -> Result<Vec<(String, Check)>, String> {
    let path = dir.join(format!("{stem}.json"));
    let file = File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let doc: Value =
        serde_json::from_reader(std::io::BufReader::new(file)).map_err(|e| e.to_string())?;
    if matches!(suite, "security-conformance" | "refusal-coverage-matrix") {
        let matrix = suite == "refusal-coverage-matrix";
        let rows = doc["cases"].as_array().ok_or("missing cases")?;
        let declared = doc[if matrix {
            "total_covered_codes"
        } else {
            "total_cases"
        }]
        .as_u64()
        .ok_or("missing case count")?;
        if rows.len() as u64 != declared || (matrix && rows.len() != 90) {
            return Err("case count mismatch".into());
        }
        let mut out = Vec::with_capacity(rows.len());
        let mut ids = HashSet::new();
        for row in rows {
            let id = row[if matrix { "code" } else { "id" }]
                .as_str()
                .ok_or("case identifier missing")?;
            if !ids.insert(id) {
                return Err(format!("duplicate case identifier: {id}"));
            }
            let runner = row["runner"].as_str().ok_or("runner missing")?;
            let module = row["module"].as_str().ok_or("module missing")?;
            if !row["inputs"].is_object() {
                return Err(format!("missing input for {id}"));
            }
            let verdict = if matrix {
                "REFUSE"
            } else {
                row["expected_verdict"].as_str().ok_or("missing verdict")?
            };
            let refusal = row
                .get("expected_refusal")
                .ok_or("missing refusal oracle")?;
            if (verdict == "REFUSE") != refusal.is_string() || (matrix && refusal != id) {
                return Err(format!("invalid oracle for {id}"));
            }
            out.push((
                runner.to_owned(),
                case(
                    runner,
                    &row["inputs"],
                    module,
                    id,
                    json!([verdict, refusal]),
                ),
            ));
        }
        Ok(out)
    } else {
        let checks = match suite {
            "wire" => wire::suite(&doc),
            "ledger" => ledger::suite(&doc),
            "constraints" => constraints::suite(&doc),
            _ => trace::suite(suite, &doc),
        };
        if checks.is_empty() {
            return Err(format!("suite {suite} produced zero checks"));
        }
        Ok(checks.into_iter().map(|c| (suite.to_owned(), c)).collect())
    }
}

fn run() -> Result<bool, String> {
    let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    let mut selected = Vec::new();
    let mut ndjson = false;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => ndjson = true,
            "--vectors" => {
                dir = PathBuf::from(args.next().ok_or("--vectors requires a directory")?)
            }
            "--suite" => selected.push(args.next().ok_or("--suite requires a name")?),
            "--help" | "-h" => {
                println!("seallink-conformance [--json] [--vectors DIR] [--suite NAME]...");
                return Ok(true);
            }
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    for name in &selected {
        if !SUITES.iter().any(|(s, f)| s == name || f == name) {
            return Err(format!("unknown suite {name}"));
        }
    }
    let mut success = true;
    for &(suite, stem) in SUITES {
        if !selected.is_empty() && !selected.iter().any(|s| s == suite || s == stem) {
            continue;
        }
        let rows = vectors(&dir, suite, stem)
            .unwrap_or_else(|e| vec![(suite.into(), Check::error("fixture", e))]);
        let passed = rows.iter().filter(|(_, c)| c.passed).count();
        for (runner, c) in &rows {
            if ndjson {
                let mut row = serde_json::to_value(c).map_err(|e| e.to_string())?;
                row["suite"] = json!(suite);
                row["runner"] = json!(runner);
                println!("{row}");
            } else if !c.passed {
                println!(
                    "{suite}/{} FAIL {}",
                    c.id,
                    c.error.clone().unwrap_or_else(|| format!(
                        "expected {}, observed {}",
                        c.expected, c.actual
                    ))
                );
            }
        }
        eprintln!("{suite} {passed}/{} passed", rows.len());
        success &= passed == rows.len();
    }
    Ok(success)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
