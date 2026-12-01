use seallink_cleanroom::{execute, suite, SUITES};
use serde_json::{json, Value};
use std::{
    env,
    fs::File,
    io::{self, BufReader},
    path::PathBuf,
    process::ExitCode,
};

fn run() -> Result<bool, Box<dyn std::error::Error>> {
    let mut names = Vec::new();
    let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    let mut json_output = false;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json_output = true,
            "--suite" => names.push(args.next().ok_or("missing --suite name")?),
            "--vectors" => dir = PathBuf::from(args.next().ok_or("missing --vectors directory")?),
            "--eval" => {
                let runner = args.next().ok_or("missing --eval runner")?;
                let inputs: Value = serde_json::from_reader(io::stdin().lock())?;
                println!("{}", serde_json::to_string(&execute(&runner, &inputs))?);
                return Ok(true);
            }
            "--help" | "-h" => {
                println!("seallink-cleanroom [--vectors DIR] [--suite NAME]... [--json]\nseallink-cleanroom --eval RUNNER < inputs.json\nSuites: {}",SUITES.join(", "));
                return Ok(true);
            }
            _ => return Err(format!("unknown argument {arg}").into()),
        }
    }
    if names.is_empty() {
        names = SUITES.iter().map(|s| s.to_string()).collect();
    }
    let mut reports = Vec::new();
    let mut success = true;
    for name in names {
        if !SUITES.contains(&name.as_str()) {
            return Err(format!("unknown suite {name}").into());
        }
        let path = dir.join(format!("{name}.json"));
        let doc = serde_json::from_reader(BufReader::new(
            File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?,
        ))?;
        let cases = suite(&name, &doc)?;
        let passed = cases.iter().filter(|c| c.passed).count();
        success &= passed == cases.len();
        if json_output {
            reports.push(json!({"suite":name,"total":cases.len(),"passed":passed,"cases":cases}));
        } else {
            println!("{name}: {passed}/{}", cases.len());
        }
    }
    if json_output {
        println!(
            "{}",
            serde_json::to_string(&json!({"passed":success,"suites":reports}))?
        );
    }
    Ok(success)
}
fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
