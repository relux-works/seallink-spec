use seallink_cleanroom::{canonical, dispatch, observed, primitives::jcs, run_suite};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    fs::File,
    io::{self, BufWriter, Write},
    path::PathBuf,
    process::ExitCode,
};
const GATE_HASH: &str = "78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194";
fn file(path: &PathBuf) -> Result<BufWriter<File>, String> {
    File::create(path)
        .map(BufWriter::new)
        .map_err(|e| format!("{}: {e}", path.display()))
}
fn run() -> Result<bool, String> {
    let mut args = env::args().skip(1);
    let mut directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../vectors");
    let (mut output, mut details, mut selected, mut debug) = (None, None, None, false);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--vectors" => {
                directory = PathBuf::from(args.next().ok_or("missing --vectors directory")?)
            }
            "--out" => output = Some(PathBuf::from(args.next().ok_or("missing --out path")?)),
            "--details" => {
                details = Some(PathBuf::from(args.next().ok_or("missing --details path")?))
            }
            "--suite" => selected = Some(args.next().ok_or("missing --suite stem")?),
            "--json" => debug = true,
            "--eval" => {
                let runner = args.next().ok_or("missing runner")?;
                let inputs: Value =
                    serde_json::from_reader(io::stdin().lock()).map_err(|e| e.to_string())?;
                let result = observed(dispatch(&runner, &inputs));
                println!("{result}");
                return Ok(result.get("error").is_none() && result.get("assertion_error").is_none());
            }
            "--help" | "-h" => {
                println!("seallink-cleanroom [--out FILE] [--details FILE] [--vectors DIR] [--suite STEM]\n--out writes only observed protocol outcomes; --details records every check including unavailable outcomes. Exit 0: pass; 1: nonconformant; 2: execution error.\n--json emits internal comparison records; --eval RUNNER evaluates inputs from stdin.");
                return Ok(true);
            }
            _ => return Err(format!("unknown option {a}")),
        }
    }
    let floor = canonical::floor()?;
    if selected.as_ref().is_some_and(|s| !floor.contains(s)) {
        return Err("unknown suite".into());
    }
    if output.is_some() && (debug || output == details) {
        return Err("canonical, details and debug outputs must be distinct".into());
    }
    let mut out = output.as_ref().map(file).transpose()?;
    let mut diag = details.as_ref().map(file).transpose()?;
    let mut hash = Sha256::new();
    let mut all = true;
    let (mut attempted, mut emitted, mut passed) = (0, 0, 0);
    for stem in floor {
        if selected.as_ref().is_some_and(|s| s != &stem) {
            continue;
        }
        let path = directory.join(format!("{stem}.json"));
        let doc: Value = serde_json::from_reader(std::io::BufReader::new(
            File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?,
        ))
        .map_err(|e| format!("{}: {e}", path.display()))?;
        if doc["suite"] != stem || doc["version"] != "1.0.0-draft.27" {
            return Err(format!("wrong suite/version: {stem}"));
        }
        if stem.starts_with("security-conformance-")
            && doc["cases"].as_array().map(Vec::len)
                != doc["total_cases"].as_u64().map(|n| n as usize)
        {
            return Err("security case inventory mismatch".into());
        }
        let rows = if debug {
            run_suite(&stem, &doc)?
        } else {
            canonical::evaluate(&stem, &doc)?
        };
        let count = rows.len();
        if count == 0 || rows.iter().map(|r| &r.id).collect::<BTreeSet<_>>().len() != count {
            return Err(format!("empty suite or duplicate IDs in {stem}"));
        }
        let (mut pass, mut unavailable, mut omissions) = (0, 0, 0);
        for r in rows {
            if debug {
                let mut v = json!(r);
                v["suite"] = json!(stem);
                println!("{v}");
                all &= r.status == "pass";
                continue;
            }
            let actual = canonical::emit_row(&stem, &r);
            let status = if r.status == "unimplemented" {
                "unimplemented"
            } else if actual.is_err() || r.status != "pass" {
                "fail"
            } else {
                "pass"
            };
            if let Some(ref mut w) = diag {
                let d = json!({"suite":format!("{stem}.json"),"id":r.id,"runner":r.runner,"status":status,"actual":r.actual,"expected":r.expected,"output_error":actual.as_ref().err()});
                writeln!(w, "{d}").map_err(|e| e.to_string())?;
            }
            pass += usize::from(status == "pass");
            unavailable += usize::from(status == "unimplemented");
            match actual {
                Ok(v) => {
                    let mut line = jcs(&json!(v));
                    line.push(10);
                    hash.update(&line);
                    emitted += 1;
                    if let Some(ref mut w) = out {
                        w.write_all(&line).map_err(|e| e.to_string())?;
                    }
                }
                Err(_) => omissions += 1,
            }
        }
        if !debug {
            eprintln!("{stem}.json: {pass}/{count} matched, {} failed, {unavailable} incomplete, {omissions} without a protocol row",count-pass-unavailable);
            passed += pass;
            attempted += count;
            all &= pass == count && omissions == 0;
        }
    }
    if debug {
        return Ok(all);
    }
    for w in [&mut out, &mut diag].into_iter().flatten() {
        w.flush().map_err(|e| e.to_string())?
    }
    let digest = hex::encode(hash.finalize());
    eprintln!("matched={passed} checks={attempted} rows={emitted} sha256={digest}");
    if selected.is_none() {
        all &= emitted == 4584 && digest == GATE_HASH
    }
    Ok(all)
}
fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => 1.into(),
        Err(e) => {
            eprintln!("{e}");
            2.into()
        }
    }
}
