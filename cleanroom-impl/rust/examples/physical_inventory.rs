//! Audit top-level security cases with positive expectations and a ChainView.
use seallink_cleanroom::ledger::{observation, physical};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{BufReader, BufWriter, Write},
    path::Path,
    process::ExitCode,
};

fn audit() -> Result<bool, Box<dyn std::error::Error>> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/security-conformance.json");
    let vectors: Value = serde_json::from_reader(BufReader::new(File::open(path)?))?;
    let mut output = BufWriter::new(std::io::stdout().lock());
    let mut ok = true;
    for case in vectors["cases"]
        .as_array()
        .ok_or("missing security cases")?
    {
        if case["expected_verdict"] == "REFUSE" {
            continue;
        }
        let inputs = &case["inputs"];
        let Some(chain) = inputs.get("chain") else {
            continue;
        };
        let feasibility = physical(chain);
        let tip = chain["tip_height"].as_u64().ok_or("missing tip")?;
        let future: Vec<_> = chain["blocks"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, h)| h.as_u64().is_some_and(|v| v > tip))
            .map(|(hash, h)| json!({"hash":hash,"height":h}))
            .collect();
        let observation = observation(inputs);
        serde_json::to_writer(
            &mut output,
            &json!({"id":case["id"],"runner":case["runner"],"expected_verdict":case["expected_verdict"],"physical":feasibility,"observation":observation,"tip_height":tip,"blocks_above_tip":future}),
        )?;
        writeln!(output)?;
        ok &= feasibility.is_ok();
    }
    output.flush()?;
    Ok(ok)
}
fn main() -> ExitCode {
    match audit() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => 1.into(),
        Err(e) => {
            eprintln!("{e}");
            2.into()
        }
    }
}
