use anyhow::{Result, bail};
use std::path::PathBuf;

fn main() -> Result<std::process::ExitCode> {
    let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut suite = None;
    let mut json_path = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--root" => {
                root = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("missing root"))?
                    .into()
            }
            "--suite" => {
                suite = Some(
                    it.next()
                        .ok_or_else(|| anyhow::anyhow!("missing suite name"))?,
                )
            }
            "--json" => {
                json_path = Some(PathBuf::from(
                    it.next().ok_or_else(|| anyhow::anyhow!("missing path"))?,
                ))
            }
            _ => bail!("usage: seallink-cleanroom [--root PATH] [--suite NAME] [--json PATH]"),
        }
    }
    let summary = cleanroom::harness::run(&root, suite.as_deref())?;
    for (name, r) in &summary {
        println!("{name}: {} passed, {} failed", r.passed, r.failed)
    }
    if let Some(p) = json_path {
        std::fs::write(p, serde_json::to_vec_pretty(&summary)?)?
    }
    Ok(if summary.values().all(|r| r.failed == 0) {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    })
}
