//! Identify explicit contradictions between the previous name outpoint in a
//! confirmed name-history entry and the indexed input list of the same txid.
use seallink_cleanroom::origin::missing_name_input;
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/security-conformance.json");
    let suite: Value =
        serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(path)?))?;
    for case in suite["cases"].as_array().ok_or("missing cases")? {
        let chain = &case["inputs"]["chain"];
        let live = chain["names"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values());
        let archive = chain["name_registrations"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(Value::as_array)
            .flatten();
        let mut ids = BTreeSet::new();
        for lineage in live.chain(archive) {
            for update in lineage["updates"].as_array().into_iter().flatten() {
                if missing_name_input(chain, update) {
                    ids.insert(update["txid"].as_str().ok_or("missing txid")?);
                }
            }
        }
        if !ids.is_empty() {
            println!(
                "{}",
                json!({"id":case["id"],"runner":case["runner"],"expected_verdict":case["expected_verdict"],"txids":ids})
            );
        }
    }
    Ok(())
}
