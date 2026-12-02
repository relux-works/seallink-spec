use super::script::script_number;
use super::*;
use std::collections::BTreeSet;

fn digest(v: &Value) -> R<Vec<u8>> {
    bytes(v, FRAME)?
        .try_into()
        .map(|x: [u8; 32]| x.to_vec())
        .map_err(|_| FRAME)
}
fn node(l: &[u8], r: &[u8]) -> Vec<u8> {
    tag("seallink-merkle-node/1", &[l, r].concat())
}
fn root(sorted: &[Vec<u8>]) -> R<Vec<u8>> {
    if !(1..=65536).contains(&sorted.len()) {
        return Err(FRAME);
    }
    let mut level: Vec<_> = sorted
        .iter()
        .map(|x| tag("seallink-merkle-leaf/1", x))
        .collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|p| {
                if p.len() == 2 {
                    node(&p[0], &p[1])
                } else {
                    p[0].clone()
                }
            })
            .collect()
    }
    Ok(level.pop().unwrap())
}
pub fn proof(p: &Value, anchored: &[u8]) -> R<()> {
    let mut current = tag("seallink-merkle-leaf/1", &digest(&p["leaf_digest"])?);
    for step in p["steps"]
        .as_array()
        .filter(|s| s.len() <= 16)
        .ok_or(FRAME)?
    {
        let sibling = digest(&step["hash"])?;
        current = match step["side"].as_str() {
            Some("L") => node(&sibling, &current),
            Some("R") => node(&current, &sibling),
            _ => return Err(FRAME),
        };
    }
    if current != digest(&p["root"])? || current != anchored {
        return Err(FRAME);
    }
    Ok(())
}
fn merkle(m: &Value) -> R<(Vec<Vec<u8>>, Vec<u8>)> {
    let leaves = m["unsorted_input_digests"]
        .as_array()
        .ok_or(FRAME)?
        .iter()
        .map(digest)
        .collect::<R<BTreeSet<_>>>()?;
    let leaves: Vec<_> = leaves.into_iter().collect();
    let computed = root(&leaves)?;
    Ok((leaves, computed))
}
fn anchor_root(m: &Value) -> R<Vec<u8>> {
    let f = decode_frame(&bytes(&m["opreturn_hex"], FRAME)?)?.ok_or(FRAME)?;
    if f["action"] != "0x02" {
        return Err(FRAME);
    }
    digest(&f["commitment"])
}
fn record(id: &str, v: R<Value>, expected: Value) -> Check {
    let actual = v.unwrap_or_else(|s| json!(s));
    Check::new(id, actual, expected)
}
fn policy(v: &Value, csv: bool) -> R<Value> {
    let (spk, wit) = compile(&v["policy"])?;
    if csv {
        let d = v["policy"]["delay_blocks"].as_u64().ok_or(SCRIPT)?;
        Ok(json!([d, hex(&spk), hex(&wit), hex(&script_number(d)?)]))
    } else {
        Ok(json!([spk.len(), hex(&spk), hex(&wit)]))
    }
}
fn row(group: &str, v: &Value) -> R<Value> {
    match group {
        "script_policies" | "bip68_csv_golden" => policy(v, group == "bip68_csv_golden"),
        "namecoin-positive" | "namecoin-negative" => parse_name(&bytes(&v["script_hex"], SCRIPT)?),
        _ => {
            let s = bytes(&v["script_hex"], FRAME)?;
            let f = decode_frame(&s)?;
            if group == "opreturn_frames" {
                let f = f.ok_or(FRAME)?;
                Ok(json!([f["action"], f, s.len()]))
            } else {
                Ok(f.unwrap_or(Value::Null))
            }
        }
    }
}
pub fn suite(doc: &Value) -> Vec<Check> {
    let mut out = Vec::new();
    for group in [
        "namecoin-positive",
        "namecoin-negative",
        "script_policies",
        "bip68_csv_golden",
        "opreturn_frames",
        "opreturn_negative",
        "opreturn_criticality",
        "opreturn_ignored",
    ] {
        let entries = match group {
            "namecoin-positive" => &doc["namecoin_prefix_scripts"]["positive"],
            "namecoin-negative" => &doc["namecoin_prefix_scripts"]["negative"],
            _ => &doc[group],
        };
        let Some(entries) = entries.as_array().filter(|v| !v.is_empty()) else {
            out.push(Check::error(group, "missing ledger cases"));
            continue;
        };
        for v in entries {
            let expected = match group {
                "namecoin-positive" => v["parsed"].clone(),
                "namecoin-negative" | "opreturn_negative" => v["expected_refusal"].clone(),
                "script_policies" => json!([
                    v["script_pubkey_bytes"],
                    v["script_pubkey_hex"],
                    v["witness_script_hex"]
                ]),
                "bip68_csv_golden" => json!([
                    v["delay_blocks"],
                    v["script_pubkey_hex"],
                    v["witness_script_hex"],
                    v["script_int_hex"]
                ]),
                "opreturn_frames" => json!([v["action"], v["decoded"], v["script_bytes"]]),
                "opreturn_criticality" => v["decoded"].clone(),
                _ => Value::Null,
            };
            out.push(record(
                v["id"].as_str().unwrap_or(group),
                row(group, v),
                expected,
            ));
        }
    }
    let p = &doc["cpfp_anchor"];
    let fields = [
        "p2a_script_pubkey_hex",
        "p2a_bytes",
        "p2a_dust_floor_base_units",
        "truc_version",
        "forbidden_bare_op_true_hex",
        "nc28_minrelaytxfee_base_units_per_kvb",
    ];
    out.push(Check::new(
        "cpfp_anchor",
        json!(["51024e73", 4, 240, 3, "51", 100000]),
        Value::Array(fields.iter().map(|f| p[*f].clone()).collect()),
    ));
    let m = &doc["merkle_batch_0x02"];
    let result = merkle(m);
    out.push(record(
        "merkle_batch_0x02.root",
        result
            .clone()
            .map(|(leaves, r)| json!([leaves.iter().map(|d| hex(d)).collect::<Vec<_>>(), hex(&r)])),
        json!([m["sorted_digests"], m["merkle_root"]]),
    ));
    let anchored = anchor_root(m);
    out.push(record(
        "merkle_batch_0x02.anchor",
        anchored.clone().map(|r| json!(hex(&r))),
        m["merkle_root"].clone(),
    ));
    if let Some(ps) = m["proofs"].as_array() {
        // Require exactly one positive proof for each input digest.
        let mut provided = ps
            .iter()
            .map(|p| p["leaf_digest"].clone())
            .collect::<Vec<_>>();
        provided.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        out.push(record(
            "merkle_batch_0x02.coverage",
            result.map(|(d, _)| json!(d.iter().map(|v| hex(v)).collect::<Vec<_>>())),
            json!(provided),
        ));
        for (i, p) in ps.iter().enumerate() {
            out.push(record(
                &format!("merkle_batch_0x02.proofs[{i}]"),
                anchored
                    .clone()
                    .and_then(|r| proof(p, &r))
                    .map(|()| json!(true)),
                json!(true),
            ))
        }
    } else {
        out.push(Check::error("merkle_batch_0x02.proofs", "missing proofs"))
    }
    out.push(record(
        "merkle_batch_0x02.negative",
        anchored
            .and_then(|r| proof(&m["negative_tampered_proof"], &r))
            .map(|()| json!(true)),
        json!(FRAME),
    ));
    if let Some(rows) = doc["namecoin_consensus_retargets"]["mainnet_archival"]
        .as_array()
        .filter(|v| !v.is_empty())
    {
        for (i, v) in rows.iter().enumerate() {
            let calc = || {
                let h = v["height"].as_u64().ok_or("height")?;
                if h % 2016 != 0 || h < 2016 {
                    return Err("unexpected retarget height");
                }
                let a = if h == 2016 {
                    0
                } else {
                    h.checked_sub(2017).ok_or("height")?
                };
                let elapsed = v["prev_block_time"]
                    .as_u64()
                    .ok_or("time")?
                    .saturating_sub(v["epoch_start_time"].as_u64().ok_or("time")?);
                let bits = u32::from_str_radix(v["prev_bits_hex"].as_str().ok_or("bits")?, 16)
                    .map_err(|_| "bits")?;
                Ok(json!([a, format!("{:08x}", retarget(bits, elapsed)?)]))
            };
            out.push(record(
                &format!("mainnet_archival[{i}]"),
                calc(),
                json!([v["ancestor_height"], v["expected_next_bits_hex"]]),
            ));
        }
    } else {
        out.push(Check::error("mainnet_archival", "missing retargets"))
    }
    out
}
