use super::*;
use num_bigint::BigUint;
use std::collections::BTreeSet;

fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag = Sha256::digest(tag.as_bytes());
    let mut hash = Sha256::new();
    hash.update(tag);
    hash.update(tag);
    for p in parts {
        hash.update(p);
    }
    hash.finalize().into()
}
fn leaf(bytes: &[u8]) -> [u8; 32] {
    tagged("seallink-merkle-leaf/1", &[bytes])
}
fn node(l: &[u8], r: &[u8]) -> [u8; 32] {
    tagged("seallink-merkle-node/1", &[l, r])
}

pub fn batch_proof(p: &Value, leaf_hex: &str, root: &str) -> R<()> {
    let data = unhex(leaf_hex, FRAME)?;
    if data.len() != 32 || p["root"] != root || p.get("leaf_digest").is_some_and(|x| x != leaf_hex)
    {
        return Err(FRAME);
    }
    let mut h = leaf(&data);
    for s in p["steps"]
        .as_array()
        .filter(|a| a.len() <= 16)
        .ok_or(FRAME)?
    {
        let n = bytes(&s["hash"], FRAME)?;
        if n.len() != 32 {
            return Err(FRAME);
        }
        h = match s["side"].as_str() {
            Some("L") => node(&n, &h),
            Some("R") => node(&h, &n),
            _ => return Err(FRAME),
        };
    }
    if hex(&h) != root {
        return Err(FRAME);
    }
    Ok(())
}
fn build_batch(v: &Value) -> R<(Vec<String>, String)> {
    let mut items = BTreeSet::new();
    for s in v.as_array().ok_or(FRAME)? {
        let key = h64(s).ok_or(FRAME)?;
        items.insert(key.to_owned());
        if items.len() > 65536 {
            return Err(FRAME);
        }
    }
    if items.is_empty() {
        return Err(FRAME);
    }
    let mut level = items
        .iter()
        .map(|v| unhex(v, FRAME).map(|b| leaf(&b)))
        .collect::<R<Vec<_>>>()?;
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|p| {
                if p.len() == 2 {
                    node(&p[0], &p[1])
                } else {
                    p[0]
                }
            })
            .collect();
    }
    Ok((items.into_iter().collect(), hex(&level[0])))
}

pub(super) fn compact_to_target(bits: u32) -> R<BigUint> {
    let size = (bits >> 24) as usize;
    let word = bits & 0x007fffff;
    if bits & 0x00800000 != 0 || word == 0 || size > 34 {
        return Err("TICKET_PROOF_INVALID");
    }
    let v = BigUint::from(word);
    let target = if size <= 3 {
        v >> (8 * (3 - size))
    } else {
        v << (8 * (size - 3))
    };
    if target.bits() == 0 || target.bits() > 256 {
        return Err("TICKET_PROOF_INVALID");
    }
    Ok(target)
}
fn compact(t: &BigUint) -> u32 {
    let mut size = t.bits().div_ceil(8) as u32;
    let mut word = if size <= 3 {
        t << (8 * (3 - size))
    } else {
        t >> (8 * (size - 3))
    }
    .to_u32_digits()
    .first()
    .copied()
    .unwrap_or(0);
    if word & 0x00800000 != 0 {
        word >>= 8;
        size += 1;
    }
    word | (size << 24)
}
pub(super) fn retarget(bits: u32, first: u64, last: u64) -> R<u32> {
    let dt = last.saturating_sub(first).clamp(302400, 4838400);
    let limit = (BigUint::from(1u8) << 224) - 1u8;
    Ok(compact(
        &(compact_to_target(bits)? * dt / 1_209_600u32).min(limit),
    ))
}

fn actual(v: R<Value>) -> Outcome {
    v.map(Outcome::Value)
        .unwrap_or_else(|e| Outcome::Refuse(e.into()))
}
fn check(v: &Value, a: R<Value>, want: Value) -> Case {
    let expected = if let Some(e) = v["expected_refusal"].as_str() {
        Outcome::Refuse(e.to_owned())
    } else {
        Outcome::Value(want)
    };
    Case::check(v["id"].as_str().unwrap_or("unnamed"), actual(a), expected)
}
pub fn direct(d: &Value) -> Vec<Case> {
    let mut out = Vec::new();
    // Pin the inventory separately from the computations. Removing a section
    // or one of its rows must not turn an abbreviated suite green.
    for (path, length) in [
        ("/namecoin_prefix_scripts/positive", 4),
        ("/namecoin_prefix_scripts/negative", 2),
        ("/script_policies", 11),
        ("/bip68_csv_golden", 7),
        ("/opreturn_frames", 19),
        ("/opreturn_criticality", 7),
        ("/opreturn_ignored", 1),
        ("/opreturn_negative", 6),
        ("/merkle_batch_0x02/proofs", 5),
        ("/namecoin_consensus_retargets/mainnet_archival", 3),
    ] {
        if d.pointer(path).and_then(Value::as_array).map(Vec::len) != Some(length) {
            out.push(Case::check(
                path,
                Outcome::Unsupported("draft.17 ledger vector inventory mismatch".into()),
                Outcome::Valid,
            ));
        }
    }
    for kind in ["positive", "negative"] {
        for v in d["namecoin_prefix_scripts"][kind]
            .as_array()
            .into_iter()
            .flatten()
        {
            out.push(check(
                v,
                bytes(&v["script_hex"], SCRIPT).and_then(|b| parse_name(&b)),
                v["parsed"].clone(),
            ));
        }
    }
    for k in ["script_policies", "bip68_csv_golden"] {
        for v in d[k].as_array().into_iter().flatten() {
            let p = &v["policy"];
            let result = compile(p).and_then(|(spk, w)| {
                let extra = if k == "bip68_csv_golden" {
                    json!(hex(&script::csv(uint(&p["delay_blocks"], SCRIPT)?)?))
                } else {
                    json!(spk.len())
                };
                Ok(json!([
                    hex(&spk),
                    hex(&w),
                    extra,
                    p.get("delay_blocks").filter(|_| k == "bip68_csv_golden")
                ]))
            });
            let extra = if k == "bip68_csv_golden" {
                &v["script_int_hex"]
            } else {
                &v["script_pubkey_bytes"]
            };
            out.push(check(
                v,
                result,
                json!([
                    v["script_pubkey_hex"],
                    v["witness_script_hex"],
                    extra,
                    v.get("delay_blocks")
                ]),
            ));
        }
    }
    for kind in [
        "opreturn_frames",
        "opreturn_criticality",
        "opreturn_ignored",
        "opreturn_negative",
    ] {
        for v in d[kind].as_array().into_iter().flatten() {
            let decoded = bytes(&v["script_hex"], FRAME).and_then(|b| {
                let frame = decode_frame(&b)?.unwrap_or(Value::Null);
                if kind == "opreturn_frames" {
                    Ok(json!([frame["action"], frame, b.len()]))
                } else {
                    Ok(frame)
                }
            });
            let want = if kind == "opreturn_frames" {
                json!([v["action"], v["decoded"], v["script_bytes"]])
            } else {
                v["decoded"].clone()
            };
            out.push(check(v, decoded, want));
        }
    }
    let p = &d["cpfp_anchor"];
    let anchor = [0x51, 2, 0x4e, 0x73];
    out.push(Case::check(
        "cpfp_anchor",
        Outcome::Value(json!([hex(&anchor), anchor.len(), "51", 240, 3, 100000])),
        Outcome::Value(json!([
            p["p2a_script_pubkey_hex"],
            p["p2a_bytes"],
            p["forbidden_bare_op_true_hex"],
            p["p2a_dust_floor_base_units"],
            p["truc_version"],
            p["nc28_minrelaytxfee_base_units_per_kvb"]
        ])),
    ));
    let b = &d["merkle_batch_0x02"];
    let tree = build_batch(&b["unsorted_input_digests"]);
    let result = tree.as_ref().map_err(|&e| e).and_then(|(items, root)| {
        let frame = decode_frame(&bytes(&b["opreturn_hex"], FRAME)?)?.ok_or(FRAME)?;
        let opener = b["proofs"]
            .as_array()
            .ok_or(FRAME)?
            .iter()
            .map(|p| h64(&p["leaf_digest"]).ok_or(FRAME))
            .collect::<R<Vec<_>>>()?;
        if opener != items.iter().map(String::as_str).collect::<Vec<_>>() {
            return Err(FRAME);
        }
        Ok(json!([items, root, frame["action"], frame["commitment"]]))
    });
    out.push(Case::check(
        "merkle_batch_0x02",
        actual(result),
        Outcome::Value(json!([
            b["sorted_digests"],
            b["merkle_root"],
            "0x02",
            b["merkle_root"]
        ])),
    ));
    let root = tree.as_ref().map(|(_, r)| r.as_str()).unwrap_or("");
    for (n, p) in b["proofs"].as_array().into_iter().flatten().enumerate() {
        out.push(Case::check(
            &format!("merkle-proof-{n}"),
            actual(
                batch_proof(p, p["leaf_digest"].as_str().unwrap_or(""), root).map(|_| json!(true)),
            ),
            Outcome::Value(json!(true)),
        ));
    }
    let negative = &b["negative_tampered_proof"];
    out.push(Case::check(
        "merkle-batch-negative",
        actual(
            batch_proof(
                negative,
                negative["leaf_digest"].as_str().unwrap_or(""),
                root,
            )
            .map(|_| json!(true)),
        ),
        Outcome::Refuse(FRAME.into()),
    ));
    for (idx, row) in d["namecoin_consensus_retargets"]["mainnet_archival"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let result = (|| {
            let height = uint(&row["height"], FRAME)?;
            if height == 0 || height % 2016 != 0 {
                return Err(FRAME);
            }
            let ancestor = height - if height >= 20160 { 2017 } else { 2016 };
            let bits = u32::from_str_radix(row["prev_bits_hex"].as_str().ok_or(FRAME)?, 16)
                .map_err(|_| FRAME)?;
            let next = retarget(
                bits,
                uint(&row["epoch_start_time"], FRAME)?,
                uint(&row["prev_block_time"], FRAME)?,
            )?;
            Ok(json!([ancestor, format!("{next:08x}")]))
        })();
        out.push(Case::check(
            &format!("mainnet-archival-{idx}"),
            actual(result),
            Outcome::Value(json!([
                row["ancestor_height"],
                row["expected_next_bits_hex"]
            ])),
        ));
    }
    out
}
