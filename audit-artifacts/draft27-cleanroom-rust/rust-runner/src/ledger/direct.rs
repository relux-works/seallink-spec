use super::{compile, decode_frame, name_prefix};
use crate::Row;
use num_bigint::BigUint;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn result(r: Result<Value, String>) -> Value {
    r.unwrap_or_else(|e| json!(e))
}
fn bytes(v: &Value) -> Result<Vec<u8>, String> {
    hex::decode(v.as_str().ok_or("missing hex")?).map_err(|_| "invalid hex".into())
}
fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let prefix = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(prefix);
    h.update(prefix);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
fn leaf(b: &[u8]) -> [u8; 32] {
    tagged("seallink-merkle-leaf/1", &[b])
}
fn node(a: &[u8], b: &[u8]) -> [u8; 32] {
    tagged("seallink-merkle-node/1", &[a, b])
}
fn merkle(v: &Value) -> Result<(Vec<Vec<u8>>, String), String> {
    let mut digests = v
        .as_array()
        .ok_or("missing inputs")?
        .iter()
        .map(bytes)
        .collect::<Result<Vec<_>, _>>()?;
    if digests.iter().any(|d| d.len() != 32) {
        return Err("invalid digest".into());
    }
    digests.sort();
    digests.dedup();
    if !(1..=65536).contains(&digests.len()) {
        return Err("invalid count".into());
    }
    let mut level: Vec<_> = digests.iter().map(|d| leaf(d)).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|c| {
                if c.len() == 1 {
                    c[0]
                } else {
                    node(&c[0], &c[1])
                }
            })
            .collect();
    }
    Ok((digests, hex::encode(level[0])))
}
pub fn batch_verify(v: &Value, root: &str) -> bool {
    fn get(v: &Value) -> Option<[u8; 32]> {
        bytes(v).ok()?.try_into().ok()
    }
    fn eval(v: &Value) -> Option<String> {
        let mut x = leaf(&get(&v["leaf_digest"])?);
        let steps = v["steps"].as_array()?;
        if steps.len() > 16 {
            return None;
        }
        for s in steps {
            let h = get(&s["hash"])?;
            x = match s["side"].as_str()? {
                "L" => node(&h, &x),
                "R" => node(&x, &h),
                _ => return None,
            };
        }
        Some(hex::encode(x))
    }
    v["root"] == root && eval(v).as_deref() == Some(root)
}
fn retarget(v: &Value) -> Result<Value, String> {
    let height = v["height"].as_u64().ok_or("height")?;
    if height < 2016 || height % 2016 != 0 {
        return Err("height".into());
    }
    let start = v["epoch_start_time"].as_u64().ok_or("time")?;
    let prev = v["prev_block_time"].as_u64().ok_or("time")?;
    let interval = 1_209_600u64;
    let elapsed = prev.saturating_sub(start).clamp(interval / 4, interval * 4);
    let bits =
        u32::from_str_radix(v["prev_bits_hex"].as_str().ok_or("bits")?, 16).map_err(|_| "bits")?;
    let exp = bits >> 24;
    let word = bits & 0x007fffff;
    if word == 0
        || bits & 0x00800000 != 0
        || exp > 34
        || exp > 33 && word > 0xff
        || exp > 32 && word > 0xffff
    {
        return Err("bits".into());
    }
    let mant = BigUint::from(word);
    let target = if exp >= 3 {
        mant << (8 * (exp - 3))
    } else {
        mant >> (8 * (3 - exp))
    };
    let limit = BigUint::from(0xffffu32) << 208;
    if target.bits() == 0 || target > limit {
        return Err("bits".into());
    }
    let adj = (target * elapsed / interval).min(limit);
    let b = adj.to_bytes_be();
    if b.is_empty() {
        return Err("zero target".into());
    }
    let mut digits = b[..b.len().min(3)].to_vec();
    digits.resize(3, 0);
    let mut size = b.len() as u32;
    let mut coef = u32::from_be_bytes([0, digits[0], digits[1], digits[2]]);
    if coef & 0x00800000 != 0 {
        coef >>= 8;
        size += 1;
    }
    let ancestor = if height >= 20160 {
        height - 2017
    } else {
        height - 2016
    };
    Ok(json!([ancestor, format!("{:08x}", (size << 24) | coef)]))
}
pub fn direct(v: &Value) -> Vec<Row> {
    let mut rows = Vec::new();
    for group in ["positive", "negative"] {
        for c in v["namecoin_prefix_scripts"][group]
            .as_array()
            .into_iter()
            .flatten()
        {
            let got = bytes(&c["script_hex"]).and_then(|b| name_prefix(&b));
            let exp = if group == "positive" {
                &c["parsed"]
            } else {
                &c["expected_refusal"]
            };
            rows.push(Row::check(
                c["id"].as_str().unwrap_or(group),
                result(got),
                exp.clone(),
            ));
        }
    }
    for c in v["namecoin_prefix_scripts"]["consensus_raw_positive"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let got = bytes(&c["script_hex"])
            .and_then(|b| super::name_prefix_raw(&b))
            .map(|p| {
                json!([
                    p["op"],
                    p["name_hex"],
                    p["value_hex"],
                    p["trailing_script_pubkey"]
                ])
            });
        rows.push(Row::check(
            c["id"].as_str().unwrap_or("raw"),
            result(got),
            json!([
                c["expected_op"],
                c["expected_name_hex"],
                c["expected_value_hex"],
                c["expected_trailing_spk_hex"]
            ]),
        ));
    }
    for group in [
        "script_policies",
        "script_policies_negative",
        "bip68_csv_golden",
    ] {
        for c in v[group].as_array().into_iter().flatten() {
            let got = compile(&c["policy"]).and_then(|(spk, ws)| {
                if group == "bip68_csv_golden" {
                    Ok(json!([
                        hex::encode(super::script::delay_bytes(
                            c["delay_blocks"].as_u64().ok_or("delay")?
                        )?),
                        hex::encode(spk),
                        hex::encode(ws)
                    ]))
                } else {
                    Ok(json!([spk.len(), hex::encode(spk), hex::encode(ws)]))
                }
            });
            let expected = match group {
                "script_policies_negative" => c["expected_refusal"].clone(),
                "bip68_csv_golden" => json!([
                    c["script_int_hex"],
                    c["script_pubkey_hex"],
                    c["witness_script_hex"]
                ]),
                _ => json!([
                    c["script_pubkey_bytes"],
                    c["script_pubkey_hex"],
                    c["witness_script_hex"]
                ]),
            };
            rows.push(Row::check(
                c["id"].as_str().unwrap_or(group),
                result(got),
                expected,
            ));
        }
    }
    for case in v["cast_to_bool_checks"].as_array().into_iter().flatten() {
        let got = bytes(&case["item_hex"]).and_then(|b| {
            super::selector(&b)
                .map(|v| json!(v))
                .ok_or_else(|| "CHAIN_SCRIPT_UNSUPPORTED".into())
        });
        rows.push(Row::check(
            case["id"].as_str().unwrap_or("cast_to_bool_checks"),
            result(got),
            case["expected_bool"].clone(),
        ));
    }
    let anchor = &v["cpfp_anchor"];
    rows.push(Row::check(
        "cpfp_anchor",
        json!(["51024e73", 4, 240, "51", 3, 100000]),
        json!([
            anchor["p2a_script_pubkey_hex"],
            anchor["p2a_bytes"],
            anchor["p2a_dust_floor_base_units"],
            anchor["forbidden_bare_op_true_hex"],
            anchor["truc_version"],
            anchor["nc28_minrelaytxfee_base_units_per_kvb"]
        ]),
    ));
    for group in [
        "opreturn_frames",
        "opreturn_criticality",
        "opreturn_ignored",
        "opreturn_negative",
    ] {
        for c in v[group].as_array().into_iter().flatten() {
            let actual = bytes(&c["script_hex"]).and_then(|b| {
                let val = decode_frame(&b)?;
                if group == "opreturn_frames" {
                    Ok(json!([val["action"], b.len(), val]))
                } else {
                    Ok(val)
                }
            });
            let expected = match group {
                "opreturn_negative" => c["expected_refusal"].clone(),
                "opreturn_ignored" => Value::Null,
                "opreturn_frames" => json!([c["action"], c["script_bytes"], c["decoded"]]),
                _ => c["decoded"].clone(),
            };
            rows.push(Row::check(
                c["id"].as_str().unwrap_or(group),
                result(actual),
                expected,
            ));
        }
    }
    let batch = &v["merkle_batch_0x02"];
    let computed = merkle(&batch["unsorted_input_digests"]);
    let got = computed.clone().and_then(|(sorted, root)| {
        let decoded = decode_frame(&bytes(&batch["opreturn_hex"])?)?;
        Ok(json!([
            sorted.iter().map(hex::encode).collect::<Vec<_>>(),
            root,
            decoded["commitment"] == root && decoded["action"] == "0x02",
            batch["proofs"]
                .as_array()
                .is_some_and(|p| p.len() == sorted.len())
        ]))
    });
    rows.push(Row::check(
        "merkle-root",
        result(got),
        json!([batch["sorted_digests"], batch["merkle_root"], true, true]),
    ));
    for (n, p) in batch["proofs"].as_array().into_iter().flatten().enumerate() {
        let ok = computed.as_ref().is_ok_and(|(sorted, root)| {
            sorted
                .get(n)
                .is_some_and(|d| p["leaf_digest"] == hex::encode(d))
                && batch_verify(p, root)
        });
        rows.push(Row::check(
            format!("merkle-proof-{n}"),
            json!(ok),
            json!(true),
        ));
    }
    let negative = computed.map(|(_, root)| {
        if batch_verify(&batch["negative_tampered_proof"], &root) {
            json!(true)
        } else {
            json!("CHAIN_FRAME_INVALID")
        }
    });
    rows.push(Row::check(
        "merkle-negative",
        result(negative),
        json!("CHAIN_FRAME_INVALID"),
    ));
    for c in v["namecoin_consensus_retargets"]["mainnet_archival"]
        .as_array()
        .into_iter()
        .flatten()
    {
        rows.push(Row::check(
            format!("namecoin-retarget-{}", c["height"]),
            result(retarget(c)),
            json!([c["ancestor_height"], c["expected_next_bits_hex"]]),
        ));
    }
    rows
}
