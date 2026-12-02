//! Inspect independent, necessary properties of a single active UTXO-chain snapshot.
//! Prints counterexamples with exact JSON pointers. Never calls a verifier or reads an oracle.
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path};

fn escape(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}
fn inspect(c: &Value, path: &str, suite: &str, case: &str) {
    let Some(txs) = c["txs"].as_object() else {
        return;
    };
    let mut spenders = BTreeMap::new();
    let mut times = BTreeMap::new();
    let mut heights = BTreeMap::new();
    let emit = |rule: &str, a: &str, b: &str, detail: Value| {
        println!(
            "{}",
            json!({"suite":suite,"case":case,"constraint":rule,"first":a,"second":b,"detail":detail})
        );
    };
    if let Some(map) = c["blocks"].as_object() {
        for (hash, h) in map {
            if let Some(height) = h.as_u64() {
                if let Some(old) = heights.insert(height, hash) {
                    emit(
                        "active-height-unique",
                        &format!("{path}/blocks/{old}"),
                        &format!("{path}/blocks/{hash}"),
                        json!({"height":height}),
                    );
                }
            }
        }
    }
    let mut record = |p: &str, t: &Value| {
        if let (Some(h), Some(mtp)) = (t["confirmed_height"].as_u64(), t["block_time"].as_u64()) {
            let (base, old) = times.entry(h).or_insert((p.to_owned(), mtp));
            if *old != mtp {
                emit(
                    "one-MTP-per-height",
                    base,
                    p,
                    json!({"height":h,"mtp":[*old,mtp]}),
                );
            }
        }
    };
    if let Some(map) = c["block_times"].as_object() {
        for (k, mtime) in map {
            if let Ok(h) = k.parse::<u64>() {
                record(
                    &format!("{path}/block_times/{k}"),
                    &json!({"confirmed_height":h,"block_time":mtime}),
                );
            }
        }
    }
    for (id, t) in txs {
        let Some(h) = t["confirmed_height"].as_u64() else {
            continue;
        };
        let p = format!("{path}/txs/{id}");
        record(&p, t);
        if let Some(side) = t["opreturn_hex"]
            .as_str()
            .filter(|v| v.starts_with("6a05534c4e4b"))
        {
            let indexed = t["outputs"]
                .as_object()
                .into_iter()
                .flat_map(|o| o.values())
                .any(|v| v["script_pubkey_hex"] == side && v["value_sat"].as_u64() == Some(0));
            if !indexed {
                emit(
                    "SLNK-shortcut-without-matching-zero-output",
                    &format!("{p}/opreturn_hex"),
                    &format!("{p}/outputs"),
                    json!({"txid":id,"action":side.get(12..14)}),
                );
            }
        }
        if t["block_hash"]
            .as_str()
            .and_then(|k| c["blocks"][k].as_u64())
            != Some(h)
        {
            emit(
                "active-block-membership",
                &p,
                &format!("{path}/blocks"),
                json!({"height":h,"block_hash":t["block_hash"]}),
            );
        }
        for (n, input) in t["inputs"].as_array().into_iter().flatten().enumerate() {
            let (Some(parent), Some(index)) =
                (input["prev_txid"].as_str(), input["prev_vout"].as_u64())
            else {
                continue;
            };
            let inp = format!("{p}/inputs/{n}");
            if let Some(previous) = spenders.insert((parent, index), inp.clone()) {
                emit(
                    "one-confirmed-spender",
                    &previous,
                    &inp,
                    json!({"outpoint":[parent,index]}),
                );
            }
            if let Some(ph) = txs.get(parent).and_then(|v| v["confirmed_height"].as_u64()) {
                if ph > h {
                    emit(
                        "prevout-exists-before-spend",
                        &format!("{path}/txs/{parent}"),
                        &inp,
                        json!({"funding_height":ph,"spend_height":h}),
                    );
                }
            }
        }
    }
    let mut lineage = |lp: &str, line: &Value| {
        for (idx, u) in line["updates"].as_array().into_iter().flatten().enumerate() {
            let p = format!("{lp}/updates/{idx}");
            record(&p, u);
            let Some(id) = u["txid"].as_str() else {
                continue;
            };
            if let Some(t) = txs.get(id) {
                let tp = format!("{path}/txs/{id}");
                if t["confirmed_height"] != u["confirmed_height"]
                    || t["block_hash"] != u["block_hash"]
                {
                    emit(
                        "one-block-per-txid",
                        &tp,
                        &p,
                        json!({"txid":id,"heights":[t["confirmed_height"],u["confirmed_height"]]}),
                    );
                }
                if let Some(vout) = u["vout"].as_u64() {
                    if let Some(out) = t["outputs"].get(vout.to_string()) {
                        if out["script_pubkey_hex"] != u["output_script_hex"] {
                            emit(
                                "one-script-per-outpoint",
                                &format!("{tp}/outputs/{vout}"),
                                &p,
                                json!({"outpoint":[id,vout]}),
                            );
                        }
                    }
                }
            }
        }
    };
    for (name, line) in c["names"].as_object().into_iter().flatten() {
        lineage(&format!("{path}/names/{}", escape(name)), line);
    }
    for (name, lines) in c["name_registrations"].as_object().into_iter().flatten() {
        for (idx, line) in lines.as_array().into_iter().flatten().enumerate() {
            lineage(
                &format!("{path}/name_registrations/{}/{idx}", escape(name)),
                line,
            );
        }
    }
}
fn descend(v: &Value, path: &str, suite: &str, case: &str) {
    if v.get("blocks").is_some() && v.get("txs").is_some() && v.get("tip_height").is_some() {
        inspect(v, path, suite, case);
        return;
    }
    if let Some(m) = v.as_object() {
        for (k, v) in m {
            descend(v, &format!("{path}/{}", escape(k)), suite, case);
        }
    }
    if let Some(a) = v.as_array() {
        for (k, v) in a.iter().enumerate() {
            descend(v, &format!("{path}/{k}"), suite, case);
        }
    }
}
fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    for p in files {
        let suite = p.file_name().unwrap().to_str().unwrap();
        let doc: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        if let Some(rows) = doc["cases"].as_array() {
            for (idx, c) in rows.iter().enumerate() {
                descend(
                    &c["inputs"],
                    &format!("/cases/{idx}/inputs"),
                    suite,
                    c["id"].as_str().or(c["code"].as_str()).unwrap(),
                );
            }
        } else {
            descend(&doc, "", suite, suite);
        }
    }
}
