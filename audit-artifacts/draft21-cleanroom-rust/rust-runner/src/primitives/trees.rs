use super::*;
use crate::Row;
use std::collections::BTreeMap;
type H = [u8; 32];
fn pair(tag: &str, a: &H, b: &H) -> H {
    tagged(tag, &[a.as_slice(), b.as_slice()].concat())
}
fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn ck_node(a: &H, b: &H) -> H {
    pair("seallink-log-ckpt-node/1", a, b)
}
fn mth(leaves: &[H]) -> H {
    match leaves.len() {
        0 => tagged("seallink-log-ckpt-empty/1", &[]),
        1 => leaves[0],
        n => {
            let cut = n.next_power_of_two() / 2;
            ck_node(&mth(&leaves[..cut]), &mth(&leaves[cut..]))
        }
    }
}
fn inclusion(leaves: &[H], i: usize, proof: &mut Vec<String>) {
    if leaves.len() <= 1 {
        return;
    }
    let k = leaves.len().next_power_of_two() / 2;
    if i < k {
        inclusion(&leaves[..k], i, proof);
        proof.push(hex::encode(mth(&leaves[k..])))
    } else {
        inclusion(&leaves[k..], i - k, proof);
        proof.push(hex::encode(mth(&leaves[..k])))
    }
}
pub(super) fn checkpoint_rows(v: &Value, rows: &mut Vec<Row>) {
    let leaves: Option<Vec<_>> = array(&v["checkpoint_state_ids"])
        .iter()
        .enumerate()
        .map(|(i, s)| {
            Some(tagged(
                "seallink-log-ckpt-leaf/1",
                &[&((i + 1) as u64).to_be_bytes()[..], &bytes(s)?].concat(),
            ))
        })
        .collect();
    let leaves = leaves.unwrap_or_default();
    rows.push(Row::check(
        "empty_root",
        json!(hex::encode(mth(&[]))),
        v["empty_root"].clone(),
    ));
    for n in [3, 4, 5] {
        let id = format!("mth_{n}");
        rows.push(Row::check(
            &id,
            json!(leaves.get(..n).map(|s| hex::encode(mth(s)))),
            v[&id].clone(),
        ))
    }
    if let Some(proof) = v.get("consistency_3_in_5") {
        let ok = leaves.len() >= 5
            && crate::logs::checkpoint::consistency(
                proof,
                3,
                5,
                &json!(hex::encode(mth(&leaves[..3]))),
                &json!(hex::encode(mth(&leaves[..5]))),
            )
            .is_ok();
        rows.push(Row::check("consistency_3_in_5", json!(ok), json!(true)));
    }
    let peaks = if leaves.len() >= 3 {
        vec![hex::encode(mth(&leaves[..2])), hex::encode(leaves[2])]
    } else {
        vec![]
    };
    rows.push(Row::check("peaks_3", json!(peaks), v["peaks_3"].clone()));
    let p = &v["inclusion_idx2_in_5"];
    let mut proof = vec![];
    if leaves.len() >= 5 {
        inclusion(&leaves[..5], 2, &mut proof)
    }
    rows.push(Row::check(
        "inclusion_idx2_in_5",
        json!({"hashes":proof,"leaf_index":2,"tree_size":5}),
        p.clone(),
    ));
}

fn masked_tree(v: &Value) -> Option<Value> {
    let depth = u8::try_from(v["depth"].as_u64()?).ok()?;
    if ![16, 20, 34].contains(&depth) {
        return None;
    }
    let seed = bytes(&v["mask_seed_hex"])?;
    if seed.len() != 32 {
        return None;
    }
    let mask = |level: u8, pos: u64| {
        tagged(
            "seallink-set-mask/1",
            &[seed.as_slice(), &[level], &pos.to_be_bytes()].concat(),
        )
    };
    let entries = v["entries"].as_array()?;
    let mut digests: Vec<_> = entries.iter().map(signing_digest).collect();
    digests.sort();
    let mut levels = vec![BTreeMap::new()];
    let mut slots = BTreeMap::new();
    for d in digests {
        let mut ctr = 0u32;
        let index = loop {
            let h = tagged(
                "seallink-set-slot/1",
                &[seed.as_slice(), d.as_slice(), &ctr.to_be_bytes()].concat(),
            );
            let slot = u64::from_be_bytes(h[..8].try_into().ok()?) & ((1u64 << depth) - 1);
            if !levels[0].contains_key(&slot) {
                break slot;
            }
            ctr = ctr.checked_add(1)?;
        };
        levels[0].insert(index, tagged("seallink-merkle-leaf/1", &d));
        slots.insert(d, index);
    }
    for level in 0..depth {
        let mut next = BTreeMap::new();
        let cur = levels.last()?;
        for i in cur.keys() {
            let left = i & !1;
            next.entry(i >> 1).or_insert_with(|| {
                pair(
                    "seallink-merkle-node/1",
                    &cur.get(&left).copied().unwrap_or_else(|| mask(level, left)),
                    &cur.get(&(left + 1))
                        .copied()
                        .unwrap_or_else(|| mask(level, left + 1)),
                )
            });
        }
        levels.push(next);
    }
    let root = hex::encode(
        levels
            .last()?
            .get(&0)
            .copied()
            .unwrap_or_else(|| mask(depth, 0)),
    );
    let proofs = entries
        .iter()
        .map(|entry| {
            let digest = signing_digest(entry);
            let mut p = slots[&digest];
            let mut steps = vec![];
            for level in 0..depth {
                let sib = p ^ 1;
                let h = levels[level as usize]
                    .get(&sib)
                    .copied()
                    .unwrap_or_else(|| mask(level, sib));
                steps.push(json!({"hash":hex::encode(h),"side":if sib<p{"L"}else{"R"}}));
                p >>= 1;
            }
            json!({"root":root,"leaf_digest":hex::encode(digest),"steps":steps})
        })
        .collect::<Vec<_>>();
    let mut out = json!({"root":root,"proofs":proofs});
    if v.get("slot_index").is_some() {
        out["slot_index"] = json!(slots.values().next()?)
    }
    Some(out)
}
pub(super) fn masked_rows(v: &Value, rows: &mut Vec<Row>) {
    for case in array(v) {
        let mut expected = json!({"root":case["root"],"proofs":case["proofs"]});
        if let Some(slot) = case.get("slot_index") {
            expected["slot_index"] = slot.clone()
        }
        rows.push(Row::check(
            case["id"].as_str().unwrap_or("masked"),
            masked_tree(case).unwrap_or(Value::Null),
            expected,
        ));
    }
}
fn smt_pair(a: &H, b: &H) -> H {
    pair("seallink-smt-node/1", a, b)
}
fn mask_bit(h: &mut H, d: usize) {
    h[d / 8] &= !(0x80 >> (d % 8))
}
fn flip(h: &mut H, d: usize) {
    h[d / 8] ^= 0x80 >> (d % 8)
}
struct Smt {
    levels: Vec<BTreeMap<H, H>>,
    defaults: Vec<H>,
}
impl Smt {
    fn build(kv: &Value) -> Option<Self> {
        let mut leaves = BTreeMap::new();
        for (key, val) in kv.as_object()? {
            let k = sha(key.as_bytes());
            let value = bytes(val)?;
            if value.len() != 32 {
                return None;
            }
            leaves.insert(k, tagged("seallink-smt-leaf/1", &[&k[..], &value].concat()));
        }
        let mut levels = vec![leaves];
        let mut defaults = vec![tagged("seallink-smt-empty/1", &[])];
        for h in 0..256 {
            let d = 255 - h;
            let cur = &levels[h];
            let default = defaults[h];
            let mut next = BTreeMap::new();
            for key in cur.keys() {
                let mut l = *key;
                mask_bit(&mut l, d);
                let mut r = l;
                flip(&mut r, d);
                next.entry(l).or_insert_with(|| {
                    smt_pair(
                        cur.get(&l).unwrap_or(&default),
                        cur.get(&r).unwrap_or(&default),
                    )
                });
            }
            defaults.push(smt_pair(&default, &default));
            levels.push(next);
        }
        Some(Self { levels, defaults })
    }
    fn root(&self) -> H {
        self.levels[256]
            .get(&[0; 32])
            .copied()
            .unwrap_or(self.defaults[256])
    }
    fn proof(&self, key: &str, kv: &Value) -> Value {
        let mut k = sha(key.as_bytes());
        let mut bits = [0u8; 32];
        let mut siblings = vec![];
        for h in 0..256 {
            let d = 255 - h;
            let mut sibling = k;
            flip(&mut sibling, d);
            if let Some(s) = self.levels[h].get(&sibling) {
                if s != &self.defaults[h] {
                    bits[d / 8] |= 0x80 >> (d % 8);
                    siblings.push(hex::encode(s));
                }
            }
            mask_bit(&mut k, d);
        }
        let mut p = json!({"root":hex::encode(self.root()),"bitmap_hex":hex::encode(bits),"siblings":siblings,"key_str":key,"state":"absent"});
        if let Some(value) = kv.get(key) {
            p["state"] = json!("included");
            p["value"] = value.clone()
        }
        p
    }
}
pub(super) fn smt_rows(label: &str, v: &Value, rows: &mut Vec<Row>) {
    let Some(tree) = Smt::build(&v["kv"]) else {
        rows.push(Row::check(label, Value::Null, json!("valid tree input")));
        return;
    };
    for (name, hash) in [
        ("root", tree.root()),
        ("D0", tree.defaults[0]),
        ("D1", tree.defaults[1]),
        ("D256_empty_root", tree.defaults[256]),
    ] {
        if let Some(expected) = v.get(name) {
            rows.push(Row::check(
                format!("{label}/{name}"),
                json!(hex::encode(hash)),
                expected.clone(),
            ))
        }
    }
    for (i, p) in v
        .get("inclusion_proof")
        .into_iter()
        .chain(v.get("absence_proof"))
        .chain(array(&v["proofs"]))
        .enumerate()
    {
        rows.push(Row::check(
            format!("{label}/proof-{i}"),
            tree.proof(p["key_str"].as_str().unwrap_or(""), &v["kv"]),
            p.clone(),
        ));
    }
}
