use super::{decode, h_tag, hex, jcs, sha};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
type Hash = [u8; 32];
type R<T> = Result<T, &'static str>;

fn join(tag: &str, a: &Hash, b: &Hash) -> Hash {
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(a);
    bytes[32..].copy_from_slice(b);
    h_tag(tag, &bytes)
}
pub(super) fn hash(v: &Value) -> R<Hash> {
    decode(v.as_str().ok_or("missing hash")?)?
        .try_into()
        .map_err(|_| "wrong hash length")
}
pub fn set_proof(entry: &Value, steps: &Value, depth: usize, root_hex: &str) -> bool {
    let Some(ty) = entry["type"].as_str() else {
        return false;
    };
    let Some(steps) = steps.as_array() else {
        return false;
    };
    if steps.len() != depth {
        return false;
    }
    let mut node = h_tag("seallink-merkle-leaf/1", &h_tag(ty, &jcs(entry)));
    for step in steps {
        let Ok(other) = hash(&step["hash"]) else {
            return false;
        };
        node = match step["side"].as_str() {
            Some("L") => join("seallink-merkle-node/1", &other, &node),
            Some("R") => join("seallink-merkle-node/1", &node, &other),
            _ => return false,
        };
    }
    hex(&node) == root_hex
}

pub(super) fn masked_set(v: &Value) -> R<Value> {
    let seed = hash(&v["mask_seed_hex"])?;
    let depth = v["depth"]
        .as_u64()
        .filter(|d| matches!(d, 16 | 20 | 34))
        .ok_or("unsupported depth")? as u8;
    let capacity = 1u64 << depth;
    let mask = |level: u8, pos: u64| {
        h_tag(
            "seallink-set-mask/1",
            &[seed.as_slice(), &[level], &pos.to_be_bytes()].concat(),
        )
    };
    let digests = v["entries"]
        .as_array()
        .ok_or("missing entries")?
        .iter()
        .map(|e| {
            Ok(h_tag(
                e["type"].as_str().ok_or("missing entry type")?,
                &jcs(e),
            ))
        })
        .collect::<R<Vec<_>>>()?;
    let mut sorted = digests.clone();
    sorted.sort();
    let mut occupied = BTreeMap::new();
    let mut slot_by_digest = BTreeMap::new();
    if sorted.len() as u64 > capacity {
        return Err("entry count exceeds capacity");
    }
    for digest in sorted {
        if slot_by_digest.contains_key(&digest) {
            return Err("duplicate set entry");
        }
        let position = (0..=u32::MAX)
            .map(|ctr| {
                let raw = h_tag(
                    "seallink-set-slot/1",
                    &[seed.as_slice(), &digest, &ctr.to_be_bytes()].concat(),
                );
                u64::from_be_bytes(raw[..8].try_into().unwrap()) & (capacity - 1)
            })
            .find(|pos| !occupied.contains_key(pos))
            .ok_or("slot counter exhausted")?;
        occupied.insert(position, h_tag("seallink-merkle-leaf/1", &digest));
        slot_by_digest.insert(digest, position);
    }
    let mut proofs: Vec<Vec<Value>> = vec![vec![]; digests.len()];
    for level in 0..depth {
        for (i, d) in digests.iter().enumerate() {
            let idx = slot_by_digest[d] >> level;
            let other = idx ^ 1;
            let h = occupied
                .get(&other)
                .copied()
                .unwrap_or_else(|| mask(level, other));
            proofs[i].push(json!({"side":if idx&1==0{"R"}else{"L"},"hash":hex(&h)}));
        }
        let parents: BTreeSet<_> = occupied.keys().map(|idx| idx >> 1).collect();
        occupied = parents
            .into_iter()
            .map(|p| {
                let get = |n: &u64| occupied.get(n).copied().unwrap_or_else(|| mask(level, *n));
                (
                    p,
                    join("seallink-merkle-node/1", &get(&(p * 2)), &get(&(p * 2 + 1))),
                )
            })
            .collect();
    }
    let root = hex(&occupied.get(&0).copied().unwrap_or_else(|| mask(depth, 0)));
    let proofs: Vec<_> = digests
        .iter()
        .zip(proofs)
        .map(|(d, s)| json!({"leaf_digest":hex(d),"steps":s,"root":root}))
        .collect();
    Ok(json!({"root":root,"proofs":proofs}))
}

fn low_bit_at(depth: usize) -> (usize, u8) {
    (depth / 8, 0x80 >> (depth % 8))
}

pub(super) struct Smt {
    levels: Vec<BTreeMap<Hash, Hash>>,
    defaults: Vec<Hash>,
}
impl Smt {
    pub fn new(kv: &Value) -> R<Self> {
        let mut level = BTreeMap::new();
        for (k, v) in kv.as_object().ok_or("missing kv")? {
            let key = sha(k.as_bytes());
            level.insert(key, join("seallink-smt-leaf/1", &key, &hash(v)?));
        }
        let mut levels = vec![level];
        let mut defaults = vec![h_tag("seallink-smt-empty/1", b"")];
        for depth in (0..256).rev() {
            let current = levels.last().unwrap();
            let empty = defaults.last().unwrap();
            let (byte, bit) = low_bit_at(depth);
            let mut parents = BTreeMap::new();
            for mut prefix in current.keys().copied() {
                prefix[byte] &= !bit;
                if parents.contains_key(&prefix) {
                    continue;
                }
                let mut right = prefix;
                right[byte] |= bit;
                parents.insert(
                    prefix,
                    join(
                        "seallink-smt-node/1",
                        current.get(&prefix).unwrap_or(empty),
                        current.get(&right).unwrap_or(empty),
                    ),
                );
            }
            levels.push(parents);
            defaults.push(join("seallink-smt-node/1", empty, empty));
        }
        Ok(Self { levels, defaults })
    }
    pub fn root(&self) -> String {
        hex(self.levels[256]
            .get(&[0; 32])
            .unwrap_or(&self.defaults[256]))
    }
    pub fn default(&self, h: usize) -> String {
        hex(&self.defaults[h])
    }
    pub fn prove(&self, kv: &Value, key: &str) -> Value {
        let mut p = sha(key.as_bytes());
        let mut bitmap = [0; 32];
        let mut siblings = vec![];
        for d in (0..256).rev() {
            let (byte, bit) = low_bit_at(d);
            let mut other = p;
            other[byte] ^= bit;
            if let Some(s) = self.levels[255 - d]
                .get(&other)
                .filter(|s| *s != &self.defaults[255 - d])
            {
                bitmap[byte] |= bit;
                siblings.push(hex(s));
            }
            p[byte] &= !bit;
        }
        let mut result = json!({"bitmap_hex":hex(&bitmap),"key_str":key,"root":self.root(),"siblings":siblings,"state":if kv.get(key).is_some(){"included"}else{"absent"}});
        if let Some(v) = kv.get(key) {
            result["value"] = v.clone();
        }
        result
    }
}

pub(super) fn checkpoint_tree(v: &Value) -> R<Value> {
    let ids = v["checkpoint_state_ids"]
        .as_array()
        .ok_or("missing state ids")?;
    let leaves = ids
        .iter()
        .enumerate()
        .map(|(i, x)| {
            Ok(h_tag(
                "seallink-log-ckpt-leaf/1",
                &[&(i as u64 + 1).to_be_bytes()[..], &hash(x)?].concat(),
            ))
        })
        .collect::<R<Vec<_>>>()?;
    fn mth(v: &[Hash]) -> Hash {
        match v.len() {
            0 => h_tag("seallink-log-ckpt-empty/1", b""),
            1 => v[0],
            len => {
                let k = len.next_power_of_two() / 2;
                join("seallink-log-ckpt-node/1", &mth(&v[..k]), &mth(&v[k..]))
            }
        }
    }
    fn inclusion(v: &[Hash], i: usize, out: &mut Vec<String>) {
        if v.len() == 1 {
            return;
        }
        let k = v.len().next_power_of_two() / 2;
        if i < k {
            inclusion(&v[..k], i, out);
            out.push(hex(&mth(&v[k..])));
        } else {
            inclusion(&v[k..], i - k, out);
            out.push(hex(&mth(&v[..k])));
        }
    }
    fn peaks(mut v: &[Hash]) -> Vec<String> {
        let mut result = vec![];
        while !v.is_empty() {
            let n = 1 << v.len().ilog2();
            result.push(hex(&mth(&v[..n])));
            v = &v[n..];
        }
        result
    }
    if leaves.len() < 5 {
        return Err("missing checkpoint state ids");
    }
    let mut proof = vec![];
    inclusion(&leaves[..5], 2, &mut proof);
    Ok(
        json!({"empty_root":hex(&mth(&[])),"mth_3":hex(&mth(&leaves[..3])),"mth_4":hex(&mth(&leaves[..4])),"mth_5":hex(&mth(&leaves[..5])),"peaks_3":peaks(&leaves[..3]),"inclusion_idx2_in_5":{"tree_size":5,"leaf_index":2,"hashes":proof}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_collision_uses_sorted_digests_and_independent_proofs() {
        let seed = [13u8; 32];
        let mut slots = BTreeMap::new();
        let (left, right) = (0..=65536u64)
            .find_map(|n| {
                let entry = json!({"type":"seallink-auth-entry/1","label":n.to_string()});
                let d = h_tag("seallink-auth-entry/1", &jcs(&entry));
                let h = h_tag(
                    "seallink-set-slot/1",
                    &[seed.as_slice(), &d, &0u32.to_be_bytes()].concat(),
                );
                let slot = u64::from_be_bytes(h[..8].try_into().unwrap()) & 65535;
                slots
                    .insert(slot, entry.clone())
                    .map(|other| (other, entry))
            })
            .expect("pigeonhole principle");
        let tree = |a: &Value, b: &Value| {
            masked_set(&json!({"depth":16,"entries":[a,b],"mask_seed_hex":hex(&seed)})).unwrap()
        };
        let ab = tree(&left, &right);
        let ba = tree(&right, &left);
        assert_eq!(ab["root"], ba["root"]);
        assert_eq!(ab["proofs"][0], ba["proofs"][1]);
        let root = ab["root"].as_str().unwrap();
        let steps = &ab["proofs"][0]["steps"];
        assert!(set_proof(&left, steps, 16, root));
        assert!(!set_proof(&right, steps, 16, root));
    }
}
