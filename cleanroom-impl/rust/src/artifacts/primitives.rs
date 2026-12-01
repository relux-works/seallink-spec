use crate::wire::{hex, jcs, sha, tagged, unhex};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub type Hash = [u8; 32];
pub fn bytes(v: &Value) -> Option<Vec<u8>> {
    unhex(v.as_str()?)
}
pub fn hash(v: &Value) -> Option<Hash> {
    bytes(v)?.try_into().ok()
}
pub fn pair(tag: &str, l: &Hash, r: &Hash) -> Hash {
    let mut buf = [0; 64];
    buf[..32].copy_from_slice(l);
    buf[32..].copy_from_slice(r);
    tagged(tag, &buf)
}
pub fn target(identity: &Value) -> Option<Hash> {
    let digest = identity["digest"].as_str()?;
    hash(&identity["digest"])?;
    Some(tagged(
        "seallink-artifact-id/1",
        &jcs(&json!({"digest":digest,"scheme":identity["scheme"].as_str()?})),
    ))
}
pub fn log_id(p: &Value, pred_dr: Option<&Value>) -> Option<Hash> {
    let mut obj = json!({"issuer_name":p["issuer"]["name"].as_str().or(p["issuer_name"].as_str())?,
        "issuer_registration":p["issuer"].get("registration").unwrap_or(&p["issuer_registration"]),
        "genesis_seal_outpoint":p.get("genesis_seal_outpoint")?,"role":p["role"].as_str()?,"network":p["network"].as_str()?,"genesis":p["genesis"].as_str()?});
    if let Some(pred) = p.get("predecessor_log_id") {
        obj["predecessor_log_id"] = pred.clone();
        obj["predecessor_terminal_denials_root"] = pred_dr?.clone();
    }
    Some(tagged("seallink-log-id/1", &jcs(&obj)))
}
pub fn entry(kind: u8, addr: Hash) -> Hash {
    let mut msg = [0; 33];
    msg[0] = kind;
    msg[1..].copy_from_slice(&addr);
    tagged("seallink-log-entry/1", &msg)
}
pub fn state_id(p: &Value) -> Option<Hash> {
    let mut payload = p.as_object()?.clone();
    payload.remove("prev_log_outpoint")?;
    Some(sha(&jcs(&Value::Object(payload))))
}
pub fn ck_leaf(seq: u64, state: &Hash) -> Hash {
    let mut b = [0; 40];
    b[..8].copy_from_slice(&seq.to_be_bytes());
    b[8..].copy_from_slice(state);
    tagged("seallink-log-ckpt-leaf/1", &b)
}
pub fn ck_empty() -> Hash {
    tagged("seallink-log-ckpt-empty/1", &[])
}
pub fn ck_node(l: &Hash, r: &Hash) -> Hash {
    pair("seallink-log-ckpt-node/1", l, r)
}
pub fn peaks(leaves: &[Hash]) -> Vec<Hash> {
    let mut stack = Vec::new();
    for (n, leaf) in leaves.iter().enumerate() {
        let mut c = *leaf;
        for _ in 0..n.trailing_ones() {
            c = ck_node(&stack.pop().expect("one peak for each occupied level"), &c);
        }
        stack.push(c);
    }
    stack
}
pub fn root(peaks: &[Hash]) -> Hash {
    peaks
        .iter()
        .copied()
        .rev()
        .reduce(|right, left| ck_node(&left, &right))
        .unwrap_or_else(ck_empty)
}
pub fn ck_proof(proof: &Value, state: &Hash, seq: u64, size: u64) -> Option<Hash> {
    let mut idx = seq.checked_sub(1)?;
    let mut last = size.checked_sub(1)?;
    if idx > last
        || proof["leaf_index"].as_u64() != Some(idx)
        || proof["tree_size"].as_u64() != Some(size)
    {
        return None;
    }
    let mut cur = ck_leaf(seq, state);
    for sib in proof["hashes"].as_array()? {
        if last == 0 {
            return None;
        }
        let sib = hash(sib)?;
        if idx & 1 != 0 || idx == last {
            cur = ck_node(&sib, &cur);
            while idx != 0 && idx & 1 == 0 {
                idx >>= 1;
                last >>= 1;
            }
        } else {
            cur = ck_node(&cur, &sib);
        }
        idx >>= 1;
        last >>= 1;
    }
    (last == 0).then_some(cur)
}
pub fn verity(data: &[u8]) -> Hash {
    fn blocks(buf: &[u8]) -> Vec<Hash> {
        buf.chunks(4096)
            .map(|b| {
                let mut padded = [0; 4096];
                padded[..b.len()].copy_from_slice(b);
                sha(&padded)
            })
            .collect()
    }
    let mut level = blocks(data);
    while level.len() > 1 {
        level = blocks(level.as_flattened())
    }
    let mut descriptor = [0; 256];
    descriptor[..3].copy_from_slice(&[1, 1, 12]);
    descriptor[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    if let Some(root) = level.first() {
        descriptor[16..48].copy_from_slice(root)
    }
    sha(&descriptor)
}
pub fn smt_defaults() -> [Hash; 257] {
    let mut defaults = [[0; 32]; 257];
    defaults[0] = tagged("seallink-smt-empty/1", &[]);
    for i in 1..=256 {
        defaults[i] = smt_node(&defaults[i - 1], &defaults[i - 1]);
    }
    defaults
}
fn smt_node(l: &Hash, r: &Hash) -> Hash {
    pair("seallink-smt-node/1", l, r)
}
fn bit(a: &Hash, d: usize) -> bool {
    a[d / 8] & (0x80 >> (d % 8)) != 0
}
pub fn smt_root(kv: &Value, defaults: &[Hash; 257]) -> Option<Hash> {
    fn subtree(items: &[(Hash, Hash)], d: usize, defs: &[Hash; 257]) -> Hash {
        if items.is_empty() {
            return defs[256 - d];
        }
        if d == 256 {
            return pair("seallink-smt-leaf/1", &items[0].0, &items[0].1);
        }
        let split = items.partition_point(|x| !bit(&x.0, d));
        smt_node(
            &subtree(&items[..split], d + 1, defs),
            &subtree(&items[split..], d + 1, defs),
        )
    }
    let mut items = Vec::new();
    for (k, v) in kv.as_object()? {
        items.push((sha(k.as_bytes()), hash(v)?));
    }
    items.sort_unstable();
    Some(subtree(&items, 0, defaults))
}
pub fn smt_proof(proof: &Value, key: &str, defaults: &[Hash; 257]) -> Option<Hash> {
    if proof["key_str"] != key {
        return None;
    }
    let k = sha(key.as_bytes());
    let bitmap = hash(&proof["bitmap_hex"])?;
    let mut siblings = proof["siblings"].as_array()?.iter();
    let mut cur = match proof["state"].as_str()? {
        "absent" if proof.get("value").is_none() => defaults[0],
        "included" => pair("seallink-smt-leaf/1", &k, &hash(&proof["value"])?),
        _ => return None,
    };
    for d in (0..256).rev() {
        let default = defaults[255 - d];
        let sib = if bit(&bitmap, d) {
            let h = hash(siblings.next()?)?;
            if h == default {
                return None;
            }
            h
        } else {
            default
        };
        cur = if bit(&k, d) {
            smt_node(&sib, &cur)
        } else {
            smt_node(&cur, &sib)
        };
    }
    siblings.next().is_none().then_some(cur)
}
pub fn masked_set(v: &Value) -> Option<(Hash, Vec<Value>, Vec<u64>)> {
    let depth = u8::try_from(v["depth"].as_u64()?).ok()?;
    if !matches!(depth, 16 | 20 | 34) {
        return None;
    }
    let seed = hash(&v["mask_seed_hex"])?;
    let mut entries = Vec::new();
    for e in v["entries"].as_array()? {
        entries.push(tagged(e["type"].as_str()?, &jcs(e)))
    }
    let mut sorted = entries.clone();
    sorted.sort_unstable();
    let mut slots = BTreeMap::new();
    let mut positions = BTreeMap::new();
    for digest in sorted {
        if positions.contains_key(&digest) {
            return None;
        }
        let mut msg = [0; 68];
        msg[..32].copy_from_slice(&seed);
        msg[32..64].copy_from_slice(&digest);
        let mut ctr = 0u32;
        loop {
            msg[64..].copy_from_slice(&ctr.to_be_bytes());
            let slot =
                u64::from_be_bytes(tagged("seallink-set-slot/1", &msg)[..8].try_into().ok()?)
                    & ((1 << depth) - 1);
            if let std::collections::btree_map::Entry::Vacant(empty) = slots.entry(slot) {
                empty.insert(tagged("seallink-merkle-leaf/1", &digest));
                positions.insert(digest, slot);
                break;
            }
            ctr = ctr.checked_add(1)?;
        }
    }
    let mask = |level: u8, prefix: u64| {
        let mut m = [0; 41];
        m[..32].copy_from_slice(&seed);
        m[32] = level;
        m[33..].copy_from_slice(&prefix.to_be_bytes());
        tagged("seallink-set-mask/1", &m)
    };
    let mut levels = vec![slots];
    for level in 0..depth {
        let below = levels.last()?;
        let mut above = BTreeMap::new();
        for &child in below.keys() {
            let idx = child >> 1;
            above.entry(idx).or_insert_with(|| {
                let get = |x: u64| below.get(&x).copied().unwrap_or_else(|| mask(level, x));
                pair("seallink-merkle-node/1", &get(2 * idx), &get(2 * idx + 1))
            });
        }
        levels.push(above);
    }
    let root = levels
        .last()?
        .get(&0)
        .copied()
        .unwrap_or_else(|| mask(depth, 0));
    let mut proofs = vec![];
    let mut indices = vec![];
    for digest in entries {
        let mut idx = *positions.get(&digest)?;
        indices.push(idx);
        let mut steps = vec![];
        for level in 0..depth {
            let sib = idx ^ 1;
            let h = levels[level as usize]
                .get(&sib)
                .copied()
                .unwrap_or_else(|| mask(level, sib));
            steps.push(json!({"side":if sib&1==0{"L"}else{"R"},"hash":hex(&h)}));
            idx >>= 1;
        }
        proofs.push(json!({"leaf_digest":hex(&digest),"root":hex(&root),"steps":steps}));
    }
    Some((root, proofs, indices))
}
