//! Independent tree builders and proof checks, including positional empty subtrees.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
const LEAF: &str = "seallink-merkle-leaf/1";
const NODE: &str = "seallink-merkle-node/1";
const CHECK_NODE: &str = "seallink-log-ckpt-node/1";
const SMT_NODE: &str = "seallink-smt-node/1";
fn node(domain: &str, a: &Hash, b: &Hash) -> Hash {
    tag(domain, &[a, b])
}
fn display(h: &Hash) -> Value {
    json!(hex::encode(h))
}
fn proof(p: &Value, root: Hash, max_steps: usize) -> Result<()> {
    let mut h = tag(LEAF, &[&h32(&p["leaf_digest"])?]);
    let steps = array(&p["steps"])?;
    ensure!(steps.len() <= max_steps, FRAME);
    for s in steps {
        let sibling = h32(&s["hash"])?;
        h = match txt(&s["side"])? {
            "L" => node(NODE, &sibling, &h),
            "R" => node(NODE, &h, &sibling),
            _ => bail!(FRAME),
        }
    }
    ensure!(h == root && h == h32(&p["root"])?, FRAME);
    Ok(())
}
fn odd_tree(mut hashes: Vec<Hash>) -> Result<Hash> {
    ensure!(!hashes.is_empty() && hashes.len() <= 65536, FRAME);
    while hashes.len() > 1 {
        hashes = hashes
            .chunks(2)
            .map(|c| {
                if c.len() == 2 {
                    node(NODE, &c[0], &c[1])
                } else {
                    c[0]
                }
            })
            .collect()
    }
    Ok(hashes[0])
}
pub(super) fn batch_checks(o: &mut Results, b: &Value) {
    let build = || -> Result<(Vec<Hash>, Hash)> {
        let sorted = array(&b["unsorted_input_digests"])?
            .iter()
            .map(h32)
            .collect::<Result<BTreeSet<_>>>()?
            .into_iter()
            .collect::<Vec<_>>();
        let root = odd_tree(sorted.iter().map(|x| tag(LEAF, &[x])).collect())?;
        Ok((sorted, root))
    };
    check(o, "merkle_batch_0x02", || {
        let (sorted, root) = build()?;
        require(
            json!(sorted.iter().map(display).collect::<Vec<_>>()),
            &b["sorted_digests"],
        )?;
        require(display(&root), &b["merkle_root"])?;
        let f = decode_frame(&bytes(&b["opreturn_hex"])?)?;
        require(f["action"].clone(), &json!("0x02"))?;
        require(display(&root), &f["commitment"])?;
        let leaves = array(&b["proofs"])?
            .iter()
            .map(|p| h32(&p["leaf_digest"]))
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(leaves == sorted.into_iter().collect(), FRAME);
        Ok(())
    });
    rows(o, "merkle_batch/proofs", &b["proofs"], |p| {
        proof(p, build()?.1, 16)
    });
    check(o, "merkle_batch/negative_tampered_proof", || {
        want_error(
            proof(&b["negative_tampered_proof"], build()?.1, 16),
            &json!(FRAME),
        )
    });
}
pub(super) fn check_merkle(p: &Value, root: &str, max_steps: usize) -> Result<()> {
    proof(p, h32(&json!(root))?, max_steps)
}
fn sparse(x: &Value) -> Result<()> {
    let depth = num8(&x["depth"])?;
    ensure!(matches!(depth, 16 | 20 | 34), "unsupported set depth");
    let seed = h32(&x["mask_seed_hex"])?;
    let entries = array(&x["entries"])?;
    let mask = |l: u8, i: u64| tag("seallink-set-mask/1", &[&seed, &[l], &i.to_be_bytes()]);
    let mut leaves = BTreeMap::new();
    let mut slots = BTreeMap::new();
    for entry in entries {
        let digest = tag(txt(&entry["type"])?, &[&canonical(entry)]);
        let p = tag(
            "seallink-set-slot/1",
            &[&seed, &digest, &0u32.to_be_bytes()],
        );
        let idx = u64::from_be_bytes(p[..8].try_into()?) & ((1u64 << depth) - 1);
        ensure!(
            !leaves.contains_key(&idx),
            "UNVERIFIED: SPEC-GAP Ledger 3: deterministic publisher collision ordering not specified"
        );
        leaves.insert(idx, tag(LEAF, &[&digest]));
        ensure!(slots.insert(digest, idx).is_none(), "duplicate set entry");
    }
    let mut levels = vec![leaves];
    for l in 0..depth {
        let prev = &levels[l as usize];
        let parents = prev.keys().map(|k| k >> 1).collect::<BTreeSet<_>>();
        let next = parents
            .into_iter()
            .map(|p| {
                let left = prev
                    .get(&(p * 2))
                    .copied()
                    .unwrap_or_else(|| mask(l, p * 2));
                let right = prev
                    .get(&(p * 2 + 1))
                    .copied()
                    .unwrap_or_else(|| mask(l, p * 2 + 1));
                (p, node(NODE, &left, &right))
            })
            .collect();
        levels.push(next)
    }
    let root = levels[depth as usize]
        .get(&0)
        .copied()
        .unwrap_or_else(|| mask(depth, 0));
    require(display(&root), &x["root"])?;
    let proofs = array(&x["proofs"])?;
    ensure!(proofs.len() == entries.len(), "missing proofs");
    let mut observed = BTreeSet::new();
    for p in proofs {
        let digest = h32(&p["leaf_digest"])?;
        ensure!(observed.insert(digest), "duplicate proof");
        let mut slot = *slots.get(&digest).context("unlisted leaf")?;
        if let Some(q) = x.get("slot_index") {
            require(json!(slot), q)?
        }
        let mut steps = vec![];
        for l in 0..depth {
            let sibling = slot ^ 1;
            let h = levels[l as usize]
                .get(&sibling)
                .copied()
                .unwrap_or_else(|| mask(l, sibling));
            steps.push(json!({"side":if slot&1==1{"L"}else{"R"},"hash":hex::encode(h)}));
            slot >>= 1;
        }
        require(json!(steps), &p["steps"])?;
        proof(p, root, depth as usize)?;
    }
    Ok(())
}
fn fsverity(data: &[u8]) -> Hash {
    fn blocks(data: &[u8]) -> Vec<Hash> {
        data.chunks(4096)
            .map(|chunk| {
                let mut b = [0u8; 4096];
                b[..chunk.len()].copy_from_slice(chunk);
                hash(&b)
            })
            .collect()
    }
    let mut h = blocks(data);
    while h.len() > 1 {
        h = blocks(&h.concat())
    }
    let mut desc = [0; 256];
    desc[..4].copy_from_slice(&[1, 1, 12, 0]);
    desc[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    if let Some(root) = h.first() {
        desc[16..48].copy_from_slice(root)
    }
    hash(&desc)
}
fn fs_case(x: &Value) -> Result<()> {
    let n = num(&x["data_len"])? as usize;
    let d = if x.get("data_hex").is_some() {
        bytes(&x["data_hex"])?
    } else if let Some(p) = x.get("data_pattern") {
        vec![num8(&p["byte"])?; num(&p["length"])? as usize]
    } else {
        let mut out = vec![];
        for seg in txt(&x["pattern"])?.split("||") {
            let (n, b) = seg.trim().split_once("*0x").context("invalid pattern")?;
            out.extend(std::iter::repeat_n(u8::from_str_radix(b, 16)?, n.parse()?))
        }
        out
    };
    ensure!(n == d.len(), "data length");
    require(display(&fsverity(&d)), &x["digest"])
}
fn mth(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => tag("seallink-log-ckpt-empty/1", &[]),
        1 => leaves[0],
        n => {
            let split = n.next_power_of_two() / 2;
            node(CHECK_NODE, &mth(&leaves[..split]), &mth(&leaves[split..]))
        }
    }
}
fn rfcpath(leaves: &[Hash], index: usize) -> Result<Vec<Hash>> {
    ensure!(index < leaves.len(), "invalid leaf index");
    if leaves.len() == 1 {
        return Ok(vec![]);
    }
    let split = leaves.len().next_power_of_two() / 2;
    let (a, b) = leaves.split_at(split);
    let (target, k, other) = if index < split {
        (a, index, b)
    } else {
        (b, index - split, a)
    };
    let mut path = rfcpath(target, k)?;
    path.push(mth(other));
    Ok(path)
}
fn rfc(x: &Value) -> Result<()> {
    let leaves = array(&x["checkpoint_content_addrs"])?
        .iter()
        .enumerate()
        .map(|(i, v)| {
            Ok(tag(
                "seallink-log-ckpt-leaf/1",
                &[&(i as u64 + 1).to_be_bytes(), &h32(v)?],
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    require(display(&mth(&[])), &x["empty_root"])?;
    for n in [3, 4, 5] {
        require(
            display(&mth(leaves.get(..n).context("missing leaves")?)),
            &x[format!("mth_{n}")],
        )?
    }
    let mut rem = &leaves[..3];
    let mut peaks = vec![];
    while !rem.is_empty() {
        let n = 1usize << rem.len().ilog2();
        peaks.push(display(&mth(&rem[..n])));
        rem = &rem[n..]
    }
    require(json!(peaks), &x["peaks_3"])?;
    let p = &x["inclusion_idx2_in_5"];
    let list = rfcpath(
        leaves
            .get(..num(&p["tree_size"])? as usize)
            .context("bad size")?,
        num(&p["leaf_index"])? as usize,
    )?;
    require(
        json!(list.iter().map(display).collect::<Vec<_>>()),
        &p["hashes"],
    )
}
fn defaults() -> Vec<Hash> {
    let mut d = vec![tag("seallink-smt-empty/1", &[])];
    for i in 0..256 {
        d.push(node(SMT_NODE, &d[i], &d[i]))
    }
    d
}
fn bit(k: &Hash, d: usize) -> bool {
    k[d / 8] & (0x80 >> (d % 8)) != 0
}
fn smtroot(records: &[(Hash, Hash)], depth: usize, defs: &[Hash]) -> Hash {
    if records.is_empty() {
        return defs[256 - depth];
    }
    if depth == 256 {
        return tag("seallink-smt-leaf/1", &[&records[0].0, &records[0].1]);
    }
    let split = records.partition_point(|(k, _)| !bit(k, depth));
    node(
        SMT_NODE,
        &smtroot(&records[..split], depth + 1, defs),
        &smtroot(&records[split..], depth + 1, defs),
    )
}
pub(super) fn check_smt(p: &Value, root: &str) -> Result<()> {
    let defs = defaults();
    let k = hash(txt(&p["key_str"])?.as_bytes());
    let mut out = match txt(&p["state"])? {
        "absent" => {
            ensure!(p.get("value").is_none(), FRAME);
            defs[0]
        }
        "included" => tag("seallink-smt-leaf/1", &[&k, &h32(&p["value"])?]),
        _ => bail!(FRAME),
    };
    let bitmap = h32(&p["bitmap_hex"])?;
    let mut s = array(&p["siblings"])?.iter();
    for d in (0..256).rev() {
        let h = 255 - d;
        let peer = if bit(&bitmap, d) {
            let peer = h32(s.next().context(FRAME)?)?;
            ensure!(peer != defs[h], FRAME);
            peer
        } else {
            defs[h]
        };
        out = if bit(&k, d) {
            node(SMT_NODE, &peer, &out)
        } else {
            node(SMT_NODE, &out, &peer)
        }
    }
    ensure!(
        s.next().is_none() && display(&out) == p["root"] && hex::encode(out) == root,
        FRAME
    );
    Ok(())
}
fn smt(x: &Value) -> Result<()> {
    let defs = defaults();
    let kv = x["kv"].as_object().context("expected kv")?;
    let mut all = kv
        .iter()
        .map(|(k, v)| Ok((hash(k.as_bytes()), h32(v)?)))
        .collect::<Result<Vec<_>>>()?;
    all.sort();
    let root = smtroot(&all, 0, &defs);
    require(display(&root), &x["root"])?;
    for (field, i) in [("D0", 0), ("D1", 1), ("D256_empty_root", 256)] {
        if let Some(v) = x.get(field) {
            require(display(&defs[i]), v)?
        }
    }
    let proofs = if let Some(ps) = x.get("proofs") {
        array(ps)?.iter().collect()
    } else {
        vec![&x["inclusion_proof"], &x["absence_proof"]]
    };
    for p in proofs {
        let val = kv.get(txt(&p["key_str"])?);
        require(
            json!(if val.is_some() { "included" } else { "absent" }),
            &p["state"],
        )?;
        if let Some(val) = val {
            require(val.clone(), &p["value"])?
        }
        check_smt(p, &hex::encode(root))?;
    }
    Ok(())
}
pub(super) fn wire_checks(a: &Value) -> Results {
    let mut o = vec![];
    rows(
        &mut o,
        "salted_set_merkle_construction",
        &a["salted_set_merkle_construction"],
        sparse,
    );
    rows(
        &mut o,
        "fsverity_sha256_linux",
        &a["fsverity_sha256_linux"],
        fs_case,
    );
    rows(
        &mut o,
        "artifact_target_ids",
        &a["artifact_target_ids"],
        |v| {
            let id = &v["artifact_identity"];
            require(
                display(&tag(
                    "seallink-artifact-id/1",
                    &[&canonical(
                        &json!({"digest":id["digest"],"scheme":id["scheme"]}),
                    )],
                )),
                &v["target_id"],
            )
        },
    );
    for name in ["log_id_golden", "log_id_with_predecessor"] {
        let v = &a[name];
        check(&mut o, name, || {
            let mut obj = json!({"genesis":v["genesis"],"genesis_seal_outpoint":v["genesis_seal_outpoint"],"issuer_name":v["name"],"issuer_registration":v["registration"],"network":v["network"],"role":v["role"]});
            for f in ["predecessor_log_id", "predecessor_terminal_denials_root"] {
                if let Some(p) = v.get(f) {
                    obj[f] = p.clone()
                }
            }
            require(
                display(&tag("seallink-log-id/1", &[&canonical(&obj)])),
                &v["log_id"],
            )
        })
    }
    let x = &a["log_entry_digests"];
    for kind in 1..=3u8 {
        let id = format!("entry_0x{kind:02x}");
        check(&mut o, &id, || {
            require(
                display(&tag(
                    "seallink-log-entry/1",
                    &[&[kind], &h32(&x["input_content_addr"])?],
                )),
                &x[&id],
            )
        })
    }
    check(&mut o, "rfc9162_checkpoints_tree", || {
        rfc(&a["rfc9162_checkpoints_tree"])
    });
    for k in ["smt256_fixed_depth", "smt256_multi_leaf"] {
        check(&mut o, k, || smt(&a[k]))
    }
    o
}
