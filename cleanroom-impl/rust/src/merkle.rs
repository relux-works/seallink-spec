//! Merkle constructions:
//! - batch tree (SPEC-02 §5.3, action 0x02 and log `batch_root`)
//! - sparse masked salted set tree (SPEC-03 §3.1, D = 16/20/34)
//! - RFC 9162 checkpoints tree (SPEC-05 §6 item 2)
//! - Fixed-Depth-256 SMT (SPEC-05 §6 item 3)
//! - Linux fs-verity SHA-256 file digest (SPEC-05 §7)

use crate::hash::{sha256, tagged, tagged_parts, unhex32, H32};
use crate::json::Value;

pub fn leaf_hash(d: &[u8]) -> H32 {
    tagged("seallink-merkle-leaf/1", d)
}

pub fn node_hash(l: &H32, r: &H32) -> H32 {
    tagged_parts("seallink-merkle-node/1", &[l, r])
}

// ---------------------------------------------------------------------------------------------
// Batch tree (odd-node promotion, no duplication)
// ---------------------------------------------------------------------------------------------

/// Root over a set of 32-byte item digests (deduplicated + sorted ascending). `None` if empty.
pub fn batch_root(items: &[H32]) -> Option<H32> {
    let mut v: Vec<H32> = items.to_vec();
    v.sort();
    v.dedup();
    if v.is_empty() {
        return None;
    }
    let mut level: Vec<H32> = v.iter().map(|d| leaf_hash(d)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(node_hash(&level[i], &level[i + 1]));
            i += 2;
        }
        if i < level.len() {
            next.push(level[i]);
        }
        level = next;
    }
    Some(level[0])
}

/// Audit path for `item` in the batch tree, as (side, hash) with side 'L' | 'R'.
pub fn batch_proof(items: &[H32], item: &H32) -> Option<Vec<(char, H32)>> {
    let mut v: Vec<H32> = items.to_vec();
    v.sort();
    v.dedup();
    let mut idx = v.iter().position(|d| d == item)?;
    let mut level: Vec<H32> = v.iter().map(|d| leaf_hash(d)).collect();
    let mut steps = Vec::new();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(node_hash(&level[i], &level[i + 1]));
            i += 2;
        }
        if i < level.len() {
            next.push(level[i]);
        }
        if idx % 2 == 0 {
            if idx + 1 < level.len() {
                steps.push(('R', level[idx + 1]));
            }
        } else {
            steps.push(('L', level[idx - 1]));
        }
        idx /= 2;
        level = next;
    }
    Some(steps)
}

/// Fold a `{leaf_digest, steps[{side,hash}]}` proof to its root.
pub fn fold_proof(leaf_digest: &H32, steps: &[(char, H32)]) -> H32 {
    let mut cur = leaf_hash(leaf_digest);
    for (side, h) in steps {
        cur = if *side == 'L' {
            node_hash(h, &cur)
        } else {
            node_hash(&cur, h)
        };
    }
    cur
}

/// Parse `steps[]` from a wire `MerkleProof` / `SetEntryMerkleProof`.
pub fn parse_steps(proof: &Value) -> Option<Vec<(char, H32)>> {
    let mut out = Vec::new();
    for s in proof.arr_at("steps")? {
        let side = match s.str_at("side")? {
            "L" => 'L',
            "R" => 'R',
            _ => return None,
        };
        out.push((side, unhex32(s.str_at("hash")?)?));
    }
    Some(out)
}

/// Verify a wire Merkle proof object (`root`, `leaf_digest`, `steps`); returns the root.
pub fn verify_wire_proof(proof: &Value) -> Option<H32> {
    let root = unhex32(proof.str_at("root")?)?;
    let leaf = unhex32(proof.str_at("leaf_digest")?)?;
    let steps = parse_steps(proof)?;
    if fold_proof(&leaf, &steps) == root {
        Some(root)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------------------------
// Sparse masked salted set tree
// ---------------------------------------------------------------------------------------------

pub fn set_depth(set_kind: &str) -> Option<u32> {
    match set_kind {
        "auth" | "devices" => Some(16),
        "certs" => Some(20),
        "members" => Some(34),
        _ => None,
    }
}

pub fn set_entry_type(set_kind: &str) -> Option<&'static str> {
    match set_kind {
        "auth" => Some("seallink-auth-entry/1"),
        "devices" => Some("seallink-device-entry/1"),
        "certs" => Some("seallink-cert-entry/1"),
        "members" => Some("seallink-member-entry/1"),
        _ => None,
    }
}

pub fn set_mask(mask_seed: &H32, level: u8, prefix: u64) -> H32 {
    tagged_parts(
        "seallink-set-mask/1",
        &[mask_seed, &[level], &prefix.to_be_bytes()],
    )
}

pub fn set_slot(mask_seed: &H32, leaf_digest: &H32, ctr: u32, depth: u32) -> u64 {
    let h = tagged_parts(
        "seallink-set-slot/1",
        &[mask_seed, leaf_digest, &ctr.to_be_bytes()],
    );
    let mut b = [0u8; 8];
    b.copy_from_slice(&h[..8]);
    u64::from_be_bytes(b) & ((1u64 << depth) - 1)
}

/// Deterministic PRF placement (entries placed in the given order, skipping collisions).
pub fn set_place(mask_seed: &H32, leaf_digests: &[H32], depth: u32) -> Vec<u64> {
    let mut used: Vec<u64> = Vec::new();
    for ld in leaf_digests {
        let mut ctr = 0u32;
        loop {
            let s = set_slot(mask_seed, ld, ctr, depth);
            if !used.contains(&s) {
                used.push(s);
                break;
            }
            ctr += 1;
        }
    }
    used
}

fn set_subtree(mask_seed: &H32, level: u32, prefix: u64, occ: &[(u64, H32)]) -> H32 {
    // occ: (slot, leaf_digest) sorted by slot, all inside this subtree
    if occ.is_empty() {
        return set_mask(mask_seed, level as u8, prefix);
    }
    if level == 0 {
        return leaf_hash(&occ[0].1);
    }
    let split_bit = 1u64 << (level - 1);
    let mid = occ.partition_point(|(s, _)| s & split_bit == 0);
    let l = set_subtree(mask_seed, level - 1, prefix << 1, &occ[..mid]);
    let r = set_subtree(mask_seed, level - 1, (prefix << 1) | 1, &occ[mid..]);
    node_hash(&l, &r)
}

/// Root of the sparse masked tree with `(slot, leaf_digest)` occupants.
pub fn set_root(mask_seed: &H32, depth: u32, occupants: &[(u64, H32)]) -> H32 {
    let mut occ = occupants.to_vec();
    occ.sort();
    set_subtree(mask_seed, depth, 0, &occ)
}

/// Audit path (bottom-up) for the occupant at `slot`.
pub fn set_proof(mask_seed: &H32, depth: u32, occupants: &[(u64, H32)], slot: u64) -> Vec<(char, H32)> {
    let mut occ = occupants.to_vec();
    occ.sort();
    let mut steps = Vec::new();
    for level in 0..depth {
        // sibling subtree at height `level`
        let node_prefix = slot >> level;
        let sib_prefix = node_prefix ^ 1;
        let lo = sib_prefix << level;
        let hi = lo + (1u64 << level);
        let a = occ.partition_point(|(s, _)| *s < lo);
        let b = occ.partition_point(|(s, _)| *s < hi);
        let h = set_subtree(mask_seed, level, sib_prefix, &occ[a..b]);
        steps.push((if node_prefix & 1 == 1 { 'L' } else { 'R' }, h));
    }
    steps
}

// ---------------------------------------------------------------------------------------------
// RFC 9162 checkpoints tree with SealLink domain tags
// ---------------------------------------------------------------------------------------------

pub fn ckpt_empty() -> H32 {
    tagged("seallink-log-ckpt-empty/1", b"")
}

/// `C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i + 1) || object_id(cp_{i+1}.payload))`.
pub fn ckpt_leaf(index0: u64, object_id: &H32) -> H32 {
    tagged_parts(
        "seallink-log-ckpt-leaf/1",
        &[&(index0 + 1).to_be_bytes(), object_id],
    )
}

pub fn ckpt_node(l: &H32, r: &H32) -> H32 {
    tagged_parts("seallink-log-ckpt-node/1", &[l, r])
}

/// RFC 9162 §2.1.1 MTH over already-hashed leaves.
pub fn mth(leaves: &[H32]) -> H32 {
    match leaves.len() {
        0 => ckpt_empty(),
        1 => leaves[0],
        n => {
            let k = largest_pow2_lt(n as u64) as usize;
            ckpt_node(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

pub fn largest_pow2_lt(n: u64) -> u64 {
    let mut k = 1u64;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Perfect-subtree peaks (left to right) of a tree with the given leaves.
pub fn peaks(leaves: &[H32]) -> Vec<H32> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut n = leaves.len();
    while n > 0 {
        let k = if n.is_power_of_two() {
            n
        } else {
            largest_pow2_lt(n as u64) as usize
        };
        out.push(mth(&leaves[start..start + k]));
        start += k;
        n -= k;
    }
    out
}

/// Root from peaks (left to right, largest first): fold right-to-left.
pub fn root_from_peaks(peaks: &[H32]) -> H32 {
    if peaks.is_empty() {
        return ckpt_empty();
    }
    let mut acc = peaks[peaks.len() - 1];
    for p in peaks[..peaks.len() - 1].iter().rev() {
        acc = ckpt_node(p, &acc);
    }
    acc
}

/// Append one leaf to a tree of `size` leaves described by its peaks; returns new peaks.
pub fn append_peaks(peaks: &[H32], size: u64, leaf: &H32) -> Option<Vec<H32>> {
    if peaks.len() != size.count_ones() as usize {
        return None;
    }
    let mut out = peaks.to_vec();
    let mut carry = *leaf;
    let mut s = size;
    while s & 1 == 1 {
        let left = out.pop()?;
        carry = ckpt_node(&left, &carry);
        s >>= 1;
    }
    out.push(carry);
    Some(out)
}

/// RFC 9162 §2.1.3.2 inclusion proof verification (leaf already hashed).
pub fn rfc9162_inclusion(leaf: &H32, leaf_index: u64, tree_size: u64, path: &[H32]) -> Option<H32> {
    if leaf_index >= tree_size {
        return None;
    }
    let mut fnn = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf;
    for p in path {
        if sn == 0 {
            return None;
        }
        if fnn & 1 == 1 || fnn == sn {
            r = ckpt_node(p, &r);
            if fnn & 1 == 0 {
                while fnn & 1 == 0 && fnn != 0 {
                    fnn >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = ckpt_node(&r, p);
        }
        fnn >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return None;
    }
    Some(r)
}

/// RFC 9162 §2.1.3.1 inclusion path generation.
pub fn rfc9162_path(leaves: &[H32], m: usize) -> Vec<H32> {
    let n = leaves.len();
    if n <= 1 {
        return vec![];
    }
    let k = largest_pow2_lt(n as u64) as usize;
    if m < k {
        let mut p = rfc9162_path(&leaves[..k], m);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = rfc9162_path(&leaves[k..], m - k);
        p.push(mth(&leaves[..k]));
        p
    }
}

// ---------------------------------------------------------------------------------------------
// Fixed-Depth-256 SMT
// ---------------------------------------------------------------------------------------------

pub struct SmtDefaults(pub Vec<H32>);

pub fn smt_defaults() -> &'static SmtDefaults {
    use std::sync::OnceLock;
    static D: OnceLock<SmtDefaults> = OnceLock::new();
    D.get_or_init(|| {
        let mut v = Vec::with_capacity(257);
        v.push(tagged("seallink-smt-empty/1", b""));
        for h in 1..=256 {
            let p = v[h - 1];
            v.push(tagged_parts("seallink-smt-node/1", &[&p, &p]));
        }
        SmtDefaults(v)
    })
}

pub fn smt_leaf(k: &H32, v: &H32) -> H32 {
    tagged_parts("seallink-smt-leaf/1", &[k, v])
}

pub fn smt_node(l: &H32, r: &H32) -> H32 {
    tagged_parts("seallink-smt-node/1", &[l, r])
}

pub fn smt_key(denial_key: &str) -> H32 {
    sha256(denial_key.as_bytes())
}

fn bit_msb(k: &H32, d: usize) -> bool {
    (k[d / 8] >> (7 - (d % 8))) & 1 == 1
}

/// Compute the SMT root implied by a proof. `value = None` => absent (empty leaf `D[0]`).
/// `bitmap` is MSB-first: bit `d` set <=> the sibling at depth `d + 1` (height `256 - d`) is
/// non-default and is taken from `siblings` (bottom-up order). Enforces canonical
/// `sib != D[h - 1]` and `len(siblings) == popcount(bitmap)`.
pub fn smt_root_from_proof(k: &H32, value: Option<&H32>, bitmap: &H32, siblings: &[H32]) -> Option<H32> {
    let d = &smt_defaults().0;
    let pop: u32 = bitmap.iter().map(|b| b.count_ones()).sum();
    if pop as usize != siblings.len() {
        return None;
    }
    let mut cur = match value {
        Some(v) => smt_leaf(k, v),
        None => d[0],
    };
    let mut si = 0usize;
    for h in 1..=256usize {
        let depth = 256 - h; // key bit consumed at this level
        let sib = if bit_msb(bitmap, depth) {
            let s = siblings[si];
            si += 1;
            if s == d[h - 1] {
                return None;
            }
            s
        } else {
            d[h - 1]
        };
        cur = if bit_msb(k, depth) {
            smt_node(&sib, &cur)
        } else {
            smt_node(&cur, &sib)
        };
    }
    Some(cur)
}

/// Build an SMT root from (key_hash, value) pairs (test/vector construction helper).
pub fn smt_root(pairs: &[(H32, H32)]) -> H32 {
    let mut p = pairs.to_vec();
    p.sort();
    smt_sub(&p, 0)
}

fn smt_sub(pairs: &[(H32, H32)], depth: usize) -> H32 {
    let d = &smt_defaults().0;
    if pairs.is_empty() {
        return d[256 - depth];
    }
    if depth == 256 {
        return smt_leaf(&pairs[0].0, &pairs[0].1);
    }
    let mid = pairs.partition_point(|(k, _)| !bit_msb(k, depth));
    smt_node(&smt_sub(&pairs[..mid], depth + 1), &smt_sub(&pairs[mid..], depth + 1))
}

/// Build a canonical proof (bitmap, siblings bottom-up) for `k` against the pair set.
pub fn smt_prove(pairs: &[(H32, H32)], k: &H32) -> (H32, Vec<H32>) {
    let d = &smt_defaults().0;
    let mut p = pairs.to_vec();
    p.sort();
    let mut bitmap = [0u8; 32];
    let mut sibs_top_down: Vec<H32> = Vec::new();
    let mut cur: &[(H32, H32)] = &p;
    for depth in 0..256usize {
        let mid = cur.partition_point(|(kk, _)| !bit_msb(kk, depth));
        let (l, r) = cur.split_at(mid);
        let (mine, other) = if bit_msb(k, depth) { (r, l) } else { (l, r) };
        let sib = smt_sub(other, depth + 1);
        if sib != d[256 - depth - 1] {
            bitmap[depth / 8] |= 1 << (7 - (depth % 8));
            sibs_top_down.push(sib);
        }
        cur = mine;
    }
    sibs_top_down.reverse();
    (bitmap, sibs_top_down)
}

// ---------------------------------------------------------------------------------------------
// fs-verity (Linux FS_IOC_MEASURE_VERITY, SHA-256, 4096-byte blocks, no salt)
// ---------------------------------------------------------------------------------------------

pub fn fsverity_sha256(data: &[u8]) -> H32 {
    const BS: usize = 4096;
    let root: H32 = if data.is_empty() {
        [0u8; 32]
    } else {
        let mut level: Vec<u8> = Vec::with_capacity((data.len() / BS + 1) * 32);
        for chunk in data.chunks(BS) {
            if chunk.len() == BS {
                level.extend_from_slice(&sha256(chunk));
            } else {
                let mut blk = vec![0u8; BS];
                blk[..chunk.len()].copy_from_slice(chunk);
                level.extend_from_slice(&sha256(&blk));
            }
        }
        while level.len() > 32 {
            let mut next = Vec::with_capacity((level.len() / BS + 1) * 32);
            for chunk in level.chunks(BS) {
                let mut blk = vec![0u8; BS];
                blk[..chunk.len()].copy_from_slice(chunk);
                next.extend_from_slice(&sha256(&blk));
            }
            level = next;
        }
        let mut r = [0u8; 32];
        r.copy_from_slice(&level);
        r
    };
    let mut desc = [0u8; 256];
    desc[0] = 1; // version
    desc[1] = 1; // hash_algorithm = SHA-256
    desc[2] = 12; // log_blocksize
    desc[3] = 0; // salt_size
    desc[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    desc[16..48].copy_from_slice(&root);
    sha256(&desc)
}
