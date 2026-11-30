use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

use crate::crypto::{decode_hex32, sha256, tagged_hash};
use crate::jcs::jcs_encode;

// ============================================================================
// 1. Merkle Batch 0x02 (SPEC-02 §5.3)
// ============================================================================

pub fn merkle_leaf(digest32: &[u8; 32]) -> [u8; 32] {
    tagged_hash("seallink-merkle-leaf/1", digest32)
}

pub fn merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 64];
    msg[0..32].copy_from_slice(left);
    msg[32..64].copy_from_slice(right);
    tagged_hash("seallink-merkle-node/1", &msg)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleStep {
    pub side: String, // "L" or "R"
    pub hash: String, // 64 lowercase hex
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub root: String,
    pub leaf_digest: String,
    pub steps: Vec<MerkleStep>,
}

/// Build 0x02 batch Merkle tree (deduplicated, sorted ascending unsigned byte order, odd promotion).
/// Returns `(root_hex, sorted_digest_hexes, proofs_aligned_with_sorted)`.
pub fn merkle_batch_build(
    input_digests_hex: &[String],
) -> Result<(String, Vec<String>, Vec<MerkleProof>), &'static str> {
    if input_digests_hex.is_empty() || input_digests_hex.len() > 65536 {
        return Err("CHAIN_FRAME_INVALID");
    }
    let mut raw: Vec<[u8; 32]> = Vec::with_capacity(input_digests_hex.len());
    for h in input_digests_hex {
        raw.push(decode_hex32(h).ok_or("CHAIN_FRAME_INVALID")?);
    }
    raw.sort();
    raw.dedup();

    let n = raw.len();
    let mut levels: Vec<Vec<[u8; 32]>> = Vec::new();
    let leaves: Vec<[u8; 32]> = raw.iter().map(merkle_leaf).collect();
    levels.push(leaves);

    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity((prev.len() + 1) / 2);
        let mut idx = 0;
        while idx < prev.len() {
            if idx + 1 < prev.len() {
                next.push(merkle_node(&prev[idx], &prev[idx + 1]));
            } else {
                // Odd-node promotion (no duplication)
                next.push(prev[idx]);
            }
            idx += 2;
        }
        levels.push(next);
    }

    let root = levels.last().unwrap()[0];
    let root_hex = hex::encode(root);
    let sorted_hex: Vec<String> = raw.iter().map(hex::encode).collect();

    let mut proofs = Vec::with_capacity(n);
    for leaf_idx in 0..n {
        let mut steps = Vec::new();
        let mut cur_idx = leaf_idx;
        for lvl in 0..levels.len() - 1 {
            let layer = &levels[lvl];
            if cur_idx % 2 == 0 {
                if cur_idx + 1 < layer.len() {
                    steps.push(MerkleStep {
                        side: "R".to_string(),
                        hash: hex::encode(layer[cur_idx + 1]),
                    });
                }
            } else {
                steps.push(MerkleStep {
                    side: "L".to_string(),
                    hash: hex::encode(layer[cur_idx - 1]),
                });
            }
            cur_idx /= 2;
        }
        proofs.push(MerkleProof {
            root: root_hex.clone(),
            leaf_digest: sorted_hex[leaf_idx].clone(),
            steps,
        });
    }

    Ok((root_hex, sorted_hex, proofs))
}

pub fn merkle_batch_verify(
    leaf_digest_hex: &str,
    root_hex: &str,
    steps: &[MerkleStep],
    max_steps: usize,
) -> bool {
    if steps.len() > max_steps {
        return false;
    }
    let Some(leaf_bytes) = decode_hex32(leaf_digest_hex) else {
        return false;
    };
    let Some(expected_root) = decode_hex32(root_hex) else {
        return false;
    };
    let mut cur = merkle_leaf(&leaf_bytes);
    for st in steps {
        let Some(sib) = decode_hex32(&st.hash) else {
            return false;
        };
        cur = match st.side.as_str() {
            "L" => merkle_node(&sib, &cur),
            "R" => merkle_node(&cur, &sib),
            _ => return false,
        };
    }
    cur == expected_root
}

pub fn parse_merkle_steps(val: &Value) -> Option<Vec<MerkleStep>> {
    let arr = val.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let side = item.get("side")?.as_str()?.to_string();
        let hash = item.get("hash")?.as_str()?.to_string();
        out.push(MerkleStep { side, hash });
    }
    Some(out)
}

// ============================================================================
// 2. Sparse Masked Salted Merkle Set (SPEC-03 §3.1, D = 16, 20, 34)
// ============================================================================

/// Compute positional mask M(level, prefix) = H_tag("seallink-set-mask/1", mask_seed_32B || uint8(level) || uint64_be(prefix)).
pub fn set_positional_mask(mask_seed: &[u8; 32], level: u8, prefix: u64) -> [u8; 32] {
    let mut msg = [0u8; 41];
    msg[0..32].copy_from_slice(mask_seed);
    msg[32] = level;
    msg[33..41].copy_from_slice(&prefix.to_be_bytes());
    tagged_hash("seallink-set-mask/1", &msg)
}

/// Compute slot PRF: big_endian_uint64(H_tag("seallink-set-slot/1", mask_seed_32B || leaf_digest_32B || uint32_be(ctr))[0:8]) & ((1 << D) - 1)
pub fn set_slot_index(mask_seed: &[u8; 32], leaf_digest: &[u8; 32], depth: u8, ctr: u32) -> u64 {
    let mut msg = [0u8; 68];
    msg[0..32].copy_from_slice(mask_seed);
    msg[32..64].copy_from_slice(leaf_digest);
    msg[64..68].copy_from_slice(&ctr.to_be_bytes());
    let h = tagged_hash("seallink-set-slot/1", &msg);
    let raw = u64::from_be_bytes(h[0..8].try_into().unwrap());
    let mask = if depth >= 64 {
        u64::MAX
    } else {
        (1u64 << depth) - 1
    };
    raw & mask
}

/// Build a sparse masked salted Merkle tree of fixed depth `depth` (16, 20, or 34).
/// Returns `(root_hex, Vec<(slot_index, MerkleProof)>)` aligned with `entries`.
pub fn salted_set_merkle_build(
    entries: &[Value],
    mask_seed_hex: &str,
    depth: u8,
) -> Result<(String, Vec<(u64, MerkleProof)>), &'static str> {
    let mask_seed = decode_hex32(mask_seed_hex).ok_or("WIRE_MEMBER")?;
    if entries.is_empty() {
        let root = set_positional_mask(&mask_seed, depth, 0);
        return Ok((hex::encode(root), Vec::new()));
    }

    // Place each entry at its secret PRF slot (collision counter ctr = 0, 1, ...)
    let mut occupied: HashMap<u64, [u8; 32]> = HashMap::new();
    let mut entry_slots: Vec<(u64, [u8; 32])> = Vec::with_capacity(entries.len());

    for entry in entries {
        let entry_type = entry
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or("WIRE_TYPE")?;
        let canonical = jcs_encode(entry)?;
        let leaf_digest = tagged_hash(entry_type, canonical.as_bytes());
        let mut ctr: u32 = 0;
        let slot = loop {
            let candidate = set_slot_index(&mask_seed, &leaf_digest, depth, ctr);
            if !occupied.contains_key(&candidate) {
                break candidate;
            }
            ctr = ctr.checked_add(1).ok_or("WIRE_INTEGER")?;
        };
        let leaf_hash = merkle_leaf(&leaf_digest);
        occupied.insert(slot, leaf_hash);
        entry_slots.push((slot, leaf_digest));
    }

    // Bottom-up sparse level computation O(N * D)
    let mut levels: Vec<HashMap<u64, [u8; 32]>> = Vec::with_capacity(depth as usize + 1);
    levels.push(occupied);

    for lvl in 0..depth {
        let cur_map = &levels[lvl as usize];
        let mut parent_prefixes: Vec<u64> = cur_map.keys().map(|k| k >> 1).collect();
        parent_prefixes.sort_unstable();
        parent_prefixes.dedup();

        let mut next_map: HashMap<u64, [u8; 32]> = HashMap::with_capacity(parent_prefixes.len());
        for p in parent_prefixes {
            let left_idx = p << 1;
            let right_idx = left_idx | 1;
            let left = cur_map
                .get(&left_idx)
                .copied()
                .unwrap_or_else(|| set_positional_mask(&mask_seed, lvl, left_idx));
            let right = cur_map
                .get(&right_idx)
                .copied()
                .unwrap_or_else(|| set_positional_mask(&mask_seed, lvl, right_idx));
            next_map.insert(p, merkle_node(&left, &right));
        }
        levels.push(next_map);
    }

    let root = levels[depth as usize]
        .get(&0)
        .copied()
        .unwrap_or_else(|| set_positional_mask(&mask_seed, depth, 0));
    let root_hex = hex::encode(root);

    let mut out = Vec::with_capacity(entries.len());
    for (slot, leaf_digest) in entry_slots {
        let mut steps = Vec::with_capacity(depth as usize);
        let mut idx = slot;
        for lvl in 0..depth {
            let sib_idx = idx ^ 1;
            let sib_hash = levels[lvl as usize]
                .get(&sib_idx)
                .copied()
                .unwrap_or_else(|| set_positional_mask(&mask_seed, lvl, sib_idx));
            let side = if idx & 1 == 0 { "R" } else { "L" };
            steps.push(MerkleStep {
                side: side.to_string(),
                hash: hex::encode(sib_hash),
            });
            idx >>= 1;
        }
        out.push((
            slot,
            MerkleProof {
                root: root_hex.clone(),
                leaf_digest: hex::encode(leaf_digest),
                steps,
            },
        ));
    }

    Ok((root_hex, out))
}

/// Verify a fixed-depth salted set Merkle proof against an entry and expected root.
pub fn salted_set_merkle_verify(
    entry: &Value,
    expected_root_hex: &str,
    proof_val: &Value,
    expected_depth: usize,
) -> bool {
    let Some(entry_type) = entry.get("type").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(canonical) = jcs_encode(entry) else {
        return false;
    };
    let expected_leaf = hex::encode(tagged_hash(entry_type, canonical.as_bytes()));
    let Some(proof_leaf) = proof_val.get("leaf_digest").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(proof_root) = proof_val.get("root").and_then(|v| v.as_str()) else {
        return false;
    };
    if proof_leaf != expected_leaf || proof_root != expected_root_hex {
        return false;
    }
    let Some(steps) = proof_val.get("steps").and_then(parse_merkle_steps) else {
        return false;
    };
    if steps.len() != expected_depth {
        return false;
    }
    merkle_batch_verify(proof_leaf, proof_root, &steps, expected_depth)
}

// ============================================================================
// 3. Linux kernel FS_IOC_MEASURE_VERITY `fsverity-sha256` (SPEC-05 §7)
// ============================================================================

pub fn fsverity_sha256_digest(data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 4096;
    let root_hash: [u8; 32] = if data.is_empty() {
        [0u8; 32]
    } else {
        // Compute level 0: SHA-256 of each 4096-byte zero-padded block
        let mut level: Vec<[u8; 32]> = Vec::new();
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + BLOCK_SIZE).min(data.len());
            let mut block = [0u8; BLOCK_SIZE];
            block[..end - offset].copy_from_slice(&data[offset..end]);
            level.push(sha256(&block));
            offset += BLOCK_SIZE;
        }
        // Build upper levels: 128 hashes (4096 bytes) per parent block, zero-padded to 4096 bytes
        while level.len() > 1 {
            let mut next_level = Vec::new();
            let mut idx = 0;
            while idx < level.len() {
                let mut block = [0u8; BLOCK_SIZE];
                let count = 128.min(level.len() - idx);
                for j in 0..count {
                    block[j * 32..(j + 1) * 32].copy_from_slice(&level[idx + j]);
                }
                next_level.push(sha256(&block));
                idx += count;
            }
            level = next_level;
        }
        level[0]
    };

    // 256-byte little-endian fsverity_descriptor
    let mut desc = [0u8; 256];
    desc[0] = 1; // version = 1
    desc[1] = 1; // hash_algorithm = 1 (SHA-256)
    desc[2] = 12; // log_blocksize = 12 (4096)
    desc[3] = 0; // salt_size = 0
    // desc[4..8] = __reserved_0x04 = 0
    desc[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    desc[16..48].copy_from_slice(&root_hash);
    // desc[48..256] = 0
    sha256(&desc)
}

// ============================================================================
// 4. RFC 9162 Checkpoints Tree (SPEC-05 §6)
// ============================================================================

pub fn rfc9162_empty_root() -> [u8; 32] {
    tagged_hash("seallink-log-ckpt-empty/1", b"")
}

/// C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(seq) || object_id_32B)
/// Note: `seq = leaf_index + 1` (1-based).
pub fn rfc9162_leaf(seq: u64, cp_id32: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 40];
    msg[0..8].copy_from_slice(&seq.to_be_bytes());
    msg[8..40].copy_from_slice(cp_id32);
    tagged_hash("seallink-log-ckpt-leaf/1", &msg)
}

pub fn rfc9162_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 64];
    msg[0..32].copy_from_slice(left);
    msg[32..64].copy_from_slice(right);
    tagged_hash("seallink-log-ckpt-node/1", &msg)
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

/// RFC 9162 §2.1.1 MTH over pre-hashed leaves `C_0..C_{n-1}`.
pub fn rfc9162_mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => rfc9162_empty_root(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = rfc9162_mth(&leaves[..k]);
            let right = rfc9162_mth(&leaves[k..]);
            rfc9162_node(&left, &right)
        }
    }
}

/// Compute the left-to-right RFC 9162 peaks (maximal perfect power-of-2 subtrees) of `leaves`.
/// Length equals `popcount(leaves.len())`.
pub fn rfc9162_peaks(leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    let mut pos = 0;
    let n = leaves.len();
    while pos < n {
        let rem = n - pos;
        let sz = 1usize << (usize::BITS - 1 - rem.leading_zeros());
        out.push(rfc9162_mth(&leaves[pos..pos + sz]));
        pos += sz;
    }
    out
}

/// Fold left-to-right peaks into MTH (right-to-left combination).
pub fn rfc9162_fold_peaks(peaks: &[[u8; 32]]) -> [u8; 32] {
    if peaks.is_empty() {
        return rfc9162_empty_root();
    }
    let mut acc = *peaks.last().unwrap();
    for p in peaks[..peaks.len() - 1].iter().rev() {
        acc = rfc9162_node(p, &acc);
    }
    acc
}

/// Append a single new leaf `new_leaf` to a tree of `prev_size` leaves represented by its `peaks`
/// (left-to-right, `peaks.len() == prev_size.count_ones()`), returning the new MTH.
pub fn rfc9162_append_leaf(
    peaks: &[[u8; 32]],
    prev_size: u64,
    new_leaf: [u8; 32],
) -> Option<[u8; 32]> {
    if peaks.len() != prev_size.count_ones() as usize {
        return None;
    }
    let mut stack: Vec<[u8; 32]> = peaks.to_vec();
    let mut cur = new_leaf;
    let mut bits = prev_size;
    while (bits & 1) == 1 {
        let left = stack.pop()?;
        cur = rfc9162_node(&left, &cur);
        bits >>= 1;
    }
    stack.push(cur);
    Some(rfc9162_fold_peaks(&stack))
}

/// Verify RFC 9162 §2.1.3.2 inclusion proof of `leaf_hash` at `leaf_index` in tree of `tree_size`.
pub fn rfc9162_verify_inclusion(
    leaf_hash: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    hashes: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if tree_size == 0 || leaf_index >= tree_size {
        return false;
    }
    let mut fn_idx = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf_hash;

    for p in hashes {
        if sn == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = rfc9162_node(p, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = rfc9162_node(&r, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *expected_root
}

// ============================================================================
// 5. Fixed-Depth-256 Logical Binary SMT (SPEC-05 §6)
// ============================================================================

/// Precompute D[0..=256] where:
/// D[0] = H_tag("seallink-smt-empty/1", b"")
/// D[h] = H_tag("seallink-smt-node/1", D[h-1] || D[h-1])
pub fn smt256_defaults() -> Vec<[u8; 32]> {
    let mut d = Vec::with_capacity(257);
    d.push(tagged_hash("seallink-smt-empty/1", b""));
    for h in 1..=256 {
        let prev = d[h - 1];
        d.push(smt256_node(&prev, &prev));
    }
    d
}

pub fn smt256_leaf(key_hash32: &[u8; 32], val32: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 64];
    msg[0..32].copy_from_slice(key_hash32);
    msg[32..64].copy_from_slice(val32);
    tagged_hash("seallink-smt-leaf/1", &msg)
}

pub fn smt256_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 64];
    msg[0..32].copy_from_slice(left);
    msg[32..64].copy_from_slice(right);
    tagged_hash("seallink-smt-node/1", &msg)
}

fn bit_msb(key: &[u8; 32], depth: usize) -> u8 {
    (key[depth / 8] >> (7 - (depth % 8))) & 1
}

/// Build an SMT256 from `key_str -> value_hex32` map and compute root + proofs.
pub struct Smt256 {
    defaults: Vec<[u8; 32]>,
    entries: BTreeMap<[u8; 32], [u8; 32]>, // key_hash -> value_32B
}

impl Smt256 {
    pub fn new(kv: &BTreeMap<String, String>) -> Result<Self, &'static str> {
        let mut entries = BTreeMap::new();
        for (k, v_hex) in kv {
            let kh = sha256(k.as_bytes());
            let vh = decode_hex32(v_hex).ok_or("TICKET_PROOF_INVALID")?;
            entries.insert(kh, vh);
        }
        Ok(Self {
            defaults: smt256_defaults(),
            entries,
        })
    }

    pub fn root(&self) -> [u8; 32] {
        let items: Vec<([u8; 32], [u8; 32])> = self.entries.iter().map(|(&k, &v)| (k, v)).collect();
        self.subtree_hash(&items, 0)
    }

    fn subtree_hash(&self, items: &[([u8; 32], [u8; 32])], depth: usize) -> [u8; 32] {
        if items.is_empty() {
            return self.defaults[256 - depth];
        }
        if depth == 256 {
            let (k, v) = items[0];
            return smt256_leaf(&k, &v);
        }
        let mut left_items = Vec::new();
        let mut right_items = Vec::new();
        for &it in items {
            if bit_msb(&it.0, depth) == 0 {
                left_items.push(it);
            } else {
                right_items.push(it);
            }
        }
        let lh = self.subtree_hash(&left_items, depth + 1);
        let rh = self.subtree_hash(&right_items, depth + 1);
        smt256_node(&lh, &rh)
    }

    pub fn prove(&self, key_str: &str) -> Value {
        let kh = sha256(key_str.as_bytes());
        let all_items: Vec<([u8; 32], [u8; 32])> =
            self.entries.iter().map(|(&k, &v)| (k, v)).collect();
        let root_hex = hex::encode(self.subtree_hash(&all_items, 0));

        // Walk top-down to collect siblings at each depth d = 0..255
        let mut cur_items = all_items;
        let mut sibs_top_down: Vec<[u8; 32]> = Vec::with_capacity(256);
        for d in 0..256 {
            let b = bit_msb(&kh, d);
            let mut same = Vec::new();
            let mut other = Vec::new();
            for &it in &cur_items {
                if bit_msb(&it.0, d) == b {
                    same.push(it);
                } else {
                    other.push(it);
                }
            }
            let sib_hash = self.subtree_hash(&other, d + 1);
            sibs_top_down.push(sib_hash);
            cur_items = same;
        }

        // Build MSB-first bitmap_hex (bit d = 1 iff sibling at depth d != D[255 - d])
        // and bottom-up siblings[] ordered d = 255 down to 0 (h = 1..256)
        let mut bitmap = [0u8; 32];
        let mut siblings_hex = Vec::new();
        for d in (0..256).rev() {
            let h = 256 - d; // 1..=256
            if sibs_top_down[d] != self.defaults[h - 1] {
                bitmap[d / 8] |= 1 << (7 - (d % 8));
                siblings_hex.push(hex::encode(sibs_top_down[d]));
            }
        }

        if let Some(val) = self.entries.get(&kh) {
            json!({
                "bitmap_hex": hex::encode(bitmap),
                "key_str": key_str,
                "root": root_hex,
                "siblings": siblings_hex,
                "state": "included",
                "value": hex::encode(val),
            })
        } else {
            json!({
                "bitmap_hex": hex::encode(bitmap),
                "key_str": key_str,
                "root": root_hex,
                "siblings": siblings_hex,
                "state": "absent",
            })
        }
    }
}

/// Verify an `SmtProof` JSON object strictly per SPEC-05 §6 item 3:
/// - MSB-first `bitmap_hex` (32B)
/// - bottom-up `siblings[]` ordered d=255..0 (`h = 1..256`), `len == popcount(bitmap_hex)`
/// - canonical `sib != D[h - 1]` for every `1`-bit
pub fn smt256_verify(proof: &Value, expected_root_hex: &str, expected_key_str: &str) -> bool {
    let Some(root_str) = proof.get("root").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(key_str) = proof.get("key_str").and_then(|v| v.as_str()) else {
        return false;
    };
    if root_str != expected_root_hex || key_str != expected_key_str {
        return false;
    }
    let Some(expected_root) = decode_hex32(root_str) else {
        return false;
    };
    let Some(bitmap) = proof
        .get("bitmap_hex")
        .and_then(|v| v.as_str())
        .and_then(decode_hex32)
    else {
        return false;
    };
    let Some(sib_arr) = proof.get("siblings").and_then(|v| v.as_array()) else {
        return false;
    };
    let popcount: usize = bitmap.iter().map(|b| b.count_ones() as usize).sum();
    if sib_arr.len() != popcount {
        return false;
    }
    let Some(state) = proof.get("state").and_then(|v| v.as_str()) else {
        return false;
    };

    let defaults = smt256_defaults();
    let kh = sha256(key_str.as_bytes());
    let mut cur = match state {
        "included" => {
            let Some(val_hex) = proof.get("value").and_then(|v| v.as_str()) else {
                return false;
            };
            let Some(val32) = decode_hex32(val_hex) else {
                return false;
            };
            smt256_leaf(&kh, &val32)
        }
        "absent" => {
            if proof.get("value").is_some() {
                return false;
            }
            defaults[0]
        }
        _ => return false,
    };

    let mut sib_idx = 0usize;
    for d in (0..256).rev() {
        let h = 256 - d; // 1..=256
        let bit_set = ((bitmap[d / 8] >> (7 - (d % 8))) & 1) == 1;
        let sib = if bit_set {
            let Some(s_hex) = sib_arr[sib_idx].as_str() else {
                return false;
            };
            sib_idx += 1;
            let Some(s_bytes) = decode_hex32(s_hex) else {
                return false;
            };
            // Canonical rule: sib MUST NOT equal D[h - 1]
            if s_bytes == defaults[h - 1] {
                return false;
            }
            s_bytes
        } else {
            defaults[h - 1]
        };
        cur = if bit_msb(&kh, d) == 0 {
            smt256_node(&cur, &sib)
        } else {
            smt256_node(&sib, &cur)
        };
    }

    sib_idx == sib_arr.len() && cur == expected_root
}
