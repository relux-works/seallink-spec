//! Namecoin chainwork, header linkage, MTP and AuxPoW (PROFILE-artifact §3).
use super::tier2::{array, bytes, require, uint, Proof, INVALID};
use bitcoin::{consensus::deserialize, hashes::Hash, Transaction};
use num_bigint::BigUint;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(super) fn hash(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(raw)).into()
}
pub(super) fn display(mut h: [u8; 32]) -> String {
    h.reverse();
    hex::encode(h)
}
fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("four header bytes"))
}
fn target(bits: u32) -> Proof<BigUint> {
    let exp = (bits >> 24) as usize;
    let mant = bits & 0x007fffff;
    require(
        mant != 0
            && bits & 0x00800000 == 0
            && exp <= 34
            && (exp <= 33 || mant <= 0xff)
            && (exp <= 32 || mant <= 0xffff),
    )?;
    let val = BigUint::from(mant);
    let n = if exp <= 3 {
        val >> (8 * (3 - exp))
    } else {
        val << (8 * (exp - 3))
    };
    require(n.bits() > 0 && n.bits() <= 256)?;
    Ok(n)
}
fn compact(t: &BigUint) -> u32 {
    let bytes = t.to_bytes_be();
    let mut word = 0u32;
    for i in 0..3 {
        word = word << 8 | u32::from(bytes.get(i).copied().unwrap_or_default());
    }
    let mut exp = bytes.len() as u32;
    if word & 0x800000 != 0 {
        word >>= 8;
        exp += 1
    }
    word | (exp << 24)
}
pub(super) fn fold(
    mut current: [u8; 32],
    mut index: u64,
    branch: &Value,
    guard: bool,
) -> Proof<[u8; 32]> {
    let branch = array(branch)?;
    // Only AuxPoW parent-coinbase branches may exceed the block-tree depth of 32.
    require(branch.len() <= 1024 && (branch.len() >= 64 || index < (1u64 << branch.len())))?;
    for sibling in branch {
        let mut sib = bytes(sibling)?;
        require(sib.len() == 32)?;
        sib.reverse();
        let mut pair = [0; 64];
        if index & 1 == 0 {
            pair[..32].copy_from_slice(&current);
            pair[32..].copy_from_slice(&sib);
        } else {
            require(!guard || sib != current)?;
            pair[..32].copy_from_slice(&sib);
            pair[32..].copy_from_slice(&current);
        }
        current = hash(&pair);
        index >>= 1;
    }
    Ok(current)
}
/// Verify the standalone primitive's actual header/coinbase/branch evidence.
pub(crate) fn verify_aux_fixture(f: &Value) -> Result<(), &'static str> {
    let raw = bytes(&f["header_hex"])?;
    require(raw.len() == 80)?;
    auxpow(&f["auxpow"], hash(&raw), &target(word(&raw[72..76]))?)
}
fn auxpow(aux: &Value, child: [u8; 32], difficulty: &BigUint) -> Proof<()> {
    let p = bytes(&aux["parent_header_hex"])?;
    require(p.len() == 80)?;
    let v = word(&p[..4]);
    require(v >> 16 != 1 && v & 0x100 == 0 && &BigUint::from_bytes_le(&hash(&p)) <= difficulty)?;
    let b = &aux["coinbase_branch"];
    let cb: Transaction = deserialize(&bytes(&aux["parent_coinbase_hex"])?).map_err(|_| INVALID)?;
    require(fold(cb.compute_txid().to_byte_array(), 0, b, true)? == p[36..68])?;
    let chain = &aux["chain_branch"];
    let depth = array(chain)?.len();
    require(depth <= 30)?;
    let size = 1u32 << depth;
    let nonce = u32::try_from(uint(&aux["chain_merkle_nonce"])?).map_err(|_| INVALID)?;
    require(uint(&aux["chain_merkle_size"])? == u64::from(size))?;
    let lcg = |n: u32| n.wrapping_mul(1103515245).wrapping_add(12345);
    let index = lcg(lcg(nonce).wrapping_add(1)) % size;
    let mut root = fold(child, u64::from(index), chain, false)?;
    root.reverse();
    let script = cb.input.first().ok_or(INVALID)?.script_sig.as_bytes();
    let pos = script.windows(32).position(|w| w == root).ok_or(INVALID)?;
    let mut magics = script
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == [0xfa, 0xbe, 0x6d, 0x6d])
        .map(|(pos, _)| pos);
    if let Some(m) = magics.next() {
        require(m + 4 == pos && magics.next().is_none())?;
    } else {
        require(pos <= 20)?;
    }
    require(
        script.len() >= pos + 40
            && word(&script[pos + 32..pos + 36]) == size
            && word(&script[pos + 36..pos + 40]) == nonce,
    )
}

pub(super) struct Headers {
    pub map: BTreeMap<u64, Vec<u8>>,
    pub tip: u64,
    pub tip_time: u64,
    pub checkpoint: Value,
}
pub(super) fn verify(page: &Value, i: &Value) -> Proof<Headers> {
    let regtest = page["network"] == "regtest";
    let limit = if regtest {
        (BigUint::from(1u8) << 255) - 1u8
    } else {
        (BigUint::from(1u8) << 224) - 1u8
    };
    let list = array(&page["headers"])?;
    require(!list.is_empty())?;
    let tc = &i["trusted_checkpoint"];
    let current = i["current_time"].as_u64();
    require(regtest || (!tc.is_null() && current.is_some()))?;
    if !tc.is_null() {
        crate::wire::schema(
            "schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint",
            tc,
        )
        .map_err(|_| INVALID)?;
    }
    let mut map = BTreeMap::new();
    let mut recent = Vec::<u64>::new();
    let mut epoch = 0;
    let mut cumulative = BigUint::from(0u8);
    let mut prev_hash = [0; 32];
    let mut prev_h = 0;
    let mut prev_time = 0;
    let mut prev_bits = 0;
    for (idx, header) in list.iter().enumerate() {
        let raw = bytes(&header["header_hex"])?;
        require(raw.len() == 80)?;
        let h = uint(&header["height"])?;
        let v = word(&raw[..4]);
        let time = u64::from(word(&raw[68..72]));
        let bits = word(&raw[72..76]);
        let hsh = hash(&raw);
        let t = target(bits)?;
        require(t <= limit)?;
        if h == 0 {
            require(v == 1 && display(hsh) == page["genesis"])?;
        }
        if h >= if regtest { 1 } else { 19200 } {
            require(v >> 16 == 1)?;
        }
        let base = v & 0xff;
        if regtest && h >= 1 || !regtest && h >= 335000 {
            require(base >= 4)?;
        } else if !regtest && h >= 250000 {
            require(base >= 3)?;
        }
        if let Some(now) = current {
            require(time <= now.saturating_add(7200))?;
        }
        if idx == 0 {
            require(!tc.is_null() || h == 0)?;
            epoch = time;
            if !tc.is_null() {
                require(
                    tc["height"] == h
                        && tc["block_hash"] == display(hsh)
                        && tc["nbits_hex"] == format!("{bits:08x}"),
                )?;
                recent = array(&tc["recent_11_times"])?
                    .iter()
                    .map(uint)
                    .collect::<Proof<_>>()?;
                require(recent.len() as u64 == (h + 1).min(11) && recent.pop() == Some(time))?;
                epoch = uint(&tc["epoch_start_time"])?;
            }
        } else {
            require(h == prev_h + 1 && raw[4..36] == prev_hash)?;
            let mut times = recent.clone();
            times.sort_unstable();
            require(time > times[times.len() / 2])?;
            if h % 2016 == 0 && regtest {
                require(time.saturating_add(600) >= prev_time)?;
            }
            if regtest || h % 2016 != 0 {
                require(bits == prev_bits)?;
            } else {
                let span = prev_time.saturating_sub(epoch).clamp(302400, 4838400);
                let next = (target(prev_bits)? * span / 1209600u32).min(limit.clone());
                require(compact(&next) == bits)?;
                epoch = if h >= 18144 { prev_time } else { time };
            }
        }
        if v & 0x100 != 0 {
            require(h >= if regtest { 0 } else { 19200 } && v >> 16 == 1)?;
            auxpow(&header["auxpow"], hsh, &t)?;
        } else {
            require(BigUint::from_bytes_le(&hsh) <= t)?;
        }
        if idx > 0 {
            cumulative += (BigUint::from(1u8) << 256) / (t + 1u8);
        }
        recent.push(time);
        if recent.len() > 11 {
            recent.remove(0);
        }
        prev_hash = hsh;
        prev_h = h;
        prev_time = time;
        prev_bits = bits;
        map.insert(h, raw);
    }
    if regtest && tc.is_null() && page["has_more"] == true {
        require(list.len() as u64 >= (prev_h + 1).min(11))?;
    }
    require(cumulative >= BigUint::from(i["minimum_chainwork"].as_u64().unwrap_or(0)))?;
    let cp = json!({"height":prev_h,"block_hash":display(prev_hash),"nbits_hex":format!("{prev_bits:08x}"),"epoch_start_time":epoch,"recent_11_times":recent});
    if let Some(declared) = page.get("next_header_checkpoint") {
        require(recent.len() as u64 == (prev_h + 1).min(11) && declared == &cp)?;
    }
    Ok(Headers {
        map,
        tip: prev_h,
        tip_time: prev_time,
        checkpoint: cp,
    })
}
