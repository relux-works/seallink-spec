use super::{
    arr, bytes, check, display_hash, dsha, fold, integer, schema, tx::Tx, Result, INVALID,
};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub struct Headers {
    pub by_height: BTreeMap<u64, Vec<u8>>,
    pub checkpoint: Value,
}

fn field32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn target(bits: u32, regtest: bool) -> Result<BigUint> {
    let mantissa = bits & 0x7f_ffff;
    let exp = (bits >> 24) as usize;
    check(bits & 0x80_0000 == 0 && exp <= 34)?;
    let value = BigUint::from(mantissa);
    let value = if exp <= 3 {
        value >> (8 * (3 - exp))
    } else {
        value << (8 * (exp - 3))
    };
    let limit = (BigUint::one() << if regtest { 255u32 } else { 224u32 }) - 1u32;
    check(!value.is_zero() && value <= limit)?;
    Ok(value)
}

fn auxpow(aux: &Value, block: &[u8], target: &BigUint) -> Result<()> {
    let parent = bytes(&aux["parent_header_hex"])?;
    check(
        parent.len() == 80 && field32(&parent, 0) & 0x100 == 0 && field32(&parent, 0) >> 16 != 1,
    )?;
    check(BigUint::from_bytes_le(&dsha(&parent)) <= *target)?;
    let cb = bytes(&aux["parent_coinbase_hex"])?;
    let tx = Tx::parse(&cb)?;
    check(fold(dsha(&tx.stripped), 0, &aux["coinbase_branch"])?[..] == parent[36..68])?;
    let depth = arr(&aux["chain_branch"])?.len();
    check(depth <= 30)?;
    let size = 1u32 << depth;
    let nonce = u32::try_from(integer(&aux["chain_merkle_nonce"])?).map_err(|_| INVALID)?;
    check(integer(&aux["chain_merkle_size"])? == u64::from(size))?;
    let round = |r: u32| r.wrapping_mul(1103515245).wrapping_add(12345);
    let index = round(round(nonce).wrapping_add(1)) % size;
    let mut root = fold(dsha(block), u64::from(index), &aux["chain_branch"])?;
    root.reverse();
    let script = tx.vin.first().ok_or(INVALID)?.script;
    let pc = script.windows(32).position(|w| w == root).ok_or(INVALID)?;
    let mut magic = script
        .windows(4)
        .enumerate()
        .filter(|(_, v)| *v == [0xfa, 0xbe, 0x6d, 0x6d]);
    if let Some((pos, _)) = magic.next() {
        check(pos + 4 == pc && magic.next().is_none())?;
    } else {
        check(pc <= 20)?;
    }
    check(
        pc + 40 <= script.len()
            && field32(script, pc + 32) == size
            && field32(script, pc + 36) == nonce,
    )
}

pub fn validate(i: &Value, regtest: bool) -> Result<Headers> {
    let page = &i["page"];
    let trusted = i.get("trusted_checkpoint");
    let now = i.get("current_time").map(integer).transpose()?;
    check(regtest || (trusted.is_some() && now.is_some()))?;
    if let Some(tc) = trusted {
        check(schema("TrustedHeaderCheckpoint", tc)?)?;
    }
    let mut recent = Vec::new();
    let mut by_height = BTreeMap::new();
    let mut work = BigUint::zero();
    let mut previous = None;
    let mut previous_bits = 0;
    let mut previous_time = 0u64;
    let mut previous_hash = [0u8; 32];
    let mut epoch = 0;
    for item in arr(&page["headers"])? {
        let h = integer(&item["height"])?;
        let b = bytes(&item["header_hex"])?;
        check(b.len() == 80)?;
        let hash = dsha(&b);
        let v = field32(&b, 0);
        let time = u64::from(field32(&b, 68));
        let bits = field32(&b, 72);
        let target = target(bits, regtest)?;
        if h == 0 {
            check(v == 1 && page["genesis"] == display_hash(hash))?;
        }
        if h >= if regtest { 1 } else { 19200 } {
            check(v >> 16 == 1)?;
        }
        if (regtest && h >= 1) || (!regtest && h >= 335000) {
            check(v & 255 >= 4)?;
        }
        if !regtest && h >= 250000 {
            check(v & 255 >= 3)?;
        }
        if v & 0x100 != 0 {
            check(v >> 16 == 1 && (regtest || h >= 19200))?;
            auxpow(&item["auxpow"], &b, &target)?;
        } else {
            check(BigUint::from_bytes_le(&hash) <= target)?;
        }
        if let Some(now) = now {
            check(time <= now.saturating_add(7200))?;
        }
        if let Some(ph) = previous {
            check(h == ph + 1 && b[4..36] == previous_hash)?;
            let mut sorted = recent.clone();
            sorted.sort_unstable();
            check(!sorted.is_empty() && time > sorted[sorted.len() / 2])?;
            if !regtest && h % 2016 == 0 {
                check(
                    crate::ledger::retarget(previous_bits, previous_time.saturating_sub(epoch))
                        .map_err(|_| INVALID)?
                        == bits,
                )?;
                epoch = if h + 2016 >= 20160 {
                    previous_time
                } else {
                    time
                };
            } else {
                check(bits == previous_bits)?;
            }
        } else if let Some(tc) = trusted {
            check(
                tc["height"] == h
                    && tc["block_hash"] == display_hash(hash)
                    && tc["nbits_hex"] == format!("{bits:08x}"),
            )?;
            let history = arr(&tc["recent_11_times"])?;
            check(history.len() as u64 == (h + 1).min(11) && history.last() == Some(&json!(time)))?;
            recent = history[..history.len() - 1]
                .iter()
                .map(integer)
                .collect::<Result<_>>()?;
            epoch = integer(&tc["epoch_start_time"])?;
        } else {
            epoch = time;
        }
        recent.push(time);
        if recent.len() > 11 {
            recent.remove(0);
        }
        work += (BigUint::one() << 256u32) / (target + 1u32);
        by_height.insert(h, b);
        previous = Some(h);
        previous_hash = hash;
        previous_bits = bits;
        previous_time = time;
    }
    let last = previous.ok_or(INVALID)?;
    if let Some(w) = i.get("minimum_chainwork") {
        check(work >= BigUint::from(integer(w)?))?;
    }
    let checkpoint = json!({"height":last,"block_hash":display_hash(previous_hash),"nbits_hex":format!("{previous_bits:08x}"),"recent_11_times":recent,"epoch_start_time":epoch});
    if let Some(next) = page.get("next_header_checkpoint") {
        check(next == &checkpoint)?;
    }
    Ok(Headers {
        by_height,
        checkpoint,
    })
}
