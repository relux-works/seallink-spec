use super::*;
use num_bigint::BigUint;
use std::collections::BTreeMap;

pub(super) struct Headers {
    pub(super) rows: BTreeMap<u64, Vec<u8>>,
    pub(super) tip: u64,
}
fn le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}
fn target(bits: u32) -> R<BigUint> {
    let m = bits & 0x7fffff;
    let exp = bits >> 24;
    ensure(m != 0 && bits & 0x800000 == 0 && exp <= 34)?;
    let val = if exp > 3 {
        BigUint::from(m) << (8 * (exp - 3))
    } else {
        BigUint::from(m >> (8 * (3 - exp)))
    };
    ensure(val.bits() > 0 && val.bits() <= 256)?;
    Ok(val)
}
fn compact(target: &BigUint) -> u32 {
    let b = target.to_bytes_be();
    let mut top = 0;
    for i in 0..3 {
        top = (top << 8) | u32::from(b.get(i).copied().unwrap_or(0))
    }
    let mut exp = b.len() as u32;
    if top & 0x800000 != 0 {
        top >>= 8;
        exp += 1
    }
    top | (exp << 24)
}

pub(super) fn auxpow(a: &Value, hdr: &[u8], limit: &BigUint) -> R<()> {
    let parent = bytes(&a["parent_header_hex"])?;
    ensure(parent.len() == 80)?;
    let vers = le(&parent[..4]);
    ensure(
        vers & 0x100 == 0 && vers >> 16 != 1 && BigUint::from_bytes_le(&dhash(&parent)) <= *limit,
    )?;
    let cb = tx::Tx::from(&bytes(&a["parent_coinbase_hex"])?)?;
    let ss = &cb.vin.first().ok_or(BAD)?.script;
    ensure(fold(cb.id, 0, &a["coinbase_branch"])? == parent[36..68])?;
    let depth = arr(&a["chain_branch"])?.len();
    ensure(depth <= 30)?;
    let size = 1u32 << depth;
    let nonce = u32::try_from(num(&a["chain_merkle_nonce"])?).map_err(|_| BAD)?;
    ensure(num(&a["chain_merkle_size"])? == u64::from(size))?;
    let lcg = |x: u32| x.wrapping_mul(1103515245).wrapping_add(12345);
    let slot = lcg(lcg(nonce).wrapping_add(1)) % size;
    let mut root = fold(dhash(hdr), slot.into(), &a["chain_branch"])?;
    root.reverse();
    let pc = ss.windows(32).position(|w| w == root).ok_or(BAD)?;
    let mut occurrences = ss
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == [0xfa, 0xbe, 0x6d, 0x6d]);
    match occurrences.next() {
        Some((pos, _)) => ensure(pos + 4 == pc && occurrences.next().is_none())?,
        None => ensure(pc <= 20)?,
    }
    let tail = ss.get(pc + 32..pc + 40).ok_or(BAD)?;
    ensure(le(&tail[..4]) == size && le(&tail[4..]) == nonce)
}

pub(super) fn check(i: &Value, page: &Value, reg: bool) -> R<Headers> {
    let cp = i.get("trusted_checkpoint");
    let time = i.get("current_time").and_then(Value::as_u64);
    ensure(reg || (cp.is_some() && time.is_some()))?;
    if let Some(cp) = cp {
        ensure(crate::schema::valid_def(
            "profile-artifact.schema.json",
            "TrustedHeaderCheckpoint",
            cp,
        ))?;
    }
    let limit = (BigUint::from(1u8) << (if reg { 255usize } else { 224usize })) - 1u8;
    let mut total = BigUint::default();
    let mut rows = BTreeMap::new();
    let mut times = Vec::<u64>::new();
    let mut last = None;
    let mut last_hash = [0; 32];
    let mut last_bits = 0;
    let mut last_time = 0u64;
    let mut epoch = 0;
    for row in arr(&page["headers"])? {
        let h = num(&row["height"])?;
        let raw = bytes(&row["header_hex"])?;
        ensure(raw.len() == 80)?;
        let version = le(&raw[..4]);
        let hash = dhash(&raw);
        let bits = le(&raw[72..76]);
        let work = target(bits)?;
        let t = u64::from(le(&raw[68..72]));
        ensure(work <= limit && time.is_none_or(|now| t <= now.saturating_add(7200)))?;
        if h == 0 {
            ensure(version == 1 && display(hash) == page["genesis"])?
        } else {
            if reg || h >= 19200 {
                ensure(version >> 16 == 1)?
            }
            if reg || h >= 335000 {
                ensure(version & 255 >= 4)?
            } else if h >= 250000 {
                ensure(version & 255 >= 3)?
            }
        }
        if version & 0x100 != 0 {
            ensure((reg || h >= 19200) && version >> 16 == 1)?;
            auxpow(&row["auxpow"], &raw, &work)?;
        } else {
            ensure(BigUint::from_bytes_le(&hash) <= work)?;
        }
        if let Some(prev_h) = last {
            ensure(h == prev_h + 1 && raw[4..36] == last_hash)?;
            let mut win = times.clone();
            win.sort_unstable();
            ensure(t > win[win.len() / 2])?;
            if !reg && h % 2016 == 0 {
                let actual = last_time.saturating_sub(epoch).clamp(302400, 4838400);
                let new = (target(last_bits)? * actual) / 1_209_600u32;
                ensure(compact(&new.min(limit.clone())) == bits)?;
                epoch = if h + 2015 >= 19200 { last_time } else { t };
            } else {
                ensure(bits == last_bits)?
            }
        } else if let Some(cp) = cp {
            ensure(
                cp["height"] == h
                    && cp["block_hash"] == display(hash)
                    && cp["nbits_hex"] == format!("{bits:08x}"),
            )?;
            times = arr(&cp["recent_11_times"])?
                .iter()
                .map(num)
                .collect::<R<_>>()?;
            ensure(times.len() == (h + 1).min(11) as usize && times.pop() == Some(t))?;
            epoch = num(&cp["epoch_start_time"])?;
        } else {
            epoch = t;
        }
        total += (BigUint::from(1u8) << 256usize) / (&work + 1u8);
        times.push(t);
        if times.len() > 11 {
            times.remove(0);
        }
        last_hash = hash;
        last_bits = bits;
        last_time = t;
        last = Some(h);
        rows.insert(h, raw);
    }
    let tip = last.ok_or(BAD)?;
    if let Some(min) = i.get("minimum_chainwork") {
        ensure(total >= BigUint::from(num(min)?))?;
    }
    let checkpoint = json!({"height":tip,"block_hash":display(last_hash),"nbits_hex":format!("{last_bits:08x}"),"epoch_start_time":epoch,"recent_11_times":times});
    if let Some(expected) = page.get("next_header_checkpoint") {
        ensure(*expected == checkpoint)?;
    }
    if let Some(expected) = i.get("expect_next_header_checkpoint") {
        if *expected != checkpoint {
            return Err("HARNESS_POSTCONDITION");
        }
    }
    Ok(Headers { rows, tip })
}
