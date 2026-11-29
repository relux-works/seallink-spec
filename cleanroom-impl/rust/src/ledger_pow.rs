//! Compact-target arithmetic and AuxPoW proof envelope validation.
//! Header ancestry, MTP, genesis and minimum chainwork are page-level checks.
use super::*;
pub(crate) fn u32le(b: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(b.try_into()?))
}
pub(crate) fn compact_target(c: u32) -> Result<BigUint> {
    let n = (c >> 24) as usize;
    let m = c & 0x007fffff;
    ensure!(
        c & 0x00800000 == 0 && m != 0,
        "invalid compact sign or zero"
    );
    let t = BigUint::from(m);
    let t = if n <= 3 {
        t >> (8 * (3 - n))
    } else {
        t << (8 * (n - 3))
    };
    ensure!(t.bits() > 0 && t.bits() <= 256, "invalid target");
    Ok(t)
}
pub(crate) fn compact(t: &BigUint) -> u32 {
    let b = t.to_bytes_be();
    let mut exp = b.len() as u32;
    let mut m = 0;
    for i in 0..3 {
        m = (m << 8) | b.get(i).copied().unwrap_or(0) as u32;
    }
    if m & 0x00800000 != 0 {
        m >>= 8;
        exp += 1
    }
    (exp << 24) | m
}
pub(crate) fn pow_limit(reg: bool) -> BigUint {
    (BigUint::from(1u8) << if reg { 255usize } else { 224usize }) - 1u8
}
pub(super) fn retarget_case(x: &Value) -> Result<()> {
    let height = num(&x["height"])?;
    ensure!(height > 0 && height % 2016 == 0, "not epoch boundary");
    let back = if height > 2016 && height - 1 >= 19200 {
        2016
    } else {
        2015
    };
    require(json!(height - 1 - back), &x["ancestor_height"])?;
    let span = (i128::from(num(&x["prev_block_time"])?) - i128::from(num(&x["epoch_start_time"])?))
        .clamp(302400, 4838400) as u64;
    let t = compact_target(u32::from_str_radix(txt(&x["prev_bits_hex"])?, 16)?)?;
    let next = (t * span / 1209600u32).min(pow_limit(false));
    require(
        json!(format!("{:08x}", compact(&next))),
        &x["expected_next_bits_hex"],
    )
}
pub(crate) fn dsha(b: &[u8]) -> Hash {
    hash(&hash(b))
}
pub(crate) fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (x, y) = b.split_at_checked(n).context("truncated transaction")?;
    *b = y;
    Ok(x)
}
pub(crate) fn compact_size(b: &mut &[u8]) -> Result<usize> {
    let u = take(b, 1)?[0];
    let n = match u {
        0xfd => {
            let n = u16::from_le_bytes(take(b, 2)?.try_into()?) as u64;
            ensure!(n >= 253, "nonminimal CompactSize");
            n
        }
        0xfe => {
            let n = u32le(take(b, 4)?)? as u64;
            ensure!(n > 65535, "nonminimal CompactSize");
            n
        }
        0xff => {
            let n = u64::from_le_bytes(take(b, 8)?.try_into()?);
            ensure!(n > u32::MAX.into(), "nonminimal CompactSize");
            n
        }
        v => u64::from(v),
    };
    Ok(n.try_into()?)
}
fn coinbase(tx: &[u8]) -> Result<(Hash, Vec<u8>)> {
    let mut b = tx;
    let version = take(&mut b, 4)?;
    let witness = b.starts_with(&[0, 1]);
    if witness {
        take(&mut b, 2)?;
    }
    let start = b;
    let n = compact_size(&mut b)?;
    ensure!(n > 0, "empty parent coinbase vin");
    let mut script = vec![];
    for i in 0..n {
        take(&mut b, 36)?;
        let s = compact_size(&mut b)?;
        let sig = take(&mut b, s)?;
        if i == 0 {
            script = sig.to_vec()
        }
        take(&mut b, 4)?;
    }
    let outs = compact_size(&mut b)?;
    for _ in 0..outs {
        take(&mut b, 8)?;
        let sz = compact_size(&mut b)?;
        take(&mut b, sz)?;
    }
    let body = &start[..start.len() - b.len()];
    if witness {
        for _ in 0..n {
            let items = compact_size(&mut b)?;
            for _ in 0..items {
                let sz = compact_size(&mut b)?;
                take(&mut b, sz)?;
            }
        }
    }
    let lock = take(&mut b, 4)?;
    ensure!(b.is_empty(), "trailing coinbase data");
    Ok((dsha(&[version, body, lock].concat()), script))
}
fn fold(mut h: Hash, branch: &[Value], mut pos: u32) -> Result<Hash> {
    for sibling in branch {
        let mut s = h32(sibling)?;
        s.reverse();
        let (l, r) = if pos & 1 == 0 { (h, s) } else { (s, h) };
        h = dsha(&[l, r].concat());
        pos >>= 1;
    }
    ensure!(pos == 0, "merkle position");
    Ok(h)
}
pub fn verify_envelope(v: &Value) -> Result<()> {
    let hdr = bytes(&v["header_hex"])?;
    ensure!(hdr.len() == 80, "header length");
    let reg = match txt(&v["network"])? {
        "main" => false,
        "regtest" => true,
        _ => bail!("unsupported network"),
    };
    let h = num(&v["height"])?;
    ensure!(h > 0, "genesis requires external pin");
    let version = u32le(&hdr[..4])?;
    let target = compact_target(u32le(&hdr[72..76])?)?;
    ensure!(target <= pow_limit(reg), "target over limit");
    let chain = version >> 16;
    let start = if reg { 0 } else { 19200 };
    ensure!(h < start || chain == 1, "chain id");
    let base = version & 255;
    ensure!(
        (!reg && h < 250000) || base >= if reg || h >= 335000 { 4 } else { 3 },
        "base version"
    );
    let hash = dsha(&hdr);
    if version & 0x100 == 0 {
        ensure!(
            v.get("auxpow").is_none() && BigUint::from_bytes_le(&hash) <= target,
            "invalid non-auxiliary PoW"
        );
        return Ok(());
    }
    ensure!(h >= start && chain == 1, "unexpected AuxPoW");
    let a = &v["auxpow"];
    let parent = bytes(&a["parent_header_hex"])?;
    ensure!(parent.len() == 80, "invalid parent length");
    let parent_version = u32le(&parent[..4])?;
    ensure!(parent_version & 0x100 == 0, "recursive AuxPoW parent");
    ensure!(parent_version >> 16 != 1, "parent chain id");
    ensure!(
        BigUint::from_bytes_le(&dsha(&parent)) <= target,
        "invalid parent proof of work"
    );
    let (id, script) = coinbase(&bytes(&a["parent_coinbase_hex"])?)?;
    let branch = array(&a["coinbase_branch"])?;
    ensure!(
        branch.len() <= 32 && fold(id, branch, 0)? == parent[36..68],
        "coinbase not committed in parent"
    );
    let branch = array(&a["chain_branch"])?;
    ensure!(branch.len() <= 30, "chain branch too deep");
    let size = 1u32 << branch.len();
    ensure!(num(&a["chain_merkle_size"])? == size as u64, "merkle size");
    let nonce: u32 = num(&a["chain_merkle_nonce"])?.try_into()?;
    // Only slot zero is derivable without GetExpectedIndex's omitted PRNG.
    // Never claim success from a formula inferred from archived answers.
    ensure!(
        size == 1,
        "UNVERIFIED: SPEC-GAP Ledger 2: nonempty AuxPoW chain branch requires unspecified GetExpectedIndex"
    );
    let mut root = hash;
    root.reverse();
    let offset = script
        .windows(32)
        .position(|w| w == root)
        .context("missing merged mining root")?;
    let magic = [0xfa, 0xbe, 0x6d, 0x6d];
    let mut markers = script
        .windows(4)
        .enumerate()
        .filter_map(|(i, w)| (w == magic).then_some(i));
    if let Some(mark) = markers.next() {
        ensure!(
            markers.next().is_none() && mark + 4 == offset,
            "misplaced merged mining marker"
        )
    } else {
        ensure!(offset <= 20, "missing merged mining marker")
    };
    let aux = script
        .get(offset + 32..offset + 40)
        .context("missing tree size/nonce")?;
    ensure!(
        u32le(&aux[..4])? == size && u32le(&aux[4..])? == nonce,
        "coinbase size/nonce mismatch"
    );
    Ok(())
}
