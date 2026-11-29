//! Namecoin consensus primitives for Tier-2 SPV (PROFILE-artifact-v1 §3): 80-byte headers,
//! compact targets, difficulty retarget, `CAuxPow::check`, transaction (de)serialization,
//! Merkle branches, BIP-143 sighash.

use crate::hash::{hex, sha256d, unhex, H32};
use num_bigint::BigUint;
use num_traits::{One, Zero};

#[derive(Clone, Debug)]
pub struct Header {
    pub raw: [u8; 80],
    pub version: u32,
    pub prev: H32,   // internal byte order
    pub merkle: H32, // internal byte order
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

impl Header {
    pub fn parse(b: &[u8]) -> Option<Header> {
        if b.len() != 80 {
            return None;
        }
        let mut raw = [0u8; 80];
        raw.copy_from_slice(b);
        let u32le = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let mut prev = [0u8; 32];
        prev.copy_from_slice(&b[4..36]);
        let mut merkle = [0u8; 32];
        merkle.copy_from_slice(&b[36..68]);
        Some(Header {
            raw,
            version: u32le(0),
            prev,
            merkle,
            time: u32le(68),
            bits: u32le(72),
            nonce: u32le(76),
        })
    }
    pub fn parse_hex(h: &str) -> Option<Header> {
        Header::parse(&unhex(h)?)
    }
    /// Block hash in internal byte order.
    pub fn hash(&self) -> H32 {
        sha256d(&self.raw)
    }
    /// Block hash as displayed (big-endian hex).
    pub fn hash_hex(&self) -> String {
        hex_rev(&self.hash())
    }
    pub fn is_auxpow(&self) -> bool {
        self.version & 0x100 != 0
    }
    pub fn chain_id(&self) -> u32 {
        self.version >> 16
    }
    pub fn base_version(&self) -> u32 {
        self.version & 0xff
    }
}

pub fn hex_rev(h: &[u8]) -> String {
    let mut v = h.to_vec();
    v.reverse();
    hex(&v)
}

/// Display-order hex -> internal byte order.
pub fn unhex_rev32(s: &str) -> Option<H32> {
    let mut v = unhex(s)?;
    if v.len() != 32 {
        return None;
    }
    v.reverse();
    let mut o = [0u8; 32];
    o.copy_from_slice(&v);
    Some(o)
}

/// `arith_uint256::SetCompact`. Returns `None` on negative or overflow.
pub fn compact_to_target(bits: u32) -> Option<BigUint> {
    let size = (bits >> 24) as usize;
    let word = bits & 0x007f_ffff;
    if bits & 0x0080_0000 != 0 && word != 0 {
        return None; // negative
    }
    if word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32)) {
        return None; // overflow
    }
    let t = if size <= 3 {
        BigUint::from(word >> (8 * (3 - size)))
    } else {
        BigUint::from(word) << (8 * (size - 3))
    };
    Some(t)
}

/// `arith_uint256::GetCompact`.
pub fn target_to_compact(t: &BigUint) -> u32 {
    let bytes = t.to_bytes_be();
    let mut size = if t.is_zero() { 0 } else { bytes.len() };
    let mut compact: u32 = if size <= 3 {
        let mut v = 0u32;
        for b in &bytes {
            v = (v << 8) | *b as u32;
        }
        v << (8 * (3 - size))
    } else {
        ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | bytes[2] as u32
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    compact | ((size as u32) << 24)
}

pub fn pow_limit(regtest: bool) -> BigUint {
    if regtest {
        (BigUint::one() << 255usize) - BigUint::one()
    } else {
        (BigUint::one() << 224usize) - BigUint::one()
    }
}

/// Internal-order hash interpreted as a little-endian 256-bit integer.
pub fn hash_as_uint(h: &H32) -> BigUint {
    BigUint::from_bytes_le(h)
}

/// `hash <= target(nBits)` with range checks against `powLimit`.
pub fn check_pow(hash: &H32, bits: u32, regtest: bool) -> bool {
    match compact_to_target(bits) {
        Some(t) if !t.is_zero() && t <= pow_limit(regtest) => hash_as_uint(hash) <= t,
        _ => false,
    }
}

pub const TARGET_TIMESPAN: u64 = 1_209_600;

/// Namecoin `nc28.0` retarget: next `nBits` from previous `nBits` and the epoch timespan.
pub fn retarget(prev_bits: u32, epoch_start_time: u64, prev_block_time: u64, regtest: bool) -> Option<u32> {
    let old = compact_to_target(prev_bits)?;
    let actual = prev_block_time.saturating_sub(epoch_start_time).clamp(TARGET_TIMESPAN / 4, TARGET_TIMESPAN * 4);
    let mut new = (old * BigUint::from(actual)) / BigUint::from(TARGET_TIMESPAN);
    let lim = pow_limit(regtest);
    if new > lim {
        new = lim;
    }
    Some(target_to_compact(&new))
}

/// Height of the first block of the retarget window for a boundary height `h` (h % 2016 == 0).
pub fn retarget_first_height(h: u64, auxpow_start: u64) -> u64 {
    let blocks_back = if (h - 1) >= auxpow_start && h > 2016 { 2016 } else { 2015 };
    (h - 1) - blocks_back
}

/// Chain work contributed by one header: `2^256 / (target + 1)`.
pub fn header_work(bits: u32) -> BigUint {
    match compact_to_target(bits) {
        Some(t) => (BigUint::one() << 256usize) / (t + BigUint::one()),
        None => BigUint::zero(),
    }
}

// ---------------------------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct TxIn {
    pub prev_txid: H32, // internal order
    pub prev_vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct TxOut {
    pub value: u64,
    pub script: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Tx {
    pub version: u32,
    pub segwit: bool,
    pub vin: Vec<TxIn>,
    pub vout: Vec<TxOut>,
    pub locktime: u32,
    pub raw_len: usize,
}

struct Rd<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.i.checked_add(n)?;
        if end > self.b.len() {
            return None;
        }
        let s = &self.b[self.i..end];
        self.i = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.take(4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Some(u64::from_le_bytes(a))
    }
    fn varint(&mut self) -> Option<u64> {
        let f = self.u8()?;
        match f {
            0xfd => {
                let s = self.take(2)?;
                let v = u16::from_le_bytes([s[0], s[1]]) as u64;
                if v < 0xfd {
                    return None;
                }
                Some(v)
            }
            0xfe => {
                let v = self.u32()? as u64;
                if v <= 0xffff {
                    return None;
                }
                Some(v)
            }
            0xff => {
                let v = self.u64()?;
                if v <= 0xffff_ffff {
                    return None;
                }
                Some(v)
            }
            x => Some(x as u64),
        }
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.varint()?;
        if n > 4_000_000 {
            return None;
        }
        Some(self.take(n as usize)?.to_vec())
    }
}

pub fn write_varint(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

impl Tx {
    pub fn parse(b: &[u8]) -> Option<Tx> {
        let mut r = Rd { b, i: 0 };
        let version = r.u32()?;
        let mut segwit = false;
        if b.len() > 6 && b[4] == 0x00 && b[5] == 0x01 {
            segwit = true;
            r.i += 2;
        }
        let nin = r.varint()?;
        if nin > 100_000 {
            return None;
        }
        let mut vin = Vec::new();
        for _ in 0..nin {
            let mut prev = [0u8; 32];
            prev.copy_from_slice(r.take(32)?);
            let prev_vout = r.u32()?;
            let script_sig = r.bytes()?;
            let sequence = r.u32()?;
            vin.push(TxIn {
                prev_txid: prev,
                prev_vout,
                script_sig,
                sequence,
                witness: vec![],
            });
        }
        let nout = r.varint()?;
        if nout > 100_000 {
            return None;
        }
        let mut vout = Vec::new();
        for _ in 0..nout {
            let value = r.u64()?;
            let script = r.bytes()?;
            vout.push(TxOut { value, script });
        }
        if segwit {
            for inp in vin.iter_mut() {
                let n = r.varint()?;
                if n > 10_000 {
                    return None;
                }
                for _ in 0..n {
                    inp.witness.push(r.bytes()?);
                }
            }
        }
        let locktime = r.u32()?;
        if r.i != b.len() {
            return None;
        }
        Some(Tx {
            version,
            segwit,
            vin,
            vout,
            locktime,
            raw_len: b.len(),
        })
    }

    pub fn serialize(&self, with_witness: bool) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(&self.version.to_le_bytes());
        let ww = with_witness && self.segwit;
        if ww {
            o.extend_from_slice(&[0x00, 0x01]);
        }
        write_varint(&mut o, self.vin.len() as u64);
        for i in &self.vin {
            o.extend_from_slice(&i.prev_txid);
            o.extend_from_slice(&i.prev_vout.to_le_bytes());
            write_varint(&mut o, i.script_sig.len() as u64);
            o.extend_from_slice(&i.script_sig);
            o.extend_from_slice(&i.sequence.to_le_bytes());
        }
        write_varint(&mut o, self.vout.len() as u64);
        for t in &self.vout {
            o.extend_from_slice(&t.value.to_le_bytes());
            write_varint(&mut o, t.script.len() as u64);
            o.extend_from_slice(&t.script);
        }
        if ww {
            for i in &self.vin {
                write_varint(&mut o, i.witness.len() as u64);
                for w in &i.witness {
                    write_varint(&mut o, w.len() as u64);
                    o.extend_from_slice(w);
                }
            }
        }
        o.extend_from_slice(&self.locktime.to_le_bytes());
        o
    }

    /// txid in internal byte order.
    pub fn txid(&self) -> H32 {
        sha256d(&self.serialize(false))
    }
    pub fn wtxid(&self) -> H32 {
        sha256d(&self.serialize(true))
    }
    pub fn txid_hex(&self) -> String {
        hex_rev(&self.txid())
    }
    pub fn stripped_len(&self) -> usize {
        self.serialize(false).len()
    }

    /// BIP-143 sighash for input `idx` with the given scriptCode, amount and sighash type.
    pub fn bip143_sighash(&self, idx: usize, script_code: &[u8], amount: u64, hash_type: u32) -> H32 {
        let base = hash_type & 0x1f;
        let anyone = hash_type & 0x80 != 0;
        let zero = [0u8; 32];
        let hash_prevouts = if !anyone {
            let mut b = Vec::new();
            for i in &self.vin {
                b.extend_from_slice(&i.prev_txid);
                b.extend_from_slice(&i.prev_vout.to_le_bytes());
            }
            sha256d(&b)
        } else {
            zero
        };
        let hash_sequence = if !anyone && base != 2 && base != 3 {
            let mut b = Vec::new();
            for i in &self.vin {
                b.extend_from_slice(&i.sequence.to_le_bytes());
            }
            sha256d(&b)
        } else {
            zero
        };
        let hash_outputs = if base != 2 && base != 3 {
            let mut b = Vec::new();
            for t in &self.vout {
                b.extend_from_slice(&t.value.to_le_bytes());
                write_varint(&mut b, t.script.len() as u64);
                b.extend_from_slice(&t.script);
            }
            sha256d(&b)
        } else if base == 3 && idx < self.vout.len() {
            let t = &self.vout[idx];
            let mut b = Vec::new();
            b.extend_from_slice(&t.value.to_le_bytes());
            write_varint(&mut b, t.script.len() as u64);
            b.extend_from_slice(&t.script);
            sha256d(&b)
        } else {
            zero
        };
        let inp = &self.vin[idx];
        let mut p = Vec::new();
        p.extend_from_slice(&self.version.to_le_bytes());
        p.extend_from_slice(&hash_prevouts);
        p.extend_from_slice(&hash_sequence);
        p.extend_from_slice(&inp.prev_txid);
        p.extend_from_slice(&inp.prev_vout.to_le_bytes());
        write_varint(&mut p, script_code.len() as u64);
        p.extend_from_slice(script_code);
        p.extend_from_slice(&amount.to_le_bytes());
        p.extend_from_slice(&inp.sequence.to_le_bytes());
        p.extend_from_slice(&hash_outputs);
        p.extend_from_slice(&self.locktime.to_le_bytes());
        p.extend_from_slice(&hash_type.to_le_bytes());
        sha256d(&p)
    }
}

/// Fold a Bitcoin Merkle branch (internal-order hashes) from a leaf at `index`.
/// Returns `None` when a right-position node equals its left sibling (CVE-2012-2459 guard).
pub fn fold_branch(leaf: &H32, branch: &[H32], index: u64, guard_dup: bool) -> Option<H32> {
    let mut cur = *leaf;
    let mut idx = index;
    for sib in branch {
        let mut buf = [0u8; 64];
        if idx & 1 == 1 {
            if guard_dup && sib == &cur {
                return None;
            }
            buf[..32].copy_from_slice(sib);
            buf[32..].copy_from_slice(&cur);
        } else {
            buf[..32].copy_from_slice(&cur);
            buf[32..].copy_from_slice(sib);
        }
        cur = sha256d(&buf);
        idx >>= 1;
    }
    Some(cur)
}

// ---------------------------------------------------------------------------------------------
// AuxPoW
// ---------------------------------------------------------------------------------------------

pub struct AuxPow {
    pub parent_header: Header,
    pub parent_coinbase: Vec<u8>,
    pub coinbase_branch: Vec<H32>, // internal order
    pub chain_branch: Vec<H32>,    // internal order
    pub merkle_nonce: u32,
    pub merkle_size: u64,
}

pub fn expected_index(nonce: u32, chain_id: u32, h: u32) -> u32 {
    let mut rand = nonce;
    rand = rand.wrapping_mul(1_103_515_245).wrapping_add(12345);
    rand = rand.wrapping_add(chain_id);
    rand = rand.wrapping_mul(1_103_515_245).wrapping_add(12345);
    rand % (1u32 << h)
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() || from > hay.len() - needle.len() {
        return None;
    }
    (from..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

pub struct ChainParams {
    pub regtest: bool,
    pub auxpow_start: u64,
    pub legacy_before: u64,
    pub strict_chain_id: bool,
    pub no_retarget: bool,
    pub name_expiry: u64,
}

impl ChainParams {
    pub fn for_network(network: &str) -> Option<ChainParams> {
        match network {
            "main" => Some(ChainParams {
                regtest: false,
                auxpow_start: 19200,
                legacy_before: 19200,
                strict_chain_id: true,
                no_retarget: false,
                name_expiry: 36000,
            }),
            "regtest" => Some(ChainParams {
                regtest: true,
                auxpow_start: 0,
                legacy_before: 0,
                strict_chain_id: true,
                no_retarget: true,
                name_expiry: 30,
            }),
            _ => None,
        }
    }
}

/// Header proof-of-work check incl. `CAuxPow::check` (PROFILE-artifact-v1 §3.1).
pub fn check_header_pow(h: &Header, height: u64, aux: Option<&AuxPow>, p: &ChainParams) -> bool {
    const CHAIN_ID: u32 = 1;
    if height >= p.legacy_before && h.chain_id() != CHAIN_ID {
        return false;
    }
    if !h.is_auxpow() {
        if aux.is_some() {
            return false;
        }
        return check_pow(&h.hash(), h.bits, p.regtest);
    }
    let aux = match aux {
        Some(a) => a,
        None => return false,
    };
    if height < p.auxpow_start || h.chain_id() != CHAIN_ID {
        return false;
    }
    let ph = &aux.parent_header;
    if ph.is_auxpow() {
        return false; // !parentBlock.IsAuxpow()
    }
    if p.strict_chain_id && ph.chain_id() == CHAIN_ID {
        return false;
    }
    if aux.chain_branch.len() > 30 {
        return false;
    }
    if !check_pow(&ph.hash(), h.bits, p.regtest) {
        return false;
    }
    let cb = match Tx::parse(&aux.parent_coinbase) {
        Some(t) => t,
        None => return false,
    };
    if cb.vin.is_empty() {
        return false;
    }
    match fold_branch(&cb.txid(), &aux.coinbase_branch, 0, false) {
        Some(r) if r == ph.merkle => {}
        _ => return false,
    }
    let merkle_height = aux.chain_branch.len() as u32;
    if aux.merkle_size != (1u64 << merkle_height) {
        return false;
    }
    let chain_index = expected_index(aux.merkle_nonce, CHAIN_ID, merkle_height);
    let root = match fold_branch(&h.hash(), &aux.chain_branch, chain_index as u64, false) {
        Some(r) => r,
        None => return false,
    };
    let mut root_be = root.to_vec();
    root_be.reverse();
    let script = &cb.vin[0].script_sig;
    const MAGIC: [u8; 4] = [0xfa, 0xbe, 0x6d, 0x6d];
    let pc = match find(script, &root_be, 0) {
        Some(i) => i,
        None => return false,
    };
    match find(script, &MAGIC, 0) {
        Some(head) => {
            if find(script, &MAGIC, head + 1).is_some() {
                return false;
            }
            if head + 4 != pc {
                return false;
            }
        }
        None => {
            if pc > 20 {
                return false;
            }
        }
    }
    let tail = pc + 32;
    if script.len() < tail + 8 {
        return false;
    }
    let size = u32::from_le_bytes([script[tail], script[tail + 1], script[tail + 2], script[tail + 3]]);
    let nonce = u32::from_le_bytes([script[tail + 4], script[tail + 5], script[tail + 6], script[tail + 7]]);
    size as u64 == aux.merkle_size && nonce == aux.merkle_nonce
}
