//! Namecoin block headers (PROFILE-artifact §3.1, `SL-ARTF-006`): 80-byte header codec, compact
//! `nBits` targets, proof-of-work, chain work, network parameters, version / chain-id rules,
//! MTP(11), the `+2h` future bound, exact `nc28.0` difficulty retarget, and a header-chain
//! state machine used by Tier-2 SPV pages.

use crate::auxpow::AuxPow;
use crate::error::{LedgerError, LedgerResult};
use crate::hashes::{hash_from_display_hex, hash_to_display_hex, sha256d};
use crate::u256::U256;
use std::fmt;

/// `VERSION_AUXPOW` flag (bit 8).
pub const VERSION_AUXPOW: u32 = 0x0000_0100;
/// Namecoin AuxPoW chain id.
pub const NAMECOIN_CHAIN_ID: u32 = 0x0001;
/// Retarget interval (blocks).
pub const DIFFICULTY_ADJUSTMENT_INTERVAL: u64 = 2016;
/// `nPowTargetTimespan` (two weeks, seconds).
pub const POW_TARGET_TIMESPAN: i64 = 1_209_600;
/// Maximum future drift of a header timestamp (seconds).
pub const MAX_FUTURE_BLOCK_TIME: u64 = 7200;
/// Number of previous headers in the median-time-past window.
pub const MEDIAN_TIME_SPAN: usize = 11;
/// Namecoin mainnet genesis block hash (display order).
pub const MAINNET_GENESIS_HEX: &str =
    "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770";

/// Namecoin consensus parameters relevant to header verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamecoinParams {
    /// Network identifier (`"main"` / `"regtest"`).
    pub network: &'static str,
    /// `nAuxpowStartHeight`.
    pub auxpow_start_height: u64,
    /// `nLegacyBlocksBefore`.
    pub legacy_blocks_before: u64,
    /// `fStrictChainId`.
    pub strict_chain_id: bool,
    /// `fPowNoRetargeting`.
    pub pow_no_retargeting: bool,
    /// `powLimit`.
    pub pow_limit: U256,
    /// Name expiry `D` (blocks).
    pub name_expiry_blocks: u64,
    /// Height from which `base_ver >= 3` (BIP34/66).
    pub bip34_bip66_height: u64,
    /// Height from which `base_ver >= 4` (BIP65).
    pub bip65_height: u64,
    /// Pinned genesis hash (internal order) when fixed by the profile (`None` on regtest).
    pub genesis_hash: Option<[u8; 32]>,
}

fn pow_limit_main() -> U256 {
    let mut b = [0xffu8; 32];
    b[..4].copy_from_slice(&[0, 0, 0, 0]);
    U256::from_be_bytes(&b)
}

fn pow_limit_regtest() -> U256 {
    let mut b = [0xffu8; 32];
    b[0] = 0x7f;
    U256::from_be_bytes(&b)
}

impl NamecoinParams {
    /// Namecoin mainnet (`main`).
    pub fn main() -> NamecoinParams {
        NamecoinParams {
            network: "main",
            auxpow_start_height: 19200,
            legacy_blocks_before: 19200,
            strict_chain_id: true,
            pow_no_retargeting: false,
            pow_limit: pow_limit_main(),
            name_expiry_blocks: 36000,
            bip34_bip66_height: 250_000,
            bip65_height: 335_000,
            genesis_hash: hash_from_display_hex(MAINNET_GENESIS_HEX),
        }
    }
    /// Namecoin regtest (`regtest`).
    pub fn regtest() -> NamecoinParams {
        NamecoinParams {
            network: "regtest",
            auxpow_start_height: 0,
            legacy_blocks_before: 0,
            strict_chain_id: true,
            pow_no_retargeting: true,
            pow_limit: pow_limit_regtest(),
            name_expiry_blocks: 30,
            bip34_bip66_height: 1,
            bip65_height: 1,
            genesis_hash: None,
        }
    }
    /// Parameters for a Namecoin Tier-2 network (`"main"` / `"regtest"` only; else `None`,
    /// which callers map to `CHAIN_MISMATCH`).
    pub fn for_network(network: &str) -> Option<NamecoinParams> {
        match network {
            "main" => Some(Self::main()),
            "regtest" => Some(Self::regtest()),
            _ => None,
        }
    }
    /// `not profile.is_regtest` (security checks key on this, never on the network string).
    pub fn is_regtest(&self) -> bool {
        self.network == "regtest"
    }
}

/// A Namecoin `LedgerBindingProfile` (SPEC-02 §1.2, §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerBindingProfile {
    /// Network id.
    pub network: &'static str,
    /// Pinned genesis (display hex), `None` when verifier-configured (regtest).
    pub genesis_hex: Option<&'static str>,
    /// `name_expiry_blocks` (`D`).
    pub name_expiry_blocks: u64,
    /// `voluntary_rebind_max_delay_blocks`.
    pub voluntary_rebind_max_delay_blocks: u64,
    /// `recency_window_blocks` (`K`).
    pub recency_window_blocks: u64,
    /// `supports_namecoin_tier2_spv`.
    pub supports_namecoin_tier2_spv: bool,
    /// `is_regtest`.
    pub is_regtest: bool,
    /// SegWit activation height.
    pub segwit_height: u64,
    /// CSV (BIP-112) activation height.
    pub csv_height: u64,
}

/// Registered Namecoin Binding Profile v1 entries (`"main"`, `"regtest"`); `None` otherwise
/// (`CHAIN_MISMATCH`).
pub fn namecoin_binding_profile(network: &str) -> Option<LedgerBindingProfile> {
    match network {
        "main" => Some(LedgerBindingProfile {
            network: "main",
            genesis_hex: Some(MAINNET_GENESIS_HEX),
            name_expiry_blocks: 36000,
            voluntary_rebind_max_delay_blocks: 35000,
            recency_window_blocks: 432,
            supports_namecoin_tier2_spv: true,
            is_regtest: false,
            segwit_height: 475_000,
            csv_height: 475_000,
        }),
        "regtest" => Some(LedgerBindingProfile {
            network: "regtest",
            genesis_hex: None,
            name_expiry_blocks: 30,
            voluntary_rebind_max_delay_blocks: 35000,
            recency_window_blocks: 432,
            supports_namecoin_tier2_spv: true,
            is_regtest: true,
            segwit_height: 0,
            csv_height: 1,
        }),
        _ => None,
    }
}

/// An 80-byte block header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockHeader {
    /// `nVersion` (raw).
    pub version: u32,
    /// `hashPrevBlock` (internal order).
    pub prev_block: [u8; 32],
    /// `hashMerkleRoot` (internal order).
    pub merkle_root: [u8; 32],
    /// `nTime`.
    pub time: u32,
    /// `nBits`.
    pub bits: u32,
    /// `nNonce`.
    pub nonce: u32,
}

impl BlockHeader {
    /// Parse exactly 80 bytes.
    pub fn parse(b: &[u8]) -> LedgerResult<BlockHeader> {
        if b.len() != 80 {
            return Err(LedgerError::proof("block header must be exactly 80 bytes"));
        }
        let u32le = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        Ok(BlockHeader {
            version: u32le(0),
            prev_block: b[4..36].try_into().unwrap(),
            merkle_root: b[36..68].try_into().unwrap(),
            time: u32le(68),
            bits: u32le(72),
            nonce: u32le(76),
        })
    }
    /// Parse a 160-hex `header_hex`.
    pub fn from_hex(s: &str) -> LedgerResult<BlockHeader> {
        let b = crate::hashes::from_hex(s)
            .ok_or_else(|| LedgerError::proof("header_hex is not lowercase hex"))?;
        Self::parse(&b)
    }
    /// Serialize to 80 bytes.
    pub fn serialize(&self) -> [u8; 80] {
        let mut b = [0u8; 80];
        b[0..4].copy_from_slice(&self.version.to_le_bytes());
        b[4..36].copy_from_slice(&self.prev_block);
        b[36..68].copy_from_slice(&self.merkle_root);
        b[68..72].copy_from_slice(&self.time.to_le_bytes());
        b[72..76].copy_from_slice(&self.bits.to_le_bytes());
        b[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        b
    }
    /// Block hash (internal order) = `SHA256d(header)` (also the Namecoin non-AuxPoW PoW hash).
    pub fn hash(&self) -> [u8; 32] {
        sha256d(&self.serialize())
    }
    /// Display-order block hash hex.
    pub fn hash_hex(&self) -> String {
        hash_to_display_hex(&self.hash())
    }
    /// `nVersion & 0x100 != 0`.
    pub fn is_auxpow(&self) -> bool {
        self.version & VERSION_AUXPOW != 0
    }
    /// `nVersion >> 16`.
    pub fn chain_id(&self) -> u32 {
        self.version >> 16
    }
    /// `nVersion & 0xff`.
    pub fn base_version(&self) -> u32 {
        self.version & 0xff
    }
    /// Legacy (pre-merge-mining) header: `nVersion == 1`.
    pub fn is_legacy(&self) -> bool {
        self.version == 1
    }
}

/// Header-verification failure reasons (all map to `TICKET_PROOF_INVALID`).
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderError {
    /// Height-0 header hash differs from the pinned genesis.
    GenesisMismatch,
    /// Chain id is not `0x0001` where required.
    BadChainId,
    /// `base_ver` below the soft-fork minimum for this height.
    BadBaseVersion,
    /// Legacy version-1 header at/after `nLegacyBlocksBefore`.
    LegacyAfterStart,
    /// AuxPoW flag set but no AuxPoW supplied.
    MissingAuxpow,
    /// AuxPoW supplied but flag unset.
    UnexpectedAuxpow,
    /// AuxPoW below `nAuxpowStartHeight`.
    AuxpowBeforeStart,
    /// AuxPoW structural / commitment failure.
    Auxpow(String),
    /// `nBits` invalid (negative / zero / overflow / above `powLimit`).
    BadBits,
    /// Hash above target.
    InsufficientPow,
    /// `prev_block_hash` does not link to the previous header.
    PrevHashMismatch,
    /// Heights not contiguous.
    NonContiguousHeight,
    /// `nTime <= MTP(11)`.
    TimeTooOld,
    /// `nTime > current_time + 7200`.
    TimeTooNew,
    /// `nBits` differs from the required (retarget / non-retarget) value.
    BadDifficulty { expected: u32, got: u32 },
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl HeaderError {
    /// As a `TICKET_PROOF_INVALID` [`LedgerError`].
    pub fn to_ledger_error(&self) -> LedgerError {
        LedgerError::proof(format!("header: {self}"))
    }
}

impl From<HeaderError> for LedgerError {
    fn from(e: HeaderError) -> Self {
        e.to_ledger_error()
    }
}

/// Decoded compact target with Bitcoin's negative / overflow flags (`SetCompact`).
pub fn compact_to_target_raw(bits: u32) -> (U256, bool, bool) {
    let size = bits >> 24;
    let mut word = bits & 0x007f_ffff;
    let target = if size <= 3 {
        word >>= 8 * (3 - size);
        U256::from_u64(word as u64)
    } else {
        U256::from_u64(word as u64).shl(8 * (size - 3))
    };
    let negative = word != 0 && bits & 0x0080_0000 != 0;
    let overflow =
        word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    (target, negative, overflow)
}

/// `target(nBits)` if valid (not negative, non-zero, no overflow).
pub fn compact_to_target(bits: u32) -> Option<U256> {
    let (t, neg, ovf) = compact_to_target_raw(bits);
    (!neg && !ovf && !t.is_zero()).then_some(t)
}

/// Bitcoin `GetCompact` (`target_to_compact`).
pub fn target_to_compact(t: &U256) -> u32 {
    let mut size = t.bits().div_ceil(8);
    let mut compact = if size <= 3 {
        (t.low_u64() << (8 * (3 - size))) as u32
    } else {
        t.shr(8 * (size - 3)).low_u64() as u32
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    compact | (size << 24)
}

/// `CheckProofOfWork(hash, nBits, powLimit)`; `hash` in internal order.
pub fn check_proof_of_work(
    hash: &[u8; 32],
    bits: u32,
    pow_limit: &U256,
) -> Result<(), HeaderError> {
    let (t, neg, ovf) = compact_to_target_raw(bits);
    if neg || ovf || t.is_zero() || t > *pow_limit {
        return Err(HeaderError::BadBits);
    }
    if U256::from_le_bytes(hash) > t {
        return Err(HeaderError::InsufficientPow);
    }
    Ok(())
}

/// `GetBlockProof`: `2^256 / (target + 1)` (zero for invalid `nBits`).
pub fn block_work(bits: u32) -> U256 {
    let (t, neg, ovf) = compact_to_target_raw(bits);
    if neg || ovf || t.is_zero() {
        return U256::ZERO;
    }
    // (~t / (t + 1)) + 1
    t.not()
        .div(&t.saturating_add(&U256::ONE))
        .saturating_add(&U256::ONE)
}

/// Median of a timestamp window (`sorted[len / 2]`), as `GetMedianTimePast`.
pub fn median_time_past(times: &[u32]) -> Option<u32> {
    if times.is_empty() {
        return None;
    }
    let mut v = times.to_vec();
    v.sort_unstable();
    Some(v[v.len() / 2])
}

/// Is `height` a retarget boundary (`H % 2016 == 0`, `H > 0`)?
pub fn is_retarget_height(height: u64) -> bool {
    height > 0 && height.is_multiple_of(DIFFICULTY_ADJUSTMENT_INTERVAL)
}

/// `nHeightFirst` for the retarget at boundary `height` (`nc28.0 src/pow.cpp`):
/// `nBlocksBack = 2016` if `(H - 1) >= nAuxpowStartHeight && H > 2016`, else `2015`;
/// `nHeightFirst = (H - 1) - nBlocksBack`.
pub fn retarget_first_height(params: &NamecoinParams, height: u64) -> u64 {
    let last = height - 1;
    let back = if last >= params.auxpow_start_height && height > DIFFICULTY_ADJUSTMENT_INTERVAL {
        2016
    } else {
        2015
    };
    last - back
}

/// `CalculateNextWorkRequired`: clamp `actual = prev_block_time - epoch_start_time` to
/// `[302400, 4838400]`, `new = min(powLimit, target(prev_bits) * actual / 1209600)`.
/// Returns the compact `nBits` (or `prev_bits` when `fPowNoRetargeting`).
pub fn calculate_next_bits(
    params: &NamecoinParams,
    prev_bits: u32,
    prev_block_time: u64,
    epoch_start_time: u64,
) -> Result<u32, HeaderError> {
    if params.pow_no_retargeting {
        return Ok(prev_bits);
    }
    let mut actual = prev_block_time as i64 - epoch_start_time as i64;
    actual = actual.clamp(POW_TARGET_TIMESPAN / 4, POW_TARGET_TIMESPAN * 4);
    let old = compact_to_target(prev_bits).ok_or(HeaderError::BadBits)?;
    let (lo, hi) = old.mul_u64(actual as u64);
    let mut new = U256::div320_u64(&lo, hi, POW_TARGET_TIMESPAN as u64);
    if new > params.pow_limit {
        new = params.pow_limit;
    }
    Ok(target_to_compact(&new))
}

/// Context-free per-header checks at `height` (PROFILE-artifact §3.1): genesis pin at height 0
/// (no other consensus checks there); otherwise chain id / legacy / `base_ver` rules, AuxPoW flag
/// consistency, `CAuxPow::check` + parent PoW or direct PoW, and the `+2h` future bound when
/// `current_time` is given. `pinned_genesis` (internal order) overrides `params.genesis_hash`.
pub fn check_header_standalone(
    params: &NamecoinParams,
    height: u64,
    header: &BlockHeader,
    auxpow: Option<&AuxPow>,
    current_time: Option<u64>,
    pinned_genesis: Option<&[u8; 32]>,
) -> Result<(), HeaderError> {
    if let Some(now) = current_time {
        if header.time as u64 > now.saturating_add(MAX_FUTURE_BLOCK_TIME) {
            return Err(HeaderError::TimeTooNew);
        }
    }
    if height == 0 {
        let pin = pinned_genesis
            .copied()
            .or(params.genesis_hash)
            .ok_or(HeaderError::GenesisMismatch)?;
        return if header.hash() == pin {
            Ok(())
        } else {
            Err(HeaderError::GenesisMismatch)
        };
    }
    if height >= params.legacy_blocks_before {
        if header.is_legacy() {
            return Err(HeaderError::LegacyAfterStart);
        }
        if params.strict_chain_id && header.chain_id() != NAMECOIN_CHAIN_ID {
            return Err(HeaderError::BadChainId);
        }
    }
    let base = header.base_version();
    if (height >= params.bip65_height && base < 4)
        || (height >= params.bip34_bip66_height && base < 3)
    {
        return Err(HeaderError::BadBaseVersion);
    }
    match (header.is_auxpow(), auxpow) {
        (false, None) => check_proof_of_work(&header.hash(), header.bits, &params.pow_limit),
        (true, None) => Err(HeaderError::MissingAuxpow),
        (false, Some(_)) => Err(HeaderError::UnexpectedAuxpow),
        (true, Some(ap)) => {
            if height < params.auxpow_start_height {
                return Err(HeaderError::AuxpowBeforeStart);
            }
            if header.chain_id() != NAMECOIN_CHAIN_ID {
                return Err(HeaderError::BadChainId);
            }
            ap.check(&header.hash(), header.chain_id(), params)
                .map_err(|e| HeaderError::Auxpow(e.to_string()))?;
            check_proof_of_work(&ap.parent_header.hash(), header.bits, &params.pow_limit)
        }
    }
}

/// Verified header-chain tip state carried across headers and Tier-2 pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderChainState {
    /// Height of the last verified header.
    pub height: u64,
    /// Hash of the last verified header (internal order).
    pub block_hash: [u8; 32],
    /// `nBits` of the last verified header.
    pub bits: u32,
    /// `nTime` of the block at `nHeightFirst` of the next retarget boundary after `height`.
    // SPEC-GAP SL-LEDGER-G8: TrustedHeaderCheckpoint.epoch_start_time semantics.
    pub epoch_start_time: u64,
    /// Up to 11 most recent timestamps ending with the last verified header's `nTime`.
    pub recent_times: Vec<u32>,
    /// Cumulative chain work of every header passed to [`HeaderChainState::advance`] / the seed.
    pub chainwork: U256,
}

impl HeaderChainState {
    /// Seed from a verified/pinned header at `height` (e.g. `headers[0]` matching a
    /// `trusted_checkpoint`, or a verified genesis). `recent_times` (oldest first, `<= 11`, last
    /// equal to `header.time`) seeds MTP(11); pass `vec![header.time]` when unknown. The seed
    /// header's own work is included in `chainwork`.
    pub fn seed(
        height: u64,
        header: &BlockHeader,
        epoch_start_time: u64,
        recent_times: Vec<u32>,
    ) -> HeaderChainState {
        let mut rt = recent_times;
        if rt.len() > MEDIAN_TIME_SPAN {
            rt.drain(..rt.len() - MEDIAN_TIME_SPAN);
        }
        HeaderChainState {
            height,
            block_hash: header.hash(),
            bits: header.bits,
            epoch_start_time,
            recent_times: rt,
            chainwork: block_work(header.bits),
        }
    }

    /// Verify the next header (height `self.height + 1`): standalone checks, `prev_block`
    /// linkage, MTP(11) when 11 prior timestamps are known, and `nBits` (retarget at
    /// `H % 2016 == 0` on retargeting networks, else equality with the previous `nBits`). On
    /// success the state advances.
    pub fn advance(
        &mut self,
        params: &NamecoinParams,
        header: &BlockHeader,
        auxpow: Option<&AuxPow>,
        current_time: Option<u64>,
    ) -> Result<(), HeaderError> {
        let h = self.height + 1;
        if header.prev_block != self.block_hash {
            return Err(HeaderError::PrevHashMismatch);
        }
        check_header_standalone(params, h, header, auxpow, current_time, None)?;
        if self.recent_times.len() >= MEDIAN_TIME_SPAN {
            let mtp =
                median_time_past(&self.recent_times[self.recent_times.len() - MEDIAN_TIME_SPAN..])
                    .unwrap();
            if header.time <= mtp {
                return Err(HeaderError::TimeTooOld);
            }
        }
        let prev_time = *self.recent_times.last().unwrap_or(&0);
        let expected = if !params.pow_no_retargeting && is_retarget_height(h) {
            calculate_next_bits(params, self.bits, prev_time as u64, self.epoch_start_time)?
        } else {
            self.bits
        };
        if header.bits != expected {
            return Err(HeaderError::BadDifficulty {
                expected,
                got: header.bits,
            });
        }
        if is_retarget_height(h) {
            let first = retarget_first_height(params, h + DIFFICULTY_ADJUSTMENT_INTERVAL);
            self.epoch_start_time = if first == h {
                header.time as u64
            } else {
                prev_time as u64
            };
        }
        self.height = h;
        self.block_hash = header.hash();
        self.bits = header.bits;
        self.recent_times.push(header.time);
        if self.recent_times.len() > MEDIAN_TIME_SPAN {
            self.recent_times.remove(0);
        }
        self.chainwork = self.chainwork.saturating_add(&block_work(header.bits));
        Ok(())
    }

    /// Display-order hash of the last verified header.
    pub fn block_hash_hex(&self) -> String {
        hash_to_display_hex(&self.block_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_roundtrip() {
        for bits in [0x1d00ffffu32, 0x207fffff, 0x1b00b269, 0x17058e00] {
            assert_eq!(
                target_to_compact(&compact_to_target(bits).unwrap()),
                bits,
                "{bits:08x}"
            );
        }
        // Non-normalized mantissa (Namecoin genesis) re-encodes canonically.
        assert_eq!(
            target_to_compact(&compact_to_target(0x1c007fff).unwrap()),
            0x1b7fff00
        );
        assert!(compact_to_target(0x04923456).is_none()); // negative
        assert!(compact_to_target(0xff123456).is_none()); // overflow
        assert!(compact_to_target(0).is_none());
        assert_eq!(block_work(0x1c007fff).to_decimal(), "2199090366464");
    }

    #[test]
    fn retarget_first_heights() {
        let m = NamecoinParams::main();
        assert_eq!(retarget_first_height(&m, 24192), 24192 - 2017);
        assert_eq!(retarget_first_height(&m, 2016), 0);
        assert_eq!(retarget_first_height(&m, 4032), 4032 - 2016);
    }

    #[test]
    fn mtp() {
        assert_eq!(median_time_past(&[5, 1, 3]), Some(3));
        assert_eq!(median_time_past(&[1, 2, 3, 4]), Some(3));
    }

    fn mine(mut h: BlockHeader, limit: &U256) -> BlockHeader {
        while check_proof_of_work(&h.hash(), h.bits, limit).is_err() {
            h.nonce += 1;
        }
        h
    }

    /// Retargeting header chain on a toy network (regtest powLimit, retargeting on): the boundary
    /// at 2016 must use `calculate_next_bits(time(2015) - time(nHeightFirst))`, equality holds
    /// elsewhere, MTP(11) and linkage are enforced, and `epoch_start_time` advances.
    #[test]
    fn header_chain_retarget_path() {
        let params = NamecoinParams {
            network: "toy",
            pow_no_retargeting: false,
            ..NamecoinParams::regtest()
        };
        let bits = 0x207fffffu32;
        let mk = |prev: [u8; 32], time: u32, bits: u32| {
            mine(
                BlockHeader {
                    version: 0x0001_0004,
                    prev_block: prev,
                    merkle_root: [7; 32],
                    time,
                    bits,
                    nonce: 0,
                },
                &params.pow_limit,
            )
        };
        let t0 = 1_700_000_000u32;
        let g = mk([0; 32], t0, bits);
        let mut st = HeaderChainState::seed(0, &g, t0 as u64, vec![t0]);
        assert_eq!(retarget_first_height(&params, 2016), 0);
        for h in 1..2016u64 {
            let hdr = mk(st.block_hash, t0 + 300 * h as u32, bits);
            st.advance(&params, &hdr, None, None).unwrap();
        }
        assert_eq!(st.height, 2015);
        // A non-retarget height with drifting bits is refused (checked on a clone).
        let mut probe = st.clone();
        let want = calculate_next_bits(&params, bits, (t0 + 300 * 2015) as u64, t0 as u64).unwrap();
        assert_ne!(want, bits);
        let bad = mk(st.block_hash, t0 + 300 * 2016, bits);
        assert!(matches!(
            probe.advance(&params, &bad, None, None),
            Err(HeaderError::BadDifficulty { .. })
        ));
        let good = mk(st.block_hash, t0 + 300 * 2016, want);
        st.advance(&params, &good, None, None).unwrap();
        // nHeightFirst(4032) = 4031 - 2016 = 2015 -> epoch start is time(2015).
        assert_eq!(st.epoch_start_time, (t0 + 300 * 2015) as u64);
        // Next non-retarget header must keep `want`.
        let drift = mk(st.block_hash, t0 + 300 * 2017, bits);
        assert!(matches!(
            st.clone().advance(&params, &drift, None, None),
            Err(HeaderError::BadDifficulty { .. })
        ));
        // MTP(11): timestamp equal to the median of the last 11 is refused.
        let mtp = median_time_past(&st.recent_times).unwrap();
        let old = mk(st.block_hash, mtp, want);
        assert_eq!(
            st.clone().advance(&params, &old, None, None),
            Err(HeaderError::TimeTooOld)
        );
        // Future bound and linkage.
        let fut = mk(st.block_hash, t0 + 300 * 2017, want);
        assert_eq!(
            st.clone()
                .advance(&params, &fut, None, Some((t0 + 300 * 2017 - 7201) as u64)),
            Err(HeaderError::TimeTooNew)
        );
        assert!(st
            .clone()
            .advance(&params, &fut, None, Some((t0 + 300 * 2017 - 7200) as u64))
            .is_ok());
        let unlinked = mk([9; 32], t0 + 300 * 2017, want);
        assert_eq!(
            st.clone().advance(&params, &unlinked, None, None),
            Err(HeaderError::PrevHashMismatch)
        );
        let before = st.chainwork;
        st.advance(&params, &fut, None, None).unwrap();
        assert_eq!(st.chainwork, before.saturating_add(&block_work(want)));
    }
}
