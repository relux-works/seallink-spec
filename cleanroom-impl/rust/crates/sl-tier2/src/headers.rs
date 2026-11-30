//! Header-chain verification of one page (PROFILE-artifact §3 "Wire `headers[]`" and §3.1).
//!
//! `headers[0]` is anchored by the operator `trusted_checkpoint` (same height, hash and
//! `nBits`; `recent_11_times[-1] == headers[0].nTime` seeds MTP(11)), by the pinned genesis at
//! height 0, or — on `regtest` only — taken as the page's own starting point. Every header passes
//! the context-free checks (genesis pin, chain id / version, AuxPoW / PoW, `+2h` bound), and every
//! later header strict contiguity, `prev_block_hash` linkage, MTP(11) and `nBits`
//! (retarget / equality) through [`sl_ledger::HeaderChainState`].

use crate::checkpoint::TrustedHeaderCheckpoint;
use crate::error::{Tier2Error, Tier2Result};
use sl_core::Value;
use sl_ledger::header::check_header_standalone;
use sl_ledger::{AuxPow, BlockHeader, HeaderChainState, NamecoinParams, U256};

/// One decoded `BlockHeaderProof`.
#[derive(Debug, Clone)]
pub struct PageHeader {
    /// Declared height.
    pub height: u64,
    /// The 80-byte header.
    pub header: BlockHeader,
    /// Merged-mining proof, when supplied.
    pub auxpow: Option<AuxPow>,
}

impl PageHeader {
    /// Decode a `BlockHeaderProof` JSON object (already schema-valid).
    pub fn from_json(v: &Value) -> Tier2Result<PageHeader> {
        let height = v.u64_of("height").ok_or_else(|| Tier2Error::proof("header.height"))?;
        let header = BlockHeader::from_hex(v.str_of("header_hex").unwrap_or_default()).map_err(Tier2Error::from_page_ledger)?;
        let auxpow = match v.get("auxpow") {
            None => None,
            Some(a) => Some(AuxPow::from_json(a).map_err(Tier2Error::from_page_ledger)?),
        };
        Ok(PageHeader { height, header, auxpow })
    }
}

/// A verified header chain.
#[derive(Debug, Clone)]
pub struct VerifiedHeaders {
    /// Height of `headers[0]`.
    pub first_height: u64,
    /// Block hashes (internal order), index `height - first_height`.
    pub hashes: Vec<[u8; 32]>,
    /// Tip state (height, hash, `nBits`, epoch start, MTP window, cumulative work of the page).
    pub state: HeaderChainState,
    /// Work of `headers[0]` when this page seeded the chain from it (zero for
    /// [`HeaderAnchor::Continue`], whose cumulative work lives in `state.chainwork`).
    pub first_header_work: U256,
    /// `true` iff `headers[0]` was anchored (checkpoint or previous page).
    pub checkpoint_anchored: bool,
}

impl VerifiedHeaders {
    /// Verified hash at `height`, if the page covers it.
    pub fn hash_at(&self, height: u64) -> Option<&[u8; 32]> {
        let i = height.checked_sub(self.first_height)?;
        self.hashes.get(usize::try_from(i).ok()?)
    }

    /// Height of the last verified header.
    pub fn tip_height(&self) -> u64 {
        self.state.height
    }
}

fn hdr_err(height: u64, e: impl std::fmt::Display) -> Tier2Error {
    Tier2Error::proof(format!("header {height}: {e}"))
}

/// Epoch start for an unanchored seed: the seed's own `nTime`. Exact for the genesis seed
/// (`nHeightFirst(2016) == 0`); for a non-genesis regtest page start (no retargeting) it is only
/// carried into the emitted `next_header_checkpoint`.
// SPEC-GAP T2-G4: without a checkpoint the epoch start of a non-genesis seed is unknown.
fn unanchored_epoch_start(time: u32) -> u64 {
    time as u64
}

/// What anchors `headers[0]` of a page.
#[derive(Debug, Clone, Copy)]
pub enum HeaderAnchor<'a> {
    /// No anchor: `headers[0]` is the genesis (checked against the pin) or, on `regtest`, the
    /// page's own starting point.
    Unanchored,
    /// Operator `trusted_checkpoint` at `headers[0]`.
    Checkpoint(&'a TrustedHeaderCheckpoint),
    /// The verified tip of the previous page: `headers[0]` either repeats that tip (same height
    /// and hash) or extends it (height `+ 1`, linked). MTP window, epoch start and cumulative
    /// chain work carry over.
    Continue(&'a HeaderChainState),
}

impl HeaderAnchor<'_> {
    /// `true` unless [`HeaderAnchor::Unanchored`].
    pub fn is_anchored(&self) -> bool {
        !matches!(self, HeaderAnchor::Unanchored)
    }
}

fn checkpoint_seed(cp: &TrustedHeaderCheckpoint, first: &PageHeader) -> Tier2Result<HeaderChainState> {
    if cp.height != first.height {
        return Err(Tier2Error::proof(format!("trusted_checkpoint height {} != headers[0].height {}", cp.height, first.height)));
    }
    if cp.block_hash != first.header.hash() {
        return Err(Tier2Error::proof("trusted_checkpoint.block_hash != hash(headers[0])"));
    }
    if cp.nbits != first.header.bits {
        return Err(Tier2Error::proof("trusted_checkpoint.nbits_hex != headers[0].nBits"));
    }
    let recent = match &cp.recent_11_times {
        Some(r) => {
            if r.last().copied() != Some(first.header.time as u64) {
                return Err(Tier2Error::proof("trusted_checkpoint.recent_11_times[-1] != headers[0].nTime"));
            }
            r.iter()
                .map(|t| u32::try_from(*t).map_err(|_| Tier2Error::proof("recent_11_times entry exceeds uint32")))
                .collect::<Tier2Result<Vec<u32>>>()?
        }
        None => vec![first.header.time],
    };
    Ok(HeaderChainState::seed(first.height, &first.header, cp.epoch_start_time, recent))
}

/// Verify `headers[]` of a page.
pub fn verify_headers(
    params: &NamecoinParams,
    headers: &[Value],
    anchor: HeaderAnchor<'_>,
    current_time: Option<u64>,
    pinned_genesis: &[u8; 32],
) -> Tier2Result<VerifiedHeaders> {
    let parsed = headers.iter().map(PageHeader::from_json).collect::<Tier2Result<Vec<_>>>()?;
    let first = parsed.first().ok_or_else(|| Tier2Error::proof("page carries no headers"))?;
    // (state before the next header to advance, index of that header, work of headers[0])
    let (mut state, rest, first_header_work) = match anchor {
        HeaderAnchor::Continue(prev) if first.height == prev.height => {
            if first.header.hash() != prev.block_hash {
                return Err(Tier2Error::proof("headers[0] differs from the previous page's verified tip"));
            }
            (prev.clone(), 1, U256::ZERO)
        }
        HeaderAnchor::Continue(prev) if first.height == prev.height + 1 => (prev.clone(), 0, U256::ZERO),
        HeaderAnchor::Continue(prev) => {
            return Err(Tier2Error::proof(format!(
                "headers[0].height {} does not continue the previous page tip {}",
                first.height, prev.height
            )))
        }
        HeaderAnchor::Checkpoint(cp) => {
            check_header_standalone(params, first.height, &first.header, first.auxpow.as_ref(), current_time, Some(pinned_genesis))
                .map_err(|e| hdr_err(first.height, e))?;
            let st = checkpoint_seed(cp, first)?;
            let w = st.chainwork;
            (st, 1, w)
        }
        HeaderAnchor::Unanchored => {
            check_header_standalone(params, first.height, &first.header, first.auxpow.as_ref(), current_time, Some(pinned_genesis))
                .map_err(|e| hdr_err(first.height, e))?;
            let epoch = unanchored_epoch_start(first.header.time);
            let st = HeaderChainState::seed(first.height, &first.header, epoch, vec![first.header.time]);
            let w = st.chainwork;
            (st, 1, w)
        }
    };
    let mut hashes = Vec::with_capacity(parsed.len());
    if rest == 1 {
        hashes.push(state.block_hash);
    }
    for h in &parsed[rest..] {
        let want = state.height + 1;
        if h.height != want {
            return Err(Tier2Error::proof(format!("header heights not contiguous: {} after {}", h.height, state.height)));
        }
        state.advance(params, &h.header, h.auxpow.as_ref(), current_time).map_err(|e| hdr_err(h.height, e))?;
        hashes.push(state.block_hash);
    }
    Ok(VerifiedHeaders { first_height: first.height, hashes, state, first_header_work, checkpoint_anchored: anchor.is_anchored() })
}
