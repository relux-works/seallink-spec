//! `TrustedHeaderCheckpoint` (`schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint`):
//! the operator-pinned anchor of a Tier-2 header chain and the `next_header_checkpoint` carried
//! across header-only bridging pages (PROFILE-artifact §3).

use crate::error::{Tier2Error, Tier2Result};
use sl_core::{Map, Value};
use sl_ledger::hashes::{hash_from_display_hex, hash_to_display_hex};
use sl_ledger::HeaderChainState;

/// Schema reference of the checkpoint object.
pub const CHECKPOINT_SCHEMA: &str = "schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint";

/// A verified-header checkpoint `{height, block_hash, nbits_hex, epoch_start_time, recent_11_times?}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedHeaderCheckpoint {
    /// Header height.
    pub height: u64,
    /// Block hash (internal byte order).
    pub block_hash: [u8; 32],
    /// `nBits` of that header.
    pub nbits: u32,
    /// Retarget epoch start timestamp (see `SL-LEDGER-G8` in `sl-ledger`).
    pub epoch_start_time: u64,
    /// Up to 11 timestamps ending with this header's `nTime` (oldest first).
    pub recent_11_times: Option<Vec<u64>>,
}

impl TrustedHeaderCheckpoint {
    /// Parse and validate against the closed schema. A checkpoint is verifier configuration
    /// (or a page member already checked at Step 8), so any violation refuses
    /// `TICKET_PROOF_INVALID`.
    pub fn from_json(v: &Value) -> Tier2Result<TrustedHeaderCheckpoint> {
        sl_core::schemas()
            .validate(CHECKPOINT_SCHEMA, v)
            .map_err(|e| Tier2Error::proof(format!("invalid TrustedHeaderCheckpoint: {e}")))?;
        let u = |k: &str| v.u64_of(k).ok_or_else(|| Tier2Error::proof(format!("checkpoint.{k}")));
        let block_hash = v
            .str_of("block_hash")
            .and_then(hash_from_display_hex)
            .ok_or_else(|| Tier2Error::proof("checkpoint.block_hash"))?;
        let nbits = v
            .str_of("nbits_hex")
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .ok_or_else(|| Tier2Error::proof("checkpoint.nbits_hex"))?;
        let recent_11_times = match v.get("recent_11_times") {
            None => None,
            Some(a) => Some(
                a.as_array()
                    .ok_or_else(|| Tier2Error::proof("checkpoint.recent_11_times"))?
                    .iter()
                    .map(|t| t.as_u64().ok_or_else(|| Tier2Error::proof("checkpoint.recent_11_times item")))
                    .collect::<Tier2Result<Vec<u64>>>()?,
            ),
        };
        Ok(TrustedHeaderCheckpoint {
            height: u("height")?,
            block_hash,
            nbits,
            epoch_start_time: u("epoch_start_time")?,
            recent_11_times,
        })
    }

    /// Checkpoint at the tip of a verified header chain (always carrying `recent_11_times`).
    pub fn from_state(st: &HeaderChainState) -> TrustedHeaderCheckpoint {
        TrustedHeaderCheckpoint {
            height: st.height,
            block_hash: st.block_hash,
            nbits: st.bits,
            epoch_start_time: st.epoch_start_time,
            recent_11_times: Some(st.recent_times.iter().map(|t| *t as u64).collect()),
        }
    }

    /// Display-order `block_hash` hex.
    pub fn block_hash_hex(&self) -> String {
        hash_to_display_hex(&self.block_hash)
    }

    /// `nbits_hex` (8 lowercase hex digits, big-endian as in `getblockheader`).
    pub fn nbits_hex(&self) -> String {
        format!("{:08x}", self.nbits)
    }

    /// JSON object in schema member names.
    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("height", Value::from(self.height));
        o.insert("block_hash", Value::String(self.block_hash_hex()));
        o.insert("nbits_hex", Value::String(self.nbits_hex()));
        o.insert("epoch_start_time", Value::from(self.epoch_start_time));
        if let Some(r) = &self.recent_11_times {
            o.insert("recent_11_times", Value::Array(r.iter().map(|t| Value::from(*t)).collect()));
        }
        Value::Object(o)
    }

    /// Does a page-supplied `next_header_checkpoint` describe the verified tip `self`?
    /// `height`, `block_hash`, `nbits_hex` and `epoch_start_time` must be equal; a supplied
    /// `recent_11_times` must equal the same-length suffix of the verified window.
    // SPEC-GAP T2-G5: optional `recent_11_times` in a page's `next_header_checkpoint`.
    pub fn matches_claim(&self, claim: &TrustedHeaderCheckpoint) -> bool {
        if claim.height != self.height
            || claim.block_hash != self.block_hash
            || claim.nbits != self.nbits
            || claim.epoch_start_time != self.epoch_start_time
        {
            return false;
        }
        match (&claim.recent_11_times, &self.recent_11_times) {
            (None, _) => true,
            (Some(c), Some(v)) => c.len() <= v.len() && v[v.len() - c.len()..] == c[..],
            (Some(_), None) => false,
        }
    }
}
