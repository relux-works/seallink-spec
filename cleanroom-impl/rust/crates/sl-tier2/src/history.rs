//! Multi-page Tier-2 name-history sync: chains `seallink-tier2-name-history/1` pages from the
//! registration (or from genesis / an operator checkpoint) to a terminal page, carrying
//! header state (`next_header_checkpoint` → next page's checkpoint at its `headers[0]`), the
//! name-UTXO cursor (`next_cursor` → `cursor_*`) and the owner policy across cold rotations
//! (`next_cursor.owner_policy` → `cursor_owner_policy` / `expected_owner_policy`).

use crate::checkpoint::TrustedHeaderCheckpoint;
use crate::config::Tier2Config;
use crate::error::{Tier2Error, Tier2Result};
use crate::page::{verify_page, Tier2PageResult};
use sl_core::Value;
use sl_ledger::{ScriptPolicy, U256};

/// Verified multi-page history.
#[derive(Debug, Clone)]
pub struct Tier2HistoryResult {
    /// Per-page results, in order.
    pub pages: Vec<Tier2PageResult>,
    /// `owner_authored` of every update across all pages.
    pub owner_authored: Vec<bool>,
    /// Final owner policy of the terminal page (`None` after an unrevealed trailing rotation).
    pub final_owner_policy: Option<ScriptPolicy>,
    /// Height of the last verified header.
    pub verified_tip_height: u64,
    /// Cumulative chain work verified across the pages (each header counted once).
    pub cumulative_chainwork: U256,
}

/// Verify `pages` in order. `cfg.trusted_checkpoint` anchors the first page only; each later page
/// is anchored on the previous page's verified `next_header_checkpoint` (so its `headers[0]` is
/// the previous page's `headers[-1]`). `cfg.minimum_chainwork` is checked once, against the
/// cumulative work. Every page but the last must have `has_more == true`; the last must not.
pub fn verify_tier2_name_history(pages: &[Value], expected_owner_policy: &Value, cfg: &Tier2Config) -> Tier2Result<Tier2HistoryResult> {
    if pages.is_empty() {
        return Err(Tier2Error::proof("no pages"));
    }
    let mut out: Vec<Tier2PageResult> = Vec::with_capacity(pages.len());
    let mut policy_json = expected_owner_policy.clone();
    let mut work = U256::ZERO;
    for (k, page) in pages.iter().enumerate() {
        let mut pc = cfg.clone();
        if let Some(prev) = out.last() {
            pc.trusted_checkpoint = Some(prev.next_header_checkpoint.to_json());
            same(page, "name", &prev.name)?;
            same(page, "network", &prev.network)?;
            same(page, "genesis", &prev.genesis)?;
            let reg = page.get("registration");
            if reg.and_then(|r| r.str_of("txid")) != Some(prev.registration_txid.as_str())
                || reg.and_then(|r| r.u64_of("vout")) != Some(prev.registration_vout as u64)
            {
                return Err(Tier2Error::proof(format!("page {k}: registration differs from page 0")));
            }
            match &prev.next_cursor {
                Some(nc) => {
                    if page.str_of("cursor_txid") != Some(nc.txid.as_str())
                        || page.u64_of("cursor_vout") != Some(nc.vout as u64)
                        || page.u64_of("cursor_height") != Some(nc.height)
                    {
                        return Err(Tier2Error::proof(format!("page {k}: cursor != previous next_cursor")));
                    }
                    policy_json = nc.owner_policy.to_json();
                }
                None => {
                    if page.has("cursor_txid") {
                        return Err(Tier2Error::proof(format!("page {k}: cursor without a previous next_cursor")));
                    }
                }
            }
        }
        let r = verify_page(page, &policy_json, &pc, false).map_err(|e| Tier2Error::new(e.code, format!("page {k}: {}", e.detail)))?;
        let last = k + 1 == pages.len();
        if r.has_more == last {
            return Err(Tier2Error::proof(format!("page {k}: has_more must be {}", !last)));
        }
        work = if out.is_empty() { r.chainwork } else { work.saturating_add(&r.chainwork.wrapping_sub(&r.first_header_work)) };
        out.push(r);
    }
    if cfg.minimum_chainwork > 0 {
        let min = U256::from_decimal(&cfg.minimum_chainwork.to_string()).unwrap_or(U256::ZERO);
        if work < min {
            return Err(Tier2Error::proof("cumulative chain work below minimum_chainwork"));
        }
    }
    let last = out.last().expect("non-empty");
    Ok(Tier2HistoryResult {
        owner_authored: out.iter().flat_map(|p| p.owner_authored.iter().copied()).collect(),
        final_owner_policy: last.final_owner_policy.clone(),
        verified_tip_height: last.verified_tip_height,
        cumulative_chainwork: work,
        pages: out,
    })
}

fn same(page: &Value, key: &str, want: &str) -> Tier2Result<()> {
    if page.str_of(key) == Some(want) {
        Ok(())
    } else {
        Err(Tier2Error::proof(format!("page.{key} differs from page 0")))
    }
}

/// The checkpoint a caller should pin to verify the page following `r`.
pub fn checkpoint_after(r: &Tier2PageResult) -> TrustedHeaderCheckpoint {
    r.next_header_checkpoint.clone()
}
