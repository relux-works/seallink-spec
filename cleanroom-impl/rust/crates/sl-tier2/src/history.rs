//! Multi-page Tier-2 name-history sync: chains `seallink-tier2-name-history/1` pages from the
//! registration (or from genesis / an operator checkpoint) to a terminal page, carrying the
//! verified header state (each later page's `headers[0]` repeats or extends the previous page's
//! verified tip; MTP window, epoch start and cumulative work carry over), the name-UTXO cursor
//! (`next_cursor` → `cursor_*`) and the owner policy across cold rotations
//! (`next_cursor.owner_policy` → `cursor_owner_policy` / `expected_owner_policy`).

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

impl Tier2HistoryResult {
    /// The writer-verified name value at the end of the history (see
    /// [`Tier2PageResult::current_verified_value`]; pages without updates carry the previous
    /// state forward).
    pub fn current_verified_value(&self) -> Option<&Value> {
        let last = self.pages.iter().rev().find_map(|p| p.updates.last())?;
        last.owner_authored.then_some(&last.value)
    }
}

fn same(page: &Value, key: &str, want: &str, k: usize) -> Tier2Result<()> {
    if page.str_of(key) == Some(want) {
        Ok(())
    } else {
        Err(Tier2Error::proof(format!("page {k}: {key} differs from page 0")))
    }
}

/// Verify `pages` in order. `cfg.trusted_checkpoint` anchors the first page only; every later
/// page continues the previous page's verified header state. `cfg.minimum_chainwork` is checked
/// once, against the cumulative work. Every page but the last must have `has_more == true`; the
/// last must not. Per-page refusals keep their code, with `page <k>:` prefixed to the detail.
pub fn verify_tier2_name_history(pages: &[Value], expected_owner_policy: &Value, cfg: &Tier2Config) -> Tier2Result<Tier2HistoryResult> {
    if pages.is_empty() {
        return Err(Tier2Error::proof("no pages"));
    }
    let mut out: Vec<Tier2PageResult> = Vec::with_capacity(pages.len());
    let mut policy_json = expected_owner_policy.clone();
    for (k, page) in pages.iter().enumerate() {
        if let Some(prev) = out.last() {
            same(page, "name", &prev.name, k)?;
            same(page, "network", &prev.network, k)?;
            same(page, "genesis", &prev.genesis, k)?;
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
        let anchor = out.last().map(|p| &p.header_state);
        let r = verify_page(page, &policy_json, cfg, anchor, false).map_err(|e| Tier2Error::new(e.code, format!("page {k}: {}", e.detail)))?;
        let last = k + 1 == pages.len();
        if r.has_more == last {
            return Err(Tier2Error::proof(format!("page {k}: has_more must be {}", !last)));
        }
        out.push(r);
    }
    let last = out.last().expect("non-empty");
    let work = last.header_state.chainwork;
    if cfg.minimum_chainwork > 0 {
        let min = U256::from_decimal(&cfg.minimum_chainwork.to_string()).unwrap_or(U256::ZERO);
        if work < min {
            return Err(Tier2Error::proof(format!(
                "cumulative chain work {} < minimum_chainwork {}",
                work.to_decimal(),
                cfg.minimum_chainwork
            )));
        }
    }
    Ok(Tier2HistoryResult {
        owner_authored: out.iter().flat_map(|p| p.owner_authored.iter().copied()).collect(),
        final_owner_policy: last.final_owner_policy.clone(),
        verified_tip_height: last.verified_tip_height,
        cumulative_chainwork: work,
        pages: out,
    })
}
