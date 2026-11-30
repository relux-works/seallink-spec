//! `verify_tier2_name_history_page`: one `seallink-tier2-name-history/1` page (PROFILE-artifact
//! §3, `SL-ARTF-005` / `SL-ARTF-006`).
//!
//! Refusal order (first failure wins):
//! 1. SPEC-01 §7 wire pipeline of the page ([`crate::wire`]): `WIRE_*`, `ACTION_UNSUPPORTED`
//!    (module gate), `CHAIN_SCRIPT_UNSUPPORTED` (Step 9b policies).
//! 2. Network binding (`CHAIN_MISMATCH`): registered Namecoin Tier-2 network, `page.network ==
//!    pinned_network`, `page.genesis == pinned_genesis`.
//! 3. `expected_owner_policy`: valid `OwnerScriptPolicy` (`CHAIN_SCRIPT_UNSUPPORTED` / `WIRE_KEY`)
//!    of `kind ∈ {"key", "multisig"}` (`CHAIN_SCRIPT_UNSUPPORTED`).
//! 4. Everything else refuses `TICKET_PROOF_INVALID` (except `ORIGIN_STATUS_INCOMPLETE` for
//!    critical forward-only / unresolved `0x13` frames): checkpoint schema, mandatory non-regtest
//!    anchoring and clock, `len(updates) <= limit`, cursor policy, header chain, update chain,
//!    liveness at the verified tip, `next_cursor` / `final_owner_policy` / `next_header_checkpoint`
//!    consistency, minimum chain work.

use crate::checkpoint::TrustedHeaderCheckpoint;
use crate::config::Tier2Config;
use crate::error::{Tier2Error, Tier2Result};
use crate::headers::{verify_headers, HeaderAnchor, VerifiedHeaders};
use crate::updates::{compromise_breaks, voluntary_rebinds, walk_updates, ChainStart, VerifiedUpdate, WalkInput};
use crate::wire::check_page_wire;
use sl_core::{codes, Value};
use sl_ledger::hashes::{hash_from_display_hex, hash_to_display_hex};
use sl_ledger::{namecoin_binding_profile, HeaderChainState, NamecoinParams, ScriptPolicy, U256};

/// A `next_cursor` (or the page's own cursor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier2Cursor {
    /// Confirmation height of the cursor name output.
    pub height: u64,
    /// Cursor txid (display hex).
    pub txid: String,
    /// Cursor output index.
    pub vout: u32,
    /// Owner policy controlling the cursor output.
    pub owner_policy: ScriptPolicy,
}

impl Tier2Cursor {
    fn from_json(v: &Value) -> Tier2Result<Tier2Cursor> {
        let bad = || Tier2Error::proof("malformed next_cursor");
        Ok(Tier2Cursor {
            height: v.u64_of("height").ok_or_else(bad)?,
            txid: v.str_of("txid").ok_or_else(bad)?.to_string(),
            vout: v.u64_of("vout").and_then(|x| u32::try_from(x).ok()).ok_or_else(bad)?,
            owner_policy: ScriptPolicy::from_json(v.get("owner_policy").ok_or_else(bad)?)
                .map_err(|e| Tier2Error::proof(e.detail))?,
        })
    }
}

/// Verified content of one page.
#[derive(Debug, Clone)]
pub struct Tier2PageResult {
    /// `page.network`.
    pub network: String,
    /// `page.genesis` (display hex).
    pub genesis: String,
    /// `page.name`.
    pub name: String,
    /// `page.registration.txid` (display hex).
    pub registration_txid: String,
    /// `page.registration.vout`.
    pub registration_vout: u32,
    /// `page.has_more`.
    pub has_more: bool,
    /// Height of the last verified header (prefix authenticity bound, PROFILE-artifact §3.1).
    pub verified_tip_height: u64,
    /// Hash of the last verified header (display hex).
    pub verified_tip_hash: String,
    /// Verified chain work: of every header on the page (including `headers[0]`), or cumulative
    /// across pages when the page continued a previous page's [`HeaderChainState`].
    pub chainwork: U256,
    /// Verified header-chain state at `headers[-1]` (continue the next page from it).
    pub header_state: HeaderChainState,
    /// Verified header state at `headers[-1]` (always computed; equals a supplied
    /// `next_header_checkpoint`).
    pub next_header_checkpoint: TrustedHeaderCheckpoint,
    /// Verified updates, in order.
    pub updates: Vec<VerifiedUpdate>,
    /// `owner_authored` of every update, in order.
    pub owner_authored: Vec<bool>,
    /// Verified `next_cursor` (pages with `has_more == true` that carry one).
    pub next_cursor: Option<Tier2Cursor>,
    /// Owner policy controlling the latest name output after this page: `next_cursor.owner_policy`
    /// on a continuing page, the resulting `final_owner_policy` on a terminal page.
    pub next_cursor_owner_policy: Option<ScriptPolicy>,
    /// Terminal pages: the verified final owner policy — the supplied `final_owner_policy`, else
    /// the tracked policy, else `None` when the page ends on an unrevealed rotation (never the
    /// stale pre-rotation policy). Always `None` when `has_more == true`.
    pub final_owner_policy: Option<ScriptPolicy>,
    /// Trailing `scriptPubKey` of the latest name output.
    pub current_script_pubkey: Vec<u8>,
    /// Height of the latest name operation known after this page (last update, else cursor).
    pub last_name_op_height: Option<u64>,
    /// First height at which the name is expired (`last_name_op_height + name_expiry_blocks`).
    pub expires_at_height: Option<u64>,
    /// Owner-authored `0x0b` frames as `(update height, h_c)`.
    pub compromise_breaks: Vec<(u64, u64)>,
    /// Heights of surfaced owner-authored `0x13 VOLUNTARY_REBIND` frames (only with
    /// `allow_unresolved_voluntary_rebind`).
    pub voluntary_rebinds: Vec<u64>,
}

impl Tier2PageResult {
    /// The name value in effect after this page when it is writer-verified: the last update's
    /// value iff that update is `owner_authored` (`SL-LDGR-007`: a registrar-funded registration,
    /// a non-`SIGHASH_ALL` update or a transfer leaves the value unverified until the owner's next
    /// clean self-update). `None` when the page has no update or the value is unverified.
    pub fn current_verified_value(&self) -> Option<&Value> {
        self.updates.last().filter(|u| u.owner_authored).map(|u| &u.value)
    }
}

/// Parse and validate the operator's expected owner policy (`OwnerScriptPolicy`, Tier-2 scope).
pub fn parse_expected_owner_policy(v: &Value) -> Tier2Result<ScriptPolicy> {
    let p = ScriptPolicy::from_json(v).map_err(Tier2Error::from_ledger)?;
    if !p.is_owner_policy() || !p.is_tier2_supported() {
        return Err(Tier2Error::new(
            codes::CHAIN_SCRIPT_UNSUPPORTED,
            format!("Tier-2 SPV is scoped to owner_policy.kind key/multisig, got {}", p.kind()),
        ));
    }
    Ok(p)
}

/// Network binding (`CHAIN_MISMATCH`): returns the Namecoin parameters and the pinned genesis.
fn bind_network(page: &Value, cfg: &Tier2Config) -> Tier2Result<(NamecoinParams, [u8; 32])> {
    let profile = namecoin_binding_profile(&cfg.pinned_network)
        .filter(|p| p.supports_namecoin_tier2_spv)
        .ok_or_else(|| Tier2Error::chain_mismatch(format!("no Namecoin Tier-2 profile for {:?}", cfg.pinned_network)))?;
    let params = NamecoinParams::for_network(profile.network)
        .ok_or_else(|| Tier2Error::chain_mismatch("no Namecoin consensus parameters"))?;
    let network = page.str_of("network").unwrap_or_default();
    if network != cfg.pinned_network {
        return Err(Tier2Error::chain_mismatch(format!("page.network {network:?} != pinned {:?}", cfg.pinned_network)));
    }
    let pinned = cfg.pinned_genesis.to_ascii_lowercase();
    if let Some(g) = profile.genesis_hex {
        if pinned != g {
            return Err(Tier2Error::chain_mismatch("pinned_genesis is not the registered genesis of this network"));
        }
    }
    let pinned_hash = hash_from_display_hex(&pinned).ok_or_else(|| Tier2Error::chain_mismatch("pinned_genesis is not 64-hex"))?;
    if page.str_of("genesis").unwrap_or_default() != pinned {
        return Err(Tier2Error::chain_mismatch("page.genesis != pinned_genesis"));
    }
    Ok((params, pinned_hash))
}

fn page_cursor(page: &Value) -> Tier2Result<Option<(String, u32, u64)>> {
    match page.str_of("cursor_txid") {
        None => Ok(None),
        Some(t) => {
            let vout = page.u64_of("cursor_vout").and_then(|x| u32::try_from(x).ok());
            let height = page.u64_of("cursor_height");
            match (vout, height) {
                (Some(v), Some(h)) => Ok(Some((t.to_string(), v, h))),
                _ => Err(Tier2Error::proof("incomplete cursor")),
            }
        }
    }
}

/// Verify one `seallink-tier2-name-history/1` page against the operator's
/// `expected_owner_policy` (the policy pinned for the starting name output: the registration's
/// owner on the first page, the previous page's `next_cursor.owner_policy` on a continuation page).
pub fn verify_tier2_name_history_page(page: &Value, expected_owner_policy: &Value, cfg: &Tier2Config) -> Tier2Result<Tier2PageResult> {
    verify_page(page, expected_owner_policy, cfg, None, true)
}

/// [`verify_tier2_name_history_page`] for multi-page callers: `continue_from` anchors
/// `headers[0]` on the previous page's verified tip (instead of `cfg.trusted_checkpoint`), and
/// `enforce_min_work == false` defers the `minimum_chainwork` comparison (the threshold still
/// satisfies the genesis-sync anchoring rule).
pub(crate) fn verify_page(
    page: &Value,
    expected_owner_policy: &Value,
    cfg: &Tier2Config,
    continue_from: Option<&HeaderChainState>,
    enforce_min_work: bool,
) -> Tier2Result<Tier2PageResult> {
    // SPEC-GAP T2-G12: refusal precedence wire -> network -> expected policy -> proof checks.
    check_page_wire(page, &cfg.enabled_modules)?;
    let (params, pinned_genesis) = bind_network(page, cfg)?;
    let expected = parse_expected_owner_policy(expected_owner_policy)?;
    let checkpoint = cfg.trusted_checkpoint.as_ref().map(TrustedHeaderCheckpoint::from_json).transpose()?;
    let headers = page.arr_of("headers");
    let first_height = headers.first().and_then(|h| h.u64_of("height")).ok_or_else(|| Tier2Error::proof("no headers"))?;
    // Unconditional non-regtest anchoring (keyed on the profile, never on the network string).
    if !params.is_regtest() {
        if cfg.current_time.is_none() {
            return Err(Tier2Error::proof("current_time is mandatory on non-regtest networks"));
        }
        let genesis_sync = first_height == 0 && cfg.minimum_chainwork > 0;
        if checkpoint.is_none() && continue_from.is_none() && !genesis_sync {
            return Err(Tier2Error::proof(
                "non-regtest Tier-2 SPV needs a trusted_checkpoint (or a non-zero minimum_chainwork from genesis)",
            ));
        }
    }
    let updates = page.arr_of("updates");
    // SPEC-GAP T2-G11: `limit` bounds len(updates).
    let limit = page.u64_of("limit").unwrap_or(0);
    if updates.len() as u64 > limit {
        return Err(Tier2Error::proof(format!("len(updates) {} > limit {limit}", updates.len())));
    }
    let cursor = page_cursor(page)?;
    let start_policy = match page.get("cursor_owner_policy") {
        Some(cp) => {
            let cp = ScriptPolicy::from_json(cp).map_err(|e| Tier2Error::proof(e.detail))?;
            // SPEC-GAP T2-G2: cursor_owner_policy must equal the operator's expected_owner_policy.
            if cp != expected {
                return Err(Tier2Error::proof("cursor_owner_policy != expected_owner_policy"));
            }
            cp
        }
        None => expected.clone(),
    };
    let anchor = match (continue_from, &checkpoint) {
        (Some(st), _) => HeaderAnchor::Continue(st),
        (None, Some(cp)) => HeaderAnchor::Checkpoint(cp),
        (None, None) => HeaderAnchor::Unanchored,
    };
    let vh: VerifiedHeaders = verify_headers(&params, headers, anchor, cfg.current_time, &pinned_genesis)?;
    let start = match &cursor {
        Some((t, v, h)) => ChainStart::Cursor {
            txid: hash_from_display_hex(t).ok_or_else(|| Tier2Error::proof("cursor_txid"))?,
            vout: *v,
            height: *h,
        },
        None => {
            let r = page.get("registration").ok_or_else(|| Tier2Error::proof("registration"))?;
            ChainStart::Registration {
                txid: r.str_of("txid").and_then(hash_from_display_hex).ok_or_else(|| Tier2Error::proof("registration.txid"))?,
                vout: r.u64_of("vout").and_then(|x| u32::try_from(x).ok()).ok_or_else(|| Tier2Error::proof("registration.vout"))?,
            }
        }
    };
    let name = page.str_of("name").unwrap_or_default();
    let walk = walk_updates(
        updates,
        &WalkInput {
            params: &params,
            name: name.as_bytes(),
            start,
            start_policy,
            headers: &vh,
            allow_unresolved_voluntary_rebind: cfg.allow_unresolved_voluntary_rebind,
        },
    )?;
    // Liveness at the verified tip (SPEC-02 §2.1: live at H iff H < h + D).
    // SPEC-GAP T2-G1: the name must be live at headers[-1] (also on header-only pages).
    let last_name_op_height = walk.updates.last().map(|u| u.block_height).or(cursor.as_ref().map(|c| c.2));
    let expires_at_height = last_name_op_height.map(|h| h.saturating_add(params.name_expiry_blocks));
    if let Some(exp) = expires_at_height {
        if vh.tip_height() >= exp {
            return Err(Tier2Error::proof(format!(
                "name expired at verified tip {} (last operation {:?}, expiry height {exp})",
                vh.tip_height(),
                last_name_op_height
            )));
        }
    }
    // next_cursor / final_owner_policy.
    let has_more = page.bool_of("has_more").unwrap_or(false);
    let cur_spk = walk.current_script_pubkey.clone();
    // SPEC-GAP T2-G9: result owner-policy fields (next_cursor / final_owner_policy / None).
    let (next_cursor, final_owner_policy) = if has_more {
        let nc = match page.get("next_cursor") {
            None => None,
            Some(ncv) => {
                let nc = Tier2Cursor::from_json(ncv)?;
                let (h, t, v) = match (walk.updates.last(), &cursor) {
                    (Some(u), _) => (u.block_height, u.txid.clone(), u.name_vout),
                    (None, Some((t, v, h))) => (*h, t.clone(), *v),
                    (None, None) => return Err(Tier2Error::proof("next_cursor on a page with no name output")),
                };
                if nc.height != h || nc.txid != t || nc.vout != v {
                    return Err(Tier2Error::proof("next_cursor does not point at the page's latest name output"));
                }
                if nc.owner_policy.script_pubkey() != cur_spk {
                    return Err(Tier2Error::proof("next_cursor.owner_policy does not compile to the latest name output"));
                }
                Some(nc)
            }
        };
        (nc, None)
    } else {
        let fop = match page.get("final_owner_policy") {
            Some(f) => {
                let f = ScriptPolicy::from_json(f).map_err(|e| Tier2Error::proof(e.detail))?;
                if f.script_pubkey() != cur_spk {
                    return Err(Tier2Error::proof("final_owner_policy does not compile to the latest name output"));
                }
                Some(f)
            }
            None => walk.current_policy.clone(),
        };
        (None, fop)
    };
    let next_cursor_owner_policy = match &next_cursor {
        Some(nc) => Some(nc.owner_policy.clone()),
        None if !has_more => final_owner_policy.clone(),
        None => None,
    };
    // next_header_checkpoint.
    let computed = TrustedHeaderCheckpoint::from_state(&vh.state);
    if let Some(claim) = page.get("next_header_checkpoint") {
        let claim = TrustedHeaderCheckpoint::from_json(claim)?;
        if !computed.matches_claim(&claim) {
            return Err(Tier2Error::proof("next_header_checkpoint differs from the verified header state at headers[-1]"));
        }
    }
    // Minimum chain work.
    // SPEC-GAP T2-G3: a non-zero minimum_chainwork is enforced on the work verified by the page.
    if enforce_min_work && cfg.minimum_chainwork > 0 {
        let min = U256::from_decimal(&cfg.minimum_chainwork.to_string()).unwrap_or(U256::ZERO);
        if vh.state.chainwork < min {
            return Err(Tier2Error::proof(format!(
                "verified chain work {} < minimum_chainwork {}",
                vh.state.chainwork.to_decimal(),
                cfg.minimum_chainwork
            )));
        }
    }
    let reg = page.get("registration");
    Ok(Tier2PageResult {
        network: cfg.pinned_network.clone(),
        genesis: page.str_of("genesis").unwrap_or_default().to_string(),
        name: name.to_string(),
        registration_txid: reg.and_then(|r| r.str_of("txid")).unwrap_or_default().to_string(),
        registration_vout: reg.and_then(|r| r.u64_of("vout")).unwrap_or(0) as u32,
        has_more,
        verified_tip_height: vh.tip_height(),
        verified_tip_hash: hash_to_display_hex(&vh.state.block_hash),
        chainwork: vh.state.chainwork,
        header_state: vh.state.clone(),
        next_header_checkpoint: computed,
        owner_authored: walk.updates.iter().map(|u| u.owner_authored).collect(),
        compromise_breaks: compromise_breaks(&walk.updates),
        voluntary_rebinds: voluntary_rebinds(&walk.updates),
        updates: walk.updates,
        next_cursor,
        next_cursor_owner_policy,
        final_owner_policy,
        current_script_pubkey: cur_spk,
        last_name_op_height,
        expires_at_height,
    })
}
