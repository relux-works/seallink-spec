//! Consistent observation, multi-node health, clock and freshness (SPEC-02 §2.2, §4;
//! SPEC-06 §4 Step 4 order 4a–4f).

use crate::config::{max_tip_age_secs, ChainConfig};
use crate::view::{ChainView, TipRef};
use sl_core::{codes, Value};
use sl_journal::{refuse, RResult};
use sl_ledger::LedgerBindingProfile;

/// A successful observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub tip_height: u64,
    pub tip_hash: String,
    /// Decision clock (`now`, or `rebracket_tip.now` after a recheck).
    pub now: u64,
    /// `max(now - header_time, now - first_sight)` (saturating).
    pub tip_age: u64,
    pub profile: LedgerBindingProfile,
}

fn tip_ref_matches(r: &Value, hash: &str, height: u64) -> bool {
    r.str_of("hash") == Some(hash) && r.u64_of("height") == Some(height)
}

/// Step 4a: the snapshot bracket. `observation_bracket` must be an object with
/// `consistent == true` and `start == end == (tip_hash, tip_height)`; a present `rebracket_tip`
/// must also match the tip. A missing bracket refuses only when `require_observation_bracket`;
/// a present but void one always refuses (`CHAIN_OBSERVATION_VOID`).
pub fn check_bracket(view: &ChainView, cfg: &ChainConfig) -> RResult<()> {
    let void = |d: &str| refuse(codes::CHAIN_OBSERVATION_VOID, d.to_string());
    let (Some(hash), Some(height)) = (view.tip_hash.as_deref(), view.tip_height) else {
        return void("tip_hash / tip_height missing");
    };
    match view.observation_bracket() {
        None => {
            if cfg.require_observation_bracket {
                return void("observation_bracket missing");
            }
        }
        Some(b) => {
            if !b.is_object() {
                return void("observation_bracket is not an object");
            }
            if b.bool_of("consistent") != Some(true) {
                return void("observation_bracket.consistent != true");
            }
            let (Some(s), Some(e)) = (b.get("start").filter(|x| x.is_object()), b.get("end").filter(|x| x.is_object())) else {
                return void("observation_bracket start/end missing");
            };
            if s.str_of("hash") != e.str_of("hash") || s.u64_of("height") != e.u64_of("height") {
                return void("observation_bracket start != end (tip moved)");
            }
            if !tip_ref_matches(s, hash, height) {
                return void("observation_bracket != (tip_hash, tip_height)");
            }
        }
    }
    if let Some(r) = view.raw().get("rebracket_tip") {
        if !r.is_object() || !tip_ref_matches(r, hash, height) {
            return void("rebracket_tip != (tip_hash, tip_height)");
        }
    }
    Ok(())
}

/// Step 4b: registered `LedgerBindingProfile` and chain / genesis pin (`CHAIN_MISMATCH`).
pub fn check_binding(view: &ChainView, cfg: &ChainConfig) -> RResult<LedgerBindingProfile> {
    let Some(profile) = cfg.profile() else {
        return refuse(codes::CHAIN_MISMATCH, format!("no registered LedgerBindingProfile for pinned network {:?}", cfg.pinned_network));
    };
    if let Some(g) = profile.genesis_hex {
        if g != cfg.pinned_genesis {
            return refuse(codes::CHAIN_MISMATCH, "pinned genesis does not match the profile genesis");
        }
    }
    match view.network.as_deref() {
        Some(n) if n == cfg.pinned_network => {}
        n => return refuse(codes::CHAIN_MISMATCH, format!("chain network {n:?} != pinned {:?}", cfg.pinned_network)),
    }
    match view.genesis.as_deref() {
        Some(g) if g == cfg.pinned_genesis => {}
        g => return refuse(codes::CHAIN_MISMATCH, format!("chain genesis {g:?} != pinned")),
    }
    Ok(profile)
}

/// Step 4c (reading-node health, `CHAIN_UNHEALTHY`): `best_header_height`, `in_ibd`,
/// `txindex`, `node_reachable` and `tip_height` present with the right types,
/// `node_reachable && !in_ibd && txindex`, and `best_header_height - tip_height <= LAG`.
pub fn check_node_health(view: &ChainView, cfg: &ChainConfig) -> RResult<()> {
    let bad = |d: &str| refuse(codes::CHAIN_UNHEALTHY, d.to_string());
    let (Some(best), Some(ibd), Some(txi), Some(reach)) = (view.best_header_height, view.in_ibd, view.txindex, view.node_reachable) else {
        return bad("best_header_height / in_ibd / txindex / node_reachable missing or malformed");
    };
    let Some(tip) = view.tip_height else { return bad("tip_height missing") };
    if !reach {
        return bad("reading node unreachable");
    }
    if ibd {
        return bad("reading node in initial block download");
    }
    if !txi {
        return bad("reading node has no txindex");
    }
    if best.saturating_sub(tip) > cfg.lag_blocks {
        return bad("best_header_height - tip_height > LAG");
    }
    Ok(())
}

/// Read-only node precheck used by seal evaluation (`node_reachable`, `in_ibd`, `txindex`).
// SPEC-GAP CHAIN-G3
pub fn check_node_readable(view: &ChainView) -> RResult<()> {
    match (view.node_reachable, view.in_ibd, view.txindex) {
        (Some(true), Some(false), Some(true)) => Ok(()),
        _ => refuse(codes::CHAIN_UNHEALTHY, "reading node unreachable, syncing, or without txindex"),
    }
}

/// Step 4d: independent comparison peers. `comparison_peers` must be a non-empty array with at
/// least one healthy peer carrying a `uint53` `height` and a 64-hex `hash_at_tip`
/// (`CHAIN_UNHEALTHY`); any such healthy peer ahead of the tip or with a different hash vetoes
/// (`CHAIN_NODE_DISAGREEMENT`). Malformed healthy peers are not counted.
pub fn check_peers(view: &ChainView) -> RResult<()> {
    let Some(peers) = view.comparison_peers().and_then(Value::as_array).filter(|a| !a.is_empty()) else {
        return refuse(codes::CHAIN_UNHEALTHY, "comparison_peers missing or empty");
    };
    let (Some(tip), Some(tip_hash)) = (view.tip_height, view.tip_hash.as_deref()) else {
        return refuse(codes::CHAIN_UNHEALTHY, "tip missing");
    };
    let mut valid = 0;
    for p in peers {
        if p.bool_of("healthy") != Some(true) {
            continue;
        }
        let (Some(h), Some(hash)) = (p.u64_of("height").filter(|h| *h <= 9_007_199_254_740_991), p.str_of("hash_at_tip").filter(|s| sl_core::is_lower_hex(s, 64))) else {
            continue;
        };
        valid += 1;
        if h > tip || hash != tip_hash {
            return refuse(codes::CHAIN_NODE_DISAGREEMENT, format!("peer {:?} at {h}/{hash} disagrees with tip {tip}", p.str_of("id")));
        }
    }
    if valid == 0 {
        return refuse(codes::CHAIN_UNHEALTHY, "no healthy comparison peer with valid height and hash_at_tip");
    }
    Ok(())
}

/// Step 4e for one decision clock: `now`, `first_sight`, `clock_watermark` present,
/// `now >= clock_watermark`, `header_time - now <= S`, and no deterministic test clock on a
/// non-regtest profile (`CHAIN_CLOCK_ERROR`).
pub fn check_clock(view: &ChainView, cfg: &ChainConfig, profile: &LedgerBindingProfile, now: Option<u64>, header_time: Option<u64>, first_sight: Option<u64>) -> RResult<(u64, u64, u64)> {
    let err = |d: String| refuse(codes::CHAIN_CLOCK_ERROR, d);
    let (Some(now), Some(first), Some(wm)) = (now, first_sight, view.clock_watermark) else {
        return err("now / tip_first_sight / clock_watermark missing".into());
    };
    let Some(ht) = header_time else { return err("tip_header_time missing".into()) };
    if !profile.is_regtest && view.clock_source.as_deref() == Some("regtest_deterministic") {
        return err("deterministic test clock on a non-regtest profile".into());
    }
    if now < wm {
        return err(format!("clock regression: now {now} < watermark {wm}"));
    }
    if ht > now && ht - now > cfg.future_bound_secs {
        return err(format!("header time {ht} more than S ahead of now {now}"));
    }
    Ok((now, ht, first))
}

/// Step 4f: `tip_age = max(now - header_time, now - first_sight) <= cutoff(risk_class)`
/// (`CHAIN_TIP_STALE`).
pub fn check_freshness(now: u64, header_time: u64, first_sight: u64, risk_class: u64) -> RResult<u64> {
    let age = now.saturating_sub(header_time).max(now.saturating_sub(first_sight));
    let max = max_tip_age_secs(risk_class);
    if age > max {
        return refuse(codes::CHAIN_TIP_STALE, format!("tip_age {age}s > {max}s (risk class {risk_class})"));
    }
    Ok(age)
}

/// `check_chain_observation(chain, risk_class)`: Steps 4a–4f in strict order.
pub fn check_chain_observation(view: &ChainView, cfg: &ChainConfig, risk_class: u64) -> RResult<Observation> {
    check_bracket(view, cfg)?;
    let profile = check_binding(view, cfg)?;
    check_node_health(view, cfg)?;
    check_peers(view)?;
    let (now, ht, first) = check_clock(view, cfg, &profile, view.now, view.tip_header_time, view.tip_first_sight)?;
    let tip_age = check_freshness(now, ht, first, risk_class)?;
    Ok(Observation { tip_height: view.tip_height.unwrap_or(0), tip_hash: view.tip_hash.clone().unwrap_or_default(), now, tip_age, profile })
}

/// `check_rebracket(chain, risk_class)` (`pre_effect_recheck`, SPEC-02 §4 item 5): the
/// initial bracket must be intact (a voided bracket is never resurrected) and the closing
/// `rebracket_tip` must exist and match the tip (`CHAIN_OBSERVATION_VOID`); then health and
/// peers are re-verified and the clock / freshness checks run on the unified decision clock
/// `rebracket_tip.now` (with `header_time` / `first_sight` defaulting to the tip's), which must
/// not precede the initial `now` (`CHAIN_CLOCK_ERROR`).
pub fn check_rebracket(view: &ChainView, cfg: &ChainConfig, risk_class: u64) -> RResult<Observation> {
    let required = ChainConfig { require_observation_bracket: true, ..cfg.clone() };
    check_bracket(view, &required)?;
    let Some(rt) = view.rebracket_tip.clone() else {
        return refuse(codes::CHAIN_OBSERVATION_VOID, "rebracket_tip missing (closing bracket of pre_effect_recheck)");
    };
    let profile = check_binding(view, cfg)?;
    check_node_health(view, cfg)?;
    check_peers(view)?;
    // SPEC-GAP CHAIN-G14
    let TipRef { now, header_time, first_sight, .. } = rt;
    let now_r = now.or(view.now);
    if let (Some(n0), Some(n1)) = (view.now, now_r) {
        if n1 < n0 {
            return refuse(codes::CHAIN_CLOCK_ERROR, "recheck clock precedes the initial decision clock");
        }
    }
    let (now, ht, first) = check_clock(view, cfg, &profile, now_r, header_time.or(view.tip_header_time), first_sight.or(view.tip_first_sight))?;
    let tip_age = check_freshness(now, ht, first, risk_class)?;
    Ok(Observation { tip_height: view.tip_height.unwrap_or(0), tip_hash: view.tip_hash.clone().unwrap_or_default(), now, tip_age, profile })
}
