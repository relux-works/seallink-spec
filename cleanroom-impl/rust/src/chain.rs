//! `ChainView` snapshot access, the consistent-observation checks of SPEC-02 §2.2/§4, and the
//! UTXO seal state machine of SPEC-02 §6.

use crate::hash::{hex, unhex};
use crate::json::Value;
use crate::script::{self, Frame};
use crate::verifier::{ledger_profile, Code, VCfg, FUTURE_BOUND_S, LAG};

pub struct Chain<'a> {
    pub v: &'a Value,
}

impl<'a> Chain<'a> {
    pub fn new(v: &'a Value) -> Chain<'a> {
        Chain { v }
    }
    pub fn tip_height(&self) -> u64 {
        self.v.u64_at("tip_height").unwrap_or(0)
    }
    pub fn tip_hash(&self) -> &str {
        self.v.str_at("tip_hash").unwrap_or("")
    }
    pub fn now(&self) -> u64 {
        self.v.u64_at("now").unwrap_or(0)
    }
    pub fn tx(&self, txid: &str) -> Option<&'a Value> {
        self.v.get("txs").and_then(|t| t.get(txid))
    }
    /// Confirmed height of a tx verified on the active chain (`blocks[block_hash] == height`
    /// whenever a `block_hash` hint is carried); `None` for unknown / mempool txs.
    pub fn confirmed_height(&self, txid: &str) -> Option<u64> {
        let tx = self.tx(txid)?;
        let h = tx.u64_at("confirmed_height")?;
        if let Some(bh) = tx.str_at("block_hash") {
            if self.v.get("blocks").and_then(|b| b.u64_at(bh)) != Some(h) {
                return None;
            }
        }
        if h > self.tip_height() {
            return None;
        }
        Some(h)
    }
    pub fn depth_of(&self, height: u64) -> u64 {
        self.tip_height().saturating_sub(height) + 1
    }
    pub fn output(&self, txid: &str, vout: u64) -> Option<&'a Value> {
        self.tx(txid)?.get("outputs")?.get(&vout.to_string())
    }
    /// Every known tx (confirmed or mempool) spending `(txid, vout)`.
    pub fn spenders(&self, txid: &str, vout: u64) -> Vec<(&'a str, &'a Value)> {
        let mut out: Vec<(&'a str, &'a Value)> = Vec::new();
        if let Some(Value::Obj(txs)) = self.v.get("txs") {
            for (id, tx) in txs {
                if let Some(ins) = tx.arr_at("inputs") {
                    if ins
                        .iter()
                        .any(|i| i.str_at("prev_txid") == Some(txid) && i.u64_at("prev_vout") == Some(vout))
                    {
                        out.push((id.as_str(), tx));
                    }
                }
            }
        }
        if let Some(sp) = self.output(txid, vout).and_then(|o| o.str_at("spent_by_txid")) {
            if !out.iter().any(|(id, _)| *id == sp) {
                if let Some((k, tx)) = self
                    .v
                    .get("txs")
                    .and_then(|t| t.as_obj())
                    .and_then(|t| t.get_key_value(sp))
                {
                    out.push((k.as_str(), tx));
                }
            }
        }
        out
    }
    /// Txid of the witnessed spend of `(txid, vout)`, when the view names one.
    pub fn spender_txid(&self, txid: &str, vout: u64) -> Option<&'a str> {
        self.output(txid, vout)
            .and_then(|o| o.str_at("spent_by_txid"))
            .or_else(|| self.spenders(txid, vout).first().map(|(id, _)| *id))
    }
    /// The output is marked spent (hint or absent from the UTXO set) even without a known tx.
    pub fn marked_spent(&self, txid: &str, vout: u64) -> bool {
        self.output(txid, vout)
            .map(|o| o.has("spent_by_txid") || o.bool_at("absent_from_utxo") == Some(true))
            .unwrap_or(false)
    }
    /// All SLNK candidate scripts of a tx with their value (`opreturn_hex` => value 0).
    pub fn opreturns(tx: &'a Value) -> Vec<(Vec<u8>, u64)> {
        let mut out = Vec::new();
        if let Some(h) = tx.str_at("opreturn_hex") {
            if let Some(b) = unhex(h) {
                if !b.is_empty() {
                    out.push((b, 0));
                }
            }
        }
        if let Some(l) = tx.arr_at("opreturns") {
            for o in l {
                if let Some(b) = o.str_at("script_pubkey_hex").and_then(unhex) {
                    out.push((b, o.u64_at("value_sat").unwrap_or(u64::MAX)));
                }
            }
        }
        if let Some(Value::Obj(outs)) = tx.get("outputs") {
            for o in outs.values() {
                if let Some(b) = o.str_at("script_pubkey_hex").and_then(unhex) {
                    if b.first() == Some(&0x6a) {
                        out.push((b, o.u64_at("value_sat").unwrap_or(0)));
                    }
                }
            }
        }
        out
    }
}

/// Exactly one zero-value SLNK frame of a tx (SPEC-02 §5.2 outer rule). `Ok(None)` when the tx
/// carries no SLNK output at all.
pub fn single_slnk_frame(cfg: &VCfg, tx: &Value) -> Result<Option<Frame>, Code> {
    let mut found: Option<Frame> = None;
    for (spk, value) in Chain::opreturns(tx) {
        if !script::is_slnk(&spk) {
            continue;
        }
        if found.is_some() || value != 0 {
            return Err("CHAIN_FRAME_INVALID");
        }
        found = Some(script::decode_opreturn(cfg.reg, &spk)?);
    }
    Ok(found)
}

fn tipref_eq(r: Option<&Value>, hash: &str, height: u64) -> bool {
    match r {
        Some(x) => x.str_at("hash") == Some(hash) && x.u64_at("height") == Some(height),
        None => false,
    }
}

fn check_bracket(cfg: &VCfg, c: &Value) -> Result<(), Code> {
    const V: Code = "CHAIN_OBSERVATION_VOID";
    let (hash, height) = match (c.str_at("tip_hash"), c.u64_at("tip_height")) {
        (Some(h), Some(n)) => (h, n),
        _ => return Err(V),
    };
    match c.get("observation_bracket") {
        Some(ob) if ob.is_obj() => {
            if ob.bool_at("consistent") != Some(true) {
                return Err(V);
            }
            if !tipref_eq(ob.get("start"), hash, height) || !tipref_eq(ob.get("end"), hash, height) {
                return Err(V);
            }
        }
        Some(_) => return Err(V),
        None => {
            if cfg.require_observation_bracket {
                return Err(V);
            }
        }
    }
    if let Some(rt) = c.get("rebracket_tip") {
        if !tipref_eq(Some(rt), hash, height) {
            return Err(V);
        }
    }
    Ok(())
}

fn check_health_and_peers(cfg: &VCfg, c: &Value) -> Result<(), Code> {
    // network / genesis pin + registered LedgerBindingProfile
    let net = c.str_at("network").unwrap_or("");
    if net != cfg.pinned_network || c.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) || ledger_profile(net).is_none() {
        return Err("CHAIN_MISMATCH");
    }
    const U: Code = "CHAIN_UNHEALTHY";
    let tip = c.u64_at("tip_height").ok_or(U)?;
    if c.bool_at("node_reachable") != Some(true) || c.bool_at("in_ibd") != Some(false) || c.bool_at("txindex") != Some(true) {
        return Err(U);
    }
    let best = c.u64_at("best_header_height").ok_or(U)?;
    if best.saturating_sub(tip) > LAG {
        return Err(U);
    }
    let peers = c.arr_at("comparison_peers").ok_or(U)?;
    let mut healthy = 0;
    let mut disagree = false;
    for p in peers {
        if p.bool_at("healthy") != Some(true) {
            continue;
        }
        let (h, hash) = match (p.u64_at("height"), p.str_at("hash_at_tip")) {
            (Some(h), Some(x)) if crate::hash::is_hex64(x) => (h, x),
            _ => return Err(U),
        };
        healthy += 1;
        if h > tip || hash != c.str_at("tip_hash").unwrap_or("") {
            disagree = true;
        }
    }
    if healthy == 0 {
        return Err(U);
    }
    if disagree {
        return Err("CHAIN_NODE_DISAGREEMENT");
    }
    Ok(())
}

fn check_clock_and_age(cfg: &VCfg, c: &Value, now: u64, header_time: u64, first_sight: u64, risk_class: u64) -> Result<(), Code> {
    const E: Code = "CHAIN_CLOCK_ERROR";
    let wm = c.u64_at("clock_watermark").ok_or(E)?;
    if now < wm {
        return Err(E);
    }
    if header_time > now && header_time - now > FUTURE_BOUND_S {
        return Err(E);
    }
    let is_regtest = cfg.profile().map(|p| p.is_regtest).unwrap_or(false);
    if !is_regtest && c.str_at("clock_source").map(|s| s.starts_with("regtest")).unwrap_or(false) {
        return Err(E);
    }
    let age = now.saturating_sub(header_time).max(now.saturating_sub(first_sight));
    if age > cfg.tip_age_cutoff(risk_class) {
        return Err("CHAIN_TIP_STALE");
    }
    Ok(())
}

/// One consistent observation (SPEC-02 §4 items 1–3), in the order
/// VOID -> MISMATCH -> UNHEALTHY -> NODE_DISAGREEMENT -> CLOCK_ERROR -> TIP_STALE.
pub fn check_chain_observation(cfg: &VCfg, c: &Value, risk_class: u64) -> Result<(), Code> {
    check_bracket(cfg, c)?;
    check_health_and_peers(cfg, c)?;
    const E: Code = "CHAIN_CLOCK_ERROR";
    let now = c.u64_at("now").ok_or(E)?;
    let fs = c.u64_at("tip_first_sight").ok_or(E)?;
    let ht = c.u64_at("tip_header_time").ok_or(E)?;
    check_clock_and_age(cfg, c, now, ht, fs, risk_class)
}

/// Pre-effect recheck over `rebracket_tip` (unified decision clock).
pub fn check_rebracket(cfg: &VCfg, c: &Value, risk_class: u64) -> Result<(), Code> {
    check_bracket(cfg, c)?;
    let rt = match c.get("rebracket_tip") {
        Some(r) => r,
        None => return Err("CHAIN_OBSERVATION_VOID"),
    };
    check_health_and_peers(cfg, c)?;
    const E: Code = "CHAIN_CLOCK_ERROR";
    let now = rt.u64_at("now").or(c.u64_at("now")).ok_or(E)?;
    let ht = rt.u64_at("header_time").or(c.u64_at("tip_header_time")).ok_or(E)?;
    let fs = rt.u64_at("first_sight").or(c.u64_at("tip_first_sight")).ok_or(E)?;
    check_clock_and_age(cfg, c, now, ht, fs, risk_class)
}

/// The decision clock of a snapshot: `rebracket_tip.now` when a recheck was taken, else `now`.
pub fn decision_now(c: &Value) -> u64 {
    c.path_u64("rebracket_tip.now").or(c.u64_at("now")).unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq)]
pub enum SealState {
    Unspent,
    /// Spent / absent from UTXO: caller writes the durable closure.
    Revoked,
}

/// Creation-side checks shared by all seal kinds. Returns the on-chain output.
fn seal_creation<'a>(cfg: &VCfg, ch: &Chain<'a>, seal: &Value, required_depth: u64) -> Result<&'a Value, Code> {
    let comp = script::compile_policy(seal.get("script_policy").unwrap_or(&Value::Null)).map_err(|_| "CHAIN_SCRIPT_UNSUPPORTED")?;
    let txid = seal.str_at("txid").ok_or("SEAL_UNAVAILABLE")?;
    let vout = seal.u64_at("vout").ok_or("SEAL_UNAVAILABLE")?;
    let h = ch.confirmed_height(txid).ok_or("SEAL_UNAVAILABLE")?;
    let eff = required_depth.max(cfg.operator_min_depth).max(1);
    if ch.depth_of(h) < eff {
        return Err("SEAL_UNAVAILABLE");
    }
    let out = ch.output(txid, vout).ok_or("SEAL_UNAVAILABLE")?;
    let spk = out.str_at("script_pubkey_hex").and_then(unhex).ok_or("SEAL_UNAVAILABLE")?;
    if script::trailing_spk(&spk) != comp.script_pubkey {
        return Err("SEAL_UNAVAILABLE");
    }
    Ok(out)
}

/// Standard revocable seal (SPEC-02 §6.1). `Ok(Revoked)` means SEAL_SPENT with closure due.
pub fn seal_state(cfg: &VCfg, c: &Value, seal: &Value, required_depth: u64) -> Result<SealState, Code> {
    let ch = Chain::new(c);
    seal_creation(cfg, &ch, seal, required_depth)?;
    let txid = seal.str_at("txid").unwrap();
    let vout = seal.u64_at("vout").unwrap();
    if !ch.spenders(txid, vout).is_empty() || ch.marked_spent(txid, vout) {
        return Ok(SealState::Revoked);
    }
    Ok(SealState::Unspent)
}

#[derive(Debug, Clone, PartialEq)]
pub enum SingleUse {
    /// branch 0 + matching 0x11, confirmed at >= effective depth.
    ReadyOnce { use_txid: String },
    /// Closing revoke (issuer branch / no valid 0x11 / absent with unknown branch).
    Revoked,
    /// Foreign or mismatched 0x11 presentation: SEAL_SPENT without closure.
    RevokedNonClosing,
}

/// Single-use seal attribution (SPEC-02 §6.2).
pub fn single_use_state(
    cfg: &VCfg,
    c: &Value,
    seal: &Value,
    use_txid: Option<&str>,
    invocation_content_addr: &str,
    required_depth: u64,
) -> Result<SingleUse, Code> {
    let ch = Chain::new(c);
    let pol = seal.get("script_policy").unwrap_or(&Value::Null);
    let comp = script::compile_policy(pol).map_err(|_| "CHAIN_SCRIPT_UNSUPPORTED")?;
    if pol.str_at("template") != Some("single_use_1_of_2") {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    seal_creation(cfg, &ch, seal, required_depth)?;
    let txid = seal.str_at("txid").unwrap();
    let vout = seal.u64_at("vout").unwrap();
    let spenders = ch.spenders(txid, vout);
    if spenders.is_empty() {
        if ch.marked_spent(txid, vout) {
            return Ok(SingleUse::Revoked);
        }
        return Err("SEAL_UNAVAILABLE"); // awaiting grantee spend
    }
    let (sid, stx) = spenders[0];
    // branch attribution from the witness of the spending input
    let input = stx.arr_at("inputs").and_then(|ins| {
        ins.iter()
            .find(|i| i.str_at("prev_txid") == Some(txid) && i.u64_at("prev_vout") == Some(vout))
    });
    let wit: Vec<Vec<u8>> = input
        .and_then(|i| i.arr_at("witness"))
        .map(|w| w.iter().filter_map(|x| x.as_str().and_then(unhex)).collect())
        .unwrap_or_default();
    let grantee_branch = wit.len() == 3
        && wit[2] == comp.witness_script
        && wit[1].is_empty()
        && wit[0].last() == Some(&0x01)
        && crate::crypto::parse_der_bip66(&wit[0][..wit[0].len() - 1]).is_some();
    if !grantee_branch {
        return Ok(SingleUse::Revoked);
    }
    let frame = match single_slnk_frame(cfg, stx) {
        Ok(Some(f)) => f,
        _ => return Ok(SingleUse::Revoked),
    };
    let commitment = match frame {
        Frame::Known {
            action: 0x11,
            commitment,
            ..
        } => hex(&commitment),
        _ => return Ok(SingleUse::Revoked),
    };
    if commitment != invocation_content_addr || use_txid.map(|u| u != sid).unwrap_or(false) {
        return Ok(SingleUse::RevokedNonClosing);
    }
    let eff = required_depth.max(cfg.operator_min_depth).max(1);
    match ch.confirmed_height(sid) {
        Some(h) if ch.depth_of(h) >= eff => Ok(SingleUse::ReadyOnce {
            use_txid: sid.to_string(),
        }),
        _ => Err("CHAIN_DEPTH_INSUFFICIENT"),
    }
}
