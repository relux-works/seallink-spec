//! Name resolution over `ChainView` lineages (SPEC-02 §3.2–§3.3, §5.2; SPEC-03 §1, §3.2).

use crate::chain::Chain;
use crate::hash::{hex, is_hex64, sha256, unhex};
use crate::journal::Journal;
use crate::json::{jcs, Map, Value};
use crate::script::{self, Frame};
use crate::verifier::{Code, VCfg};
use crate::wire;
use std::collections::BTreeSet;

/// One parsed confirmed (or mempool) name operation.
#[derive(Clone, Debug)]
pub struct Update {
    pub txid: String,
    pub vout: u64,
    pub height: u64,
    pub block_time: Option<u64>,
    pub op: String,
    /// Output owner policy as declared by the adapter (validated against the trailing script).
    pub owner_policy: Value,
    pub spk: Vec<u8>,
    pub value: Value,
    pub value_raw: Vec<u8>,
    /// The spend that created this update was signed by the previous output's owner policy
    /// with SIGHASH_ALL on every signature (for updates[0]: self-funded FIRSTUPDATE).
    pub prev_signed_all: bool,
    /// The value was written by the owner of THIS output (self-update / self-funded first).
    pub authored: bool,
    /// `writer_verified` state after this update.
    pub writer_verified: bool,
    pub frame: Option<Frame>,
    /// Raw 32-byte commitment of a well-formed frame (for 0x10 / 0x13 matching).
    pub frame_commitment: Option<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct Resolved {
    pub name: String,
    pub reg_txid: String,
    pub reg_vout: u64,
    pub updates: Vec<Update>,
    /// Index of the evaluated update (target).
    pub idx: usize,
    pub at_height: Option<u64>,
    pub eval_height: u64,
    /// Owner-authored `0x0b` compromise breaks anywhere in the confirmed lineage (retroactive by
    /// design): `(h_c, typed_digest, inclusion_height, name_input_txid, name_input_vout)`.
    pub breaks: Vec<(u64, [u8; 32], u64, String, u64)>,
    pub mempool: Vec<Update>,
    pub now: u64,
    pub tip: u64,
}

impl Resolved {
    pub fn target(&self) -> &Update {
        &self.updates[self.idx]
    }
    pub fn owner_policy(&self) -> &Value {
        &self.target().owner_policy
    }
    pub fn value(&self) -> &Value {
        &self.target().value
    }
    pub fn reg_key(&self) -> String {
        format!("{}:{}", self.reg_txid, self.reg_vout)
    }
    pub fn pin(&self) -> Value {
        let mut reg = Map::new();
        reg.insert("txid".into(), Value::s(&self.reg_txid));
        reg.insert("vout".into(), Value::Int(self.reg_vout));
        let mut m = Map::new();
        m.insert("name".into(), Value::s(&self.name));
        m.insert("owner_policy".into(), self.owner_policy().clone());
        m.insert("registration".into(), Value::Obj(reg));
        Value::Obj(m)
    }
    pub fn link_origin(&self) -> Option<&str> {
        self.value().path_str("link.origin")
    }
}

#[derive(Default, Clone)]
pub struct ResolveOpts<'a> {
    pub at_height: Option<u64>,
    pub expected_registration: Option<&'a Value>,
    pub expected_owner_policy: Option<&'a Value>,
    pub require_writer: bool,
    pub require_history: bool,
    /// A verified origin bundle resolves/cancels 0x13 frames for this lineage.
    pub rebind_resolved: bool,
    /// Skip the liveness (expiry) check (historical-existence lookups).
    pub skip_expiry: bool,
}

impl<'a> ResolveOpts<'a> {
    pub fn live() -> ResolveOpts<'a> {
        ResolveOpts {
            require_writer: true,
            require_history: true,
            ..Default::default()
        }
    }
}

fn policy_eq(a: &Value, b: &Value) -> bool {
    jcs(a) == jcs(b)
}

/// The 71 enumerated simple case-fold aliases of `link`, `m`, `nostr`.
fn casefold_aliases(cfg: &VCfg) -> BTreeSet<String> {
    cfg.reg
        .schemas
        .doc("name-value.schema.json")
        .and_then(|d| d.path("propertyNames.not.enum"))
        .and_then(|e| e.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default()
}

/// Canonical policy hash of a `link.<role>` entry: `SHA256(JCS({"m":1,"pks":[k]}))` or `p`.
pub fn role_policy_hash(entry: &Value) -> Option<String> {
    match entry {
        Value::Str(k) if is_hex64(k) => Some(hex(&sha256(&jcs(&one_of_one(k))))),
        Value::Obj(_) => entry.str_at("p").map(|s| s.to_string()),
        _ => None,
    }
}

pub fn one_of_one(k: &str) -> Value {
    let mut m = Map::new();
    m.insert("m".into(), Value::Int(1));
    m.insert("pks".into(), Value::Arr(vec![Value::s(k)]));
    Value::Obj(m)
}

pub const ROLES: [&str; 4] = ["cred", "grant", "notary", "release"];

fn policy_xcoords(policy: &Value) -> Vec<String> {
    script::compile_policy(policy)
        .map(|c| c.keys.iter().map(|k| hex(&k[1..])).collect())
        .unwrap_or_default()
}

/// SL-IDEN-003 disjointness over every key observable in a name value + its owner policy
/// (+ optional disclosed bip340 keys and expanded role-policy preimages).
pub fn disjointness_ok(value: &Value, owner_policy: &Value, extra_keys: &[String], preimages: &[(String, Value)]) -> bool {
    let mut seen: Vec<(String, String)> = Vec::new(); // (x, source)
    let mut add = |x: &str, src: &str, seen: &mut Vec<(String, String)>| -> bool {
        if seen.iter().any(|(k, s)| k == x && s != src) {
            return false;
        }
        if !seen.iter().any(|(k, s)| k == x && s == src) {
            seen.push((x.to_string(), src.to_string()));
        }
        true
    };
    for x in policy_xcoords(owner_policy) {
        if !add(&x, "owner", &mut seen) {
            return false;
        }
    }
    let mut hashes: Vec<String> = Vec::new();
    let mut dormant: Vec<String> = Vec::new();
    if let Some(link) = value.get("link") {
        for r in ROLES {
            if let Some(e) = link.get(r) {
                match e {
                    Value::Str(k) => {
                        if !add(k, r, &mut seen) {
                            return false;
                        }
                    }
                    Value::Obj(_) => {
                        if let Some(p) = e.str_at("p") {
                            dormant.push(p.to_string());
                            if let Some((_, pol)) = preimages.iter().find(|(role, _)| role == r) {
                                if let Some(pks) = pol.arr_at("pks") {
                                    for k in pks.iter().filter_map(|x| x.as_str()) {
                                        if !add(k, r, &mut seen) {
                                            return false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
                if let Some(h) = role_policy_hash(e) {
                    if hashes.contains(&h) {
                        return false;
                    }
                    hashes.push(h);
                }
            }
        }
    }
    match value.get("nostr") {
        Some(Value::Str(k)) => {
            if !add(k, "nostr", &mut seen) {
                return false;
            }
        }
        Some(n) => {
            if let Some(k) = n.path_str("names._") {
                if !add(k, "nostr", &mut seen) {
                    return false;
                }
            }
        }
        None => {}
    }
    for (i, k) in extra_keys.iter().enumerate() {
        if !add(k, &format!("disclosed{}", i), &mut seen) {
            return false;
        }
    }
    // no dormant/active {"p": H} may equal the 1-of-1 hash of any known key
    for (k, src) in &seen {
        let h = hex(&sha256(&jcs(&one_of_one(k))));
        if dormant.contains(&h) {
            // a role's own expanded 1-of-1 preimage is the same policy, not a collision
            let own = preimages.iter().any(|(role, pol)| {
                role == src && pol.arr_at("pks").map(|p| p.len() == 1).unwrap_or(false) && pol.u64_at("m") == Some(1)
            });
            if !own {
                return false;
            }
        }
    }
    true
}

/// Parse + validate a 520-byte name value (SPEC-03 §1).
pub fn parse_name_value(cfg: &VCfg, raw: &[u8], owner_policy: &Value) -> Result<Value, Code> {
    const E: Code = "NAME_VALUE_INVALID";
    if raw.len() > 520 {
        return Err(E);
    }
    let v = match wire::parse_canonical(raw, 520, false) {
        Ok(v) => v,
        Err("WIRE_DUPLICATE") => return Err("WIRE_DUPLICATE"),
        Err(_) => return Err(E),
    };
    let aliases = casefold_aliases(cfg);
    if let Value::Obj(o) = &v {
        if o.keys().any(|k| aliases.contains(k)) {
            return Err("WIRE_DUPLICATE");
        }
    }
    if wire::verify_fragment(cfg.reg, "schemas/name-value.schema.json", &v).is_err() {
        return Err(E);
    }
    if !disjointness_ok(&v, owner_policy, &[], &[]) {
        return Err(E);
    }
    Ok(v)
}

fn frame_of(cfg: &VCfg, u: &Value) -> Result<Option<(Frame, Option<[u8; 32]>)>, Code> {
    let mut found: Option<(Frame, Option<[u8; 32]>)> = None;
    for (spk, value) in Chain::opreturns(u) {
        if !script::is_slnk(&spk) {
            continue;
        }
        if found.is_some() || value != 0 {
            return Err("CHAIN_FRAME_INVALID");
        }
        let f = script::decode_opreturn(cfg.reg, &spk)?;
        let c = match &f {
            Frame::Known { commitment, .. } | Frame::Advisory { commitment, .. } => Some(*commitment),
            _ => None,
        };
        found = Some((f, c));
    }
    Ok(found)
}

struct RawUpd {
    spk: Vec<u8>,
    name: Vec<u8>,
    value_raw: Vec<u8>,
    op: &'static str,
}

fn parse_script(u: &Value, name: &str) -> Result<RawUpd, Code> {
    const E: Code = "CHAIN_SCRIPT_UNSUPPORTED";
    let hx = u.str_at("output_script_hex").ok_or(E)?;
    let b = unhex(hx).ok_or(E)?;
    let n = script::parse_name_output(&b)?;
    if n.op == "NAME_NEW" {
        return Err(E);
    }
    let nm = n.name.clone().unwrap_or_default();
    if nm != name.as_bytes() {
        return Err(E);
    }
    Ok(RawUpd {
        spk: n.trailing,
        name: nm,
        value_raw: n.value.unwrap_or_default(),
        op: n.op,
    })
}

/// Lineage selection. A LIVE lookup is about the name's current registration: a pin naming an
/// older (expired, since re-registered) registration is simply not the live owner. Historical
/// lookups may select any recorded registration of the name.
fn lineage<'a>(c: &'a Value, name: &str, expected_registration: Option<&Value>, live: bool) -> Result<&'a Value, Code> {
    let primary = c.get("names").and_then(|n| n.get(name));
    let others: Vec<&Value> = c
        .get("name_registrations")
        .and_then(|n| n.get(name))
        .and_then(|a| a.as_arr())
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    if primary.is_none() && others.is_empty() {
        return Err("NAME_NOT_FOUND");
    }
    match expected_registration {
        Some(er) => {
            let matches = |l: &&Value| l.get("registration").map(|r| policy_eq(r, er)).unwrap_or(false);
            if let Some(p) = primary.filter(|p| matches(p)) {
                return Ok(p);
            }
            if live && primary.is_some() {
                return Err("NAME_OWNER_MISMATCH");
            }
            others.into_iter().find(matches).ok_or("NAME_OWNER_MISMATCH")
        }
        None => primary.or_else(|| others.into_iter().last()).ok_or("NAME_NOT_FOUND"),
    }
}

/// Resolve a name at tip (or historically at `at_height`).
pub fn resolve_name(cfg: &VCfg, c: &Value, name: &str, o: &ResolveOpts) -> Result<Resolved, Code> {
    const H: Code = "NAME_HISTORY_UNAVAILABLE";
    if let Some(ep) = o.expected_owner_policy {
        script::compile_policy(ep).map_err(|_| "CHAIN_SCRIPT_UNSUPPORTED")?;
    }
    let rec = lineage(c, name, o.expected_registration, o.at_height.is_none())?;
    let reg = rec.get("registration").ok_or(H)?;
    let (reg_txid, reg_vout) = (reg.str_at("txid").ok_or(H)?.to_string(), reg.u64_at("vout").ok_or(H)?);
    if rec.bool_at("history_truncated") == Some(true) {
        return Err(H);
    }
    let all = rec.arr_at("updates").ok_or(H)?;
    let feh = rec.u64_at("first_error_height");
    // Updates at or beyond first_error_height are corrupt and unusable.
    let ups: Vec<&Value> = all
        .iter()
        .filter(|u| match (feh, u.u64_at("confirmed_height")) {
            (Some(f), Some(h)) => h < f,
            _ => true,
        })
        .collect();
    if ups.is_empty() {
        return Err(H);
    }
    if ups[0].str_at("txid") != Some(reg_txid.as_str()) || ups[0].u64_at("vout") != Some(reg_vout) {
        return Err(H);
    }
    if ups.len() as u64 > cfg.max_history_steps {
        return Err(H);
    }
    let tip = c.u64_at("tip_height").unwrap_or(0);
    if let (Some(f), Some(ah)) = (feh, o.at_height) {
        if ah >= f {
            return Err(H);
        }
    }
    if feh.is_some() && o.at_height.is_none() {
        return Err(H);
    }
    // evaluation index
    let idx = match o.at_height {
        Some(ah) => {
            let mut found = None;
            for (i, u) in ups.iter().enumerate() {
                if u.u64_at("confirmed_height").map(|h| h <= ah).unwrap_or(false) {
                    found = Some(i);
                }
            }
            found.ok_or(H)?
        }
        None => ups.len() - 1,
    };
    let eval_h = o.at_height.unwrap_or(tip);
    let mut out: Vec<Update> = Vec::new();
    let mut writer_verified = false;
    let mut breaks = Vec::new();
    let mut origins: BTreeSet<String> = BTreeSet::new();
    for (i, u) in ups.iter().enumerate().take(idx + 1) {
        let is_target = i == idx;
        let raw = match parse_script(u, name) {
            Ok(r) => r,
            Err(e) => return Err(if is_target { e } else { H }),
        };
        let height = u.u64_at("confirmed_height").ok_or(H)?;
        let pol = u.get("owner_policy").ok_or(H)?;
        let comp = match script::compile_policy(pol) {
            Ok(c) => c,
            Err(_) => return Err(if is_target { "CHAIN_SCRIPT_UNSUPPORTED" } else { H }),
        };
        if comp.script_pubkey != raw.spk {
            return Err(if is_target { "CHAIN_SCRIPT_UNSUPPORTED" } else { H });
        }
        let value = parse_name_value(cfg, &raw.value_raw, pol)?;
        // chain continuity + writer
        let (prev_signed_all, authored) = if i == 0 {
            let sf = u.bool_at("firstupdate_self_funded") == Some(true);
            (sf, sf)
        } else {
            let prev = &out[i - 1];
            let pi = u.get("prev_input").ok_or(H)?;
            if pi.str_at("txid") != Some(prev.txid.as_str()) || pi.u64_at("vout") != Some(prev.vout) {
                return Err(H);
            }
            let wp_ok = pi.get("witness_policy").map(|w| policy_eq(w, &prev.owner_policy)).unwrap_or(false);
            let sh = pi.arr_at("sighash_bytes").map(|a| !a.is_empty() && a.iter().all(|x| x.as_u64() == Some(1))).unwrap_or(false);
            let signed = wp_ok && sh;
            (signed, signed && policy_eq(pol, &prev.owner_policy))
        };
        if authored {
            writer_verified = true;
        } else {
            writer_verified = false;
        }
        // SLNK frames: outer + body checks always apply to owner-authored updates; frames in
        // non-SIGHASH_ALL / non-owner-authored transactions are completely inert.
        let mut frame = None;
        let mut frame_commitment = None;
        if prev_signed_all {
            match frame_of(cfg, u) {
                Ok(Some((f, c))) => {
                    match &f {
                        Frame::Known { action: 0x0b, h_c: Some(hc), commitment, .. } => {
                            if *hc > height {
                                return Err("CHAIN_FRAME_INVALID");
                            }
                            if i > 0 {
                                breaks.push((*hc, *commitment, height, out[i - 1].txid.clone(), out[i - 1].vout));
                            }
                        }
                        Frame::Known { action: 0x13, .. } => {
                            if !o.rebind_resolved {
                                return Err("ORIGIN_STATUS_INCOMPLETE");
                            }
                        }
                        Frame::CriticalForwardOnly { .. } => return Err("ORIGIN_STATUS_INCOMPLETE"),
                        _ => {}
                    }
                    frame = Some(f);
                    frame_commitment = c;
                }
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(oid) = value.path_str("link.origin") {
            origins.insert(oid.to_string());
        }
        out.push(Update {
            txid: u.str_at("txid").ok_or(H)?.to_string(),
            vout: u.u64_at("vout").ok_or(H)?,
            height,
            block_time: u.u64_at("block_time"),
            op: raw.op.to_string(),
            owner_policy: pol.clone(),
            spk: raw.spk,
            value,
            value_raw: raw.value_raw,
            prev_signed_all,
            authored,
            writer_verified,
            frame,
            frame_commitment,
        });
        let _ = raw.name;
    }
    if origins.len() > 1 {
        return Err("ORIGIN_UNVERIFIED");
    }
    // Lenient forward scan past the evaluation point: later frames never invalidate the
    // historical fact, except owner-authored 0x0b breaks whose cutoff h_c is retroactive.
    {
        let mut prev_pol = out[idx].owner_policy.clone();
        let mut prev_out = (out[idx].txid.clone(), out[idx].vout);
        for u in ups.iter().skip(idx + 1) {
            let pol = match u.get("owner_policy") {
                Some(p) => p.clone(),
                None => break,
            };
            let pi = u.get("prev_input");
            let linked = pi.map(|p| p.str_at("txid") == Some(prev_out.0.as_str()) && p.u64_at("vout") == Some(prev_out.1)).unwrap_or(false);
            let wp_ok = pi.and_then(|p| p.get("witness_policy")).map(|w| policy_eq(w, &prev_pol)).unwrap_or(false);
            let sh = pi
                .and_then(|p| p.arr_at("sighash_bytes"))
                .map(|a| !a.is_empty() && a.iter().all(|x| x.as_u64() == Some(1)))
                .unwrap_or(false);
            if linked && wp_ok && sh {
                if let (Ok(Some((Frame::Known { action: 0x0b, h_c: Some(hc), commitment, .. }, _))), Some(h)) =
                    (frame_of(cfg, u), u.u64_at("confirmed_height"))
                {
                    if hc <= h {
                        breaks.push((hc, commitment, h, prev_out.0.clone(), prev_out.1));
                    }
                }
            }
            prev_out = (u.str_at("txid").unwrap_or("").to_string(), u.u64_at("vout").unwrap_or(0));
            prev_pol = pol;
        }
    }
    // mempool updates (live only)
    let mut mempool = Vec::new();
    if o.at_height.is_none() {
        if let Some(mu) = rec.arr_at("mempool_updates") {
            for u in mu {
                if u.bool_at("unparseable") == Some(true) {
                    return Err(H);
                }
                let raw = parse_script(u, name)?;
                let pol = u.get("owner_policy").ok_or(H)?;
                let prev = out.last().unwrap();
                let pi = u.get("prev_input");
                let wp_ok = pi.and_then(|p| p.get("witness_policy")).map(|w| policy_eq(w, &prev.owner_policy)).unwrap_or(false);
                let sh = pi
                    .and_then(|p| p.arr_at("sighash_bytes"))
                    .map(|a| !a.is_empty() && a.iter().all(|x| x.as_u64() == Some(1)))
                    .unwrap_or(false);
                let signed = wp_ok && sh;
                let value = parse_name_value(cfg, &raw.value_raw, pol)?;
                mempool.push(Update {
                    txid: u.str_at("txid").unwrap_or("").to_string(),
                    vout: u.u64_at("vout").unwrap_or(0),
                    height: tip + 1,
                    block_time: None,
                    op: raw.op.to_string(),
                    owner_policy: pol.clone(),
                    spk: raw.spk,
                    value,
                    value_raw: raw.value_raw,
                    prev_signed_all: signed,
                    authored: signed && policy_eq(pol, &prev.owner_policy),
                    writer_verified: false,
                    frame: None,
                    frame_commitment: None,
                });
            }
        }
    }
    let res = Resolved {
        name: name.to_string(),
        reg_txid,
        reg_vout,
        updates: out,
        idx,
        at_height: o.at_height,
        eval_height: eval_h,
        breaks,
        mempool,
        now: c.u64_at("now").unwrap_or(0),
        tip,
    };
    // liveness
    if !o.skip_expiry {
        let d = cfg.profile().map(|p| p.name_expiry_blocks).unwrap_or(36000);
        if eval_h >= res.target().height + d {
            return Err("NAME_EXPIRED");
        }
    }
    if let Some(ep) = o.expected_owner_policy {
        if !policy_eq(ep, res.owner_policy()) {
            return Err("NAME_OWNER_MISMATCH");
        }
    }
    if o.require_writer && !res.target().writer_verified {
        return Err("NAME_WRITER_UNVERIFIED");
    }
    Ok(res)
}

/// Durable role-closure key (name, registration, role, policy hash).
pub fn role_closure_key(r: &Resolved, role: &str, policy_hash: &str) -> String {
    format!("role:{}:{}:{}:{}", r.name, r.reg_key(), role, policy_hash)
}

/// Resolve the authoritative `link.<role>` policy at the evaluation point and enforce
/// `recent_block`-to-tip continuity (SL-IDEN-004).
pub fn resolve_role_policy(
    cfg: &VCfg,
    r: &Resolved,
    role: &str,
    presented: Option<&Value>,
    recent_block_height: Option<u64>,
    journal: Option<&mut Journal>,
) -> Result<Value, Code> {
    let entry = r.value().get("link").and_then(|l| l.get(role));
    let entry = match entry {
        Some(e) => e,
        None => return Err("NAME_ROLE_CHANGED"),
    };
    let policy = match entry {
        Value::Str(k) => {
            let p = one_of_one(k);
            if let Some(pp) = presented {
                if !policy_eq(pp, &p) {
                    return Err("WIRE_SIGNATURE");
                }
            }
            p
        }
        Value::Obj(_) => {
            let h = entry.str_at("p").ok_or("NAME_VALUE_INVALID")?;
            let pp = presented.ok_or("WIRE_SIGNATURE")?;
            if hex(&sha256(&jcs(pp))) != h {
                return Err("WIRE_SIGNATURE");
            }
            pp.clone()
        }
        _ => return Err("NAME_VALUE_INVALID"),
    };
    let cur_hash = role_policy_hash(entry).ok_or("NAME_VALUE_INVALID")?;
    let mut journal = journal;
    if let Some(rb) = recent_block_height {
        let cur_owner = r.owner_policy();
        for u in r.updates.iter().take(r.idx + 1) {
            if u.height <= rb {
                continue;
            }
            if !policy_eq(&u.owner_policy, cur_owner) {
                return Err("NAME_OWNER_MISMATCH");
            }
            let uh = u.value.get("link").and_then(|l| l.get(role)).and_then(role_policy_hash);
            if uh.as_deref() != Some(cur_hash.as_str()) {
                return Err("NAME_ROLE_CHANGED");
            }
        }
        // the state AT recent_block must already carry the same owner + policy
        if let Some(base) = r.updates.iter().take(r.idx + 1).filter(|u| u.height <= rb).last() {
            if !policy_eq(&base.owner_policy, cur_owner) {
                return Err("NAME_OWNER_MISMATCH");
            }
            let bh = base.value.get("link").and_then(|l| l.get(role)).and_then(role_policy_hash);
            if bh.as_deref() != Some(cur_hash.as_str()) {
                if let Some(j) = journal.as_deref_mut() {
                    j.close_role(cfg, r, role, bh.as_deref().unwrap_or(""), "NAME_ROLE_CHANGED", None, Some(r.target().height))?;
                }
                return Err("NAME_ROLE_CHANGED");
            }
        }
    }
    // owner-authored mempool change/removal of the role accelerates revocation
    for m in &r.mempool {
        if !m.prev_signed_all {
            continue;
        }
        let mh = m.value.get("link").and_then(|l| l.get(role)).and_then(role_policy_hash);
        if mh.as_deref() != Some(cur_hash.as_str()) {
            if let Some(j) = journal.as_deref_mut() {
                j.close_role(cfg, r, role, &cur_hash, "NAME_ROLE_CHANGED", None, Some(m.height))?;
            }
            return Err("NAME_ROLE_CHANGED");
        }
    }
    if let Some(j) = journal.as_deref() {
        if j.role_closed(r, role, &cur_hash, recent_block_height) {
            return Err("NAME_ROLE_CHANGED");
        }
    }
    Ok(policy)
}

/// Look a manifest up in a presentation map keyed by sha256 hex or by owner name.
pub fn find_manifest<'a>(sources: &[Option<&'a Value>], name: &str, sha: &str) -> Option<&'a Value> {
    // presenter-supplied bytes take precedence over store/cache copies, source by source
    for s in sources.iter().flatten() {
        if let Some(m) = s.get(sha) {
            return Some(m);
        }
        if let Some(m) = s.get(name) {
            return Some(m);
        }
    }
    None
}

/// Verify a `seallink-manifest/1` against the confirmed `m` pin (SL-IDEN-006, SL-IDEN-008).
pub fn resolve_manifest<'a>(
    cfg: &VCfg,
    c: &'a Value,
    r: &Resolved,
    presented: Option<&'a Value>,
    direct: Option<&'a Value>,
    journal: Option<&mut Journal>,
) -> Result<&'a Value, Code> {
    let m = r.value().get("m").ok_or("MANIFEST_UNAVAILABLE")?;
    let (h, s) = (m.str_at("h").ok_or("MANIFEST_UNAVAILABLE")?, m.u64_at("s").ok_or("MANIFEST_UNAVAILABLE")?);
    let man = match direct {
        Some(d) => d,
        None => find_manifest(&[presented, c.get("manifests")], &r.name, h).ok_or("MANIFEST_UNAVAILABLE")?,
    };
    if hex(&crate::hash::content_addr(man)) != h {
        return Err("MANIFEST_MISMATCH");
    }
    if man.u64_at("seq") != Some(s) || man.str_at("owner") != Some(r.name.as_str()) || man.str_at("network") != Some(cfg.pinned_network.as_str()) {
        return Err("MANIFEST_MISMATCH");
    }
    let wc = crate::wire::WireCfg {
        expected_type: Some("seallink-manifest/1"),
        ..cfg.wire()
    };
    match wire::verify_object_wire(&wc, man) {
        Ok(_) => {}
        Err("ACTION_UNSUPPORTED") => return Err("ACTION_UNSUPPORTED"),
        Err(_) => return Err("MANIFEST_MISMATCH"),
    }
    // role_policies preimages: zero authority unless hash-equal to link.<role>.p; then they join
    // the SL-IDEN-003 disjointness universe.
    let mut pre: Vec<(String, Value)> = Vec::new();
    if let Some(Value::Obj(rp)) = man.get("role_policies") {
        for (role, pol) in rp {
            let pin = r.value().get("link").and_then(|l| l.get(role)).and_then(|e| e.str_at("p"));
            if pin == Some(hex(&sha256(&jcs(pol))).as_str()) {
                pre.push((role.clone(), pol.clone()));
            }
        }
    }
    if !pre.is_empty() && !disjointness_ok(r.value(), r.owner_policy(), &[], &pre) {
        return Err("NAME_VALUE_INVALID");
    }
    if let Some(j) = journal {
        j.observe_manifest(r, man, h)?;
    }
    Ok(man)
}
