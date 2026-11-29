//! Tier-2 SPV verification of `seallink-tier2-name-history/1` pages
//! (PROFILE-artifact-v1 §3 `SL-ARTF-005`, §3.1 `SL-ARTF-006`).
//!
//! A page proves a *prefix* of one Namecoin registration lineage: a PoW/AuxPoW-verified header
//! run plus consensus-exact `SegWitNameUpdateProof`s chained from the registration (or a cursor)
//! with zero skipped updates.

use crate::crypto::{parse_der_bip66, secp_compressed_valid, secp_ecdsa_verify_prehash};
use crate::hash::{hash160, hex, sha256, sha256d, unhex, H32};
use crate::json::{jcs, Map, Value};
use crate::registry::Registry;
use crate::script::{self, Frame};
use crate::spv::{self, AuxPow, ChainParams, Header, Tx};
use crate::verifier::{Code, VCfg};
use crate::wire::{self, WireCfg};
use num_bigint::BigUint;
use num_traits::Zero;
use std::collections::BTreeMap;

const T: Code = "TICKET_PROOF_INVALID";
pub const PAGE_TYPE: &str = "seallink-tier2-name-history/1";
const NAMECOIN_TX_VERSION: u32 = 0x7100;
const NAME_VALUE_MAX: usize = 520;
const MAX_FUTURE_DRIFT: u64 = 7200;

thread_local! {
    static WHY: std::cell::Cell<&'static str> = const { std::cell::Cell::new("") };
}

/// Diagnostic label of the most recent `TICKET_PROOF_INVALID` raised on this thread (which rule
/// failed). Purely informational: every such failure maps to the same refusal code.
pub fn last_reason() -> &'static str {
    WHY.with(|w| w.get())
}

pub fn clear_reason() {
    WHY.with(|w| w.set(""));
}

fn why<V>(reason: &'static str) -> Result<V, Code> {
    WHY.with(|w| w.set(reason));
    Err(T)
}

/// `bad!("label")` => `TICKET_PROOF_INVALID` with a diagnostic label.
macro_rules! bad {
    ($reason:expr) => {
        return why($reason)
    };
}

/// `need!(option, "label")` => unwrap or `TICKET_PROOF_INVALID`.
macro_rules! need {
    ($opt:expr, $reason:expr) => {
        match $opt {
            Some(v) => v,
            None => return why($reason),
        }
    };
}

pub struct Tier2Opts<'a> {
    pub expected_owner_policy: &'a Value,
    pub trusted_checkpoint: Option<&'a Value>,
    pub minimum_chainwork: BigUint,
    pub current_time: Option<u64>,
    pub allow_unresolved_voluntary_rebind: bool,
}

#[derive(Clone, Debug)]
pub struct UpdateRecord {
    pub op: &'static str,
    /// Display-order txid.
    pub txid: String,
    pub name_vout: u32,
    pub block_height: u64,
    pub tx_index: u64,
    /// Policy whose signatures authorized the spend of the previous name output.
    pub signing_policy: Value,
    pub sighash_all: bool,
    pub owner_authored: bool,
    pub transfers_ownership: bool,
    pub value: Vec<u8>,
    pub new_trailing_script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Tier2Result {
    pub verified_tip_height: u64,
    pub verified_tip_hash: String,
    pub total_chainwork: BigUint,
    pub updates: Vec<UpdateRecord>,
    /// `{height, txid, vout, owner_policy?}` of the last verified name output (when any).
    pub next_cursor: Option<Value>,
    /// Policy controlling the name output after the last verified update; `None` when the page
    /// ends on a rotation whose new policy was not revealed (never a stale previous policy).
    pub final_owner_policy: Option<Value>,
    /// Verified header state at `headers[-1]`; `None` when the retarget epoch start is unknown.
    pub next_header_checkpoint: Option<Value>,
}

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

fn branch(v: &Value, k: &str) -> Option<Vec<H32>> {
    v.arr_at(k)?.iter().map(|x| x.as_str().and_then(spv::unhex_rev32)).collect()
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Obj(m)
}

fn median(times: &[u64]) -> u64 {
    let mut v = times.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

fn policy_supported(p: &Value) -> bool {
    matches!(p.str_at("kind"), Some("key") | Some("multisig"))
}

/// Compiled trailing scriptPubKey of a policy; `None` when it does not compile.
fn spk_of(p: &Value) -> Option<Vec<u8>> {
    script::compile_policy(p).ok().map(|c| c.script_pubkey)
}

fn policy_keys(p: &Value) -> Vec<Vec<u8>> {
    script::compile_policy(p).map(|c| c.keys).unwrap_or_default()
}

/// `OP_m <33B>... OP_n OP_CHECKMULTISIG` -> (m, keys).
fn parse_multisig_script(ws: &[u8]) -> Option<(usize, Vec<Vec<u8>>)> {
    if ws.len() < 3 || *ws.last()? != script::OP_CHECKMULTISIG {
        return None;
    }
    let m = ws[0];
    if !(0x51..=0x60).contains(&m) {
        return None;
    }
    let mut i = 1usize;
    let mut keys = Vec::new();
    while i < ws.len() && ws[i] == 33 {
        let end = i + 34;
        if end > ws.len() {
            return None;
        }
        keys.push(ws[i + 1..end].to_vec());
        i = end;
    }
    if i + 2 != ws.len() {
        return None;
    }
    let n = ws[i];
    if !(0x51..=0x60).contains(&n) || (n - 0x50) as usize != keys.len() {
        return None;
    }
    let m = (m - 0x50) as usize;
    if m < 1 || m > keys.len() {
        return None;
    }
    Some((m, keys))
}

/// Reveal the `key` / `multisig` policy behind a native SegWit trailing script from the
/// spending witness (P2WPKH pubkey or P2WSH m-of-n witnessScript).
fn reveal_policy(spk: &[u8], witness: &[Vec<u8>]) -> Result<Value, Code> {
    let policy = if spk.len() == 22 {
        if witness.len() != 2 || !secp_compressed_valid(&witness[1]) {
            bad!("reveal: P2WPKH witness is not [sig, compressed pubkey]");
        }
        obj(vec![("kind", Value::s("key")), ("pk", Value::Str(hex(&witness[1])))])
    } else if spk.len() == 34 {
        let ws = need!(witness.last(), "reveal: empty P2WSH witness");
        let (m, keys) = need!(parse_multisig_script(ws), "reveal: witnessScript is not m-of-n multisig");
        obj(vec![
            ("kind", Value::s("multisig")),
            ("m", Value::Int(m as u64)),
            ("pks", Value::Arr(keys.iter().map(|k| Value::Str(hex(k))).collect())),
        ])
    } else {
        bad!("reveal: trailing script is not native SegWit v0");
    };
    // Canonical single encoding: the revealed policy must compile to exactly this script.
    if spk_of(&policy).as_deref() != Some(spk) {
        bad!("reveal: revealed policy does not compile to the spent trailing script");
    }
    Ok(policy)
}

/// One `<DER> || hashtype` item against one key. Returns the sighash type on success.
fn check_sig(tx: &Tx, idx: usize, script_code: &[u8], amount: u64, sig: &[u8], pk: &[u8]) -> Option<u8> {
    if sig.len() < 9 {
        return None;
    }
    let ht = sig[sig.len() - 1];
    let (r, s) = parse_der_bip66(&sig[..sig.len() - 1])?;
    let digest = tx.bip143_sighash(idx, script_code, amount, ht as u32);
    if secp_ecdsa_verify_prehash(pk, &digest, &r, &s) {
        Some(ht)
    } else {
        None
    }
}

/// Verify the witness of input `idx` against `policy` (BIP-143 with CompactSize-prefixed
/// scriptCode, strict BIP-66 DER, any consensus sighash type, high-S accepted).
/// `Ok(true)` iff every signature is `SIGHASH_ALL` (0x01).
fn verify_spend(tx: &Tx, idx: usize, amount: u64, spk: &[u8], policy: &Value) -> Result<bool, Code> {
    let comp = match script::compile_policy(policy) {
        Ok(c) => c,
        Err(_) => bad!("spend: owner policy does not compile"),
    };
    if comp.script_pubkey != spk {
        bad!("spend: spent trailing script != compile(owner_policy)");
    }
    let wit = &tx.vin[idx].witness;
    match policy.str_at("kind") {
        Some("key") => {
            if wit.len() != 2 || wit[1] != comp.keys[0] {
                bad!("spend: P2WPKH witness is not [sig, owner pubkey]");
            }
            let mut code = vec![0x76, 0xa9, 0x14];
            code.extend_from_slice(&hash160(&wit[1]));
            code.extend_from_slice(&[0x88, 0xac]);
            let ht = need!(
                check_sig(tx, idx, &code, amount, &wit[0], &wit[1]),
                "spend: P2WPKH signature invalid (BIP-66 DER / BIP-143)"
            );
            Ok(ht == 0x01)
        }
        Some("multisig") => {
            let m = need!(policy.u64_at("m"), "spend: multisig m") as usize;
            if wit.len() != m + 2 || !wit[0].is_empty() || wit[wit.len() - 1] != comp.witness_script {
                bad!("spend: P2WSH witness is not [\"\", sig*m, witnessScript]");
            }
            let mut all = true;
            let mut ikey = 0usize;
            for sig in &wit[1..=m] {
                let mut matched = false;
                while ikey < comp.keys.len() {
                    let r = check_sig(tx, idx, &comp.witness_script, amount, sig, &comp.keys[ikey]);
                    ikey += 1;
                    if let Some(ht) = r {
                        all &= ht == 0x01;
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    bad!("spend: multisig signature invalid (BIP-66 DER / BIP-143 / key order)");
                }
            }
            Ok(all)
        }
        _ => bad!("spend: policy kind outside {key, multisig}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Name value (520-byte restricted JCS + closed schema + SL-IDEN-003 disjointness)
// ---------------------------------------------------------------------------------------------

fn single_key_policy_hash(k: &str) -> H32 {
    let p = obj(vec![("m", Value::Int(1)), ("pks", Value::Arr(vec![Value::s(k)]))]);
    sha256(&jcs(&p))
}

/// SL-IDEN-003 over what is observable on chain: owner keys, `link.<role>`, `nostr`.
fn disjoint(value: &Value, owner_keys: &[Vec<u8>]) -> bool {
    let mut xs: Vec<String> = owner_keys.iter().map(|k| hex(&k[1..])).collect();
    let mut role_hashes: Vec<H32> = Vec::new();
    let mut pins: Vec<H32> = Vec::new();
    if let Some(link) = value.get("link") {
        for role in ["grant", "cred", "notary", "release"] {
            match link.get(role) {
                Some(Value::Str(k)) => {
                    xs.push(k.clone());
                    role_hashes.push(single_key_policy_hash(k));
                }
                Some(p) => {
                    if let Some(h) = p.str_at("p").and_then(crate::hash::unhex32) {
                        role_hashes.push(h);
                        pins.push(h);
                    }
                }
                None => {}
            }
        }
    }
    match value.get("nostr") {
        Some(Value::Str(k)) => xs.push(k.clone()),
        Some(n) => {
            if let Some(k) = n.path_str("names._") {
                xs.push(k.to_string());
            }
        }
        None => {}
    }
    for i in 0..xs.len() {
        for j in 0..i {
            if xs[i] == xs[j] {
                return false;
            }
        }
    }
    for i in 0..role_hashes.len() {
        for j in 0..i {
            if role_hashes[i] == role_hashes[j] {
                return false;
            }
        }
    }
    // no dormant/active {"p": H} may equal the 1-of-1 policy hash of any known key
    !xs.iter().any(|k| pins.contains(&single_key_policy_hash(k)))
}

fn name_value_check(reg: &Registry, value: &[u8], owner_keys: Option<&[Vec<u8>]>) -> Result<(), Code> {
    let v = match wire::parse_canonical(value, NAME_VALUE_MAX, false) {
        Ok(v) => v,
        Err(_) => bad!("name value: not <= 520-byte restricted JCS"),
    };
    if wire::verify_fragment(reg, "schemas/name-value.schema.json", &v).is_err() {
        bad!("name value: violates schemas/name-value.schema.json");
    }
    if let Some(keys) = owner_keys {
        if !disjoint(&v, keys) {
            bad!("name value: SL-IDEN-003 owner/role key disjointness");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Header chain
// ---------------------------------------------------------------------------------------------

struct HeaderRun {
    /// height -> (display hash, header)
    by_height: BTreeMap<u64, (String, Header)>,
    tip_height: u64,
    tip_hash: String,
    total_work: BigUint,
    checkpoint: Option<Value>,
}

fn parse_auxpow(ax: &Value) -> Option<AuxPow> {
    Some(AuxPow {
        parent_header: ax.str_at("parent_header_hex").and_then(Header::parse_hex)?,
        parent_coinbase: ax.str_at("parent_coinbase_hex").and_then(unhex)?,
        coinbase_branch: branch(ax, "coinbase_branch")?,
        chain_branch: branch(ax, "chain_branch")?,
        merkle_nonce: ax.u64_at("chain_merkle_nonce")? as u32,
        merkle_size: ax.u64_at("chain_merkle_size")?,
    })
}

/// `nc28.0` `ContextualCheckBlockHeader` minimum base version (`nVersion & 0xff`).
fn min_base_version(network: &str, height: u64) -> u32 {
    match network {
        "main" => {
            if height >= 335_000 {
                4
            } else if height >= 250_000 {
                3
            } else {
                0
            }
        }
        _ => {
            if height >= 1 {
                4
            } else {
                0
            }
        }
    }
}

fn verify_headers(cfg: &VCfg, opts: &Tier2Opts, page: &Value, params: &ChainParams) -> Result<HeaderRun, Code> {
    let network = need!(page.str_at("network"), "page.network");
    let headers = need!(page.arr_at("headers"), "page.headers");
    if headers.is_empty() {
        bad!("headers: empty");
    }
    let tc = opts.trusted_checkpoint;
    let first_height = need!(headers[0].u64_at("height"), "headers[0].height");

    // Non-regtest networks: (trusted_checkpoint OR genesis sync with a non-zero
    // minimum_chainwork) AND current_time are unconditionally required.
    if !params.regtest {
        if tc.is_none() && !(first_height == 0 && !opts.minimum_chainwork.is_zero()) {
            bad!("main: neither trusted_checkpoint nor genesis sync with non-zero minimum_chainwork");
        }
        if opts.current_time.is_none() {
            bad!("main: current_time is mandatory");
        }
    }

    let mut window: Vec<u64> = Vec::new();
    let mut window_complete = false;
    let mut epoch_start: Option<u64> = None;
    let mut prev: Option<Header> = None;
    let mut total = BigUint::zero();
    let mut by_height = BTreeMap::new();
    let mut tip = (0u64, String::new());

    for (i, hp) in headers.iter().enumerate() {
        let height = need!(hp.u64_at("height"), "header.height");
        let h = need!(hp.str_at("header_hex").and_then(Header::parse_hex), "header_hex");
        let hash_hex = h.hash_hex();
        let aux = match hp.get("auxpow") {
            Some(a) => Some(need!(parse_auxpow(a), "auxpow fields")),
            None => None,
        };

        if let Some(p) = &prev {
            if height != tip.0 + 1 {
                bad!("headers: heights not strictly contiguous");
            }
            if h.prev != p.hash() {
                bad!("headers: prev_block_hash link broken");
            }
        }

        if height == 0 {
            // exact pinned genesis; nBits / AuxPoW rules apply from height >= 1
            if hash_hex != cfg.pinned_genesis {
                bad!("headers: height 0 hash != pinned genesis");
            }
        } else {
            if h.base_version() < min_base_version(network, height) {
                bad!("headers: base nVersion below consensus minimum");
            }
            if !spv::check_header_pow(&h, height, aux.as_ref(), params) {
                bad!("headers: PoW / chain_id / CAuxPow::check failed");
            }
        }

        if let Some(ct) = opts.current_time {
            if h.time as u64 > ct + MAX_FUTURE_DRIFT {
                bad!("headers: nTime > current_time + 7200");
            }
        }

        if i == 0 {
            if let Some(tc) = tc {
                // The checkpoint anchors headers[0] itself.
                let bits = need!(
                    tc.str_at("nbits_hex").and_then(|s| u32::from_str_radix(s, 16).ok()),
                    "trusted_checkpoint.nbits_hex"
                );
                if tc.u64_at("height") != Some(height) || tc.str_at("block_hash") != Some(hash_hex.as_str()) || bits != h.bits {
                    bad!("trusted_checkpoint: does not anchor headers[0]");
                }
                epoch_start = Some(need!(tc.u64_at("epoch_start_time"), "trusted_checkpoint.epoch_start_time"));
                if let Some(r) = tc.arr_at("recent_11_times") {
                    let times: Vec<u64> = r.iter().filter_map(|x| x.as_u64()).collect();
                    if times.len() != r.len() || times.last() != Some(&(h.time as u64)) {
                        bad!("trusted_checkpoint: recent_11_times[-1] != headers[0].nTime");
                    }
                    window = times;
                    window_complete = true;
                }
            }
            if window.is_empty() {
                window.push(h.time as u64);
            }
            if height == 0 {
                window_complete = true;
            }
        } else {
            let p = prev.as_ref().unwrap();
            // BIP-113 MTP(11) over the preceding headers
            if window_complete || window.len() >= 11 {
                let start = window.len().saturating_sub(11);
                if (h.time as u64) <= median(&window[start..]) {
                    bad!("headers: nTime <= MTP(11)");
                }
            }
            // difficulty
            if params.no_retarget || height % 2016 != 0 {
                if h.bits != p.bits {
                    bad!("headers: nBits changed at a non-retarget height");
                }
            } else {
                let est = need!(epoch_start, "headers: retarget epoch start time unknown");
                if spv::retarget(p.bits, est, p.time as u64, params.regtest) != Some(h.bits) {
                    bad!("headers: retarget nBits mismatch");
                }
            }
            window.push(h.time as u64);
            if window.len() > 11 {
                let cut = window.len() - 11;
                window.drain(..cut);
            }
        }

        // Track the timestamp of the first block of the window used by the NEXT retarget.
        let next_boundary = (height / 2016 + 1) * 2016;
        let first = spv::retarget_first_height(next_boundary, params.auxpow_start);
        if first == height {
            epoch_start = Some(h.time as u64);
        } else if height % 2016 == 0 && !(i == 0 && tc.is_some()) {
            epoch_start = if first + 1 == height { prev.as_ref().map(|p| p.time as u64) } else { None };
        }

        total += spv::header_work(h.bits);
        tip = (height, hash_hex.clone());
        by_height.insert(height, (hash_hex, h.clone()));
        prev = Some(h);
    }

    // Cumulative work from genesis must reach the operator threshold.
    if first_height == 0 && total < opts.minimum_chainwork {
        bad!("headers: cumulative chainwork < minimum_chainwork");
    }

    let last = prev.unwrap();
    let checkpoint = epoch_start.map(|est| {
        obj(vec![
            ("height", Value::Int(tip.0)),
            ("block_hash", Value::Str(tip.1.clone())),
            ("nbits_hex", Value::Str(format!("{:08x}", last.bits))),
            ("epoch_start_time", Value::Int(est)),
            ("recent_11_times", Value::Arr(window.iter().map(|t| Value::Int(*t)).collect())),
        ])
    });
    Ok(HeaderRun {
        by_height,
        tip_height: tip.0,
        tip_hash: tip.1,
        total_work: total,
        checkpoint,
    })
}

// ---------------------------------------------------------------------------------------------
// SegWitNameUpdateProof
// ---------------------------------------------------------------------------------------------

struct Proved {
    tx: Tx,
    prev: Tx,
    /// index of the input spending the previous name output
    in_idx: usize,
    name_vout: u32,
    op: &'static str,
    value: Vec<u8>,
    trailing: Vec<u8>,
    rand: Option<Vec<u8>>,
    block_height: u64,
    block_hash: String,
    tx_index: u64,
}

fn is_name_script(s: &[u8]) -> bool {
    matches!(s.first(), Some(0x51..=0x53)) && !script::is_witness_program(s)
}

/// Checks 1–5 and the structural half of 6 (independent of the owner policy): transaction
/// shape, block Merkle / witness commitments, binding to a PoW-verified page header.
fn prove_update(u: &Value, page_name: &str, run: &HeaderRun) -> Result<Proved, Code> {
    let tx_bytes = need!(u.str_at("tx_hex").and_then(unhex), "tx_hex");
    let tx = need!(Tx::parse(&tx_bytes), "tx_hex does not deserialize");
    let prev = need!(
        u.str_at("prevout_tx_hex").and_then(unhex).and_then(|b| Tx::parse(&b)),
        "prevout_tx_hex does not deserialize"
    );
    let cb = need!(
        u.str_at("coinbase_tx_hex").and_then(unhex).and_then(|b| Tx::parse(&b)),
        "coinbase_tx_hex does not deserialize"
    );
    let hdr = need!(u.str_at("block_header_hex").and_then(Header::parse_hex), "block_header_hex");
    let block_height = need!(u.u64_at("block_height"), "block_height");
    let block_hash = need!(u.str_at("block_hash"), "block_hash").to_string();
    let tx_index = need!(u.u64_at("tx_index"), "tx_index");

    // (1) anti-64-byte leaf forgery, SegWit marker, nVersion
    if cb.stripped_len() == 64 || tx.stripped_len() == 64 || prev.stripped_len() == 64 || tx_bytes.len() == 64 {
        bad!("check 1: a 64-byte transaction serialization");
    }
    if !tx.segwit {
        bad!("check 1: tx lacks SegWit marker/flag");
    }
    if tx.version != NAMECOIN_TX_VERSION {
        bad!("check 1: nVersion != 0x7100");
    }

    // header binding: the proof's header must be one of the PoW-verified page headers
    if hdr.hash_hex() != block_hash {
        bad!("header binding: hash(block_header_hex) != block_hash");
    }
    match run.by_height.get(&block_height) {
        Some((h, _)) if *h == block_hash => {}
        _ => bad!("header binding: block_hash is not the verified page header at block_height"),
    }

    // (2) coinbase structure and exact tree depth
    if cb.vin.len() != 1 || cb.vin[0].prev_txid != [0u8; 32] || cb.vin[0].prev_vout != 0xffff_ffff {
        bad!("check 2: coinbase_tx is not a coinbase");
    }
    let cb_branch = need!(branch(u, "coinbase_merkle_branch"), "coinbase_merkle_branch");
    let depth = cb_branch.len();
    if depth < 1 || spv::fold_branch(&cb.txid(), &cb_branch, 0, true) != Some(hdr.merkle) {
        bad!("check 2: coinbase branch does not fold to hashMerkleRoot at index 0");
    }

    // (3) strict depth + CVE-2012-2459 guard
    let txid_branch = need!(branch(u, "txid_branch"), "txid_branch");
    let wtxid_branch = need!(branch(u, "wtxid_branch"), "wtxid_branch");
    let wtxid_cb_branch = need!(branch(u, "wtxid_coinbase_branch"), "wtxid_coinbase_branch");
    if txid_branch.len() != depth || wtxid_branch.len() != depth || wtxid_cb_branch.len() != depth {
        bad!("check 3: branch depth != D_tree");
    }
    if tx_index < 1 || (depth < 64 && tx_index >= (1u64 << depth)) {
        bad!("check 3: tx_index outside [1, 2^D_tree)");
    }
    if spv::fold_branch(&tx.txid(), &txid_branch, tx_index, true) != Some(hdr.merkle) {
        bad!("check 3: txid branch does not fold to hashMerkleRoot");
    }

    // (4) BIP-141 witness commitment: LAST matching coinbase output
    const PFX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    let commitment = need!(
        cb.vout
            .iter()
            .rev()
            .find(|o| o.script.len() >= 38 && o.script[..6] == PFX)
            .map(|o| o.script[6..38].to_vec()),
        "check 4: coinbase has no BIP-141 witness commitment"
    );
    if cb.vin[0].witness.len() != 1 || cb.vin[0].witness[0].len() != 32 {
        bad!("check 4: coinbase witness is not one 32-byte reserved value");
    }

    // (5) witness tree binding
    let wroot = need!(
        spv::fold_branch(&tx.wtxid(), &wtxid_branch, tx_index, true),
        "check 5: duplicate sibling in wtxid branch"
    );
    if spv::fold_branch(&[0u8; 32], &wtxid_cb_branch, 0, true) != Some(wroot) {
        bad!("check 5: coinbase wtxid branch does not reach the same witness root");
    }
    let mut pre = wroot.to_vec();
    pre.extend_from_slice(&cb.vin[0].witness[0]);
    if sha256d(&pre).to_vec() != commitment {
        bad!("check 5: witness commitment mismatch");
    }

    // exactly one name output (FIRSTUPDATE / UPDATE) carrying the page's name
    let mut name_out: Option<(usize, script::NameOutput)> = None;
    for (i, o) in tx.vout.iter().enumerate() {
        if is_name_script(&o.script) {
            let n = match script::parse_name_output(&o.script) {
                Ok(n) => n,
                Err(_) => bad!("name output: prefix grammar violation"),
            };
            if name_out.is_some() {
                bad!("name output: more than one name output");
            }
            name_out = Some((i, n));
        }
    }
    let (name_vout, n) = need!(name_out, "name output: none");
    if n.op == "NAME_NEW" {
        bad!("name output: OP_NAME_NEW is not a name update");
    }
    if n.name.as_deref() != Some(page_name.as_bytes()) {
        bad!("name output: name != page.name");
    }

    // exactly one input spending a name output of prevout_tx, with empty scriptSig
    let prev_txid = prev.txid();
    let mut in_idx: Option<usize> = None;
    for (i, inp) in tx.vin.iter().enumerate() {
        if inp.prev_txid == prev_txid {
            if let Some(o) = prev.vout.get(inp.prev_vout as usize) {
                if is_name_script(&o.script) {
                    if in_idx.is_some() {
                        bad!("name input: more than one name input");
                    }
                    in_idx = Some(i);
                }
            }
        }
    }
    let in_idx = need!(in_idx, "name input: tx does not spend a name output of prevout_tx");
    if !tx.vin[in_idx].script_sig.is_empty() {
        bad!("check 1: non-empty scriptSig on the spent name input");
    }

    Ok(Proved {
        op: n.op,
        value: n.value.unwrap_or_default(),
        trailing: n.trailing,
        rand: n.rand,
        tx,
        prev,
        in_idx,
        name_vout: name_vout as u32,
        block_height,
        block_hash,
        tx_index,
    })
}

/// SLNK frame parity with Tier-1 name-history decoding for an owner-authorized transaction.
fn check_frames(cfg: &VCfg, opts: &Tier2Opts, p: &Proved) -> Result<(), Code> {
    let mut seen = false;
    for o in &p.tx.vout {
        if !script::is_slnk(&o.script) {
            continue;
        }
        // outer envelope: at most ONE zero-value SLNK output
        if seen {
            bad!("SLNK: more than one frame");
        }
        if o.value != 0 {
            bad!("SLNK: non-zero output value");
        }
        seen = true;
        let frame = match script::decode_opreturn(cfg.reg, &o.script) {
            Ok(f) => f,
            Err(_) => bad!("SLNK: malformed frame"),
        };
        match frame {
            Frame::Known { action: 0x0b, h_c, .. } => {
                if h_c.map(|h| h > p.block_height).unwrap_or(true) {
                    bad!("SLNK 0x0b: h_c > block_height");
                }
            }
            Frame::Known { action: 0x13, .. } => {
                if !opts.allow_unresolved_voluntary_rebind {
                    return Err("ORIGIN_STATUS_INCOMPLETE");
                }
            }
            Frame::CriticalForwardOnly { .. } => return Err("ORIGIN_STATUS_INCOMPLETE"),
            Frame::Known { .. } | Frame::Advisory { .. } | Frame::NotSlnk => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Page verification
// ---------------------------------------------------------------------------------------------

pub fn verify_tier2_name_history_page(cfg: &VCfg, opts: &Tier2Opts, page: &Value) -> Result<Tier2Result, Code> {
    // SPEC-01 §7 Steps 4–9b (incl. Step 7b module gate and Step 9b `branch` owner policies)
    let wc = WireCfg {
        expected_type: Some(PAGE_TYPE),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, page)?;

    // Tier-2 SPV is scoped to key / multisig owner policies.
    if !policy_supported(opts.expected_owner_policy) || script::compile_policy(opts.expected_owner_policy).is_err() {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }

    // Namecoin networks only, bound to the verifier's pinned (network, genesis).
    let network = page.str_at("network").unwrap_or("");
    let params = ChainParams::for_network(network).ok_or("CHAIN_MISMATCH")?;
    if network != cfg.pinned_network || page.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return Err("CHAIN_MISMATCH");
    }

    if let Some(tc) = opts.trusted_checkpoint {
        if !cfg
            .reg
            .schemas
            .is_valid("schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint", tc)
        {
            bad!("trusted_checkpoint: violates TrustedHeaderCheckpoint schema");
        }
    }

    let run = verify_headers(cfg, opts, page, &params)?;

    let page_name = need!(page.str_at("name"), "page.name");
    let reg_txid = need!(page.path_str("registration.txid").and_then(spv::unhex_rev32), "registration.txid");
    let reg_vout = need!(page.path_u64("registration.vout"), "registration.vout") as u32;
    let updates = need!(page.arr_at("updates"), "page.updates");
    let limit = need!(page.u64_at("limit"), "page.limit") as usize;
    if updates.len() > limit {
        bad!("page: len(updates) > limit");
    }
    let expiry = params.name_expiry;

    // Starting state: the name output we expect the first update to spend.
    let has_cursor = page.has("cursor_txid");
    if let Some(cp) = page.get("cursor_owner_policy") {
        if cp != opts.expected_owner_policy {
            bad!("cursor: cursor_owner_policy != expected_owner_policy");
        }
    }
    let mut cur_policy: Option<Value> = Some(opts.expected_owner_policy.clone());
    let mut cur_spk: Vec<u8> = need!(spk_of(opts.expected_owner_policy), "expected_owner_policy");
    // (txid internal order, vout), height, (block hash, tx_index) of the last name output
    let mut last_out: Option<(H32, u32)> = None;
    let mut last_height: Option<u64> = None;
    let mut last_block: Option<(String, u64)> = None;
    if has_cursor {
        last_out = Some((
            need!(page.str_at("cursor_txid").and_then(spv::unhex_rev32), "cursor_txid"),
            need!(page.u64_at("cursor_vout"), "cursor_vout") as u32,
        ));
        last_height = Some(need!(page.u64_at("cursor_height"), "cursor_height"));
    }

    let mut records: Vec<UpdateRecord> = Vec::new();
    for (i, u) in updates.iter().enumerate() {
        let p = prove_update(u, page_name, &run)?;
        let txid = p.tx.txid();
        let inp = &p.tx.vin[p.in_idx];
        let spent = &p.prev.vout[inp.prev_vout as usize];
        let spent_name = match script::parse_name_output(&spent.script) {
            Ok(n) => n,
            Err(_) => bad!("check 6: spent prevout is not a well-formed name output"),
        };

        // block ordering relative to the previous name operation
        if let Some(lh) = last_height {
            if p.block_height < lh {
                bad!("chain: block_height decreases");
            }
            if p.block_height >= lh + expiry {
                bad!("chain: update at or past name expiry of the previous operation");
            }
            if p.block_height == lh {
                if let Some((bh, ti)) = &last_block {
                    if *bh != p.block_hash {
                        bad!("chain: same height with different block_hash");
                    }
                    if p.tx_index <= *ti {
                        bad!("chain: same block with non-increasing tx_index");
                    }
                }
            }
        }

        let (signing_policy, sighash_all, owner_signed, transfer);
        if p.op == "NAME_FIRSTUPDATE" {
            // Only the registration's own FIRSTUPDATE, as the first update of a first page.
            if i != 0 || has_cursor || txid != reg_txid || p.name_vout != reg_vout {
                bad!("chain: OP_NAME_FIRSTUPDATE is not the registration outpoint on a first page");
            }
            if spent_name.op != "NAME_NEW" {
                bad!("check 6: OP_NAME_FIRSTUPDATE does not spend OP_NAME_NEW");
            }
            let mut pre = need!(p.rand.clone(), "check 6: FIRSTUPDATE rand");
            pre.extend_from_slice(page_name.as_bytes());
            if spent_name.hash20.as_deref() != Some(&hash160(&pre)[..]) {
                bad!("check 6: HASH160(rand || name) != OP_NAME_NEW hash20");
            }
            if p.trailing != cur_spk {
                bad!("check 6: FIRSTUPDATE output trailing script != compile(expected_owner_policy)");
            }
            if spent_name.trailing == cur_spk {
                // self-funded: NAME_NEW already controlled by the owner policy
                let pol = cur_policy.clone().unwrap();
                sighash_all = verify_spend(&p.tx, p.in_idx, spent.value, &spent_name.trailing, &pol)?;
                signing_policy = pol;
                owner_signed = true;
            } else {
                // registrar / funding script: verify that spend, never owner-authored
                let pol = reveal_policy(&spent_name.trailing, &inp.witness)?;
                sighash_all = verify_spend(&p.tx, p.in_idx, spent.value, &spent_name.trailing, &pol)?;
                signing_policy = pol;
                owner_signed = false;
            }
            transfer = false;
        } else {
            // OP_NAME_UPDATE: must spend exactly the previous name output of this lineage
            let want = match last_out {
                Some(o) => o,
                None => {
                    if i != 0 {
                        bad!("chain: missing predecessor");
                    }
                    (reg_txid, reg_vout)
                }
            };
            if (inp.prev_txid, inp.prev_vout) != want {
                bad!("chain: update does not spend the previous name output (registration / cursor / updates[i-1])");
            }
            if spent_name.op == "NAME_NEW" {
                bad!("check 6: OP_NAME_UPDATE spends OP_NAME_NEW");
            }
            if spent_name.name.as_deref() != Some(page_name.as_bytes()) {
                bad!("check 6: spent name output carries a different name");
            }
            if spent_name.trailing != cur_spk {
                bad!("check 6: spent trailing script != compile(current owner_policy)");
            }
            let pol = match &cur_policy {
                Some(pol) => pol.clone(),
                None => reveal_policy(&cur_spk, &inp.witness)?,
            };
            sighash_all = verify_spend(&p.tx, p.in_idx, spent.value, &cur_spk, &pol)?;
            cur_policy = Some(pol.clone());
            signing_policy = pol;
            owner_signed = true;
            transfer = p.trailing != cur_spk;
        }

        let owner_authored = owner_signed && sighash_all && !transfer;

        // name value: 520-byte restricted JCS + closed schema, plus SL-IDEN-003 when authored
        let keys = policy_keys(&signing_policy);
        name_value_check(cfg.reg, &p.value, if owner_authored { Some(&keys) } else { None })?;

        // SLNK frames are evaluated only when authorized by the owner with SIGHASH_ALL
        if owner_signed && sighash_all {
            check_frames(cfg, opts, &p)?;
        }

        records.push(UpdateRecord {
            op: p.op,
            txid: spv::hex_rev(&txid),
            name_vout: p.name_vout,
            block_height: p.block_height,
            tx_index: p.tx_index,
            signing_policy,
            sighash_all,
            owner_authored,
            transfers_ownership: transfer,
            value: p.value.clone(),
            new_trailing_script_pubkey: p.trailing.clone(),
        });

        if transfer {
            cur_spk = p.trailing.clone();
            cur_policy = None;
        }
        last_out = Some((txid, p.name_vout));
        last_height = Some(p.block_height);
        last_block = Some((p.block_hash.clone(), p.tx_index));
    }

    // The name must still be live at the verified tip.
    if let Some(lh) = last_height {
        if run.tip_height >= lh + expiry {
            bad!("chain: verified tip at or past name expiry of the last operation");
        }
    }

    // Policy controlling the last name output. After a trailing rotation it is known only if
    // the page reveals a policy that compiles to the new trailing script.
    let has_more = need!(page.bool_at("has_more"), "page.has_more");
    let revealed = if has_more {
        page.path("next_cursor.owner_policy")
    } else {
        page.get("final_owner_policy")
    };
    if let Some(r) = revealed {
        if spk_of(r).as_deref() != Some(&cur_spk[..]) {
            bad!("page: next_cursor.owner_policy / final_owner_policy does not compile to the last trailing script");
        }
        if let Some(cp) = &cur_policy {
            if cp != r {
                bad!("page: next_cursor.owner_policy / final_owner_policy != verified owner policy");
            }
        }
    }
    let final_owner_policy = cur_policy.clone().or_else(|| revealed.cloned());

    // next_cursor must name exactly the last verified name output.
    let computed_cursor = match (last_out, last_height) {
        (Some((txid, vout)), Some(h)) => {
            let mut pairs = vec![
                ("height", Value::Int(h)),
                ("txid", Value::Str(spv::hex_rev(&txid))),
                ("vout", Value::Int(vout as u64)),
            ];
            if let Some(fp) = &final_owner_policy {
                pairs.push(("owner_policy", fp.clone()));
            }
            Some(obj(pairs))
        }
        _ => None,
    };
    if let Some(nc) = page.get("next_cursor") {
        let cc = need!(computed_cursor.as_ref(), "page: next_cursor without any verified name output");
        for k in ["height", "txid", "vout"] {
            if nc.get(k) != cc.get(k) {
                bad!("page: next_cursor does not name the last verified name output");
            }
        }
    } else if has_more && computed_cursor.is_some() {
        bad!("page: has_more without next_cursor");
    }

    // next_header_checkpoint must equal the verified header state at headers[-1].
    if let Some(nh) = page.get("next_header_checkpoint") {
        let cc = need!(run.checkpoint.as_ref(), "page: next_header_checkpoint but epoch start unknown");
        for k in ["height", "block_hash", "nbits_hex", "epoch_start_time"] {
            if nh.get(k) != cc.get(k) {
                bad!("page: next_header_checkpoint != verified header state");
            }
        }
        if let Some(r) = nh.get("recent_11_times") {
            if Some(r) != cc.get("recent_11_times") {
                bad!("page: next_header_checkpoint.recent_11_times != verified window");
            }
        }
    }

    Ok(Tier2Result {
        verified_tip_height: run.tip_height,
        verified_tip_hash: run.tip_hash.clone(),
        total_chainwork: run.total_work.clone(),
        updates: records,
        next_cursor: computed_cursor,
        final_owner_policy,
        next_header_checkpoint: run.checkpoint.clone(),
    })
}
