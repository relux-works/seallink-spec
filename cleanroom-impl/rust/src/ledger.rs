use num_bigint::BigUint;
use num_traits::Zero;
use serde_json::{json, Value};
use std::collections::HashSet;

use crate::crypto::{
    decode_hex32, decode_hex33, decode_hex_strict, hash160, is_valid_secp256k1_compressed_pk,
    sha256, sha256d,
};
use crate::jcs::jcs_encode;

// Bitcoin/Namecoin Script opcodes
pub const OP_0: u8 = 0x00;
pub const OP_1: u8 = 0x51;
pub const OP_IF: u8 = 0x63;
pub const OP_ELSE: u8 = 0x67;
pub const OP_ENDIF: u8 = 0x68;
pub const OP_RETURN: u8 = 0x6a;
pub const OP_2DROP: u8 = 0x6d;
pub const OP_DROP: u8 = 0x75;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKSIGVERIFY: u8 = 0xad;
pub const OP_CHECKMULTISIG: u8 = 0xae;
pub const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
pub const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;

pub const OP_NAME_NEW: u8 = 0x51;
pub const OP_NAME_FIRSTUPDATE: u8 = 0x52;
pub const OP_NAME_UPDATE: u8 = 0x53;

pub const P2A_SCRIPT_PUBKEY: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

/// Bitcoin Script `CastToBool` semantics (SPEC-02 §3.1).
pub fn cast_to_bool(item: &[u8]) -> bool {
    for (i, &b) in item.iter().enumerate() {
        if b != 0 {
            // Negative zero (0x80 as the last byte with all preceding bytes 0) is false
            if i == item.len() - 1 && b == 0x80 {
                return false;
            }
            return true;
        }
    }
    false
}

/// Minimal BIP-68 CSV CScriptNum push encoding for `1 <= val <= 65535` (SPEC-02 §3.1).
pub fn encode_csv_cscriptnum(val: u32) -> Result<Vec<u8>, &'static str> {
    if val == 0 || val > 65535 {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    if val <= 16 {
        return Ok(vec![0x50 + val as u8]);
    }
    let mut num_bytes = Vec::new();
    let mut v = val;
    while v > 0 {
        num_bytes.push((v & 0xff) as u8);
        v >>= 8;
    }
    if (num_bytes.last().unwrap() & 0x80) != 0 {
        num_bytes.push(0x00);
    }
    let mut out = Vec::with_capacity(1 + num_bytes.len());
    out.push(num_bytes.len() as u8);
    out.extend_from_slice(&num_bytes);
    Ok(out)
}

fn push_pk33(out: &mut Vec<u8>, pk_hex: &str) -> Result<[u8; 32], &'static str> {
    let pk = decode_hex33(pk_hex).ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
    if !is_valid_secp256k1_compressed_pk(pk_hex) {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    out.push(33);
    out.extend_from_slice(&pk);
    let mut x = [0u8; 32];
    x.copy_from_slice(&pk[1..33]);
    Ok(x)
}

fn extract_branch_key_spec_pks(spec: &Value) -> Result<(bool, u8, Vec<String>), &'static str> {
    if let Some(pk) = spec.as_str() {
        if !is_valid_secp256k1_compressed_pk(pk) {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
        return Ok((false, 1, vec![pk.to_string()]));
    }
    let obj = spec.as_object().ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
    let m = obj
        .get("m")
        .and_then(|v| v.as_u64())
        .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
    let pks_arr = obj
        .get("pks")
        .and_then(|v| v.as_array())
        .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
    let n = pks_arr.len();
    if !(2..=5).contains(&n) || m < 1 || m as usize > n {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    let mut pks = Vec::with_capacity(n);
    for item in pks_arr {
        let s = item.as_str().ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
        if !is_valid_secp256k1_compressed_pk(s) {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
        pks.push(s.to_string());
    }
    for w in pks.windows(2) {
        if w[0] >= w[1] {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
    }
    Ok((true, m as u8, pks))
}

fn emit_clause(
    out: &mut Vec<u8>,
    spec: &Value,
    verify: bool,
    seen_x: &mut HashSet<[u8; 32]>,
) -> Result<(), &'static str> {
    let (is_multi, m, pks) = extract_branch_key_spec_pks(spec)?;
    if !is_multi {
        let x = push_pk33(out, &pks[0])?;
        if !seen_x.insert(x) {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
        out.push(if verify { OP_CHECKSIGVERIFY } else { OP_CHECKSIG });
    } else {
        out.push(0x50 + m);
        for pk in &pks {
            let x = push_pk33(out, pk)?;
            if !seen_x.insert(x) {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
        }
        out.push(0x50 + pks.len() as u8);
        out.push(if verify {
            OP_CHECKMULTISIGVERIFY
        } else {
            OP_CHECKMULTISIG
        });
    }
    Ok(())
}

fn canonical_pair_lt(a: &Value, b: &Value) -> Result<bool, &'static str> {
    let ja = jcs_encode(a).map_err(|_| "CHAIN_SCRIPT_UNSUPPORTED")?;
    let jb = jcs_encode(b).map_err(|_| "CHAIN_SCRIPT_UNSUPPORTED")?;
    Ok(ja < jb)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledScriptPolicy {
    pub script_pubkey: Vec<u8>,
    pub witness_script: Vec<u8>,
}

/// Compile any `ScriptPolicy` to `(script_pubkey, witness_script)` per `SPEC-02 §3.1`.
/// Enforces canonical input ordering, `1 <= m <= n`, and pairwise distinct 32-byte x-coordinates.
pub fn compile_script_policy(policy: &Value) -> Result<CompiledScriptPolicy, &'static str> {
    let obj = policy.as_object().ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
    let kind = obj
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;

    let mut seen_x: HashSet<[u8; 32]> = HashSet::new();

    match kind {
        "key" => {
            let pk_hex = obj
                .get("pk")
                .and_then(|v| v.as_str())
                .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            let pk = decode_hex33(pk_hex).ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            if !is_valid_secp256k1_compressed_pk(pk_hex) {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            let h160 = hash160(&pk);
            let mut spk = Vec::with_capacity(22);
            spk.push(0x00);
            spk.push(0x14);
            spk.extend_from_slice(&h160);
            Ok(CompiledScriptPolicy {
                script_pubkey: spk,
                witness_script: Vec::new(),
            })
        }
        "multisig" => {
            let m = obj
                .get("m")
                .and_then(|v| v.as_u64())
                .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            let pks_arr = obj
                .get("pks")
                .and_then(|v| v.as_array())
                .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            let n = pks_arr.len();
            if !(1..=15).contains(&n) || m < 1 || m as usize > n {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            let mut pks = Vec::with_capacity(n);
            for item in pks_arr {
                let s = item.as_str().ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                pks.push(s);
            }
            for w in pks.windows(2) {
                if w[0] >= w[1] {
                    return Err("CHAIN_SCRIPT_UNSUPPORTED");
                }
            }
            let mut ws = Vec::new();
            ws.push(0x50 + m as u8);
            for pk in &pks {
                let x = push_pk33(&mut ws, pk)?;
                if !seen_x.insert(x) {
                    return Err("CHAIN_SCRIPT_UNSUPPORTED");
                }
            }
            ws.push(0x50 + n as u8);
            ws.push(OP_CHECKMULTISIG);
            Ok(p2wsh_from_ws(ws))
        }
        "branch" => {
            let template = obj
                .get("template")
                .and_then(|v| v.as_str())
                .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            let keys = obj
                .get("keys")
                .and_then(|v| v.as_object())
                .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            let mut ws = Vec::new();
            match template {
                "either_of_2" => {
                    let a = keys.get("a").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    let b = keys.get("b").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    if !canonical_pair_lt(a, b)? {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                    if a.is_string() && b.is_string() {
                        ws.push(OP_1);
                        let xa = push_pk33(&mut ws, a.as_str().unwrap())?;
                        if !seen_x.insert(xa) {
                            return Err("CHAIN_SCRIPT_UNSUPPORTED");
                        }
                        let xb = push_pk33(&mut ws, b.as_str().unwrap())?;
                        if !seen_x.insert(xb) {
                            return Err("CHAIN_SCRIPT_UNSUPPORTED");
                        }
                        ws.push(0x52); // OP_2
                        ws.push(OP_CHECKMULTISIG);
                    } else {
                        ws.push(OP_IF);
                        emit_clause(&mut ws, a, false, &mut seen_x)?;
                        ws.push(OP_ELSE);
                        emit_clause(&mut ws, b, false, &mut seen_x)?;
                        ws.push(OP_ENDIF);
                    }
                }
                "both_of_2" => {
                    let a = keys.get("a").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    let b = keys.get("b").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    if !canonical_pair_lt(a, b)? {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                    if a.is_string() && b.is_string() {
                        ws.push(0x52); // OP_2
                        let xa = push_pk33(&mut ws, a.as_str().unwrap())?;
                        if !seen_x.insert(xa) {
                            return Err("CHAIN_SCRIPT_UNSUPPORTED");
                        }
                        let xb = push_pk33(&mut ws, b.as_str().unwrap())?;
                        if !seen_x.insert(xb) {
                            return Err("CHAIN_SCRIPT_UNSUPPORTED");
                        }
                        ws.push(0x52); // OP_2
                        ws.push(OP_CHECKMULTISIG);
                    } else {
                        emit_clause(&mut ws, a, true, &mut seen_x)?;
                        emit_clause(&mut ws, b, false, &mut seen_x)?;
                    }
                }
                "arbiter_or_both" => {
                    let a = keys.get("a").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    let b = keys.get("b").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    let arbiter = keys.get("arbiter").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    let (Some(as_), Some(bs_)) = (a.as_str(), b.as_str()) else {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    };
                    if as_ >= bs_ {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                    ws.push(OP_IF);
                    ws.push(0x52); // OP_2
                    let xa = push_pk33(&mut ws, as_)?;
                    if !seen_x.insert(xa) {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                    let xb = push_pk33(&mut ws, bs_)?;
                    if !seen_x.insert(xb) {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                    ws.push(0x52); // OP_2
                    ws.push(OP_CHECKMULTISIG);
                    ws.push(OP_ELSE);
                    emit_clause(&mut ws, arbiter, false, &mut seen_x)?;
                    ws.push(OP_ENDIF);
                }
                "single_use_1_of_2" => {
                    let issuer = keys
                        .get("issuer")
                        .and_then(|v| v.as_str())
                        .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    let grantee = keys
                        .get("grantee")
                        .and_then(|v| v.as_str())
                        .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    ws.push(OP_IF);
                    let xi = push_pk33(&mut ws, issuer)?;
                    if !seen_x.insert(xi) {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                    ws.push(OP_CHECKSIG);
                    ws.push(OP_ELSE);
                    let xg = push_pk33(&mut ws, grantee)?;
                    if !seen_x.insert(xg) {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                    ws.push(OP_CHECKSIG);
                    ws.push(OP_ENDIF);
                }
                "guardian_slot_pending" => {
                    let disposer = keys.get("disposer").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    let challenger = keys.get("challenger").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    let guardian = keys
                        .get("guardian")
                        .and_then(|v| v.as_str())
                        .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    let delay = obj
                        .get("delay_blocks")
                        .and_then(|v| v.as_u64())
                        .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                    if !(1..=65535).contains(&delay) {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                    ws.push(OP_IF);
                    emit_clause(&mut ws, disposer, false, &mut seen_x)?;
                    ws.push(OP_ELSE);
                    ws.push(OP_IF);
                    emit_clause(&mut ws, challenger, false, &mut seen_x)?;
                    ws.push(OP_ELSE);
                    let csv_bytes = encode_csv_cscriptnum(delay as u32)?;
                    ws.extend_from_slice(&csv_bytes);
                    ws.push(OP_CHECKSEQUENCEVERIFY);
                    ws.push(OP_DROP);
                    let xg = push_pk33(&mut ws, guardian)?;
                    if !seen_x.insert(xg) {
                        return Err("CHAIN_SCRIPT_UNSUPPORTED");
                    }
                    ws.push(OP_CHECKSIG);
                    ws.push(OP_ENDIF);
                    ws.push(OP_ENDIF);
                }
                _ => return Err("CHAIN_SCRIPT_UNSUPPORTED"),
            }
            Ok(p2wsh_from_ws(ws))
        }
        _ => Err("CHAIN_SCRIPT_UNSUPPORTED"),
    }
}

fn p2wsh_from_ws(ws: Vec<u8>) -> CompiledScriptPolicy {
    let h = sha256(&ws);
    let mut spk = Vec::with_capacity(34);
    spk.push(0x00);
    spk.push(0x20);
    spk.extend_from_slice(&h);
    CompiledScriptPolicy {
        script_pubkey: spk,
        witness_script: ws,
    }
}

/// Canonical comparator for BranchKeySpec (for `a < b` in `either_of_2` / `both_of_2`).
pub fn cmp_branch_key_spec(a: &Value, b: &Value) -> std::cmp::Ordering {
    let ja = jcs_encode(a).unwrap_or_default();
    let jb = jcs_encode(b).unwrap_or_default();
    ja.cmp(&jb)
}

/// Build canonical `both_of_2(k1, k2)` ScriptPolicy with `a < b`.
pub fn canonical_both_of_2(k1: &Value, k2: &Value) -> Result<Value, &'static str> {
    let (a, b) = match cmp_branch_key_spec(k1, k2) {
        std::cmp::Ordering::Less => (k1.clone(), k2.clone()),
        std::cmp::Ordering::Greater => (k2.clone(), k1.clone()),
        std::cmp::Ordering::Equal => return Err("CHAIN_SCRIPT_UNSUPPORTED"),
    };
    Ok(serde_json::json!({
        "kind": "branch",
        "template": "both_of_2",
        "keys": { "a": a, "b": b }
    }))
}

/// Build canonical `either_of_2(k1, k2)` ScriptPolicy with `a < b`.
pub fn canonical_either_of_2(k1: &Value, k2: &Value) -> Result<Value, &'static str> {
    let (a, b) = match cmp_branch_key_spec(k1, k2) {
        std::cmp::Ordering::Less => (k1.clone(), k2.clone()),
        std::cmp::Ordering::Greater => (k2.clone(), k1.clone()),
        std::cmp::Ordering::Equal => return Err("CHAIN_SCRIPT_UNSUPPORTED"),
    };
    Ok(serde_json::json!({
        "kind": "branch",
        "template": "either_of_2",
        "keys": { "a": a, "b": b }
    }))
}

/// Extract compressed 32-byte x-coordinates from a single BranchKeySpec.
pub fn extract_branch_key_spec_xcoords(spec: &Value) -> Result<Vec<[u8; 32]>, &'static str> {
    let (_, _, pks) = extract_branch_key_spec_pks(spec)?;
    let mut out = Vec::with_capacity(pks.len());
    for pk in pks {
        let raw = decode_hex33(&pk).ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
        let mut x = [0u8; 32];
        x.copy_from_slice(&raw[1..33]);
        out.push(x);
    }
    Ok(out)
}

/// Semantic validation of a ScriptPolicy (Step 9b.6 -> CHAIN_SCRIPT_UNSUPPORTED).
pub fn validate_script_policy_semantics(policy: &Value) -> Result<(), &'static str> {
    compile_script_policy(policy).map(|_| ())
}

/// Semantic validation of a BranchKeySpec (Step 9b.6 -> CHAIN_SCRIPT_UNSUPPORTED).
pub fn validate_branch_key_spec_semantics(spec: &Value) -> Result<(), &'static str> {
    let (_, _, pks) = extract_branch_key_spec_pks(spec)?;
    let mut xcoords = std::collections::HashSet::new();
    for pk in pks {
        let raw = decode_hex33(&pk).ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
        if !xcoords.insert(raw[1..33].to_vec()) {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
    }
    Ok(())
}

/// Extract all compressed secp256k1 32-byte x-coordinates from a ScriptPolicy (for disjointness checks).
pub fn extract_script_policy_xcoords(policy: &Value) -> Result<Vec<[u8; 32]>, &'static str> {
    let mut out = Vec::new();
    let collect_spec = |spec: &Value, out: &mut Vec<[u8; 32]>| -> Result<(), &'static str> {
        let (_, _, pks) = extract_branch_key_spec_pks(spec)?;
        for pk in pks {
            let raw = decode_hex33(&pk).ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            let mut x = [0u8; 32];
            x.copy_from_slice(&raw[1..33]);
            out.push(x);
        }
        Ok(())
    };
    let obj = policy.as_object().ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
    match obj.get("kind").and_then(|v| v.as_str()) {
        Some("key") => {
            let pk = obj
                .get("pk")
                .and_then(|v| v.as_str())
                .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            let raw = decode_hex33(pk).ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            let mut x = [0u8; 32];
            x.copy_from_slice(&raw[1..33]);
            out.push(x);
        }
        Some("multisig") => {
            let pks = obj
                .get("pks")
                .and_then(|v| v.as_array())
                .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            for pk in pks {
                let raw = pk
                    .as_str()
                    .and_then(decode_hex33)
                    .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
                let mut x = [0u8; 32];
                x.copy_from_slice(&raw[1..33]);
                out.push(x);
            }
        }
        Some("branch") => {
            let keys = obj
                .get("keys")
                .and_then(|v| v.as_object())
                .ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            for (_, v) in keys {
                collect_spec(v, &mut out)?;
            }
        }
        _ => return Err("CHAIN_SCRIPT_UNSUPPORTED"),
    }
    Ok(out)
}

// ============================================================================
// Namecoin Prefix Script Parser (SPEC-02 §3.2)
// ============================================================================

/// Returns true iff `spk` is a standard BIP-141/341/P2A witness program
/// (`len == 2 + spk[1]`, `spk[0] == 0x00 || 0x51..=0x60`, `2 <= spk[1] <= 40`).
pub fn is_standard_witness_program(spk: &[u8]) -> bool {
    if spk.len() < 4 || spk.len() > 42 {
        return false;
    }
    let ver = spk[0];
    let prog_len = spk[1] as usize;
    (ver == 0x00 || (0x51..=0x60).contains(&ver))
        && (2..=40).contains(&prog_len)
        && spk.len() == 2 + prog_len
}

fn is_valid_segwit_v0_spk(spk: &[u8]) -> bool {
    (spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14)
        || (spk.len() == 34 && spk[0] == 0x00 && spk[1] == 0x20)
}

/// Read a strict minimal Namecoin `CNameScript` data push (SPEC-02 §3.2):
/// - empty -> OP_0 (0x00)
/// - 1..=75 bytes -> 0x01..=0x4b <bytes> (including 1-byte pushes of 0x01..=0x10 and 0x81!)
/// - 76..=255 bytes -> OP_PUSHDATA1 (0x4c) <1B len> <bytes>
/// - 256..=1023 bytes -> OP_PUSHDATA2 (0x4d) <2B LE len> <bytes>
fn read_minimal_name_push<'a>(script: &'a [u8], pos: &mut usize) -> Result<&'a [u8], &'static str> {
    if *pos >= script.len() {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    let op = script[*pos];
    *pos += 1;
    let len = match op {
        0x00 => 0usize,
        0x01..=0x4b => op as usize,
        0x4c => {
            if *pos >= script.len() {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            let l = script[*pos] as usize;
            *pos += 1;
            if l < 76 {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            l
        }
        0x4d => {
            if *pos + 2 > script.len() {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            let l = u16::from_le_bytes([script[*pos], script[*pos + 1]]) as usize;
            *pos += 2;
            if l < 256 || l > 1023 {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            l
        }
        _ => return Err("CHAIN_SCRIPT_UNSUPPORTED"),
    };
    if *pos + len > script.len() {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    let slice = &script[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedNameOutput {
    NameNew {
        hash20: [u8; 20],
        trailing_script_pubkey: Vec<u8>,
    },
    NameFirstUpdate {
        name: Vec<u8>,
        rand: Vec<u8>,
        value: Vec<u8>,
        trailing_script_pubkey: Vec<u8>,
    },
    NameUpdate {
        name: Vec<u8>,
        value: Vec<u8>,
        trailing_script_pubkey: Vec<u8>,
    },
}

impl ParsedNameOutput {
    pub fn trailing_script_pubkey(&self) -> &[u8] {
        match self {
            ParsedNameOutput::NameNew {
                trailing_script_pubkey,
                ..
            }
            | ParsedNameOutput::NameFirstUpdate {
                trailing_script_pubkey,
                ..
            }
            | ParsedNameOutput::NameUpdate {
                trailing_script_pubkey,
                ..
            } => trailing_script_pubkey,
        }
    }

    pub fn op_str(&self) -> &'static str {
        match self {
            ParsedNameOutput::NameNew { .. } => "NAME_NEW",
            ParsedNameOutput::NameFirstUpdate { .. } => "NAME_FIRSTUPDATE",
            ParsedNameOutput::NameUpdate { .. } => "NAME_UPDATE",
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            ParsedNameOutput::NameNew {
                hash20,
                trailing_script_pubkey,
            } => json!({
                "op": "NAME_NEW",
                "hash20": hex::encode(hash20),
                "trailing_script_pubkey": hex::encode(trailing_script_pubkey),
            }),
            ParsedNameOutput::NameFirstUpdate {
                name,
                rand,
                value,
                trailing_script_pubkey,
            } => json!({
                "op": "NAME_FIRSTUPDATE",
                "name": String::from_utf8_lossy(name),
                "rand": hex::encode(rand),
                "value": String::from_utf8_lossy(value),
                "trailing_script_pubkey": hex::encode(trailing_script_pubkey),
            }),
            ParsedNameOutput::NameUpdate {
                name,
                value,
                trailing_script_pubkey,
            } => json!({
                "op": "NAME_UPDATE",
                "name": String::from_utf8_lossy(name),
                "value": String::from_utf8_lossy(value),
                "trailing_script_pubkey": hex::encode(trailing_script_pubkey),
            }),
        }
    }
}

pub fn parse_name_output(script: &[u8]) -> Result<ParsedNameOutput, &'static str> {
    if script.is_empty() || is_standard_witness_program(script) {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    let mut pos = 1usize;
    match script[0] {
        OP_NAME_NEW => {
            let h = read_minimal_name_push(script, &mut pos)?;
            if h.len() != 20 {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            if pos >= script.len() || script[pos] != OP_2DROP {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            pos += 1;
            let trailing = &script[pos..];
            if !is_valid_segwit_v0_spk(trailing) {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            Ok(ParsedNameOutput::NameNew {
                hash20: h.try_into().unwrap(),
                trailing_script_pubkey: trailing.to_vec(),
            })
        }
        OP_NAME_FIRSTUPDATE => {
            let name = read_minimal_name_push(script, &mut pos)?;
            let rand = read_minimal_name_push(script, &mut pos)?;
            let value = read_minimal_name_push(script, &mut pos)?;
            if name.is_empty() || rand.len() > 20 {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            if pos + 2 > script.len() || script[pos] != OP_2DROP || script[pos + 1] != OP_2DROP {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            pos += 2;
            let trailing = &script[pos..];
            if !is_valid_segwit_v0_spk(trailing) {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            Ok(ParsedNameOutput::NameFirstUpdate {
                name: name.to_vec(),
                rand: rand.to_vec(),
                value: value.to_vec(),
                trailing_script_pubkey: trailing.to_vec(),
            })
        }
        OP_NAME_UPDATE => {
            let name = read_minimal_name_push(script, &mut pos)?;
            let value = read_minimal_name_push(script, &mut pos)?;
            if name.is_empty() {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            if pos + 2 > script.len() || script[pos] != OP_2DROP || script[pos + 1] != OP_DROP {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            pos += 2;
            let trailing = &script[pos..];
            if !is_valid_segwit_v0_spk(trailing) {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            Ok(ParsedNameOutput::NameUpdate {
                name: name.to_vec(),
                value: value.to_vec(),
                trailing_script_pubkey: trailing.to_vec(),
            })
        }
        _ => Err("CHAIN_SCRIPT_UNSUPPORTED"),
    }
}

// ============================================================================
// Framed SLNK OP_RETURN Decoder (SPEC-02 §5.2)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSlnkFrame {
    pub action: u8,
    pub version: u8,
    pub commitment: [u8; 32],
    pub loc_type: u8,
    pub pointer: Option<[u8; 32]>,
    pub h_c: Option<u64>,
    pub advisory: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpReturnDecoded {
    Frame(DecodedSlnkFrame),
    CriticalForwardOnly { action: u8 },
    IgnoredSibling,
}

impl OpReturnDecoded {
    pub fn to_json(&self) -> Value {
        match self {
            OpReturnDecoded::CriticalForwardOnly { action } => json!({
                "action": format!("0x{:02x}", action),
                "critical_scope": "forward_only",
            }),
            OpReturnDecoded::IgnoredSibling => json!({"ignored": true}),
            OpReturnDecoded::Frame(f) => {
                let mut m = serde_json::Map::new();
                m.insert("action".into(), Value::String(format!("0x{:02x}", f.action)));
                if f.advisory {
                    m.insert("advisory".into(), Value::Bool(true));
                }
                m.insert("commitment".into(), Value::String(hex::encode(f.commitment)));
                if let Some(hc) = f.h_c {
                    m.insert("h_c".into(), Value::Number(serde_json::Number::from(hc)));
                }
                m.insert(
                    "loc_type".into(),
                    Value::String(format!("0x{:02x}", f.loc_type)),
                );
                if let Some(ptr) = f.pointer {
                    m.insert("pointer".into(), Value::String(hex::encode(ptr)));
                }
                m.insert(
                    "version".into(),
                    Value::Number(serde_json::Number::from(f.version)),
                );
                Value::Object(m)
            }
        }
    }
}

pub fn is_slnk_script(script: &[u8]) -> bool {
    script.len() >= 6 && script[0] == OP_RETURN && script[1] == 0x05 && &script[2..6] == b"SLNK"
}

pub fn is_slsc_sibling_script(script: &[u8]) -> bool {
    script.len() >= 6 && script[0] == OP_RETURN && script[1] == 0x05 && &script[2..6] == b"SLSC"
}

fn allowed_locators_for_action(action: u8) -> &'static [u8] {
    match action {
        0x02 => &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05],
        0x0b | 0x0e | 0x10 | 0x11 => &[0x00],
        0x01 | 0x03 | 0x04 | 0x05 | 0x07 | 0x08 | 0x09 | 0x0a | 0x0c | 0x0d | 0x0f | 0x12
        | 0x13 | 0x14 => &[0x00, 0x01, 0x03, 0x04, 0x05],
        0x20..=0x2f => &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05],
        _ => &[],
    }
}

pub fn decode_opreturn(script: &[u8]) -> Result<OpReturnDecoded, &'static str> {
    if is_slsc_sibling_script(script) {
        return Ok(OpReturnDecoded::IgnoredSibling);
    }
    // 1. Outer envelope check (always FIRST -> CHAIN_FRAME_INVALID)
    if script.len() < 9 || script.len() > 83 {
        return Err("CHAIN_FRAME_INVALID");
    }
    if script[0] != OP_RETURN || script[1] != 0x05 || &script[2..6] != b"SLNK" {
        return Err("CHAIN_FRAME_INVALID");
    }
    let action = script[6];
    let push_len = script[7];
    // Strictly direct length prefix 0x01..=0x4b (1..=75) reaching end-of-script
    if !(0x01..=0x4b).contains(&push_len) {
        return Err("CHAIN_FRAME_INVALID");
    }
    let payload = &script[8..];
    if payload.len() != push_len as usize {
        return Err("CHAIN_FRAME_INVALID");
    }

    // 3. Critical forward-only reserved range (0x15..=0x1f): do NOT parse payload internals
    if (0x15..=0x1f).contains(&action) {
        return Ok(OpReturnDecoded::CriticalForwardOnly { action });
    }

    // 5. Reserved 0x06 or unknown outside known/0x15..=0x2f
    if action == 0x00 || action == 0x06 || action > 0x2f {
        return Err("CHAIN_FRAME_INVALID");
    }

    // 2 & 4. Known v1.0 actions (0x01..=0x05, 0x07..=0x14) or Advisory (0x20..=0x2f)
    if action == 0x0b {
        if payload.len() != 42 {
            return Err("CHAIN_FRAME_INVALID");
        }
        let version = payload[0];
        if version != 0x01 {
            return Err("CHAIN_FRAME_INVALID");
        }
        let commitment: [u8; 32] = payload[1..33].try_into().unwrap();
        let h_c = u64::from_le_bytes(payload[33..41].try_into().unwrap());
        let loc_type = payload[41];
        if loc_type != 0x00 {
            return Err("CHAIN_FRAME_INVALID");
        }
        return Ok(OpReturnDecoded::Frame(DecodedSlnkFrame {
            action,
            version,
            commitment,
            loc_type,
            pointer: None,
            h_c: Some(h_c),
            advisory: false,
        }));
    }

    // Standard payload: version(1B=0x01) || commitment(32B) || loc_type(1B) || [pointer:0B|32B]
    if payload.len() != 34 && payload.len() != 66 {
        return Err("CHAIN_FRAME_INVALID");
    }
    let version = payload[0];
    if version != 0x01 {
        return Err("CHAIN_FRAME_INVALID");
    }
    let commitment: [u8; 32] = payload[1..33].try_into().unwrap();
    let loc_type = payload[33];
    let allowed = allowed_locators_for_action(action);
    if !allowed.contains(&loc_type) {
        return Err("CHAIN_FRAME_INVALID");
    }
    let pointer = if loc_type == 0x00 {
        if payload.len() != 34 {
            return Err("CHAIN_FRAME_INVALID");
        }
        None
    } else {
        if payload.len() != 66 {
            return Err("CHAIN_FRAME_INVALID");
        }
        Some(payload[34..66].try_into().unwrap())
    };
    Ok(OpReturnDecoded::Frame(DecodedSlnkFrame {
        action,
        version,
        commitment,
        loc_type,
        pointer,
        h_c: None,
        advisory: (0x20..=0x2f).contains(&action),
    }))
}

pub fn encode_opreturn(
    action: u8,
    commitment: &[u8; 32],
    loc_type: u8,
    pointer: Option<&[u8; 32]>,
    h_c: Option<u64>,
) -> Result<Vec<u8>, &'static str> {
    let mut payload = Vec::new();
    payload.push(0x01);
    payload.extend_from_slice(commitment);
    if action == 0x0b {
        let hc = h_c.ok_or("CHAIN_FRAME_INVALID")?;
        payload.extend_from_slice(&hc.to_le_bytes());
        payload.push(0x00);
    } else {
        payload.push(loc_type);
        if loc_type != 0x00 {
            let p = pointer.ok_or("CHAIN_FRAME_INVALID")?;
            payload.extend_from_slice(p);
        }
    }
    let mut script = Vec::with_capacity(8 + payload.len());
    script.push(OP_RETURN);
    script.push(0x05);
    script.extend_from_slice(b"SLNK");
    script.push(action);
    script.push(payload.len() as u8);
    script.extend_from_slice(&payload);
    Ok(script)
}

// ============================================================================
// Namecoin Consensus Retarget, Block Headers, CAuxPow & Bitcoin/Namecoin Tx
// (PROFILE-artifact-v1 §3 & §3.1)
// ============================================================================

pub fn main_pow_limit() -> BigUint {
    BigUint::parse_bytes(
        b"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        16,
    )
    .unwrap()
}

pub fn regtest_pow_limit() -> BigUint {
    BigUint::parse_bytes(
        b"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        16,
    )
    .unwrap()
}

pub fn compact_to_target(nbits: u32) -> Option<BigUint> {
    let exp = (nbits >> 24) as usize;
    let mant = nbits & 0x007fffff;
    let neg = (nbits & 0x00800000) != 0;
    if neg && mant != 0 {
        return None;
    }
    if mant == 0 {
        return Some(BigUint::zero());
    }
    let val = if exp <= 3 {
        BigUint::from(mant >> (8 * (3 - exp)))
    } else {
        if exp > 34 {
            return None;
        }
        BigUint::from(mant) << (8 * (exp - 3))
    };
    Some(val)
}

pub fn target_to_compact(target: &BigUint) -> u32 {
    if target.is_zero() {
        return 0;
    }
    let bytes = target.to_bytes_be();
    let mut size = bytes.len() as u32;
    let mut compact: u32 = if size <= 3 {
        let mut v = 0u32;
        for &b in &bytes {
            v = (v << 8) | (b as u32);
        }
        v << (8 * (3 - size))
    } else {
        ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32)
    };
    if (compact & 0x00800000) != 0 {
        compact >>= 8;
        size += 1;
    }
    compact | (size << 24)
}

/// Exact Namecoin Core `nc28.0` retarget calculation (`src/pow.cpp:47-55`, `SL-ARTF-006`).
pub fn compute_namecoin_next_bits(
    height: u64,
    prev_bits: u32,
    prev_block_time: u64,
    epoch_start_time: u64,
    is_regtest: bool,
) -> Option<u32> {
    if is_regtest || height == 0 || height % 2016 != 0 {
        return Some(prev_bits);
    }
    let old_target = compact_to_target(prev_bits)?;
    let diff = (prev_block_time as i128) - (epoch_start_time as i128);
    let actual_timespan = diff.clamp(302_400, 4_838_400) as u64;
    let pow_limit = main_pow_limit();
    let mut new_target = (old_target * BigUint::from(actual_timespan)) / BigUint::from(1_209_600u64);
    if new_target > pow_limit {
        new_target = pow_limit;
    }
    Some(target_to_compact(&new_target))
}

/// Compute expected ancestor height for Namecoin retarget boundary `H % 2016 == 0` (`H > 0`).
pub fn namecoin_retarget_ancestor_height(height: u64) -> u64 {
    const AUXPOW_START_MAIN: u64 = 19200;
    let blocks_back = if height > 2016 && (height - 1) >= AUXPOW_START_MAIN {
        2016
    } else {
        2015
    };
    (height - 1).saturating_sub(blocks_back)
}

/// Compute block work for a given `nBits`: `floor(2^256 / (target + 1))`.
pub fn block_work(nbits: u32) -> Option<BigUint> {
    let target = compact_to_target(nbits)?;
    if target.is_zero() {
        return None;
    }
    let two_256 = BigUint::from(1u8) << 256;
    Some(two_256 / (target + BigUint::from(1u8)))
}

#[derive(Debug, Clone)]
pub struct ParsedHeader {
    pub version: u32,
    pub prev_block_hash: [u8; 32], // display order (big-endian)
    pub merkle_root: [u8; 32],     // internal byte order (little-endian as stored in header)
    pub time: u32,
    pub nbits: u32,
    pub nonce: u32,
    pub hash_internal: [u8; 32], // raw sha256d(header)
    pub hash_display: [u8; 32],  // reversed sha256d(header)
}

pub fn parse_block_header_80(raw: &[u8]) -> Option<ParsedHeader> {
    if raw.len() != 80 {
        return None;
    }
    let version = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let mut prev_display = [0u8; 32];
    prev_display.copy_from_slice(&raw[4..36]);
    prev_display.reverse();
    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(&raw[36..68]);
    let time = u32::from_le_bytes(raw[68..72].try_into().unwrap());
    let nbits = u32::from_le_bytes(raw[72..76].try_into().unwrap());
    let nonce = u32::from_le_bytes(raw[76..80].try_into().unwrap());
    let hash_internal = sha256d(raw);
    let mut hash_display = hash_internal;
    hash_display.reverse();
    Some(ParsedHeader {
        version,
        prev_block_hash: prev_display,
        merkle_root,
        time,
        nbits,
        nonce,
        hash_internal,
        hash_display,
    })
}

pub fn hash_meets_target(hash_display: &[u8; 32], nbits: u32, pow_limit: &BigUint) -> bool {
    let Some(target) = compact_to_target(nbits) else {
        return false;
    };
    if target.is_zero() || target > *pow_limit {
        return false;
    }
    let h_val = BigUint::from_bytes_be(hash_display);
    h_val <= target
}

/// Bitcoin/Namecoin transaction parser (legacy and SegWit v0 BIP-141).
#[derive(Debug, Clone)]
pub struct ParsedTxIn {
    pub prev_txid_internal: [u8; 32],
    pub prev_vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ParsedTxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ParsedTx {
    pub version: u32,
    pub has_witness: bool,
    pub vin: Vec<ParsedTxIn>,
    pub vout: Vec<ParsedTxOut>,
    pub locktime: u32,
    pub non_witness_bytes: Vec<u8>,
    pub full_bytes_len: usize,
}

impl ParsedTx {
    pub fn txid_internal(&self) -> [u8; 32] {
        sha256d(&self.non_witness_bytes)
    }

    pub fn txid_display_hex(&self) -> String {
        let mut h = self.txid_internal();
        h.reverse();
        hex::encode(h)
    }

    pub fn wtxid_internal(&self, raw_full: &[u8]) -> [u8; 32] {
        if self.has_witness {
            sha256d(raw_full)
        } else {
            self.txid_internal()
        }
    }
}

pub fn read_compact_size(data: &[u8], pos: &mut usize) -> Option<u64> {
    if *pos >= data.len() {
        return None;
    }
    let first = data[*pos];
    *pos += 1;
    match first {
        0..=0xfc => Some(first as u64),
        0xfd => {
            if *pos + 2 > data.len() {
                return None;
            }
            let v = u16::from_le_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos += 2;
            if v < 0xfd {
                return None;
            }
            Some(v)
        }
        0xfe => {
            if *pos + 4 > data.len() {
                return None;
            }
            let v = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap()) as u64;
            *pos += 4;
            if v <= 0xffff {
                return None;
            }
            Some(v)
        }
        0xff => {
            if *pos + 8 > data.len() {
                return None;
            }
            let v = u64::from_le_bytes(data[*pos..*pos + 8].try_into().unwrap());
            *pos += 8;
            if v <= 0xffff_ffff {
                return None;
            }
            Some(v)
        }
    }
}

pub fn write_compact_size(out: &mut Vec<u8>, v: u64) {
    if v < 0xfd {
        out.push(v as u8);
    } else if v <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(v as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

pub fn parse_raw_tx(raw: &[u8]) -> Option<ParsedTx> {
    if raw.len() < 10 {
        return None;
    }
    let mut pos = 0usize;
    let version = u32::from_le_bytes(raw[pos..pos + 4].try_into().ok()?);
    pos += 4;

    let mut has_witness = false;
    if pos + 2 <= raw.len() && raw[pos] == 0x00 && raw[pos + 1] == 0x01 {
        has_witness = true;
        pos += 2;
    }

    let vin_start = pos;
    let vin_count = read_compact_size(raw, &mut pos)? as usize;
    if vin_count == 0 || vin_count > 100_000 {
        return None;
    }
    let mut vin = Vec::with_capacity(vin_count);
    for _ in 0..vin_count {
        if pos + 36 > raw.len() {
            return None;
        }
        let prev_txid_internal: [u8; 32] = raw[pos..pos + 32].try_into().unwrap();
        pos += 32;
        let prev_vout = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let script_len = read_compact_size(raw, &mut pos)? as usize;
        if pos + script_len + 4 > raw.len() {
            return None;
        }
        let script_sig = raw[pos..pos + script_len].to_vec();
        pos += script_len;
        let sequence = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        vin.push(ParsedTxIn {
            prev_txid_internal,
            prev_vout,
            script_sig,
            sequence,
            witness: Vec::new(),
        });
    }

    let vout_count = read_compact_size(raw, &mut pos)? as usize;
    if vout_count > 100_000 {
        return None;
    }
    let mut vout = Vec::with_capacity(vout_count);
    for _ in 0..vout_count {
        if pos + 8 > raw.len() {
            return None;
        }
        let value = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let spk_len = read_compact_size(raw, &mut pos)? as usize;
        if pos + spk_len > raw.len() {
            return None;
        }
        let script_pubkey = raw[pos..pos + spk_len].to_vec();
        pos += spk_len;
        vout.push(ParsedTxOut {
            value,
            script_pubkey,
        });
    }
    let vout_end = pos;

    if has_witness {
        let mut any_nonempty_witness = false;
        for inp in &mut vin {
            let item_count = read_compact_size(raw, &mut pos)? as usize;
            if item_count > 1000 {
                return None;
            }
            if item_count > 0 {
                any_nonempty_witness = true;
            }
            let mut items = Vec::with_capacity(item_count);
            for _ in 0..item_count {
                let ilen = read_compact_size(raw, &mut pos)? as usize;
                if pos + ilen > raw.len() {
                    return None;
                }
                items.push(raw[pos..pos + ilen].to_vec());
                pos += ilen;
            }
            inp.witness = items;
        }
        if !any_nonempty_witness {
            return None;
        }
    }

    if pos + 4 != raw.len() {
        return None;
    }
    let locktime = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());

    let mut non_witness_bytes = Vec::with_capacity(8 + (vout_end - vin_start));
    non_witness_bytes.extend_from_slice(&raw[0..4]);
    non_witness_bytes.extend_from_slice(&raw[vin_start..vout_end]);
    non_witness_bytes.extend_from_slice(&raw[pos..pos + 4]);

    Some(ParsedTx {
        version,
        has_witness,
        vin,
        vout,
        locktime,
        non_witness_bytes,
        full_bytes_len: raw.len(),
    })
}

/// Fold a Bitcoin/Namecoin SHA-256d Merkle branch (internal byte order).
/// `branch_display_hex`: branch siblings encoded in hex.
/// Note: in Namecoin/Bitcoin RPC and SealLink vectors, check byte order carefully!
/// We support folding raw internal `[u8; 32]` siblings.
pub fn fold_bitcoin_merkle_branch(
    leaf_internal: [u8; 32],
    mut index: u32,
    branch_internal: &[[u8; 32]],
    reject_cve_2012_2459: bool,
) -> Option<[u8; 32]> {
    let mut cur = leaf_internal;
    for sib in branch_internal {
        if reject_cve_2012_2459 && (index & 1) == 1 && cur == *sib {
            return None;
        }
        let mut buf = [0u8; 64];
        if (index & 1) == 0 {
            buf[0..32].copy_from_slice(&cur);
            buf[32..64].copy_from_slice(sib);
        } else {
            buf[0..32].copy_from_slice(sib);
            buf[32..64].copy_from_slice(&cur);
        }
        cur = sha256d(&buf);
        index >>= 1;
    }
    if index != 0 {
        return None;
    }
    Some(cur)
}

/// Namecoin `CAuxPow::getExpectedIndex(nNonce, nChainId, h)` (`src/auxpow.cpp`).
pub fn auxpow_expected_index(nonce: u32, chain_id: u32, merkle_size: u32) -> u32 {
    let mut rand = nonce;
    rand = rand.wrapping_mul(1103515245).wrapping_add(12345);
    rand = rand.wrapping_add(chain_id);
    rand = rand.wrapping_mul(1103515245).wrapping_add(12345);
    rand % merkle_size
}

/// Verify a Namecoin block header's version, PoW, and CAuxPow (PROFILE-artifact-v1 §3.1).
/// Does NOT check MTP(11), retarget nBits, or prev_block_hash continuity (those are checked by the chain walker).
pub fn verify_namecoin_header_pow(
    header_hex: &str,
    height: u64,
    network: &str,
    auxpow: Option<&Value>,
) -> Result<ParsedHeader, &'static str> {
    let is_regtest = match network {
        "main" => false,
        "regtest" => true,
        _ => return Err("CHAIN_MISMATCH"),
    };
    let header_bytes = decode_hex_strict(header_hex).ok_or("TICKET_PROOF_INVALID")?;
    let hdr = parse_block_header_80(&header_bytes).ok_or("TICKET_PROOF_INVALID")?;

    let pow_limit = if is_regtest {
        regtest_pow_limit()
    } else {
        main_pow_limit()
    };

    if height == 0 {
        return Ok(hdr);
    }

    let auxpow_start: u64 = if is_regtest { 0 } else { 19200 };
    let legacy_before: u64 = if is_regtest { 0 } else { 19200 };

    let base_ver = hdr.version & 0x0000_00ff;
    let chain_id = hdr.version >> 16;
    let is_auxpow = (hdr.version & 0x0000_0100) != 0;

    if height >= legacy_before && chain_id != 1 {
        return Err("TICKET_PROOF_INVALID");
    }
    if is_regtest {
        if base_ver < 4 {
            return Err("TICKET_PROOF_INVALID");
        }
    } else {
        if height >= 335_000 && base_ver < 4 {
            return Err("TICKET_PROOF_INVALID");
        } else if height >= 250_000 && base_ver < 3 {
            return Err("TICKET_PROOF_INVALID");
        }
    }

    if !is_auxpow {
        if auxpow.is_some() {
            return Err("TICKET_PROOF_INVALID");
        }
        if !hash_meets_target(&hdr.hash_display, hdr.nbits, &pow_limit) {
            return Err("TICKET_PROOF_INVALID");
        }
        return Ok(hdr);
    }

    // AuxPoW path
    if height < auxpow_start || chain_id != 1 {
        return Err("TICKET_PROOF_INVALID");
    }
    let ap = auxpow.ok_or("TICKET_PROOF_INVALID")?;
    let parent_hdr_bytes = ap
        .get("parent_header_hex")
        .and_then(|v| v.as_str())
        .and_then(decode_hex_strict)
        .ok_or("TICKET_PROOF_INVALID")?;
    let parent_hdr = parse_block_header_80(&parent_hdr_bytes).ok_or("TICKET_PROOF_INVALID")?;

    // !parentBlock.IsAuxpow() (nc28.0 src/validation.cpp:1995-1998)
    if (parent_hdr.version & 0x0000_0100) != 0 {
        return Err("TICKET_PROOF_INVALID");
    }
    // fStrictChainId: parent chain_id != 1 (src/auxpow.cpp:40-50)
    if (parent_hdr.version >> 16) == 1 {
        return Err("TICKET_PROOF_INVALID");
    }
    // Parent PoW <= target(hdr.nbits)
    if !hash_meets_target(&parent_hdr.hash_display, hdr.nbits, &pow_limit) {
        return Err("TICKET_PROOF_INVALID");
    }

    let cb_bytes = ap
        .get("parent_coinbase_hex")
        .and_then(|v| v.as_str())
        .and_then(decode_hex_strict)
        .ok_or("TICKET_PROOF_INVALID")?;
    let cb_tx = parse_raw_tx(&cb_bytes).ok_or("TICKET_PROOF_INVALID")?;
    if cb_tx.vin.is_empty() {
        return Err("TICKET_PROOF_INVALID");
    }

    // Coinbase Merkle branch at index 0 into parent_hdr.merkle_root
    let cb_branch_arr = ap
        .get("coinbase_branch")
        .and_then(|v| v.as_array())
        .ok_or("TICKET_PROOF_INVALID")?;
    if cb_branch_arr.len() > 32 {
        return Err("TICKET_PROOF_INVALID");
    }
    let mut cb_branch = Vec::with_capacity(cb_branch_arr.len());
    for h in cb_branch_arr {
        let mut b = h
            .as_str()
            .and_then(decode_hex32)
            .ok_or("TICKET_PROOF_INVALID")?;
        b.reverse(); // display-hex -> internal byte order
        cb_branch.push(b);
    }
    let cb_root = fold_bitcoin_merkle_branch(cb_tx.txid_internal(), 0, &cb_branch, false)
        .ok_or("TICKET_PROOF_INVALID")?;
    if cb_root != parent_hdr.merkle_root {
        return Err("TICKET_PROOF_INVALID");
    }

    // Aux chain Merkle branch
    let chain_branch_arr = ap
        .get("chain_branch")
        .and_then(|v| v.as_array())
        .ok_or("TICKET_PROOF_INVALID")?;
    if chain_branch_arr.len() > 30 {
        return Err("TICKET_PROOF_INVALID");
    }
    let merkle_size = ap
        .get("chain_merkle_size")
        .and_then(|v| v.as_u64())
        .ok_or("TICKET_PROOF_INVALID")? as u32;
    let merkle_nonce = ap
        .get("chain_merkle_nonce")
        .and_then(|v| v.as_u64())
        .ok_or("TICKET_PROOF_INVALID")? as u32;
    if merkle_size != (1u32 << chain_branch_arr.len()) {
        return Err("TICKET_PROOF_INVALID");
    }
    let expected_idx = auxpow_expected_index(merkle_nonce, chain_id, merkle_size);
    let mut chain_branch = Vec::with_capacity(chain_branch_arr.len());
    for h in chain_branch_arr {
        let mut b = h
            .as_str()
            .and_then(decode_hex32)
            .ok_or("TICKET_PROOF_INVALID")?;
        b.reverse();
        chain_branch.push(b);
    }
    let aux_root_internal =
        fold_bitcoin_merkle_branch(hdr.hash_internal, expected_idx, &chain_branch, false)
            .ok_or("TICKET_PROOF_INVALID")?;
    let mut aux_root_reversed = aux_root_internal;
    aux_root_reversed.reverse();

    // Locate aux_root_reversed in parent_coinbase.vin[0].script_sig per Namecoin CAuxPow::check
    let script = &cb_tx.vin[0].script_sig;
    const MAGIC: [u8; 4] = [0xfa, 0xbe, 0x6d, 0x6d];

    let find_subslice = |hay: &[u8], needle: &[u8]| -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    };

    let pc_head = find_subslice(script, &MAGIC);
    let pc_root = find_subslice(script, &aux_root_reversed).ok_or("TICKET_PROOF_INVALID")?;

    if let Some(mh) = pc_head {
        // Must not have a second magic header before pc_root, and magic MUST immediately precede aux_root
        if script[mh + 4..].windows(4).any(|w| w == MAGIC) {
            return Err("TICKET_PROOF_INVALID");
        }
        if mh + 4 != pc_root {
            return Err("TICKET_PROOF_INVALID");
        }
    } else {
        // Omitted magic allowed ONLY if aux_root starts within the first 20 bytes
        if pc_root > 20 {
            return Err("TICKET_PROOF_INVALID");
        }
    }

    // Immediately after aux_root_reversed (32B): merkle_size (4B LE) || merkle_nonce (4B LE)
    let meta_pos = pc_root + 32;
    if meta_pos + 8 > script.len() {
        return Err("TICKET_PROOF_INVALID");
    }
    let script_msize = u32::from_le_bytes(script[meta_pos..meta_pos + 4].try_into().unwrap());
    let script_mnonce = u32::from_le_bytes(script[meta_pos + 4..meta_pos + 8].try_into().unwrap());
    if script_msize != merkle_size || script_mnonce != merkle_nonce {
        return Err("TICKET_PROOF_INVALID");
    }

    Ok(hdr)
}

/// Compute BIP-143 SegWit v0 sighash for input `input_idx` with `script_code` (WITHOUT CompactSize prefix;
/// this function adds `varint(len(script_code))`), `amount` in satoshis, and `sighash_type` byte.
pub fn bip143_sighash(
    tx: &ParsedTx,
    input_idx: usize,
    script_code: &[u8],
    amount: u64,
    sighash_type: u8,
) -> Option<[u8; 32]> {
    if input_idx >= tx.vin.len() {
        return None;
    }
    let anyone_can_pay = (sighash_type & 0x80) != 0;
    let base_type = sighash_type & 0x1f;

    let hash_prevouts = if !anyone_can_pay {
        let mut buf = Vec::with_capacity(tx.vin.len() * 36);
        for inp in &tx.vin {
            buf.extend_from_slice(&inp.prev_txid_internal);
            buf.extend_from_slice(&inp.prev_vout.to_le_bytes());
        }
        sha256d(&buf)
    } else {
        [0u8; 32]
    };

    let hash_sequence = if !anyone_can_pay && base_type != 0x02 && base_type != 0x03 {
        let mut buf = Vec::with_capacity(tx.vin.len() * 4);
        for inp in &tx.vin {
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        sha256d(&buf)
    } else {
        [0u8; 32]
    };

    let hash_outputs = if base_type != 0x02 && base_type != 0x03 {
        let mut buf = Vec::new();
        for out in &tx.vout {
            buf.extend_from_slice(&out.value.to_le_bytes());
            write_compact_size(&mut buf, out.script_pubkey.len() as u64);
            buf.extend_from_slice(&out.script_pubkey);
        }
        sha256d(&buf)
    } else if base_type == 0x03 && input_idx < tx.vout.len() {
        let out = &tx.vout[input_idx];
        let mut buf = Vec::new();
        buf.extend_from_slice(&out.value.to_le_bytes());
        write_compact_size(&mut buf, out.script_pubkey.len() as u64);
        buf.extend_from_slice(&out.script_pubkey);
        sha256d(&buf)
    } else {
        [0u8; 32]
    };

    let inp = &tx.vin[input_idx];
    let mut preimage = Vec::with_capacity(156 + script_code.len());
    preimage.extend_from_slice(&tx.version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&inp.prev_txid_internal);
    preimage.extend_from_slice(&inp.prev_vout.to_le_bytes());
    write_compact_size(&mut preimage, script_code.len() as u64);
    preimage.extend_from_slice(script_code);
    preimage.extend_from_slice(&amount.to_le_bytes());
    preimage.extend_from_slice(&inp.sequence.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&tx.locktime.to_le_bytes());
    preimage.extend_from_slice(&(sighash_type as u32).to_le_bytes());

    Some(sha256d(&preimage))
}
