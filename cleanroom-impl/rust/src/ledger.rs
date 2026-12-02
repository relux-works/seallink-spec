//! Namecoin ledger primitives and immutable Tier 1 snapshot validation.
use crate::{Check, Decision};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

mod chain;
mod contracts;
mod delegation;
pub use delegation::{capability_within, delegated_row, delegation_budget, delegation_ranges};
mod ward;
pub use ward::ward_approvals;
mod direct;
mod grants;
mod script;
pub use chain::{active_chain, evaluate_seal, funding, observe, witness};
pub use direct::{proof as verify_batch_proof, suite};
pub use grants::grant_anchor;
pub use script::{compile, parse_name};
type R<T> = Result<T, &'static str>;
const SCRIPT: &str = "CHAIN_SCRIPT_UNSUPPORTED";
const FRAME: &str = "CHAIN_FRAME_INVALID";
const CONSTRUCTION: &str = "CHAIN_TX_CONSTRUCTION";
const VOID: &str = "CHAIN_OBSERVATION_VOID";
const UNHEALTHY: &str = "CHAIN_UNHEALTHY";
const CLOCK: &str = "CHAIN_CLOCK_ERROR";

use crate::wire::hex;
fn unhex(value: &str) -> Option<Vec<u8>> {
    crate::wire::decode(value).ok()
}
fn bytes(v: &Value, err: &'static str) -> R<Vec<u8>> {
    v.as_str().and_then(unhex).ok_or(err)
}
fn tag(name: &str, payload: &[u8]) -> Vec<u8> {
    crate::wire::h_tag(name, payload).to_vec()
}
fn octet(n: u8) -> String {
    format!("0x{n:02x}")
}

/// Decode a script. Unrelated namespaces are ignored, including SLSC.
pub fn decode_frame(s: &[u8]) -> R<Option<Value>> {
    if !s.starts_with(b"\x6a\x05SLNK") {
        // A first pushed element naming SLNK still identifies the namespace
        // when it uses a noncanonical push or a wrong length.
        if s.first() == Some(&0x6a) {
            let offset = match s.get(1) {
                Some(0x01..=0x4b) => Some(2),
                Some(0x4c) => Some(3),
                Some(0x4d) => Some(4),
                Some(0x4e) => Some(6),
                _ => None,
            };
            if offset
                .and_then(|n| s.get(n..))
                .is_some_and(|payload| payload.starts_with(b"SLNK"))
            {
                return Err(FRAME);
            }
        }
        return Ok(None);
    }
    if !(9..=83).contains(&s.len()) || !(1..=75).contains(&s[7]) || s.len() != 8 + s[7] as usize {
        return Err(FRAME);
    }
    let a = s[6];
    let p = &s[8..];
    if (0x15..=0x1f).contains(&a) {
        return Ok(Some(
            json!({"action":octet(a),"critical_scope":"forward_only"}),
        ));
    }
    let advisory = (0x20..=0x2f).contains(&a);
    if (!advisory && !(1..=20).contains(&a)) || a == 6 || p.first() != Some(&1) || p.len() < 34 {
        return Err(FRAME);
    }
    let mut v = json!({"action":octet(a),"version":1,"commitment":hex(&p[1..33])});
    match a {
        0x0b if p.len() == 42 && p[41] == 0 => {
            v["h_c"] = json!(u64::from_le_bytes(p[33..41].try_into().unwrap()));
            v["loc_type"] = json!("0x00")
        }
        0x13 if p.len() == 72 && p[71] == 0 => {
            v["b2_reg_txid"] = json!(hex(&p[33..65]));
            v["b2_reg_vout"] = json!(u16::from_le_bytes(p[65..67].try_into().unwrap()));
            v["delay_blocks"] = json!(u32::from_le_bytes(p[67..71].try_into().unwrap()));
            v["loc_type"] = json!("0x00")
        }
        0x0b | 0x13 => return Err(FRAME),
        _ => {
            let loc = p[33];
            if loc > 5
                || (loc == 2 && a != 2 && !advisory)
                || (matches!(a, 0x0e | 0x10 | 0x11) && loc != 0)
                || p.len() != if loc == 0 { 34 } else { 66 }
            {
                return Err(FRAME);
            }
            if loc != 0 {
                v["pointer"] = json!(hex(&p[34..]))
            }
            v["loc_type"] = json!(octet(loc));
            if advisory {
                v["advisory"] = json!(true)
            }
        }
    }
    Ok(Some(v))
}
/// The indexed output map is authoritative. A bare shortcut cannot prove a zero-value anchor.
pub fn anchor_frame(tx: &Value) -> R<(u32, Value)> {
    let outputs = tx["outputs"].as_object().ok_or(FRAME)?;
    let mut found = None;
    for (index, output) in outputs {
        let n = index.parse::<u32>().map_err(|_| FRAME)?;
        if n.to_string() != *index {
            return Err(FRAME);
        }
        let spk = bytes(&output["script_pubkey_hex"], FRAME)?;
        if let Some(decoded) = decode_frame(&spk)? {
            if output["value_sat"].as_u64() != Some(0) || found.is_some() {
                return Err(FRAME);
            }
            found = Some((n, decoded));
        }
    }
    found.ok_or(FRAME)
}

pub fn retarget(previous_bits: u32, elapsed: u64) -> R<u32> {
    use num_bigint::BigUint;
    fn expand(bits: u32) -> R<BigUint> {
        let exponent = (bits >> 24) as usize;
        let mantissa = bits & 0x7fffff;
        if bits & 0x800000 != 0 || mantissa == 0 || exponent > 34 {
            return Err("CHAIN_PROOF_INVALID");
        }
        let v = BigUint::from(mantissa);
        Ok(if exponent <= 3 {
            v >> (8 * (3 - exponent))
        } else {
            v << (8 * (exponent - 3))
        })
    }
    let period = 14 * 24 * 60 * 60;
    let target = (expand(previous_bits)? * elapsed.clamp(period / 4, period * 4) / period)
        .min(expand(0x1d00ffff)?);
    let bytes = target.to_bytes_be();
    let n = bytes.len();
    if n == 0 || target.bits() == 0 {
        return Err("CHAIN_PROOF_INVALID");
    }
    let mut mant = 0;
    for j in 0..3 {
        mant = (mant << 8) | u32::from(bytes.get(j).copied().unwrap_or(0))
    }
    Ok(if mant & 0x800000 != 0 {
        ((n + 1) as u32) << 24 | (mant >> 8)
    } else {
        (n as u32) << 24 | mant
    })
}
pub fn run(runner: &str, i: &Value, _modules: &[&str]) -> Option<Decision> {
    if let Some(d) = contracts::run(runner, i, _modules) {
        return Some(d);
    }
    let answer = match runner {
        "script_parse" => bytes(&i["script_hex"], SCRIPT)
            .and_then(|s| parse_name(&s))
            .map(|_| ()),
        "opreturn_decode" => bytes(
            i.get("script_pubkey_hex").unwrap_or(&i["script_hex"]),
            FRAME,
        )
        .and_then(|s| decode_frame(&s))
        .map(|_| ()),
        "seal" | "single_use_seal" => evaluate_seal(i, runner == "single_use_seal"),
        "chain_obs" => observe(i),
        _ => return None,
    };
    Some(match answer {
        Ok(()) => Decision::admit(),
        Err(code) => Decision::refuse(code),
    })
}
