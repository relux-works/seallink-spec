//! Ledger script primitives (SPEC-02 §3, §5.2): `ScriptPolicy` compilation, Namecoin name-prefix
//! grammar, `SLNK` `OP_RETURN` framing.

use crate::crypto::secp_compressed_valid;
use crate::hash::{hash160, hex, sha256, unhex};
use crate::json::{jcs, Value};
use crate::registry::Registry;

pub type Code = &'static str;

pub const OP_0: u8 = 0x00;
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
pub const OP_CSV: u8 = 0xb2;

fn op_n(n: usize) -> u8 {
    0x50 + n as u8
}

fn push(out: &mut Vec<u8>, data: &[u8]) {
    out.push(data.len() as u8);
    out.extend_from_slice(data);
}

/// Minimal `CScriptNum` push for a positive relative locktime `1..=65535`.
pub fn script_num_push(d: u64) -> Vec<u8> {
    if (1..=16).contains(&d) {
        return vec![op_n(d as usize)];
    }
    let mut le = Vec::new();
    let mut v = d;
    while v > 0 {
        le.push((v & 0xff) as u8);
        v >>= 8;
    }
    if le.last().map(|b| b & 0x80 != 0).unwrap_or(false) {
        le.push(0);
    }
    let mut out = vec![le.len() as u8];
    out.extend_from_slice(&le);
    out
}

/// A branch signer: single key or compact m-of-n.
#[derive(Clone, Debug)]
pub enum Branch {
    Key(Vec<u8>),
    Multi(usize, Vec<Vec<u8>>),
}

impl Branch {
    fn keys(&self) -> Vec<&Vec<u8>> {
        match self {
            Branch::Key(k) => vec![k],
            Branch::Multi(_, ks) => ks.iter().collect(),
        }
    }
    fn is_single(&self) -> bool {
        matches!(self, Branch::Key(_))
    }
    fn clause(&self, verify: bool) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Branch::Key(k) => {
                push(&mut out, k);
                out.push(if verify { OP_CHECKSIGVERIFY } else { OP_CHECKSIG });
            }
            Branch::Multi(m, ks) => {
                out.push(op_n(*m));
                for k in ks {
                    push(&mut out, k);
                }
                out.push(op_n(ks.len()));
                out.push(if verify {
                    OP_CHECKMULTISIGVERIFY
                } else {
                    OP_CHECKMULTISIG
                });
            }
        }
        out
    }
}

fn key_bytes(v: &Value) -> Result<Vec<u8>, Code> {
    let s = v.as_str().ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
    let b = unhex(s).ok_or("WIRE_KEY")?;
    if !secp_compressed_valid(&b) {
        return Err("WIRE_KEY");
    }
    Ok(b)
}

fn strictly_ascending_hex(pks: &[Value]) -> bool {
    pks.windows(2).all(|w| match (w[0].as_str(), w[1].as_str()) {
        (Some(a), Some(b)) => a < b,
        _ => false,
    })
}

/// Parse and semantically validate a `BranchKeySpec`.
pub fn branch_spec(v: &Value) -> Result<Branch, Code> {
    match v {
        Value::Str(_) => Ok(Branch::Key(key_bytes(v)?)),
        Value::Obj(_) => {
            let m = v.u64_at("m").ok_or("CHAIN_SCRIPT_UNSUPPORTED")? as usize;
            let pks = v.arr_at("pks").ok_or("CHAIN_SCRIPT_UNSUPPORTED")?;
            let mut ks = Vec::new();
            let mut key_err = false;
            for p in pks {
                match key_bytes(p) {
                    Ok(k) => ks.push(k),
                    Err("WIRE_KEY") => key_err = true,
                    Err(e) => return Err(e),
                }
            }
            if key_err {
                return Err("WIRE_KEY");
            }
            if pks.len() < 2 || pks.len() > 5 || m < 1 || m > pks.len() {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            if !strictly_ascending_hex(pks) {
                return Err("CHAIN_SCRIPT_UNSUPPORTED");
            }
            Ok(Branch::Multi(m, ks))
        }
        _ => Err("CHAIN_SCRIPT_UNSUPPORTED"),
    }
}

fn distinct_x(keys: &[&Vec<u8>]) -> bool {
    for i in 0..keys.len() {
        for j in 0..i {
            if keys[i][1..] == keys[j][1..] {
                return false;
            }
        }
    }
    true
}

/// Canonical ordering key for an unordered pair member: hex for single keys, JCS otherwise.
fn pair_lt(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => x < y,
        _ => jcs(a) < jcs(b),
    }
}

#[derive(Clone, Debug)]
pub struct Compiled {
    /// Empty for P2WPKH.
    pub witness_script: Vec<u8>,
    pub script_pubkey: Vec<u8>,
    /// All compressed keys participating (for disjointness checks).
    pub keys: Vec<Vec<u8>>,
}

fn p2wsh(ws: Vec<u8>, keys: Vec<Vec<u8>>) -> Compiled {
    let mut spk = vec![0x00, 0x20];
    spk.extend_from_slice(&sha256(&ws));
    Compiled {
        witness_script: ws,
        script_pubkey: spk,
        keys,
    }
}

/// Compile + semantically validate any `ScriptPolicy` (SPEC-02 §3.1).
/// Errors: `WIRE_KEY` (invalid curve point) or `CHAIN_SCRIPT_UNSUPPORTED`.
pub fn compile_policy(p: &Value) -> Result<Compiled, Code> {
    const U: Code = "CHAIN_SCRIPT_UNSUPPORTED";
    let kind = p.str_at("kind").ok_or(U)?;
    match kind {
        "key" => {
            let pk = key_bytes(p.get("pk").ok_or(U)?)?;
            let mut spk = vec![0x00, 0x14];
            spk.extend_from_slice(&hash160(&pk));
            Ok(Compiled {
                witness_script: vec![],
                script_pubkey: spk,
                keys: vec![pk],
            })
        }
        "multisig" => {
            let m = p.u64_at("m").ok_or(U)? as usize;
            let pks = p.arr_at("pks").ok_or(U)?;
            let mut ks = Vec::new();
            let mut key_err = false;
            for x in pks {
                match key_bytes(x) {
                    Ok(k) => ks.push(k),
                    Err("WIRE_KEY") => key_err = true,
                    Err(e) => return Err(e),
                }
            }
            if key_err {
                return Err("WIRE_KEY");
            }
            if pks.is_empty() || pks.len() > 15 || m < 1 || m > pks.len() {
                return Err(U);
            }
            if !strictly_ascending_hex(pks) || !distinct_x(&ks.iter().collect::<Vec<_>>()) {
                return Err(U);
            }
            let mut ws = vec![op_n(m)];
            for k in &ks {
                push(&mut ws, k);
            }
            ws.push(op_n(ks.len()));
            ws.push(OP_CHECKMULTISIG);
            Ok(p2wsh(ws, ks))
        }
        "branch" => {
            let tpl = p.str_at("template").ok_or(U)?;
            let keys = p.get("keys").ok_or(U)?;
            match tpl {
                "either_of_2" | "both_of_2" => {
                    let av = keys.get("a").ok_or(U)?;
                    let bv = keys.get("b").ok_or(U)?;
                    let a = branch_spec(av);
                    let b = branch_spec(bv);
                    if a == Err("WIRE_KEY") || b == Err("WIRE_KEY") {
                        return Err("WIRE_KEY");
                    }
                    let (a, b) = (a?, b?);
                    if !pair_lt(av, bv) {
                        return Err(U);
                    }
                    let mut all: Vec<&Vec<u8>> = a.keys();
                    all.extend(b.keys());
                    if !distinct_x(&all) {
                        return Err(U);
                    }
                    let allk: Vec<Vec<u8>> = all.iter().map(|k| (*k).clone()).collect();
                    let ws = if a.is_single() && b.is_single() {
                        let mut ws = vec![op_n(if tpl == "either_of_2" { 1 } else { 2 })];
                        push(&mut ws, &allk[0]);
                        push(&mut ws, &allk[1]);
                        ws.push(op_n(2));
                        ws.push(OP_CHECKMULTISIG);
                        ws
                    } else if tpl == "either_of_2" {
                        let mut ws = vec![OP_IF];
                        ws.extend(a.clause(false));
                        ws.push(OP_ELSE);
                        ws.extend(b.clause(false));
                        ws.push(OP_ENDIF);
                        ws
                    } else {
                        let mut ws = a.clause(true);
                        ws.extend(b.clause(false));
                        ws
                    };
                    Ok(p2wsh(ws, allk))
                }
                "arbiter_or_both" => {
                    let av = keys.get("a").ok_or(U)?;
                    let bv = keys.get("b").ok_or(U)?;
                    let a = key_bytes(av);
                    let b = key_bytes(bv);
                    let arb = branch_spec(keys.get("arbiter").ok_or(U)?);
                    if a == Err("WIRE_KEY") || b == Err("WIRE_KEY") || arb.as_ref().err() == Some(&"WIRE_KEY") {
                        return Err("WIRE_KEY");
                    }
                    let (a, b, arb) = (a?, b?, arb?);
                    if !pair_lt(av, bv) {
                        return Err(U);
                    }
                    let mut all: Vec<&Vec<u8>> = vec![&a, &b];
                    all.extend(arb.keys());
                    if !distinct_x(&all) {
                        return Err(U);
                    }
                    let allk: Vec<Vec<u8>> = all.iter().map(|k| (*k).clone()).collect();
                    let mut ws = vec![OP_IF, op_n(2)];
                    push(&mut ws, &a);
                    push(&mut ws, &b);
                    ws.push(op_n(2));
                    ws.push(OP_CHECKMULTISIG);
                    ws.push(OP_ELSE);
                    ws.extend(arb.clause(false));
                    ws.push(OP_ENDIF);
                    Ok(p2wsh(ws, allk))
                }
                "single_use_1_of_2" => {
                    let issuer = key_bytes(keys.get("issuer").ok_or(U)?);
                    let grantee = key_bytes(keys.get("grantee").ok_or(U)?);
                    if issuer == Err("WIRE_KEY") || grantee == Err("WIRE_KEY") {
                        return Err("WIRE_KEY");
                    }
                    let (issuer, grantee) = (issuer?, grantee?);
                    if !distinct_x(&[&issuer, &grantee]) {
                        return Err(U);
                    }
                    let mut ws = vec![OP_IF];
                    push(&mut ws, &issuer);
                    ws.push(OP_CHECKSIG);
                    ws.push(OP_ELSE);
                    push(&mut ws, &grantee);
                    ws.push(OP_CHECKSIG);
                    ws.push(OP_ENDIF);
                    Ok(p2wsh(ws, vec![issuer, grantee]))
                }
                "guardian_slot_pending" => {
                    let disposer = branch_spec(keys.get("disposer").ok_or(U)?);
                    let challenger = branch_spec(keys.get("challenger").ok_or(U)?);
                    let guardian = key_bytes(keys.get("guardian").ok_or(U)?);
                    if disposer.as_ref().err() == Some(&"WIRE_KEY")
                        || challenger.as_ref().err() == Some(&"WIRE_KEY")
                        || guardian == Err("WIRE_KEY")
                    {
                        return Err("WIRE_KEY");
                    }
                    let (disposer, challenger, guardian) = (disposer?, challenger?, guardian?);
                    let d = p.u64_at("delay_blocks").ok_or(U)?;
                    if !(1..=65535).contains(&d) {
                        return Err(U);
                    }
                    let mut all: Vec<&Vec<u8>> = disposer.keys();
                    all.extend(challenger.keys());
                    all.push(&guardian);
                    if !distinct_x(&all) {
                        return Err(U);
                    }
                    let allk: Vec<Vec<u8>> = all.iter().map(|k| (*k).clone()).collect();
                    let mut ws = vec![OP_IF];
                    ws.extend(disposer.clause(false));
                    ws.push(OP_ELSE);
                    ws.push(OP_IF);
                    ws.extend(challenger.clause(false));
                    ws.push(OP_ELSE);
                    ws.extend(script_num_push(d));
                    ws.push(OP_CSV);
                    ws.push(OP_DROP);
                    push(&mut ws, &guardian);
                    ws.push(OP_CHECKSIG);
                    ws.push(OP_ENDIF);
                    ws.push(OP_ENDIF);
                    Ok(p2wsh(ws, allk))
                }
                _ => Err(U),
            }
        }
        _ => Err(U),
    }
}

impl PartialEq for Branch {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Branch::Key(a), Branch::Key(b)) => a == b,
            (Branch::Multi(m, a), Branch::Multi(n, b)) => m == n && a == b,
            _ => false,
        }
    }
}

/// `compile(policy).script_pubkey` as lowercase hex; `None` on any compile error.
pub fn spk_hex(policy: &Value) -> Option<String> {
    compile_policy(policy).ok().map(|c| hex(&c.script_pubkey))
}

// ---------------------------------------------------------------------------------------------
// Namecoin name-output prefix grammar
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct NameOutput {
    pub op: &'static str,
    pub name: Option<Vec<u8>>,
    pub rand: Option<Vec<u8>>,
    pub value: Option<Vec<u8>>,
    pub hash20: Option<Vec<u8>>,
    pub trailing: Vec<u8>,
}

pub fn is_segwit_v0_spk(s: &[u8]) -> bool {
    (s.len() == 22 && s[0] == 0x00 && s[1] == 0x14) || (s.len() == 34 && s[0] == 0x00 && s[1] == 0x20)
}

/// Standard witness program (v0..v16) test used to exclude P2A / taproot from name parsing.
pub fn is_witness_program(s: &[u8]) -> bool {
    s.len() >= 4
        && (s[0] == 0x00 || (0x51..=0x60).contains(&s[0]))
        && (2..=40).contains(&(s[1] as usize))
        && s.len() == 2 + s[1] as usize
}

/// Read one minimally-encoded Namecoin `CNameScript` data push.
fn read_name_push(s: &[u8], i: &mut usize) -> Option<Vec<u8>> {
    let op = *s.get(*i)?;
    *i += 1;
    let (len, min_ok): (usize, bool) = match op {
        0x00 => (0, true),
        0x01..=0x4b => (op as usize, true),
        0x4c => {
            let l = *s.get(*i)? as usize;
            *i += 1;
            (l, l >= 76)
        }
        0x4d => {
            let l = u16::from_le_bytes([*s.get(*i)?, *s.get(*i + 1)?]) as usize;
            *i += 2;
            (l, l >= 256) // > 520 is refused later as NAME_VALUE_INVALID (SPEC-GAPS G-022)
        }
        _ => return None,
    };
    if !min_ok {
        return None;
    }
    let end = i.checked_add(len)?;
    if end > s.len() {
        return None;
    }
    let d = s[*i..end].to_vec();
    *i = end;
    Some(d)
}

/// Parse a Namecoin name output script (`SPEC-02 §3.2`). Any violation of the exact prefix
/// grammar or a non-native-SegWit tail refuses `CHAIN_SCRIPT_UNSUPPORTED`.
pub fn parse_name_output(s: &[u8]) -> Result<NameOutput, Code> {
    const U: Code = "CHAIN_SCRIPT_UNSUPPORTED";
    if s.is_empty() {
        return Err(U);
    }
    let mut i = 1usize;
    match s[0] {
        0x51 => {
            if is_witness_program(s) {
                return Err(U);
            }
            let h = read_name_push(s, &mut i).ok_or(U)?;
            if h.len() != 20 {
                return Err(U);
            }
            if s.get(i) != Some(&OP_2DROP) {
                return Err(U);
            }
            i += 1;
            let tail = &s[i..];
            if !is_segwit_v0_spk(tail) {
                return Err(U);
            }
            Ok(NameOutput {
                op: "NAME_NEW",
                name: None,
                rand: None,
                value: None,
                hash20: Some(h),
                trailing: tail.to_vec(),
            })
        }
        0x52 => {
            let name = read_name_push(s, &mut i).ok_or(U)?;
            let rand = read_name_push(s, &mut i).ok_or(U)?;
            let value = read_name_push(s, &mut i).ok_or(U)?;
            if s.get(i) != Some(&OP_2DROP) || s.get(i + 1) != Some(&OP_2DROP) {
                return Err(U);
            }
            i += 2;
            let tail = &s[i..];
            if !is_segwit_v0_spk(tail) {
                return Err(U);
            }
            Ok(NameOutput {
                op: "NAME_FIRSTUPDATE",
                name: Some(name),
                rand: Some(rand),
                value: Some(value),
                hash20: None,
                trailing: tail.to_vec(),
            })
        }
        0x53 => {
            let name = read_name_push(s, &mut i).ok_or(U)?;
            let value = read_name_push(s, &mut i).ok_or(U)?;
            if s.get(i) != Some(&OP_2DROP) || s.get(i + 1) != Some(&OP_DROP) {
                return Err(U);
            }
            i += 2;
            let tail = &s[i..];
            if !is_segwit_v0_spk(tail) {
                return Err(U);
            }
            Ok(NameOutput {
                op: "NAME_UPDATE",
                name: Some(name),
                rand: None,
                value: Some(value),
                hash20: None,
                trailing: tail.to_vec(),
            })
        }
        _ => Err(U),
    }
}

/// Trailing scriptPubKey of any output: strips a valid name prefix, else returns the script.
pub fn trailing_spk(s: &[u8]) -> Vec<u8> {
    if matches!(s.first(), Some(0x51..=0x53)) && !is_witness_program(s) {
        if let Ok(n) = parse_name_output(s) {
            return n.trailing;
        }
    }
    s.to_vec()
}

// ---------------------------------------------------------------------------------------------
// SLNK OP_RETURN framing
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum Frame {
    /// Not an `SLNK` output at all (other data carrier, or reserved sibling `SLSC`).
    NotSlnk,
    /// Known v1.0 action.
    Known {
        action: u8,
        commitment: [u8; 32],
        loc_type: u8,
        pointer: Option<[u8; 32]>,
        h_c: Option<u64>,
    },
    /// 0x15..0x1f critical forward-only reserved (payload opaque).
    CriticalForwardOnly { action: u8 },
    /// 0x20..0x2f advisory ignorable (well-formed v1 framing).
    Advisory {
        action: u8,
        commitment: [u8; 32],
        loc_type: u8,
        pointer: Option<[u8; 32]>,
    },
}

pub const SLNK_PREFIX: [u8; 6] = [0x6a, 0x05, 0x53, 0x4c, 0x4e, 0x4b];

pub fn is_slnk(s: &[u8]) -> bool {
    s.len() >= 6 && s[..6] == SLNK_PREFIX
}

fn std_body(body: &[u8]) -> Option<([u8; 32], u8, Option<[u8; 32]>)> {
    if body.len() != 34 && body.len() != 66 {
        return None;
    }
    if body[0] != 0x01 {
        return None;
    }
    let mut c = [0u8; 32];
    c.copy_from_slice(&body[1..33]);
    let loc = body[33];
    if body.len() == 34 {
        if loc != 0x00 {
            return None;
        }
        Some((c, loc, None))
    } else {
        if !(0x01..=0x05).contains(&loc) {
            return None;
        }
        let mut p = [0u8; 32];
        p.copy_from_slice(&body[34..66]);
        Some((c, loc, Some(p)))
    }
}

/// Decode an output script as an `SLNK` frame (SPEC-02 §5.2). `CHAIN_FRAME_INVALID` on any
/// outer-envelope or v1.0 body violation.
pub fn decode_opreturn(reg: &Registry, s: &[u8]) -> Result<Frame, Code> {
    const F: Code = "CHAIN_FRAME_INVALID";
    if !is_slnk(s) {
        return Ok(Frame::NotSlnk);
    }
    // outer envelope
    if s.len() < 9 || s.len() > 83 {
        return Err(F);
    }
    let action = s[6];
    let n = s[7] as usize;
    if !(0x01..=0x4b).contains(&n) {
        return Err(F);
    }
    if s.len() != 8 + n {
        return Err(F);
    }
    let body = &s[8..];
    match action {
        0x15..=0x1f => Ok(Frame::CriticalForwardOnly { action }),
        0x20..=0x2f => {
            let (c, loc, p) = std_body(body).ok_or(F)?;
            Ok(Frame::Advisory {
                action,
                commitment: c,
                loc_type: loc,
                pointer: p,
            })
        }
        0x0b => {
            if body.len() != 42 || body[0] != 0x01 || body[41] != 0x00 {
                return Err(F);
            }
            let mut c = [0u8; 32];
            c.copy_from_slice(&body[1..33]);
            let mut h = [0u8; 8];
            h.copy_from_slice(&body[33..41]);
            Ok(Frame::Known {
                action,
                commitment: c,
                loc_type: 0,
                pointer: None,
                h_c: Some(u64::from_le_bytes(h)),
            })
        }
        _ => {
            let allowed = match reg.opreturn_locators.get(&action) {
                Some(a) if reg.opreturn_status.get(&action).map(|s| s == "decided").unwrap_or(false) => a,
                _ => return Err(F), // reserved 0x06 or unallocated
            };
            let (c, loc, p) = std_body(body).ok_or(F)?;
            if !allowed.contains(&loc) {
                return Err(F);
            }
            Ok(Frame::Known {
                action,
                commitment: c,
                loc_type: loc,
                pointer: p,
                h_c: None,
            })
        }
    }
}

/// Build a standard frame (issuer-side helper used by vector cross-checks).
pub fn encode_opreturn(action: u8, commitment: &[u8; 32], loc_type: u8, pointer: Option<&[u8; 32]>) -> Vec<u8> {
    let mut body = vec![0x01];
    body.extend_from_slice(commitment);
    body.push(loc_type);
    if let Some(p) = pointer {
        body.extend_from_slice(p);
    }
    let mut s = SLNK_PREFIX.to_vec();
    s.push(action);
    s.push(body.len() as u8);
    s.extend(body);
    s
}

pub fn encode_break(commitment: &[u8; 32], h_c: u64) -> Vec<u8> {
    let mut body = vec![0x01];
    body.extend_from_slice(commitment);
    body.extend_from_slice(&h_c.to_le_bytes());
    body.push(0x00);
    let mut s = SLNK_PREFIX.to_vec();
    s.push(0x0b);
    s.push(body.len() as u8);
    s.extend(body);
    s
}
