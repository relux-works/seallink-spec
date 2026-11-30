//! Bitcoin / Namecoin script constants (SPEC-02 §3.4), data-push encodings, a strict instruction
//! reader, `CScriptNum` encoding, the BIP-112 `<D>` CSV push, `CastToBool`, and BIP-68 checks.

use crate::error::{LedgerError, LedgerResult};

/// Script opcodes used by SealLink (SPEC-02 §3.4).
pub mod op {
    /// `OP_0` / empty push.
    pub const OP_0: u8 = 0x00;
    /// `OP_PUSHDATA1`.
    pub const OP_PUSHDATA1: u8 = 0x4c;
    /// `OP_PUSHDATA2`.
    pub const OP_PUSHDATA2: u8 = 0x4d;
    /// `OP_PUSHDATA4`.
    pub const OP_PUSHDATA4: u8 = 0x4e;
    /// `OP_1NEGATE`.
    pub const OP_1NEGATE: u8 = 0x4f;
    /// `OP_1` (also `OP_NAME_NEW`, witness version 1).
    pub const OP_1: u8 = 0x51;
    /// `OP_2` (also `OP_NAME_FIRSTUPDATE`).
    pub const OP_2: u8 = 0x52;
    /// `OP_3` (also `OP_NAME_UPDATE`).
    pub const OP_3: u8 = 0x53;
    /// `OP_16`.
    pub const OP_16: u8 = 0x60;
    /// `OP_IF`.
    pub const OP_IF: u8 = 0x63;
    /// `OP_ELSE`.
    pub const OP_ELSE: u8 = 0x67;
    /// `OP_ENDIF`.
    pub const OP_ENDIF: u8 = 0x68;
    /// `OP_RETURN`.
    pub const OP_RETURN: u8 = 0x6a;
    /// `OP_2DROP`.
    pub const OP_2DROP: u8 = 0x6d;
    /// `OP_DROP`.
    pub const OP_DROP: u8 = 0x75;
    /// `OP_DUP`.
    pub const OP_DUP: u8 = 0x76;
    /// `OP_EQUALVERIFY`.
    pub const OP_EQUALVERIFY: u8 = 0x88;
    /// `OP_HASH160`.
    pub const OP_HASH160: u8 = 0xa9;
    /// `OP_CHECKSIG`.
    pub const OP_CHECKSIG: u8 = 0xac;
    /// `OP_CHECKSIGVERIFY`.
    pub const OP_CHECKSIGVERIFY: u8 = 0xad;
    /// `OP_CHECKMULTISIG`.
    pub const OP_CHECKMULTISIG: u8 = 0xae;
    /// `OP_CHECKMULTISIGVERIFY`.
    pub const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
    /// `OP_CHECKSEQUENCEVERIFY` (BIP-112).
    pub const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
    /// `OP_NAME_NEW` (Namecoin).
    pub const OP_NAME_NEW: u8 = 0x51;
    /// `OP_NAME_FIRSTUPDATE` (Namecoin).
    pub const OP_NAME_FIRSTUPDATE: u8 = 0x52;
    /// `OP_NAME_UPDATE` (Namecoin).
    pub const OP_NAME_UPDATE: u8 = 0x53;
}

/// `SIGHASH_ALL` (SPEC-02 §3.4).
pub const SIGHASH_ALL: u8 = 0x01;
/// Maximum script element size (`MAX_SCRIPT_ELEMENT_SIZE`, 520 bytes).
pub const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;

/// `OP_n` opcode for `1 <= n <= 16`.
pub fn op_n(n: u8) -> u8 {
    debug_assert!((1..=16).contains(&n));
    0x50 + n
}

/// Decode an `OP_1..OP_16` opcode to its small integer (`None` otherwise).
pub fn decode_op_n(opcode: u8) -> Option<u8> {
    if (op::OP_1..=op::OP_16).contains(&opcode) {
        Some(opcode - 0x50)
    } else {
        None
    }
}

/// Direct / `OP_PUSHDATA1/2/4` push of `data` using the smallest push opcode for its *length*
/// (no `OP_n` substitution). Empty data is pushed as `OP_0`.
///
/// This is the Namecoin `CNameScript` argument encoding (SPEC-02 §3.2 item 1) and the encoding
/// used for keys inside witness scripts.
pub fn push_data(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut out = Vec::with_capacity(n + 5);
    if n == 0 {
        out.push(op::OP_0);
    } else if n <= 0x4b {
        out.push(n as u8);
    } else if n <= 0xff {
        out.push(op::OP_PUSHDATA1);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(op::OP_PUSHDATA2);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        out.push(op::OP_PUSHDATA4);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// One parsed script instruction.
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Instruction<'a> {
    /// A data push (`OP_0`, `0x01..=0x4b`, `OP_PUSHDATA1/2/4`): `opcode` and pushed bytes.
    Push { opcode: u8, data: &'a [u8] },
    /// Any non-push opcode (including `OP_1NEGATE` and `OP_1..OP_16`).
    Op(u8),
}

impl<'a> Instruction<'a> {
    /// Raw encoded length of this instruction inside the script.
    pub fn encoded_len(&self) -> usize {
        match self {
            Instruction::Op(_) => 1,
            Instruction::Push { opcode, data } => {
                let hdr = match *opcode {
                    op::OP_PUSHDATA1 => 2,
                    op::OP_PUSHDATA2 => 3,
                    op::OP_PUSHDATA4 => 5,
                    _ => 1,
                };
                hdr + data.len()
            }
        }
    }
}

/// Strict instruction iterator over a script; yields `Err` once on truncated pushes.
pub struct ScriptReader<'a> {
    script: &'a [u8],
    pos: usize,
    failed: bool,
}

impl<'a> ScriptReader<'a> {
    /// Start reading `script` from offset 0.
    pub fn new(script: &'a [u8]) -> Self {
        ScriptReader {
            script,
            pos: 0,
            failed: false,
        }
    }
    /// Current byte offset.
    pub fn position(&self) -> usize {
        self.pos
    }
    /// Remaining unread bytes.
    pub fn remaining(&self) -> &'a [u8] {
        &self.script[self.pos..]
    }
}

impl<'a> Iterator for ScriptReader<'a> {
    type Item = LedgerResult<Instruction<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.pos >= self.script.len() {
            return None;
        }
        let s = self.script;
        let opcode = s[self.pos];
        let (hdr, len) = match opcode {
            0x00 => (1usize, 0usize),
            0x01..=0x4b => (1, opcode as usize),
            op::OP_PUSHDATA1 => {
                if self.pos + 2 > s.len() {
                    self.failed = true;
                    return Some(Err(LedgerError::script("truncated OP_PUSHDATA1")));
                }
                (2, s[self.pos + 1] as usize)
            }
            op::OP_PUSHDATA2 => {
                if self.pos + 3 > s.len() {
                    self.failed = true;
                    return Some(Err(LedgerError::script("truncated OP_PUSHDATA2")));
                }
                (
                    3,
                    u16::from_le_bytes([s[self.pos + 1], s[self.pos + 2]]) as usize,
                )
            }
            op::OP_PUSHDATA4 => {
                if self.pos + 5 > s.len() {
                    self.failed = true;
                    return Some(Err(LedgerError::script("truncated OP_PUSHDATA4")));
                }
                let mut b = [0u8; 4];
                b.copy_from_slice(&s[self.pos + 1..self.pos + 5]);
                (5, u32::from_le_bytes(b) as usize)
            }
            _ => {
                self.pos += 1;
                return Some(Ok(Instruction::Op(opcode)));
            }
        };
        let start = self.pos + hdr;
        let end = match start.checked_add(len) {
            Some(e) if e <= s.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(LedgerError::script("push runs past end of script")));
            }
        };
        self.pos = end;
        Some(Ok(Instruction::Push {
            opcode,
            data: &s[start..end],
        }))
    }
}

/// Minimal `CScriptNum` serialization (little-endian sign-magnitude, empty for zero).
pub fn script_num_encode(value: i64) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let neg = value < 0;
    let mut abs = value.unsigned_abs();
    let mut out = Vec::new();
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(if neg { 0x80 } else { 0x00 });
    } else if neg {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

/// Decode a `CScriptNum` of at most `max_len` bytes; with `require_minimal`, reject non-minimal
/// encodings exactly as Bitcoin Core's `SCRIPT_VERIFY_MINIMALDATA` does.
pub fn script_num_decode(bytes: &[u8], require_minimal: bool, max_len: usize) -> LedgerResult<i64> {
    if bytes.len() > max_len {
        return Err(LedgerError::script("script number overflow"));
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    if require_minimal {
        let last = bytes[bytes.len() - 1];
        if last & 0x7f == 0 && (bytes.len() <= 1 || bytes[bytes.len() - 2] & 0x80 == 0) {
            return Err(LedgerError::script("non-minimally encoded script number"));
        }
    }
    let mut v: i64 = 0;
    for (i, b) in bytes.iter().enumerate() {
        v |= (*b as i64) << (8 * i);
    }
    let last = bytes[bytes.len() - 1];
    if last & 0x80 != 0 {
        let mask = !(0x80i64 << (8 * (bytes.len() - 1)));
        Ok(-(v & mask))
    } else {
        Ok(v)
    }
}

/// Smallest Bitcoin push of a script integer: `OP_0`, `OP_1NEGATE`, `OP_1..OP_16`, else a
/// direct push of its minimal `CScriptNum` encoding.
pub fn push_script_num(value: i64) -> Vec<u8> {
    match value {
        0 => vec![op::OP_0],
        -1 => vec![op::OP_1NEGATE],
        1..=16 => vec![op_n(value as u8)],
        _ => push_data(&script_num_encode(value)),
    }
}

/// Minimum relative-locktime delay accepted in a `guardian_slot_pending` policy (SPEC-02 §3.1).
pub const CSV_DELAY_MIN: u32 = 1;
/// Maximum relative-locktime delay (BIP-68 16-bit block field) (SPEC-02 §3.1).
pub const CSV_DELAY_MAX: u32 = 65535;

/// Encode the `<D>` relative-locktime push of SPEC-02 §3.1 (`1..16` -> `OP_1..OP_16`,
/// `D >= 17` -> minimal little-endian signed push). Refuses `CHAIN_SCRIPT_UNSUPPORTED` outside
/// `1..=65535`.
pub fn encode_csv_delay(delay_blocks: u32) -> LedgerResult<Vec<u8>> {
    if !(CSV_DELAY_MIN..=CSV_DELAY_MAX).contains(&delay_blocks) {
        return Err(LedgerError::script(format!(
            "delay_blocks {delay_blocks} outside 1..=65535"
        )));
    }
    Ok(push_script_num(delay_blocks as i64))
}

/// Decode a `<D>` push produced by [`encode_csv_delay`] (strictly minimal; `1..=65535`).
/// Returns the delay and the encoded length consumed.
pub fn decode_csv_delay(script: &[u8]) -> LedgerResult<(u32, usize)> {
    let first = *script
        .first()
        .ok_or_else(|| LedgerError::script("empty CSV push"))?;
    if let Some(n) = decode_op_n(first) {
        return Ok((n as u32, 1));
    }
    let mut rd = ScriptReader::new(script);
    match rd.next() {
        Some(Ok(Instruction::Push { opcode, data })) if (1..=0x4b).contains(&opcode) => {
            let v = script_num_decode(data, true, 3)?;
            if !(17..=CSV_DELAY_MAX as i64).contains(&v) {
                return Err(LedgerError::script(
                    "CSV delay outside 17..=65535 for a data push",
                ));
            }
            Ok((v as u32, 1 + data.len()))
        }
        _ => Err(LedgerError::script("CSV delay is not a minimal push")),
    }
}

/// Bitcoin Script `CastToBool` (non-zero bytes are true, except a lone trailing negative zero).
pub fn cast_to_bool(v: &[u8]) -> bool {
    for (i, b) in v.iter().enumerate() {
        if *b != 0 {
            return !(i == v.len() - 1 && *b == 0x80);
        }
    }
    false
}

/// BIP-68 disable flag (bit 31).
pub const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;
/// BIP-68 type flag (bit 22; set = time-based).
pub const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;
/// BIP-68 16-bit value mask.
pub const SEQUENCE_LOCKTIME_MASK: u32 = 0x0000_ffff;

/// SPEC-02 §3.1 CSV guardian-branch input rule: `nVersion >= 2`, bit 31 and bit 22 cleared, and
/// `(sequence & 0xffff) >= delay_blocks`.
pub fn bip68_csv_satisfied(tx_version: u32, sequence: u32, delay_blocks: u32) -> bool {
    // BIP-68/112 compare nVersion as a signed int32; versions >= 0x80000000 are negative.
    (tx_version as i32) >= 2
        && sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG == 0
        && sequence & SEQUENCE_LOCKTIME_TYPE_FLAG == 0
        && (sequence & SEQUENCE_LOCKTIME_MASK) >= delay_blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::to_hex;

    #[test]
    fn script_num_roundtrip() {
        for v in [
            0i64,
            1,
            -1,
            16,
            17,
            127,
            128,
            255,
            256,
            32767,
            32768,
            65535,
            -128,
            -32768,
            1 << 40,
        ] {
            let e = script_num_encode(v);
            assert_eq!(script_num_decode(&e, true, 8).unwrap(), v, "{v}");
        }
        assert_eq!(to_hex(&script_num_encode(128)), "8000");
        assert_eq!(to_hex(&script_num_encode(-1)), "81");
        assert!(script_num_decode(&[0x00], true, 4).is_err());
        assert!(script_num_decode(&[0x7f, 0x00], true, 4).is_err());
        assert!(script_num_decode(&[0x80, 0x00], true, 4).is_ok());
    }

    #[test]
    fn csv_push_bounds() {
        assert!(encode_csv_delay(0).is_err());
        assert!(encode_csv_delay(65536).is_err());
        assert_eq!(encode_csv_delay(1).unwrap(), vec![0x51]);
        assert_eq!(
            decode_csv_delay(&[0x01, 0x10]).unwrap_err().code,
            "CHAIN_SCRIPT_UNSUPPORTED"
        );
        assert_eq!(decode_csv_delay(&[0x02, 0x80, 0x00]).unwrap(), (128, 3));
    }

    #[test]
    fn cast_to_bool_rules() {
        assert!(!cast_to_bool(&[]));
        assert!(!cast_to_bool(&[0]));
        assert!(!cast_to_bool(&[0, 0x80]));
        assert!(cast_to_bool(&[1]));
        assert!(cast_to_bool(&[0x80, 0]));
    }

    #[test]
    fn bip68() {
        assert!(bip68_csv_satisfied(2, 144, 144));
        assert!(!bip68_csv_satisfied(1, 144, 144));
        assert!(!bip68_csv_satisfied(2, 143, 144));
        assert!(!bip68_csv_satisfied(
            2,
            144 | SEQUENCE_LOCKTIME_TYPE_FLAG,
            144
        ));
        assert!(!bip68_csv_satisfied(
            2,
            144 | SEQUENCE_LOCKTIME_DISABLE_FLAG,
            144
        ));
        assert!(bip68_csv_satisfied(0x7100, 0x0001_ffff, 65535));
    }

    #[test]
    fn reader_truncation() {
        let mut r = ScriptReader::new(&[0x05, 1, 2]);
        assert!(r.next().unwrap().is_err());
        assert!(r.next().is_none());
    }
}
