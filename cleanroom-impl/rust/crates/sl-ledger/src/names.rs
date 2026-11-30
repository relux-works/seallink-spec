//! Namecoin name-operation output scripts (SPEC-02 §3.2): exact prefix grammars, strict
//! `CNameScript` push encoding, parse/build, standard witness-program exclusion, and output
//! classification for adapters.

use crate::error::{LedgerError, LedgerResult};
use crate::hashes::{hash160, to_hex};
use crate::policy::{is_native_segwit_v0, is_p2wpkh, is_p2wsh};
use crate::script::{op, push_data, Instruction, ScriptReader, MAX_SCRIPT_ELEMENT_SIZE};
use sl_core::{Map, Value};

/// Namecoin name transactions use `nVersion = 0x7100` (`NAMECOIN_TX_VERSION`, SPEC-02 §2.1).
pub const NAMECOIN_TX_VERSION: u32 = 0x7100;
/// SealLink protocol limit for a name value (SPEC-02 §2.1).
pub const SEALLINK_MAX_VALUE_BYTES: usize = 520;
/// Namecoin `nc28.0` consensus `MAX_VALUE_LENGTH` (informative, SPEC-02 §2.1).
pub const NAMECOIN_CONSENSUS_MAX_VALUE_LENGTH: usize = 1023;
/// Minimum blocks between `OP_NAME_NEW` and `OP_NAME_FIRSTUPDATE` (SPEC-02 §2.1).
pub const NAME_NEW_MIN_MATURITY_BLOCKS: u64 = 12;
/// Name registration lock amount, `0.01 NMC` in base units (SPEC-02 §2.1).
pub const NAME_LOCKED_AMOUNT: u64 = 1_000_000;

/// The three Namecoin name operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameOp {
    /// `OP_NAME_NEW` (`0x51`).
    NameNew,
    /// `OP_NAME_FIRSTUPDATE` (`0x52`).
    NameFirstUpdate,
    /// `OP_NAME_UPDATE` (`0x53`).
    NameUpdate,
}

impl NameOp {
    /// `"NAME_NEW"` / `"NAME_FIRSTUPDATE"` / `"NAME_UPDATE"` (ChainView `op` spelling).
    pub fn as_str(&self) -> &'static str {
        match self {
            NameOp::NameNew => "NAME_NEW",
            NameOp::NameFirstUpdate => "NAME_FIRSTUPDATE",
            NameOp::NameUpdate => "NAME_UPDATE",
        }
    }
    /// Parse the ChainView `op` spelling.
    pub fn from_str_name(s: &str) -> Option<NameOp> {
        Some(match s {
            "NAME_NEW" => NameOp::NameNew,
            "NAME_FIRSTUPDATE" => NameOp::NameFirstUpdate,
            "NAME_UPDATE" => NameOp::NameUpdate,
            _ => return None,
        })
    }
    /// Opcode byte.
    pub fn opcode(&self) -> u8 {
        match self {
            NameOp::NameNew => op::OP_NAME_NEW,
            NameOp::NameFirstUpdate => op::OP_NAME_FIRSTUPDATE,
            NameOp::NameUpdate => op::OP_NAME_UPDATE,
        }
    }
}

/// A parsed Namecoin name output script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameScript {
    /// Operation.
    pub op: NameOp,
    /// `OP_NAME_NEW` commitment `HASH160(rand || name)` (only for `NameNew`).
    pub hash20: Option<[u8; 20]>,
    /// Name bytes (empty for `NameNew`).
    pub name: Vec<u8>,
    /// `OP_NAME_FIRSTUPDATE` salt (empty otherwise).
    pub rand: Vec<u8>,
    /// Name value bytes (empty for `NameNew`).
    pub value: Vec<u8>,
    /// Trailing native SegWit v0 `scriptPubKey` (P2WPKH 22B or P2WSH 34B).
    pub trailing_script_pubkey: Vec<u8>,
    /// Length of the name prefix preceding the trailing `scriptPubKey`.
    pub prefix_len: usize,
}

impl NameScript {
    /// JSON rendering as used by `vectors/ledger-scripts-and-opreturn.json` (`name`/`value` as
    /// UTF-8 strings, `rand`/`hash20`/`trailing_script_pubkey` as hex). `None` if `name` or
    /// `value` is not valid UTF-8.
    pub fn to_json(&self) -> Option<Value> {
        let mut o = Map::new();
        o.insert("op", Value::String(self.op.as_str().into()));
        o.insert(
            "trailing_script_pubkey",
            Value::String(to_hex(&self.trailing_script_pubkey)),
        );
        match self.op {
            NameOp::NameNew => {
                o.insert("hash20", Value::String(to_hex(&self.hash20?)));
            }
            NameOp::NameFirstUpdate | NameOp::NameUpdate => {
                o.insert(
                    "name",
                    Value::String(String::from_utf8(self.name.clone()).ok()?),
                );
                o.insert(
                    "value",
                    Value::String(String::from_utf8(self.value.clone()).ok()?),
                );
                if self.op == NameOp::NameFirstUpdate {
                    o.insert("rand", Value::String(to_hex(&self.rand)));
                }
            }
        }
        Some(Value::Object(o))
    }

    /// Re-encode this name script (inverse of [`parse_name_output`]).
    pub fn to_script(&self) -> LedgerResult<Vec<u8>> {
        match self.op {
            NameOp::NameNew => build_name_new(
                &self
                    .hash20
                    .ok_or_else(|| LedgerError::script("NAME_NEW without hash20"))?,
                &self.trailing_script_pubkey,
            ),
            NameOp::NameFirstUpdate => build_name_firstupdate(
                &self.name,
                &self.rand,
                &self.value,
                &self.trailing_script_pubkey,
            ),
            NameOp::NameUpdate => {
                build_name_update(&self.name, &self.value, &self.trailing_script_pubkey)
            }
        }
    }
}

/// `HASH160(rand || name)`: the `OP_NAME_NEW` commitment revealed by `OP_NAME_FIRSTUPDATE`.
pub fn name_new_commitment(rand: &[u8], name: &[u8]) -> [u8; 20] {
    let mut v = Vec::with_capacity(rand.len() + name.len());
    v.extend_from_slice(rand);
    v.extend_from_slice(name);
    hash160(&v)
}

/// Standard BIP-141/341/P2A witness program shape (SPEC-02 §3.2 item 1): `len == 2 + spk[1]`,
/// `spk[0] == 0x00` or `0x51..=0x60`, and `2 <= spk[1] <= 40`.
pub fn is_standard_witness_program(spk: &[u8]) -> bool {
    spk.len() >= 2
        && (spk[0] == 0x00 || (0x51..=0x60).contains(&spk[0]))
        && (2..=40).contains(&spk[1])
        && spk.len() == 2 + spk[1] as usize
}

/// Strict Namecoin `CNameScript` argument push (empty -> `OP_0`; 1 byte -> `01 <b>`; else
/// minimal direct / `OP_PUSHDATA1` / `OP_PUSHDATA2`, at most 520 bytes).
pub fn name_push(data: &[u8]) -> LedgerResult<Vec<u8>> {
    if data.len() > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(LedgerError::script(
            "name script argument exceeds 520 bytes",
        ));
    }
    Ok(push_data(data))
}

fn trailing_ok(spk: &[u8]) -> LedgerResult<()> {
    if is_native_segwit_v0(spk) {
        Ok(())
    } else {
        Err(LedgerError::script(
            "name output must end in a native P2WPKH (22B) or P2WSH (34B) scriptPubKey",
        ))
    }
}

/// Build `OP_NAME_NEW <20B_hash> OP_2DROP <scriptPubKey>`.
pub fn build_name_new(hash20: &[u8; 20], trailing_spk: &[u8]) -> LedgerResult<Vec<u8>> {
    trailing_ok(trailing_spk)?;
    let mut s = vec![op::OP_NAME_NEW];
    s.extend(name_push(hash20)?);
    s.push(op::OP_2DROP);
    s.extend_from_slice(trailing_spk);
    Ok(s)
}

/// Build `OP_NAME_FIRSTUPDATE <name> <rand> <value> OP_2DROP OP_2DROP <scriptPubKey>`.
pub fn build_name_firstupdate(
    name: &[u8],
    rand: &[u8],
    value: &[u8],
    trailing_spk: &[u8],
) -> LedgerResult<Vec<u8>> {
    trailing_ok(trailing_spk)?;
    let mut s = vec![op::OP_NAME_FIRSTUPDATE];
    s.extend(name_push(name)?);
    s.extend(name_push(rand)?);
    s.extend(name_push(value)?);
    s.push(op::OP_2DROP);
    s.push(op::OP_2DROP);
    s.extend_from_slice(trailing_spk);
    Ok(s)
}

/// Build `OP_NAME_UPDATE <name> <value> OP_2DROP OP_DROP <scriptPubKey>`.
pub fn build_name_update(name: &[u8], value: &[u8], trailing_spk: &[u8]) -> LedgerResult<Vec<u8>> {
    trailing_ok(trailing_spk)?;
    let mut s = vec![op::OP_NAME_UPDATE];
    s.extend(name_push(name)?);
    s.extend(name_push(value)?);
    s.push(op::OP_2DROP);
    s.push(op::OP_DROP);
    s.extend_from_slice(trailing_spk);
    Ok(s)
}

/// Parse a Namecoin name output `scriptPubKey` against the exact SPEC-02 §3.2 grammars.
/// Every deviation (non-name script, standard witness program, wrong cleanup opcodes,
/// non-canonical pushes, pushes > 520B, wrong `hash20` size, legacy / non-SegWit-v0 tail)
/// refuses `CHAIN_SCRIPT_UNSUPPORTED`.
pub fn parse_name_output(spk: &[u8]) -> LedgerResult<NameScript> {
    if is_standard_witness_program(spk) {
        return Err(LedgerError::script(
            "standard witness program is not a name output",
        ));
    }
    let first = *spk
        .first()
        .ok_or_else(|| LedgerError::script("empty script"))?;
    let (name_op, nargs, cleanup): (NameOp, usize, &[u8]) = match first {
        op::OP_NAME_NEW => (NameOp::NameNew, 1, &[op::OP_2DROP]),
        op::OP_NAME_FIRSTUPDATE => (NameOp::NameFirstUpdate, 3, &[op::OP_2DROP, op::OP_2DROP]),
        op::OP_NAME_UPDATE => (NameOp::NameUpdate, 2, &[op::OP_2DROP, op::OP_DROP]),
        _ => return Err(LedgerError::script("not a Namecoin name output")),
    };
    let body = &spk[1..];
    let mut rd = ScriptReader::new(body);
    let mut args: Vec<&[u8]> = Vec::with_capacity(nargs);
    for _ in 0..nargs {
        match rd.next() {
            Some(Ok(ins @ Instruction::Push { data, .. })) => {
                if data.len() > MAX_SCRIPT_ELEMENT_SIZE {
                    return Err(LedgerError::script(
                        "name script argument exceeds 520 bytes",
                    ));
                }
                // Canonical CNameScript encoding: re-encode and compare byte-for-byte.
                let consumed = ins.encoded_len();
                let start = rd.position() - consumed;
                if body[start..rd.position()] != push_data(data)[..] {
                    return Err(LedgerError::script("non-canonical push inside name prefix"));
                }
                args.push(data);
            }
            Some(Err(e)) => return Err(e),
            _ => {
                return Err(LedgerError::script(
                    "name prefix argument must be a data push",
                ))
            }
        }
    }
    let pos = rd.position();
    let after = &body[pos..];
    if after.len() < cleanup.len() || &after[..cleanup.len()] != cleanup {
        return Err(LedgerError::script("wrong name prefix cleanup opcodes"));
    }
    let trailing = &after[cleanup.len()..];
    if !(is_p2wpkh(trailing) || is_p2wsh(trailing)) {
        return Err(LedgerError::script(
            "name output must end in a native P2WPKH (22B) or P2WSH (34B) scriptPubKey",
        ));
    }
    let prefix_len = 1 + pos + cleanup.len();
    let mut ns = NameScript {
        op: name_op,
        hash20: None,
        name: Vec::new(),
        rand: Vec::new(),
        value: Vec::new(),
        trailing_script_pubkey: trailing.to_vec(),
        prefix_len,
    };
    match name_op {
        NameOp::NameNew => {
            let h: [u8; 20] = args[0]
                .try_into()
                .map_err(|_| LedgerError::script("OP_NAME_NEW hash must be 20 bytes"))?;
            ns.hash20 = Some(h);
        }
        NameOp::NameFirstUpdate => {
            ns.name = args[0].to_vec();
            ns.rand = args[1].to_vec();
            ns.value = args[2].to_vec();
        }
        NameOp::NameUpdate => {
            ns.name = args[0].to_vec();
            ns.value = args[1].to_vec();
        }
    }
    Ok(ns)
}

/// Classification of an arbitrary transaction output `scriptPubKey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputClass {
    /// Well-formed Namecoin name output.
    Name(NameScript),
    /// Native P2WPKH.
    P2wpkh,
    /// Native P2WSH.
    P2wsh,
    /// Pay-to-Anchor `51024e73`.
    P2a,
    /// Other standard witness program (v0 of non-standard length, v1 Taproot, v2..v16).
    WitnessProgram {
        /// Witness version (0..=16).
        version: u8,
        /// Program length.
        program_len: usize,
    },
    /// `OP_RETURN` data carrier.
    OpReturn,
    /// Anything else (legacy, bare, non-standard).
    Other,
}

/// Classify an output script for adapters/scanners: standard witness programs are excluded
/// *before* `0x51..=0x53`-prefixed scripts are treated as name outputs (SPEC-02 §3.2 item 1).
/// A `0x51..=0x53`-prefixed non-witness-program script that fails the name grammar refuses
/// `CHAIN_SCRIPT_UNSUPPORTED` (fail-closed history parsing).
pub fn classify_output(spk: &[u8]) -> LedgerResult<OutputClass> {
    if is_p2wpkh(spk) {
        return Ok(OutputClass::P2wpkh);
    }
    if is_p2wsh(spk) {
        return Ok(OutputClass::P2wsh);
    }
    if crate::anchor::is_p2a(spk) {
        return Ok(OutputClass::P2a);
    }
    if is_standard_witness_program(spk) {
        let version = if spk[0] == 0 { 0 } else { spk[0] - 0x50 };
        return Ok(OutputClass::WitnessProgram {
            version,
            program_len: spk[1] as usize,
        });
    }
    match spk.first() {
        Some(&op::OP_RETURN) => Ok(OutputClass::OpReturn),
        Some(&(op::OP_NAME_NEW..=op::OP_NAME_UPDATE)) => {
            parse_name_output(spk).map(OutputClass::Name)
        }
        _ => Ok(OutputClass::Other),
    }
}

/// The trailing `scriptPubKey` of an output: the tail after a valid name prefix, or the whole
/// script for non-name outputs. Refuses like [`classify_output`] on malformed name prefixes.
pub fn trailing_script_pubkey(spk: &[u8]) -> LedgerResult<Vec<u8>> {
    match classify_output(spk)? {
        OutputClass::Name(ns) => Ok(ns.trailing_script_pubkey),
        _ => Ok(spk.to_vec()),
    }
}

/// Name liveness (SPEC-02 §2.1): live at tip `H` iff `H < h + D` for the latest name operation
/// confirmed at `h` (`NAME_EXPIRED` otherwise).
pub fn name_is_live(tip_height: u64, last_op_height: u64, expiry_blocks: u64) -> bool {
    tip_height < last_op_height.saturating_add(expiry_blocks)
}

/// Last height at which a renewal may confirm (`h + D - 1`, SPEC-02 §2.1).
pub fn renewal_deadline_height(last_op_height: u64, expiry_blocks: u64) -> u64 {
    (last_op_height + expiry_blocks).saturating_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::from_hex;

    #[test]
    fn push_encoding_rules() {
        assert_eq!(name_push(b"").unwrap(), vec![0x00]);
        assert_eq!(name_push(&[0x05]).unwrap(), vec![0x01, 0x05]);
        assert_eq!(name_push(&[0x81]).unwrap(), vec![0x01, 0x81]);
        assert_eq!(name_push(&[7u8; 76]).unwrap()[..2], [0x4c, 76]);
        assert_eq!(name_push(&[7u8; 256]).unwrap()[..3], [0x4d, 0x00, 0x01]);
        assert!(name_push(&[7u8; 521]).is_err());
    }

    #[test]
    fn rejects_op_n_for_single_byte_and_nonminimal() {
        let tail = from_hex("0014b01b238efd0b3b79fd665908c3d602da3e644dc6").unwrap();
        // OP_NAME_UPDATE "a" OP_1 (value 0x01 encoded as OP_1 instead of 01 01)
        let mut s = vec![0x53, 0x01, b'a', 0x51, 0x6d, 0x75];
        s.extend(&tail);
        assert_eq!(
            parse_name_output(&s).unwrap_err().code,
            "CHAIN_SCRIPT_UNSUPPORTED"
        );
        // value pushed via OP_PUSHDATA1 with length 2
        let mut s = vec![0x53, 0x01, b'a', 0x4c, 0x02, b'{', b'}', 0x6d, 0x75];
        s.extend(&tail);
        assert!(parse_name_output(&s).is_err());
        let mut s = vec![0x53, 0x01, b'a', 0x02, b'{', b'}', 0x6d, 0x75];
        s.extend(&tail);
        assert!(parse_name_output(&s).is_ok());
        // trailing garbage after the tail
        s.push(0x00);
        assert!(parse_name_output(&s).is_err());
    }

    #[test]
    fn witness_program_exclusion() {
        assert!(is_standard_witness_program(&from_hex("51024e73").unwrap()));
        assert!(is_standard_witness_program(
            &[&[0x51u8, 0x20][..], &[0u8; 32]].concat()
        ));
        assert_eq!(
            classify_output(&from_hex("51024e73").unwrap()).unwrap(),
            OutputClass::P2a
        );
        assert_eq!(
            classify_output(&[&[0x51u8, 0x20][..], &[0u8; 32]].concat()).unwrap(),
            OutputClass::WitnessProgram {
                version: 1,
                program_len: 32
            }
        );
        // 0x51-prefixed, not a witness program, not a valid NAME_NEW -> refuse.
        assert!(classify_output(&[0x51, 0x14, 1, 2]).is_err());
    }

    #[test]
    fn liveness() {
        assert!(name_is_live(100 + 35999, 100, 36000));
        assert!(!name_is_live(100 + 36000, 100, 36000));
        assert_eq!(renewal_deadline_height(100, 36000), 36099);
    }
}
