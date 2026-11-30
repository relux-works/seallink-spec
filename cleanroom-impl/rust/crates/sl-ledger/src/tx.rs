//! Bitcoin/Namecoin transaction (de)serialization with BIP-144 witness encoding, txid/wtxid,
//! canonical CompactSize, coinbase shape and BIP-141 witness commitment helpers, and
//! Bitcoin-style Merkle branch folding.

use crate::error::{LedgerError, LedgerResult};
use crate::hashes::{hash_to_display_hex, sha256d};

/// Bitcoin `MAX_SIZE` bound on CompactSize values.
pub const MAX_COMPACT_SIZE: u64 = 0x0200_0000;

/// A transaction outpoint (`txid` in internal byte order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutPoint {
    /// Previous txid (internal order).
    pub txid: [u8; 32],
    /// Previous output index.
    pub vout: u32,
}

impl OutPoint {
    /// The coinbase null prevout `(00*32, 0xffffffff)`.
    pub fn is_null(&self) -> bool {
        self.txid == [0u8; 32] && self.vout == 0xffff_ffff
    }
    /// Display-order txid hex.
    pub fn txid_hex(&self) -> String {
        hash_to_display_hex(&self.txid)
    }
}

/// Transaction input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    /// Spent outpoint.
    pub prevout: OutPoint,
    /// `scriptSig`.
    pub script_sig: Vec<u8>,
    /// `nSequence`.
    pub sequence: u32,
    /// Witness stack (empty when none).
    pub witness: Vec<Vec<u8>>,
}

/// Transaction output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    /// Value in base units.
    pub value: u64,
    /// `scriptPubKey`.
    pub script_pubkey: Vec<u8>,
}

/// A parsed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    /// `nVersion` (raw 32-bit).
    pub version: u32,
    /// Inputs.
    pub inputs: Vec<TxIn>,
    /// Outputs.
    pub outputs: Vec<TxOut>,
    /// `nLockTime`.
    pub lock_time: u32,
    /// True iff the serialization carried the BIP-144 marker/flag `00 01`.
    pub has_witness_flag: bool,
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> LedgerResult<&'a [u8]> {
        let end = self
            .p
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or_else(|| LedgerError::proof("truncated transaction"))?;
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn u8(&mut self) -> LedgerResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> LedgerResult<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> LedgerResult<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn compact(&mut self) -> LedgerResult<u64> {
        let first = self.u8()?;
        let v = match first {
            0xfd => {
                let v = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64;
                if v < 0xfd {
                    return Err(LedgerError::proof("non-canonical CompactSize"));
                }
                v
            }
            0xfe => {
                let v = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as u64;
                if v <= 0xffff {
                    return Err(LedgerError::proof("non-canonical CompactSize"));
                }
                v
            }
            0xff => {
                let v = self.u64()?;
                if v <= 0xffff_ffff {
                    return Err(LedgerError::proof("non-canonical CompactSize"));
                }
                v
            }
            x => x as u64,
        };
        if v > MAX_COMPACT_SIZE {
            return Err(LedgerError::proof("CompactSize exceeds MAX_SIZE"));
        }
        Ok(v)
    }
    fn bytes(&mut self) -> LedgerResult<Vec<u8>> {
        let n = self.compact()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn remaining(&self) -> usize {
        self.b.len() - self.p
    }
}

/// Append a canonical CompactSize.
pub fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// `CompactSize(len) || bytes`.
pub fn write_var_bytes(out: &mut Vec<u8>, b: &[u8]) {
    write_compact_size(out, b.len() as u64);
    out.extend_from_slice(b);
}

impl Transaction {
    /// Parse exactly `bytes` with Bitcoin Core's witness-aware rules (BIP-144 marker `00` +
    /// flag; unknown flag bits and superfluous witness records refused; trailing bytes refused).
    /// Errors carry `TICKET_PROOF_INVALID` (callers may remap).
    pub fn parse(bytes: &[u8]) -> LedgerResult<Transaction> {
        let mut r = Reader { b: bytes, p: 0 };
        let version = r.u32()?;
        let mut inputs = Self::read_inputs(&mut r)?;
        let mut flags = 0u8;
        let outputs;
        if inputs.is_empty() {
            flags = r.u8()?;
            if flags != 0 {
                inputs = Self::read_inputs(&mut r)?;
                outputs = Self::read_outputs(&mut r)?;
            } else {
                outputs = Vec::new();
            }
        } else {
            outputs = Self::read_outputs(&mut r)?;
        }
        let has_witness_flag = flags & 1 != 0;
        if has_witness_flag {
            flags ^= 1;
            for inp in inputs.iter_mut() {
                let n = r.compact()? as usize;
                let mut items = Vec::with_capacity(n.min(r.remaining()));
                for _ in 0..n {
                    items.push(r.bytes()?);
                }
                inp.witness = items;
            }
            if inputs.iter().all(|i| i.witness.is_empty()) {
                return Err(LedgerError::proof("superfluous witness record"));
            }
        }
        if flags != 0 {
            return Err(LedgerError::proof("unknown transaction optional data"));
        }
        let lock_time = r.u32()?;
        if r.remaining() != 0 {
            return Err(LedgerError::proof("trailing bytes after transaction"));
        }
        Ok(Transaction {
            version,
            inputs,
            outputs,
            lock_time,
            has_witness_flag,
        })
    }

    /// Parse with the legacy (non-witness) serialization only (an empty input list is literal).
    pub fn parse_legacy(bytes: &[u8]) -> LedgerResult<Transaction> {
        let mut r = Reader { b: bytes, p: 0 };
        let version = r.u32()?;
        let inputs = Self::read_inputs(&mut r)?;
        let outputs = Self::read_outputs(&mut r)?;
        let lock_time = r.u32()?;
        if r.remaining() != 0 {
            return Err(LedgerError::proof("trailing bytes after transaction"));
        }
        Ok(Transaction {
            version,
            inputs,
            outputs,
            lock_time,
            has_witness_flag: false,
        })
    }

    fn read_inputs(r: &mut Reader<'_>) -> LedgerResult<Vec<TxIn>> {
        let n = r.compact()? as usize;
        let mut v = Vec::with_capacity(n.min(r.remaining() / 41 + 1));
        for _ in 0..n {
            let txid: [u8; 32] = r.take(32)?.try_into().unwrap();
            let vout = r.u32()?;
            let script_sig = r.bytes()?;
            let sequence = r.u32()?;
            v.push(TxIn {
                prevout: OutPoint { txid, vout },
                script_sig,
                sequence,
                witness: Vec::new(),
            });
        }
        Ok(v)
    }

    fn read_outputs(r: &mut Reader<'_>) -> LedgerResult<Vec<TxOut>> {
        let n = r.compact()? as usize;
        let mut v = Vec::with_capacity(n.min(r.remaining() / 9 + 1));
        for _ in 0..n {
            let value = r.u64()?;
            let script_pubkey = r.bytes()?;
            v.push(TxOut {
                value,
                script_pubkey,
            });
        }
        Ok(v)
    }

    /// True iff any input carries witness data.
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    /// Legacy (non-witness) serialization (hashed for the txid).
    pub fn serialize_no_witness(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        self.write_body(&mut out);
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    /// Full serialization (BIP-144 with marker/flag iff any witness is present).
    pub fn serialize(&self) -> Vec<u8> {
        if !self.has_witness() {
            return self.serialize_no_witness();
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&[0x00, 0x01]);
        self.write_body(&mut out);
        for i in &self.inputs {
            write_compact_size(&mut out, i.witness.len() as u64);
            for w in &i.witness {
                write_var_bytes(&mut out, w);
            }
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    fn write_body(&self, out: &mut Vec<u8>) {
        write_compact_size(out, self.inputs.len() as u64);
        for i in &self.inputs {
            out.extend_from_slice(&i.prevout.txid);
            out.extend_from_slice(&i.prevout.vout.to_le_bytes());
            write_var_bytes(out, &i.script_sig);
            out.extend_from_slice(&i.sequence.to_le_bytes());
        }
        write_compact_size(out, self.outputs.len() as u64);
        for o in &self.outputs {
            out.extend_from_slice(&o.value.to_le_bytes());
            write_var_bytes(out, &o.script_pubkey);
        }
    }

    /// txid (internal order) = `SHA256d(non-witness serialization)`.
    pub fn txid(&self) -> [u8; 32] {
        sha256d(&self.serialize_no_witness())
    }

    /// wtxid (internal order) = `SHA256d(full serialization)`.
    pub fn wtxid(&self) -> [u8; 32] {
        sha256d(&self.serialize())
    }

    /// Display-order txid hex.
    pub fn txid_hex(&self) -> String {
        hash_to_display_hex(&self.txid())
    }

    /// Byte length of the non-witness serialization.
    pub fn non_witness_size(&self) -> usize {
        self.serialize_no_witness().len()
    }

    /// Coinbase shape: exactly one input spending the null prevout `(00*32, 0xffffffff)`.
    pub fn is_coinbase_shape(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].prevout.is_null()
    }

    /// BIP-141 witness commitment: bytes `[6..38]` of the LAST output whose script is at least
    /// 38 bytes and starts with `6a24aa21a9ed`.
    pub fn witness_commitment(&self) -> Option<[u8; 32]> {
        const PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        self.outputs
            .iter()
            .rev()
            .find(|o| o.script_pubkey.len() >= 38 && o.script_pubkey[..6] == PREFIX)
            .map(|o| o.script_pubkey[6..38].try_into().unwrap())
    }

    /// Coinbase `witness_reserved_value`: `vin[0].witness` must hold exactly one 32-byte item.
    pub fn witness_reserved_value(&self) -> Option<[u8; 32]> {
        let w = &self.inputs.first()?.witness;
        if w.len() == 1 && w[0].len() == 32 {
            Some(w[0][..].try_into().unwrap())
        } else {
            None
        }
    }
}

/// Bitcoin `CheckMerkleBranch`: fold `leaf` (internal order) up `branch` (internal-order
/// siblings) at position `index` with `SHA256d`.
pub fn fold_merkle_branch(leaf: [u8; 32], branch: &[[u8; 32]], mut index: u64) -> [u8; 32] {
    let mut cur = leaf;
    let mut buf = [0u8; 64];
    for sib in branch {
        if index & 1 == 1 {
            buf[..32].copy_from_slice(sib);
            buf[32..].copy_from_slice(&cur);
        } else {
            buf[..32].copy_from_slice(&cur);
            buf[32..].copy_from_slice(sib);
        }
        cur = sha256d(&buf);
        index >>= 1;
    }
    cur
}

/// [`fold_merkle_branch`] with the CVE-2012-2459 guard (a right-child node whose left sibling
/// equals itself is a duplicated phantom position) and `index < 2^len(branch)`; `None` on
/// violation.
// SPEC-GAP SL-LEDGER-G9: "odd-position duplicate siblings" and the tx_index range.
pub fn fold_merkle_branch_strict(
    leaf: [u8; 32],
    branch: &[[u8; 32]],
    index: u64,
) -> Option<[u8; 32]> {
    if branch.len() < 64 && index >> branch.len() != 0 {
        return None;
    }
    let mut cur = leaf;
    let mut idx = index;
    for sib in branch {
        if idx & 1 == 1 && *sib == cur {
            return None;
        }
        cur = fold_merkle_branch(cur, std::slice::from_ref(sib), idx & 1);
        idx >>= 1;
    }
    Some(cur)
}

/// Parse a list of display-order 64-hex hashes into internal order.
pub fn parse_display_hashes(items: &[&str]) -> Option<Vec<[u8; 32]>> {
    items
        .iter()
        .map(|s| crate::hashes::hash_from_display_hex(s))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::from_hex;

    #[test]
    fn segwit_roundtrip() {
        let hex = "00710000000101dfed156d14f460e95fe223637d1fa5a251c4b9ee4f73f8ded19d6b758b27b1020000000000ffffffff0240420f00000000002a530d69642f7370762d6e6f74617279027b7d6d7500149f4b800f0d731aa70c6e8d65f6a9394dc4416e2c801a060000000000160014333333333333333333333333333333333333333302483045022100d0e56849ffee531d9daf4cdd083cec76b0cbfd5c4a1643dac26b1479af387c9b02206eab7af94c0423f69a627d9f312933c03ea75714ebe3a16f4088ecbe78da2688012103e138c063c92d33e081d139d9fdfbc92ed2c6302ce9b9ea6583f07caa1cf47ab900000000";
        let b = from_hex(hex).unwrap();
        let tx = Transaction::parse(&b).unwrap();
        assert_eq!(tx.version, 0x7100);
        assert!(tx.has_witness_flag);
        assert_eq!(tx.serialize(), b);
        assert_eq!(
            tx.txid_hex(),
            "7f5ea16c3e37409b6d945b9fed83d9a9454504b4521ccb3265eb2eb8e74e0ef1"
        );
        assert_eq!(tx.non_witness_size(), 133);
        let mut extra = b.clone();
        extra.push(0);
        assert!(Transaction::parse(&extra).is_err());
    }

    #[test]
    fn compact_size_canonical() {
        // version, vin count encoded as fd 0100 (non-canonical 1)
        let b = from_hex("01000000fd0100").unwrap();
        assert!(Transaction::parse(&b).is_err());
    }

    #[test]
    fn strict_branch() {
        let a = [1u8; 32];
        assert!(fold_merkle_branch_strict(a, &[a], 1).is_none());
        assert!(fold_merkle_branch_strict(a, &[a], 0).is_some());
        assert!(fold_merkle_branch_strict(a, &[[2u8; 32]], 2).is_none());
    }
}
