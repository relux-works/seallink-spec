//! BIP-143 SegWit v0 signature hashing (all consensus sighash types), Namecoin-stripped
//! `scriptCode` derivation, and consensus ECDSA verification over a sighash (accepting high-S,
//! as required for already-mined Tier-2 history, PROFILE-artifact §3 check 7).

use crate::error::{LedgerError, LedgerResult};
use crate::hashes::{sha256, sha256d};
use crate::policy::{is_p2wpkh, is_p2wsh};
use crate::script::op;
use crate::tx::{write_var_bytes, Transaction};

/// `SIGHASH_ALL`.
pub const SIGHASH_ALL: u32 = 0x01;
/// `SIGHASH_NONE`.
pub const SIGHASH_NONE: u32 = 0x02;
/// `SIGHASH_SINGLE`.
pub const SIGHASH_SINGLE: u32 = 0x03;
/// `SIGHASH_ANYONECANPAY` flag.
pub const SIGHASH_ANYONECANPAY: u32 = 0x80;

/// P2WPKH `scriptCode` `OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG` (without length prefix).
pub fn p2wpkh_script_code(pkh: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![op::OP_DUP, op::OP_HASH160, 0x14];
    s.extend_from_slice(pkh);
    s.push(op::OP_EQUALVERIFY);
    s.push(op::OP_CHECKSIG);
    s
}

/// BIP-143 `scriptCode` for spending a native SegWit v0 trailing `scriptPubKey` (the Namecoin
/// name prefix must already be stripped): P2WPKH -> `p2wpkh_script_code(program)`; P2WSH ->
/// `witness.last()` after checking `SHA256(witnessScript) == program`.
/// Refuses `TICKET_PROOF_INVALID` on mismatch / unsupported program.
pub fn bip143_script_code(trailing_spk: &[u8], witness: &[Vec<u8>]) -> LedgerResult<Vec<u8>> {
    if is_p2wpkh(trailing_spk) {
        let pkh: [u8; 20] = trailing_spk[2..22].try_into().unwrap();
        Ok(p2wpkh_script_code(&pkh))
    } else if is_p2wsh(trailing_spk) {
        let ws = witness
            .last()
            .ok_or_else(|| LedgerError::proof("P2WSH witness missing witnessScript"))?;
        if sha256(ws)[..] != trailing_spk[2..34] {
            return Err(LedgerError::proof(
                "witnessScript does not hash to the P2WSH program",
            ));
        }
        Ok(ws.clone())
    } else {
        Err(LedgerError::proof("spent output is not native SegWit v0"))
    }
}

/// BIP-143 signature hash of input `input_index` spending `amount` base units under
/// `script_code` (raw script, the CompactSize length prefix is added here) with the 32-bit
/// `sighash_type` (`ALL`/`NONE`/`SINGLE`, optionally `| ANYONECANPAY`).
pub fn bip143_sighash(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    amount: u64,
    sighash_type: u32,
) -> LedgerResult<[u8; 32]> {
    let inp = tx
        .inputs
        .get(input_index)
        .ok_or_else(|| LedgerError::proof("sighash input index out of range"))?;
    let anyone = sighash_type & SIGHASH_ANYONECANPAY != 0;
    let base = sighash_type & 0x1f;
    let zero = [0u8; 32];

    let hash_prevouts = if !anyone {
        let mut b = Vec::with_capacity(36 * tx.inputs.len());
        for i in &tx.inputs {
            b.extend_from_slice(&i.prevout.txid);
            b.extend_from_slice(&i.prevout.vout.to_le_bytes());
        }
        sha256d(&b)
    } else {
        zero
    };
    let hash_sequence = if !anyone && base != SIGHASH_SINGLE && base != SIGHASH_NONE {
        let mut b = Vec::with_capacity(4 * tx.inputs.len());
        for i in &tx.inputs {
            b.extend_from_slice(&i.sequence.to_le_bytes());
        }
        sha256d(&b)
    } else {
        zero
    };
    let ser_out = |o: &crate::tx::TxOut, b: &mut Vec<u8>| {
        b.extend_from_slice(&o.value.to_le_bytes());
        write_var_bytes(b, &o.script_pubkey);
    };
    let hash_outputs = if base != SIGHASH_SINGLE && base != SIGHASH_NONE {
        let mut b = Vec::new();
        for o in &tx.outputs {
            ser_out(o, &mut b);
        }
        sha256d(&b)
    } else if base == SIGHASH_SINGLE && input_index < tx.outputs.len() {
        let mut b = Vec::new();
        ser_out(&tx.outputs[input_index], &mut b);
        sha256d(&b)
    } else {
        zero
    };

    let mut pre = Vec::with_capacity(160 + script_code.len());
    pre.extend_from_slice(&tx.version.to_le_bytes());
    pre.extend_from_slice(&hash_prevouts);
    pre.extend_from_slice(&hash_sequence);
    pre.extend_from_slice(&inp.prevout.txid);
    pre.extend_from_slice(&inp.prevout.vout.to_le_bytes());
    write_var_bytes(&mut pre, script_code);
    pre.extend_from_slice(&amount.to_le_bytes());
    pre.extend_from_slice(&inp.sequence.to_le_bytes());
    pre.extend_from_slice(&hash_outputs);
    pre.extend_from_slice(&tx.lock_time.to_le_bytes());
    pre.extend_from_slice(&sighash_type.to_le_bytes());
    Ok(sha256d(&pre))
}

/// Consensus ECDSA verification of `der_sig` (DER **without** the trailing sighash byte) by the
/// 33-byte compressed `pubkey` over the 32-byte `sighash`. High-S signatures are accepted
/// (normalized before verification); off-curve keys and out-of-range `r`/`s` fail.
pub fn verify_ecdsa(pubkey: &[u8], der_sig: &[u8], sighash: &[u8; 32]) -> bool {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    use k256::ecdsa::{Signature, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_sec1_bytes(pubkey) else {
        return false;
    };
    let Some(rs) = der_to_compact(der_sig) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&rs) else {
        return false;
    };
    let sig = sig.normalize_s().unwrap_or(sig);
    vk.verify_prehash(sighash, &sig).is_ok()
}

/// Extract `r || s` (32 bytes each, big-endian) from a DER `SEQUENCE { INTEGER r, INTEGER s }`
/// (no sighash byte). `None` if malformed or either integer exceeds 32 bytes.
pub fn der_to_compact(der: &[u8]) -> Option<[u8; 64]> {
    if der.len() < 8 || der[0] != 0x30 || der[1] as usize != der.len() - 2 || der[2] != 0x02 {
        return None;
    }
    let len_r = der[3] as usize;
    let r = der.get(4..4 + len_r)?;
    if *der.get(4 + len_r)? != 0x02 {
        return None;
    }
    let len_s = *der.get(5 + len_r)? as usize;
    let s = der.get(6 + len_r..6 + len_r + len_s)?;
    if 6 + len_r + len_s != der.len() {
        return None;
    }
    let mut out = [0u8; 64];
    for (src, dst) in [(r, 0usize), (s, 32usize)] {
        let src = match src.iter().position(|b| *b != 0) {
            Some(p) => &src[p..],
            None => &[][..],
        };
        if src.len() > 32 {
            return None;
        }
        out[dst + 32 - src.len()..dst + 32].copy_from_slice(src);
    }
    Some(out)
}

/// Verify a full witness signature item (`DER || sighash_byte`): strict BIP-66 encoding, then
/// BIP-143 sighash with the item's own sighash type, then ECDSA. Returns the sighash byte.
pub fn verify_witness_signature(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    amount: u64,
    pubkey: &[u8],
    sig_item: &[u8],
) -> LedgerResult<u8> {
    if !crate::witness::is_strict_der_signature(sig_item) {
        return Err(LedgerError::proof("signature is not strict BIP-66 DER"));
    }
    let ht = *sig_item.last().unwrap();
    let digest = bip143_sighash(tx, input_index, script_code, amount, ht as u32)?;
    if verify_ecdsa(pubkey, &sig_item[..sig_item.len() - 1], &digest) {
        Ok(ht)
    } else {
        Err(LedgerError::proof("ECDSA signature does not verify"))
    }
}

/// Verify an `OP_CHECKMULTISIG` signature list against ordered `pubkeys` the way the script
/// interpreter does (signatures must appear in key order; each key used at most once).
/// Returns the sighash bytes of the signatures on success.
pub fn verify_checkmultisig(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    amount: u64,
    pubkeys: &[Vec<u8>],
    sig_items: &[Vec<u8>],
) -> LedgerResult<Vec<u8>> {
    let mut ki = 0usize;
    let mut out = Vec::with_capacity(sig_items.len());
    for s in sig_items {
        let mut matched = false;
        while ki < pubkeys.len() {
            let k = &pubkeys[ki];
            ki += 1;
            if let Ok(ht) = verify_witness_signature(tx, input_index, script_code, amount, k, s) {
                out.push(ht);
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(LedgerError::proof(
                "multisig signature does not verify against remaining keys",
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::{from_hex, to_hex};

    // BIP-143 native P2WPKH example (second input).
    #[test]
    fn bip143_p2wpkh_vector() {
        let tx = Transaction::parse(&from_hex("0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000").unwrap()).unwrap();
        let pkh: [u8; 20] = from_hex("1d0f172a0ecb48aee1be1f2687d2963ae33f71a1")
            .unwrap()
            .try_into()
            .unwrap();
        let h =
            bip143_sighash(&tx, 1, &p2wpkh_script_code(&pkh), 600_000_000, SIGHASH_ALL).unwrap();
        assert_eq!(
            to_hex(&h),
            "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
        );
    }

    #[test]
    fn ecdsa_rejects_garbage() {
        let g =
            from_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
        assert!(!verify_ecdsa(&g, &[0x30, 0x00], &[0u8; 32]));
    }
}
