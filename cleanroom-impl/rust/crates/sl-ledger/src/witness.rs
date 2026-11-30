//! Witness Construction Profile `W` (SPEC-02 §5.1, `SL-LDGR-009`) and signature-encoding rules
//! (strict BIP-66 DER, sighash byte) shared by `W`, writer verification (`SL-LDGR-007`) and
//! Tier-2 SPV (PROFILE-artifact §3 check 7).

use crate::error::{LedgerError, LedgerResult};
use crate::names::{classify_output, OutputClass};
use crate::policy::{is_p2wpkh, is_p2wsh};
use crate::script::SIGHASH_ALL;

/// BIP-66 `IsValidSignatureEncoding` over `DER || sighash_byte` (strict DER, no low-S rule).
pub fn is_strict_der_signature(sig: &[u8]) -> bool {
    // Format: 0x30 [total-length] 0x02 [R-length] [R] 0x02 [S-length] [S] [sighash]
    let n = sig.len();
    if !(9..=73).contains(&n) {
        return false;
    }
    if sig[0] != 0x30 || sig[1] as usize != n - 3 {
        return false;
    }
    let len_r = sig[3] as usize;
    if 5 + len_r >= n {
        return false;
    }
    let len_s = sig[5 + len_r] as usize;
    if len_r + len_s + 7 != n {
        return false;
    }
    if sig[2] != 0x02 || len_r == 0 || sig[4] & 0x80 != 0 {
        return false;
    }
    if len_r > 1 && sig[4] == 0x00 && sig[5] & 0x80 == 0 {
        return false;
    }
    if sig[len_r + 4] != 0x02 || len_s == 0 || sig[len_r + 6] & 0x80 != 0 {
        return false;
    }
    if len_s > 1 && sig[len_r + 6] == 0x00 && sig[len_r + 7] & 0x80 == 0 {
        return false;
    }
    true
}

/// Trailing sighash byte of a witness signature item.
pub fn sighash_byte(sig: &[u8]) -> Option<u8> {
    sig.last().copied()
}

/// Strict BIP-66 DER ending in `SIGHASH_ALL` (`0x01`, no `ANYONECANPAY`).
pub fn is_strict_der_sighash_all(sig: &[u8]) -> bool {
    is_strict_der_signature(sig) && sighash_byte(sig) == Some(SIGHASH_ALL)
}

/// True iff every byte of a ChainView `sighash_bytes` list is `SIGHASH_ALL` and the list is
/// non-empty (owner-authored writer evidence, SPEC-02 §3.3 item 2).
pub fn all_sighash_all(sighash_bytes: &[u8]) -> bool {
    !sighash_bytes.is_empty() && sighash_bytes.iter().all(|b| *b == SIGHASH_ALL)
}

/// One transaction input as seen by Profile `W`.
#[derive(Debug, Clone, Copy)]
pub struct WitnessInput<'a> {
    /// `scriptSig` bytes (must be empty).
    pub script_sig: &'a [u8],
    /// Witness stack items.
    pub witness: &'a [Vec<u8>],
    /// Spent output `scriptPubKey` when known (a Namecoin name prefix is stripped first).
    pub prevout_script_pubkey: Option<&'a [u8]>,
}

/// Indices of the *signature items* of a native SegWit v0 witness stack.
///
/// P2WPKH (`[sig, pk]`): item 0. P2WSH: every item except the trailing `witnessScript`, the
/// empty NULLDUMMY / false-selector items and the exact truthy selector `0x01`.
// SPEC-GAP SL-LEDGER-G4: SPEC-02 §5.1 does not define how "signature items" are told apart
// from selectors/dummies inside a P2WSH witness.
pub fn signature_item_indices(witness: &[Vec<u8>], p2wpkh: bool) -> Vec<usize> {
    if p2wpkh {
        return if witness.is_empty() { vec![] } else { vec![0] };
    }
    let body = witness.len().saturating_sub(1);
    (0..body).filter(|&i| !(witness[i].is_empty() || witness[i][..] == [0x01])).collect()
}

/// Profile `W` check for one input (SPEC-02 §5.1): empty `scriptSig`, non-empty witness, native
/// SegWit v0 spent output (P2WPKH / P2WSH, after stripping a name prefix) when known — otherwise
/// inferred from the witness shape — and every signature item strict DER + `SIGHASH_ALL`.
/// Refuses `CHAIN_TX_CONSTRUCTION`.
pub fn check_profile_w_input(input: &WitnessInput<'_>) -> LedgerResult<()> {
    if !input.script_sig.is_empty() {
        return Err(LedgerError::tx_construction("Profile W input must have an empty scriptSig"));
    }
    if input.witness.is_empty() {
        return Err(LedgerError::tx_construction("Profile W input must carry a non-empty witness"));
    }
    let p2wpkh = match input.prevout_script_pubkey {
        Some(spk) => {
            let trailing = match classify_output(spk) {
                Ok(OutputClass::Name(ns)) => ns.trailing_script_pubkey,
                Ok(_) => spk.to_vec(),
                Err(_) => return Err(LedgerError::tx_construction("spent output has an unparseable name prefix")),
            };
            if is_p2wpkh(&trailing) {
                true
            } else if is_p2wsh(&trailing) {
                false
            } else {
                return Err(LedgerError::tx_construction("Profile W inputs must spend native SegWit v0 (P2WPKH/P2WSH) outputs"));
            }
        }
        None => input.witness.len() == 2 && input.witness[1].len() == 33 && matches!(input.witness[1][0], 0x02 | 0x03),
    };
    if p2wpkh && input.witness.len() != 2 {
        return Err(LedgerError::tx_construction("P2WPKH witness must be [sig, pk]"));
    }
    for i in signature_item_indices(input.witness, p2wpkh) {
        if !is_strict_der_sighash_all(&input.witness[i]) {
            return Err(LedgerError::tx_construction(format!(
                "witness item {i} is not a strict DER signature ending in SIGHASH_ALL"
            )));
        }
    }
    Ok(())
}

/// Profile `W` check for a whole transaction's inputs (`CHAIN_TX_CONSTRUCTION` if there are no
/// inputs or any input fails [`check_profile_w_input`]).
// SPEC-GAP SL-LEDGER-G4: "non-empty" read as >= 1 input and a non-empty witness per input.
pub fn check_profile_w(inputs: &[WitnessInput<'_>]) -> LedgerResult<()> {
    if inputs.is_empty() {
        return Err(LedgerError::tx_construction("Profile W transaction must have at least one input"));
    }
    inputs.iter().try_for_each(check_profile_w_input)
}

/// Legacy profile `L` is refused on Namecoin (SPEC-02 §5.1): `CHAIN_TX_CONSTRUCTION` unless `"W"`.
pub fn check_construction_profile(construction: &str) -> LedgerResult<()> {
    match construction {
        "W" => Ok(()),
        "L" => Err(LedgerError::tx_construction("legacy construction profile L is refused on Namecoin")),
        other => Err(LedgerError::tx_construction(format!("unknown construction profile {other:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::from_hex;

    fn sig() -> Vec<u8> {
        from_hex("3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222201").unwrap()
    }

    #[test]
    fn der_rules() {
        assert!(is_strict_der_sighash_all(&sig()));
        let mut s = sig();
        *s.last_mut().unwrap() = 0x81;
        assert!(is_strict_der_signature(&s));
        assert!(!is_strict_der_sighash_all(&s));
        // negative R
        let mut s = sig();
        s[4] = 0x91;
        assert!(!is_strict_der_signature(&s));
        // wrong total length
        let mut s = sig();
        s[1] = 0x45;
        assert!(!is_strict_der_signature(&s));
        // unnecessary leading zero on R
        let bad = from_hex("3045022100111111111111111111111111111111111111111111111111111111111111111102202222222222222222222222222222222222222222222222222222222222222222").unwrap();
        let mut bad = bad;
        bad.push(1);
        assert!(!is_strict_der_signature(&bad));
        assert!(!is_strict_der_signature(&[0x30]));
    }

    #[test]
    fn profile_w() {
        let pk = from_hex("02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
        let w = vec![sig(), pk.clone()];
        let p2wpkh = [&[0x00u8, 0x14][..], &[0xaa; 20]].concat();
        let ok = WitnessInput { script_sig: &[], witness: &w, prevout_script_pubkey: Some(&p2wpkh) };
        assert!(check_profile_w(&[ok]).is_ok());
        assert!(check_profile_w(&[WitnessInput { prevout_script_pubkey: None, ..ok }]).is_ok());
        assert!(check_profile_w(&[]).is_err());
        assert!(check_profile_w_input(&WitnessInput { script_sig: &[0x00], ..ok }).is_err());
        assert!(check_profile_w_input(&WitnessInput { witness: &[], ..ok }).is_err());
        let p2pkh = from_hex("76a914111111111111111111111111111111111111111188ac").unwrap();
        assert!(check_profile_w_input(&WitnessInput { prevout_script_pubkey: Some(&p2pkh), ..ok }).is_err());
        let mut s81 = sig();
        *s81.last_mut().unwrap() = 0x81;
        let w81 = vec![s81, pk];
        assert!(check_profile_w_input(&WitnessInput { witness: &w81, ..ok }).is_err());
        // P2WSH: ["", sig, "01", ws]
        let p2wsh = [&[0x00u8, 0x20][..], &[0xbb; 32]].concat();
        let ws = vec![vec![], sig(), vec![0x01], vec![0x51, 0xae]];
        assert!(check_profile_w_input(&WitnessInput { script_sig: &[], witness: &ws, prevout_script_pubkey: Some(&p2wsh) }).is_ok());
        let ws_bad = vec![vec![], vec![0x02], vec![0x51, 0xae]];
        assert!(check_profile_w_input(&WitnessInput { script_sig: &[], witness: &ws_bad, prevout_script_pubkey: Some(&p2wsh) }).is_err());
        assert!(check_construction_profile("W").is_ok());
        assert_eq!(check_construction_profile("L").unwrap_err().code, "CHAIN_TX_CONSTRUCTION");
    }
}
