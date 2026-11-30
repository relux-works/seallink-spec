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
    (0..body)
        .filter(|&i| !(witness[i].is_empty() || witness[i][..] == [0x01]))
        .collect()
}

/// Profile `W` check for one input (SPEC-02 §5.1): empty `scriptSig`, non-empty witness, native
/// SegWit v0 spent output (P2WPKH / P2WSH, after stripping a name prefix) when known — otherwise
/// inferred from the witness shape — and every signature item strict DER + `SIGHASH_ALL`.
/// Refuses `CHAIN_TX_CONSTRUCTION`.
pub fn check_profile_w_input(input: &WitnessInput<'_>) -> LedgerResult<()> {
    if !input.script_sig.is_empty() {
        return Err(LedgerError::tx_construction(
            "Profile W input must have an empty scriptSig",
        ));
    }
    if input.witness.is_empty() {
        return Err(LedgerError::tx_construction(
            "Profile W input must carry a non-empty witness",
        ));
    }
    let p2wpkh = match input.prevout_script_pubkey {
        Some(spk) => {
            let trailing = match classify_output(spk) {
                Ok(OutputClass::Name(ns)) => ns.trailing_script_pubkey,
                Ok(_) => spk.to_vec(),
                Err(_) => {
                    return Err(LedgerError::tx_construction(
                        "spent output has an unparseable name prefix",
                    ))
                }
            };
            if is_p2wpkh(&trailing) {
                true
            } else if is_p2wsh(&trailing) {
                false
            } else {
                return Err(LedgerError::tx_construction(
                    "Profile W inputs must spend native SegWit v0 (P2WPKH/P2WSH) outputs",
                ));
            }
        }
        None => {
            input.witness.len() == 2
                && input.witness[1].len() == 33
                && matches!(input.witness[1][0], 0x02 | 0x03)
        }
    };
    if p2wpkh && input.witness.len() != 2 {
        return Err(LedgerError::tx_construction(
            "P2WPKH witness must be [sig, pk]",
        ));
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
        return Err(LedgerError::tx_construction(
            "Profile W transaction must have at least one input",
        ));
    }
    inputs.iter().try_for_each(check_profile_w_input)
}

/// One input of an anchoring transaction `A` for the linkage rules: spent outpoint and the
/// confirmed height of the spent output's transaction (`None` = unconfirmed / unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorInput<T> {
    /// Spent txid (any consistent representation, e.g. ChainView display hex).
    pub txid: T,
    /// Spent output index.
    pub vout: u32,
    /// `confirmed_height` of the spent output's transaction.
    pub prev_confirmed_height: Option<u64>,
}

/// A seal created in transaction `T` and anchored by `A`, with `T`'s output at `seal_vout + 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredSeal<'a, T> {
    /// Seal-creation txid.
    pub seal_txid: T,
    /// Seal output index.
    pub seal_vout: u32,
    /// `scriptPubKey` of `T`'s output at `seal_vout + 1` (`None` if `T` has no such output).
    pub linkage_script_pubkey: Option<&'a [u8]>,
}

/// Profile `W` exact-linkage rules (SPEC-02 §5.1) for an anchoring transaction `A` confirmed at
/// `anchor_height`:
/// * every anchored seal's `T` creates a native SegWit v0 linkage output at `seal_vout + 1`,
///   and `A` spends exactly `(seal_txid, seal_vout + 1)` — never the seal itself;
/// * besides the linkage outputs (confirmed at `<= anchor_height`, `T` and `A` may share a block)
///   and the optional depth-2 parent `row_coin` (confirmed), every funding input of `A` is
///   confirmed strictly below `anchor_height`.
///
/// Violations refuse `CHAIN_TX_CONSTRUCTION`. (Whether `0x02` may carry the grant, and the
/// row-coin semantics, are checked by the grant pipeline.)
pub fn check_w_linkage<T: PartialEq>(
    inputs: &[AnchorInput<T>],
    seals: &[AnchoredSeal<'_, T>],
    row_coin: Option<(&T, u32)>,
    anchor_height: u64,
) -> LedgerResult<()> {
    let spends = |txid: &T, vout: u32| {
        inputs
            .iter()
            .position(|i| &i.txid == txid && i.vout == vout)
    };
    let mut linkage_idx = Vec::with_capacity(seals.len());
    for s in seals {
        let lv = s
            .seal_vout
            .checked_add(1)
            .ok_or_else(|| LedgerError::tx_construction("seal_vout + 1 overflows"))?;
        match s.linkage_script_pubkey {
            Some(spk) if crate::policy::is_native_segwit_v0(spk) => {}
            _ => {
                return Err(LedgerError::tx_construction(
                    "T must create a native SegWit linkage output at seal_vout + 1",
                ))
            }
        }
        if spends(&s.seal_txid, s.seal_vout).is_some() {
            return Err(LedgerError::tx_construction(
                "anchoring transaction must not spend the seal",
            ));
        }
        let i = spends(&s.seal_txid, lv).ok_or_else(|| {
            LedgerError::tx_construction(
                "anchoring transaction must spend (seal_txid, seal_vout + 1)",
            )
        })?;
        match inputs[i].prev_confirmed_height {
            Some(h) if h <= anchor_height => {}
            _ => {
                return Err(LedgerError::tx_construction(
                    "linkage output must confirm at or before the anchor height",
                ))
            }
        }
        linkage_idx.push(i);
    }
    // SPEC-GAP SL-LEDGER-G10: the row coin is exempt from `< anchor_height` but must be confirmed.
    let row_idx = match row_coin {
        Some((txid, vout)) => {
            let i = spends(txid, vout).ok_or_else(|| {
                LedgerError::tx_construction("depth-2 anchor must spend the parent's row coin")
            })?;
            match inputs[i].prev_confirmed_height {
                Some(h) if h <= anchor_height => {}
                _ => return Err(LedgerError::tx_construction("row coin must be confirmed")),
            }
            Some(i)
        }
        None => None,
    };
    for (i, inp) in inputs.iter().enumerate() {
        if linkage_idx.contains(&i) || row_idx == Some(i) {
            continue;
        }
        match inp.prev_confirmed_height {
            Some(h) if h < anchor_height => {}
            _ => {
                return Err(LedgerError::tx_construction(
                    "funding inputs must be confirmed strictly below the anchor height",
                ))
            }
        }
    }
    Ok(())
}

/// Legacy profile `L` is refused on Namecoin (SPEC-02 §5.1): `CHAIN_TX_CONSTRUCTION` unless `"W"`.
pub fn check_construction_profile(construction: &str) -> LedgerResult<()> {
    match construction {
        "W" => Ok(()),
        "L" => Err(LedgerError::tx_construction(
            "legacy construction profile L is refused on Namecoin",
        )),
        other => Err(LedgerError::tx_construction(format!(
            "unknown construction profile {other:?}"
        ))),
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
        let pk =
            from_hex("02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
        let w = vec![sig(), pk.clone()];
        let p2wpkh = [&[0x00u8, 0x14][..], &[0xaa; 20]].concat();
        let ok = WitnessInput {
            script_sig: &[],
            witness: &w,
            prevout_script_pubkey: Some(&p2wpkh),
        };
        assert!(check_profile_w(&[ok]).is_ok());
        assert!(check_profile_w(&[WitnessInput {
            prevout_script_pubkey: None,
            ..ok
        }])
        .is_ok());
        assert!(check_profile_w(&[]).is_err());
        assert!(check_profile_w_input(&WitnessInput {
            script_sig: &[0x00],
            ..ok
        })
        .is_err());
        assert!(check_profile_w_input(&WitnessInput { witness: &[], ..ok }).is_err());
        let p2pkh = from_hex("76a914111111111111111111111111111111111111111188ac").unwrap();
        assert!(check_profile_w_input(&WitnessInput {
            prevout_script_pubkey: Some(&p2pkh),
            ..ok
        })
        .is_err());
        let mut s81 = sig();
        *s81.last_mut().unwrap() = 0x81;
        let w81 = vec![s81, pk];
        assert!(check_profile_w_input(&WitnessInput {
            witness: &w81,
            ..ok
        })
        .is_err());
        // P2WSH: ["", sig, "01", ws]
        let p2wsh = [&[0x00u8, 0x20][..], &[0xbb; 32]].concat();
        let ws = vec![vec![], sig(), vec![0x01], vec![0x51, 0xae]];
        assert!(check_profile_w_input(&WitnessInput {
            script_sig: &[],
            witness: &ws,
            prevout_script_pubkey: Some(&p2wsh)
        })
        .is_ok());
        let ws_bad = vec![vec![], vec![0x02], vec![0x51, 0xae]];
        assert!(check_profile_w_input(&WitnessInput {
            script_sig: &[],
            witness: &ws_bad,
            prevout_script_pubkey: Some(&p2wsh)
        })
        .is_err());
        assert!(check_construction_profile("W").is_ok());
        assert_eq!(
            check_construction_profile("L").unwrap_err().code,
            "CHAIN_TX_CONSTRUCTION"
        );
    }

    #[test]
    fn w_linkage() {
        let p2wpkh = [&[0x00u8, 0x14][..], &[0xaa; 20]].concat();
        let inp = |t: &'static str, v: u32, h: Option<u64>| AnchorInput {
            txid: t,
            vout: v,
            prev_confirmed_height: h,
        };
        let seal = AnchoredSeal {
            seal_txid: "t",
            seal_vout: 0,
            linkage_script_pubkey: Some(&p2wpkh[..]),
        };
        let ok = [inp("t", 1, Some(100)), inp("f", 0, Some(99))];
        assert!(check_w_linkage(&ok, std::slice::from_ref(&seal), None, 100).is_ok());
        // funding input in the same block as A
        assert!(check_w_linkage(
            &[inp("t", 1, Some(100)), inp("f", 0, Some(100))],
            std::slice::from_ref(&seal),
            None,
            100
        )
        .is_err());
        // linkage confirming after A
        assert!(check_w_linkage(
            &[inp("t", 1, Some(101))],
            std::slice::from_ref(&seal),
            None,
            100
        )
        .is_err());
        // missing linkage spend / spending the seal itself
        assert!(check_w_linkage(
            &[inp("f", 0, Some(99))],
            std::slice::from_ref(&seal),
            None,
            100
        )
        .is_err());
        assert!(check_w_linkage(
            &[inp("t", 0, Some(99)), inp("t", 1, Some(99))],
            std::slice::from_ref(&seal),
            None,
            100
        )
        .is_err());
        // T lacks a native SegWit linkage output
        let no_link = AnchoredSeal {
            linkage_script_pubkey: None,
            ..seal.clone()
        };
        assert!(check_w_linkage(&ok, &[no_link], None, 100).is_err());
        // depth-2 child: row coin + own linkage; row coin may be in A's block
        let rc = "r";
        let d2 = [
            inp("t", 1, Some(100)),
            inp("r", 3, Some(100)),
            inp("f", 0, Some(50)),
        ];
        assert!(check_w_linkage(&d2, std::slice::from_ref(&seal), Some((&rc, 3)), 100).is_ok());
        assert_eq!(
            check_w_linkage(&d2[..1], &[seal], Some((&rc, 3)), 100)
                .unwrap_err()
                .code,
            "CHAIN_TX_CONSTRUCTION"
        );
    }
}
