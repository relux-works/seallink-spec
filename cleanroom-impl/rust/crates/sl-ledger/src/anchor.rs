//! Pre-signed disposable seals: TRUC v3 `tx_revoke` with a Pay-to-Anchor (`P2A`) CPFP output
//! (SPEC-02 §6.3, `SL-LDGR-013`).

use crate::error::{LedgerError, LedgerResult};

/// `P2A` witness v1 `scriptPubKey` `OP_1 PUSH2 0x4e73`.
pub const P2A_SCRIPT_PUBKEY: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];
/// `P2A` script size in bytes.
pub const P2A_BYTES: usize = 4;
/// Namecoin Core `nc28.0` `P2A` dust floor (base units).
pub const P2A_DUST_FLOOR: u64 = 240;
/// TRUC (BIP-431) transaction version required for a zero-fee `tx_revoke`.
pub const TRUC_VERSION: u32 = 3;
/// Namecoin Core `nc28.0` default `minrelaytxfee` (base units per 1000 vB).
pub const NC28_MIN_RELAY_FEE_PER_KVB: u64 = 100_000;
/// Bare `OP_TRUE` output script (non-standard in `nc28.0`; MUST NOT be used).
pub const FORBIDDEN_BARE_OP_TRUE: [u8; 1] = [0x51];

/// Exact `P2A` output script.
pub fn is_p2a(spk: &[u8]) -> bool {
    spk == P2A_SCRIPT_PUBKEY
}

/// Funding mode of a pre-signed `tx_revoke`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeFunding {
    /// Zero-fee TRUC parent relayed as a 1p1c package with a CPFP child spending the `P2A`.
    ZeroFeeTruc,
    /// `nVersion = 2` parent carrying its own standalone fee `>= minrelaytxfee`.
    PrefundedV2,
}

/// Shape check for a pre-signed `tx_revoke` (SPEC-02 §6.3), given its `nVersion` and outputs
/// `(scriptPubKey, value)`:
/// * no bare `OP_TRUE` output;
/// * `nVersion == 3`: exactly one `P2A` output with value `>= 240`;
/// * `nVersion == 2`: only when `prefunded_fee_ok` (standalone fee `>= minrelaytxfee`);
/// * any other version refuses.
///
/// Violations refuse `CHAIN_TX_CONSTRUCTION`. Signature (`SIGHASH_ALL`) checks are done with
/// [`crate::witness::check_profile_w_input`].
pub fn check_tx_revoke_shape(
    version: u32,
    outputs: &[(&[u8], u64)],
    prefunded_fee_ok: bool,
) -> LedgerResult<RevokeFunding> {
    if outputs.iter().any(|(s, _)| *s == FORBIDDEN_BARE_OP_TRUE) {
        return Err(LedgerError::tx_construction(
            "bare OP_TRUE output is forbidden; use P2A 51024e73",
        ));
    }
    match version {
        TRUC_VERSION => {
            let anchors: Vec<_> = outputs.iter().filter(|(s, _)| is_p2a(s)).collect();
            if anchors.len() != 1 {
                return Err(LedgerError::tx_construction(
                    "TRUC tx_revoke needs exactly one P2A output",
                ));
            }
            if anchors[0].1 < P2A_DUST_FLOOR {
                return Err(LedgerError::tx_construction(
                    "P2A output below 240 base-unit dust floor",
                ));
            }
            Ok(RevokeFunding::ZeroFeeTruc)
        }
        2 if prefunded_fee_ok => Ok(RevokeFunding::PrefundedV2),
        2 => Err(LedgerError::tx_construction(
            "nVersion=2 tx_revoke must be pre-funded with fee >= minrelaytxfee",
        )),
        _ => Err(LedgerError::tx_construction(
            "tx_revoke must use nVersion 3 (TRUC) or pre-funded nVersion 2",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoke_shapes() {
        let burn: &[u8] = &[
            0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ];
        assert_eq!(
            check_tx_revoke_shape(3, &[(burn, 1000), (&P2A_SCRIPT_PUBKEY, 240)], false).unwrap(),
            RevokeFunding::ZeroFeeTruc
        );
        assert!(
            check_tx_revoke_shape(3, &[(burn, 1000), (&P2A_SCRIPT_PUBKEY, 239)], false).is_err()
        );
        assert!(check_tx_revoke_shape(3, &[(burn, 1000)], false).is_err());
        assert!(check_tx_revoke_shape(
            3,
            &[(&P2A_SCRIPT_PUBKEY, 240), (&P2A_SCRIPT_PUBKEY, 240)],
            false
        )
        .is_err());
        assert!(check_tx_revoke_shape(3, &[(&FORBIDDEN_BARE_OP_TRUE, 240)], false).is_err());
        assert!(check_tx_revoke_shape(2, &[(burn, 1000)], false).is_err());
        assert_eq!(
            check_tx_revoke_shape(2, &[(burn, 1000)], true).unwrap(),
            RevokeFunding::PrefundedV2
        );
        assert_eq!(
            check_tx_revoke_shape(1, &[(burn, 1000)], true)
                .unwrap_err()
                .code,
            "CHAIN_TX_CONSTRUCTION"
        );
    }
}
