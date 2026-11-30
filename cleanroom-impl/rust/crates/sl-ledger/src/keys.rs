//! Compressed secp256k1 public keys (`CompressedPubkey66`) and on-curve validation.

use crate::error::{LedgerError, LedgerResult};
use crate::hashes::{from_hex_array, to_hex};

/// A 33-byte SEC1 compressed secp256k1 public key (`02`/`03` prefix). Construction via
/// [`PubKey::from_hex`] checks the hex shape only; call [`PubKey::is_on_curve`] for validity.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PubKey(pub [u8; 33]);

impl std::fmt::Debug for PubKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PubKey({})", self.to_hex())
    }
}

impl PubKey {
    /// Parse `^0[23][0-9a-f]{64}$`; any other string refuses `CHAIN_SCRIPT_UNSUPPORTED`.
    // SPEC-GAP SL-LEDGER-G7: malformed key strings refuse CHAIN_SCRIPT_UNSUPPORTED (off-curve -> WIRE_KEY).
    pub fn from_hex(s: &str) -> LedgerResult<PubKey> {
        if s.len() != 66 || !(s.starts_with("02") || s.starts_with("03")) {
            return Err(LedgerError::script(format!(
                "not a CompressedPubkey66: {s:?}"
            )));
        }
        from_hex_array::<33>(s)
            .map(PubKey)
            .ok_or_else(|| LedgerError::script(format!("not a CompressedPubkey66: {s:?}")))
    }

    /// Wrap 33 raw bytes if they carry a compressed-point prefix (shape check only).
    pub fn from_bytes(b: &[u8]) -> Option<PubKey> {
        let a: [u8; 33] = b.try_into().ok()?;
        if a[0] == 0x02 || a[0] == 0x03 {
            Some(PubKey(a))
        } else {
            None
        }
    }

    /// Lowercase 66-hex rendering.
    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }

    /// The 32-byte x-coordinate.
    pub fn x_only(&self) -> [u8; 32] {
        let mut x = [0u8; 32];
        x.copy_from_slice(&self.0[1..]);
        x
    }

    /// True iff the key decodes to a valid point on secp256k1 (`x < p`, `x^3 + 7` is a square).
    pub fn is_on_curve(&self) -> bool {
        is_valid_compressed_point(&self.0)
    }

    /// `WIRE_KEY` unless [`PubKey::is_on_curve`].
    pub fn check_on_curve(&self) -> LedgerResult<()> {
        if self.is_on_curve() {
            Ok(())
        } else {
            Err(LedgerError::key(format!(
                "off-curve secp256k1 key {}",
                self.to_hex()
            )))
        }
    }
}

/// True iff `bytes` is a 33-byte SEC1 compressed encoding of a valid secp256k1 point.
pub fn is_valid_compressed_point(bytes: &[u8]) -> bool {
    bytes.len() == 33
        && (bytes[0] == 0x02 || bytes[0] == 0x03)
        && k256::PublicKey::from_sec1_bytes(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curve_checks() {
        let g =
            PubKey::from_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap();
        assert!(g.is_on_curve());
        // x = 5: 5^3 + 7 = 132 is a quadratic non-residue mod p, so no point exists.
        let mut bad = [0u8; 33];
        bad[0] = 0x02;
        bad[32] = 5;
        assert!(!PubKey(bad).is_on_curve());
        assert_eq!(PubKey(bad).check_on_curve().unwrap_err().code, "WIRE_KEY");
        // x >= p
        let mut big = [0xffu8; 33];
        big[0] = 0x03;
        assert!(!PubKey(big).is_on_curve());
        assert!(PubKey::from_hex("04aa").is_err());
        assert!(PubKey::from_hex(&"0".repeat(66)).is_err());
    }
}
