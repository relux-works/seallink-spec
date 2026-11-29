package slcrypto

import (
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Ledger ECDSA over secp256k1 (registry/crypto-algorithms.json
// `ecdsa-secp256k1-bip66`): strict BIP-66 DER as used in Namecoin SegWit v0
// witnesses (SPEC-02 §3.3 item 2, §5.1 SL-LDGR-009; PROFILE-artifact-v1 §3
// check 7 for Tier-2, which MUST accept consensus-valid high-S).

var (
	secpN     = secp256k1.S256().N
	secpHalfN = new(big.Int).Rsh(secpN, 1)
)

// ParseStrictDER parses a strict BIP-66 DER ECDSA signature WITHOUT the
// trailing sighash byte:
//
//	0x30 [total-len] 0x02 [R-len] [R] 0x02 [S-len] [S]
//
// This is BIP-66 IsValidSignatureEncoding with the trailing hash-type byte
// removed (so the DER length bounds become 8..72 bytes): exact lengths, no
// excess bytes, non-empty R/S, no negative R/S, and no unnecessary leading
// 0x00 padding. As in BIP-66, the integer *range* (1 <= r,s < n) is not part
// of the encoding rule; it is enforced by VerifyECDSASecp256k1.
func ParseStrictDER(sig []byte) (r, s *big.Int, ok bool) {
	n := len(sig)
	if n < 8 || n > 72 {
		return nil, nil, false
	}
	if sig[0] != 0x30 || int(sig[1]) != n-2 {
		return nil, nil, false
	}
	lenR := int(sig[3])
	if 5+lenR >= n {
		return nil, nil, false
	}
	lenS := int(sig[5+lenR])
	if lenR+lenS+6 != n {
		return nil, nil, false
	}
	// R
	if sig[2] != 0x02 || lenR == 0 || sig[4]&0x80 != 0 {
		return nil, nil, false
	}
	if lenR > 1 && sig[4] == 0x00 && sig[5]&0x80 == 0 {
		return nil, nil, false
	}
	// S
	if sig[lenR+4] != 0x02 || lenS == 0 || sig[lenR+6]&0x80 != 0 {
		return nil, nil, false
	}
	if lenS > 1 && sig[lenR+6] == 0x00 && sig[lenR+7]&0x80 == 0 {
		return nil, nil, false
	}
	r = new(big.Int).SetBytes(sig[4 : 4+lenR])
	s = new(big.Int).SetBytes(sig[lenR+6 : lenR+6+lenS])
	return r, s, true
}

// ParseStrictDERWithHashType splits a witness signature item
// (DER || hash_type, SPEC-02 §3.3 "DER+SIGHASH_ALL") into its strict BIP-66
// DER part and its trailing hash-type byte. Callers requiring SIGHASH_ALL
// check hashType == 0x01 themselves (SPEC-02 §3.3 item 2 / §5.1).
func ParseStrictDERWithHashType(item []byte) (r, s *big.Int, hashType byte, ok bool) {
	if len(item) < 9 {
		return nil, nil, 0, false
	}
	r, s, ok = ParseStrictDER(item[:len(item)-1])
	if !ok {
		return nil, nil, 0, false
	}
	return r, s, item[len(item)-1], true
}

// VerifyECDSASecp256k1 verifies a strict-BIP-66-DER secp256k1 ECDSA signature
// (no trailing sighash byte) over a 32-byte hash (e.g. a BIP-143 sighash)
// with a 33-byte compressed public key. 1 <= r,s < n is required; when
// allowHighS is false, s > n/2 is additionally rejected (BIP-146 LOW_S).
// Tier-2 consensus-exact checks MUST pass allowHighS = true
// (PROFILE-artifact-v1 §3 check 7).
func VerifyECDSASecp256k1(pub33, hash32, der []byte, allowHighS bool) bool {
	if len(hash32) != 32 {
		return false
	}
	pub, ok := parseSecp256k1Compressed(pub33)
	if !ok {
		return false
	}
	r, s, ok := ParseStrictDER(der)
	if !ok {
		return false
	}
	if r.Sign() <= 0 || r.Cmp(secpN) >= 0 || s.Sign() <= 0 || s.Cmp(secpN) >= 0 {
		return false
	}
	if !allowHighS && s.Cmp(secpHalfN) > 0 {
		return false
	}
	var rb, sb [32]byte
	r.FillBytes(rb[:])
	s.FillBytes(sb[:])
	var rs, ss secp256k1.ModNScalar
	if rs.SetBytes(&rb) != 0 || ss.SetBytes(&sb) != 0 {
		return false
	}
	return secpecdsa.NewSignature(&rs, &ss).Verify(hash32, pub)
}
