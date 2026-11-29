// Package slcrypto implements the SealLink v1.0.0-draft.16 per-signature
// cryptographic primitives and key-validity (WIRE_KEY) predicates.
//
// Normative sources:
//   - SPEC-01 §4.1 (SL-WIRE-012): key encodings table, the optional
//     `webauthn-fido2` module verification rules 1–4, `presence` semantics.
//   - SPEC-01 §4.2 (SL-WIRE-013) rule 3: per-signature verification under the
//     effective algorithm (set / threshold / policy-binding logic lives in the
//     caller, not here).
//   - SPEC-01 §7 Step 9b.3 (WIRE_KEY pass) for the key predicates below.
//   - registry/crypto-algorithms.json for the algorithm identifiers.
//   - SPEC-02 §3.3 / §5.1 and PROFILE-artifact-v1 §3 check 7 for the ledger
//     secp256k1 ECDSA (strict BIP-66 DER) helpers.
//
// Every function is a pure function over byte slices: no I/O, no global
// mutable state, and every failure is reported as `false` / a non-nil error
// (fail closed). Lengths are always checked first, so callers may pass
// arbitrary attacker-controlled input.
package slcrypto

import (
	"bytes"
	"crypto/elliptic"
	"math/big"

	"filippo.io/edwards25519"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// ---------------------------------------------------------------------------
// secp256k1 (BIP-340 x-only and SEC 1 compressed)
// ---------------------------------------------------------------------------

// liftX implements BIP-340 lift_x: interpret the 32-byte x-only key as a field
// element (failing if x >= p) and return the curve point with that x and even
// Y (failing if x^3+7 is not a square mod p).
func liftX(pk []byte) (*secp256k1.PublicKey, bool) {
	if len(pk) != 32 {
		return nil, false
	}
	var comp [33]byte
	comp[0] = secp256k1.PubKeyFormatCompressedEven
	copy(comp[1:], pk)
	// secp256k1.ParsePubKey rejects x >= p ("x >= field prime") and x not on
	// the curve, and selects the even-Y root for prefix 0x02.
	P, err := secp256k1.ParsePubKey(comp[:])
	if err != nil {
		return nil, false
	}
	return P, true
}

// ValidXOnly reports whether pk is a valid 32-byte BIP-340 x-only public key
// (SPEC-01 §4.1 `bip340` row, `xonly_64hex`): x < p and lift_x(x) succeeds.
func ValidXOnly(pk []byte) bool {
	_, ok := liftX(pk)
	return ok
}

// ValidSecp256k1Compressed reports whether pk is a valid 33-byte SEC 1
// compressed secp256k1 point (prefix 0x02/0x03, x < p, on curve). This is the
// encoding of ledger `ScriptPolicy` / `BranchKeySpec` keys (`compressed_66hex`,
// SPEC-01 §4.1 "Ledger ScriptPolicy keys" row).
func ValidSecp256k1Compressed(pk []byte) bool {
	_, ok := parseSecp256k1Compressed(pk)
	return ok
}

func parseSecp256k1Compressed(pk []byte) (*secp256k1.PublicKey, bool) {
	// Explicit length/prefix gate: secp256k1.ParsePubKey would otherwise also
	// accept 65-byte uncompressed and hybrid encodings.
	if len(pk) != 33 || (pk[0] != 0x02 && pk[0] != 0x03) {
		return nil, false
	}
	P, err := secp256k1.ParsePubKey(pk)
	if err != nil {
		return nil, false
	}
	return P, true
}

// ---------------------------------------------------------------------------
// NIST P-256 (SEC 1 compressed)
// ---------------------------------------------------------------------------

// ValidP256Compressed reports whether pk is a valid 33-byte SEC 1 compressed
// NIST P-256 point (SPEC-01 §4.1 `p256` / `fido2-es256` rows): prefix
// 0x02/0x03, x < p, and x^3 - 3x + b is a square mod p.
func ValidP256Compressed(pk []byte) bool {
	_, _, ok := decompressP256(pk)
	return ok
}

func decompressP256(pk []byte) (x, y *big.Int, ok bool) {
	if len(pk) != 33 || (pk[0] != 0x02 && pk[0] != 0x03) {
		return nil, nil, false
	}
	curve := elliptic.P256()
	if new(big.Int).SetBytes(pk[1:]).Cmp(curve.Params().P) >= 0 {
		return nil, nil, false // non-canonical x (x >= p)
	}
	// UnmarshalCompressed re-checks the prefix, x < p, square root existence
	// and IsOnCurve; it never returns the point at infinity.
	x, y = elliptic.UnmarshalCompressed(curve, pk)
	if x == nil {
		return nil, nil, false
	}
	return x, y, true
}

// ---------------------------------------------------------------------------
// Ed25519 (strict canonical, non-small-order)
// ---------------------------------------------------------------------------

// decodeEd25519Canonical decodes a 32-byte compressed Edwards point and
// requires the encoding to be canonical: y < p and a canonical sign bit (in
// particular no "negative zero" x for y = ±1). filippo.io/edwards25519
// deliberately accepts non-canonical encodings in SetBytes, so canonicality is
// enforced by requiring re-encoding to reproduce the input byte-for-byte.
func decodeEd25519Canonical(enc []byte) (*edwards25519.Point, bool) {
	if len(enc) != 32 {
		return nil, false
	}
	P, err := new(edwards25519.Point).SetBytes(enc)
	if err != nil {
		return nil, false // not on the curve
	}
	if !bytes.Equal(P.Bytes(), enc) {
		return nil, false // non-canonical encoding of a valid point
	}
	return P, true
}

var edIdentity = edwards25519.NewIdentityPoint()

// isSmallOrderPoint reports whether [8]P is the identity, i.e. whether P is
// one of the 8 points of order dividing the cofactor (identity, the order-2
// point, the 2 order-4 points and the 4 order-8 points).
func isSmallOrderPoint(P *edwards25519.Point) bool {
	return new(edwards25519.Point).MultByCofactor(P).Equal(edIdentity) == 1
}

// IsSmallOrderEd25519 reports whether enc decodes (with the permissive
// RFC 8032 decoder, i.e. including non-canonical encodings) to one of the 8
// small-order Edwards points. Malformed encodings return false.
func IsSmallOrderEd25519(enc []byte) bool {
	if len(enc) != 32 {
		return false
	}
	P, err := new(edwards25519.Point).SetBytes(enc)
	if err != nil {
		return false
	}
	return isSmallOrderPoint(P)
}

// decodeEd25519Strict = canonical encoding AND not small order. Used for both
// public keys A and signature nonces R (SPEC-01 §4.1 `ed25519` row).
func decodeEd25519Strict(enc []byte) (*edwards25519.Point, bool) {
	P, ok := decodeEd25519Canonical(enc)
	if !ok || isSmallOrderPoint(P) {
		return nil, false
	}
	return P, true
}

// ValidEd25519Strict reports whether pk is a valid SealLink Ed25519 public key
// (SPEC-01 §4.1 `ed25519` / `ssh-ed25519` / `fido2-eddsa` rows,
// `Ed25519Pubkey64`): 32 bytes, strictly canonical compressed point (y < p,
// canonical sign bit), on the curve, and NOT one of the 8 small-order points
// (including the identity). Mixed-order points (non-zero torsion component
// but not small order) are accepted, exactly as the spec text states.
func ValidEd25519Strict(pk []byte) bool {
	_, ok := decodeEd25519Strict(pk)
	return ok
}

// ---------------------------------------------------------------------------
// X25519 (RFC 7748) — key agreement keys in transport-binding statements
// ---------------------------------------------------------------------------

// x25519P = 2^255 - 19.
var x25519P = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// x25519LowOrder is the classic 12-entry list of "invalid" Curve25519 public
// keys (D. J. Bernstein, https://cr.yp.to/ecdh.html, "Which public keys are
// 'invalid'?") that SPEC-01 §4.1 refers to as "the 12 [RFC7748] low-order
// u-coordinates": 0, 1, c1, c2, p-1, p, p+1, p+c1, p+c2, 2p-1, 2p, 2p+1 where
// c1/c2 are the two order-8 u-coordinates. Only the first five are canonical
// (< p, bit 255 clear); the other seven are already excluded by the
// canonicality checks but are kept here so the predicate literally matches
// the spec text (see SPEC-GAPS-notes.md G-X25519-LIST).
var x25519LowOrder = func() []*big.Int {
	c1, _ := new(big.Int).SetString("325606250916557431795983626356110631294008115727848805560023387167927233504", 10)
	c2, _ := new(big.Int).SetString("39382357235489614581723060781553021112529911719440698176882885853963445705823", 10)
	p := x25519P
	add := func(a, b *big.Int) *big.Int { return new(big.Int).Add(a, b) }
	twoP := new(big.Int).Lsh(p, 1)
	one := big.NewInt(1)
	return []*big.Int{
		big.NewInt(0), big.NewInt(1), c1, c2,
		new(big.Int).Sub(p, one), new(big.Int).Set(p), add(p, one),
		add(p, c1), add(p, c2),
		new(big.Int).Sub(twoP, one), twoP, add(twoP, one),
	}
}()

// leUint interprets b as an unsigned little-endian integer.
func leUint(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

// ValidX25519 reports whether pk is a valid SealLink x25519 public key
// (SPEC-01 §4.1 `x25519` row, `X25519Pubkey64`, Step 9b WIRE_KEY):
//   - exactly 32 bytes;
//   - (raw[31] & 0x80) == 0 (bit 255 clear — no masking is applied);
//   - little-endian u < 2^255 - 19 (canonical field element);
//   - u is not one of the 12 low-order u-coordinates.
func ValidX25519(pk []byte) bool {
	if len(pk) != 32 || pk[31]&0x80 != 0 {
		return false
	}
	u := leUint(pk)
	if u.Cmp(x25519P) >= 0 {
		return false
	}
	for _, lo := range x25519LowOrder {
		if u.Cmp(lo) == 0 {
			return false
		}
	}
	return true
}
