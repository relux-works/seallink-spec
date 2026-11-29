package slcrypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"encoding/binary"
	"math/big"

	"filippo.io/edwards25519"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"seallink-cleanroom/internal/hashes"
)

// Algorithm identifiers (registry/crypto-algorithms.json `id`).
const (
	AlgBIP340     = "bip340"
	AlgP256       = "p256"
	AlgEd25519    = "ed25519"
	AlgSSHEd25519 = "ssh-ed25519"
	AlgFido2ES256 = "fido2-es256"
	AlgFido2EdDSA = "fido2-eddsa"
)

// ---------------------------------------------------------------------------
// BIP-340 Schnorr over secp256k1
// ---------------------------------------------------------------------------

// VerifyBIP340 verifies a 64-byte BIP-340 Schnorr signature over a 32-byte
// message (the SealLink typed signing digest, SPEC-01 §4.1 `bip340` row).
//
// Implemented directly from the BIP-340 verification algorithm on top of the
// secp256k1 group primitives (rather than via btcec/v2/schnorr, whose
// ParseSignature in v2.3.4 silently reduces s >= n instead of rejecting it):
//
//	P = lift_x(pk); r = int(sig[0:32]) fail if r >= p; s = int(sig[32:64])
//	fail if s >= n; e = int(H_tag("BIP0340/challenge", r || P || m)) mod n;
//	R = s*G - e*P; fail if R is infinity, R.y odd, or R.x != r.
func VerifyBIP340(xonlyPK, msg32, sig64 []byte) bool {
	if len(xonlyPK) != 32 || len(msg32) != 32 || len(sig64) != 64 {
		return false
	}
	P, ok := liftX(xonlyPK)
	if !ok {
		return false
	}
	var r secp256k1.FieldVal
	if overflow := r.SetByteSlice(sig64[:32]); overflow {
		return false // r >= p
	}
	var s secp256k1.ModNScalar
	if overflow := s.SetByteSlice(sig64[32:]); overflow {
		return false // s >= n
	}
	var e secp256k1.ModNScalar
	e.SetByteSlice(hashes.Tagged("BIP0340/challenge", sig64[:32], xonlyPK, msg32)) // reduced mod n
	e.Negate()

	var Pj, sG, eP, R secp256k1.JacobianPoint
	P.AsJacobian(&Pj)
	secp256k1.ScalarBaseMultNonConst(&s, &sG)
	secp256k1.ScalarMultNonConst(&e, &Pj, &eP)
	secp256k1.AddNonConst(&sG, &eP, &R)
	// Point at infinity: the Jacobian Z coordinate is zero (normalize a copy
	// first — FieldVal.IsZero is only exact on normalized values).
	var z secp256k1.FieldVal
	z.Set(&R.Z).Normalize()
	if z.IsZero() {
		return false
	}
	R.ToAffine()
	if R.Y.IsOdd() {
		return false
	}
	return r.Equals(&R.X)
}

// ---------------------------------------------------------------------------
// ECDSA over NIST P-256, raw r||s, strict low-S, pre-hashed digest
// ---------------------------------------------------------------------------

var (
	p256N     = elliptic.P256().Params().N
	p256HalfN = new(big.Int).Rsh(p256N, 1) // floor(n/2); n is odd
)

// VerifyP256LowS verifies a SealLink `p256` signature (SPEC-01 §4.1): 64-byte
// raw r||s with 1 <= r,s < n and strict low-S (s <= n/2), over
// e = big_endian_uint256(digest32) — the 32-byte digest is used directly as
// the ECDSA message representative, with NO additional hashing.
func VerifyP256LowS(pk33, digest32, sig64 []byte) bool {
	if len(digest32) != 32 || len(sig64) != 64 {
		return false
	}
	x, y, ok := decompressP256(pk33)
	if !ok {
		return false
	}
	r := new(big.Int).SetBytes(sig64[:32])
	s := new(big.Int).SetBytes(sig64[32:])
	if r.Sign() <= 0 || r.Cmp(p256N) >= 0 || s.Sign() <= 0 || s.Cmp(p256N) >= 0 {
		return false
	}
	if s.Cmp(p256HalfN) > 0 {
		return false // high-S is non-canonical on the SealLink wire
	}
	var unc [65]byte
	unc[0] = 0x04
	x.FillBytes(unc[1:33])
	y.FillBytes(unc[33:65])
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), unc[:])
	if err != nil {
		return false
	}
	// crypto/ecdsa.Verify uses the leftmost bitlen(n) = 256 bits of the hash,
	// i.e. exactly e = big_endian_uint256(digest32).
	return ecdsa.Verify(pub, digest32, r, s)
}

// ---------------------------------------------------------------------------
// Ed25519, strict cofactorless PureEdDSA
// ---------------------------------------------------------------------------

// VerifyEd25519Strict verifies a 64-byte Ed25519 signature under the SealLink
// strict cofactorless profile (SPEC-01 §4.1 `ed25519` row, RFC 8032 §5.1.7):
//   - A = pk: canonical encoding, on curve, not small order;
//   - R = sig[0:32]: canonical encoding, on curve, not small order;
//   - S = sig[32:64]: 0 <= S < L (canonical scalar);
//   - k = SHA-512(R || A || msg) mod L;
//   - accept iff [S]B == R + [k]A exactly (no cofactor multiplication).
//
// A mixed-order R (non-zero torsion component) passes the decoding gate but
// can never satisfy the cofactorless equation for a prime-order-subgroup A.
func VerifyEd25519Strict(pk32, msg, sig64 []byte) bool {
	if len(pk32) != 32 || len(sig64) != 64 {
		return false
	}
	A, ok := decodeEd25519Strict(pk32)
	if !ok {
		return false
	}
	R, ok := decodeEd25519Strict(sig64[:32])
	if !ok {
		return false
	}
	S, err := new(edwards25519.Scalar).SetCanonicalBytes(sig64[32:])
	if err != nil {
		return false // S >= L
	}
	h := sha512.New()
	h.Write(sig64[:32])
	h.Write(pk32)
	h.Write(msg)
	k, err := new(edwards25519.Scalar).SetUniformBytes(h.Sum(nil))
	if err != nil {
		return false
	}
	// R' = [k](-A) + [S]B ; accept iff R' == R.
	//
	// Negate the POINT, not the scalar: (L - k) is congruent to -k only on
	// the prime-order subgroup. A mixed-order A (non-small-order, hence a
	// valid WIRE_KEY) has [L]A != identity, so [S]B + [L-k]A would differ
	// from the spec equation [S]B == R + [k]A (SPEC-GAPS-notes.md G-ED-MIXED).
	minusA := new(edwards25519.Point).Negate(A)
	Rp := new(edwards25519.Point).VarTimeDoubleScalarBaseMult(k, minusA, S)
	return Rp.Equal(R) == 1
}

// ---------------------------------------------------------------------------
// ssh-ed25519: OpenSSH PROTOCOL.sshsig wrapper
// ---------------------------------------------------------------------------

// SSHSIG framing constants fixed by SPEC-01 §4.1 `ssh-ed25519` row and
// registry/crypto-algorithms.json.
const (
	SSHSIGMagic     = "SSHSIG"
	SSHSIGNamespace = "seallink-v1"
	SSHSIGReserved  = ""
	SSHSIGHashAlg   = "sha512"
	// SSHSIGPreimageLen = 6 + (4+11) + (4+0) + (4+6) + (4+64).
	SSHSIGPreimageLen = 103
)

// sshString appends the SSH wire `string` encoding uint32_be(len(x)) || x.
func sshString(dst, x []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(x)))
	return append(dst, x...)
}

// SSHSIGPreimage returns the exact 103-byte OpenSSH PROTOCOL.sshsig signed
// data for a 32-byte SealLink digest (SPEC-01 §4.1 `ssh-ed25519` row):
//
//	b"SSHSIG" || string("seallink-v1") || string("") || string("sha512") ||
//	string(SHA512(digest))
//
// It returns nil if digest32 is not exactly 32 bytes.
func SSHSIGPreimage(digest32 []byte) []byte {
	if len(digest32) != 32 {
		return nil
	}
	h := sha512.Sum512(digest32)
	out := make([]byte, 0, SSHSIGPreimageLen)
	out = append(out, SSHSIGMagic...)
	out = sshString(out, []byte(SSHSIGNamespace))
	out = sshString(out, []byte(SSHSIGReserved))
	out = sshString(out, []byte(SSHSIGHashAlg))
	out = sshString(out, h[:])
	return out
}

// VerifySSHEd25519 verifies a SealLink `ssh-ed25519` signature: a 64-byte raw
// strict cofactorless Ed25519 signature over SSHSIGPreimage(digest32). This is
// what stock `ssh-keygen -Y sign -n seallink-v1` produces over the raw 32-byte
// digest file.
func VerifySSHEd25519(pk32, digest32, sig64 []byte) bool {
	pre := SSHSIGPreimage(digest32)
	if pre == nil {
		return false
	}
	return VerifyEd25519Strict(pk32, pre, sig64)
}

// ---------------------------------------------------------------------------
// Dispatcher
// ---------------------------------------------------------------------------

// VerifyByAlg verifies one non-FIDO2 SignatureSet / DeviceSignatureSet entry
// over the 32-byte typed signing digest under the effective algorithm
// (SPEC-01 §4.2 rule 3):
//
//	"" or "bip340" -> VerifyBIP340 (x-only key)
//	"p256"         -> VerifyP256LowS
//	"ed25519"      -> VerifyEd25519Strict with M = digest
//	"ssh-ed25519"  -> VerifySSHEd25519 (103-byte SSHSIG framing)
//
// Accepting an explicit "bip340" here is deliberate: forbidding an explicit
// `"alg":"bip340"` on the wire is a schema/structure concern of the caller
// (SPEC-01 §4.2 rule 2, WIRE_MEMBER). `fido2-*` and any unknown algorithm
// return false — FIDO2 entries need authenticatorData/clientDataJSON and the
// authoritative rp_id/presence, see VerifyFido2.
func VerifyByAlg(alg string, pk, digest32, sig []byte) bool {
	if len(digest32) != 32 {
		return false
	}
	switch alg {
	case "", AlgBIP340:
		return VerifyBIP340(pk, digest32, sig)
	case AlgP256:
		return VerifyP256LowS(pk, digest32, sig)
	case AlgEd25519:
		return VerifyEd25519Strict(pk, digest32, sig)
	case AlgSSHEd25519:
		return VerifySSHEd25519(pk, digest32, sig)
	default:
		return false
	}
}

// ValidKeyForAlg reports whether pk is a valid public key encoding for the
// given signature algorithm (WIRE_KEY semantics, SPEC-01 §7 Step 9b.3).
func ValidKeyForAlg(alg string, pk []byte) bool {
	switch alg {
	case "", AlgBIP340:
		return ValidXOnly(pk)
	case AlgP256, AlgFido2ES256:
		return ValidP256Compressed(pk)
	case AlgEd25519, AlgSSHEd25519, AlgFido2EdDSA:
		return ValidEd25519Strict(pk)
	default:
		return false
	}
}
