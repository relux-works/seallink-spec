package slcrypto

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/curve25519"

	"seallink-cleanroom/internal/hashes"
)

// ---------------------------------------------------------------------------
// Vector loading helpers
// ---------------------------------------------------------------------------

// repoRoot walks up from the test working directory until vectors/RUNNERS.md
// exists.
func repoRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "vectors", "RUNNERS.md")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repo root (vectors/RUNNERS.md) not found")
		}
		dir = parent
	}
}

func loadJSON(t testing.TB, rel string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func wireVectors(t testing.TB) map[string]any { return loadJSON(t, "vectors/wire-jcs-and-hashes.json") }

func obj(v any) map[string]any { return v.(map[string]any) }
func arr(v any) []any          { return v.([]any) }
func str(v any) string         { return v.(string) }

func hx(t testing.TB, s any) []byte {
	t.Helper()
	b, err := hex.DecodeString(str(s))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// payloadJCS extracts the JCS payload bytes from a canonical envelope
// {"payload":<P>,"signatures":{...}}: JCS sorts "payload" < "signatures" and
// embeds the payload's own JCS bytes verbatim.
func payloadJCS(t testing.TB, canonical string) []byte {
	t.Helper()
	const pre = `{"payload":`
	i := strings.LastIndex(canonical, `,"signatures":{"policy":`)
	if !strings.HasPrefix(canonical, pre) || i < 0 {
		t.Fatalf("unexpected canonical envelope shape")
	}
	return []byte(canonical[len(pre):i])
}

// ---------------------------------------------------------------------------
// ed25519_speccheck, mixed-order R
// ---------------------------------------------------------------------------

func TestEd25519SpecCheck(t *testing.T) {
	v := wireVectors(t)
	cases := arr(v["ed25519_speccheck"])
	if len(cases) == 0 {
		t.Fatal("no ed25519_speccheck vectors")
	}
	for _, c := range cases {
		c := obj(c)
		id := str(c["id"])
		want := c["expected_valid"].(bool)
		got := VerifyEd25519Strict(hx(t, c["pubkey_hex"]), hx(t, c["msg_hex"]), hx(t, c["sig_hex"]))
		if got != want {
			t.Errorf("%s: VerifyEd25519Strict = %v, want %v", id, got, want)
		}
	}
	// The small-order identity key must also fail the WIRE_KEY predicate.
	if ValidEd25519Strict(hashes.MustHex("0100000000000000000000000000000000000000000000000000000000000000")) {
		t.Error("identity point accepted as Ed25519 key")
	}
}

func TestEd25519MixedOrderRReject(t *testing.T) {
	v := obj(obj(wireVectors(t)["artifact_and_log_primitives"])["ed25519_mixed_order_R_reject"])
	pk, msg, sig := hx(t, v["pk_hex"]), hx(t, v["msg_hex"]), hx(t, v["sig_hex"])
	if VerifyEd25519Strict(pk, msg, sig) {
		t.Fatal("mixed-order R signature accepted")
	}
	// Make sure the vector exercises what its name says: R is canonical, not
	// small order, but has a torsion component ([L]R != identity), and the
	// signature WOULD pass a cofactored check — so only the strict
	// cofactorless equation rejects it.
	R, ok := decodeEd25519Strict(sig[:32])
	if !ok {
		t.Fatal("R unexpectedly rejected at decode (expected rejection only by the equation)")
	}
	if isPrimeOrder(R) {
		t.Fatal("R is in the prime-order subgroup; vector does not exercise mixed order")
	}
	A, _ := decodeEd25519Strict(pk)
	S, _ := new(edwards25519.Scalar).SetCanonicalBytes(sig[32:])
	h := sha512Sum(sig[:32], pk, msg)
	k, _ := new(edwards25519.Scalar).SetUniformBytes(h)
	lhs := new(edwards25519.Point).ScalarBaseMult(S)
	rhs := new(edwards25519.Point).Add(R, new(edwards25519.Point).ScalarMult(k, A))
	lhs8 := new(edwards25519.Point).MultByCofactor(lhs)
	rhs8 := new(edwards25519.Point).MultByCofactor(rhs)
	if lhs8.Equal(rhs8) != 1 {
		t.Fatal("vector is expected to satisfy the cofactored equation (only the strict cofactorless check rejects it)")
	}
}

// isPrimeOrder reports whether [L]P == identity, computed as
// [L-1]P + P == identity (L itself is not a canonical scalar).
func isPrimeOrder(P *edwards25519.Point) bool {
	lMinus1 := hashes.MustHex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	s, err := new(edwards25519.Scalar).SetCanonicalBytes(lMinus1)
	if err != nil {
		panic(err)
	}
	Q := new(edwards25519.Point).ScalarMult(s, P)
	Q.Add(Q, P)
	return Q.Equal(edwards25519.NewIdentityPoint()) == 1
}

func TestEd25519Malleability(t *testing.T) {
	c := obj(arr(wireVectors(t)["ed25519_speccheck"])[0])
	pk, msg, sig := hx(t, c["pubkey_hex"]), hx(t, c["msg_hex"]), hx(t, c["sig_hex"])
	if !VerifyEd25519Strict(pk, msg, sig) {
		t.Fatal("base vector invalid")
	}
	// S' = S + L still fits in 32 bytes (L ~ 2^252) and is congruent mod L:
	// a reducing verifier would accept it; the strict profile must not.
	L, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	S := leUint(sig[32:])
	mal := append(append([]byte(nil), sig[:32]...), leBytes32(new(big.Int).Add(S, L))...)
	if VerifyEd25519Strict(pk, msg, mal) {
		t.Fatal("S + L accepted (signature malleability)")
	}
}

// TestEd25519SmallOrderRForgery builds a signature with a SMALL-ORDER R that
// satisfies the cofactorless equation [S]B == R + [k]A exactly, using a
// mixed-order public key A = [a]B + T (T of order 8; A is not small order so
// it passes WIRE_KEY per SPEC-01 §4.1). Only the "non-small-order R" rule
// rejects it.
func TestEd25519SmallOrderRForgery(t *testing.T) {
	a, _ := new(edwards25519.Scalar).SetUniformBytes(sha512Sum([]byte("forgery-key")))
	T, ok := decodeEd25519Canonical(hashes.MustHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))
	if !ok || !isSmallOrderPoint(T) {
		t.Fatal("bad torsion point")
	}
	Ap := new(edwards25519.Point).ScalarBaseMult(a)
	A := new(edwards25519.Point).Add(Ap, T)
	Ab := A.Bytes()
	if !ValidEd25519Strict(Ab) {
		t.Fatal("mixed-order key should pass the WIRE_KEY predicate (only the 8 small-order points are forbidden)")
	}
	// Enumerate the 8 small-order points as multiples of T.
	var small []*edwards25519.Point
	P := edwards25519.NewIdentityPoint()
	for i := 0; i < 8; i++ {
		small = append(small, new(edwards25519.Point).Set(P))
		P = new(edwards25519.Point).Add(P, T)
	}
	for i := 0; i < 64; i++ {
		M := []byte{byte(i), 's', 'l'}
		for _, R := range small {
			Rb := R.Bytes()
			k, _ := new(edwards25519.Scalar).SetUniformBytes(sha512Sum(Rb, Ab, M))
			kT := new(edwards25519.Point).ScalarMult(k, T)
			if new(edwards25519.Point).Add(R, kT).Equal(edwards25519.NewIdentityPoint()) != 1 {
				continue
			}
			S := new(edwards25519.Scalar).Multiply(k, a)
			sig := append(append([]byte(nil), Rb...), S.Bytes()...)
			lhs := new(edwards25519.Point).ScalarBaseMult(S)
			rhs := new(edwards25519.Point).Add(R, new(edwards25519.Point).ScalarMult(k, A))
			if lhs.Equal(rhs) != 1 {
				t.Fatal("construction error: cofactorless equation does not hold")
			}
			if VerifyEd25519Strict(Ab, M, sig) {
				t.Fatalf("small-order R %x accepted", Rb)
			}
			return
		}
	}
	t.Fatal("no forgery found (probability ~2^-64)")
}

// TestEd25519MixedOrderKeyExactEquation pins the exact cofactorless equation
// [S]B == R + [k]A for a mixed-order key A = [a]B + T (T of order 8), which
// SPEC-01 §4.1 admits as a valid key. An honest signature (R = [r]B,
// S = r + k*a) satisfies the equation iff [k]T == identity (k = 0 mod 8):
// such signatures MUST verify and all others MUST NOT. An implementation that
// computes [S]B + [(L-k) mod L]A instead (negating the scalar) gets the
// k = 0 mod 8 case wrong because [L]A = [5]T != identity.
func TestEd25519MixedOrderKeyExactEquation(t *testing.T) {
	a, _ := new(edwards25519.Scalar).SetUniformBytes(sha512Sum([]byte("mixed-order-key")))
	T, _ := decodeEd25519Canonical(hashes.MustHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
	A := new(edwards25519.Point).Add(new(edwards25519.Point).ScalarBaseMult(a), T)
	Ab := A.Bytes()
	if !ValidEd25519Strict(Ab) || isPrimeOrder(A) {
		t.Fatal("expected a valid mixed-order key")
	}
	accepted, rejected := 0, 0
	for i := 0; i < 200 && (accepted < 3 || rejected < 3); i++ {
		M := []byte{byte(i), 'm', 'o'}
		r, _ := new(edwards25519.Scalar).SetUniformBytes(sha512Sum([]byte("nonce"), M))
		Rb := new(edwards25519.Point).ScalarBaseMult(r).Bytes()
		k, _ := new(edwards25519.Scalar).SetUniformBytes(sha512Sum(Rb, Ab, M))
		S := new(edwards25519.Scalar).MultiplyAdd(k, a, r)
		sig := append(append([]byte(nil), Rb...), S.Bytes()...)
		kTzero := new(edwards25519.Point).ScalarMult(k, T).Equal(edwards25519.NewIdentityPoint()) == 1
		got := VerifyEd25519Strict(Ab, M, sig)
		if got != kTzero {
			t.Fatalf("i=%d: verify=%v but exact equation holds=%v", i, got, kTzero)
		}
		if got {
			accepted++
		} else {
			rejected++
		}
	}
	if accepted == 0 || rejected == 0 {
		t.Fatalf("did not exercise both branches (accepted=%d rejected=%d)", accepted, rejected)
	}
}

func TestEd25519KeyValidity(t *testing.T) {
	// All 8 small-order points (canonical encodings) must be rejected.
	small := []string{
		"0100000000000000000000000000000000000000000000000000000000000000", // identity
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2 (y = -1)
		"0000000000000000000000000000000000000000000000000000000000000000", // order 4
		"0000000000000000000000000000000000000000000000000000000000000080", // order 4 (y = 0, negative x)
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
	}
	for _, s := range small {
		b := hashes.MustHex(s)
		if ValidEd25519Strict(b) {
			t.Errorf("small-order point %s accepted", s)
		}
		if !IsSmallOrderEd25519(b) {
			t.Errorf("IsSmallOrderEd25519(%s) = false", s)
		}
	}
	// Non-canonical encodings: "negative zero" x for y = ±1, and every
	// y >= p encoding (y = p + c, c in 0..18) that decodes to a curve point —
	// including the non-small-order ones, so the canonicality check (not the
	// small-order check) is what rejects them.
	for _, s := range []string{
		"0100000000000000000000000000000000000000000000000000000000000080", // y = 1, sign bit set
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // y = -1, sign bit set
	} {
		if ValidEd25519Strict(hashes.MustHex(s)) {
			t.Errorf("non-canonical encoding %s accepted", s)
		}
	}
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	nonSmall := 0
	for c := int64(0); c <= 18; c++ {
		for _, sign := range []byte{0, 0x80} {
			enc := leBytes32(new(big.Int).Add(p, big.NewInt(c)))
			enc[31] |= sign
			if _, err := new(edwards25519.Point).SetBytes(enc); err != nil {
				continue // not a curve point at all
			}
			if !IsSmallOrderEd25519(enc) {
				nonSmall++
			}
			if ValidEd25519Strict(enc) {
				t.Errorf("non-canonical y >= p encoding %x accepted", enc)
			}
			canon := leBytes32(big.NewInt(c))
			canon[31] |= sign
			if q, err := new(edwards25519.Point).SetBytes(canon); err == nil && bytes.Equal(q.Bytes(), canon) && !IsSmallOrderEd25519(canon) && !ValidEd25519Strict(canon) {
				t.Errorf("canonical twin %x rejected", canon)
			}
		}
	}
	if nonSmall == 0 {
		t.Error("no non-small-order y >= p encoding exercised")
	}
	// Basepoint and the vector key are valid.
	for _, s := range []string{
		"5866666666666666666666666666666666666666666666666666666666666666",
		"b9b6bc5fdf4d1d1d2559ff9676d7649e81b1b4d38563e5086c832b2f679b5187",
	} {
		if !ValidEd25519Strict(hashes.MustHex(s)) {
			t.Errorf("valid key %s rejected", s)
		}
	}
	// Wrong lengths.
	if ValidEd25519Strict(make([]byte, 31)) || ValidEd25519Strict(make([]byte, 33)) {
		t.Error("wrong-length key accepted")
	}
}

// ---------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------

func TestX25519LowOrderRejects(t *testing.T) {
	v := obj(wireVectors(t)["artifact_and_log_primitives"])
	list := arr(v["x25519_low_order_rejects"])
	if len(list) == 0 {
		t.Fatal("no x25519 vectors")
	}
	for _, s := range list {
		if ValidX25519(hx(t, s)) {
			t.Errorf("x25519 key %s accepted", s)
		}
	}
	// Every canonical member of the 12-entry list really is low order:
	// X25519 with any scalar yields the all-zero output (x/crypto reports it
	// as an error).
	scalar := bytes.Repeat([]byte{0x42}, 32)
	for _, u := range x25519LowOrder {
		if u.Cmp(x25519P) >= 0 {
			continue
		}
		enc := leBytes32(u)
		if _, err := curve25519.X25519(scalar, enc); err == nil {
			t.Errorf("listed low-order u=%x is not low order", enc)
		}
		if ValidX25519(enc) {
			t.Errorf("listed low-order u=%x accepted", enc)
		}
	}
	// Ordinary keys pass: the RFC 7748 §6.1 Alice/Bob public keys and the
	// basepoint u = 9, plus a freshly generated key.
	for _, s := range []string{
		"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
		"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
		"0900000000000000000000000000000000000000000000000000000000000000",
	} {
		if !ValidX25519(hashes.MustHex(s)) {
			t.Errorf("valid x25519 key %s rejected", s)
		}
	}
	pub, err := curve25519.X25519(bytes.Repeat([]byte{7}, 32), curve25519.Basepoint)
	if err != nil || !ValidX25519(pub) {
		t.Errorf("generated x25519 key rejected: %v", err)
	}
	// Canonicality boundary: u = p - 2 (largest canonical non-low-order? it is
	// an ordinary value) passes, u = p fails, bit 255 set fails.
	pm2 := leBytes32(new(big.Int).Sub(x25519P, big.NewInt(2)))
	if !ValidX25519(pm2) {
		t.Error("u = p-2 rejected")
	}
	// Non-canonical u in [p+2, 2^255) with bit 255 clear (not in the
	// 12-entry list): rejected by the u < p rule alone.
	for _, u := range []*big.Int{new(big.Int).Add(x25519P, big.NewInt(2)), new(big.Int).Add(x25519P, big.NewInt(9)), new(big.Int).Add(x25519P, big.NewInt(18))} {
		if ValidX25519(leBytes32(u)) {
			t.Errorf("non-canonical u = %x accepted", leBytes32(u))
		}
	}
	nine := hashes.MustHex("0900000000000000000000000000000000000000000000000000000000000080")
	if ValidX25519(nine) {
		t.Error("u = 9 with bit 255 set accepted")
	}
	if ValidX25519(make([]byte, 31)) {
		t.Error("31-byte key accepted")
	}
}

func leBytes32(u *big.Int) []byte {
	be := u.FillBytes(make([]byte, 32))
	le := make([]byte, 32)
	for i := range be {
		le[31-i] = be[i]
	}
	return le
}

// ---------------------------------------------------------------------------
// SSHSIG
// ---------------------------------------------------------------------------

func TestSSHSIGRealKeygen(t *testing.T) {
	v := obj(obj(wireVectors(t)["artifact_and_log_primitives"])["sshsig_real_keygen"])
	digest := hx(t, v["digest_hex"])
	pre := SSHSIGPreimage(digest)
	if len(pre) != SSHSIGPreimageLen {
		t.Fatalf("preimage length %d, want 103", len(pre))
	}
	if got, want := hex.EncodeToString(pre), str(v["preimage_hex"]); got != want {
		t.Fatalf("preimage mismatch:\n got %s\nwant %s", got, want)
	}
	s, err := ParseArmoredSSHSig(str(v["armored_sig"]))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckSealLinkFraming(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.PublicKey, hx(t, v["pubkey_hex"])) {
		t.Errorf("armored pubkey %x != pubkey_hex", s.PublicKey)
	}
	if !bytes.Equal(s.Signature, hx(t, v["sig_hex"])) {
		t.Errorf("armored sig %x != sig_hex", s.Signature)
	}
	if !VerifySSHEd25519(s.PublicKey, digest, s.Signature) {
		t.Fatal("stock ssh-keygen signature does not verify")
	}
	if !VerifyByAlg(AlgSSHEd25519, s.PublicKey, digest, s.Signature) {
		t.Fatal("VerifyByAlg(ssh-ed25519) failed")
	}
	// A raw ed25519 verification over the digest itself must NOT pass (the
	// 103-byte framing is mandatory).
	if VerifyEd25519Strict(s.PublicKey, digest, s.Signature) {
		t.Fatal("ssh-ed25519 signature verified without SSHSIG framing")
	}
	// Tampered digest fails.
	d2 := append([]byte(nil), digest...)
	d2[0] ^= 1
	if VerifySSHEd25519(s.PublicKey, d2, s.Signature) {
		t.Fatal("tampered digest accepted")
	}
	// Armor robustness: CRLF accepted, garbage rejected.
	crlf := strings.ReplaceAll(str(v["armored_sig"]), "\n", "\r\n")
	if _, err := ParseArmoredSSHSig(crlf); err != nil {
		t.Errorf("CRLF armor rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		strings.Replace(str(v["armored_sig"]), "BEGIN SSH SIGNATURE", "BEGIN SSH SIG", 1),
		strings.Replace(str(v["armored_sig"]), "U1NIU0lH", "U1NIU0lI", 1), // magic SSHSIH
		strings.Replace(str(v["armored_sig"]), "==\n-----END", "\n-----END", 1),
	} {
		if _, err := ParseArmoredSSHSig(bad); err == nil {
			t.Errorf("malformed armor accepted: %q", bad)
		}
	}
	// Blob-level trailing bytes / inner blob trailing bytes are rejected.
	armor := func(blob []byte) string {
		enc := base64.StdEncoding.EncodeToString(blob)
		var sb strings.Builder
		sb.WriteString("-----BEGIN SSH SIGNATURE-----\n")
		for len(enc) > 70 {
			sb.WriteString(enc[:70] + "\n")
			enc = enc[70:]
		}
		sb.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
		return sb.String()
	}
	armLines := strings.Split(strings.TrimSpace(str(v["armored_sig"])), "\n")
	body := strings.Join(armLines[1:len(armLines)-1], "")
	blob, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	if s2, err := ParseArmoredSSHSig(armor(blob)); err != nil || !bytes.Equal(s2.Signature, s.Signature) {
		t.Fatalf("re-armored blob rejected: %v", err)
	}
	if _, err := ParseArmoredSSHSig(armor(append(append([]byte(nil), blob...), 0x00))); err == nil {
		t.Error("blob with trailing byte accepted")
	}
	wrongVer := append([]byte(nil), blob...)
	wrongVer[9] = 2
	if _, err := ParseArmoredSSHSig(armor(wrongVer)); err == nil {
		t.Error("SSHSIG version 2 accepted")
	}
	if SSHSIGPreimage(make([]byte, 31)) != nil {
		t.Error("SSHSIGPreimage accepted 31-byte digest")
	}
}

// ---------------------------------------------------------------------------
// device_signature_algorithms
// ---------------------------------------------------------------------------

func TestDeviceSignatureAlgorithms(t *testing.T) {
	dv := obj(wireVectors(t)["device_signature_algorithms"])
	seen := map[string]bool{}
	for name, raw := range dv {
		if name == "rule" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			c := obj(raw)
			canonical := str(c["canonical_jcs"])
			payload := payloadJCS(t, canonical)
			digest := hx(t, c["signing_digest"])
			ptype := str(obj(obj(c["object"])["payload"])["type"])
			// Three hashes (SL-WIRE-011) as a sanity check of the digest we
			// verify against.
			if got := hashes.Tagged(ptype, payload); !bytes.Equal(got, digest) {
				t.Fatalf("signing_digest mismatch: %x", got)
			}
			if got := sha256.Sum256(payload); hex.EncodeToString(got[:]) != str(c["object_id"]) {
				t.Fatalf("object_id mismatch")
			}
			if got := sha256.Sum256([]byte(canonical)); hex.EncodeToString(got[:]) != str(c["content_addr"]) {
				t.Fatalf("content_addr mismatch")
			}
			sigs := obj(obj(c["object"])["signatures"])
			policy := obj(sigs["policy"])
			alg, _ := policy["alg"].(string)
			seen[alg] = true
			for _, e := range arr(sigs["sigs"]) {
				e := obj(e)
				pk, sig := hx(t, e["pk"]), hx(t, e["sig"])
				if !ValidKeyForAlg(alg, pk) {
					t.Fatalf("key invalid for %s", alg)
				}
				switch alg {
				case AlgFido2ES256, AlgFido2EdDSA:
					p := Fido2Params{RpID: str(policy["rp_id"]), Presence: "up"}
					ad, cd := hx(t, e["authenticator_data_hex"]), hx(t, e["client_data_hex"])
					if err := VerifyFido2(alg, pk, digest, sig, ad, cd, p); err != nil {
						t.Fatalf("VerifyFido2: %v", err)
					}
					// Presence "uv" is satisfied only if the UV flag is set.
					p.Presence = "uv"
					err := VerifyFido2(alg, pk, digest, sig, ad, cd, p)
					if hasUV := ad[32]&flagUV != 0; hasUV != (err == nil) {
						t.Fatalf("uv presence: flags=0x%02x err=%v", ad[32], err)
					}
					if VerifyByAlg(alg, pk, digest, sig) {
						t.Fatal("VerifyByAlg must refuse fido2-* (needs authenticator data)")
					}
				default:
					if !VerifyByAlg(alg, pk, digest, sig) {
						t.Fatalf("VerifyByAlg(%q) failed", alg)
					}
					bad := append([]byte(nil), digest...)
					bad[31] ^= 0x80
					if VerifyByAlg(alg, pk, bad, sig) {
						t.Fatalf("VerifyByAlg(%q) accepted wrong digest", alg)
					}
				}
			}
		})
	}
	for _, alg := range []string{AlgP256, AlgEd25519, AlgSSHEd25519, AlgFido2ES256, AlgFido2EdDSA} {
		if !seen[alg] {
			t.Errorf("no device vector for %s", alg)
		}
	}
}

// ---------------------------------------------------------------------------
// three_hashes_and_signatureset
// ---------------------------------------------------------------------------

func TestThreeHashesAndSignatureSet(t *testing.T) {
	v := wireVectors(t)
	th := obj(v["three_hashes_and_signatureset"])
	payloads := map[string]any{} // name -> payload (for negative-case digest reuse)
	digests := map[string][]byte{}
	for _, name := range []string{"envelope_2of3_subset_ab", "envelope_2of3_subset_ac"} {
		c := obj(th[name])
		digest := hx(t, c["signing_digest"])
		payload := payloadJCS(t, str(c["canonical_jcs"]))
		if got := hashes.Tagged("seallink-grant/1", payload); !bytes.Equal(got, digest) {
			t.Fatalf("%s: digest mismatch", name)
		}
		sigs := obj(obj(c["object"])["signatures"])
		policy := obj(sigs["policy"])
		if _, has := policy["alg"]; has {
			t.Fatalf("%s: BIP-340 policy must omit alg", name)
		}
		for _, pk := range arr(policy["pks"]) {
			if !ValidXOnly(hx(t, pk)) {
				t.Fatalf("%s: invalid x-only key %s", name, pk)
			}
		}
		n := 0
		for _, e := range arr(sigs["sigs"]) {
			e := obj(e)
			if !VerifyBIP340(hx(t, e["pk"]), digest, hx(t, e["sig"])) {
				t.Fatalf("%s: BIP-340 sig for %s does not verify", name, e["pk"])
			}
			if !VerifyByAlg("", hx(t, e["pk"]), digest, hx(t, e["sig"])) {
				t.Fatalf("%s: VerifyByAlg(\"\") failed", name)
			}
			n++
		}
		if n != 2 {
			t.Fatalf("%s: expected 2 sigs, got %d", name, n)
		}
		payloads[name] = obj(c["object"])["payload"]
		digests[name] = digest
	}
	dv := obj(v["device_signature_algorithms"])
	for _, name := range []string{"owner_command_p256_low_s", "owner_command_ed25519"} {
		c := obj(dv[name])
		payloads[name] = obj(c["object"])["payload"]
		digests[name] = hx(t, c["signing_digest"])
	}
	// digestFor returns the signing digest of a negative case by matching its
	// payload against a positive vector with identical payload.
	digestFor := func(p any) []byte {
		for name, q := range payloads {
			if reflect.DeepEqual(p, q) {
				return digests[name]
			}
		}
		t.Fatal("negative case payload matches no positive vector")
		return nil
	}

	neg := map[string]map[string]any{}
	for _, c := range arr(th["negative_signaturesets"]) {
		c := obj(c)
		neg[str(c["id"])] = c
	}

	// sigset-tampered-sig: the tampered BIP-340 sig fails, the untouched one
	// still verifies.
	{
		o := obj(neg["sigset-tampered-sig"]["object"])
		d := digestFor(o["payload"])
		es := arr(obj(o["signatures"])["sigs"])
		e0, e1 := obj(es[0]), obj(es[1])
		if VerifyBIP340(hx(t, e0["pk"]), d, hx(t, e0["sig"])) {
			t.Error("sigset-tampered-sig: tampered signature verified")
		}
		if !VerifyBIP340(hx(t, e1["pk"]), d, hx(t, e1["sig"])) {
			t.Error("sigset-tampered-sig: untouched signature failed")
		}
	}
	// sigset-p256-high-s: fails VerifyP256LowS, and is exactly the n - s
	// twin of the valid low-S vector (so the low-S rule is what rejects it).
	{
		o := obj(neg["sigset-p256-high-s"]["object"])
		d := digestFor(o["payload"])
		e := obj(arr(obj(o["signatures"])["sigs"])[0])
		pk, sig := hx(t, e["pk"]), hx(t, e["sig"])
		if VerifyP256LowS(pk, d, sig) {
			t.Error("sigset-p256-high-s: high-S signature accepted")
		}
		s := new(big.Int).SetBytes(sig[32:])
		if s.Cmp(p256HalfN) <= 0 {
			t.Fatal("vector s is not high")
		}
		low := append([]byte(nil), sig[:32]...)
		low = append(low, new(big.Int).Sub(p256N, s).FillBytes(make([]byte, 32))...)
		if !VerifyP256LowS(pk, d, low) {
			t.Error("sigset-p256-high-s: normalized low-S twin does not verify")
		}
	}
	// sigset-ed25519-small-order-pk: WIRE_KEY.
	{
		o := obj(neg["sigset-ed25519-small-order-pk"]["object"])
		e := obj(arr(obj(o["signatures"])["sigs"])[0])
		pk := hx(t, e["pk"])
		if ValidEd25519Strict(pk) || ValidKeyForAlg(AlgEd25519, pk) {
			t.Error("sigset-ed25519-small-order-pk: small-order key accepted")
		}
		if VerifyByAlg(AlgEd25519, pk, digestFor(o["payload"]), hx(t, e["sig"])) {
			t.Error("sigset-ed25519-small-order-pk: signature accepted")
		}
	}
	// Structural negatives (5-of-2, duplicate pk, unsorted, explicit alg,
	// forbidden alg on grant) are the SignatureSet verifier's job; the
	// per-signature crypto of their (valid) entries still verifies.
	for _, id := range []string{"sigset-5-of-2", "sigset-duplicate-pk", "sigset-unsorted-sigs", "sigset-explicit-bip340-alg"} {
		o := obj(neg[id]["object"])
		d := digestFor(o["payload"])
		for _, e := range arr(obj(o["signatures"])["sigs"]) {
			e := obj(e)
			if !VerifyBIP340(hx(t, e["pk"]), d, hx(t, e["sig"])) {
				t.Errorf("%s: entry %s crypto unexpectedly fails", id, e["pk"])
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Primitive edge cases
// ---------------------------------------------------------------------------

func TestBIP340EdgeCases(t *testing.T) {
	// BIP-340 official test vector 0 (sk = 3).
	pk := hashes.MustHex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
	msg := make([]byte, 32)
	sig := hashes.MustHex("e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0")
	if !VerifyBIP340(pk, msg, sig) {
		t.Fatal("BIP-340 vector 0 failed")
	}
	// BIP-340 official test vectors 1-4 (valid) and 6-13 (invalid
	// signatures for the vector-1 key/message).
	pk1 := "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659"
	m1 := "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89"
	type bv struct{ pk, msg, sig, note string }
	valid := []bv{
		{pk1, m1, "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a", "v1"},
		{"dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8", "7e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c", "5831aaeed7b44bb74e5eab94ba9d4294c49bcf2a60728d8b4c200f50dd313c1bab745879a5ad954a72c45a91c3a51d3c7adea98d82f8481e0e1e03674a6f3fb7", "v2"},
		{"25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517", strings.Repeat("ff", 32), "7eb0509757e246f19449885651611cb965ecc1a187dd51b64fda1edc9637d5ec97582b9cb13db3933705b32ba982af5af25fd78881ebb32771fc5922efc66ea3", "v3"},
		{"d69c3509bb99e412e68b0fe8544e72837dfa30746d8be2aa65975f29d22dc7b9", "4df3c3f68fcc83b27e9d42c90431a72499f17875c81a599b566c9889b9696703", "00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c6376afb1548af603b3eb45c9f8207dee1060cb71c04e80f593060b07d28308d7f4", "v4"},
	}
	for _, c := range valid {
		if !VerifyBIP340(hashes.MustHex(c.pk), hashes.MustHex(c.msg), hashes.MustHex(c.sig)) {
			t.Errorf("BIP-340 %s rejected", c.note)
		}
	}
	invalid := []bv{
		{pk1, m1, "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a14602975563cc27944640ac607cd107ae10923d9ef7a73c643e166be5ebeafa34b1ac553e2", "v6 odd R.y"},
		{pk1, m1, "1fa62e331edbc21c394792d2ab1100a7b432b013df3f6ff4f99fcb33e0e1515f28890b3edb6e7189b630448b515ce4f8622a954cfe545735aaea5134fccdb2bd", "v7 negated message"},
		{pk1, m1, "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769961764b3aa9b2ffcb6ef947b6887a226e8d7c93e00c5ed0c1834ff0d0c2e6da6", "v8 negated s"},
		{pk1, m1, "0000000000000000000000000000000000000000000000000000000000000000123dda8328af9c23a94c1feecfd123ba4fb73476f0d594dcb65c6425bd186051", "v9 R at infinity, x=0"},
		{pk1, m1, "00000000000000000000000000000000000000000000000000000000000000017615fbaf5ae28864013c099742deadb4dba87f11ac6754f93780d5a1837cf197", "v10 R at infinity, x=1"},
		{pk1, m1, "4a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b", "v11 r not on curve"},
		{pk1, m1, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b", "v12 r = p"},
		{pk1, m1, "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", "v13 s = n"},
	}
	for _, c := range invalid {
		if VerifyBIP340(hashes.MustHex(c.pk), hashes.MustHex(c.msg), hashes.MustHex(c.sig)) {
			t.Errorf("BIP-340 %s accepted", c.note)
		}
	}
	// BIP-340 vector 5: public key not on the curve.
	if ValidXOnly(hashes.MustHex("eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34")) {
		t.Error("off-curve x-only key accepted")
	}
	// x >= p.
	if ValidXOnly(hashes.MustHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30")) {
		t.Error("x >= p accepted")
	}
	// s >= n must be rejected, not reduced mod n.
	for _, s := range []*big.Int{secpN, new(big.Int).Add(secpN, big.NewInt(1)), new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))} {
		bad := append(append([]byte(nil), sig[:32]...), s.FillBytes(make([]byte, 32))...)
		if VerifyBIP340(pk, msg, bad) {
			t.Errorf("s = %x accepted", s)
		}
	}
	// r >= p.
	bad := append(bytes.Repeat([]byte{0xff}, 32), sig[32:]...)
	if VerifyBIP340(pk, msg, bad) {
		t.Error("r >= p accepted")
	}
	if VerifyBIP340(pk, msg[:31], sig) || VerifyBIP340(pk, msg, sig[:63]) {
		t.Error("wrong lengths accepted")
	}
}

func TestSecp256k1AndP256KeyValidity(t *testing.T) {
	g := "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	if !ValidSecp256k1Compressed(hashes.MustHex(g)) {
		t.Error("secp256k1 generator rejected")
	}
	for _, bad := range []string{
		"0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", // wrong prefix
		"02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30", // x >= p
		"02eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34", // not on curve
		"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",   // 32 bytes
	} {
		if ValidSecp256k1Compressed(hashes.MustHex(bad)) {
			t.Errorf("invalid secp256k1 key %s accepted", bad)
		}
	}
	p256G := "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
	for _, good := range []string{p256G, "02f3e69444b0a0f56bee14e5b325957cc05ebbceb0238103e81ba534d3a37bbbba"} {
		if !ValidP256Compressed(hashes.MustHex(good)) {
			t.Errorf("valid P-256 key %s rejected", good)
		}
	}
	for _, bad := range []string{
		"04" + p256G[2:], // wrong prefix
		"02ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", // x = p
		p256G[:64], // short
	} {
		if ValidP256Compressed(hashes.MustHex(bad)) {
			t.Errorf("invalid P-256 key %s accepted", bad)
		}
	}
	// Smallest x that is not on P-256 (x^3 - 3x + b non-square).
	params := elliptic.P256().Params()
	for x := int64(1); x < 64; x++ {
		X := big.NewInt(x)
		y2 := new(big.Int).Exp(X, big.NewInt(3), params.P)
		y2.Sub(y2, new(big.Int).Mul(X, big.NewInt(3)))
		y2.Add(y2, params.B).Mod(y2, params.P)
		onCurve := new(big.Int).ModSqrt(y2, params.P) != nil
		enc := append([]byte{0x02}, X.FillBytes(make([]byte, 32))...)
		if ValidP256Compressed(enc) != onCurve {
			t.Fatalf("x=%d: ValidP256Compressed=%v, curve equation says %v", x, !onCurve, onCurve)
		}
	}
}

func TestStrictDERAndLedgerECDSA(t *testing.T) {
	// Construct a real signature with decred-compatible math: use a fixed
	// private key and RFC 6979-free manual ECDSA via the test helper.
	priv, pub33 := testSecpKey(t)
	hash := hashes.SHA256([]byte("seallink ledger ecdsa"))
	r, s := testSecpSign(t, priv, hash)
	low := encodeDER(r, s)
	if !VerifyECDSASecp256k1(pub33, hash, low, false) || !VerifyECDSASecp256k1(pub33, hash, low, true) {
		t.Fatal("low-S DER signature rejected")
	}
	high := encodeDER(r, new(big.Int).Sub(secpN, s))
	if VerifyECDSASecp256k1(pub33, hash, high, false) {
		t.Error("high-S accepted with allowHighS=false")
	}
	if !VerifyECDSASecp256k1(pub33, hash, high, true) {
		t.Error("high-S rejected with allowHighS=true (Tier-2 consensus)")
	}
	// Witness item with sighash byte.
	if _, _, ht, ok := ParseStrictDERWithHashType(append(append([]byte(nil), low...), 0x01)); !ok || ht != 0x01 {
		t.Error("DER||0x01 not parsed")
	}
	// The plain parser must reject a trailing sighash byte.
	if _, _, ok := ParseStrictDER(append(append([]byte(nil), low...), 0x01)); ok {
		t.Error("ParseStrictDER accepted trailing sighash byte")
	}
	// BIP-66 negative encodings.
	mut := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), low...)) }
	bad := map[string][]byte{
		"wrong-seq-tag":   mut(func(b []byte) []byte { b[0] = 0x31; return b }),
		"wrong-total-len": mut(func(b []byte) []byte { b[1]++; return b }),
		"wrong-r-tag":     mut(func(b []byte) []byte { b[2] = 0x03; return b }),
		"negative-r":      encodeDERRaw([]byte{0x80, 0x01}, s.Bytes()),
		"padded-r":        encodeDERRaw(append([]byte{0x00}, trimHighBit(r.Bytes())...), s.Bytes()),
		"zero-len-r":      encodeDERRaw([]byte{}, s.Bytes()),
		"padded-s":        encodeDERRaw(derInt(r), append([]byte{0x00}, trimHighBit(s.Bytes())...)),
		"trailing-byte":   append(append([]byte(nil), low...), 0x00),
		"too-short":       {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01},
	}
	for name, b := range bad {
		if _, _, ok := ParseStrictDER(b); ok {
			t.Errorf("%s: accepted %x", name, b)
		}
		if VerifyECDSASecp256k1(pub33, hash, b, true) {
			t.Errorf("%s: verified", name)
		}
	}
	// r = 0 is DER-valid (BIP-66 is encoding-only) but must not verify.
	zero := encodeDERRaw([]byte{0x00}, derInt(s))
	if _, _, ok := ParseStrictDER(zero); !ok {
		t.Error("r=0 DER rejected by encoding check")
	}
	if VerifyECDSASecp256k1(pub33, hash, zero, true) {
		t.Error("r=0 verified")
	}
}

// trimHighBit returns b with a leading byte < 0x80 guaranteed (so prefixing
// 0x00 is an *unnecessary* pad).
func trimHighBit(b []byte) []byte {
	if b[0]&0x80 != 0 {
		return []byte{0x01, 0x02}
	}
	return b
}
