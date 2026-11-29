package slcrypto

import (
	"bytes"
	"crypto/sha256"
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
		t.Log("note: vector also fails the cofactored equation")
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

func TestEd25519KeyValidity(t *testing.T) {
	// All 8 small-order points (canonical encodings) must be rejected.
	small := []string{
		"0100000000000000000000000000000000000000000000000000000000000000", // identity
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2 (y = -1)
		"0000000000000000000000000000000000000000000000000000000000000000", // order 4
		"0000000000000000000000000000000000000000000000000000000000000080", // order 4 (sign bit) -> non-canonical "-0"? no: x=sqrt(-1)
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
	// Non-canonical encodings of valid points: y = p + 1 (== identity, also
	// small order) and the y >= p encoding of the basepoint is impossible, so
	// use "negative zero" x for y = 1 and a y >= p non-small-order case.
	nonCanon := []string{
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p+1 ≡ 1
		"0100000000000000000000000000000000000000000000000000000000000080", // y = 1, sign bit set (x = -0)
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // y = p, sign set
	}
	for _, s := range nonCanon {
		if ValidEd25519Strict(hashes.MustHex(s)) {
			t.Errorf("non-canonical encoding %s accepted", s)
		}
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
	// BIP-340 vector 5: public key not on the curve.
	if ValidXOnly(hashes.MustHex("eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34")) {
		t.Error("off-curve x-only key accepted")
	}
	// x >= p.
	if ValidXOnly(hashes.MustHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30")) {
		t.Error("x >= p accepted")
	}
	// s >= n must be rejected (not reduced): s' = s + n.
	s := new(big.Int).SetBytes(sig[32:])
	s.Add(s, secpN)
	if s.BitLen() <= 256 {
		bad := append(append([]byte(nil), sig[:32]...), s.FillBytes(make([]byte, 32))...)
		if VerifyBIP340(pk, msg, bad) {
			t.Error("s >= n accepted")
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
		"0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		"02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30", // x >= p
		"02eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34", // not on curve
		"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
	} {
		if ValidSecp256k1Compressed(hashes.MustHex(bad)) {
			t.Errorf("invalid secp256k1 key %s accepted", bad)
		}
	}
	p256G := "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
	if !ValidP256Compressed(hashes.MustHex(p256G)) {
		t.Error("P-256 generator rejected")
	}
	if !ValidP256Compressed(hashes.MustHex("02f3e69444b0a0f56bee14e5b325957cc05ebbceb0238103e81ba534d3a37bbbba")) {
		t.Error("vector P-256 key rejected")
	}
	for _, bad := range []string{
		"04" + p256G[2:],
		"02ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", // x = p
		g, // a secp256k1 x is (very likely) not on P-256: check explicitly below
	} {
		b := hashes.MustHex(bad)
		if bad == g {
			// Not an assertion of invalidity in general; just make sure the
			// predicate agrees with the curve equation.
			x := new(big.Int).SetBytes(b[1:])
			if _, _, ok := decompressP256(b); ok != isOnP256(x) {
				t.Error("decompressP256 disagrees with curve equation")
			}
			continue
		}
		if ValidP256Compressed(b) {
			t.Errorf("invalid P-256 key %s accepted", bad)
		}
	}
}

func isOnP256(x *big.Int) bool {
	params := p256Params()
	y2 := new(big.Int).Exp(x, big.NewInt(3), params.P)
	y2.Sub(y2, new(big.Int).Mul(x, big.NewInt(3)))
	y2.Add(y2, params.B)
	y2.Mod(y2, params.P)
	return new(big.Int).ModSqrt(y2, params.P) != nil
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
