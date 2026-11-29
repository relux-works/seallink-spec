package slcrypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"seallink-cleanroom/internal/hashes"
)

// ---------------------------------------------------------------------------
// Shared test helpers
// ---------------------------------------------------------------------------

func sha512Sum(parts ...[]byte) []byte {
	h := sha512.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func testSecpKey(t testing.TB) (*secp256k1.PrivateKey, []byte) {
	t.Helper()
	priv := secp256k1.PrivKeyFromBytes(hashes.SHA256([]byte("slcrypto test key")))
	return priv, priv.PubKey().SerializeCompressed()
}

// testSecpSign signs with decred's RFC 6979 ECDSA (low-S) and returns r, s.
func testSecpSign(t testing.TB, priv *secp256k1.PrivateKey, hash []byte) (*big.Int, *big.Int) {
	t.Helper()
	der := secpecdsa.Sign(priv, hash).Serialize()
	r, s, ok := ParseStrictDER(der)
	if !ok {
		t.Fatalf("decred DER output %x rejected by ParseStrictDER", der)
	}
	if !bytes.Equal(encodeDER(r, s), der) {
		t.Fatal("DER re-encoding mismatch")
	}
	return r, s
}

// derInt returns the minimal DER INTEGER content octets for a positive v.
func derInt(v *big.Int) []byte {
	b := v.Bytes()
	if len(b) == 0 {
		return []byte{0x00}
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0x00}, b...)
	}
	return b
}

func encodeDERRaw(r, s []byte) []byte {
	out := []byte{0x30, byte(4 + len(r) + len(s)), 0x02, byte(len(r))}
	out = append(out, r...)
	out = append(out, 0x02, byte(len(s)))
	return append(out, s...)
}

func encodeDER(r, s *big.Int) []byte { return encodeDERRaw(derInt(r), derInt(s)) }

// ---------------------------------------------------------------------------
// FIDO2 assertion builder
// ---------------------------------------------------------------------------

type fidoSigner struct {
	alg    string
	pk     []byte
	p256   *ecdsa.PrivateKey
	edPriv ed25519.PrivateKey
}

func newES256Signer(t testing.TB) *fidoSigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unc, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pk := make([]byte, 33)
	pk[0] = 0x02 | (unc[64] & 1)
	copy(pk[1:], unc[1:33])
	return &fidoSigner{alg: AlgFido2ES256, pk: pk, p256: k}
}

func newEdDSASigner(t testing.TB) *fidoSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fidoSigner{alg: AlgFido2EdDSA, pk: pub, edPriv: priv}
}

// sign produces a canonical SealLink 64-byte signature over
// authData || SHA256(clientData) (rule 4 low-S normalization for ES256).
func (f *fidoSigner) sign(t testing.TB, ad, cd []byte) []byte {
	t.Helper()
	h := sha256.Sum256(cd)
	msg := append(append([]byte(nil), ad...), h[:]...)
	if f.alg == AlgFido2EdDSA {
		return ed25519.Sign(f.edPriv, msg)
	}
	e := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, f.p256, e[:])
	if err != nil {
		t.Fatal(err)
	}
	if s.Cmp(p256HalfN) > 0 {
		s.Sub(p256N, s)
	}
	out := r.FillBytes(make([]byte, 32))
	return append(out, s.FillBytes(make([]byte, 32))...)
}

func authData(rpID string, flags byte, ext []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	ad := append(h[:], flags, 0, 0, 0, 7)
	return append(ad, ext...)
}

func clientData(digest []byte, origin string) []byte {
	return []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(digest) +
		`","origin":"` + origin + `","crossOrigin":false}`)
}

// esc returns the JSON escape sequence (backslash, "u", h) built at run time,
// so the test source stays pure ASCII with no ambiguous escapes.
func esc(h string) string { return string(rune(92)) + "u" + h }

func fidoRule(err error) string {
	var fe *Fido2Error
	if errors.As(err, &fe) {
		return fe.Rule
	}
	if err == nil {
		return ""
	}
	return "?" + err.Error()
}

// ---------------------------------------------------------------------------
// Hand-made FIDO2 tests (SPEC-01 §4.1 rules 1–3)
// ---------------------------------------------------------------------------

func TestFido2HandMade(t *testing.T) {
	const rp = "example.org"
	digest := hashes.SHA256([]byte("seallink fido2 digest"))
	for _, signer := range []*fidoSigner{newES256Signer(t), newEdDSASigner(t)} {
		t.Run(signer.alg, func(t *testing.T) {
			p := Fido2Params{RpID: rp, Presence: "up"}
			type tc struct {
				name     string
				ad, cd   []byte
				p        Fido2Params
				wantRule string // "" = accept
				resign   bool   // sign the mutated data (so only the rule can fail)
				sig      []byte // explicit signature override
			}
			okAD := authData(rp, flagUP, nil)
			okCD := clientData(digest, "https://sso.example.org")
			uv := Fido2Params{RpID: rp, Presence: "uv"}
			cdWith := func(body string) []byte { return []byte(body) }
			ch := base64.RawURLEncoding.EncodeToString(digest)
			cases := []tc{
				{name: "valid-up", ad: okAD, cd: okCD, p: p},
				{name: "valid-uv", ad: authData(rp, flagUP|flagUV, nil), cd: okCD, p: uv},
				{name: "valid-be-bs-rfu-flags-ignored", ad: authData(rp, flagUP|flagBE|flagBS|0x02|0x20, nil), cd: okCD, p: p},
				{name: "valid-rp-origin-exact", ad: okAD, cd: clientData(digest, "https://example.org"), p: p},
				{name: "valid-subdomain-port", ad: okAD, cd: clientData(digest, "https://a.b.example.org:8443"), p: p},
				{name: "valid-port-65535", ad: okAD, cd: clientData(digest, "https://example.org:65535"), p: p},
				{name: "valid-whitespace-and-extra-members", ad: okAD, p: p,
					cd: cdWith(" {\n\t\"type\" : \"webauthn.get\", \"challenge\":\"" + ch + "\", \"origin\":\"https://example.org\", \"other_keys_can_be_added_here\":\"x\", \"tokenBinding\":{\"status\":\"present\",\"id\":null}, \"n\":[1.5e3,-0,true]}\r\n")},
				{name: "valid-escaped-type", ad: okAD, p: p,
					cd: cdWith(`{"type":"webauthn` + esc("002e") + `get","challenge":"` + ch + `","origin":"https:` + string(rune(92)) + `/` + string(rune(92)) + `/example.org"}`)},
				{name: "valid-ed1-cbor-map", ad: authData(rp, flagUP|flagED, []byte{0xa1, 0x01, 0xf5}), cd: okCD, p: p},
				{name: "valid-ed1-nested-cbor", ad: authData(rp, flagUP|flagED, hashes.MustHex("a26b6372656450726f7465637402696c61726765426c6f62a1615840")), cd: okCD, p: p},

				// Rule 1.
				{name: "rp-id-bare-tld", ad: authData("com", flagUP, nil), cd: okCD, p: Fido2Params{RpID: "com", Presence: "up"}, wantRule: "1.rp_id"},
				{name: "rp-id-uppercase", ad: authData("Example.org", flagUP, nil), cd: okCD, p: Fido2Params{RpID: "Example.org", Presence: "up"}, wantRule: "1.rp_id"},
				{name: "rp-id-port", ad: okAD, cd: okCD, p: Fido2Params{RpID: "example.org:443", Presence: "up"}, wantRule: "1.rp_id"},
				// Rule 2.
				{name: "authdata-short", ad: okAD[:36], cd: okCD, p: p, wantRule: "2.length"},
				{name: "rpidhash-mismatch", ad: authData("evil.org", flagUP, nil), cd: okCD, p: p, wantRule: "2.rpIdHash"},
				{name: "up-zero", ad: authData(rp, 0x00, nil), cd: okCD, p: p, wantRule: "2.UP"},
				{name: "up-zero-uv-set", ad: authData(rp, flagUV, nil), cd: okCD, p: uv, wantRule: "2.UP"},
				{name: "uv-required-missing", ad: okAD, cd: okCD, p: uv, wantRule: "2.UV"},
				{name: "at-set", ad: authData(rp, flagUP|flagAT, nil), cd: okCD, p: p, wantRule: "2.AT"},
				{name: "ed0-trailing", ad: authData(rp, flagUP, []byte{0x00}), cd: okCD, p: p, wantRule: "2.ED"},
				{name: "ed1-empty", ad: authData(rp, flagUP|flagED, nil), cd: okCD, p: p, wantRule: "2.ED"},
				{name: "ed1-nonmap", ad: authData(rp, flagUP|flagED, []byte{0x81, 0x01}), cd: okCD, p: p, wantRule: "2.ED"},
				{name: "ed1-trailing", ad: authData(rp, flagUP|flagED, []byte{0xa1, 0x01, 0xf5, 0xff}), cd: okCD, p: p, wantRule: "2.ED"},
				{name: "ed1-truncated", ad: authData(rp, flagUP|flagED, []byte{0xa2, 0x01, 0xf5}), cd: okCD, p: p, wantRule: "2.ED"},
				{name: "ed1-reserved-ai", ad: authData(rp, flagUP|flagED, []byte{0xa1, 0x01, 0x1c}), cd: okCD, p: p, wantRule: "2.ED"},
				{name: "ed1-two-maps", ad: authData(rp, flagUP|flagED, []byte{0xa0, 0xa0}), cd: okCD, p: p, wantRule: "2.ED"},
				// Rule 3.
				{name: "cd-bom", ad: okAD, cd: append([]byte{0xef, 0xbb, 0xbf}, okCD...), p: p, wantRule: "3.ijson"},
				{name: "cd-invalid-utf8", ad: okAD, cd: append(append([]byte(nil), okCD[:len(okCD)-1]...), []byte(`,"x":"`+"\xc0\xaf"+`"}`)...), p: p, wantRule: "3.ijson"},
				{name: "cd-dup-key", ad: okAD, p: p, wantRule: "3.ijson",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","origin":"https://example.org"}`)},
				{name: "cd-dup-key-nested", ad: okAD, p: p, wantRule: "3.ijson",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","x":{"a":1,"a":2}}`)},
				{name: "cd-dup-key-after-escape", ad: okAD, p: p, wantRule: "3.ijson",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","` + esc("0061") + `":1,"a":2}`)},
				{name: "cd-nan", ad: okAD, p: p, wantRule: "3.ijson",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","x":NaN}`)},
				{name: "cd-neg-infinity", ad: okAD, p: p, wantRule: "3.ijson",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","x":-Infinity}`)},
				{name: "cd-array-root", ad: okAD, p: p, wantRule: "3.ijson", cd: cdWith(`["webauthn.get"]`)},
				{name: "cd-trailing-garbage", ad: okAD, p: p, wantRule: "3.ijson", cd: append(append([]byte(nil), okCD...), '}')},
				{name: "cd-lone-surrogate", ad: okAD, p: p, wantRule: "3.ijson",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","x":"` + esc("d800") + `"}`)},
				{name: "cd-noncharacter", ad: okAD, p: p, wantRule: "3.ijson",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","x":"` + esc("ffff") + `"}`)},
				{name: "cd-raw-control", ad: okAD, p: p, wantRule: "3.ijson",
					cd: cdWith("{\"type\":\"webauthn.get\",\"challenge\":\"" + ch + "\",\"origin\":\"https://example.org\",\"x\":\"a\tb\"}")},
				{name: "cd-too-deep", ad: okAD, p: p, wantRule: "3.ijson",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","x":` + strings.Repeat("[", 16) + strings.Repeat("]", 16) + `}`)},
				{name: "wrong-type-create", ad: okAD, p: p, wantRule: "3.type",
					cd: cdWith(`{"type":"webauthn.create","challenge":"` + ch + `","origin":"https://example.org"}`)},
				{name: "type-missing", ad: okAD, p: p, wantRule: "3.type",
					cd: cdWith(`{"challenge":"` + ch + `","origin":"https://example.org"}`)},
				{name: "wrong-challenge", ad: okAD, cd: clientData(hashes.SHA256([]byte("other")), "https://example.org"), p: p, wantRule: "3.challenge"},
				{name: "challenge-padded", ad: okAD, p: p, wantRule: "3.challenge",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `=","origin":"https://example.org"}`)},
				{name: "challenge-std-b64", ad: okAD, p: p, wantRule: "3.challenge",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + base64.StdEncoding.EncodeToString(digest) + `","origin":"https://example.org"}`)},
				{name: "cross-origin-true", ad: okAD, p: p, wantRule: "3.crossOrigin",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","crossOrigin":true}`)},
				{name: "cross-origin-string", ad: okAD, p: p, wantRule: "3.crossOrigin",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","crossOrigin":"false"}`)},
				{name: "cross-origin-null", ad: okAD, p: p, wantRule: "3.crossOrigin",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","crossOrigin":null}`)},
				{name: "top-origin-present", ad: okAD, p: p, wantRule: "3.topOrigin",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"https://example.org","topOrigin":"https://example.org"}`)},
				{name: "origin-missing", ad: okAD, p: p, wantRule: "3.origin",
					cd: cdWith(`{"type":"webauthn.get","challenge":"` + ch + `"}`)},
				{name: "origin-http-evil", ad: okAD, cd: clientData(digest, "http://evil.com"), p: p, wantRule: "3.origin"},
				{name: "origin-http-rp", ad: okAD, cd: clientData(digest, "http://example.org"), p: p, wantRule: "3.origin"},
				{name: "origin-uppercase-scheme", ad: okAD, cd: clientData(digest, "HTTPS://example.org"), p: p, wantRule: "3.origin"},
				{name: "origin-uppercase-host", ad: okAD, cd: clientData(digest, "https://SSO.example.org"), p: p, wantRule: "3.origin"},
				{name: "origin-javascript", ad: okAD, cd: clientData(digest, "javascript:alert(1)"), p: p, wantRule: "3.origin"},
				{name: "origin-path", ad: okAD, cd: clientData(digest, "https://example.org/login"), p: p, wantRule: "3.origin"},
				{name: "origin-trailing-slash", ad: okAD, cd: clientData(digest, "https://example.org/"), p: p, wantRule: "3.origin"},
				{name: "origin-query", ad: okAD, cd: clientData(digest, "https://example.org?a=1"), p: p, wantRule: "3.origin"},
				{name: "origin-fragment", ad: okAD, cd: clientData(digest, "https://example.org#x"), p: p, wantRule: "3.origin"},
				{name: "origin-userinfo", ad: okAD, cd: clientData(digest, "https://evil.com@example.org"), p: p, wantRule: "3.origin"},
				{name: "origin-backslash", ad: okAD, cd: clientData(digest, `https://evil.com\\example.org`), p: p, wantRule: "3.origin"},
				{name: "origin-port-0", ad: okAD, cd: clientData(digest, "https://example.org:0"), p: p, wantRule: "3.origin"},
				{name: "origin-port-65536", ad: okAD, cd: clientData(digest, "https://example.org:65536"), p: p, wantRule: "3.origin"},
				{name: "origin-port-empty", ad: okAD, cd: clientData(digest, "https://example.org:"), p: p, wantRule: "3.origin"},
				{name: "origin-port-leading-zero", ad: okAD, cd: clientData(digest, "https://example.org:0443"), p: p, wantRule: "3.origin"},
				{name: "origin-port-sign", ad: okAD, cd: clientData(digest, "https://example.org:+443"), p: p, wantRule: "3.origin"},
				{name: "origin-suffix-not-label", ad: okAD, cd: clientData(digest, "https://evilexample.org"), p: p, wantRule: "3.origin"},
				{name: "origin-empty-label", ad: okAD, cd: clientData(digest, "https://.example.org"), p: p, wantRule: "3.origin"},
				{name: "origin-trailing-dot", ad: okAD, cd: clientData(digest, "https://example.org."), p: p, wantRule: "3.origin"},
				{name: "origin-parent-domain", ad: okAD, cd: clientData(digest, "https://org"), p: p, wantRule: "3.origin"},
				{name: "origin-native-not-allowlisted", ad: okAD, cd: clientData(digest, "android:apk-key-hash:abc"), p: p, wantRule: "3.origin"},
				{name: "origin-native-allowlisted", ad: okAD, cd: clientData(digest, "android:apk-key-hash:abc"),
					p: Fido2Params{RpID: rp, Presence: "up", AllowedOrigins: []string{"ios:bundle-id:x", "android:apk-key-hash:abc"}}},
				{name: "origin-empty", ad: okAD, cd: clientData(digest, ""), p: Fido2Params{RpID: rp, Presence: "up", AllowedOrigins: []string{""}}, wantRule: "3.origin"},
				// Localhost.
				{name: "localhost-http", ad: authData("localhost", flagUP, nil), cd: clientData(digest, "http://localhost:8080"), p: Fido2Params{RpID: "localhost", Presence: "up"}},
				{name: "localhost-https", ad: authData("localhost", flagUP, nil), cd: clientData(digest, "https://localhost"), p: Fido2Params{RpID: "localhost", Presence: "up"}},
				{name: "localhost-subdomain", ad: authData("localhost", flagUP, nil), cd: clientData(digest, "http://a.localhost"), p: Fido2Params{RpID: "localhost", Presence: "up"}, wantRule: "3.origin"},
				{name: "localhost-port-0", ad: authData("localhost", flagUP, nil), cd: clientData(digest, "http://localhost:0"), p: Fido2Params{RpID: "localhost", Presence: "up"}, wantRule: "3.origin"},
				{name: "localhost-ip", ad: authData("localhost", flagUP, nil), cd: clientData(digest, "http://127.0.0.1"), p: Fido2Params{RpID: "localhost", Presence: "up"}, wantRule: "3.origin"},
				// Presence parameter.
				{name: "presence-none", ad: okAD, cd: okCD, p: Fido2Params{RpID: rp, Presence: "none"}, wantRule: "presence"},
				{name: "presence-empty", ad: okAD, cd: okCD, p: Fido2Params{RpID: rp}, wantRule: "presence"},
				// Signature.
				{name: "sig-over-other-data", ad: okAD, cd: okCD, p: p, wantRule: "sig", sig: make([]byte, 64)},
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					sig := c.sig
					if sig == nil {
						sig = signer.sign(t, c.ad, c.cd)
					}
					err := VerifyFido2(signer.alg, signer.pk, digest, sig, c.ad, c.cd, c.p)
					if got := fidoRule(err); got != c.wantRule {
						t.Fatalf("rule = %q (err=%v), want %q", got, err, c.wantRule)
					}
				})
			}
			// Signature binds authData and clientData.
			sig := signer.sign(t, okAD, okCD)
			if err := VerifyFido2(signer.alg, signer.pk, digest, sig, okAD, okCD, p); err != nil {
				t.Fatal(err)
			}
			ad2 := authData(rp, flagUP|flagUV, nil)
			if fidoRule(VerifyFido2(signer.alg, signer.pk, digest, sig, ad2, okCD, p)) != "sig" {
				t.Fatal("flag flip not caught by signature")
			}
			cd2 := clientData(digest, "https://example.org")
			if fidoRule(VerifyFido2(signer.alg, signer.pk, digest, sig, okAD, cd2, p)) != "sig" {
				t.Fatal("clientData change not caught by signature")
			}
			if fidoRule(VerifyFido2("p256", signer.pk, digest, sig, okAD, okCD, p)) != "alg" {
				t.Fatal("non-fido alg accepted")
			}
		})
	}
	// ES256-specific: a high-S (non-normalized, rule 4) signature is refused.
	es := newES256Signer(t)
	ad, cd := authData(rp, flagUP, nil), clientData(digest, "https://example.org")
	sig := es.sign(t, ad, cd)
	s := new(big.Int).SetBytes(sig[32:])
	hi := append(append([]byte(nil), sig[:32]...), new(big.Int).Sub(p256N, s).FillBytes(make([]byte, 32))...)
	if fidoRule(VerifyFido2(AlgFido2ES256, es.pk, digest, hi, ad, cd, Fido2Params{RpID: rp, Presence: "up"})) != "sig" {
		t.Fatal("high-S ES256 signature accepted")
	}
	// Wrong key types.
	ed := newEdDSASigner(t)
	if fidoRule(VerifyFido2(AlgFido2ES256, ed.pk, digest, sig, ad, cd, Fido2Params{RpID: rp, Presence: "up"})) != "key" {
		t.Fatal("ed25519 key accepted for fido2-es256")
	}
}

func TestValidRpID(t *testing.T) {
	good := []string{"localhost", "example.org", "sso.example.org", "a-b.c0.example", "seallink.local", "xn--bcher-kva.example", "a.bc"}
	bad := []string{"", "com", "lo", "Example.org", "example.org.", ".example.org", "exa_mple.org", "example.org:443", "example.org/x",
		"-a.example.org", "a-.example.org", "example..org", "example.org\n", "https://example.org", strings.Repeat("a", 64) + ".org",
		strings.Repeat("abcdefgh.", 28) + "example"}
	for _, s := range good {
		if !ValidRpID(s) {
			t.Errorf("ValidRpID(%q) = false", s)
		}
	}
	for _, s := range bad {
		if ValidRpID(s) {
			t.Errorf("ValidRpID(%q) = true", s)
		}
	}
}

func TestCBORWellFormed(t *testing.T) {
	ok := []string{
		"a0", "a101f5", "a1016161", "bf01f5ff", "a1015f4101ff", "a1017f6161ff", "a1019f01ff", "a101c1f5",
		"a1180101", // non-preferred (two-byte) encoding of key 1: well-formed
		"a20101 0102",
		"a101f97e00",           // half-float NaN
		"a101f820",             // simple(32)
		"a101" + "62" + "c3a9", // text "e-acute" (U+00E9)
		"a10162ff00",           // invalid UTF-8 text: well-formed (validity not checked)
		"a1" + strings.Repeat("81", 14) + "01" + "01", // depth: map(1) + 14 arrays = 15
	}
	bad := []string{
		"", "81", "01", "f5", "a1", "a101", "a101f5ff", "a101f5a0", "bf01ff", "bf01f5", "ff",
		"a11c01",                   // reserved ai 28
		"a1011f",                   // ai 31 on uint
		"a101f801",                 // two-byte simple < 32
		"a1015f01ff",               // indefinite bytes with non-string chunk
		"a1015f5f4101ffff",         // nested indefinite chunk
		"a1015f6161ff",             // text chunk inside byte string
		"a1015a0000ffff",           // huge byte string length
		"a1019b00000000ffffffff01", // huge array count
		"a101dc01",                 // reserved ai on tag
		"a1" + strings.Repeat("81", 16) + "01" + "01", // depth 17
		"a101" + strings.Repeat("c1", 16) + "01",      // tag chain depth 17
	}
	for _, s := range ok {
		if err := CheckCBORMapWellFormed(hashes.MustHex(strings.ReplaceAll(s, " ", ""))); err != nil {
			t.Errorf("%s: unexpected error %v", s, err)
		}
	}
	for _, s := range bad {
		b, _ := hex.DecodeString(s)
		if err := CheckCBORMapWellFormed(b); err == nil {
			t.Errorf("%s: accepted", s)
		}
	}
}

func TestIJSONParser(t *testing.T) {
	b := string(rune(92)) // backslash
	ok := []string{`{}`,
		` {"a":[1,-0,0.5,1e10,1E-2,-1.25e+3,true,false,null,"x` + b + `"` + b + b + b + `/` + b + `b` + b + `f` + b + `n` + b + `r` + b + `t` + esc("00e9") + esc("d83d") + esc("de00") + `"]} `,
		`{"a":{"a":{"a":1}}}`,
		"{\"" + string(rune(0xe9)) + "\":\"" + string(rune(0x2028)) + "\"}", // raw (unescaped) non-ASCII is fine
	}
	bad := []string{``, ` `, `[]`, `"x"`, `1`, `{"a":01}`, `{"a":1.}`, `{"a":.5}`, `{"a":+1}`, `{"a":1e}`, `{"a":Infinity}`, `{"a":nul}`,
		`{"a":1,}`, `{,}`, `{"a" 1}`, `{'a':1}`, `{"a":"` + b + `x"}`, `{"a":"` + esc("12") + `"}`, `{"a":"` + esc("dc00") + `"}`,
		`{"a":"` + esc("d800") + esc("0041") + `"}`, `{"a":"` + esc("d800") + `"}`, `{"a":"` + esc("fdd0") + `"}`, `{"a":"` + esc("fffe") + `"}`,
		`{"a":1}{}`, "{\"a\":\"\x00\"}", "{\"a\":\"\xef\xbf\xbe\"}", "{\"a\":\"\xed\xa0\x80\"}", "\xef\xbb\xbf{}", `{"a":1,"a":1}`}
	for _, s := range ok {
		if _, err := parseIJSONObject([]byte(s)); err != nil {
			t.Errorf("%q: unexpected error %v", s, err)
		}
	}
	for _, s := range bad {
		if _, err := parseIJSONObject([]byte(s)); err == nil {
			t.Errorf("%q: accepted", s)
		}
	}
	// Decoded values: escapes are decoded before comparison.
	v, err := parseIJSONObject([]byte(`{"t":"webauthn` + esc("002E") + `get","e":"` + esc("d83d") + esc("de00") + `"}`))
	if err != nil || v.get("t").s != "webauthn.get" || v.get("e").s != string(rune(0x1F600)) {
		t.Fatalf("decode mismatch: %v", err)
	}
	// Depth 16 accepted, 17 rejected.
	d16 := `{"a":` + strings.Repeat("[", 15) + strings.Repeat("]", 15) + `}`
	d17 := `{"a":` + strings.Repeat("[", 16) + strings.Repeat("]", 16) + `}`
	if _, err := parseIJSONObject([]byte(d16)); err != nil {
		t.Errorf("depth 16 rejected: %v", err)
	}
	if _, err := parseIJSONObject([]byte(d17)); err == nil {
		t.Error("depth 17 accepted")
	}
}

// ---------------------------------------------------------------------------
// Cross-check against vectors/security-conformance.json webauthn-fido2 cases
// ---------------------------------------------------------------------------

// fidoConformanceExpect lists the security-conformance cases whose outcome is
// decided by the per-signature webauthn-fido2 checks (rules 1–3 + signature)
// and the rule this implementation must report ("" = accept). Presence is
// the authoritative entry presence of the case. Cases decided elsewhere
// (expected_rp_id / service binding / recipient resolution / seals) are
// listed with expectAccept so the crypto layer is shown not to be the
// refusing component.
var fidoConformanceExpect = map[string]struct {
	presence string
	rule     string
}{
	"d15-hw-auth-challenge-fido2-es256-uv-admit":               {"uv", ""},
	"d15-hw-auth-challenge-fido2-uv-unmet-refuse":              {"uv", "2.UV"},
	"d15-hw-auth-challenge-fido2-eddsa-up-admit":               {"up", ""},
	"d15-hw-auth-upgrade-fido2-es256-admit":                    {"uv", ""},
	"d15-hw-auth-upgrade-fido2-uv-unmet-refuse":                {"uv", "2.UV"},
	"d15-hw-owner-command-fido2-uv-admit":                      {"uv", ""},
	"d15-hw-owner-command-fido2-uv-unmet-refuse":               {"uv", "2.UV"},
	"d15-hw-statement-fido2-up-admit":                          {"up", ""},
	"d15-hw-statement-fido2-up-unmet-refuse":                   {"up", "2.UP"},
	"d15-hw-grant-recipient-fido2-uv-invocation-admit":         {"uv", ""},
	"d15-hw-grant-recipient-fido2-uv-unmet-refuse":             {"uv", "2.UV"},
	"d16-b02-fido2-ed1-valid-cbor-map-admit":                   {"uv", ""},
	"d16-b02-fido2-authdata-at1-refuse":                        {"uv", "2.AT"},
	"d16-b02-fido2-authdata-ed0-trailing-refuse":               {"uv", "2.ED"},
	"d16-b02-fido2-authdata-ed1-nonmap-cbor-refuse":            {"uv", "2.ED"},
	"d16-b02-fido2-authdata-ed1-trailing-garbage-refuse":       {"uv", "2.ED"},
	"d16-b02-fido2-clientdata-crossorigin-true-refuse":         {"uv", "3.crossOrigin"},
	"d16-b02-fido2-clientdata-toporigin-present-refuse":        {"uv", "3.topOrigin"},
	"d16-b02-fido2-clientdata-dup-key-refuse":                  {"uv", "3.ijson"},
	"d16-b02-fido2-clientdata-utf8-bom-refuse":                 {"uv", "3.ijson"},
	"d16-b02-fido2-clientdata-origin-http-refuse":              {"uv", "3.origin"},
	"d16-b02-fido2-clientdata-origin-userinfo-refuse":          {"uv", "3.origin"},
	"d16-b02-fido2-clientdata-origin-path-refuse":              {"uv", "3.origin"},
	"d16-b02-fido2-clientdata-origin-query-refuse":             {"uv", "3.origin"},
	"d16-b02-fido2-clientdata-origin-backslash-refuse":         {"uv", "3.origin"},
	"d16-b02-fido2-native-origin-without-allowlist-refuse":     {"uv", "3.origin"},
	"d16-b02-fido2-native-origin-with-allowlist-admit":         {"uv", ""},
	"d16-q5-contract-bound-name-recipient-fido2-uv-admit":      {"uv", ""},
	"d16-bnd-rpid-service-port-65535-admit":                    {"uv", ""},
	"d16-mut-statement-fido2-device-uv-missing-refuse":         {"uv", "2.UV"},
	"d16-bnd-d2-exact-name-min-presence-equal-up-admit":        {"up", ""},
	"d16-b04-fido2-expected-rp-id-mismatch-refuse":             {"uv", ""}, // refused by expected_rp_id (AUTH_CHALLENGE_INVALID)
	"d16-b04-fido2-expected-provisional-rp-id-mismatch-refuse": {"uv", ""}, // refused by provisional rp_id continuity
}

func TestFido2SecurityConformanceShapes(t *testing.T) {
	doc := loadJSON(t, "vectors/security-conformance.json")
	found := 0
	for _, c := range arr(doc["cases"]) {
		c := obj(c)
		id := str(c["id"])
		exp, ok := fidoConformanceExpect[id]
		if !ok {
			continue
		}
		found++
		t.Run(id, func(t *testing.T) {
			inputs := obj(c["inputs"])
			var env map[string]any
			for _, k := range []string{"challenge", "upgrade", "command", "statement", "invocation"} {
				if e, ok := inputs[k].(map[string]any); ok {
					if _, has := e["signatures"]; has {
						env = e
						break
					}
				}
			}
			if env == nil {
				t.Fatal("no signed envelope in inputs")
			}
			sigs := obj(env["signatures"])
			policy := obj(sigs["policy"])
			alg := str(policy["alg"])
			var allowed []string
			if a, ok := inputs["allowed_fido2_origins"].([]any); ok {
				for _, s := range a {
					allowed = append(allowed, str(s))
				}
			}
			e := obj(arr(sigs["sigs"])[0])
			ad, cd := hx(t, e["authenticator_data_hex"]), hx(t, e["client_data_hex"])
			// The digest is H_tag(payload.type, JCS(payload)); JCS is out of
			// this package's scope, so take it from the challenge member
			// (lenient extraction) — the challenge rule itself is covered by
			// the hand-made tests.
			var m map[string]any
			if err := json.Unmarshal(bytes.TrimPrefix(cd, []byte{0xef, 0xbb, 0xbf}), &m); err != nil {
				t.Fatal(err)
			}
			digest, err := base64.RawURLEncoding.DecodeString(m["challenge"].(string))
			if err != nil || len(digest) != 32 {
				t.Fatalf("bad challenge: %v", err)
			}
			p := Fido2Params{RpID: str(policy["rp_id"]), Presence: exp.presence, AllowedOrigins: allowed}
			got := fidoRule(VerifyFido2(alg, hx(t, e["pk"]), digest, hx(t, e["sig"]), ad, cd, p))
			if got != exp.rule {
				t.Fatalf("%s (verdict %v/%v): rule = %q, want %q", alg, c["expected_verdict"], c["expected_refusal"], got, exp.rule)
			}
		})
	}
	if found != len(fidoConformanceExpect) {
		t.Fatalf("found %d of %d expected conformance cases", found, len(fidoConformanceExpect))
	}
}
