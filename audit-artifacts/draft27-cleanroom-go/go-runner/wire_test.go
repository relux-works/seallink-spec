package seallink

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestClientJSONLimits(t *testing.T) {
	for _, n := range []int{15, 16} {
		raw := []byte(`{"x":` + strings.Repeat("[", n) + "true" + strings.Repeat("]", n) + "}")
		_, err := ParseIJSON(raw)
		if (err == nil) != (n == 15) {
			t.Errorf("%d nested arrays: %v", n, err)
		}
	}
	for _, s := range []string{`{"a":{"z":1,"\u007a":2}}`, `{"n":1e9999}`, `{"n":"\udc00"}`, `{"n":"\ud83f\udffe"}`, `{"n":"\ufdd0"}`} {
		if _, e := ParseIJSON([]byte(s)); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
}
func TestDeterministicCBOR(t *testing.T) {
	cases := map[string]bool{
		"a0": true, "a0a0": false, "bf6161f5ff": false, "a1616101": true,
		"a2616201616100": false, "a21818006000": true,
		"a20000f9000000": false, "a22000f9bc0000": false, "a20000f9800000": false,
		"a20100fa3f80000000": false, "a1f97e0001": true, "a1f97e0101": false,
		"a1f93c0001": true, "a1fa3f80000101": true, "a1fb3ff000000000000101": true,
		"a1180001": false, "a161ff01": false,
	}
	for s, want := range cases {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		if got := ValidCBORMap(b); got != want {
			t.Errorf("%s: got %v want %v", s, got, want)
		}
	}
	for _, n := range []int{15, 16} {
		b := append([]byte{0xa1, 0}, bytes.Repeat([]byte{0x81}, n)...)
		b = append(b, 0)
		if got := ValidCBORMap(b); got != (n == 15) {
			t.Errorf("depth %d accepted=%v", n+1, got)
		}
	}
}

func TestCBORBignums(t *testing.T) {
	for _, tc := range []struct {
		hex   string
		valid bool
	}{
		{"a100c249010000000000000000", true},  // +2^64
		{"a100c349010000000000000000", true},  // -1-2^64
		{"a100c248ffffffffffffffff", false},   // encodable as major type 0
		{"a100c348ffffffffffffffff", false},   // encodable as major type 1
		{"a100c24900ffffffffffffffff", false}, // leading zero
		{"a100c260", false},                   // text instead of bytes
		{"a100c240", false},                   // zero has an ordinary integer form
		{"a100c2c349010000000000000000", false},
		{"a100d864c249010000000000000000", true},
		{"a2c24901000000000000000000fa5f80000000", false}, // same key as float 2^64
		{"a2c24901000000000000000100fa5f80000000", true},
	} {
		data, err := hex.DecodeString(tc.hex)
		if err != nil {
			t.Fatal(err)
		}
		if got := ValidCBORMap(data); got != tc.valid {
			t.Errorf("%s: accepted %v", tc.hex, got)
		}
	}
}

func TestCBORMixedTagAndContainerDepth(t *testing.T) {
	for _, tags := range []int{0, 1, 7, 14, 15} {
		for _, depth := range []int{16, 17} {
			data := []byte{0xa1, 0}
			data = append(data, bytes.Repeat([]byte{0xc0}, tags)...)
			data = append(data, bytes.Repeat([]byte{0x81}, depth-1-tags)...)
			data = append(data, 0)
			if ValidCBORMap(data) != (depth == 16) {
				t.Errorf("mixed depth %d with %d tags", depth, tags)
			}
		}
	}
}

func TestClientJSONSafeIntegers(t *testing.T) {
	for _, n := range []string{"0", "-9007199254740991", "9007199254740991", "9007199254740990.9999999999999999", "1e-2"} {
		if _, err := ParseIJSON([]byte(`{"v":` + n + "}")); err != nil {
			t.Errorf("%s rejected: %v", n, err)
		}
	}
	for _, n := range []string{"9007199254740991.1", "-9007199254740991.00000001", "-9007199254740992", "9007199254740992", "9007199254740992.0", "9.007199254740992e15"} {
		if _, err := ParseIJSON([]byte(`{"v":` + n + "}")); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
}

func TestRestrictedJCSNoncharacters(t *testing.T) {
	for _, r := range []rune{0xfdd0, 0xfdef, 0xffff, 0x1fffe, 0x10ffff} {
		s := string(r)
		for _, raw := range []string{`{"x":"` + s + `"}`, `{"` + s + `":0}`} {
			if _, refusal := ParseJCS([]byte(raw)); refusal != "WIRE_STRING" {
				t.Errorf("U+%04X returned %q", r, refusal)
			}
		}
		if _, err := Canonical(M{"x": s}); err != errWireString {
			t.Errorf("object U+%04X returned %v", r, err)
		}
	}
}

func TestFIDOOriginPolicy(t *testing.T) {
	o := CryptoOptions{Domain: true, ExpectedRP: "example.org", AllowedOrigins: []string{"android:apk-key-hash:abc"}}
	if !fidoOrigin("android:apk-key-hash:abc", "example.org", o) || fidoOrigin("https://elsewhere.org", "example.org", o) {
		t.Fatal("native and web origin checks")
	}
	mixed := o
	mixed.AllowedOrigins = []string{"android:apk-key-hash:abc", "https://elsewhere.org"}
	if fidoOrigin("android:apk-key-hash:abc", "example.org", mixed) {
		t.Fatal("invalid native allowlist contains an HTTPS entry")
	}
	// Even an exact allowlist match cannot authorize web/dangerous schemes or whitespace.
	for _, x := range []string{"file:///app", "ws://native", "wss://native", "FTP://native", "blob:test", "data:test", "about:test", "vbscript:test", "android:with space"} {
		if fidoOrigin(x, "example.org", CryptoOptions{AllowedOrigins: []string{x}}) {
			t.Errorf("accepted native override %q", x)
		}
	}
	for _, rp := range []string{"test.0abc", "test.123", "1.2.3.4", "Example.org"} {
		if validRP(rp) || fidoOrigin("android:apk-key-hash:abc", rp, o) {
			t.Errorf("accepted RP %q", rp)
		}
	}
	if fidoOrigin("http://localhost:80", "localhost", CryptoOptions{}) || !fidoOrigin("http://localhost:80", "localhost", CryptoOptions{AllowHTTPLocalhost: true}) {
		t.Fatal("HTTP localhost requires explicit development opt-in")
	}
}

func TestDraft18Locators(t *testing.T) {
	registry, err := loadWire("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{
		"sftp://127.0.0.1/a", "sftp://host.example/", "seallink://alice",
		"seallink://id/alice/../bob", "seallink://id//bob", "https://[::ffff:0:7f00:1]/",
		"magnet:?xt=urn:btih:" + strings.Repeat("a", 40) + "&xt.1=bad",
		"magnet:?xt=urn:btih:" + strings.Repeat("a", 40) + "&mt.1=bad",
	} {
		if registry.locators.validLocator(uri) {
			t.Errorf("accepted %s", uri)
		}
	}
	for _, uri := range []string{"sftp://host.example/path", "seallink://id/alice", "seallink://id/alice/bio"} {
		if !registry.locators.validLocator(uri) {
			t.Errorf("rejected %s", uri)
		}
	}
	for _, uri := range []string{"wss://example.org:080/path", "wss://sub.localhost/", "wss://example.org/a b", "wss://example.org/ö"} {
		if registry.locators.publicNetworkURI(uri, "wss") {
			t.Errorf("accepted relay %s", uri)
		}
	}
}

func TestRunnerContractRejectsUndeclaredAndMistypedInputs(t *testing.T) {
	inputs := M{"script_hex": "00"}
	c := M{"code": "CHAIN_FRAME_INVALID", "expected_refusal": "CHAIN_FRAME_INVALID", "runner": "opreturn_decode", "module": "core", "rule": "SL-LDGR-001", "inputs": inputs}
	check := func(want bool) {
		t.Helper()
		err := ValidateRunnerCase("../../..", "refusal-coverage-matrix", c)
		if (err == nil) != want {
			t.Fatalf("expected accepted=%v, err=%v", want, err)
		}
	}
	check(true)
	inputs["unknown"] = "00"
	check(false)
	delete(inputs, "unknown")
	inputs["script_hex"] = []any{"00"}
	check(false)
	delete(inputs, "script_hex")
	check(false)
}

func TestRawWireInputCardinality(t *testing.T) {
	c := M{"id": "source-cardinality", "runner": "raw_wire", "module": "core", "rules": []any{"SL-WIRE-001"}, "note": "cardinality", "expected_verdict": "REFUSE", "expected_refusal": "WIRE_JSON"}
	for n, in := range []M{{}, {"raw_bytes_hex": "00"}, {"raw_bytes_hex": "00", "object": M{}}} {
		c["inputs"] = in
		err := ValidateRunnerCase("../../..", "security-conformance-01-wire-identity-origin", c)
		if (err == nil) != (n == 1) {
			t.Fatalf("%d sources: %v", n, err)
		}
	}
}

// A syntactically valid clientData carrying the matching base64url challenge
// still cannot bind an input that is not a full 32-byte SealLink digest.
func TestFIDOChallengeDigestLength(t *testing.T) {
	rp := "login.example.org"
	auth := append(compactHash([]byte(rp)), 1, 0, 0, 0, 0)
	for _, n := range []int{0, 31, 32, 33} {
		digest := bytes.Repeat([]byte{7}, n)
		client := []byte(`{"type":"webauthn.get","origin":"https://login.example.org","challenge":"` + base64.RawURLEncoding.EncodeToString(digest) + `"}`)
		entry := M{"authenticator_data_hex": hex.EncodeToString(auth), "client_data_hex": hex.EncodeToString(client)}
		if got := fidoMessage(digest, rp, entry, CryptoOptions{FIDO: true}); (got != nil) != (n == 32) {
			t.Fatalf("digest length %d", n)
		}
	}
}
