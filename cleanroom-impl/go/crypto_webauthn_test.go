package main

import (
	"bytes"
	"testing"
)

// These exercise extension types and boundary conditions absent from the signed
// assertions. The locally chosen depth convention is documented in SPEC-GAPS.md.
func TestWebAuthnExtensions(t *testing.T) {
	for _, v := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"empty", []byte{0xa0}, true},
		{"indefinite map and array", []byte{0xbf, 0x01, 0x9f, 0xf5, 0xff, 0xff}, true},
		{"missing value", []byte{0xbf, 0x01, 0xff}, false},
		{"trailing bytes", []byte{0xa0, 0x01}, false},
		{"invalid text", []byte{0xa1, 0x61, 0xff, 0}, false},
		{"reserved argument", []byte{0xa1, 0, 0x1c}, false},
		{"nonminimal uint encoding", []byte{0xa1, 0x18, 0x01, 0}, true},
	} {
		t.Run(v.name, func(t *testing.T) {
			if cryptoCBORMap(v.data) != v.valid {
				t.Fatalf("unexpected decoding of %x", v.data)
			}
		})
	}
	for n := 15; n <= 17; n++ {
		data := bytes.Repeat([]byte{0xa1, 0x00}, n)
		data = append(data, 0x00)
		if cryptoCBORMap(data) != (n <= 16) {
			t.Errorf("depth %d", n)
		}
	}
}

func TestWebAuthnClientDataEncoding(t *testing.T) {
	for _, s := range []string{`{"x":{"a":1,"\u0061":2}}`, `{"x":"\ud800"}`, `{"x":"\udc00"}`, `{"x":"\ufffe"}`, `{"x":NaN}`, `{}{}`, `[]`} {
		if _, ok := cryptoClientJSON([]byte(s)); ok {
			t.Errorf("accepted %s", s)
		}
	}
	for _, s := range []string{`{"x":"\ud83d\udd12"}`, `{"x":"\\ud800"}`, `{"x":1.5,"extra":[true,null]}`} {
		if _, ok := cryptoClientJSON([]byte(s)); !ok {
			t.Errorf("refused %s", s)
		}
	}
}

func TestWebAuthnOrigin(t *testing.T) {
	for _, v := range []struct {
		origin, rp string
		want       bool
	}{
		{"https://sso.example.org:65535", "example.org", true},
		{"https://sso.example.org:65536", "example.org", false},
		{"https://badexample.org", "example.org", false},
		{"https://example.org.", "example.org", false},
		{"https://EXAMPLE.org", "example.org", false},
		{"https://example.org:0", "example.org", false},
		{"https://example.org/", "example.org", false},
		{"http://localhost:3000", "localhost", true},
		{"https://foo.localhost", "localhost", false},
	} {
		if cryptoOrigin(v.origin, v.rp, nil) != v.want {
			t.Errorf("origin %s for %s", v.origin, v.rp)
		}
	}
}
