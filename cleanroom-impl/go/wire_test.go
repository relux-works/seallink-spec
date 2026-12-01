package seallink

import (
	"bytes"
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
