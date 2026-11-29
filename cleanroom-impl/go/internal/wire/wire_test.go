package wire

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWireVectors(t *testing.T) {
	// Each golden byte/hash/signature result is recomputed; the negative fixtures must fail with the stated code.
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	var d obj
	if e := readJSON(filepath.Join(root, "vectors", "wire-jcs-and-hashes.json"), &d); e != nil {
		t.Fatal(e)
	}
	cs := Suite(root, d)
	if len(cs) == 0 {
		t.Fatal("empty primitive suite")
	}
	for _, c := range cs {
		if c.Err != nil {
			t.Errorf("%s: %v", c.ID, c.Err)
		}
	}
}
func TestStrictWireControls(t *testing.T) {
	// Whole-tree priority and strict UTF-16 handling survive multiple simultaneous input defects.
	cases := []struct{ raw, want string }{
		{"{\"a\":01,\"b\":null}", "WIRE_VALUE"},
		{"{\"a\":01,\"\\u0061\":null}", "WIRE_DUPLICATE"},
		{"{\"\\ud800\":1,\"\\ud801\":2}", "WIRE_STRING"},
		{"{\"a\":\"\\ud800\"}", "WIRE_STRING"},
		{"{\"a\":\"\\ud83d\\udd12\"}", "WIRE_NOT_CANONICAL"},
		{"{\"payload\":{\"type\":\"seallink-grant/1\",\"unknown\":\"bad\\n\"}}", "WIRE_STRING"},
		{"{\"a\":\"\u2028<&\"}", ""},
	}
	for _, x := range cases {
		if e := expectErr(func() error { _, e := Parse([]byte(x.raw)); return e }(), x.want); e != nil {
			t.Errorf("%s: %s", x.raw, e)
		}
	}
}
func TestOfflineSchema(t *testing.T) {
	// A uint64 max is accepted, overflow is rejected, and arbitrary remote references cannot be fetched.
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	const target = "schemas/common.schema.json#/$defs/Uint64Str"
	if e := ValidateSchema(root, target, "18446744073709551615"); e != nil {
		t.Fatal(e)
	}
	if e := ValidateSchema(root, target, "18446744073709551616"); e == nil || e.Error() != "WIRE_MEMBER" {
		t.Fatal(e)
	}
	if e := ValidateSchema(root, "https://invalid.example/test.json", nil); e == nil {
		t.Fatal("unregistered schema accepted")
	}
}
func TestFIDOOriginAndExtensionControls(t *testing.T) {
	// A valid rp-bound origin is accepted; cross-origin and port/host confusion fail before crypto.
	if !fidoOrigin("https://auth.example.org:65535", "example.org", nil) {
		t.Fatal("valid origin rejected")
	}
	for _, x := range []string{"https://evil-example.org", "https://auth.example.org:0", "https://example.org/", "https://example.org?", "https://example.org:65536", "HTTPS://example.org", "https://x..example.org"} {
		if fidoOrigin(x, "example.org", nil) {
			t.Fatal(x)
		}
	}
	// JSON integers retain precision and canonical decimal form even when embedded in a large object.
	in := []byte("{\"z\":9007199254740991}")
	o, e := Parse(in)
	if e != nil || o["z"] != json.Number("9007199254740991") {
		t.Fatal(o, e)
	}
	b, e := Canonical(o)
	if e != nil || !bytes.Equal(b, in) {
		t.Fatal(e)
	}
}
