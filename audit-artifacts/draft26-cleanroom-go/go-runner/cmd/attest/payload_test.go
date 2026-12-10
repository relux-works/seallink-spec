package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	seallink "seallink.local/cleanroom"
)

// §4.1's signing example is independent of the active platform/toolchain.
func TestUnsignedPreimage(t *testing.T) {
	p := seallink.M{"language": "go", "repo_commit": strings.Repeat("a", 40), "tag": "v0.0.0-example.1", "status": "pass",
		"toolchain": "go1.24.0 linux/amd64", "total_cases": 3050, "canonical_ndjson_sha256": strings.Repeat("1", 64),
		"live_traces_sha256": strings.Repeat("2", 64), "normative_content_sha256": strings.Repeat("3", 64),
		"normative_tree_sha256": strings.Repeat("4", 64), "vectors_tree_sha256": strings.Repeat("5", 64)}
	const root = "../../../../.."
	validate := func(fields seallink.M, observation bool) error {
		compiler, id, err := manifestSchema(root)
		if err != nil {
			return err
		}
		return validateMetadata(compiler, id, fields, observation)
	}
	if err := validate(p, false); err != nil {
		t.Fatal(err)
	}
	b, err := seallink.Canonical(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(append(b, '\n'))); got != "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6" {
		t.Fatal(got)
	}
	p["attestation_sig"] = "extraneous"
	if err := validate(p, false); err == nil {
		t.Error("accepted extra key")
	}
	delete(p, "attestation_sig")
	p["status"] = "fail"
	if err := validate(p, false); err == nil {
		t.Error("accepted invalid status")
	}
	if err := validate(p, true); err != nil {
		t.Fatal(err)
	}
	p["total_cases"] = 0
	if err := validate(p, true); err == nil {
		t.Error("diagnostic accepted invalid count")
	}
}

func TestQualificationAndDiagnosticAreDisjoint(t *testing.T) {
	for _, tc := range []struct {
		match, observe bool
		want           string
	}{{true, false, "pass"}, {true, true, ""}, {false, false, ""}, {false, true, "fail"}} {
		got, err := (measurement{matches: tc.match}).status(tc.observe)
		if got != tc.want || (err != nil) != (got == "") {
			t.Fatalf("%+v: got %q, %v", tc, got, err)
		}
	}
}
