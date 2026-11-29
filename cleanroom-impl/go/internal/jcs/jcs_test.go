package jcs

import (
	"encoding/hex"
	"testing"

	"seallink-cleanroom/internal/vecutil"
)

// lexical-only pipeline (Steps 2-5) with the 4-path LF allowlist keyed by root type.
func lexical(b []byte) string {
	v, code := ParseLexical(b)
	if code != "" {
		return code
	}
	if !ScanStrings(v, DefaultLFAllow) {
		return WireString
	}
	c, err := Canonical(v)
	if err != nil || string(c) != string(b) {
		return WireNotCanonical
	}
	return ""
}

func TestJCSVectors(t *testing.T) {
	w := vecutil.Load("vectors/wire-jcs-and-hashes.json").(map[string]any)
	for _, c := range w["jcs_positive"].([]any) {
		m := c.(map[string]any)
		if got := lexical([]byte(m["input_utf8"].(string))); got != "" {
			t.Errorf("%s: got %s", m["id"], got)
		}
	}
	for _, c := range w["jcs_negative"].([]any) {
		m := c.(map[string]any)
		b, _ := hex.DecodeString(m["input_hex"].(string))
		if got := lexical(b); got != m["expected_refusal"] {
			t.Errorf("%s: got %q want %s", m["id"], got, m["expected_refusal"])
		}
	}
}
