package driver

import (
	"seallink.audit/go/internal/protocol"
	"testing"
)

// Each stateful suite gets an independent subtest (direct suites live in internal/kat), so a failure does not suppress later suites.
func TestPublishedConformance(t *testing.T) {
	root, e := Root("")
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range Suites[3:] {
		t.Run(s, func(t *testing.T) {
			r, e := Run(root, s)
			if e != nil {
				t.Fatal(e)
			}
			t.Logf("%d passed; %d failed", r.Passed, r.Failed)
			if r.Failed > 0 {
				for _, c := range r.Results {
					if c.Status != "pass" {
						t.Log(c.ID, c.Detail)
						break
					}
				}
				t.Errorf("%d nonmatching or unresolved checks", r.Failed)
			}
		})
	}
}

// An unresolved operation cannot pass even when the fixture expects a refusal.
func TestIncompleteIsNotRefusal(t *testing.T) {
	var r Row
	grade(&r, map[string]any{"expected_verdict": "REFUSE", "expected_refusal": "WIRE_KEY"}, nil, protocol.Missing("missing authority"), map[string]bool{"WIRE_KEY": true}, false)
	if r.Status != "unresolved" {
		t.Fatal(r)
	}
}

// A correct public verdict alone cannot pass an unobserved journal postcondition.
func TestRequireStateObservation(t *testing.T) {
	var r Row
	grade(&r, map[string]any{"expected_verdict": "ADMIT"}, map[string]any{"expect_zero_writes": true}, protocol.Admit(), nil, false)
	if r.Status != "unresolved" {
		t.Fatal(r)
	}
}

// The same bytes yield the same verdict after a fixture is renamed; contradicting
// that verdict changes only the grade, not the operation fed to the verifier.
func TestAnswerIsNotVerifierInput(t *testing.T) {
	root, e := Root("")
	if e != nil {
		t.Fatal(e)
	}
	in := map[string]any{"raw_bytes_utf8": "{"}
	cfg := Config("core", in)
	got := dispatch(root, "raw_wire", in, cfg)
	code := got.Code
	if got.Verdict != "REFUSE" || code == "" || got.Incomplete != "" {
		t.Fatalf("not a concrete parse rejection: %+v", got)
	}
	r := Row{ID: "arbitrary name"}
	grade(&r, map[string]any{"expected_verdict": "REFUSE", "expected_refusal": code}, in, got, map[string]bool{code: true}, false)
	if r.Status != "pass" {
		t.Fatal(r)
	}
	r.ID = "changed label"
	grade(&r, map[string]any{"expected_verdict": "ADMIT"}, in, got, map[string]bool{code: true}, false)
	if r.Status != "mismatch" {
		t.Fatal(r)
	}
}
