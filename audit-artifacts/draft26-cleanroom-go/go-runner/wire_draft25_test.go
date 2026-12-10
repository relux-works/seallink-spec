package seallink

import "testing"

func TestUntypedClauseAndRegisteredTypeIngress(t *testing.T) {
	const root = "../../.."
	clause := []byte(`{"machine_terms":{},"text":"a\nb","title":"T"}`)
	if code := validateWireInput(root, clause, "", nil, CryptoOptions{}, true); code != "WIRE_MEMBER" {
		t.Fatalf("canonical untyped input at registered type check: %s", code)
	}
	if _, code := ParseClauseJCS(root, clause); code != "WIRE_MEMBER" {
		t.Fatalf("unpopulated machine_terms: %s", code)
	}
	if _, code := ParseClauseJCS(root, []byte(`{"text":"a\nb"}`)); code != "" {
		t.Fatalf("schema-valid standalone clause: %s", code)
	}
	if code := validateWireInput(root, []byte(`{"extra":0,"text":"a\nb"}`), "", nil, CryptoOptions{}, true); code != "WIRE_STRING" {
		t.Fatalf("extra member changes clause shape: %s", code)
	}
	if code := validateWireInput(root, []byte(`{"text":"a\nb","type":"seallink-card/1"}`), "", nil, CryptoOptions{}, true); code != "WIRE_STRING" {
		t.Fatalf("typed input must use typed paths: %s", code)
	}
}
