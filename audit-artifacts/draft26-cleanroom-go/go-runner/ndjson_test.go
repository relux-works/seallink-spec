package seallink

import (
	"bytes"
	"testing"
)

// Canonical output preserves HTML-sensitive bytes and Unicode line separators,
// orders the keys and terminates each record with exactly one LF.
func TestCanonicalAuditRow(t *testing.T) {
	var b bytes.Buffer
	c := CaseReport{ID: "a&<b>\u2028", Suite: "wire-jcs-and-hashes", Actual: "PASS", Status: "fail"}
	if e := WriteCanonicalRow(&b, c); e != nil {
		t.Fatal(e)
	}
	want := `{"id":"a&<b>` + "\u2028" + `","ok":false,"refusal_code":"","suite":"wire-jcs-and-hashes.json","verdict":"PASS"}` + "\n"
	if b.String() != want {
		t.Fatalf("got %q", b.String())
	}
	// An absent observation cannot be converted into a passing canonical record.
	for _, c := range []CaseReport{{Actual: "UNIMPLEMENTED"}, {Actual: "REFUSE"}, {Actual: "ADMIT", Refusal: "WIRE_MEMBER"}} {
		b.Reset()
		if e := WriteCanonicalRow(&b, c); e == nil || b.Len() != 0 {
			t.Errorf("serialized invalid decision: %+v", c)
		}
	}
}

// An intact explicit partition and witness replay; a missing partition or
// wrong commitment independently fails even when the verifier pins that chain.
func TestReplayPartitionEvidence(t *testing.T) {
	scope := ChainScope{"main", mainGenesis}
	id := "0000000000000000000000000000000000000000000000000000000000000001"
	j, c := NewFencedJournal(id, scope)
	if c != "" {
		t.Fatal(c)
	}
	in := M{"network": scope.Network, "genesis": scope.Genesis, "journal_id": id, "entries": []any{}, "witness_pos": 0, "witness_commitment": j.Coordinate().Commitment}
	r, _ := JournalRun("replay_journal_tamper", in, []string{"core"}, "../../..")
	if r.Verdict != "ADMIT" {
		t.Fatal(r)
	}
	delete(in, "genesis")
	r, _ = JournalRun("replay_journal_tamper", in, []string{"core"}, "../../..")
	if r.Refusal != "JOURNAL_LOST" {
		t.Fatal(r)
	}
	in["genesis"] = scope.Genesis
	in["witness_commitment"] = id
	r, _ = JournalRun("replay_journal_tamper", in, []string{"core"}, "../../..")
	if r.Refusal != "JOURNAL_LOST" {
		t.Fatal(r)
	}
}

// An uppercase string fitting the row schema is still not a registered refusal.
func TestDraft21ReleaseRowRegistry(t *testing.T) {
	var b bytes.Buffer
	c := CaseReport{Suite: "security-conformance-01-wire-identity-origin", ID: "registry-control", Actual: "REFUSE", Refusal: "PRIVATE_ERROR"}
	if err := WriteReleaseRow(&b, "../../..", c); err == nil || b.Len() != 0 {
		t.Fatal(err)
	}
	c.Refusal = "WIRE_TYPE"
	if err := WriteReleaseRow(&b, "../../..", c); err != nil {
		t.Fatal(err)
	}
}
