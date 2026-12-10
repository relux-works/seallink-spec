package seallink

import "testing"

func TestDraft26ScopedNonceSeed(t *testing.T) {
	j, scope, root := journalTestNew(t)
	nonce := journalHash("nonce")
	gid := journalHash("grant")
	seed := M{"journal_id": j.head.JournalID, "nonces": M{gid: nonce, "auth": nonce}}
	restored, code := JournalFromSeed(seed, scope, root, "core")
	if code != "" {
		t.Fatal(code)
	}
	if restored.Nonce(gid, nonce) == nil || restored.Nonce("auth", nonce) == nil || restored.Nonce("owner-command", nonce) != nil || restored.Nonce(journalHash("other grant"), nonce) != nil {
		t.Fatal("nonce crossed scope boundaries")
	}
}

// SPEC-06 §2.2 and JournalEntry bind the settlement lines one to one to its
// reservation, including when the meter reserved zero. A matching zero line
// consumes no balance and releases the signed halt slot on refusal.
func TestDraft26ZeroHaltSettlementReconstruction(t *testing.T) {
	const root = "../../.."
	in := originFixture(t, "d26m-s12g-inv-dur-halt-refused-refund-admit")
	seed := Obj(in["journal"])
	scope := journalRunnerScope(in)
	j, code := JournalFromSeed(seed, scope, root, "core")
	if code != "" {
		t.Fatal(code)
	}
	if r := invocation(in, []string{"core"}, root, j); r.Verdict != "ADMIT" {
		t.Fatal(r)
	}

	entry := Obj(Arr(seed["initial_entries"])[1])
	Obj(entry["body"])["settlements"] = []any{}
	if _, code := JournalFromSeed(seed, scope, root, "core"); code != "JOURNAL_LOST" {
		t.Fatalf("restored a settlement that omits its reserved quota lines: %s", code)
	}
}
