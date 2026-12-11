package seallink

import "testing"

func TestDraft22JournalBindingAndWitnessPrecedence(t *testing.T) {
	j, scope, root := journalTestNew(t)
	id := j.head.JournalID
	foreign := M{"journal_id": id, "network": "regtest", "active_write_token": 1, "commitment": j.head.Commitment, "pos": 0}
	for _, tc := range []struct {
		label string
		seed  M
		want  string
	}{
		{"empty unbound journal", M{"chain_scope": nil}, ""},
		{"unbound with stored witness", M{"chain_scope": nil, "witness_commitment": j.head.Commitment}, "CHAIN_MISMATCH"},
		{"unbound with foreign witness", M{"chain_scope": nil, "external_witness": foreign}, "CHAIN_MISMATCH"},
		{"default partition with foreign witness", M{"external_witness": foreign}, "JOURNAL_LOST"},
		{"bound with foreign witness", M{"chain_scope": []any{scope.Network, scope.Genesis}, "external_witness": foreign}, "JOURNAL_LOST"},
		{"unreconstructible header", M{"pos": 1, "witness_pos": 1, "write_token_active": false}, "JOURNAL_LOST"},
		{"local drift", M{"external_witness": nil, "witness_pos": 1}, "JOURNAL_FENCED"},
		{"default CAS ahead", M{"witness_pos": 1}, "JOURNAL_FENCED"},
		{"external writer ahead", M{"external_witness": M{"pos": 1, "active_write_token": 1, "journal_id": id, "commitment": j.head.Commitment}}, "JOURNAL_FENCED"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			tc.seed["journal_id"] = id
			if _, got := JournalFromSeed(tc.seed, scope, root); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDraft22ClosurePreservesFirstCause(t *testing.T) {
	j, scope, root := journalTestNew(t)
	sub := M{"subject_kind": "grant", "subject_id": mainGenesis}
	for _, cause := range []string{"SEAL_SPENT", "GRANT_CLOSED"} {
		if got := j.RecordClosure(scope, M{"subject": sub, "cause": cause, "observed_height": 42, "observed_at": 17}, root); got != "" {
			t.Fatal(got)
		}
	}
	if j.Coordinate().Pos != 1 || j.Closure("SEAL_SPENT", sub) == nil || j.Closure("GRANT_CLOSED", sub) != nil {
		t.Fatal("repeated closure changed the original observation")
	}
}
