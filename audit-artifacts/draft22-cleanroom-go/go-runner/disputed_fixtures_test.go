package seallink

import "testing"

// The fixture omits the scope. Making it explicitly null changes the refusal
// from a bound-partition witness failure to an initial chain-binding failure.
func TestDraft22UnboundJournalFixtureRepairs(t *testing.T) {
	for _, id := range []string{"d19-mc1-inv-unbound-journal-ew-wrong-net", "d19-mc1-inv-unbound-journal-ew-wrong-gen"} {
		t.Run(id, func(t *testing.T) {
			in := originFixture(t, id)
			run := func() Result { return dispatch("invocation", in, []string{"core"}, "../../..") }
			if got := run(); got.Refusal != "JOURNAL_LOST" {
				t.Fatal(got)
			}
			Obj(in["journal"])["chain_scope"] = nil
			if got := run(); got.Refusal != "CHAIN_MISMATCH" {
				t.Fatal(got)
			}
		})
	}
}
