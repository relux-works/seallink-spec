package seallink

import "testing"

// An explicit null scope is an unbound journal. Omitting scope in a seed
// uses the runner's pinned network and consults the bound witness.
func TestUnboundJournalFixtureScope(t *testing.T) {
	for _, id := range []string{"d19-mc1-inv-unbound-journal-ew-wrong-net", "d19-mc1-inv-unbound-journal-ew-wrong-gen"} {
		t.Run(id, func(t *testing.T) {
			in := originFixture(t, id)
			run := func() Result { return dispatch("invocation", in, []string{"core"}, "../../..") }
			if got := run(); got.Refusal != "CHAIN_MISMATCH" {
				t.Fatal(got)
			}
			delete(Obj(in["journal"]), "chain_scope")
			if got := run(); got.Refusal != "JOURNAL_LOST" {
				t.Fatal(got)
			}
		})
	}
}
