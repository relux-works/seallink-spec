package seallink

import "testing"

func TestEpochAnchorPrefixFreeze(t *testing.T) {
	// Combine the observed freeze with the fully presented six-epoch prefix.
	// Its compact anchor alone does not name the affected interior epoch.
	frozen := originFixture(t, "d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse")
	prefix := originFixture(t, "d22-fix04-tea-6epoch-no-ancestors-full-prefix-trap3a-admit")
	frozen["predecessor_chain"] = prefix["predecessor_chain"]
	frozen["trusted_epoch_anchor"] = prefix["trusted_epoch_anchor"]
	frozen["expected_log_id"] = prefix["expected_log_id"]
	got, _ := VerifyLogCheckpoint(frozen, []string{"core"}, "../../..", nil)
	if got.Refusal != "CRED_ISSUER_CLOSED" {
		t.Fatalf("interior freeze across a compact anchor and verified prefix: %+v", got)
	}
}

func TestEpochAnchorInteriorAndEndpoint(t *testing.T) {
	in := originFixture(t, "d22-fix04-tea-6epoch-ancestors-expected-l1-admit")
	anchor := Obj(in["trusted_epoch_anchor"])
	ids := Arr(anchor["ancestor_log_ids"])
	first := ids[0]
	ids[0] = logTestHash("different root")
	got, _ := VerifyLogCheckpoint(in, []string{"core"}, "../../..", nil)
	if got.Refusal != logBadFrame {
		t.Fatalf("wrong first endpoint: %+v", got)
	}
	ids[0], ids[1] = first, anchor["log_id"]
	got, _ = VerifyLogCheckpoint(in, []string{"core"}, "../../..", nil)
	if got.Refusal != logBadFrame {
		t.Fatalf("self included as interior ancestor: %+v", got)
	}
}
