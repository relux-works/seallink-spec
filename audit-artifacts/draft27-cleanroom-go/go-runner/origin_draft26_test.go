package seallink

import "testing"

// The published concurrent-spend row observes the burned seal at the tip.
// Also check the outstanding first proposal immediately after the second spend.
func TestBurnedContinuationPreservesPendingRecovery(t *testing.T) {
	in := originFixture(t, "d17-b03-concurrent-0x0c-while-pending-burns-recovery")
	chain, bundle := Obj(in["chain"]), Obj(in["origin_bundle"])
	w := newOriginWalk(chain, bundle, []string{"core"}, "../../..")
	applyNext := func() {
		t.Helper()
		txid := Str(originOutput(chain, w.seal)["spent_by_txid"])
		tx := Obj(Obj(chain["txs"])[txid])
		if !activeRecord(chain, tx) {
			t.Fatal("expected an active recovery spend")
		}
		if code := w.proposeRecovery(txid, tx, Int(tx["confirmed_height"])); code != "" {
			t.Fatal(code)
		}
	}
	applyNext()
	first := w.pending
	if first == nil || !first.recovery {
		t.Fatal("first recovery did not open")
	}
	applyNext()
	if !w.burned || w.seal.Tx != "" || w.pending != first {
		t.Fatal("a second spend must burn the seal and preserve the original proposal")
	}
}
