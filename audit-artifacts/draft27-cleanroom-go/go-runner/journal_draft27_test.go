package seallink

import "testing"

// A zero-meter halt still reserves each named quota. Each corresponding
// terminal line releases the halt slot and keeps the quota balance at zero.
func TestZeroHaltSettlementReconstruction(t *testing.T) {
	const root = "../../.."
	for _, id := range []string{
		"d26m-s7-zd-halt-refused-settlement-releases-starts-admit",
		"d26m-s7-zd-halt-refused-settlement-releases-starts-and-duration-admit",
		"d26m-s12g-inv-dur-halt-refused-refund-admit",
	} {
		t.Run(id, func(t *testing.T) {
			in := originFixture(t, id)
			seed := Obj(in["journal"])
			scope := journalRunnerScope(in)
			j, code := JournalFromSeed(seed, scope, root, "core")
			if code != "" {
				t.Fatal(code)
			}
			if result := invocation(in, []string{"core"}, root, j); result.Verdict != "ADMIT" {
				t.Fatal(result)
			}

			entries := Arr(seed["initial_entries"])
			body := Obj(Obj(entries[1])["body"])
			lines := Arr(body["settlements"])
			if len(lines) == 0 {
				t.Fatal("expected a settled reservation")
			}
			verifyLost := func(name string, changed []any) {
				t.Helper()
				body["settlements"] = changed
				if _, code := JournalFromSeed(seed, scope, root, "core"); code != "JOURNAL_LOST" {
					t.Errorf("%s: got %q, want JOURNAL_LOST", name, code)
				}
			}
			verifyLost("missing line", lines[1:])
			verifyLost("duplicate line", append(append([]any{}, lines...), lines[0]))
			wrongAccount := journalClone(Obj(lines[0]))
			wrongAccount["grant_id"] = journalHash("unreserved grant")
			verifyLost("substituted account", append([]any{wrongAccount}, lines[1:]...))
			wrongAmount := journalClone(Obj(lines[0]))
			wrongAmount["released"] = "1"
			verifyLost("credit for zero reservation", append([]any{wrongAmount}, lines[1:]...))
		})
	}
}

// ReserveInvocation rechecks the boundary under the journal lock. It must
// return the same refusal as the earlier verification of the confirmed spend.
func TestRecoverySpendRecheckAtReservation(t *testing.T) {
	j, scope, root := journalTestNew(t)
	j.applyRecoveryBoundary(1, 101, 7205)
	leaf := M{"revocation": M{"kind": "single_use"}}
	inv := M{"action": "mail/read", "iat": 7205, "exp": 7300, "nonce": journalHash("nonce")}
	txid := journalHash("0x11 transaction")
	chain := M{"now": 7205, "txs": M{txid: M{"confirmed_height": 101}}}
	before := j.Coordinate()
	result := j.ReserveInvocation(scope, inv, leaf, nil, nil, nil, nil, chain, M{"use_txid": txid}, root)
	if result.Refusal != "SEAL_SPENT" || j.Coordinate() != before {
		t.Fatal(result)
	}
}
