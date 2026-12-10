package seallink

import "testing"

func TestDraft26LogHeadPersistence(t *testing.T) {
	const root = "../../.."
	for _, tc := range []struct {
		id          string
		checkAnchor bool
	}{
		{"d21-fix28-log-freeze-exact-hc-allows-rollback-admit", false},
		{"d26-fix05-warm-head-tea-verified-admit", true},
	} {
		t.Run(tc.id, func(t *testing.T) {
			in := originFixture(t, tc.id)
			j, code := JournalFromSeed(Obj(in["journal"]), journalRunnerScope(in), root)
			if code != "" {
				t.Fatal(code)
			}
			cp := Obj(Obj(in["checkpoint"])["payload"])
			lid := Str(cp["log_id"])
			before := j.LogHead(lid)
			if r, _ := VerifyLogCheckpoint(in, []string{"core"}, root, j); r.Verdict != "ADMIT" {
				t.Fatal(r)
			}
			head := j.LogHead(lid)
			if head["checkpoint_txid"] != in["checkpoint_txid"] || Int(head["max_seq"]) != Int(cp["seq"]) {
				t.Fatal("checkpoint was not persisted")
			}
			if tc.checkAnchor {
				if head["tea_verified_at"] != Obj(in["trusted_epoch_anchor"])["checkpoint_state_id"] {
					t.Fatal("missing verified anchor state")
				}
			} else if Int(before["max_seq"]) <= Int(head["max_seq"]) {
				t.Fatal("freeze did not lower the journal head")
			}
		})
	}
}
