package seallink

import "testing"

// SPEC-05 §4.1 fixes the birth height to the root epoch's confirmed first
// checkpoint. Exercise each independently published inconsistent witness,
// followed by the same proof with just that height repaired in memory.
func TestRootHeightWitnessConsistency(t *testing.T) {
	const root = "../../.."
	t.Run("policy anchor", func(t *testing.T) {
		in := originFixture(t, "d19-mc5-sri-cross-handover-tea-admit")
		run := func() Result { return dispatch("notary_act", in, []string{"core"}, root) }
		if got := run(); got.Refusal != logBadFrame {
			t.Fatal(got)
		}
		a := Obj(in["trusted_epoch_anchor"])
		a["log_root_height"] = Obj(Obj(Obj(in["chain"])["txs"])[Str(a["checkpoint_txid"])])["confirmed_height"]
		if got := run(); got.Verdict != "ADMIT" {
			t.Fatal(got)
		}
	})
	t.Run("journal predecessor", func(t *testing.T) {
		in := originFixture(t, "d19-mc5-fraud-target-sid-journal-head-admit")
		run := func() Result { return dispatch("log_fraud", in, []string{"core"}, root) }
		if got := run(); got.Refusal != logBadFrame {
			t.Fatal(got)
		}
		entries := Arr(Obj(in["journal"])["initial_entries"])
		base := Obj(Obj(entries[0])["body"])
		parent := Obj(Obj(entries[1])["body"])
		parent["log_root_height"] = base["log_root_height"]
		if got := run(); got.Verdict != "ADMIT" {
			t.Fatal(got)
		}
	})
}

func TestLogSealSegmentScopesSurviveReplay(t *testing.T) {
	const root = "../../.."
	scope := ChainScope{"main", mainGenesis}
	j, code := NewFencedJournal(logTestHash("segment scopes"), scope)
	if code != "" {
		t.Fatal(code)
	}
	name := "id/test-issuer"
	registration := M{"txid": logTestHash("registration"), "vout": 0}
	add := func(cutoff, floor int64) {
		subject := M{"subject_kind": "log_seal", "name": name, "registration": registration, "cutoff_height": cutoff}
		if floor > 0 {
			subject["min_log_root_height"] = floor
		}
		if code := j.RecordClosure(scope, M{"cause": "CRED_ISSUER_CLOSED", "subject": subject, "observed_at": 1000}, root); code != "" {
			t.Fatal(code)
		}
	}
	add(120, 100)
	add(200, 0)
	snapshot, err := j.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, code := RestoreJournal(snapshot, scope, j.witness, root)
	if code != "" {
		t.Fatal(code)
	}
	for _, state := range []*FencedJournal{j, restored} {
		for _, tc := range []struct{ birth, cutoff int64 }{{99, 200}, {100, 120}} {
			got, _, _ := state.logSealCutoff(name, registration, map[string]bool{"": true}, tc.birth)
			if got != tc.cutoff {
				t.Fatalf("log born at %d: cutoff %d, want %d", tc.birth, got, tc.cutoff)
			}
		}
	}
}
