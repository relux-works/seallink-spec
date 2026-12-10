package seallink

import (
	"maps"
	"testing"
)

// SPEC-06 §4 applies the height cutoff to a confirmed grantee spend only
// after the branch, 0x11 commitment and transaction have been attributed.
func TestSingleUseRecoverySpendAttribution(t *testing.T) {
	const root = "../../.."
	for _, tc := range []struct {
		name, want string
		change     func(M, M)
		closes     bool
	}{
		{"matching spend at boundary", "INVOKE_REPLAY", func(in, spend M) {}, false},
		{"issuer spend at boundary", "SEAL_SPENT", func(in, spend M) { Arr(Obj(Arr(spend["inputs"])[0])["witness"])[1] = "01" }, true},
		{"invalid witness at boundary", "SEAL_SPENT", func(in, spend M) { Arr(Obj(Arr(spend["inputs"])[0])["witness"])[0] = "00" }, true},
		{"foreign use transaction", "SEAL_SPENT", func(in, spend M) { in["use_txid"] = Obj(in["chain"])["tip_hash"] }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := originFixture(t, "d19-mc2-su-recovery-boundary-eq")
			ch := Obj(in["chain"])
			spend := Obj(Obj(ch["txs"])[Str(in["use_txid"])])
			tc.change(in, spend)
			j, code := JournalFromSeed(Obj(in["journal"]), journalRunnerScope(in), root)
			if code != "" {
				t.Fatal(code)
			}
			res := invocation(in, nil, root, j)
			if res.Refusal != tc.want {
				t.Fatal(res)
			}
			grant := docPayload(Obj(Arr(Obj(in["bundle"])["grants"])[0]))
			closed := j.Closure("SEAL_SPENT", M{"subject_kind": "grant", "subject_id": contentID(grant)}) != nil
			if closed != tc.closes {
				t.Fatalf("grant closure = %t, want %t", closed, tc.closes)
			}
		})
	}
}

// A stored, authenticated receipt remains readable after attended recovery.
// The same payload re-signed by an unauthorized key still fails before replay.
func TestSingleUseCachedReceiptAfterRecovery(t *testing.T) {
	const root = "../../.."
	d, err := readSuite(root, "trace-03-delegation-pool-single-use")
	if err != nil {
		t.Fatal(err)
	}
	ch := Obj(mergePatch(d["initial_chain_state"], d["confirm_use_tx_patch"]))
	scenario := Obj(d["child_1_trace"])
	in := M{"chain": ch, "executor_cfg": d["station_a_config"], "invocation": fixtureObject(scenario["invocation"]),
		"bundle":        M{"grants": []any{fixtureObject(d["parent_grant"]), fixtureObject(d["child_1_single_use"])}},
		"raw_input_hex": scenario["raw_input_hex"], "use_txid": scenario["use_txid_wrapper"], "actual_quota_usage": scenario["actual_quota_usage"]}
	j, code := NewFencedJournal(Str(d["station_a_journal_id"]), journalRunnerScope(in))
	if code != "" {
		t.Fatal(code)
	}
	if r := invocation(in, nil, root, j); r.Verdict != "ADMIT" {
		t.Fatal(r)
	}
	receipt := fixtureObject(Obj(scenario["step_c_confirmed_execute"])["receipt"])
	if r := journalCommitInput(j, in, receipt, root); r.Verdict != "ADMIT" {
		t.Fatal(r)
	}
	spend := Obj(Obj(ch["txs"])[Str(in["use_txid"])])
	cutoffTime := Int(docPayload(Obj(in["invocation"]))["iat"]) + 1
	j.applyRecoveryBoundary(cutoffTime-7201, Int(spend["confirmed_height"]), cutoffTime)
	before := j.Coordinate()
	if r := invocation(in, nil, root, j); r.Verdict != "ADMIT" || j.Coordinate() != before {
		t.Fatalf("cached: %+v", r)
	}
	wrong := maps.Clone(in)
	wrong["invocation"] = fixtureObject(Obj(scenario["step_d_unauthenticated_replay_rejected"])["invocation"])
	if r := invocation(wrong, nil, root, j); r.Refusal != "WIRE_SIGNATURE" || j.Coordinate() != before {
		t.Fatalf("unauthorized: %+v", r)
	}
}
