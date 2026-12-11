package seallink

import (
	"strconv"
	"testing"
)

func recoveryTestChain(scope ChainScope, height, time int64) M {
	return M{"network": scope.Network, "genesis": scope.Genesis, "tip_height": height, "tip_hash": journalMainGenesis, "blocks": M{journalMainGenesis: height}, "block_times": M{strconv.FormatInt(height, 10): time}}
}

func TestMultiStepRecoveryFencesOldToken(t *testing.T) {
	seed := M{"journal_id": logTestHash("attended recovery")}
	step := M{"kind": "recovery", "fenced_at": 100, "boundary_height": 123, "boundary_header_time": 7301, "new_write_token": 2, "expect_entries_delta": 1}
	step["chain"] = recoveryTestChain(ChainScope{"main", journalMainGenesis}, 123, 7301)
	retry := journalClone(step)
	retry["want_verdict"], retry["want_refusal"], retry["expect_entries_delta"] = "REFUSE", "WIRE_INTEGER", 0
	input := M{"journal": seed, "steps": []any{step, M{"kind": "replay_restart"}, retry}}
	if r := journalSteps(input, []string{"core"}, "../../.."); r.Verdict != "ADMIT" || r.Detail != "" {
		t.Fatal(r)
	}
}

func TestMultiStepCheckpointPostconditions(t *testing.T) {
	branch := logTestBranch(t, "checkpoint assertions")[:1]
	ch, path := logTestObservedPath(t, branch)
	step := M{"kind": "log_checkpoint", "checkpoint": path[0].Envelope, "checkpoint_txid": path[0].TxID, "chain": ch,
		"expect_peaks_len": 0, "expect_cumulative_entries_count": 1}
	input := M{"journal": M{"journal_id": logTestHash("checkpoint assertions")}, "steps": []any{step}}
	for _, key := range []string{"expect_peaks_len", "expect_cumulative_entries_count"} {
		if r := journalSteps(input, []string{"core"}, "../../.."); r.Verdict != "ADMIT" || r.Detail != "" {
			t.Fatal(r)
		}
		valid := step[key]
		step[key] = 100
		if r := journalSteps(input, []string{"core"}, "../../.."); r.Detail == "" {
			t.Fatalf("ignored %s", key)
		}
		step[key] = valid
	}
}

func TestMultiStepSessionOperations(t *testing.T) {
	const root = "../../.."
	doc, err := readSuite(root, "security-conformance-03-grants-sessions-modules")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range Arr(doc["cases"]) {
		c := Obj(raw)
		if c["id"] != "d7-obj-session-open-full-lifecycle-admit" {
			continue
		}
		in := Obj(c["inputs"])
		published := Arr(in["steps"])
		open, use := Obj(published[1]), Obj(published[2])
		open["executor_cfg"], use["executor_cfg"] = in["executor_cfg"], in["executor_cfg"]
		mods := []string{"core", "bearer-sessions"}
		input := M{"journal": in["journal"], "steps": []any{open}}
		if r := journalSteps(input, mods, root); r.Verdict != "ADMIT" || r.Detail != "" {
			t.Fatal(r)
		}
		// Seed the bearer operation from a verified open using the
		// published lifecycle's deterministic test token.
		seed := journalClone(Obj(in["journal"]))
		scope := journalRunnerScope(in)
		j, code := JournalFromSeed(seed, scope, root, mods...)
		if code != "" {
			t.Fatal(code)
		}
		view := moduleView{inputs: open, chain: Obj(open["chain"]), modules: mods, root: root, journal: j, scope: scope}
		if r, _ := view.sessionOpen(open, Str(use["token"])); r.Verdict != "ADMIT" {
			t.Fatal(r)
		}
		entries := []any{}
		for _, rawEntry := range j.entries {
			entries = append(entries, journalDecode(rawEntry))
		}
		seed["initial_entries"] = entries
		input["journal"], input["steps"] = seed, []any{use}
		if r := journalSteps(input, mods, root); r.Verdict != "ADMIT" || r.Detail != "" {
			t.Fatal(r)
		}
		// MultiStepJournalStep omits the slot_binding carrier. The verifier
		// must not obtain the caller's binding from its own session state.
		delete(use, "slot_binding")
		use["want_verdict"], use["want_refusal"], use["expect_entries_delta"] = "REFUSE", "SESSION_INVALID", 0
		if r := journalSteps(input, []string{"core", "bearer-sessions"}, root); r.Verdict != "ADMIT" || r.Detail != "" {
			t.Fatal(r)
		}
		return
	}
	t.Fatal("missing published session inputs")
}
