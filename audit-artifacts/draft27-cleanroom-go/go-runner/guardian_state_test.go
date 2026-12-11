package seallink

import (
	"strings"
	"testing"
)

func TestGuardianHaltPersistsOnlyAuthenticatedOutpoint(t *testing.T) {
	j, scope, root := journalTestNew(t)
	slot := bindingPoint{strings.Repeat("aa", 32), 0}
	spend := strings.Repeat("bb", 32)
	out := M{"spent_by_txid": spend}
	tx := M{"in_mempool": true, "inputs": []any{M{"prev_txid": slot.Tx, "prev_vout": 1}}}
	ch := M{"now": 1234, "tip_height": 20, "txs": M{slot.Tx: M{"outputs": M{"0": out}}, spend: tx}}
	g := wardRoster{id: strings.Repeat("cc", 32), contractCheck: &contractCheck{scope: scope, root: root, chain: ch, journal: j}}
	state := wardSlot{state: "active", point: slot}
	subject := M{"origin_id": g.id, "slot": 1, "subject_kind": "guardian_slot", "outpoint": pointObject(slot)}
	if _, c := g.walkSlot(state, 1, 20, liveSlot); c != originIncomplete || j.Closure("SEAL_SPENT", subject) != nil {
		t.Fatalf("unlinked mempool row affected the journal: %s", c)
	}
	// The normative transcript supplies a confirmed slot, a genuine
	// prevout-bound W spend, its eviction, then the confirmed successor.
	in := originFixture(t, "d19-dec4-guardian-durable-halted-eviction-and-confirmed-vacant")
	j, scope, root = journalTestNew(t)
	for index, raw := range Arr(in["steps"]) {
		step := Obj(raw)
		step["trusted_origin_issuer_pins"] = in["trusted_origin_issuer_pins"]
		step["operator_min_depth"] = in["operator_min_depth"]
		r, _ := VerifyOriginJournal(step, []string{"core"}, root, j)
		if r.Verdict != "ADMIT_WARD" {
			t.Fatalf("step %d (%v): %+v", index, step["label"], r)
		}
	}
}

func TestWardRequiresBoundedCredibleClock(t *testing.T) {
	s := wardStatus{origin: M{"guardian_policy": M{}}, capHeight: -1, majority: 100, chain: M{"credible_utc_interval": []any{85, 99}, "tip_median_time_past": 97}}
	if got := s.phase(nil, 3, true, nil); got != "ward" {
		t.Fatal(got)
	}
	for _, interval := range [][]any{{85, 100}, {99, 85}, {nil, 99}, {-1, 43}} {
		s.chain["credible_utc_interval"] = interval
		if got := s.phase(nil, 3, true, nil); got != "GUARDIAN_TIME_BOUNDARY" {
			t.Fatalf("%v: %s", interval, got)
		}
	}
	s.chain["credible_utc_interval"] = []any{85, 99}
	delete(s.chain, "tip_median_time_past")
	if got := s.phase(nil, 3, true, nil); got != "GUARDIAN_TIME_BOUNDARY" {
		t.Fatal(got)
	}
}

func TestWardValidRosterAndAssent(t *testing.T) {
	root := journalTestRoot(t)
	d, err := readSuite(root, "trace-02-guardian-succession-assent")
	if err != nil {
		t.Fatal(err)
	}
	in := M{"chain": d["chain_state"], "origin_bundle": traceOrigin(d), "trusted_origin_issuer_pins": d["trusted_origin_issuer_pins"], "contract": fixtureObject(d["contract"])}
	for _, v := range Arr(d["assent_verdicts"]) {
		c := Obj(v)
		if c["id"] != "active-successor-guardian-admitted" {
			continue
		}
		in["assent"] = fixtureObject(c["assent"])
		r, _ := contractRun("assent", in, []string{"core"}, root)
		if r.Verdict != "ADMIT" {
			t.Fatalf("verified successor: %+v", r)
		}
		return
	}
	t.Fatal("published successor assent missing")
}

func TestHistoricalGuardianHaltAndRosterCarryOver(t *testing.T) {
	j, scope, root := journalTestNew(t)
	outpoint := bindingPoint{strings.Repeat("aa", 32), 0}
	spend := strings.Repeat("bb", 32)
	id := strings.Repeat("cc", 32)
	s := wardSlot{point: outpoint, state: "active"}
	sub := M{"subject_kind": "guardian_slot", "origin_id": id, "outpoint": pointObject(outpoint)}
	if code := j.RecordClosure(scope, M{"subject": sub, "cause": "SEAL_SPENT", "spend_txid": spend, "observed_at": 10, "observed_height": 17}, root); code != "" {
		t.Fatal(code)
	}
	chain := M{"tip_height": 30, "txs": M{outpoint.Tx: M{"outputs": M{"0": M{"spent_by_txid": spend}}}, spend: M{"confirmed_height": 25}}}
	g := wardRoster{id: id, contractCheck: &contractCheck{in: M{"at_height": 17}, journal: j, scope: scope, root: root, chain: chain}}
	for _, tc := range []struct {
		horizon slotHorizon
		height  int64
		want    string
	}{
		{historicalSlot, 16, "active"}, {historicalSlot, 17, "halted"},
		{rosterSnapshot, 17, "active"},
	} {
		got, code := g.walkSlot(s, 1, tc.height, tc.horizon)
		if code != "" || got.state != tc.want {
			t.Errorf("horizon=%v height=%v state=%v code=%s", tc.horizon, tc.height, got.state, code)
		}
	}
}
