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
	if _, c := g.walkSlot(state, 1, 20); c != originIncomplete || j.Closure("SEAL_SPENT", subject) != nil {
		t.Fatalf("unlinked mempool row affected the journal: %s", c)
	}
	Obj(Arr(tx["inputs"])[0])["prev_vout"] = 0
	got, c := g.walkSlot(state, 1, 20)
	if c != "" || got.state != "halt_pending" || j.Closure("SEAL_SPENT", subject) == nil {
		t.Fatalf("mempool halt: %s, %s", c, got.state)
	}
	delete(out, "spent_by_txid")
	got, c = g.walkSlot(state, 1, 20)
	if c != "" || got.state == "active" {
		t.Fatalf("eviction resurrected guardian: %s, %s", c, got.state)
	}
	if got, c = g.walkSlot(state, 2, 20); c != "" || got.state != "active" {
		t.Fatalf("closure leaked to another slot: %s, %s", c, got.state)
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
