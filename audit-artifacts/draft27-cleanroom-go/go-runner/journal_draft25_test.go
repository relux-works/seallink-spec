package seallink

import "testing"

func TestDraft25BearerQuotaWithConsistentOpenSeed(t *testing.T) {
	root := journalTestRoot(t)
	in := originFixture(t, "d25m-l-bearer-extra-count-other-max0-admit")
	seed := Obj(in["journal"])
	body := Obj(Obj(Arr(seed["initial_entries"])[0])["body"])
	if body["request_id"] != body["session_id"] {
		t.Fatal("published open seed violates CL-3")
	}
	mods := []string{"core", "bearer-sessions"}
	if r, _ := ModuleRun("session_lifecycle", in, mods, root); r.Verdict != "ADMIT" {
		t.Fatal(r)
	}
	body["request_id"] = journalMainGenesis
	if r, _ := ModuleRun("session_lifecycle", in, mods, root); r.Refusal != "SESSION_INVALID" && r.Refusal != "JOURNAL_LOST" {
		t.Fatal(r)
	}
}

func TestUnboundedParentMayIntroduceQuota(t *testing.T) {
	in := originFixture(t, "bnd-delegation-exact-ordinal-upper-and-window-bounds-admit")
	p := Obj(Obj(Arr(Obj(in["bundle"])["grants"])[0])["payload"])
	if c := DelegationBudget(p); c != "" {
		t.Fatalf("child introduction on unbounded parent: %q", c)
	}
	cap := Obj(Arr(p["capabilities"])[0])
	cap["quotas"] = Obj(p["delegate"])["pools"]
	if c := DelegationBudget(p); c != "" {
		t.Fatalf("fully backed two-row pool: %q", c)
	}
}

func TestDraft25DelegationRequiresFeasibleAssignment(t *testing.T) {
	q := func(n string) M {
		return M{"kind": "seallink/count", "resource": "library", "unit": "calls", "window": "term", "max": n}
	}
	c := func(n string) M { return M{"action": "mail/read", "target": "library", "quotas": []any{q(n)}} }
	d := M{"pools": []any{q("10")}, "groups": []any{M{"ranges": []any{M{"count": 1}}, "template": M{"capabilities": []any{c("4"), c("6")}}}}}
	if (actionRules{}).conservesQuotaWindows(d, []any{c("6"), c("4")}) {
		t.Fatal("pooled ceilings may not be summed across sibling parent capabilities")
	}
	if !(actionRules{}).conservesQuotaWindows(d, []any{c("4"), c("10")}) {
		t.Fatal("feasible allocation rejected")
	}
	if (actionRules{}).conservesQuotaWindows(d, []any{c("5"), c("5")}) {
		t.Fatal("global pool hides per-capability widening")
	}
}
