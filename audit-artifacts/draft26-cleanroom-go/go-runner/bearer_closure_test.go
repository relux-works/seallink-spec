package seallink

import (
	"maps"
	"testing"
)

// Re-run the same bearer token at the exact compromise cutoff after replaying
// the journal. The final ChainView no longer discloses the compromise break.
func TestBearerCompromiseClosureSurvivesRestart(t *testing.T) {
	const root = "../../.."
	suite, err := readSuite(root, "security-conformance-03-grants-sessions-modules")
	if err != nil {
		t.Fatal(err)
	}
	var base M
	for _, item := range Arr(suite["cases"]) {
		c := Obj(item)
		if c["id"] == "d10-b2-bearer-0x0b-exact-hc-live-and-persisted-refuse" {
			base = Obj(c["inputs"])
			break
		}
	}
	if base == nil {
		t.Fatal("missing bearer compromise fixture")
	}
	steps := Arr(base["steps"])
	input := func(n int) M {
		x := maps.Clone(base)
		maps.Copy(x, Obj(steps[n]))
		return x
	}
	scope := journalRunnerScope(base)
	j, code := JournalFromSeed(Obj(base["journal"]), scope, root, "bearer-sessions")
	if code != "" {
		t.Fatal(code)
	}
	v := moduleView{inputs: input(0), modules: []string{"bearer-sessions"}, scope: scope, journal: j, root: root}
	v.chain = Obj(v.inputs["chain"])
	res, token := v.sessionOpen(v.inputs, "")
	if res.Verdict != "ADMIT" || token == "" {
		t.Fatalf("open: %+v", res)
	}

	live := input(1)
	chain := Obj(live["chain"])
	live["token"] = token
	line := Obj(Obj(chain["names"])["id/alice"])
	updates := Arr(line["updates"])
	u := Obj(updates[len(updates)-1])
	grant := docPayload(Obj(live["grant_env"]))
	issuer := Obj(grant["issuer"])
	key := M{"subject_kind": "role", "role": "grant", "name": issuer["name"], "registration": issuer["registration"], "policy_sha256": objectSHA(issuer["role_policy"])}
	v.inputs, v.chain = live, chain

	// Remove only the published monetary evidence from the private copy.
	// The remaining scalar cannot establish a unique zero-valued output.
	tx := Obj(Obj(chain["txs"])[Str(u["txid"])])
	outputs := Obj(tx["outputs"])
	saved := outputs["1"]
	if Obj(saved)["script_pubkey_hex"] != u["opreturn_hex"] {
		t.Fatal("missing indexed control")
	}
	delete(outputs, "1")
	tx["opreturn_hex"] = u["opreturn_hex"]
	if got := v.bearer(); got.Refusal != "SESSION_INVALID" || j.Closure("CRED_ISSUER_CLOSED", key) != nil {
		t.Fatalf("unproved break admitted or persisted: %+v", got)
	}
	if _, code := nameFrame(chain, u); code != badFrame {
		t.Fatalf("scalar-only break: %q", code)
	}
	// Restore the actual indexed evidence before checking durable closure and replay.
	outputs["1"] = saved
	delete(tx, "opreturn_hex")
	if got := v.bearer(); got.Refusal != "SESSION_INVALID" {
		t.Fatalf("confirmed break: %+v", got)
	}
	closed := j.Closure("CRED_ISSUER_CLOSED", key)
	if closed == nil || !lEqual(Obj(closed["subject"])["cutoff_height"], chain["tip_height"]) {
		t.Fatalf("missing exact-cutoff durable closure: %v", closed)
	}
	restarted, r := journalRestart(j, root)
	if r.Verdict != "ADMIT" {
		t.Fatalf("restart: %+v", r)
	}
	v.inputs = input(2)
	v.inputs["token"] = token
	v.chain, v.journal = Obj(v.inputs["chain"]), restarted
	before := restarted.Coordinate()
	if got := v.bearer(); got.Refusal != "SESSION_INVALID" || restarted.Coordinate() != before {
		t.Fatalf("replayed closure did not prevent a later debit: %+v", got)
	}
}
