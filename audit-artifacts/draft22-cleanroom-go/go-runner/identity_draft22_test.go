package seallink

import (
	"maps"
	"testing"
)

func TestRootCancelRequiresLocalContext(t *testing.T) {
	const root = "../../.."
	suite, err := readSuite(root, "security-conformance")
	if err != nil {
		t.Fatal(err)
	}
	var base M
	for _, item := range Arr(suite["cases"]) {
		c := Obj(item)
		if c["id"] == "d21-fix19-root-cancel-admit" {
			base = Obj(c["inputs"])
			break
		}
	}
	if base == nil {
		t.Fatal("missing signed root-cancel control")
	}
	for field, want := range map[string]string{
		"local_host_id": "DEVICE_UNAUTHORIZED", "pending_override": "MANIFEST_MISMATCH",
	} {
		in := maps.Clone(base)
		delete(in, field)
		r := identityEnvelope("statement", in, []string{"core"}, root, nil)
		if r.Refusal != want {
			t.Errorf("omitted %s: got %+v, want %s", field, r, want)
		}
	}
}

// Exercise all six entrypoints named alongside federation in SPEC-07 §3.
// Inspect the independent witness directly, as well as the local head and
// closure index, after submitting each non-authorizing request.
func TestPreAuthJournalCoordinates(t *testing.T) {
	const root = "../../.."
	suite, err := readSuite(root, "security-conformance")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]M{}
	for _, item := range Arr(suite["cases"]) {
		c := Obj(item)
		cases[Str(c["id"])] = c
	}
	for _, tc := range []struct{ runner, id, code string }{
		{"set_entry", "d19-mc2-set-head-sha-mismatch", "MANIFEST_MISMATCH"},
		{"auth_challenge", "d22-fix05-preauth-auth-challenge-unpinned-zero-writes-refuse", "AUTH_KEY_UNPINNED"},
		{"assent", "branch-ward-guardian-wrong-grant-key", "WIRE_SIGNATURE"},
		{"termination", "d7-obj-termination-stranger-signer-refuse", "WIRE_SIGNATURE"},
		{"invocation", "d16-q5-name-recipient-missing-auth-proof-refuse", "AUTH_KEY_UNPINNED"},
		{"session_open", "d17-logic-session-open-by-issuer-refuse", "WIRE_SIGNATURE"},
	} {
		t.Run(tc.runner, func(t *testing.T) {
			c := cases[tc.id]
			if c == nil {
				t.Fatal("missing signed fixture", tc.id)
			}
			in := maps.Clone(Obj(c["inputs"]))
			mods := suiteModules(c)
			if steps := Arr(in["steps"]); len(steps) > 0 {
				maps.Copy(in, Obj(steps[0]))
			}
			j, scope, _ := journalTestNew(t)
			if seed := Obj(in["journal"]); seed != nil {
				var code string
				j, code = JournalFromSeed(seed, scope, root)
				if code != "" {
					t.Fatal(code)
				}
			}
			before, witness, closures := j.Coordinate(), j.witness.Read(), len(j.closures)
			var r Result
			switch tc.runner {
			case "set_entry":
				in["record_head"] = false
				_, r = verifyLiveSetContext(in, mods, root, j, Str(in["set_kind"]), Str(in["owner_name"]), Obj(in["entry_proof"]), Obj(in["owner_manifest"]), true, false)
			case "auth_challenge":
				r = authWithJournal(tc.runner, in, mods, root, j)
			case "assent", "termination":
				r, _ = contractWithAnchor(tc.runner, in, mods, root, nil, j)
			case "invocation":
				r = invocation(in, mods, root, j)
			case "session_open":
				view := moduleView{chain: Obj(in["chain"]), inputs: in, modules: mods, root: root, scope: scope, journal: j}
				r, _ = view.sessionOpen(in, "")
			}
			if r.Verdict != "REFUSE" || r.Refusal != tc.code {
				t.Fatalf("got %+v, want REFUSE %s", r, tc.code)
			}
			if before != j.Coordinate() || witness != j.witness.Read() || len(j.closures) != closures {
				t.Fatal("unauthenticated request changed durable state")
			}
		})
	}
}
