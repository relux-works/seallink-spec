package seallink

import (
	"maps"
	"testing"
)

func TestDraft27NarrowingUsesRegisteredOrLocalArgumentType(t *testing.T) {
	const root = "../../.."
	for _, tc := range []struct {
		action, field string
		allow         bool
	}{
		{"mail/list", "page", false},
		{"agent/guardian-message", "revision", false},
		{"mail/read", "max_bytes", true},
		{"unknown/action", "field", false},
		{"mail/read", "unknown", false},
	} {
		parent := M{"action": tc.action, "target": "slot", "where": M{tc.field: M{"prefix": "1"}}}
		child := M{"action": tc.action, "target": "slot", "where": M{tc.field: M{"in": []any{"10", "11"}}}}
		if got := (actionRules{root, nil}).capNarrows(child, parent); got != tc.allow {
			t.Errorf("%s.%s narrows = %v, want %v", tc.action, tc.field, got, tc.allow)
		}
	}
	in := originFixture(t, "d27-sbug001-string-eq-prefix-narrowing-admit")
	profile := Obj(Obj(Obj(in["executor_cfg"])["action_profiles"])["org.example/paged-read"])
	delete(profile, "arg_types")
	j, code := JournalFromSeed(Obj(in["journal"]), journalRunnerScope(in), root)
	if code != "" {
		t.Fatal(code)
	}
	if r := invocation(in, nil, root, j); r.Refusal != "GRANT_CHILD_WIDER" {
		t.Fatalf("missing local arg_types: %+v", r)
	}
}

func TestDraft27BearerProofAndEpochBeforeRequiredNotary(t *testing.T) {
	const root = "../../.."
	mods := []string{"core", "bearer-sessions"}
	for _, tc := range []string{"control", "missing", "empty", "short", "wrong parent", "wrong leaf", "wrong height"} {
		t.Run(tc, func(t *testing.T) {
			in := originFixture(t, "d26m-s7-bs-req-notary-missing-refuse")
			seed := Obj(in["journal"])
			body := Obj(Obj(Arr(seed["initial_entries"])[0])["body"])
			session := M{"session_id": body["session_id"], "grant_id": body["grant_id"], "exp": body["expires_at"], "slot_binding": body["slot_binding"], "closed": false, "proof_path": body["proof_path"], "root_recent_height": body["root_recent_height"]}
			delete(seed, "initial_entries")
			seed["sessions"] = M{tokenHash(Str(in["token"])): session}
			path := Arr(session["proof_path"])
			if len(path) != 2 {
				t.Fatal("expected a complete delegated path")
			}
			want := "SESSION_INVALID"
			switch tc {
			case "control":
				want = "NOTARY_REQUIRED"
			case "missing":
				delete(session, "proof_path")
			case "empty":
				session["proof_path"] = []any{}
			case "short":
				session["proof_path"] = path[1:]
			case "wrong parent":
				Obj(path[0])["grant_id"] = Obj(path[1])["grant_id"]
			case "wrong leaf":
				Obj(path[1])["grant_id"] = Obj(path[0])["grant_id"]
			case "wrong height":
				session["root_recent_height"] = Int(session["root_recent_height"]) + 1
			}
			if r, _ := ModuleRun("bearer_session", in, mods, root); r.Refusal != want {
				t.Fatalf("%+v, want %s", r, want)
			}
		})
	}
}

func TestDraft27ConcreteExecutorBeforeWindowOnlyPolicy(t *testing.T) {
	in := originFixture(t, "d25m-k-wo-bad-exec-key-refuse")
	in["allow_window_only"] = false
	if r := dispatch("invocation", in, []string{"core"}, "../../.."); r.Refusal != "GRANT_EXECUTOR_MISMATCH" {
		t.Fatal(r)
	}
}

func TestDraft27CloseRechecksCapability(t *testing.T) {
	const root = "../../.."
	base := originFixture(t, "d24-fix12-m10-session-close-after-expiry-plus3600-admit")
	steps := Arr(base["steps"])
	j, code := JournalFromSeed(Obj(base["journal"]), journalRunnerScope(base), root, "bearer-sessions")
	if code != "" {
		t.Fatal(code)
	}
	v := moduleView{journal: j, root: root, scope: journalRunnerScope(base), modules: []string{"core", "bearer-sessions"}}
	for index, raw := range steps {
		in := maps.Clone(base)
		maps.Copy(in, Obj(raw))
		v.inputs, v.chain = in, Obj(in["chain"])
		if index == 0 {
			if r, _ := v.sessionOpen(in, ""); r.Verdict != "ADMIT" {
				t.Fatal(r)
			}
			continue
		}
		before := j.Coordinate()
		cfg := maps.Clone(Obj(in["executor_cfg"]))
		cfg["actions"] = []any{"mail/list"}
		in["executor_cfg"] = cfg
		r, _ := v.sessionOpen(in, "")
		if r.Refusal != "INVOKE_ACTION_DENIED" || j.Coordinate() != before {
			t.Fatalf("close after local configuration changed: %+v", r)
		}
	}
}
