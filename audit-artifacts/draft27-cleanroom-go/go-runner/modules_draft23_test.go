package seallink

import (
	"maps"
	"strings"
	"testing"
)

// Exercise every published draft.23 artifact prefix, bearer, and migration
// regression through the module runner, including nested journal assertions.
func TestDraft23ModuleRegressions(t *testing.T) {
	const root = "../../.."
	doc, err := readSecurityCases(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range Arr(doc["cases"]) {
		c := Obj(raw)
		id := Str(c["id"])
		runner := Str(c["runner"])
		if !strings.HasPrefix(id, "d23-") || !(runner == "migration" || runner == "session_lifecycle" || runner == "member_entry_proof" || strings.HasPrefix(id, "d23-fix01-gatekeeper-")) {
			continue
		}
		t.Run(id, func(t *testing.T) {
			got := dispatch(runner, Obj(c["inputs"]), suiteModules(c), root)
			if got.Verdict != c["expected_verdict"] || got.Refusal != Str(c["expected_refusal"]) {
				t.Fatalf("got %+v, want %v %v", got, c["expected_verdict"], c["expected_refusal"])
			}
		})
	}
}

func TestMigrationInventoryNormalization(t *testing.T) {
	for _, item := range []struct {
		path, media string
		allow       bool
	}{
		{"holder/wallet.dat", "text/plain", false},
		{"holder/ID_RSA. ", "text/plain", false},
		{"holder/key.json", " \tAPPLICATION/PKCS8  ; charset=ascii", false},
		{`stuff\..\notes.md`, "text/markdown", false},
		{"holder/keys_summary.txt", "text/plain; charset=utf-8", true},
		{"notes/history-of-private-keys.md", "text/markdown", true},
	} {
		if got := safeInventoryItem(M{"path": item.path, "media_type": item.media}); got != item.allow {
			t.Errorf("%q, %q: got %t, want %t", item.path, item.media, got, item.allow)
		}
	}
}

// A fresh name-recipient manifest makes early writes observable. Seed a
// separate session with the same token and check both journal coordinates.
func TestRejectedNameSessionTokenLeavesManifestUnchanged(t *testing.T) {
	const root = "../../.."
	doc, err := readSecurityCases(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range Arr(doc["cases"]) {
		c := Obj(raw)
		if c["id"] != "d23-fix14-m15-opener-auth-seal-spent-durable-refuse" {
			continue
		}
		base := Obj(c["inputs"])
		in := maps.Clone(base)
		maps.Copy(in, Obj(Arr(base["steps"])[0]))
		token := strings.Repeat("de", 32)
		seed := maps.Clone(Obj(in["journal"]))
		seed["sessions"] = M{tokenHash(token): M{"grant_id": strings.Repeat("a", 64), "slot_binding": "slot:other", "closed": false, "exp": Int(Obj(in["chain"])["now"]) + 3600}}
		scope := journalRunnerScope(in)
		j, code := JournalFromSeed(seed, scope, root, suiteModules(c)...)
		if code != "" {
			t.Fatal(code)
		}
		before := j.Coordinate()
		view := moduleView{chain: Obj(in["chain"]), inputs: in, modules: suiteModules(c), root: root, scope: scope, journal: j}
		got, _ := view.sessionOpen(in, token)
		if got.Refusal != "SESSION_INVALID" || j.Coordinate() != before || j.witness.Read() != before || len(j.manifests) != 0 {
			t.Fatalf("refusal=%v journal=%+v witness=%+v manifests=%d", got, j.Coordinate(), j.witness.Read(), len(j.manifests))
		}
		return
	}
	t.Fatal("missing signed session-open control")
}

func TestMigrationCompromiseRequiresDestinationSignature(t *testing.T) {
	const root = "../../.."
	for _, signed := range []bool{false, true} {
		in := originFixture(t, "d26m-s7-mig-0b-auth-fenced-refuse")
		if !signed {
			delete(in, "dest_accept_stmt")
		}
		modules := []string{"core", "service-migration"}
		scope := journalRunnerScope(in)
		j, code := NewFencedJournal(Str(Obj(in["journal"])["journal_id"]), scope, modules...)
		if code != "" {
			t.Fatal(code)
		}
		view := moduleView{inputs: in, chain: Obj(in["chain"]), modules: modules, root: root, scope: scope, journal: j}
		before := j.Coordinate()
		r := view.migration()
		if r.Refusal != "CRED_ISSUER_CLOSED" || signed != (j.Coordinate().Pos == before.Pos+1) || !signed && j.Coordinate() != before {
			t.Fatalf("destination signature=%t, result=%+v, before=%+v after=%+v", signed, r, before, j.Coordinate())
		}
	}
}
