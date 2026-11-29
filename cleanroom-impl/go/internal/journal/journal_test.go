package journal

import (
	"os"
	"path/filepath"
	"seallink.audit/go/internal/protocol"
	"strings"
	"testing"
)

func TestJournalVectors(t *testing.T) {
	// Direct journal cases exercise wire size, full replay, damaged predecessors, missing witnesses, and stale writers.
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	for _, suite := range []string{"security-conformance", "refusal-coverage-matrix"} {
		d, e := protocol.Read(filepath.Join(root, "vectors", suite+".json"))
		if e != nil {
			t.Fatal(e)
		}
		for _, v := range a(d["cases"]) {
			c := m(v)
			r := s(c["runner"])
			switch r {
			case "continuity", "replay_journal_tamper", "journal_cas_fence", "journal_entry_wire":
			default:
				continue
			}
			res := Run(root, r, m(c["inputs"]), nil)
			expected := "ADMIT"
			if c["expected_refusal"] != nil {
				expected = "REFUSE"
			}
			if res.Incomplete != "" || res.Verdict != expected || res.Code != s(c["expected_refusal"]) {
				t.Errorf("%v %s got %v/%s/%s, expected %v/%v", c["id"], r, res.Verdict, res.Code, res.Incomplete, expected, c["expected_refusal"])
			}
		}
	}
}
func TestReplicaAndRestart(t *testing.T) {
	// Independent local stores see stale-writer fencing via their shared register. Failed appends cannot advance either head.
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	id := strings.Repeat("11", 32)
	j, e := Open(root, M{"journal_id": id}, nil)
	if e != nil {
		t.Fatal(e)
	}
	n1 := M{"scope": "auth", "nonce": strings.Repeat("22", 32), "invocation_id": strings.Repeat("33", 32), "expires_at": number(100)}
	first := j.Snapshot()
	if e = j.Append("nonce", M{"scope": "unknown"}); e == nil || e.Error() != "WIRE_MEMBER" {
		t.Fatal(e)
	}
	if first["commitment"] != j.Snapshot()["commitment"] {
		t.Fatal("invalid entry advanced store")
	}
	replica := j.Replica()
	replica.Fence()
	if e = j.Append("nonce", n1); e == nil || e.Error() != "JOURNAL_FENCED" {
		t.Fatal(e)
	}
	if e = replica.Append("nonce", n1); e != nil {
		t.Fatal(e)
	}
	restored, e := replica.Restart()
	if e != nil {
		t.Fatal(e)
	}
	if !EquivalentState(replica.Snapshot(), restored.Snapshot()) {
		t.Fatal("validated replay indexes differ")
	}
	// Retaining local bytes but moving the independent witness to another fork is detected.
	damaged := replica.Snapshot()
	damaged["witness_commitment"] = strings.Repeat("88", 32)
	if _, e = Replay(root, damaged, nil); e == nil || e.Error() != "JOURNAL_LOST" {
		t.Fatal(e)
	}
}
