package domain

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The published parent and both independently signed counterexamples exercise
// exact pool aggregation and interval aliasing; labels are assertions only.
func TestPublishedDelegationBudget(t *testing.T) {
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	f, er := os.Open(filepath.Join(root, "vectors", "trace-03-delegation-pool-single-use.json"))
	if er != nil {
		t.Fatal(er)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.UseNumber()
	var tr M
	if er = dec.Decode(&tr); er != nil {
		t.Fatal(er)
	}
	o := Run(root, "delegation_budget", M{"grant": obj(tr["parent_grant"])["object"]}, nil)
	if o.Verdict != "ADMIT" || !eq(o.Effects["computed_totals"], obj(tr["r85_aggregate_budget"])["computed_totals"]) {
		t.Fatalf("budget: %+v", o)
	}
	for _, k := range []string{"r85_negative_parent", "r86_negative_parent"} {
		v := obj(tr[k])
		o = Run(root, "delegation_budget", M{"grant": v["object"]}, nil)
		if o.Verdict != "REFUSE" || o.Code != s(v["expected_refusal"]) {
			t.Errorf("%s: %+v", k, o)
		}
	}
}
