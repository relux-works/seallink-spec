package constraints

import (
	"testing"

	"seallink-cleanroom/internal/vecutil"
)

func TestVectors(t *testing.T) {
	d := vecutil.Load("vectors/constraints-and-schemas.json").(map[string]any)
	for _, c := range d["predicate_matches"].([]any) {
		m := c.(map[string]any)
		got := Match(m["pred"].(map[string]any), m["arg"], true)
		if got != m["expected"].(bool) {
			t.Errorf("%s: got %v", m["id"], got)
		}
	}
	for _, c := range d["predicate_narrowing"].([]any) {
		m := c.(map[string]any)
		got := Narrows(m["child"].(map[string]any), m["parent"].(map[string]any))
		if got != m["expected"].(bool) {
			t.Errorf("%s: got %v", m["id"], got)
		}
	}
}
