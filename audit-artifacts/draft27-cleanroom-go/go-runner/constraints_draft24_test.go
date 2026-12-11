package seallink

import (
	"encoding/json"
	"testing"
)

func TestIntegralArgumentPredicateCoercion(t *testing.T) {
	upper := "9007199254740991"
	match := []M{{"eq": upper}, {"in": []any{upper}}, {"not_in": []any{"0100", "42"}}}
	for _, p := range match {
		if !PredicateMatch(p, json.Number(upper)) || !PredicateMatch(p, uint64(1<<53-1)) {
			t.Fatalf("valid uint53 failed %v", p)
		}
		for _, invalid := range []any{nil, true, -1, 1.0, json.Number("1e0"), json.Number("9007199254740992")} {
			if PredicateMatch(p, invalid) {
				t.Errorf("%v matched %T(%v)", p, invalid, invalid)
			}
		}
	}
	if PredicateMatch(M{"eq": "0100"}, 100) || !PredicateMatch(M{"eq": "0100"}, "0100") || !PredicateMatch(M{"eq": true}, true) {
		t.Fatal("failed exact string or boolean comparison")
	}
	if PredicateMatch(M{"prefix": "10"}, 100) || PredicateMatch(M{"suffix": "00"}, 100) {
		t.Fatal("converted numeric input for a string-only operator")
	}
}
