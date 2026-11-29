// Package origin implements SPEC-04 origin certificates, guardianship and the
// origin/rebind/end gate.
package origin

import (
	"encoding/json"
	"math/big"

	"seallink-cleanroom/internal/jcs"
)

var classes = []string{"routine_read", "effect_grant", "contract_assent", "custody_change"}

// ClassRank returns the linear rank of a GuardianEventClass.
func ClassRank(c string) int {
	for i, x := range classes {
		if x == c {
			return i
		}
	}
	return -1
}

func num(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

// Required computes required(E) = max(min, ceil(num * size / den)) (SL-ORIG-005).
func Required(q map[string]any, size int64) int64 {
	n, _ := num(q["num"])
	d, _ := num(q["den"])
	mn, _ := num(q["min"])
	if d <= 0 {
		return 1 << 40
	}
	r := new(big.Int).Mul(big.NewInt(n), big.NewInt(size))
	r.Add(r, big.NewInt(d-1))
	r.Div(r, big.NewInt(d))
	c := r.Int64()
	if mn > c {
		return mn
	}
	return c
}

func outpointKey(v any) string {
	m, _ := v.(map[string]any)
	if m == nil {
		return ""
	}
	t, _ := m["txid"].(string)
	vo, _ := m["vout"].(json.Number)
	return t + ":" + string(vo)
}

func canon(v any) string { b, _ := jcs.CanonicalLenient(v); return string(b) }

// BothOf2 returns the canonical both_of_2(a, b) ScriptPolicy object with a < b ordering.
func BothOf2(x, y any) map[string]any {
	a, b := x, y
	if canonKey(b) < canonKey(a) {
		a, b = b, a
	}
	return map[string]any{"kind": "branch", "template": "both_of_2", "keys": map[string]any{"a": a, "b": b}}
}

// EitherOf2 returns either_of_2(a, b) with canonical ordering.
func EitherOf2(x, y any) map[string]any {
	a, b := x, y
	if canonKey(b) < canonKey(a) {
		a, b = b, a
	}
	return map[string]any{"kind": "branch", "template": "either_of_2", "keys": map[string]any{"a": a, "b": b}}
}

// canonKey orders BranchKeySpec values: hex for single keys, canonical JCS for objects.
func canonKey(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return canon(v)
}

// SamePolicy compares two ScriptPolicy values by canonical JCS bytes.
func SamePolicy(a, b any) bool { return canon(a) == canon(b) }

func keySet(v any) map[string]bool {
	out := map[string]bool{}
	switch t := v.(type) {
	case string:
		if len(t) == 66 {
			out[t[2:]] = true
		}
	case map[string]any:
		if pks, ok := t["pks"].([]any); ok {
			for _, p := range pks {
				if s, ok := p.(string); ok && len(s) == 66 {
					out[s[2:]] = true
				}
			}
		}
	}
	return out
}

// DistinctBranchSpecs reports disposer != arbiter with disjoint key sets.
func DistinctBranchSpecs(a, b any) bool {
	if canon(a) == canon(b) {
		return false
	}
	ka, kb := keySet(a), keySet(b)
	for k := range ka {
		if kb[k] {
			return false
		}
	}
	return true
}

// QuorumsOK checks SL-ORIG-016 item 1.
func QuorumsOK(qs map[string]any, size int64) bool {
	prev := int64(-1)
	for _, c := range classes {
		q, _ := qs[c].(map[string]any)
		if q == nil {
			return false
		}
		n, _ := num(q["num"])
		d, _ := num(q["den"])
		mn, _ := num(q["min"])
		if !(1 <= n && n <= d && d <= 32) || !(1 <= mn && mn <= size) {
			return false
		}
		r := Required(q, size)
		if r < prev {
			return false
		}
		prev = r
	}
	return true
}

// SlotsCoverOK checks len(slots) == size and slot numbers == {1..size}.
func SlotsCoverOK(slots []any, size int64) bool {
	if int64(len(slots)) != size {
		return false
	}
	seen := map[int64]bool{}
	for _, s := range slots {
		sm, _ := s.(map[string]any)
		n, ok := num(sm["slot"])
		if !ok || n < 1 || n > size || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

// OriginConsistency enforces SL-ORIG-016 (and SL-ORIG-002 item 4 distinct outpoints)
// over a seallink-origin/1 payload. Returns "" or a refusal code.
func OriginConsistency(p map[string]any) string {
	gp, _ := p["guardian_policy"].(map[string]any)
	nr, _ := p["name_recovery"].(map[string]any)
	if gp != nil {
		if c := GuardianPolicyConsistency(gp, nil); c != "" {
			return c
		}
	}
	// distinct outpoints across all declared seals
	seen := map[string]bool{}
	add := func(v any) bool {
		k := outpointKey(v)
		if k == "" || k == ":" {
			return true
		}
		if seen[k] {
			return false
		}
		seen[k] = true
		return true
	}
	for _, k := range []string{"binding_seal", "status_seal"} {
		if !add(p[k]) {
			return "ORIGIN_UNVERIFIED"
		}
	}
	if gp != nil {
		if !add(gp["roster_seal"]) {
			return "ORIGIN_UNVERIFIED"
		}
	}
	if nr != nil {
		if rs, ok := nr["recovery_seal"]; ok && !add(rs) {
			return "ORIGIN_UNVERIFIED"
		}
	}
	if gp != nil {
		for _, s := range arrOf(gp["slots"]) {
			sm, _ := s.(map[string]any)
			if !add(sm["vacant_utxo"]) {
				return "ORIGIN_UNVERIFIED"
			}
		}
	}
	if nr != nil && nr["mode"] == "dual_party_delayed" {
		if !DistinctBranchSpecs(nr["disposer_pk"], nr["arbiter_pk"]) {
			return "ORIGIN_UNVERIFIED"
		}
		if rs, ok := nr["recovery_seal"].(map[string]any); ok {
			if !SamePolicy(rs["script_policy"], BothOf2(nr["disposer_pk"], nr["arbiter_pk"])) {
				return "CHAIN_SCRIPT_UNSUPPORTED"
			}
		}
	}
	return ""
}

func arrOf(v any) []any { a, _ := v.([]any); return a }

// GuardianPolicyConsistency checks an origin guardian_policy (prev == nil) or a roster
// transition payload against its previous roster state (SL-ORIG-015/016).
func GuardianPolicyConsistency(gp map[string]any, prev map[string]any) string {
	size, _ := num(gp["revision_size"])
	if qs, ok := gp["quorums"].(map[string]any); ok && !QuorumsOK(qs, size) {
		return "WIRE_INTEGER"
	}
	slots := arrOf(gp["slots"])
	if !SlotsCoverOK(slots, size) {
		return "WIRE_INTEGER"
	}
	if prev == nil {
		seen := map[string]bool{}
		for _, s := range slots {
			sm, _ := s.(map[string]any)
			k := outpointKey(sm["vacant_utxo"])
			if seen[k] {
				return "ORIGIN_UNVERIFIED"
			}
			seen[k] = true
		}
	}
	if !DistinctBranchSpecs(gp["disposer_pk"], gp["arbiter_pk"]) {
		return "ORIGIN_UNVERIFIED"
	}
	want := BothOf2(gp["disposer_pk"], gp["arbiter_pk"])
	if rs, ok := gp["roster_seal"].(map[string]any); ok && !SamePolicy(rs["script_policy"], want) {
		return "CHAIN_SCRIPT_UNSUPPORTED"
	}
	if nrp, ok := gp["next_roster_policy"]; ok && !SamePolicy(nrp, want) {
		return "CHAIN_SCRIPT_UNSUPPORTED"
	}
	rotated := prev != nil && (canon(prev["disposer_pk"]) != canon(gp["disposer_pk"]) || canon(prev["arbiter_pk"]) != canon(gp["arbiter_pk"]))
	for _, s := range slots {
		sm, _ := s.(map[string]any)
		act, _ := sm["action"].(string)
		if rotated && (act == "retain_active" || act == "retain_vacant") {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
		if nv, ok := sm["new_vacant_policy"]; ok && !SamePolicy(nv, want) {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
	}
	return ""
}
