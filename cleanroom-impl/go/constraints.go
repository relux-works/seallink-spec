package main

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"unicode/utf16"
)

func constraintOp(m map[string]any) (string, any) {
	if len(m) == 1 {
		for k, v := range m {
			return k, v
		}
	}
	return "", nil
}
func constraintOrdered(a []any) bool {
	for i := 1; i < len(a); i++ {
		if slices.Compare(utf16.Encode([]rune(schemaStr(a[i-1]))), utf16.Encode([]rune(schemaStr(a[i])))) >= 0 {
			return false
		}
	}
	return true
}
func constraintMember(a []any, v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}
func constraintRange(arg any, limits []any, allowInteger bool) bool {
	if len(limits) != 2 {
		return false
	}
	lo, a := constraintUint(limits[0])
	hi, b := constraintUint(limits[1])
	v, ok := constraintUint(arg)
	if !ok && allowInteger {
		n := schemaInt(arg)
		if n >= 0 && n <= 9007199254740991 {
			v, ok = uint64(n), true
		}
	}
	return a && b && ok && v >= lo && v <= hi
}
func predicateMatch(pred map[string]any, arg any) bool {
	op, val := constraintOp(pred)
	s, str := arg.(string)
	switch op {
	case "eq":
		switch val.(type) {
		case string, bool:
			return reflect.DeepEqual(arg, val)
		}
	case "in":
		return str && constraintMember(schemaArr(val), arg)
	case "not_in":
		return str && !constraintMember(schemaArr(val), arg)
	case "prefix":
		return str && strings.HasPrefix(s, schemaStr(val))
	case "suffix":
		return str && strings.HasSuffix(s, schemaStr(val))
	case "range":
		return constraintRange(arg, schemaArr(val), true)
	case "hash_eq":
		h := sha256.Sum256([]byte(s))
		return str && hex.EncodeToString(h[:]) == val
	}
	return false
}
func predicateNarrows(child, parent map[string]any) bool {
	cop, c := constraintOp(child)
	op, p := constraintOp(parent)
	if op == "eq" || op == "hash_eq" {
		return cop == op && reflect.DeepEqual(c, p)
	}
	if cop == "eq" {
		_, s := c.(string)
		return s && predicateMatch(parent, c)
	}
	if op == "not_in" && cop == "not_in" || op == "in" && cop == "in" || op == "not_in" && cop == "in" {
		sub, set := schemaArr(c), schemaArr(p)
		if cop == "not_in" {
			sub, set = set, sub
		}
		members := map[string]bool{}
		for _, v := range set {
			members[schemaStr(v)] = true
		}
		for _, v := range sub {
			if members[schemaStr(v)] != (op == cop) {
				return false
			}
		}
		return true
	}
	if cop == "in" && (op == "prefix" || op == "suffix" || op == "range") {
		for _, v := range schemaArr(c) {
			if _, s := v.(string); !s || !predicateMatch(parent, v) {
				return false
			}
		}
		return true
	}
	if op == "range" && cop == "range" {
		limits := schemaArr(c)
		if len(limits) != 2 {
			return false
		}
		lo, a := constraintUint(limits[0])
		hi, b := constraintUint(limits[1])
		return a && b && lo <= hi && constraintRange(limits[0], schemaArr(p), false) && constraintRange(limits[1], schemaArr(p), false)
	}
	return cop == op && (op == "prefix" || op == "suffix") && predicateMatch(parent, c)
}
func quotaTuple(q map[string]any) [4]string {
	return [4]string{schemaStr(q["kind"]), schemaStr(q["resource"]), schemaStr(q["unit"]), schemaStr(q["window"])}
}
func capabilityNarrows(child, parent map[string]any) bool {
	if child["action"] != parent["action"] || child["target"] != parent["target"] {
		return false
	}
	for k, p := range schemaObj(parent["where"]) {
		if !predicateNarrows(schemaObj(schemaObj(child["where"])[k]), schemaObj(p)) {
			return false
		}
	}
	childQuotas := map[[4]string]uint64{}
	for _, x := range schemaArr(child["quotas"]) {
		q := schemaObj(x)
		n, ok := constraintUint(q["max"])
		if !ok {
			return false
		}
		childQuotas[quotaTuple(q)] = n
	}
	for _, x := range schemaArr(parent["quotas"]) {
		q := schemaObj(x)
		key := quotaTuple(q)
		p, ok := constraintUint(q["max"])
		v, found := childQuotas[key]
		if !ok || !found || v > p {
			return false
		}
	}
	return true
}
func constraintCapabilityValid(cap map[string]any) bool {
	a := schemaAction(schemaStr(cap["action"]))
	allowed := schemaObj(a["allowed_where_predicates"])
	for key, p := range schemaObj(cap["where"]) {
		op, val := constraintOp(schemaObj(p))
		if a != nil && !constraintMember(schemaArr(allowed[key]), op) {
			return false
		}
		switch op {
		case "in", "not_in":
			if !constraintOrdered(schemaArr(val)) {
				return false
			}
		case "range":
			r := schemaArr(val)
			if len(r) != 2 || !constraintRange(r[0], r, false) {
				return false
			}
		}
	}
	seen := map[[4]string]bool{}
	for _, x := range schemaArr(cap["quotas"]) {
		k := quotaTuple(schemaObj(x))
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func constraintKeyList(key any) []any {
	if m := schemaObj(key); m != nil {
		return schemaArr(m["pks"])
	}
	return []any{key}
}
func guardianConsistency(policy, prev map[string]any) string {
	size := schemaInt(policy["revision_size"])
	if size < 1 || size > 32 {
		return "WIRE_INTEGER"
	}
	last := int64(0)
	for _, class := range []string{"routine_read", "effect_grant", "contract_assent", "custody_change"} {
		q := schemaObj(schemaObj(policy["quorums"])[class])
		n, d, m := schemaInt(q["num"]), schemaInt(q["den"]), schemaInt(q["min"])
		if n < 1 || n > d || d > 32 || m < 1 || m > size {
			return "WIRE_INTEGER"
		}
		t := max(m, (n*size+d-1)/d)
		if t < last {
			return "WIRE_INTEGER"
		}
		last = t
	}
	slots := schemaArr(policy["slots"])
	if int64(len(slots)) != size {
		return "WIRE_INTEGER"
	}
	seen := map[int64]bool{}
	for _, x := range slots {
		s := schemaInt(schemaObj(x)["slot"])
		if s < 1 || s > size || seen[s] {
			return "WIRE_INTEGER"
		}
		seen[s] = true
	}
	var outpoints = []any{policy["roster_seal"], policy["status_seal"], policy["binding_seal"], policy["recovery_seal"]}
	for _, x := range slots {
		outpoints = append(outpoints, schemaObj(x)["vacant_utxo"])
	}
	type outpoint struct {
		txid string
		vout int64
	}
	used := map[outpoint]bool{}
	for _, o := range outpoints {
		if m := schemaObj(o); m != nil {
			k := outpoint{schemaStr(m["txid"]), schemaInt(m["vout"])}
			if used[k] {
				return "ORIGIN_UNVERIFIED"
			}
			used[k] = true
		}
	}
	for _, a := range constraintKeyList(policy["arbiter_pk"]) {
		if constraintMember(constraintKeyList(policy["disposer_pk"]), a) {
			return "ORIGIN_UNVERIFIED"
		}
	}
	rotated := prev != nil && (!reflect.DeepEqual(prev["disposer_pk"], policy["disposer_pk"]) || !reflect.DeepEqual(prev["arbiter_pk"], policy["arbiter_pk"]))
	for _, x := range slots {
		s := schemaObj(x)
		if rotated && s["action"] != "new_vacant" {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
	}
	return ""
}
func runConstraints(suite map[string]any, record func(string, any, any)) {
	for _, group := range []string{"predicate_matches", "predicate_narrowing", "negative_guardian_consistency_fixtures", "negative_schema_fixtures", "negative_semantic_fixtures"} {
		for _, raw := range schemaArr(suite[group]) {
			c := schemaObj(raw)
			var got, want any
			switch group {
			case "predicate_matches":
				got = predicateMatch(schemaObj(c["pred"]), c["arg"])
				want = c["expected"]
			case "predicate_narrowing":
				got = predicateNarrows(schemaObj(c["child"]), schemaObj(c["parent"]))
				want = c["expected"]
			case "negative_guardian_consistency_fixtures":
				got = guardianConsistency(schemaObj(c["guardian_policy"]), schemaObj(c["prev_roster"]))
				want = c["expected_refusal"]
			default:
				doc := schemaObj(c["object"])
				parsed, code := wireParse(wireJCS(doc))
				if code == "" {
					code = wireTypeGate(parsed, len(wireJCS(parsed)), nil)
				}
				if code == "" {
					code = wireValidate(parsed, nil)
				}
				if code == "" {
					p := schemaObj(doc["payload"])
					if _, text := p["terms_text"]; text {
						for _, x := range schemaArr(p["capabilities"]) {
							if schemaAction(schemaStr(schemaObj(x)["action"]))["mechanical"] == true {
								code = "GRANT_TEXT_FORBIDDEN"
								break
							}
						}
					}
				}
				got, want = code, c["expected_refusal"]
			}
			record(schemaStr(c["id"]), got, want)
		}
	}
}
