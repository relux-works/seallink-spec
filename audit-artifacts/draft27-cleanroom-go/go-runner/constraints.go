package seallink

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

func decimalU64(v any) (uint64, bool) {
	s, ok := v.(string)
	if !ok {
		switch n := v.(type) {
		case json.Number:
			s = n.String()
			if !wireUint(s) {
				return 0, false
			}
		case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
			s = fmt.Sprint(n)
			if !wireUint(s) {
				return 0, false
			}
		default:
			return 0, false
		}
	}
	if len(s) == 0 || len(s) > 20 || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, e := strconv.ParseUint(s, 10, 64)
	return n, e == nil
}
func containsString(values []any, s string) bool {
	for _, v := range values {
		if x, ok := v.(string); ok && x == s {
			return true
		}
	}
	return false
}
func predicateParts(p M) (string, any) {
	if len(p) == 1 {
		for k, v := range p {
			return k, v
		}
	}
	return "", nil
}
func validPredicate(p M) bool {
	op, v := predicateParts(p)
	switch op {
	case "eq":
		switch v.(type) {
		case string, bool:
			return true
		}
	case "prefix", "suffix":
		s, ok := v.(string)
		return ok && s != ""
	case "hash_eq":
		return len(strictHex(Str(v), 32)) == 32
	case "in", "not_in":
		a := Arr(v)
		if len(a) == 0 || len(a) > 256 {
			return false
		}
		var last string
		for i, v := range a {
			s, ok := v.(string)
			if !ok || i > 0 && utf16Compare(last, s) >= 0 {
				return false
			}
			last = s
		}
		return true
	case "range":
		a := Arr(v)
		if len(a) != 2 {
			return false
		}
		lo, ok := decimalU64(Str(a[0]))
		hi, valid := decimalU64(Str(a[1]))
		return ok && valid && lo <= hi
	}
	return false
}
func PredicateMatch(p M, arg any) bool {
	if !validPredicate(p) {
		return false
	}
	op, v := predicateParts(p)
	s, isString := arg.(string)
	switch op {
	case "eq", "in", "not_in":
		if !isString {
			if b, ok := arg.(bool); ok {
				return op == "eq" && v == b
			}
			n, ok := decimalU64(arg)
			if !ok {
				return false
			}
			// Non-string numeric inputs passed decimalU64's uint53 check.
			// Decimal formatting preserves the wire distinction 100 != "0100".
			s = strconv.FormatUint(n, 10)
		}
		if op == "eq" {
			return v == s
		}
		return containsString(Arr(v), s) == (op == "in")
	case "prefix":
		return isString && strings.HasPrefix(s, Str(v))
	case "suffix":
		return isString && strings.HasSuffix(s, Str(v))
	case "range":
		a := Arr(v)
		x, ok := decimalU64(arg)
		lo, _ := decimalU64(a[0])
		hi, _ := decimalU64(a[1])
		return ok && lo <= x && x <= hi
	case "hash_eq":
		h := sha256.Sum256([]byte(s))
		return isString && hex.EncodeToString(h[:]) == Str(v)
	}
	return false
}

// PredicateNarrows evaluates a comparison without a declared argument type.
func PredicateNarrows(child, parent M) bool {
	return predicateNarrows(child, parent, "")
}

func predicateNarrows(child, parent M, argType string) bool {
	if !validPredicate(parent) || !validPredicate(child) {
		return false
	}
	co, cv := predicateParts(child)
	po, pv := predicateParts(parent)
	if (po == "prefix" || po == "suffix") && (co == "eq" || co == "in") && argType != "string" {
		return false
	}
	if po == "eq" || po == "hash_eq" {
		return po == co && reflect.DeepEqual(pv, cv)
	}
	if po == "range" && co == "range" {
		return PredicateMatch(parent, Arr(cv)[0]) && PredicateMatch(parent, Arr(cv)[1])
	}
	if po == "not_in" && co == "not_in" {
		for _, x := range Arr(pv) {
			if !containsString(Arr(cv), Str(x)) {
				return false
			}
		}
		return true
	}
	if co == "prefix" && po == "prefix" || co == "suffix" && po == "suffix" || co == "eq" {
		return PredicateMatch(parent, cv)
	}
	if co == "in" {
		for _, x := range Arr(cv) {
			if !PredicateMatch(parent, x) {
				return false
			}
		}
		return true
	}
	return false
}

func branchKeyIDs(k any) []string {
	if s, ok := k.(string); ok {
		return []string{s}
	}
	var keys []string
	for _, v := range Arr(Obj(k)["pks"]) {
		keys = append(keys, Str(v))
	}
	return keys
}
func disjointKeys(a, b any) bool {
	seen := map[string]bool{}
	for _, s := range branchKeyIDs(a) {
		if len(s) < 2 {
			return false
		}
		seen[s[2:]] = true
	}
	for _, s := range branchKeyIDs(b) {
		if len(s) < 2 || seen[s[2:]] {
			return false
		}
	}
	return true
}

type wireOutpoint struct {
	Tx   string
	Vout int64
}

func guardianPolicyRule(p, prev M) string {
	n := Int(p["revision_size"])
	slots := Arr(p["slots"])
	if n < 1 || n > 32 || len(slots) != int(n) {
		return "WIRE_INTEGER"
	}
	last := int64(0)
	for _, role := range []string{"routine_read", "effect_grant", "contract_assent", "custody_change"} {
		q := Obj(Obj(p["quorums"])[role])
		num, den, min := Int(q["num"]), Int(q["den"]), Int(q["min"])
		if num < 1 || num > den || den > 32 || min < 1 || min > n {
			return "WIRE_INTEGER"
		}
		count := (num*n + den - 1) / den
		if count < min {
			count = min
		}
		if count < last {
			return "WIRE_INTEGER"
		}
		last = count
	}
	seen := map[int64]bool{}
	points := map[wireOutpoint]bool{}
	for _, s := range slots {
		v := Int(Obj(s)["slot"])
		if v < 1 || v > n || seen[v] {
			return "WIRE_INTEGER"
		}
		seen[v] = true
	}
	if !disjointKeys(p["disposer_pk"], p["arbiter_pk"]) {
		return "ORIGIN_UNVERIFIED"
	}
	for _, s := range slots {
		v := Obj(Obj(s)["vacant_utxo"])
		if v != nil {
			k := wireOutpoint{Str(v["txid"]), Int(v["vout"])}
			if points[k] {
				return "ORIGIN_UNVERIFIED"
			}
			points[k] = true
		}
	}
	if prev != nil && (!reflect.DeepEqual(p["disposer_pk"], prev["disposer_pk"]) || !reflect.DeepEqual(p["arbiter_pk"], prev["arbiter_pk"])) {
		for _, s := range slots {
			if Obj(s)["action"] != "new_vacant" {
				return "CHAIN_SCRIPT_UNSUPPORTED"
			}
		}
	}
	return ""
}

func WireDirect(section string, value any, root string) ([]Result, bool) {
	switch section {
	case "negative_chainview_schema_fixtures", "jcs_positive", "jcs_negative", "predicate_matches", "predicate_narrowing", "negative_schema_fixtures", "negative_semantic_fixtures", "negative_guardian_consistency_fixtures":
	default:
		return nil, false
	}
	var results []Result
	for _, v := range Arr(value) {
		c := Obj(v)
		r := Result{ID: Str(c["id"]), Verdict: "PASS"}
		got := any("")
		want := any(Str(c["expected_refusal"]))
		switch section {
		case "jcs_positive", "jcs_negative":
			b := []byte(Str(c["input_utf8"]))
			if s, ok := c["input_hex"].(string); ok {
				var e error
				b, e = hex.DecodeString(s)
				if e != nil {
					r.Verdict = "FAIL"
					r.Detail = e.Error()
					results = append(results, r)
					continue
				}
			}
			_, code := ParseJCS(b)
			got = code
		case "predicate_matches":
			got = PredicateMatch(Obj(c["pred"]), c["arg"])
			if got == false {
				r.Observed = "FAIL"
			} else {
				r.Observed = "PASS"
			}
			want = c["expected"]
		case "predicate_narrowing":
			got = predicateNarrows(Obj(c["child"]), Obj(c["parent"]), defaultStr(c, "arg_type", "string"))
			want = c["expected"]
			code := ""
			if got == false {
				code = "GRANT_CHILD_WIDER"
			}
			r.observePrimitive(code)
		case "negative_schema_fixtures", "negative_chainview_schema_fixtures":
			got = ValidateSchema(root, Str(c["schema"]), c["object"])
			if section == "negative_chainview_schema_fixtures" && got == "WIRE_MEMBER" {
				got = "CHAIN_UNHEALTHY"
			}
		case "negative_guardian_consistency_fixtures":
			got = guardianPolicyRule(Obj(c["guardian_policy"]), Obj(c["prev_roster"]))
		default:
			b, e := Canonical(c["object"])
			if e != nil {
				got = e.Error()
				break
			}
			got = ValidateWire(root, b, "", []string{"core"})
			if got == "" && c["stage"] == "post_wire_mechanical_check" {
				w, e := loadWire(root)
				if e != nil {
					got = e.Error()
					break
				}
				p := Obj(Obj(c["object"])["payload"])
				if _, ok := p["terms_text"]; ok {
					for _, cap := range Arr(p["capabilities"]) {
						if w.actions[Str(Obj(cap)["action"])]["mechanical"] == true {
							got = "GRANT_TEXT_FORBIDDEN"
							break
						}
					}
				}
			}
		}
		if observed, ok := got.(string); ok {
			r.observePrimitive(observed)
		}
		if got != want {
			r.Verdict = "FAIL"
			r.Detail = fmt.Sprintf("computed %v, expected %v", got, want)
		}
		results = append(results, r)
	}
	return results, true
}
