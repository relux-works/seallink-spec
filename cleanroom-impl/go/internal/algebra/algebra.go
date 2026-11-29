// Package algebra implements the conservative pairwise constraint relation.
package algebra

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"sort"
	"strconv"
	"strings"
)

type obj = map[string]any

var m = protocol.Map
var a = protocol.Array
var s = protocol.String

func integer(v any) int {
	u, ok := protocol.Uint(v)
	if !ok || u > 1<<53-1 {
		return -1
	}
	return int(u)
}
func u64(v any) (uint64, bool) {
	var t string
	switch x := v.(type) {
	case json.Number:
		if integer(x) < 0 {
			return 0, false
		}
		t = x.String()
	case string:
		t = x
	default:
		return 0, false
	}
	n, e := strconv.ParseUint(t, 10, 64)
	return n, e == nil && strconv.FormatUint(n, 10) == t
}
func scalar(v any) bool {
	switch v.(type) {
	case string, bool:
		return true
	}
	return false
}
func op(p obj) (string, any) {
	if len(p) == 1 {
		for k, v := range p {
			return k, v
		}
	}
	return "", nil
}
func valid(k string, v any) bool {
	switch k {
	case "eq":
		return scalar(v)
	case "prefix", "suffix":
		return len([]rune(s(v))) >= 1 && len([]rune(s(v))) <= 512
	case "in", "not_in":
		xs := a(v)
		if len(xs) == 0 || len(xs) > 256 {
			return false
		}
		prev := ""
		for i, x := range xs {
			t, ok := x.(string)
			if !ok || i > 0 && t <= prev {
				return false
			}
			prev = t
		}
		return true
	case "hash_eq":
		b, e := hex.DecodeString(s(v))
		return e == nil && len(b) == 32 && s(v) == hex.EncodeToString(b)
	case "range":
		xs := a(v)
		if len(xs) != 2 {
			return false
		}
		lo, x := u64(xs[0])
		hi, y := u64(xs[1])
		_, l := xs[0].(string)
		_, r := xs[1].(string)
		return x && y && l && r && lo <= hi
	}
	return false
}
func contains(xs []any, v string) bool {
	i := sort.Search(len(xs), func(i int) bool { return s(xs[i]) >= v })
	return i < len(xs) && xs[i] == v
}
func Match(pred obj, arg any) bool {
	k, v := op(pred)
	if !valid(k, v) {
		return false
	}
	t, is := arg.(string)
	switch k {
	case "eq":
		return scalar(arg) && reflect.DeepEqual(arg, v)
	case "in":
		return is && contains(a(v), t)
	case "not_in":
		return is && !contains(a(v), t)
	case "prefix":
		return is && strings.HasPrefix(t, s(v))
	case "suffix":
		return is && strings.HasSuffix(t, s(v))
	case "hash_eq":
		z := sha256.Sum256([]byte(t))
		return is && hex.EncodeToString(z[:]) == s(v)
	case "range":
		u, ok := u64(arg)
		lo, _ := u64(a(v)[0])
		hi, _ := u64(a(v)[1])
		return ok && u >= lo && u <= hi
	}
	return false
}
func Narrows(parent, child obj) bool {
	k, v := op(parent)
	q, z := op(child)
	if !valid(k, v) || !valid(q, z) {
		return false
	}
	switch k {
	case "hash_eq":
		return q == k && v == z
	case "eq":
		return q == k && reflect.DeepEqual(v, z)
	}
	if q == "eq" {
		return Match(parent, z)
	}
	if q == "in" {
		for _, x := range a(z) {
			if !Match(parent, x) {
				return false
			}
		}
		return true
	}
	if q != k {
		return false
	}
	switch k {
	case "not_in":
		for _, x := range a(v) {
			if !contains(a(z), s(x)) {
				return false
			}
		}
		return true
	case "range":
		return Match(parent, a(z)[0]) && Match(parent, a(z)[1])
	case "prefix", "suffix":
		return Match(parent, z)
	}
	return false
}

func Guardian(g, prev obj) string {
	n := integer(g["revision_size"])
	slots := a(g["slots"])
	if n < 1 || n > 32 || len(slots) != n {
		return "WIRE_INTEGER"
	}
	last := 0
	for _, c := range []string{"routine_read", "effect_grant", "contract_assent", "custody_change"} {
		q := m(m(g["quorums"])[c])
		nu, de, mi := integer(q["num"]), integer(q["den"]), integer(q["min"])
		if nu < 1 || nu > de || de > 32 || mi < 1 || mi > n {
			return "WIRE_INTEGER"
		}
		r := (nu*n + de - 1) / de
		if mi > r {
			r = mi
		}
		if r < last {
			return "WIRE_INTEGER"
		}
		last = r
	}
	seen := map[int]bool{}
	for _, v := range slots {
		i := integer(m(v)["slot"])
		if i < 1 || i > n || seen[i] {
			return "WIRE_INTEGER"
		}
		seen[i] = true
	}
	ka, kb := g["disposer_pk"], g["arbiter_pk"]
	ba, _ := wire.Canonical(ka)
	bb, _ := wire.Canonical(kb)
	if bytes.Compare(ba, bb) > 0 {
		ka, kb = kb, ka
	}
	policy := obj{"kind": "branch", "template": "both_of_2", "keys": obj{"a": ka, "b": kb}}
	want, _, e := ledger.Compile(policy)
	if e != nil {
		return "ORIGIN_UNVERIFIED"
	}
	check := func(v any) bool { z, _, e := ledger.Compile(m(v)); return e == nil && bytes.Equal(z, want) }
	if r := m(g["roster_seal"]); r != nil && !check(r["script_policy"]) {
		return "CHAIN_SCRIPT_UNSUPPORTED"
	}
	if v := g["next_roster_policy"]; v != nil && !check(v) {
		return "CHAIN_SCRIPT_UNSUPPORTED"
	}
	used := map[string]bool{}
	out := func(v obj) bool {
		if v == nil {
			return true
		}
		id := s(v["txid"]) + ":" + fmt.Sprint(v["vout"])
		if used[id] {
			return false
		}
		used[id] = true
		return true
	}
	out(m(g["roster_seal"]))
	rot := prev != nil && (!reflect.DeepEqual(prev["disposer_pk"], g["disposer_pk"]) || !reflect.DeepEqual(prev["arbiter_pk"], g["arbiter_pk"]))
	for _, v := range slots {
		sl := m(v)
		if !out(m(sl["vacant_utxo"])) {
			return "ORIGIN_UNVERIFIED"
		}
		if rot && sl["action"] != "new_vacant" {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
		if p := sl["new_vacant_policy"]; p != nil && !check(p) {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
	}
	return ""
}
func Suite(root string, d obj) []protocol.Check {
	actions, readErr := protocol.Read(filepath.Join(root, "registry/actions.json"))
	if readErr != nil {
		return []protocol.Check{{ID: "registry/actions", Err: readErr}}
	}
	mechanical := map[string]bool{}
	for _, rec := range a(actions["actions"]) {
		v := m(rec)
		mechanical[s(v["action"])] = v["mechanical"] == true
	}
	var cs []protocol.Check
	for _, group := range []string{"predicate_matches", "predicate_narrowing", "negative_guardian_consistency_fixtures", "negative_schema_fixtures", "negative_semantic_fixtures"} {
		for _, x := range a(d[group]) {
			f := m(x)
			var got, want any
			switch group {
			case "predicate_matches":
				got = Match(m(f["pred"]), f["arg"])
				want = f["expected"]
			case "predicate_narrowing":
				got = Narrows(m(f["parent"]), m(f["child"]))
				want = f["expected"]
			case "negative_guardian_consistency_fixtures":
				got = Guardian(m(f["guardian_policy"]), m(f["prev_roster"]))
				want = f["expected_refusal"]
			default:
				v := m(f["object"])
				b, err := wire.Canonical(v)
				if err == nil {
					err = wire.Verify(root, b, obj{"enabled_modules": []any{"core"}})
				}
				got = ""
				if err == nil && group == "negative_semantic_fixtures" {
					p := m(v["payload"])
					if _, exists := p["terms_text"]; exists {
						for _, v := range a(p["capabilities"]) {
							if mechanical[s(m(v)["action"])] {
								got = "GRANT_TEXT_FORBIDDEN"
								break
							}
						}
					}
				}
				if err != nil {
					got = err.Error()
				}
				want = f["expected_refusal"]
			}
			r := protocol.Check{ID: s(f["id"])}
			if !reflect.DeepEqual(got, want) {
				r.Err = fmt.Errorf("got %v, want %v", got, want)
			}
			cs = append(cs, r)
		}
	}
	return cs
}
