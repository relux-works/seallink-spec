// Package constraints implements the 7-predicate Constraint Algebra
// (SPEC-01 §6, SL-WIRE-015/016/017).
package constraints

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"regexp"
	"strings"
)

var uint64Re = regexp.MustCompile(`^(0|[1-9][0-9]{0,19})$`)
var maxU64 = new(big.Int).SetUint64(^uint64(0))

// Uint64Str parses a canonical uint64_str.
func Uint64Str(v any) (*big.Int, bool) {
	s, ok := v.(string)
	if !ok || !uint64Re.MatchString(s) {
		return nil, false
	}
	n, _ := new(big.Int).SetString(s, 10)
	if n.Cmp(maxU64) > 0 {
		return nil, false
	}
	return n, true
}

func uint53(v any) (*big.Int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return nil, false
	}
	b, ok := new(big.Int).SetString(string(n), 10)
	return b, ok
}

func strs(v any) ([]string, bool) {
	a, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(a))
	for _, e := range a {
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func contains(set []string, x string) bool {
	for _, s := range set {
		if s == x {
			return true
		}
	}
	return false
}

// Op returns the single operator name and operand of a predicate.
func Op(pred map[string]any) (string, any) {
	for k, v := range pred {
		return k, v
	}
	return "", nil
}

// Match evaluates predicate pred against argument value v (present == true).
func Match(pred map[string]any, v any, present bool) bool {
	if !present {
		return false // missing constrained argument always fails
	}
	op, operand := Op(pred)
	switch op {
	case "eq":
		switch o := operand.(type) {
		case string:
			s, ok := v.(string)
			return ok && s == o
		case bool:
			b, ok := v.(bool)
			return ok && b == o
		}
		return false
	case "in":
		set, _ := strs(operand)
		s, ok := v.(string)
		return ok && contains(set, s)
	case "not_in":
		set, _ := strs(operand)
		s, ok := v.(string)
		return ok && !contains(set, s)
	case "prefix":
		p, _ := operand.(string)
		s, ok := v.(string)
		return ok && strings.HasPrefix(s, p)
	case "suffix":
		p, _ := operand.(string)
		s, ok := v.(string)
		return ok && strings.HasSuffix(s, p)
	case "range":
		r, _ := operand.([]any)
		if len(r) != 2 {
			return false
		}
		lo, ok1 := Uint64Str(r[0])
		hi, ok2 := Uint64Str(r[1])
		if !ok1 || !ok2 {
			return false
		}
		n, ok := Uint64Str(v)
		if !ok {
			n, ok = uint53(v)
		}
		return ok && lo.Cmp(n) <= 0 && n.Cmp(hi) <= 0
	case "hash_eq":
		h, _ := operand.(string)
		s, ok := v.(string)
		if !ok {
			return false
		}
		d := sha256.Sum256([]byte(s))
		return hex.EncodeToString(d[:]) == h
	}
	return false
}

// childElems returns the string elements of an eq(string) or in(S) child.
func childElems(child map[string]any) ([]string, bool) {
	op, operand := Op(child)
	switch op {
	case "eq":
		s, ok := operand.(string)
		if !ok {
			return nil, false
		}
		return []string{s}, true
	case "in":
		return strs(operand)
	}
	return nil, false
}

// Narrows reports child <= parent under the conservative pairwise table (SL-WIRE-016).
func Narrows(child, parent map[string]any) bool {
	pop, po := Op(parent)
	cop, co := Op(child)
	switch pop {
	case "eq":
		if cop != "eq" {
			return false
		}
		switch p := po.(type) {
		case string:
			c, ok := co.(string)
			return ok && c == p
		case bool:
			c, ok := co.(bool)
			return ok && c == p
		}
		return false
	case "in":
		pset, _ := strs(po)
		switch cop {
		case "in":
			cset, ok := strs(co)
			if !ok {
				return false
			}
			for _, x := range cset {
				if !contains(pset, x) {
					return false
				}
			}
			return true
		case "eq":
			x, ok := co.(string)
			return ok && contains(pset, x)
		}
		return false
	case "not_in":
		pset, _ := strs(po)
		switch cop {
		case "not_in":
			cset, ok := strs(co)
			if !ok {
				return false
			}
			for _, x := range pset {
				if !contains(cset, x) {
					return false
				}
			}
			return true
		case "in":
			cset, ok := strs(co)
			if !ok {
				return false
			}
			for _, x := range cset {
				if contains(pset, x) {
					return false
				}
			}
			return true
		case "eq":
			x, ok := co.(string)
			return ok && !contains(pset, x)
		}
		return false
	case "prefix", "suffix":
		p, _ := po.(string)
		has := strings.HasPrefix
		if pop == "suffix" {
			has = strings.HasSuffix
		}
		if cop == pop {
			c, ok := co.(string)
			return ok && has(c, p)
		}
		elems, ok := childElems(child)
		if !ok {
			return false
		}
		for _, e := range elems {
			if !has(e, p) {
				return false
			}
		}
		return true
	case "range":
		r, _ := po.([]any)
		if len(r) != 2 {
			return false
		}
		lo, _ := Uint64Str(r[0])
		hi, _ := Uint64Str(r[1])
		if lo == nil || hi == nil {
			return false
		}
		if cop == "range" {
			cr, _ := co.([]any)
			if len(cr) != 2 {
				return false
			}
			a, ok1 := Uint64Str(cr[0])
			b, ok2 := Uint64Str(cr[1])
			return ok1 && ok2 && lo.Cmp(a) <= 0 && a.Cmp(b) <= 0 && b.Cmp(hi) <= 0
		}
		elems, ok := childElems(child)
		if !ok {
			return false
		}
		for _, e := range elems {
			n, ok := Uint64Str(e)
			if !ok || lo.Cmp(n) > 0 || n.Cmp(hi) > 0 {
				return false
			}
		}
		return true
	case "hash_eq":
		if cop != "hash_eq" {
			return false
		}
		c, ok := co.(string)
		p, _ := po.(string)
		return ok && c == p
	}
	return false
}

func quotaKey(q map[string]any) string {
	s := func(k string) string { v, _ := q[k].(string); return v }
	return s("kind") + "\x00" + s("resource") + "\x00" + s("unit") + "\x00" + s("window")
}

func windowMode(w string) string {
	if i := strings.IndexByte(w, ':'); i >= 0 {
		return w[:i]
	}
	return w
}

// CapabilityNarrows implements SL-WIRE-017 (child capability C narrows parent P).
func CapabilityNarrows(c, p map[string]any) bool {
	if c["action"] != p["action"] || c["target"] != p["target"] {
		return false
	}
	pw, _ := p["where"].(map[string]any)
	cw, _ := c["where"].(map[string]any)
	for k, pp := range pw {
		cp, ok := cw[k]
		if !ok {
			return false
		}
		cpm, _ := cp.(map[string]any)
		ppm, _ := pp.(map[string]any)
		if !Narrows(cpm, ppm) {
			return false
		}
	}
	pq, _ := p["quotas"].([]any)
	cq, _ := c["quotas"].([]any)
	cmap := map[string]map[string]any{}
	for _, q := range cq {
		qm, _ := q.(map[string]any)
		cmap[quotaKey(qm)] = qm
	}
	pmodes := map[string]string{}
	for _, q := range pq {
		qm, _ := q.(map[string]any)
		cqm, ok := cmap[quotaKey(qm)]
		if !ok {
			return false
		}
		cm, ok1 := Uint64Str(cqm["max"])
		pm, ok2 := Uint64Str(qm["max"])
		if !ok1 || !ok2 || cm.Cmp(pm) > 0 {
			return false
		}
		k, _ := qm["kind"].(string)
		r, _ := qm["resource"].(string)
		u, _ := qm["unit"].(string)
		w, _ := qm["window"].(string)
		pmodes[k+"\x00"+r+"\x00"+u] = windowMode(w)
	}
	// MUST NOT introduce a quota with an incompatible window counting mode.
	for _, q := range cq {
		qm, _ := q.(map[string]any)
		k, _ := qm["kind"].(string)
		r, _ := qm["resource"].(string)
		u, _ := qm["unit"].(string)
		w, _ := qm["window"].(string)
		if m, ok := pmodes[k+"\x00"+r+"\x00"+u]; ok && m != windowMode(w) {
			if _, exact := func() (map[string]any, bool) {
				for _, pqq := range pq {
					pqm, _ := pqq.(map[string]any)
					if quotaKey(pqm) == quotaKey(qm) {
						return pqm, true
					}
				}
				return nil, false
			}(); !exact {
				return false
			}
		}
	}
	return true
}
