package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// The closed draft.16 vocabulary uses only local, immutable references. No
// schema or URI supplied in a wire object is opened or fetched.
var schemaStore struct {
	sync.Once
	docs            map[string]any
	byType, actions map[string]map[string]any
	refusals        map[string]bool
	locators        map[string]any
}

func schemaObj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func schemaArr(v any) []any          { a, _ := v.([]any); return a }
func schemaStr(v any) string         { s, _ := v.(string); return s }
func schemaInt(v any) int64 {
	switch n := v.(type) {
	case json.Number:
		i, e := n.Int64()
		if e == nil {
			return i
		}
	case int:
		return int64(n)
	case int64:
		return n
	case float64:
		if n == float64(int64(n)) {
			return int64(n)
		}
	}
	return -1
}
func schemaInit() {
	schemaStore.Do(func() {
		schemaStore.docs = map[string]any{}
		schemaStore.byType = map[string]map[string]any{}
		schemaStore.actions = map[string]map[string]any{}
		schemaStore.refusals = map[string]bool{}
		read := func(f string) map[string]any {
			file, e := os.Open(path.Join("../..", f))
			if e != nil {
				panic(e)
			}
			defer file.Close()
			var d map[string]any
			dec := json.NewDecoder(file)
			dec.UseNumber()
			if e := dec.Decode(&d); e != nil {
				panic(e)
			}
			return d
		}
		for _, name := range strings.Fields("common card contract credential grant guardian invocation log manifest name-value origin profile-agent profile-artifact profile-mail runner-contract") {
			f := "schemas/" + name + ".schema.json"
			d := read(f)
			schemaStore.docs[f] = d
			schemaStore.docs[schemaStr(d["$id"])] = d
		}
		f := "conformance/schemas/chainview.schema.json"
		d := read(f)
		schemaStore.docs[f] = d
		schemaStore.docs[schemaStr(d["$id"])] = d
		for _, x := range schemaArr(read("registry/object-types.json")["types"]) {
			m := schemaObj(x)
			schemaStore.byType[schemaStr(m["type"])] = m
		}
		for _, x := range schemaArr(read("registry/actions.json")["actions"]) {
			m := schemaObj(x)
			schemaStore.actions[schemaStr(m["action"])] = m
		}
		for _, x := range schemaArr(read("registry/refusal-codes.json")["codes"]) {
			schemaStore.refusals[schemaStr(schemaObj(x)["code"])] = true
		}
		schemaStore.locators = read("registry/locator-schemes.json")
	})
}
func schemaTypeRecord(t string) map[string]any { schemaInit(); return schemaStore.byType[t] }
func schemaAction(name string) map[string]any  { schemaInit(); return schemaStore.actions[name] }

type schemaUse struct {
	name  string
	value any
}
type schemaEval struct {
	valid bool
	props map[string]bool
	uses  []schemaUse
}

func (s *schemaEval) absorb(r schemaEval, same bool) {
	if same && len(r.props) > 0 {
		if s.props == nil {
			s.props = map[string]bool{}
		}
		for k := range r.props {
			s.props[k] = true
		}
	}
	s.uses = append(s.uses, r.uses...)
}
func (s *schemaEval) mark(k string) {
	if s.props == nil {
		s.props = map[string]bool{}
	}
	s.props[k] = true
}
func schemaResolve(ref, file string) (any, string, string) {
	base, p, _ := strings.Cut(ref, "#")
	if base == "" {
		base = file
	} else if !strings.Contains(base, "://") && file != "" {
		base = path.Join(path.Dir(file), base)
	}
	d := schemaStore.docs[base]
	if id := schemaStr(schemaObj(d)["$id"]); d != nil && id != "" {
		// $id references in this release share a versioned schemas/ namespace.
		if strings.Contains(base, "://") {
			if strings.Contains(base, "/conformance/schemas/") {
				base = "conformance/schemas/" + path.Base(base)
			} else {
				base = "schemas/" + path.Base(base)
			}
		}
	}
	for _, part := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if part != "" {
			d = schemaObj(d)[strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")]
		}
	}
	return d, base, p
}
func schemaCheckRef(ref, file string, v any) schemaEval {
	s, base, p := schemaResolve(ref, file)
	r := schemaCheck(s, base, v)
	if r.valid && base == "schemas/common.schema.json" && strings.HasPrefix(p, "/$defs/") {
		r.uses = append(r.uses, schemaUse{strings.TrimPrefix(p, "/$defs/"), v})
	}
	return r
}
func schemaValid(ref string, value any) bool {
	schemaInit()
	return schemaCheckRef(ref, "", value).valid
}

var schemaPatterns sync.Map

func schemaRegex(p string) *regexp.Regexp {
	if v, ok := schemaPatterns.Load(p); ok {
		return v.(*regexp.Regexp)
	}
	re := regexp.MustCompile(p)
	schemaPatterns.Store(p, re)
	return re
}
func schemaIs(t string, v any) bool {
	switch t {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "null":
		return v == nil
	case "string":
		_, ok := v.(string)
		return ok
	case "integer", "number":
		switch v.(type) {
		case int, int64, json.Number, float64:
			return t == "number" || schemaInt(v) != -1 || fmt.Sprint(v) == "-1"
		}
	}
	return false
}
func schemaBound(s map[string]any, lo, hi string, n int64) bool {
	if v, ok := s[lo]; ok && n < schemaInt(v) {
		return false
	}
	if v, ok := s[hi]; ok && n > schemaInt(v) {
		return false
	}
	return true
}
func schemaCheck(raw any, file string, v any) schemaEval {
	fail := schemaEval{}
	if b, ok := raw.(bool); ok {
		return schemaEval{valid: b}
	}
	s := schemaObj(raw)
	if s == nil {
		return fail
	}
	r := schemaEval{valid: true}
	if key, ok := s["$ref"].(string); ok {
		a := schemaCheckRef(key, file, v)
		if !a.valid {
			return fail
		}
		r.absorb(a, true)
	}
	if t, ok := s["type"]; ok {
		types := schemaArr(t)
		if types == nil {
			types = []any{t}
		}
		matched := false
		for _, ty := range types {
			if schemaIs(schemaStr(ty), v) {
				matched = true
				break
			}
		}
		if !matched {
			return fail
		}
	}
	if c, ok := s["const"]; ok && !reflect.DeepEqual(c, v) {
		return fail
	}
	if a, ok := s["enum"].([]any); ok {
		found := false
		for _, e := range a {
			if reflect.DeepEqual(e, v) {
				found = true
				break
			}
		}
		if !found {
			return fail
		}
	}
	if item, ok := s["not"]; ok && schemaCheck(item, file, v).valid {
		return fail
	}
	for _, kind := range []string{"allOf", "anyOf", "oneOf"} {
		alternatives := schemaArr(s[kind])
		if alternatives == nil {
			continue
		}
		matched := 0
		for _, item := range alternatives {
			a := schemaCheck(item, file, v)
			if a.valid {
				matched++
				r.absorb(a, true)
			} else if kind == "allOf" {
				return fail
			}
		}
		if matched == 0 || kind == "oneOf" && matched != 1 {
			return fail
		}
	}
	if test, ok := s["if"]; ok {
		a := schemaCheck(test, file, v)
		key := "else"
		if a.valid {
			key = "then"
			r.absorb(a, true)
		}
		if sub, ok := s[key]; ok {
			a = schemaCheck(sub, file, v)
			if !a.valid {
				return fail
			}
			r.absorb(a, true)
		}
	}
	switch value := v.(type) {
	case string:
		if !schemaBound(s, "minLength", "maxLength", int64(utf8.RuneCountInString(value))) {
			return fail
		}
		if p, ok := s["pattern"].(string); ok && !schemaRegex(p).MatchString(value) {
			return fail
		}
	case json.Number, int, int64, float64:
		if !schemaBound(s, "minimum", "maximum", schemaInt(v)) {
			return fail
		}
	case []any:
		if !schemaBound(s, "minItems", "maxItems", int64(len(value))) {
			return fail
		}
		if s["uniqueItems"] == true {
			seen := map[string]bool{}
			for _, item := range value {
				b, e := json.Marshal(item)
				if e != nil || seen[string(b)] {
					return fail
				}
				seen[string(b)] = true
			}
		}
		if item, ok := s["items"]; ok {
			for _, x := range value {
				a := schemaCheck(item, file, x)
				if !a.valid {
					return fail
				}
				r.absorb(a, false)
			}
		}
		if item, ok := s["contains"]; ok {
			n := 0
			for _, x := range value {
				a := schemaCheck(item, file, x)
				if a.valid {
					n++
					r.absorb(a, false)
				}
			}
			if n == 0 {
				return fail
			}
		}
	case map[string]any:
		if !schemaBound(s, "minProperties", "maxProperties", int64(len(value))) {
			return fail
		}
		for _, key := range schemaArr(s["required"]) {
			if _, ok := value[schemaStr(key)]; !ok {
				return fail
			}
		}
		for key, needed := range schemaObj(s["dependentRequired"]) {
			if _, ok := value[key]; ok {
				for _, key := range schemaArr(needed) {
					if _, ok := value[schemaStr(key)]; !ok {
						return fail
					}
				}
			}
		}
		props := schemaObj(s["properties"])
		for key, x := range value {
			if item, ok := s["propertyNames"]; ok && !schemaCheck(item, file, key).valid {
				return fail
			}
			sub, ok := props[key]
			if !ok {
				sub, ok = s["additionalProperties"]
			}
			if ok {
				a := schemaCheck(sub, file, x)
				if !a.valid {
					return fail
				}
				r.mark(key)
				r.absorb(a, false)
			}
		}
		if sub, ok := s["unevaluatedProperties"]; ok {
			for key, x := range value {
				if !r.props[key] {
					a := schemaCheck(sub, file, x)
					if !a.valid {
						return fail
					}
					r.mark(key)
					r.absorb(a, false)
				}
			}
		}
	}
	return r
}

func constraintUint(v any) (uint64, bool) {
	s, ok := v.(string)
	if !ok || s == "" || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}
