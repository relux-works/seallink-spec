// Package schema compiles the closed Draft 2020-12 schemas (schemas/*.schema.json,
// conformance/schemas/chainview.schema.json) and exposes Step 8 validation plus a
// schema-path-driven instance walker used by the Step 9b semantic passes.
package schema

import (
	"os"
	"strconv"
	"path/filepath"
	"strings"
	"sync"

	js "github.com/santhosh-tekuri/jsonschema/v6"

	"seallink-cleanroom/internal/vecutil"
)

const Base = "https://seallink.org/releases/v1.0.0-draft.16/"

var (
	mu       sync.Mutex
	compiler *js.Compiler
	cache    = map[string]*js.Schema{}
)

func initCompiler() {
	compiler = js.NewCompiler()
	compiler.DefaultDraft(js.Draft2020)
	root := vecutil.RepoRoot()
	files, _ := filepath.Glob(filepath.Join(root, "schemas", "*.schema.json"))
	files = append(files, filepath.Join(root, "conformance", "schemas", "chainview.schema.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			panic(err)
		}
		doc := vecutil.Decode(b)
		id, _ := doc.(map[string]any)["$id"].(string)
		if err := compiler.AddResource(id, doc); err != nil {
			panic(err)
		}
	}
}

// URL maps a registry-style reference ("schemas/x.schema.json#/$defs/Y") to its absolute URL.
func URL(ref string) string {
	if strings.HasPrefix(ref, "https://") {
		return ref
	}
	return Base + ref
}

// Get compiles (and caches) the schema at ref.
func Get(ref string) (*js.Schema, error) {
	mu.Lock()
	defer mu.Unlock()
	if compiler == nil {
		initCompiler()
	}
	u := URL(ref)
	if s, ok := cache[u]; ok {
		return s, nil
	}
	s, err := compiler.Compile(u)
	if err != nil {
		return nil, err
	}
	cache[u] = s
	return s, nil
}

// MustGet panics on compile error.
func MustGet(ref string) *js.Schema {
	s, err := Get(ref)
	if err != nil {
		panic(err)
	}
	return s
}

// Valid validates v against ref.
func Valid(ref string, v any) bool {
	s, err := Get(ref)
	if err != nil {
		return false
	}
	return s.Validate(v) == nil
}

// DefName extracts "Name" from a location ".../x.schema.json#/$defs/Name".
func DefName(loc string) string {
	i := strings.LastIndex(loc, "#/$defs/")
	if i < 0 {
		return ""
	}
	n := loc[i+len("#/$defs/"):]
	if strings.Contains(n, "/") {
		return ""
	}
	return n
}

// Visit is invoked for every (named $defs schema, instance) pair reached while walking.
type Visit func(def string, file string, inst any, path []string)

func fileOf(loc string) string {
	s := strings.TrimPrefix(loc, Base)
	if i := strings.Index(s, "#"); i >= 0 {
		s = s[:i]
	}
	return s
}

// Walk traverses inst along the applicable subschemas of s. oneOf/anyOf/if branches are
// selected by validation (the instance is assumed Step-8 valid).
func Walk(s *js.Schema, inst any, visit Visit) {
	walk(s, inst, nil, visit, 0)
}

func walk(s *js.Schema, inst any, path []string, visit Visit, depth int) {
	if s == nil || depth > 200 {
		return
	}
	if d := DefName(s.Location); d != "" {
		visit(d, fileOf(s.Location), inst, path)
	}
	if s.Ref != nil {
		walk(s.Ref, inst, path, visit, depth+1)
	}
	for _, a := range s.AllOf {
		walk(a, inst, path, visit, depth+1)
	}
	for _, a := range s.AnyOf {
		if a.Validate(inst) == nil {
			walk(a, inst, path, visit, depth+1)
		}
	}
	for _, a := range s.OneOf {
		if a.Validate(inst) == nil {
			walk(a, inst, path, visit, depth+1)
		}
	}
	if s.If != nil {
		if s.If.Validate(inst) == nil {
			walk(s.Then, inst, path, visit, depth+1)
		} else {
			walk(s.Else, inst, path, visit, depth+1)
		}
	}
	switch t := inst.(type) {
	case map[string]any:
		for k, ds := range s.DependentSchemas {
			if _, ok := t[k]; ok {
				walk(ds, inst, path, visit, depth+1)
			}
		}
		for k, v := range t {
			p := append(append([]string{}, path...), k)
			matched := false
			if ps, ok := s.Properties[k]; ok {
				walk(ps, v, p, visit, depth+1)
				matched = true
			}
			for re, ps := range s.PatternProperties {
				if re.MatchString(k) {
					walk(ps, v, p, visit, depth+1)
					matched = true
				}
			}
			if !matched {
				if as, ok := s.AdditionalProperties.(*js.Schema); ok {
					walk(as, v, p, visit, depth+1)
				}
			}
		}
	case []any:
		for i, v := range t {
			p := append(append([]string{}, path...), "#"+strconv.Itoa(i))
			if i < len(s.PrefixItems) {
				walk(s.PrefixItems[i], v, p, visit, depth+1)
			} else if s.Items2020 != nil {
				walk(s.Items2020, v, p, visit, depth+1)
			} else if its, ok := s.Items.(*js.Schema); ok {
				walk(its, v, p, visit, depth+1)
			} else if arr, ok := s.Items.([]*js.Schema); ok && i < len(arr) {
				walk(arr[i], v, p, visit, depth+1)
			}
		}
	}
}
