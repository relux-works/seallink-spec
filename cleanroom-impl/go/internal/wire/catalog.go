package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
	schema "github.com/santhosh-tekuri/jsonschema/v5"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

type catalog struct {
	compiler       *schema.Compiler
	refs           map[string]string
	types, actions map[string]obj
	codes          map[string]bool
	loc            obj
	mu             sync.Mutex
	compiled       map[string]*schema.Schema
}

var catalogs sync.Map

func readJSON(path string, v any) error {
	file, e := os.Open(path)
	if e != nil {
		return e
	}
	defer file.Close()
	d := json.NewDecoder(file)
	d.UseNumber()
	return d.Decode(v)
}
func index(rows []any, key string) map[string]obj {
	out := map[string]obj{}
	for _, row := range rows {
		o := m(row)
		out[s(o[key])] = o
	}
	return out
}
func loadCatalog(root string) (*catalog, error) {
	if c, ok := catalogs.Load(root); ok {
		return c.(*catalog), nil
	}
	c := &catalog{compiler: schema.NewCompiler(), refs: map[string]string{}, codes: map[string]bool{}, compiled: map[string]*schema.Schema{}}
	c.compiler.Draft = schema.Draft2020
	c.compiler.LoadURL = func(u string) (io.ReadCloser, error) {
		return nil, fmt.Errorf("offline schema reference not registered: %s", u)
	}
	for _, sub := range []string{"schemas", "conformance/schemas"} {
		files, e := filepath.Glob(filepath.Join(root, sub, "*.schema.json"))
		if e != nil {
			return nil, e
		}
		for _, file := range files {
			b, e := os.ReadFile(file)
			if e != nil {
				return nil, e
			}
			var d struct {
				ID string `json:"$id"`
			}
			if e = json.Unmarshal(b, &d); e != nil {
				return nil, e
			}
			if d.ID == "" {
				return nil, fmt.Errorf("missing $id: %s", file)
			}
			rel := sub + "/" + filepath.Base(file)
			c.refs[rel] = d.ID
			if e = c.compiler.AddResource(d.ID, bytes.NewReader(b)); e != nil {
				return nil, e
			}
		}
	}
	for _, r := range []string{"object-types", "refusal-codes", "locator-schemes", "actions"} {
		var o obj
		if e := readJSON(filepath.Join(root, "registry", r+".json"), &o); e != nil {
			return nil, e
		}
		switch r {
		case "actions":
			c.actions = index(a(o["actions"]), "action")
		case "object-types":
			c.types = index(a(o["types"]), "type")
		case "locator-schemes":
			c.loc = o
		case "refusal-codes":
			for _, v := range a(o["codes"]) {
				c.codes[s(m(v)["code"])] = true
			}
		}
	}
	existing, _ := catalogs.LoadOrStore(root, c)
	return existing.(*catalog), nil
}
func (c *catalog) compile(target string) (*schema.Schema, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sc := c.compiled[target]; sc != nil {
		return sc, nil
	}
	name, frag, has := strings.Cut(target, "#")
	u, ok := c.refs[name]
	if !ok {
		return nil, fmt.Errorf("unregistered local schema path: %s", name)
	}
	if has {
		u += "#" + frag
	}
	sc, e := c.compiler.Compile(u)
	if e != nil {
		return nil, e
	}
	c.compiled[target] = sc
	return sc, nil
}
func ValidateSchema(root, target string, v any) error {
	c, e := loadCatalog(root)
	if e != nil {
		return e
	}
	sc, e := c.compile(target)
	if e != nil {
		return e
	}
	if e = sc.Validate(v); e != nil {
		return fail("WIRE_MEMBER")
	}
	return nil
}

// Visit only applicable schema paths. Opaque maps never acquire key/threshold semantics
// from a member name chosen by their sender. Keys are checked even when not signing.
func visit(sc *schema.Schema, v any, path string, seen map[[2]string]bool, fn func(string, any)) {
	if sc == nil {
		return
	}
	k := [2]string{sc.Location, path}
	if seen[k] {
		return
	}
	seen[k] = true
	if _, f, ok := strings.Cut(sc.Location, "#/$defs/"); ok && !strings.Contains(f, "/") {
		fn(f, v)
	}
	descend := func(t *schema.Schema) { visit(t, v, path, seen, fn) }
	descend(sc.Ref)
	for _, sub := range sc.AllOf {
		descend(sub)
	}
	for _, subs := range [][]*schema.Schema{sc.AnyOf, sc.OneOf} {
		for _, sub := range subs {
			if sub.Validate(v) == nil {
				descend(sub)
			}
		}
	}
	if sc.If != nil {
		if sc.If.Validate(v) == nil {
			descend(sc.Then)
		} else {
			descend(sc.Else)
		}
	}
	switch x := v.(type) {
	case obj:
		for name, y := range x {
			next := path + "/" + strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
			matched := false
			if prop := sc.Properties[name]; prop != nil {
				visit(prop, y, next, seen, fn)
				matched = true
			}
			for re, prop := range sc.PatternProperties {
				if re.MatchString(name) {
					visit(prop, y, next, seen, fn)
					matched = true
				}
			}
			if !matched {
				if additional, ok := sc.AdditionalProperties.(*schema.Schema); ok {
					visit(additional, y, next, seen, fn)
				}
			}
		}
		for key, sub := range sc.DependentSchemas {
			if _, ok := x[key]; ok {
				descend(sub)
			}
		}
	case []any:
		for i, y := range x {
			it := sc.Items2020
			if i < len(sc.PrefixItems) {
				it = sc.PrefixItems[i]
			}
			visit(it, y, path+"/"+strconv.Itoa(i), seen, fn)
		}
	}
}
