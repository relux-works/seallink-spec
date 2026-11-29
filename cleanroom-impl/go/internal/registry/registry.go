// Package registry loads the 10 normative SealLink registries (registry/*.json).
package registry

import (
	"encoding/json"
	"sync"

	"seallink-cleanroom/internal/vecutil"
)

type ObjectType struct {
	Type     string
	Signed   bool
	Module   string
	MaxBytes int
	Schema   string
	Raw      map[string]any
}

type Registries struct {
	Types        map[string]*ObjectType
	Refusals     map[string]map[string]any
	Actions      map[string]map[string]any
	Constraints  map[string]any
	Locators     map[string]any
	Crypto       map[string]any
	OpReturn     map[string]any
	KeyRoles     map[string]any
	ServiceTypes map[string]any
	Artifact     map[string]any
}

var (
	once sync.Once
	reg  *Registries
)

func num(v any) int {
	n, _ := v.(json.Number).Int64()
	return int(n)
}

// Get returns the lazily loaded registries.
func Get() *Registries {
	once.Do(func() {
		r := &Registries{Types: map[string]*ObjectType{}, Refusals: map[string]map[string]any{}, Actions: map[string]map[string]any{}}
		ot := vecutil.Load("registry/object-types.json").(map[string]any)
		for _, t := range ot["types"].([]any) {
			m := t.(map[string]any)
			o := &ObjectType{Type: m["type"].(string), Module: m["module"].(string), MaxBytes: num(m["max_bytes"]), Schema: m["schema"].(string), Raw: m}
			o.Signed, _ = m["signed"].(bool)
			r.Types[o.Type] = o
		}
		rc := vecutil.Load("registry/refusal-codes.json").(map[string]any)
		if codes, ok := rc["codes"].([]any); ok {
			for _, c := range codes {
				m := c.(map[string]any)
				r.Refusals[m["code"].(string)] = m
			}
		} else if codes, ok := rc["codes"].(map[string]any); ok {
			for k, c := range codes {
				r.Refusals[k], _ = c.(map[string]any)
			}
		}
		ac := vecutil.Load("registry/actions.json").(map[string]any)
		for _, a := range ac["actions"].([]any) {
			m := a.(map[string]any)
			r.Actions[m["action"].(string)] = m
		}
		r.Constraints = vecutil.Load("registry/constraints.json").(map[string]any)
		r.Locators = vecutil.Load("registry/locator-schemes.json").(map[string]any)
		r.Crypto = vecutil.Load("registry/crypto-algorithms.json").(map[string]any)
		r.OpReturn = vecutil.Load("registry/opreturn-actions.json").(map[string]any)
		r.KeyRoles = vecutil.Load("registry/key-roles.json").(map[string]any)
		r.ServiceTypes = vecutil.Load("registry/service-types.json").(map[string]any)
		r.Artifact = vecutil.Load("registry/artifact-schemes.json").(map[string]any)
		reg = r
	})
	return reg
}

// IsRefusal reports whether code is registered.
func (r *Registries) IsRefusal(code string) bool { _, ok := r.Refusals[code]; return ok }
