package schema

import (
	"testing"

	"seallink-cleanroom/internal/registry"
)

func TestCompileAll(t *testing.T) {
	for _, ot := range registry.Get().Types {
		if _, err := Get(ot.Schema); err != nil {
			t.Errorf("%s: %v", ot.Schema, err)
		}
	}
	for _, a := range registry.Get().Actions {
		for _, k := range []string{"args_schema", "result_schema"} {
			if s, ok := a[k].(string); ok {
				if _, err := Get(s); err != nil {
					t.Errorf("%s: %v", s, err)
				}
			}
		}
	}
}
