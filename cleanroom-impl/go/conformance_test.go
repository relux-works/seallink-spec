package main

import (
	"sort"
	"testing"
)

// Each subtest consumes the unmodified public suite. A mismatch or an unsupported
// operation fails the suite, including when other assertions in the same trace pass.
func TestConformance(t *testing.T) {
	names := make([]string, 0, len(suites))
	for name := range suites {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			s, err := summary(name, suites[name])
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("pass=%d fail=%d", s.Passed, s.Failed)
			for _, failure := range s.Failures {
				t.Error(failure)
			}
		})
	}
}
