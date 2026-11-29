package runner

import (
	"testing"

	"seallink-cleanroom/internal/vecutil"
)

// TestConformance executes every vector suite under vectors/ and requires 100% (zero skipped:
// every case of the runner-dispatched suites is executed and an unregistered runner or panic
// counts as a failure).
func TestConformance(t *testing.T) {
	for _, s := range AllSuites() {
		s := s
		t.Run(s.Name, func(t *testing.T) {
			var res Result
			if s.Cases != "" {
				res = RunSuite(s.Cases, nil)
				d := vecutil.Load(s.Cases).(map[string]any)
				if n := len(d["cases"].([]any)); res.Total != n {
					t.Fatalf("executed %d of %d cases", res.Total, n)
				}
			} else {
				res = s.Direct()
			}
			if res.Total == 0 {
				t.Fatal("suite executed zero checks")
			}
			for _, f := range res.Failures {
				t.Errorf("FAIL %s", f)
			}
			t.Logf("%s: %d / %d", s.Name, res.Passed, res.Total)
		})
	}
}
