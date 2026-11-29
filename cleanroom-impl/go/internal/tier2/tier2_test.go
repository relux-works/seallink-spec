package tier2_test

import (
	"testing"

	"seallink-cleanroom/internal/runner"
)

// TestTier2NameHistoryVectors runs every tier2_name_history case of
// vectors/security-conformance.json through the registered runner and logs
// the refusal diagnostic of each case.
func TestTier2NameHistoryVectors(t *testing.T) {
	pass, total := 0, 0
	for _, c := range runner.LoadSuite("vectors/security-conformance.json") {
		if c.Runner != "tier2_name_history" {
			continue
		}
		total++
		out := runner.Run(c)
		if runner.Pass(c, out) {
			pass++
			t.Logf("ok   %-68s %s %s | %s", c.ID, out.Verdict, out.Refusal, out.Detail)
		} else {
			t.Errorf("FAIL %s: want (%s,%s) got (%s,%s) %s", c.ID, c.ExpVerdict, c.ExpRefusal, out.Verdict, out.Refusal, out.Detail)
		}
	}
	t.Logf("tier2_name_history %d/%d", pass, total)
	if total != 78 {
		t.Errorf("expected 78 cases, found %d", total)
	}
}
