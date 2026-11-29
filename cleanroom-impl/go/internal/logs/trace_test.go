package logs_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"seallink-cleanroom/internal/logs"
	"seallink-cleanroom/internal/runner"
)

// TestTraceFrames prints the first CHAIN_FRAME_INVALID source location per case (diagnostics).
func TestTraceFrames(t *testing.T) {
	if os.Getenv("TRACE") == "" {
		t.Skip()
	}
	mine := map[string]bool{"log_checkpoint": true, "log_fraud": true, "credential": true, "notary_act": true, "release": true, "artifact_ticket": true}
	for _, f := range []string{"vectors/security-conformance.json", "vectors/refusal-coverage-matrix.json"} {
		for _, c := range runner.LoadSuite(f) {
			if !mine[c.Runner] {
				continue
			}
			if os.Getenv("TRACE") != "all" && !strings.Contains(c.ID, os.Getenv("TRACE")) {
				continue
			}
			var locs []string
			logs.TraceFrames = func(l string) { locs = append(locs, l) }
			out := runner.Run(c)
			logs.TraceFrames = nil
			first := ""
			if len(locs) > 0 {
				first = locs[0] + " .. " + locs[len(locs)-1]
			}
			fmt.Printf("%-75s %-6s %-26s %s\n", c.ID, out.Verdict, out.Refusal, first)
		}
	}
}
