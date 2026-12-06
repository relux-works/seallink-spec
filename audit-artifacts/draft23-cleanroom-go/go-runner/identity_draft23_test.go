package seallink

import (
	"maps"
	"testing"
)

func TestPendingOverrideStartAndState(t *testing.T) {
	const root = "../../.."
	in := originFixture(t, "d21-fix19-root-cancel-admit")
	tip := Int(Obj(in["chain"])["tip_height"])
	for _, tc := range []struct {
		name  string
		start int64
		state string
		code  string
	}{
		{"starts now", tip, "pending", ""},
		{"future start", tip + 1, "pending", "MANIFEST_MISMATCH"},
		{"already activated", tip, "activated", "MANIFEST_MISMATCH"},
		{"already cancelled", tip, "cancelled", "MANIFEST_MISMATCH"},
		{"last cancellable block", tip - 1007, "pending", ""},
		{"maturity", tip - 1008, "pending", "INVOKE_TIME_INVALID"},
		{"omitted state defaults to pending", tip, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := maps.Clone(in)
			override := maps.Clone(Obj(in["pending_override"]))
			override["started_height"] = tc.start
			delete(override, "effective_height")
			if tc.state == "" {
				delete(override, "state")
			} else {
				override["state"] = tc.state
			}
			req["pending_override"] = override
			r := identityRun("statement", req, []string{"core"}, root)
			if tc.code == "" && r.Verdict != "ADMIT" || tc.code != "" && (r.Verdict != "REFUSE" || r.Refusal != tc.code) {
				t.Fatalf("unexpected decision: %+v", r)
			}
		})
	}
}
