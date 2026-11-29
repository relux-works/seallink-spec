package services_test

import (
	"encoding/json"
	"testing"

	"seallink-cleanroom/internal/runner"
)

func clone(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[k] = clone(x)
		}
		return m
	case []any:
		a := make([]any, len(t))
		for i, x := range t {
			a[i] = clone(x)
		}
		return a
	}
	return v
}

func flip(s string) string {
	b := []byte(s)
	if b[len(b)-3] == '0' {
		b[len(b)-3] = '1'
	} else {
		b[len(b)-3] = '0'
	}
	return string(b)
}

func get(m any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			mm, _ := m.(map[string]any)
			m = mm[k]
		case int:
			a, _ := m.([]any)
			if k >= len(a) {
				return nil
			}
			m = a[k]
		}
	}
	return m
}

// TestAdmitMutations: every federation / migration ADMIT case refuses once a security-relevant
// input is tampered.
func TestAdmitMutations(t *testing.T) {
	n := 0
	for _, c := range runner.LoadSuite("vectors/security-conformance.json") {
		if (c.Runner != "federation" && c.Runner != "migration") || c.ExpVerdict != "ADMIT" {
			continue
		}
		if out := runner.Run(c); out.Verdict != "ADMIT" {
			continue // baseline failure reported by the conformance run
		}
		type mut struct {
			name string
			f    func(in map[string]any) bool
		}
		sigFlip := func(path ...any) func(in map[string]any) bool {
			return func(in map[string]any) bool {
				s0, _ := get(in, path...).(map[string]any)
				if s0 == nil {
					return false
				}
				s0["sig"] = flip(s0["sig"].(string))
				return true
			}
		}
		muts := []mut{
			{"grant sig", sigFlip("grant", "signatures", "sigs", 0)},
			{"ward approval sig", sigFlip("grant", "guardian_approvals", 0, "signatures", "sigs", 0)},
			{"approval cmd sig", sigFlip("peer_ctx", "approval_command", "signatures", "sigs", 0)},
			{"migration sig", sigFlip("migration", "signatures", "sigs", 0)},
			{"fence sig", sigFlip("export_bundle", "fencing_statement", "signatures", "sigs", 0)},
			{"assent sig", sigFlip("holder_assent", "signatures", "sigs", 0)},
			{"accept sig", sigFlip("dest_accept_stmt", "signatures", "sigs", 0)},
			{"depth", func(in map[string]any) bool { in["operator_min_depth"] = json.Number("100000"); return true }},
		}
		for _, m := range muts {
			cp := *c
			cp.Inputs = clone(c.Inputs).(map[string]any)
			if !m.f(cp.Inputs) {
				continue
			}
			if c.Runner == "migration" && get(c.Inputs, "mode") == "stage" && (m.name == "depth" || m.name == "fence sig") {
				continue // stage mode verifies neither confirmations nor the optional fence statement
			}
			if c.Runner == "migration" && m.name == "depth" {
				if seals, _ := get(c.Inputs, "export_bundle", "fencing_statement", "payload", "subject", "predecessor_grant_seals").([]any); len(seals) == 0 {
					continue // no confirmation-dependent proof in this case
				}
			}
			n++
			if out := runner.Run(&cp); out.Verdict != "REFUSE" {
				t.Errorf("%s: %s tamper admitted (%v)", c.ID, m.name, out)
			}
		}
	}
	t.Logf("mutations applied: %d", n)
}
