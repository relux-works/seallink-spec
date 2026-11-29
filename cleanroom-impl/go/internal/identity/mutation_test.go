package identity_test

import (
	"encoding/json"
	"strings"
	"testing"

	"seallink-cleanroom/internal/runner"
	"seallink-cleanroom/internal/vecutil"
)

var mine = map[string]bool{"auth_challenge": true, "auth_upgrade": true, "owner_command": true, "statement": true,
	"set_entry": true, "cert_entry_proof": true, "member_entry_proof": true}

// clone deep-copies decoded JSON.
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

func admitCases(t *testing.T) []*runner.Case {
	var out []*runner.Case
	for _, c := range runner.LoadSuite("vectors/security-conformance.json") {
		if mine[c.Runner] && c.ExpVerdict == "ADMIT" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatal("no admit cases")
	}
	return out
}

func envKey(r string) string {
	switch r {
	case "auth_challenge":
		return "challenge"
	case "auth_upgrade":
		return "upgrade"
	case "owner_command":
		return "command"
	case "statement", "cert_entry_proof":
		return "statement"
	}
	return ""
}

func proofKey(r string) string {
	switch r {
	case "auth_challenge", "auth_upgrade":
		return "auth_proof"
	case "owner_command":
		return "device_proof"
	case "set_entry":
		return "entry_proof"
	case "cert_entry_proof":
		return "cert_proof"
	case "member_entry_proof":
		return "member_proof"
	}
	return ""
}

func mutate(c *runner.Case, f func(in map[string]any) bool) (*runner.Case, bool) {
	cp := *c
	cp.Inputs = clone(c.Inputs).(map[string]any)
	return &cp, f(cp.Inputs)
}

func flipHex(s string) string {
	b := []byte(s)
	i := len(b) - 3
	if b[i] == '0' {
		b[i] = '1'
	} else {
		b[i] = '0'
	}
	return string(b)
}

// TestAdmitMutations checks that every ADMIT case refuses once a security-relevant input is
// tampered (signature, Merkle sibling, seal depth, nonce consumption).
func TestAdmitMutations(t *testing.T) {
	n := map[string]int{}
	defer func() { t.Logf("mutations applied: %v", n) }()
	for _, c := range admitCases(t) {
		if out := runner.Run(c); out.Verdict != "ADMIT" {
			t.Errorf("%s: baseline %v", c.ID, out)
			continue
		}
		// 1. signature tamper
		if k := envKey(c.Runner); k != "" {
			m, ok := mutate(c, func(in map[string]any) bool {
				env, _ := in[k].(map[string]any)
				sigs, _ := env["signatures"].(map[string]any)
				if sigs == nil {
					ga, _ := env["guardian_approvals"].([]any)
					if len(ga) == 0 {
						return false
					}
					sigs, _ = ga[0].(map[string]any)["signatures"].(map[string]any)
				}
				s0, _ := sigs["sigs"].([]any)[0].(map[string]any)
				s0["sig"] = flipHex(s0["sig"].(string))
				return true
			})
			if ok {
				n["sig"]++
				if out := runner.Run(m); out.Verdict != "REFUSE" {
					t.Errorf("%s: sig tamper admitted (%v)", c.ID, out)
				}
			}
		}
		// 2. Merkle sibling tamper
		if k := proofKey(c.Runner); k != "" {
			m, ok := mutate(c, func(in map[string]any) bool {
				pm, _ := in[k].(map[string]any)
				if pm == nil {
					return false
				}
				st := pm["proof"].(map[string]any)["steps"].([]any)
				s := st[3].(map[string]any)
				s["hash"] = flipHex(s["hash"].(string))
				return true
			})
			if ok {
				n["sibling"]++
				if out := runner.Run(m); out.Verdict != "REFUSE" {
					t.Errorf("%s: sibling tamper admitted (%v)", c.ID, out)
				}
			}
		}
		// 3. seal depth (every case that carries an entry or statement seal)
		raw, _ := json.Marshal(c.Inputs)
		if k := proofKey(c.Runner); (k != "" && c.Runner != "set_entry" && c.Runner != "cert_entry_proof" && c.Inputs[k] != nil) || strings.Contains(string(raw), `"seal":{"script_policy"`) {
			n["depth"]++
			m, _ := mutate(c, func(in map[string]any) bool { in["operator_min_depth"] = json.Number("100000"); return true })
			if out := runner.Run(m); out.Verdict != "REFUSE" {
				t.Errorf("%s: depth 100000 admitted (%v)", c.ID, out)
			}
		}
		// 4. nonce replay / consumption
		switch c.Runner {
		case "auth_challenge", "auth_upgrade":
			m, _ := mutate(c, func(in map[string]any) bool {
				j := in["journal"].(map[string]any)
				for _, r := range j["auth_nonces"].(map[string]any) {
					r.(map[string]any)["used"] = true
				}
				return true
			})
			if out := runner.Run(m); out.Refusal != "AUTH_CHALLENGE_INVALID" {
				t.Errorf("%s: used nonce got %v", c.ID, out)
			}
		case "owner_command":
			m, _ := mutate(c, func(in map[string]any) bool {
				n := in["command"].(map[string]any)["payload"].(map[string]any)["nonce"].(string)
				in["journal"] = map[string]any{"journal_id": strings.Repeat("ab", 32), "nonces": map[string]any{n: strings.Repeat("cd", 32)}}
				return true
			})
			if out := runner.Run(m); out.Refusal != "INVOKE_REPLAY" {
				t.Errorf("%s: replayed nonce got %v", c.ID, out)
			}
		}
	}
}

func init() { _ = vecutil.RepoRoot }
