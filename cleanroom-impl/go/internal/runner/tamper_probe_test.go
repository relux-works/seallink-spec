package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/vecutil"
)

var probePath []string
var lastPath string

func flipFirstSig(v any, done *bool) {
	switch m := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if *done {
				return
			}
			if k == "sig" {
				if s, ok := m[k].(string); ok && len(s) >= 2 {
					b := []byte(s)
					if b[len(b)-3] == '0' {
						b[len(b)-3] = '1'
					} else {
						b[len(b)-3] = '0'
					}
					m[k] = string(b)
					*done = true
					lastPath = strings.Join(probePath, ".")
					return
				}
			}
			probePath = append(probePath, k)
			flipFirstSig(m[k], done)
			probePath = probePath[:len(probePath)-1]
		}
	case []any:
		for i, e := range m {
			if *done {
				return
			}
			probePath = append(probePath, fmt.Sprint(i))
			flipFirstSig(e, done)
			probePath = probePath[:len(probePath)-1]
		}
	}
}

// TestProbeSigTamper (opt-in: PROBE=1) flips one hex digit of the first signature found in
// each ADMIT security case and reports which cases still admit (robustness diagnostic).
func TestProbeSigTamper(t *testing.T) {
	if os.Getenv("PROBE") == "" {
		t.Skip()
	}
	cases := LoadSuite("vectors/security-conformance.json")
	tot, ref := 0, 0
	byRunner := map[string][2]int{}
	var still []string
	for _, c := range cases {
		if !strings.HasPrefix(c.ExpVerdict, "ADMIT") {
			continue
		}
		b, _ := json.Marshal(c.Inputs)
		cp := *c
		cp.Inputs = vecutil.Decode(b).(map[string]any)
		done := false
		flipFirstSig(cp.Inputs, &done)
		if !done {
			continue
		}
		out := Run(&cp)
		tot++
		br := byRunner[c.Runner]
		br[1]++
		if out.Verdict == "REFUSE" {
			ref++
			br[0]++
		} else {
			still = append(still, c.Runner+" "+c.ID+" @ "+lastPath)
		}
		byRunner[c.Runner] = br
	}
	fmt.Printf("tampered ADMIT cases: %d, now refused: %d\n", tot, ref)
	for k, v := range byRunner {
		if v[0] != v[1] {
			fmt.Printf("  %s %d/%d\n", k, v[0], v[1])
		}
	}
	for i, s := range still {
		if i < 1000 {
			fmt.Println("  still-admit:", s)
		}
	}
}

// TestProbeAssentSlots (opt-in: PROBE=1) checks whether tampering a guardian assent changes
// the derived slot states (distinguishes unverified from verdict-neutral assents).
func TestProbeAssentSlots(t *testing.T) {
	if os.Getenv("PROBE") == "" {
		t.Skip()
	}
	cases := LoadSuite("vectors/security-conformance.json")
	changed, same := 0, 0
	for _, c := range cases {
		if !strings.HasPrefix(c.ExpVerdict, "ADMIT") {
			continue
		}
		ob, ok := c.Inputs["origin_bundle"].(map[string]any)
		if !ok {
			continue
		}
		ga, _ := ob["guardian_assents"].([]any)
		if len(ga) == 0 {
			continue
		}
		snap := func(in map[string]any) string {
			g := NewCfg(&Case{Inputs: in})
			ctx, code := originRunFor(in, g)
			if ctx == nil {
				return code
			}
			var ks []string
			for k, s := range ctx.Slots {
				ks = append(ks, fmt.Sprintf("%d:%s", k, s.State))
			}
			sort.Strings(ks)
			return code + strings.Join(ks, ",")
		}
		before := snap(c.Inputs)
		b, _ := json.Marshal(c.Inputs)
		in2 := vecutil.Decode(b).(map[string]any)
		done := false
		flipFirstSig(in2["origin_bundle"].(map[string]any)["guardian_assents"], &done)
		after := snap(in2)
		if before == after {
			same++
			fmt.Println("  SAME", c.Runner, c.ID, before)
		} else {
			changed++
		}
	}
	fmt.Printf("assent tamper: slot state changed %d, unchanged %d\n", changed, same)
}

func originRunFor(in map[string]any, g *Cfg) (*origin.Ctx, string) {
	c := &Case{Inputs: in}
	return origin.Run(chain.New(in["chain"]), inMap(c, "origin_bundle"), gateOpts(c, g, CaseJournal(c)))
}
