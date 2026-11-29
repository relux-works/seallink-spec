package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"

	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/tier2"
)

// tier2_name_history (RUNNERS.md §4.5): verify_tier2_name_history_page(...)
// plus the runner-level expectations expect_owner_authored,
// expect_next_cursor_owner_policy, expect_next_header_checkpoint and
// expect_final_owner_policy_is_none.
func init() {
	Register("tier2_name_history", runTier2)
}

func jcsEq(a, b any) bool {
	x, e1 := jcs.CanonicalLenient(a)
	y, e2 := jcs.CanonicalLenient(b)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}

func runTier2(c *Case) Outcome {
	g := NewCfg(c)
	o := &tier2.Options{
		Modules:                        g.Modules,
		PinnedNetwork:                  g.PinnedNetwork,
		PinnedGenesis:                  g.PinnedGenesis,
		ExpectedOwnerPolicy:            inMap(c, "expected_owner_policy"),
		AllowUnresolvedVoluntaryRebind: inBool(c, "allow_unresolved_voluntary_rebind", false),
		MinimumChainwork:               new(big.Int),
	}
	if v, ok := c.Inputs["trusted_checkpoint"]; ok {
		o.HasTrustedCheckpoint = true
		o.TrustedCheckpoint, _ = v.(map[string]any)
		if o.TrustedCheckpoint == nil {
			o.TrustedCheckpoint = map[string]any{}
		}
	}
	if n, ok := c.Inputs["current_time"].(json.Number); ok {
		if t, err := n.Int64(); err == nil {
			o.CurrentTime = &t
		}
	}
	if n, ok := c.Inputs["minimum_chainwork"].(json.Number); ok {
		if _, ok := o.MinimumChainwork.SetString(string(n), 10); !ok {
			return Refuse("TICKET_PROOF_INVALID")
		}
	}
	res, code, why := tier2.VerifyPage(c.Inputs["page"], o)
	if code != "" {
		out := Refuse(code)
		out.Detail = why
		return out
	}
	mismatch := func(format string, a ...any) Outcome {
		return Outcome{Verdict: "EXPECTATION_FAILED", Detail: fmt.Sprintf(format, a...)}
	}
	if v, ok := c.Inputs["expect_owner_authored"].([]any); ok {
		got := make([]any, len(res.OwnerAuthored))
		for i, b := range res.OwnerAuthored {
			got[i] = b
		}
		if !jcsEq(got, v) {
			return mismatch("owner_authored %v != %v", got, v)
		}
	}
	if v, ok := c.Inputs["expect_next_cursor_owner_policy"]; ok && !jcsEq(res.NextCursorOwnerPolicy, v) {
		return mismatch("next_cursor_owner_policy %v != %v", res.NextCursorOwnerPolicy, v)
	}
	if v, ok := c.Inputs["expect_next_header_checkpoint"]; ok && !jcsEq(res.NextHeaderCheckpoint, v) {
		return mismatch("next_header_checkpoint %v != %v", res.NextHeaderCheckpoint, v)
	}
	if inBool(c, "expect_final_owner_policy_is_none", false) && res.FinalOwnerPolicy != nil {
		return mismatch("final_owner_policy %v != None", res.FinalOwnerPolicy)
	}
	return Admit()
}
