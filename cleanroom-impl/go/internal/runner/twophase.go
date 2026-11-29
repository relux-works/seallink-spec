package runner

import (
	"encoding/hex"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/wire"
)

func commitOpts(c *Case, v *chain.View) exec.CommitOpts {
	cfg := inMap(c, "executor_cfg")
	o := exec.CommitOpts{ExecutorName: chain.S(cfg, "name"), ExecutorKey: chain.S(cfg, "key"), OverrideGrant: inStr(c, "override_grant_id", "")}
	if v != nil {
		o.Network, o.Genesis = v.Network(), v.Genesis()
	}
	if au, ok := c.Inputs["actual_quota_usage"].(map[string]any); ok {
		o.ActualUsage = au
	}
	return o
}

func init() {
	Register("two_phase_commit", func(c *Case) Outcome {
		g := NewCfg(c)
		j := journal.New(inStr(c, "journal_id", ""))
		req := NewRequest(c, g, j)
		r1 := exec.Verify(req)
		if r1.Verdict != "ADMIT" {
			return Outcome{Verdict: r1.Verdict, Refusal: r1.Code}
		}
		if inBool(c, "retry_before_commit", false) {
			before := len(j.Entries)
			r := exec.Verify(NewRequest(c, g, j))
			if len(j.Entries) != before {
				return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "writes on retry"}
			}
			return Outcome{Verdict: r.Verdict, Refusal: r.Code}
		}
		if v, code := exec.CommitResult(j, inMap(c, "receipt_env"), commitOpts(c, req.V)); v != "ADMIT" {
			return Outcome{Verdict: v, Refusal: code}
		}
		j2, code := j.Restart(!inBool(c, "drop_receipt_blob_on_restart", false))
		if code != "" {
			return Refuse(code)
		}
		before := len(j2.Entries)
		r := exec.Verify(NewRequest(c, g, j2))
		if r.Verdict != "ADMIT" || r.Cached == nil {
			return Outcome{Verdict: r.Verdict, Refusal: r.Code, Detail: "post-restart retry"}
		}
		if len(j2.Entries) != before {
			return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "writes after restart"}
		}
		if want := inStr(c, "expect_cached_receipt_ca", ""); want != "" && hex.EncodeToString(wire.ContentAddr(r.Cached)) != want {
			return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "cached receipt ca"}
		}
		return Admit()
	})
}
