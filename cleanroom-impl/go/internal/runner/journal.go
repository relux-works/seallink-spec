package runner

import (
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/wire"
)

func init() {
	Register("continuity", func(c *Case) Outcome {
		j := journal.FromDict(inMap(c, "journal"))
		return FromCode(j.CheckContinuity())
	})
	Register("replay_journal_tamper", func(c *Case) Outcome {
		var wp *int64
		if _, ok := c.Inputs["witness_pos"]; ok {
			p := inInt(c, "witness_pos", 0)
			wp = &p
		}
		j, code := journal.ReplayPersisted(inStr(c, "journal_id", ""), arrOf(c.Inputs["entries"]), inBool(c, "require_witness", true), wp, inStr(c, "witness_commitment", ""), inBool(c, "write_token_active", true))
		if code != "" {
			return Refuse(code)
		}
		return FromCode(j.CheckContinuity())
	})
	Register("journal_cas_fence", func(c *Case) Outcome {
		// Two replicas share one external CAS witness; replica B fences (token 2), stale A appends.
		a := journal.New(inStr(c, "journal_id", ""))
		b := *a
		b.MyToken = 2
		a.Witness.WriteToken = 2 // B advanced the shared register
		_ = b
		_, code := a.Append("recovery", map[string]any{"fenced_at": journal.Num(1795220000), "prev_write_token": journal.Num(1), "new_write_token": journal.Num(2)})
		return FromCode(code)
	})
	Register("journal_entry_wire", func(c *Case) Outcome {
		j := journal.New(inStr(c, "journal_id", ""))
		e, code := j.Append(inStr(c, "kind", ""), inMap(c, "body"))
		if code != "" {
			return Refuse(code)
		}
		b, _ := jcs.Canonical(e)
		if len(b) > 65536 {
			return Refuse("WIRE_SIZE")
		}
		if inBool(c, "expect_gt_16384", false) && len(b) <= 16384 {
			return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "expected > 16384 bytes"}
		}
		if n := inInt(c, "expect_exact_bytes", 0); n > 0 && int64(len(b)) != n {
			return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "exact bytes"}
		}
		if r := wire.VerifyBytes(b, nil); r.Code != "" {
			return Refuse(r.Code)
		}
		return Admit()
	})
}
