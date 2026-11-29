package runner

import (
	"encoding/hex"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/journal"
)

func execOpts(c *Case, g *Cfg) exec.Opts {
	return exec.Opts{Modules: g.Modules, AllowedFido2Origins: g.AllowedFido2Origins, OperatorMinDepth: g.OperatorMinDepth,
		AllowWindowOnly: g.AllowWindowOnly, RequireBracket: g.RequireBracket, TrustedPins: g.TrustedOriginPins,
		MaxHistorySteps: g.MaxHistorySteps, MaxAutomatonSteps: g.MaxAutomatonSteps, PinnedNetwork: g.PinnedNetwork, PinnedGenesis: g.PinnedGenesis}
}

// NewRequest builds an exec.Request from case inputs (shared by several runners).
func NewRequest(c *Case, g *Cfg, j *journal.Journal) *exec.Request {
	r := &exec.Request{V: chain.New(c.Inputs["chain"]), J: j, O: execOpts(c, g), Cfg: inMap(c, "executor_cfg"), Bundle: inMap(c, "bundle"),
		Inv: inMap(c, "invocation"), UseTxid: inStr(c, "use_txid", "")}
	if r.Bundle == nil {
		r.Bundle = map[string]any{}
	}
	if m, ok := c.Inputs["actual_message_meta"].(map[string]any); ok {
		r.ActualMeta, r.HasMeta = m, true
	}
	if s, ok := c.Inputs["raw_message_hex"].(string); ok {
		r.RawMessage, _ = hex.DecodeString(s)
		r.HasRaw = true
	}
	if wr, ok := c.Inputs["write_race"].(string); ok {
		r.WriteRace = wr
	} else if wr, ok := c.Inputs["write_race"].(map[string]any); ok {
		r.WriteRace = chain.S(wr, "mode")
		if r.WriteRace == "" {
			r.WriteRace = chain.S(wr, "kind")
		}
	}
	return r
}

func journalFor(c *Case) *journal.Journal {
	if c.J != nil {
		return c.J
	}
	j := journal.FromDict(inMap(c, "journal"))
	if w := inMap(c, "external_witness"); w != nil && j != nil {
		if id := chain.S(w, "journal_id"); id != "" {
			j.Witness.JournalID = id
		}
		if p, ok := chain.I(w, "pos"); ok {
			j.Witness.Pos = p
		}
		if t, ok := chain.I(w, "active_write_token"); ok {
			j.Witness.WriteToken = t
		}
		if cm := chain.S(w, "commitment"); cm != "" {
			j.Witness.Commitment = cm
		}
	}
	if t, ok := c.Inputs["write_token"]; ok && j != nil {
		if n, ok2 := chain.I(map[string]any{"t": t}, "t"); ok2 {
			j.MyToken = n
		}
	}
	return j
}

func init() {
	Register("invocation", func(c *Case) Outcome {
		g := NewCfg(c)
		j := journalFor(c)
		before := 0
		if j != nil {
			before = len(j.Entries)
		}
		res := exec.Verify(NewRequest(c, g, j))
		out := Outcome{Verdict: res.Verdict, Refusal: res.Code, Detail: res.Detail}
		if res.Verdict != "REFUSE" {
			out.Refusal = ""
		}
		if j != nil {
			if inBool(c, "expect_zero_writes", false) && len(j.Entries) != before {
				return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "writes"}
			}
			if inBool(c, "expect_zero_closures", false) {
				for _, e := range j.Entries[before:] {
					if e["kind"] == "closure" {
						return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "closure written"}
					}
				}
			}
		}
		return out
	})
}
