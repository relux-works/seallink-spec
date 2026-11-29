package runner

import (
	"encoding/hex"
	"strconv"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

// subCase merges top-level inputs (minus step lists) with step fields.
func subCase(c *Case, step map[string]any, runner string, j *journal.Journal) *Case {
	in := map[string]any{}
	for k, v := range c.Inputs {
		switch k {
		case "steps", "pre_restart_steps", "post_restart_steps", "check_balances", "expect_head_commitment":
			continue
		}
		in[k] = v
	}
	for k, v := range step {
		in[k] = v
	}
	return &Case{ID: c.ID + "/" + chain.S(step, "label"), Runner: runner, Module: c.Module, Inputs: in, J: j}
}

func closuresCount(j *journal.Journal) int { return len(j.Closures) }

// runInvocationStep executes one invocation step (+ optional commit) on a shared journal.
func runInvocationStep(sc *Case, j *journal.Journal) Outcome {
	g := NewCfg(sc)
	req := NewRequest(sc, g, j)
	r := exec.Verify(req)
	out := Outcome{Verdict: r.Verdict, Refusal: r.Code}
	if r.Verdict == "ADMIT" && r.Cached == nil {
		if env := inMap(sc, "receipt_env"); env != nil {
			if v, code := exec.CommitResult(j, env, commitOpts(sc, req.V)); v != "ADMIT" {
				return Outcome{Verdict: v, Refusal: code, Detail: "commit"}
			}
		}
	}
	if want := inStr(sc, "expect_cached_receipt_ca", ""); want != "" {
		if r.Cached == nil || hex.EncodeToString(wire.ContentAddr(r.Cached)) != want {
			return post("cached receipt")
		}
	}
	return out
}

// runSteps executes a list of steps; returns failure outcome or nil.
func runSteps(c *Case, steps []any, j **journal.Journal, defaultKind string) *Outcome {
	for _, x := range steps {
		st, _ := x.(map[string]any)
		kind := chain.S(st, "kind")
		if kind == "" {
			kind = defaultKind
		}
		beforeE, beforeC := len((*j).Entries), closuresCount(*j)
		var out Outcome
		switch kind {
		case "replay_restart":
			nj, code := (*j).Restart(true)
			if code != "" {
				o := Refuse(code)
				return &o
			}
			*j = nj
			continue
		case "record_closure":
			code := (*j).AddClosure(chain.Mp(st, "subject"), chain.S(st, "cause"), func() int64 { n, _ := chain.I(st, "observed_at"); return n }(), func() map[string]any {
				if h, ok := chain.I(st, "observed_height"); ok {
					return map[string]any{"observed_height": journal.Num(h)}
				}
				return nil
			}())
			out = FromCode(code)
		case "invocation":
			out = runInvocationStep(subCase(c, st, "invocation", *j), *j)
		case "manifest":
			out = Run(subCase(c, st, "name_resolve_manifest", *j))
		default:
			out = Run(subCase(c, st, kind, *j))
		}
		wv, wr := want(st)
		if out.Verdict != wv || out.Refusal != wr {
			o := Outcome{Verdict: "REFUSE", Refusal: "STEP_MISMATCH", Detail: chain.S(st, "label") + ": got " + out.Verdict + " " + out.Refusal + " " + out.Detail}
			return &o
		}
		if b, _ := chain.B(st, "expect_zero_writes"); b && len((*j).Entries) != beforeE {
			o := post(chain.S(st, "label") + ": writes")
			return &o
		}
		if d, ok := chain.I(st, "expect_entries_delta"); ok && int64(len((*j).Entries)-beforeE) != d {
			o := post(chain.S(st, "label") + ": entries delta " + strconv.Itoa(len((*j).Entries)-beforeE))
			return &o
		}
		if d, ok := chain.I(st, "expect_closures_delta"); ok && int64(closuresCount(*j)-beforeC) != d {
			o := post(chain.S(st, "label") + ": closures delta " + strconv.Itoa(closuresCount(*j)-beforeC))
			return &o
		}
	}
	return nil
}

func init() {
	Register("sibling_rows_replay", func(c *Case) Outcome {
		j := CaseJournal(c)
		if j == nil {
			j = journal.New("")
		}
		if f := runSteps(c, arrOf(c.Inputs["steps"]), &j, "invocation"); f != nil {
			return *f
		}
		if d := checkBalances(j, arrOf(c.Inputs["check_balances"])); d != "" {
			return post("live " + d)
		}
		nj, code := j.Restart(true)
		if code != "" {
			return Refuse(code)
		}
		if d := checkBalances(nj, arrOf(c.Inputs["check_balances"])); d != "" {
			return post("replayed " + d)
		}
		return Admit()
	})
	Register("restart_recovery", func(c *Case) Outcome {
		j := journal.New(inStr(c, "journal_id", ""))
		if f := runSteps(c, arrOf(c.Inputs["pre_restart_steps"]), &j, "invocation"); f != nil {
			return *f
		}
		nj, code := j.Restart(true)
		if code != "" {
			return Refuse(code)
		}
		if hex.EncodeToString(nj.Commit) != hex.EncodeToString(j.Commit) || nj.Pos != j.Pos {
			return post("restart state")
		}
		if f := runSteps(c, arrOf(c.Inputs["post_restart_steps"]), &nj, "invocation"); f != nil {
			return *f
		}
		return Admit()
	})
	Register("multi_step_journal", func(c *Case) Outcome {
		j := CaseJournal(c)
		if j == nil {
			j = journal.New("")
		}
		if f := runSteps(c, arrOf(c.Inputs["steps"]), &j, "invocation"); f != nil {
			return *f
		}
		if h := inStr(c, "expect_head_commitment", ""); h != "" && hex.EncodeToString(j.Commit) != h {
			return post("head commitment")
		}
		return Admit()
	})
}

func init() {
	// `manifest` multi-step kind: resolve_manifest with journal manifest-head persistence.
	Register("name_resolve_manifest", func(c *Case) Outcome {
		g := NewCfg(c)
		v := chain.New(c.Inputs["chain"])
		res, code := names.Resolve(v, inStr(c, "name", ""), nameOpts(c, g, v))
		if code != "" {
			return Refuse(code)
		}
		j := CaseJournal(c)
		var heads []map[string]any
		if j != nil {
			heads = j.ManifestHeads
		}
		man, code := res.Manifest(v, inMap(c, "manifests"), heads)
		if code != "" {
			return Refuse(code)
		}
		if j != nil {
			ca := hex.EncodeToString(wire.ContentAddr(man))
			body, _ := res.NextHead(man, ca, heads)
			if body != nil {
				if _, code := j.Append("manifest-head", body); code != "" {
					return Refuse(code)
				}
			}
		}
		return Admit()
	})
}
