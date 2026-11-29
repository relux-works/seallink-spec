package runner

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/sessions"
)

// sessionBundle copies the case bundle (never mutating vector data) and applies the
// RUNNERS.md §4.6 top-level / per-step `manifests` override (null / {} = none presented)
// unless the step's own presentation bundle carries manifests.
func sessionBundle(c *Case) map[string]any {
	b := map[string]any{}
	for k, v := range inMap(c, "bundle") {
		b[k] = v
	}
	if m, ok := c.Inputs["manifests"]; ok && b["manifests"] == nil {
		if mm, ok := m.(map[string]any); ok {
			b["manifests"] = mm
		} else {
			b["manifests"] = map[string]any{}
		}
	}
	for _, k := range []string{"origin_bundle", "origin_bundles_by_oid"} {
		if x, ok := c.Inputs[k]; ok {
			b[k] = x
		}
	}
	return b
}

// runSessionOpen executes one verify_session_open step.
func runSessionOpen(c *Case, j *journal.Journal) (Outcome, sessions.OpenResult) {
	g := NewCfg(c)
	req := NewRequest(c, g, j)
	req.Bundle = sessionBundle(c)
	o := sessions.OpenOpts{}
	if t, ok := c.Inputs["bearer_token"].(string); ok {
		o.Token, o.HasToken = t, true
	}
	res := sessions.Open(req, c.Inputs["session_open"], o)
	out := FromCode(res.Code)
	out.Detail = res.Detail
	return out, res
}

// runBearerUse executes one verify_bearer_session call.
func runBearerUse(c *Case, j *journal.Journal) (Outcome, sessions.UseResult) {
	g := NewCfg(c)
	req := NewRequest(c, g, j)
	req.Bundle = sessionBundle(c)
	in := &sessions.UseInput{Token: c.Inputs["token"], Slot: inStr(c, "slot_binding", ""), Action: c.Inputs["action"], Target: c.Inputs["target"], Args: c.Inputs["arguments"],
		GrantEnv: inMap(c, "grant_env"), ParentEnv: inMap(c, "parent_grant_env"), ContractEnv: inMap(c, "contract_env"),
		FrameworkEnv: inMap(c, "framework_contract_env"), Disclosed: inMap(c, "disclosed_clauses")}
	res := sessions.Use(req, in)
	out := FromCode(res.Code)
	out.Detail = res.Detail
	return out, res
}

func sessionBalances(j *journal.Journal, bals []any) string {
	for _, b := range bals {
		bm, _ := b.(map[string]any)
		exp, _ := chain.I(bm, "expected")
		if got := sessions.Balance(j, chain.S(bm, "scope"), chain.S(bm, "qkey"), chain.S(bm, "bucket_id")); got != exp {
			return chain.S(bm, "scope") + " " + chain.S(bm, "qkey") + " = " + strconv.FormatInt(got, 10) + " want " + strconv.FormatInt(exp, 10)
		}
	}
	return ""
}

func freshJournalID() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func init() {
	Register("bearer_session", func(c *Case) Outcome {
		j := CaseJournal(c)
		before := 0
		if j != nil {
			before = len(j.Entries)
		}
		out, _ := runBearerUse(c, j)
		if j != nil && inBool(c, "expect_zero_writes", false) && len(j.Entries) != before {
			return post("writes")
		}
		return out
	})
	Register("session_lifecycle", func(c *Case) Outcome {
		j := CaseJournal(c)
		if j == nil {
			j = journal.New(freshJournalID())
		}
		lastToken := ""
		for _, x := range arrOf(c.Inputs["steps"]) {
			st, _ := x.(map[string]any)
			kind, label := chain.S(st, "kind"), chain.S(st, "label")
			if kind == "replay_restart" {
				nj, code := j.Restart(true)
				if code != "" {
					o := Refuse(code)
					o.Detail = label + ": restart"
					return o
				}
				j = nj
				continue
			}
			before := len(j.Entries)
			var out Outcome
			debits := -1
			switch kind {
			case "session_open":
				var res sessions.OpenResult
				out, res = runSessionOpen(subCase(c, st, kind, j), j)
				if res.Code == "" && res.Token != "" {
					lastToken = res.Token
				}
				if b, _ := chain.B(st, "expect_bearer_token"); b && out.Verdict == "ADMIT" && !sessions.TokenOK(res.Token) {
					return post(label + ": bearer_token")
				}
			case "bearer_session":
				step := st
				if chain.S(st, "token") == "__FROM_OPEN__" {
					step = map[string]any{}
					for k, v := range st {
						step[k] = v
					}
					step["token"] = lastToken
				}
				var res sessions.UseResult
				out, res = runBearerUse(subCase(c, step, kind, j), j)
				if res.Code == "" {
					debits = len(res.Debits)
				}
			default:
				return Outcome{Verdict: "NOT_IMPLEMENTED", Detail: label + ": step kind " + kind}
			}
			wv, wr := want(st)
			if out.Verdict != wv || out.Refusal != wr {
				return Outcome{Verdict: "REFUSE", Refusal: "STEP_MISMATCH", Detail: label + ": got " + out.Verdict + " " + out.Refusal + " " + out.Detail}
			}
			if b, _ := chain.B(st, "expect_zero_writes"); b && len(j.Entries) != before {
				return post(label + ": writes")
			}
			if n, ok := chain.I(st, "expect_debit_count"); ok && int64(debits) != n {
				return post(label + ": debit count " + strconv.Itoa(debits))
			}
			if d := sessionBalances(j, arrOf(st["check_balances"])); d != "" {
				return post(label + ": balance " + d)
			}
		}
		return Admit()
	})
}
