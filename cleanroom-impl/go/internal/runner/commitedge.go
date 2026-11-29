package runner

import (
	"encoding/hex"
	"strconv"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/journal"
)

func post(d string) Outcome { return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: d} }

func want(m map[string]any) (string, string) {
	v := chain.S(m, "want_verdict")
	if v == "" {
		v = "ADMIT"
	}
	return v, chain.S(m, "want_refusal")
}

func checkBalances(j *journal.Journal, bals []any) string {
	for _, b := range bals {
		bm, _ := b.(map[string]any)
		k := chain.S(bm, "scope") + "|" + chain.S(bm, "qkey") + "|" + chain.S(bm, "bucket_id")
		exp, _ := chain.I(bm, "expected")
		got := int64(0)
		if q, ok := j.Quotas[k]; ok {
			got = q.Used
		}
		if got != exp {
			return "balance " + k + " got " + strconv.FormatInt(got, 10)
		}
	}
	return ""
}

func init() {
	Register("commit_edge", func(c *Case) Outcome {
		g := NewCfg(c)
		j := journal.New(inStr(c, "journal_id", ""))
		v := chain.New(c.Inputs["chain"])
		if !inBool(c, "skip_phase1", false) {
			r := exec.Verify(NewRequest(c, g, j))
			if r.Verdict != "ADMIT" {
				return Outcome{Verdict: r.Verdict, Refusal: r.Code, Detail: "phase1"}
			}
		}
		if inBool(c, "self_contained_restart", false) {
			nj, code := j.Restart(true)
			if code != "" {
				return Refuse(code)
			}
			j = nj
		}
		co := commitOpts(c, v)
		if vd, code := exec.CommitResult(j, inMap(c, "receipt_env"), co); vd != "ADMIT" {
			return Outcome{Verdict: vd, Refusal: code}
		}
		if sr := inMap(c, "second_receipt_env"); sr != nil {
			before := len(j.Entries)
			vd, code := exec.CommitResult(j, sr, co)
			if vd != "ADMIT" {
				return Outcome{Verdict: vd, Refusal: code}
			}
			if len(j.Entries) != before {
				return post("second commit wrote")
			}
		}
		if ar := inMap(c, "admit_replay_after_p2"); ar != nil {
			r := exec.Verify(NewRequest(c, g, j))
			wv, wr := want(ar)
			if r.Verdict != wv || (r.Verdict == "REFUSE" && r.Code != wr) {
				return post("admit replay " + r.Verdict + " " + r.Code)
			}
		}
		if n, ok := c.Inputs["expect_total_entries"]; ok {
			if e, _ := chain.I(map[string]any{"n": n}, "n"); int64(len(j.Entries)) != e {
				return post("total entries " + strconv.Itoa(len(j.Entries)))
			}
		}
		for _, x := range arrOf(c.Inputs["extra_commits"]) {
			em, _ := x.(map[string]any)
			before := len(j.Entries)
			vd, code := exec.CommitResult(j, chain.Mp(em, "receipt_env"), co)
			wv, wr := want(em)
			if vd != wv || (vd == "REFUSE" && code != wr) {
				return post("extra commit " + chain.S(em, "label") + ": " + vd + " " + code)
			}
			if b, _ := chain.B(em, "expect_zero_writes"); b && len(j.Entries) != before {
				return post("extra commit wrote")
			}
			if p, ok := chain.I(em, "expect_pos"); ok && j.Pos != p {
				return post("expect_pos")
			}
			if d := checkBalances(j, chain.A(em, "check_balances")); d != "" {
				return post(d)
			}
		}
		if h := inStr(c, "expect_head_commitment", ""); h != "" && hex.EncodeToString(j.Commit) != h {
			return post("head commitment")
		}
		var last map[string]any
		for _, e := range j.Entries {
			if e["kind"] == "settlement" {
				last = chain.Mp(e, "body")
			}
		}
		if order := arrOf(c.Inputs["expect_settlement_order"]); order != nil {
			lines := chain.A(last, "settlements")
			if len(lines) != len(order) {
				return post("settlement order len")
			}
			for i, l := range lines {
				lm, _ := l.(map[string]any)
				ro := ""
				if o, ok := chain.I(lm, "row_ordinal"); ok {
					ro = strconv.FormatInt(o, 10)
				}
				k := chain.S(lm, "account") + ":" + ro + ":" + chain.S(lm, "quota_kind") + ":" + chain.S(lm, "unit")
				if s, _ := order[i].(string); s != k {
					return post("settlement order " + k)
				}
			}
		}
		if ra, ok := c.Inputs["expect_settlement_recorded_at"]; ok {
			e, _ := chain.I(map[string]any{"n": ra}, "n")
			if r, _ := chain.I(last, "recorded_at"); r != e {
				return post("recorded_at")
			}
		}
		if n, ok := c.Inputs["expect_single_use_closure_count"]; ok {
			e, _ := chain.I(map[string]any{"n": n}, "n")
			cnt := int64(0)
			for _, x := range j.Entries {
				if x["kind"] == "settlement" {
					if b, _ := chain.Mp(x, "body")["single_use_consumed"].(bool); b {
						cnt++
					}
				}
			}
			if cnt != e {
				return post("single-use closure count")
			}
		}
		if pi := inMap(c, "post_restart_new_invocation"); pi != nil {
			nj, code := j.Restart(true)
			if code != "" {
				return Refuse(code)
			}
			req := NewRequest(c, g, nj)
			req.Inv = pi
			r := exec.Verify(req)
			return Outcome{Verdict: r.Verdict, Refusal: r.Code}
		}
		return Admit()
	})
}
