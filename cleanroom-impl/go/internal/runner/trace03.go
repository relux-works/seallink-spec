package runner

import (
	"encoding/hex"
	"fmt"
	"strconv"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/vecutil"
	"seallink-cleanroom/internal/wire"
)

// trace03 executes trace-03-delegation-pool-single-use.json. SPEC-GAP: RUNNERS.md §1 gives no
// execution contract for the sequential traces; the step ordering below is inferred from the
// fixture names (step_a..step_f, confirm_use_tx_patch, station_*_journal_id).
func trace03() Result {
	t := newTally("trace-03-delegation-pool-single-use.json")
	d := vecutil.Load("vectors/trace-03-delegation-pool-single-use.json").(map[string]any)
	base := deepCopy(d["initial_chain_state"]).(map[string]any)
	parent, child1 := fx(d["parent_grant"]), fx(d["child_1_single_use"])
	cfgA, cfgB := mp(d["station_a_config"]), mp(d["station_b_config"])
	bundle := func(gs ...map[string]any) map[string]any {
		var l []any
		for _, g := range gs {
			l = append(l, g)
		}
		return map[string]any{"grants": l}
	}
	verdict := func(r exec.Result) string { return r.Verdict + " " + r.Code }
	// R8.5 positive aggregate
	r85 := mp(d["r85_aggregate_budget"])
	totals := exec.R85Totals(chain.Mp(parent, "payload"))
	ok := true
	for k, v := range mp(r85["computed_totals"]) {
		want, _ := chain.I(map[string]any{"v": v}, "v")
		if totals[k] != want {
			ok = false
		}
	}
	t.check("delegation", "r85_aggregate_budget", ok && exec.CheckDelegateParent(chain.Mp(parent, "payload")) == "", fmt.Sprint(totals))
	for _, k := range []string{"r85_negative_parent", "r86_negative_parent"} {
		m := mp(d[k])
		got := exec.CheckDelegateParent(chain.Mp(fx(m["object"]), "payload"))
		t.check("delegation", k, got == chain.S(m, "expected_refusal"), got)
	}
	// child 1 single-use trace
	c1 := mp(d["child_1_trace"])
	inv := fx(c1["invocation"])
	useTx := chain.S(c1, "use_txid")
	mk := func(ch map[string]any, j *journal.Journal, cfg map[string]any, iv map[string]any, b map[string]any) *exec.Request {
		r := traceReq(ch, j, cfg, b, iv, nil)
		r.UseTxid = useTx
		return r
	}
	chA := deepCopy(base).(map[string]any)
	sa := mp(c1["step_a_mempool_unconfirmed"])
	ra := exec.Verify(mk(chA, journal.New(chain.S(d, "station_a_journal_id")), cfgA, inv, bundle(parent, child1)))
	t.check("child_1_trace", "step_a_mempool_unconfirmed", ra.Verdict == chain.S(sa, "expected_verdict") && ra.Code == chain.S(sa, "expected_refusal"), verdict(ra))
	applyPatch(chA, mp(d["confirm_use_tx_patch"]))
	// step b: crash in effect window
	sb := mp(c1["step_b_crash_in_effect_window"])
	jc := journal.New(chain.S(d, "station_a_crash_journal_id"))
	before := append([]byte{}, jc.Commit...)
	rb := exec.Verify(mk(chA, jc, cfgA, inv, bundle(parent, child1)))
	ok = rb.Verdict == "ADMIT"
	detail := verdict(rb)
	if cw := arrOf(sb["crash_journal_writes"]); ok && len(cw) > 0 {
		if dd := checkJW(jc, mp(cw[0]), before); dd != "" {
			ok, detail = false, dd
		}
	}
	if ok {
		jr, code := jc.Restart(true)
		if code != "" {
			ok, detail = false, code
		} else {
			n := len(jr.Entries)
			r2 := exec.Verify(mk(chA, jr, cfgA, inv, bundle(parent, child1)))
			un, _ := chain.I(sb, "expected_unsettled_count")
			lines := len(chain.A(jr.Reservations[r2.InvID], "reservations"))
			ok = r2.Verdict == chain.S(sb, "expected_verdict_after_restart") && len(jr.Entries) == n && int64(lines) == un
			detail = fmt.Sprintf("after restart %s lines=%d", verdict(r2), lines)
		}
	}
	t.check("child_1_trace", "step_b_crash_in_effect_window", ok, detail)
	// step c: confirmed execute + settlement
	sc := mp(c1["step_c_confirmed_execute"])
	ja := journal.New(chain.S(d, "station_a_journal_id"))
	b0 := append([]byte{}, ja.Commit...)
	rc := exec.Verify(mk(chA, ja, cfgA, inv, bundle(parent, child1)))
	ok, detail = rc.Verdict == "ADMIT", verdict(rc)
	chainW := arrOf(sc["journal_chain"])
	if ok && len(chainW) > 0 {
		if dd := checkJW(ja, mp(chainW[0]), b0); dd != "" {
			ok, detail = false, "reservation "+dd
		}
	}
	if ok {
		b1 := append([]byte{}, ja.Commit...)
		v := chain.New(chA)
		au := map[string]any{}
		for k, x := range mp(c1["actual_quota_usage"]) {
			au[k] = x
		}
		vd, code := exec.CommitResult(ja, fx(sc["receipt"]), exec.CommitOpts{ExecutorName: chain.S(cfgA, "name"), ExecutorKey: chain.S(cfgA, "key"), Network: v.Network(), Genesis: v.Genesis(), ActualUsage: au})
		if vd != "ADMIT" {
			ok, detail = false, "commit "+code
		} else if len(chainW) > 1 {
			if dd := checkJW(ja, mp(chainW[1]), b1); dd != "" {
				ok, detail = false, "settlement "+dd
			}
		}
		for k, x := range mp(sc["expected_settled_balances"]) {
			want, _ := chain.I(map[string]any{"v": x}, "v")
			// SPEC-GAP: trace-03 keys balances as scope|kind|resource|unit|window (bucket implied
			// "term"), unlike the security-suite check_balances {scope, qkey, bucket_id}.
			q := ja.Quotas[k]
			if q == nil {
				q = ja.Quotas[k+"|term"]
			}
			if q == nil || q.Used != want {
				got := int64(-1)
				if q != nil {
					got = q.Used
				}
				keys := []string{}
				for kk := range ja.Quotas {
					keys = append(keys, kk[:12]+"…"+kk[len(kk)-40:])
				}
				ok, detail = false, "balance "+k+" got "+strconv.FormatInt(got, 10)+fmt.Sprint(keys)
			}
		}
	}
	t.check("child_1_trace", "step_c_confirmed_execute", ok, detail)
	sd := mp(c1["step_d_unauthenticated_replay_rejected"])
	rd := exec.Verify(mk(chA, ja, cfgA, fx(sd["invocation"]), bundle(parent, child1)))
	t.check("child_1_trace", "step_d_unauthenticated_replay_rejected", rd.Verdict == "REFUSE" && rd.Code == chain.S(sd, "expected_refusal"), verdict(rd))
	se := mp(c1["step_e_authenticated_replay_same_invocation_id"])
	ne := len(ja.Entries)
	re := exec.Verify(mk(chA, ja, cfgA, inv, bundle(parent, child1)))
	ok = re.Verdict == "ADMIT" && re.Cached != nil && len(ja.Entries) == ne
	if ok && chain.S(se, "cached_receipt_content_addr") != "" {
		ok = hex.EncodeToString(wire.ContentAddr(re.Cached)) == chain.S(se, "cached_receipt_content_addr")
	}
	t.check("child_1_trace", "step_e_authenticated_replay_same_invocation_id", ok, verdict(re))
	sf := mp(c1["step_f_new_nonce_replay"])
	chF := deepCopy(chA).(map[string]any)
	applyPatch(chF, mp(sf["chain_patch"]))
	rf := exec.Verify(mk(chF, ja, cfgA, fx(sf["invocation"]), bundle(parent, child1)))
	t.check("child_1_trace", "step_f_new_nonce_replay", rf.Verdict == "REFUSE" && rf.Code == chain.S(sf, "expected_refusal"), verdict(rf))
	// child 2: issuer branch-1 revocation at station B
	c2 := mp(d["child_2_issuer_revocation"])
	jb := journal.New(chain.S(d, "station_b_journal_id"))
	chB := deepCopy(chA).(map[string]any)
	g2 := fx(c2["grant"])
	bb := append([]byte{}, jb.Commit...)
	r1 := exec.Verify(traceReq(chB, jb, cfgB, bundle(parent, g2), fx(c2["first_invocation"]), nil))
	ok, detail = r1.Verdict == "REFUSE" && r1.Code == chain.S(c2, "first_observation_refusal"), verdict(r1)
	if ok {
		if dd := checkJW(jb, mp(c2["closure_journal_write"]), bb); dd != "" {
			ok, detail = false, dd
		}
	}
	t.check("child_2_issuer_revocation", "first_observation", ok, detail)
	r2 := exec.Verify(traceReq(chB, jb, cfgB, bundle(parent, g2), fx(c2["subsequent_invocation"]), nil))
	t.check("child_2_issuer_revocation", "subsequent_request", r2.Verdict == "REFUSE" && r2.Code == chain.S(c2, "subsequent_request_refusal"), verdict(r2))
	// atomic multi-quota rollback
	ar := mp(d["atomic_quota_rollback"])
	jr := journal.New(chain.S(d, "station_a_rollback_journal_id"))
	rr := exec.Verify(traceReq(deepCopy(chA).(map[string]any), jr, cfgA, bundle(parent, fx(ar["grant"])), fx(ar["invocation"]), nil))
	t.check("atomic_quota_rollback", "atomic_quota_rollback", rr.Verdict == chain.S(ar, "expected_verdict") && rr.Code == chain.S(ar, "expected_refusal") && len(jr.Entries) == 0, verdict(rr))
	return t.res
}

func init() {
	DirectSuites = append(DirectSuites, Suite{Name: "trace-03-delegation-pool-single-use.json", Direct: trace03})
}
