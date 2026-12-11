package seallink

import (
	"fmt"
	"maps"
	"slices"
)

func trace03Expect(t *traceSteps, step string, r Result, want M) Result {
	t.add(step, r, Str(want["expected_verdict"]), Str(want["expected_refusal"]))
	if r.Verdict != Str(want["expected_verdict"]) || r.Refusal != Str(want["expected_refusal"]) {
		return traceFailure(step, r, Str(want["expected_verdict"]), Str(want["expected_refusal"]))
	}
	return Result{Verdict: "PASS"}
}

func trace03Writes(j *FencedJournal, writes []any) Result {
	if len(writes) != len(j.entries) {
		return journalFail(fmt.Sprintf("expected %d journal entries, wrote %d", len(writes), len(j.entries)))
	}
	for i, e := range j.entries {
		entry := journalDecode(e)
		w := Obj(writes[i])
		wrapped := Obj(w["entry"])
		if string(e) != Str(wrapped["canonical_jcs"]) || journalHash(entry) != Str(wrapped["content_addr"]) || !sameDoc(entry, fixtureObject(wrapped)) {
			return journalFail(fmt.Sprintf("journal entry %d differs: observed %s; expected %s", i+1, e, wrapped["canonical_jcs"]))
		}
		prev, _ := journalDigest(Str(entry["prev_commitment"]))
		if Str(w["c_before"]) != Str(entry["prev_commitment"]) || journalStep(prev, e) != Str(w["c_after"]) {
			return journalFail(fmt.Sprintf("journal commitment at %d differs from vector", i+1))
		}
	}
	return Result{Verdict: "PASS"}
}

func trace03Balances(j *FencedJournal, balances []any) Result {
	if len(balances) != len(j.quotas) {
		return journalFail("different number of quota accounts")
	}
	seen := map[BalanceKey]bool{}
	for _, raw := range balances {
		b := Obj(raw)
		key, ok := j.fixtureBalanceKey(b["account"], b["quota_key"], b["bucket_id"])
		if !ok || seen[key] || j.Balance(key) != uint64(Int(b["used"])) {
			return journalFail(fmt.Sprintf("invalid settled balance %v", b))
		}
		seen[key] = true
	}
	return Result{Verdict: "PASS"}
}

func runDelegationTrace(d M, mods []string, root string, t *traceSteps) Result {
	scope := journalRunnerScope(nil)
	parent := fixtureObject(d["parent_grant"])
	totals := map[QuotaKey]uint64{}
	rules := actionRules{root, Obj(d["station_a_config"])}
	code := rules.delegationBudgetTotals(docPayload(parent), totals)

	if code != "" {
		return traceFailure("parent R8.5/R8.6", refused(code), "ADMIT", "")
	}
	aggregate := Obj(d["r85_aggregate_budget"])
	mapped, code := journalMeters(Obj(aggregate["computed_totals"]), slices.Collect(maps.Keys(totals)))
	if code != "" || len(mapped) != len(totals) || aggregate["passed"] != true {
		return journalFail("R8.5 aggregate key set mismatch")
	}
	for k, v := range mapped {
		n, ok := quotaMeterInt(v)
		if !ok || n != totals[k] {
			return journalFail("R8.5 aggregate amount mismatch")
		}
	}
	pools, _ := quotaCaps(Obj(docPayload(parent)["delegate"])["pools"])
	byKind := map[string]uint64{}
	for k, v := range pools {
		byKind[k.Kind] += v
	}
	if byKind["seallink/bytes"] != uint64(Int(aggregate["pool_max_bytes"])) || byKind["seallink/count"] != uint64(Int(aggregate["pool_max_calls"])) {
		return journalFail("R8.5 aggregate pool totals differ")
	}
	for _, key := range []string{"r85_negative_parent", "r86_negative_parent"} {
		w := Obj(d[key])
		got := rules.delegationBudget(docPayload(Obj(w["object"])))

		if got != Str(w["expected_refusal"]) {
			return traceFailure(key, journalVerdict(got), "REFUSE", Str(w["expected_refusal"]))
		}
	}
	ch := Obj(d["initial_chain_state"])
	scenario := Obj(d["child_1_trace"])
	cfgA := Obj(d["station_a_config"])
	makeInputs := func(chain, cfg, grant, env M) M {
		return M{"chain": chain, "executor_cfg": cfg, "invocation": env, "bundle": M{"grants": []any{parent, grant}}}
	}
	in := makeInputs(ch, cfgA, fixtureObject(d["child_1_single_use"]), fixtureObject(scenario["invocation"]))
	in["raw_input_hex"] = scenario["raw_input_hex"]
	in["use_txid"] = scenario["use_txid_wrapper"]
	in["actual_quota_usage"] = scenario["actual_quota_usage"]
	use := Obj(Obj(ch["txs"])[Str(in["use_txid"])])
	if _, code := txFrame(use); code != "" || Obj(Obj(use["outputs"])["0"])["script_pubkey_hex"] != scenario["use_opreturn_0x11_hex"] {
		return journalFail("use transaction OP_RETURN differs")
	}
	newJ := func(field string) *FencedJournal { j, _ := NewFencedJournal(Str(d[field]), scope); return j }
	main := newJ("station_a_journal_id")
	crash := newJ("station_a_crash_journal_id")
	rollback := newJ("station_a_rollback_journal_id")
	other := newJ("station_b_journal_id")
	if main == nil || crash == nil || rollback == nil || other == nil {
		return journalFail("invalid station journal IDs")
	}
	a := Obj(scenario["step_a_mempool_unconfirmed"])
	if r := trace03Expect(t, "child 1 mempool", invocation(in, mods, root, main), a); r.Verdict != "PASS" {
		return r
	}
	if main.head.Pos != 0 {
		return journalFail("unconfirmed admission wrote journal")
	}
	confirmed := Obj(mergePatch(ch, d["confirm_use_tx_patch"]))
	in["chain"] = confirmed
	b := Obj(scenario["step_b_crash_in_effect_window"])
	if r := invocation(in, mods, root, crash); r.Verdict != "ADMIT" {
		t.add("crash reservation", r, Str(b["expected_verdict_after_restart"]), "")
		return traceFailure("crash reservation", r, "ADMIT", "")
	}
	if r := trace03Writes(crash, Arr(b["crash_journal_writes"])); r.Verdict != "PASS" {
		return r
	}
	crash, r := journalRestart(crash, root)
	if crash == nil {
		return r
	}
	iv := journalHash(docPayload(Obj(in["invocation"])))
	if len(Arr(crash.reservations[iv]["reservations"])) != int(Int(b["expected_unsettled_count"])) || len(crash.receipts) > 0 || b["reservation_retained"] != true || b["expected_outcome"] != "uncertain" {
		return journalFail("restart lost outstanding reservation")
	}
	pos := crash.head.Pos
	r = invocation(in, mods, root, crash)
	t.add("crash restart retry", r, Str(b["expected_verdict_after_restart"]), "")
	if r.Verdict != Str(b["expected_verdict_after_restart"]) || crash.head.Pos != pos || b["zero_second_effect"] != true {
		return traceFailure("uncertain retry", r, Str(b["expected_verdict_after_restart"]), "")
	}
	c := Obj(scenario["step_c_confirmed_execute"])
	if r = invocation(in, mods, root, main); r.Verdict != "ADMIT" {
		return traceFailure("confirmed reservation", r, "ADMIT", "")
	}
	receipt := fixtureObject(c["receipt"])
	if docPayload(receipt)["result_sha256"] != journalHash(fixtureObject(c["result_object"])) {
		return journalFail("agent result digest differs from signed receipt")
	}
	if r = trace03Expect(t, "confirmed settlement", journalCommitInput(main, in, receipt, root), c); r.Verdict != "PASS" {
		return r
	}
	if r = trace03Writes(main, Arr(c["journal_chain"])); r.Verdict != "PASS" {
		return r
	}
	if r = trace03Balances(main, Arr(c["expected_settled_balances"])); r.Verdict != "PASS" {
		return r
	}
	main, r = journalRestart(main, root)
	if main == nil {
		return r
	}
	if r = trace03Balances(main, Arr(c["expected_settled_balances"])); r.Verdict != "PASS" {
		return r
	}
	for _, key := range []string{"step_d_unauthenticated_replay_rejected", "step_e_authenticated_replay_same_invocation_id", "step_f_new_nonce_replay"} {
		want := Obj(scenario[key])
		args := maps.Clone(in)
		if want["invocation"] != nil {
			args["invocation"] = fixtureObject(want["invocation"])
		}
		if want["chain_patch"] != nil {
			args["chain"] = mergePatch(confirmed, want["chain_patch"])
		}
		before := main.head.Pos
		if r = trace03Expect(t, key, invocation(args, mods, root, main), want); r.Verdict != "PASS" {
			return r
		}
		if main.head.Pos != before {
			return journalFail(key + " wrote journal during replay")
		}
		if ca, ok := want["cached_receipt_content_addr"]; ok && journalHash(main.receipts[iv]) != Str(ca) {
			return journalFail(key + " cached receipt differs")
		}
	}
	atomic := Obj(d["atomic_quota_rollback"])
	balances := maps.Clone(rollback.quotas)
	start := rollback.head.Pos
	args := makeInputs(confirmed, cfgA, fixtureObject(atomic["grant"]), fixtureObject(atomic["invocation"]))
	args["raw_input_hex"] = atomic["raw_input_hex"]
	if r = trace03Expect(t, "dual-account atomic rollback", invocation(args, mods, root, rollback), atomic); r.Verdict != "PASS" {
		return r
	}
	if rollback.head.Pos-start != Int(atomic["expected_journal_writes"]) || atomic["expected_balances_unchanged"] != true || !maps.Equal(rollback.quotas, balances) {
		return journalFail("rollback altered durable balances or head")
	}
	rollback, r = journalRestart(rollback, root)
	if rollback == nil {
		return r
	}
	if !maps.Equal(rollback.quotas, balances) {
		return journalFail("rollback balances changed across replay")
	}
	rev := Obj(d["child_2_issuer_revocation"])
	grant := fixtureObject(rev["grant"])
	// The confirmation patch belongs to station A only (RUNNERS §6.3).
	tx := Obj(Obj(ch["txs"])[Str(rev["issuer_branch_1_spend_txid"])])
	if !originSpends(tx, originPoint(Obj(docPayload(grant)["revocation"])["seal"])) {
		return journalFail("issuer revocation transaction spends a different outpoint")
	}
	for i, k := range []string{"first_invocation", "subsequent_invocation"} {
		args := makeInputs(ch, Obj(d["station_b_config"]), grant, fixtureObject(rev[k]))
		args["raw_input_hex"] = rev["raw_input_hex"]
		ref := Str(rev[[]string{"first_observation_refusal", "subsequent_request_refusal"}[i]])
		got := invocation(args, mods, root, other)
		t.add("issuer revocation "+k, got, "REFUSE", ref)
		if got.Verdict != "REFUSE" || got.Refusal != ref {
			return traceFailure("station B "+k, got, "REFUSE", ref)
		}
		if r = trace03Writes(other, []any{rev["closure_journal_write"]}); r.Verdict != "PASS" {
			return r
		}
	}
	return Result{Verdict: "PASS", Evidence: M{"station_a_commitment": main.head.Commitment, "station_b_commitment": other.head.Commitment, "crash_commitment": crash.head.Commitment, "rollback_commitment": rollback.head.Commitment}}
}
