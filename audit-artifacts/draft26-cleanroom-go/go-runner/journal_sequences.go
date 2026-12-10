package seallink

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

func journalFail(msg string) Result { return Result{Verdict: "FAIL", Detail: msg} }
func journalWant(step M, got Result) Result {
	if got.Verdict == "UNIMPLEMENTED" {
		return got
	}
	want := Str(step["want_verdict"])
	if want == "" {
		want = "ADMIT"
	}
	if got.Verdict != want || got.Refusal != Str(step["want_refusal"]) {
		return assertFailed(got, fmt.Sprintf("%s: got %s %s, expected %s %s", step["label"], got.Verdict, got.Refusal, want, Str(step["want_refusal"])))
	}
	return journalVerdict("")
}
func journalRestart(j *FencedJournal, root string) (*FencedJournal, Result) {
	b, err := j.Snapshot()
	if err != nil {
		return nil, refused("JOURNAL_LOST")
	}
	next, code := RestoreJournal(b, j.head.Scope, j.witness, root, j.enabledModules...)
	if code != "" {
		return nil, refused(code)
	}
	// Only a durable receipt whose content-address checks out is reconstructible.
	cached := map[string]M{}
	for id, r := range j.receipts {
		ca := journalHash(r)
		if stored := Obj(j.receiptStore[ca]); r != nil && stored != nil && journalHash(stored) == ca {
			cached[id] = r
		}
	}
	if next.head != j.head || !reflect.DeepEqual(j.quotas, next.quotas) || !reflect.DeepEqual(j.haltCounts, next.haltCounts) || !reflect.DeepEqual(j.watermarks, next.watermarks) || !reflect.DeepEqual(cached, next.receipts) || !reflect.DeepEqual(j.singleUses, next.singleUses) || !reflect.DeepEqual(j.manifests, next.manifests) || !reflect.DeepEqual(j.closures, next.closures) {
		return nil, journalFail("restored journal indexes differ")
	}
	return next, journalVerdict("")
}

// Fixture balances use a four-element tuple. Protocol indexes never
// flatten user-controlled tuple components into a string.
func (j *FencedJournal) fixtureBalanceKey(account, tuple, bucket any) (BalanceKey, bool) {
	key, ok := fixtureQuotaTuple(tuple)
	ac := strings.Split(Str(account), ":")
	if !ok || len(ac) < 2 || len(ac) > 3 || Str(bucket) == "" {
		return BalanceKey{}, false
	}
	a := QuotaAccount{Account: ac[0], GrantID: ac[1], Key: key}
	switch a.Account {
	case "session":
		if len(ac) != 2 {
			return BalanceKey{}, false
		}
		index, s := j.sessionEntry(ac[1])
		if s == nil {
			return BalanceKey{}, false
		}
		a.SessionID = Str(s["session_id"])
		if a.SessionID == "" {
			a.SessionID = index
		}
		a.GrantID = Str(s["grant_id"])
	case "own":
		if len(ac) != 2 {
			return BalanceKey{}, false
		}
	case "row":
		if len(ac) != 3 {
			return BalanceKey{}, false
		}
		n, err := strconv.ParseUint(ac[2], 10, 53)
		if err != nil {
			return BalanceKey{}, false
		}
		a.RowOrdinal = int64(n)
	default:
		return BalanceKey{}, false
	}
	return BalanceKey{a, Str(bucket)}, true
}

func fixtureQuotaTuple(tuple any) (QuotaKey, bool) {
	parts := Arr(tuple)
	if len(parts) != 4 {
		return QuotaKey{}, false
	}
	var fields [4]string
	for i, p := range parts {
		fields[i] = Str(p)
		if fields[i] == "" {
			return QuotaKey{}, false
		}
	}
	return QuotaKey{fields[0], fields[1], fields[2], fields[3]}, true
}

func journalBalanceAsserts(j *FencedJournal, list any) string {
	for _, v := range Arr(list) {
		m := Obj(v)
		key, ok := j.fixtureBalanceKey(m["scope"], m["qkey"], m["bucket_id"])
		if !ok {
			return "invalid balance assertion key"
		}
		if got := j.Balance(key); got != uint64(Int(m["expected"])) {
			return fmt.Sprintf("balance for %v: got %d, expected %v", key, got, m["expected"])
		}
	}
	return ""
}
func journalCommitInput(j *FencedJournal, in M, receipt M, root string) Result {
	p := Obj(Obj(in["invocation"])["payload"])
	id := journalHash(p)
	if p == nil {
		id = Str(Obj(receipt["payload"])["invocation_id"])
	}
	grant := Str(Obj(receipt["payload"])["grant_id"])
	if path := Arr(p["proof_path"]); len(path) > 0 {
		grant = Str(Obj(path[len(path)-1])["grant_id"])
	}
	if g, ok := in["override_grant_id"]; ok {
		grant = Str(g)
	}
	return journalVerdict(j.commitResult(j.head.Scope, Obj(in["executor_cfg"]), id, grant, receipt, nil, Obj(in["actual_quota_usage"]), root))
}
func journalTwoPhase(runner string, in M, modules []string, root string) Result {
	j, code := NewFencedJournal(Str(in["journal_id"]), journalRunnerScope(in), modules...)
	if code != "" {
		return refused(code)
	}
	req := func(args M) Result { return invocation(args, modules, root, j) }
	id := journalHash(Obj(Obj(in["invocation"])["payload"]))
	if in["skip_phase1"] != true {
		if r := req(in); r.Verdict != "ADMIT" {
			return r
		}
	}
	if in["retry_before_commit"] == true {
		pos := j.head.Pos
		r := req(in)
		if j.head.Pos != pos {
			return journalFail("pre-commit retry advanced journal")
		}
		return r
	}
	var r Result
	if in["self_contained_restart"] == true {
		j, r = journalRestart(j, root)
		if j == nil {
			return r
		}
	}
	r = journalCommitInput(j, in, Obj(in["receipt_env"]), root)
	if r.Verdict != "ADMIT" {
		return r
	}
	if n, ok := in["expect_total_entries"]; ok && j.head.Pos != Int(n) {
		return journalFail("total entry count mismatch")
	}
	if env := Obj(in["second_receipt_env"]); env != nil {
		pos := j.head.Pos
		r = journalCommitInput(j, in, env, root)
		if j.head.Pos != pos {
			return journalFail("second terminal receipt advanced journal")
		}
		if r.Verdict != "ADMIT" {
			return r
		}
	}
	if replay := Obj(in["admit_replay_after_p2"]); replay != nil {
		pos := j.head.Pos
		if checked := journalWant(replay, req(in)); checked.Verdict != "ADMIT" {
			return checked
		}
		if j.head.Pos != pos {
			return journalFail("replay advanced journal")
		}
	}
	for _, v := range Arr(in["extra_commits"]) {
		x := Obj(v)
		pos := j.head.Pos
		r = journalCommitInput(j, in, Obj(x["receipt_env"]), root)
		if checked := journalWant(x, r); checked.Verdict != "ADMIT" {
			return checked
		}
		if x["expect_zero_writes"] == true && pos != j.head.Pos || x["expect_pos"] != nil && Int(x["expect_pos"]) != j.head.Pos {
			return journalFail("extra commit position mismatch")
		}
		if why := journalBalanceAsserts(j, x["check_balances"]); why != "" {
			return journalFail(why)
		}
	}
	if h, ok := in["expect_head_commitment"]; ok && j.head.Commitment != Str(h) {
		return journalFail("terminal commitment mismatch")
	}
	if a, ok := in["expect_cached_receipt_ca"]; ok && journalHash(j.receipts[id]) != Str(a) {
		return journalFail("cached receipt digest mismatch")
	}
	if n, ok := in["expect_single_use_closure_count"]; ok {
		count := int64(0)
		for _, e := range j.entries {
			if Obj(journalDecode(e)["body"])["single_use_consumed"] == true {
				count++
			}
		}
		if count != Int(n) {
			return journalFail("single-use closure count mismatch")
		}
	}
	if len(j.entries) > 0 {
		body := Obj(journalDecode(j.entries[len(j.entries)-1])["body"])
		if n, ok := in["expect_settlement_recorded_at"]; ok && Int(body["recorded_at"]) != Int(n) {
			return journalFail("settlement time mismatch")
		}
		if raw, ok := in["expect_settlement_order"]; ok {
			var order []any
			for _, v := range Arr(body["settlements"]) {
				m := Obj(v)
				row := ""
				if m["row_ordinal"] != nil {
					row = strconv.FormatInt(Int(m["row_ordinal"]), 10)
				}
				order = append(order, strings.Join([]string{Str(m["account"]), row, Str(m["quota_kind"]), Str(m["unit"])}, ":"))
			}
			if !reflect.DeepEqual(Arr(raw), order) {
				return journalFail("settlement order mismatch")
			}
		}
	}
	if in["drop_receipt_blob_on_restart"] == true {
		delete(j.receiptStore, journalHash(j.receipts[id]))
	}
	if runner == "two_phase_commit" || in["post_restart_new_invocation"] != nil {
		j, r = journalRestart(j, root)
		if j == nil {
			return r
		}
		if next := Obj(in["post_restart_new_invocation"]); next != nil {
			args := journalClone(in)
			args["invocation"] = next
			return req(args)
		}
		pos := j.head.Pos
		r = req(in)
		if j.head.Pos != pos {
			return journalFail("post-restart retry advanced journal")
		}
		return r
	}
	return Result{Verdict: "ADMIT", Evidence: M{"journal_commitment": j.head.Commitment}}
}
func journalInvocations(runner string, in M, modules []string, root string) Result {
	seed := Obj(in["journal"])
	if seed == nil {
		seed = M{"journal_id": in["journal_id"]}
	}
	j, code := JournalFromSeed(seed, journalRunnerScope(in), root, modules...)
	if code != "" {
		return refused(code)
	}
	if runner == "single_use_anti_dos" {
		foreign := journalClone(in)
		foreign["invocation"] = in["foreign_invocation"]
		foreign["use_txid"] = in["foreign_use_txid"]
		p := j.head.Pos
		r := invocation(foreign, modules, root, j)
		if r.Verdict == "UNIMPLEMENTED" {
			return r
		}
		if r.Verdict != "REFUSE" || r.Refusal != "SEAL_SPENT" || j.head.Pos != p {
			return journalFail("foreign use: " + r.Verdict + " " + r.Refusal)
		}
		good := journalClone(in)
		good["invocation"] = in["good_invocation"]
		good["use_txid"] = in["good_use_txid"]
		return invocation(good, modules, root, j)
	}
	run := func(steps any) Result {
		for _, v := range Arr(steps) {
			s := journalClone(Obj(v))
			for _, k := range []string{"chain", "executor_cfg", "trusted_origin_issuer_pins", "pinned_network", "pinned_genesis"} {
				if s[k] == nil && in[k] != nil {
					s[k] = in[k]
				}
			}
			pos := j.head.Pos
			r := invocation(s, modules, root, j)
			if r.Verdict == "ADMIT" && s["receipt_env"] != nil {
				r = journalCommitInput(j, s, Obj(s["receipt_env"]), root)
			}
			if checked := journalWant(s, r); checked.Verdict != "ADMIT" {
				return checked
			}
			if s["expect_zero_writes"] == true && j.head.Pos != pos {
				return journalFail("unexpected journal writes at " + Str(s["label"]))
			}
			if addr, ok := s["expect_cached_receipt_ca"]; ok {
				id := journalHash(Obj(Obj(s["invocation"])["payload"]))
				if journalHash(j.receipts[id]) != Str(addr) {
					return journalFail("cached receipt digest mismatch")
				}
			}
		}
		return journalVerdict("")
	}
	steps := in["steps"]
	if runner == "restart_recovery" {
		steps = in["pre_restart_steps"]
	}
	r := run(steps)
	if r.Verdict != "ADMIT" {
		return r
	}
	if why := journalBalanceAsserts(j, in["check_balances"]); why != "" {
		return journalFail(why)
	}
	j, r = journalRestart(j, root)
	if j == nil {
		return r
	}
	if why := journalBalanceAsserts(j, in["check_balances"]); why != "" {
		return journalFail(why)
	}
	return run(in["post_restart_steps"])
}
