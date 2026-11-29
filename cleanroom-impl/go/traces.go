package main

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// The four published traces have different record layouts (RUNNERS §1).
// Goldens travel to the comparator only. Input records are unwrapped via .object.
func traceObj(record any) obj { return object(object(record)["object"]) }
func traceDocs(records any) []any {
	var r []any
	for _, v := range list(records) {
		r = append(r, traceObj(v))
	}
	return r
}
func tracePatch(dst, patch obj) {
	for k, v := range patch {
		if m := object(v); m != nil && object(dst[k]) != nil {
			tracePatch(object(dst[k]), m)
		} else {
			dst[k] = v
		}
	}
}

type traceRecord = func(string, any, any)

func traceGoldens(p string, v any, r traceRecord) {
	switch x := v.(type) {
	case obj:
		if doc := traceObj(x); doc != nil && x["canonical_jcs"] != nil {
			checks := []struct {
				key    string
				actual any
			}{{"canonical_jcs", string(wireJCS(doc))}, {"object_id", digest(wireJCS(payload(doc)))}, {"content_addr", digest(wireJCS(doc))}, {"signing_digest", hex.EncodeToString(tagged(str(payload(doc)["type"]), wireJCS(payload(doc))))}}
			for _, c := range checks {
				if expected, ok := x[c.key]; ok {
					r(p+"/"+c.key, c.actual, expected)
				}
			}
			return
		}
		if entry := traceObj(x["entry"]); x["c_before"] != nil && entry != nil {
			r(p+"/entry-predecessor", entry["prev_commitment"], x["c_before"])
			r(p+"/entry-commitment", nextCommit(str(x["c_before"]), entry), x["c_after"])
		}
		var keys []string
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			traceGoldens(p+"/"+k, x[k], r)
		}
	case []any:
		for i, a := range x {
			traceGoldens(fmt.Sprintf("%s/%d", p, i), a, r)
		}
	}
}
func traceVerdict(step obj) string {
	if step["expected_verdict"] == "REFUSE" {
		return str(step["expected_refusal"])
	}
	return str(step["expected_verdict"])
}
func runTrace(s obj, r traceRecord) {
	traceGoldens("objects", s, r)
	switch s["suite"] {
	case "trace-01-mail-offline-revoke", "trace-04-agent-guardian-intake":
		traceSteps(s, r)
	case "trace-02-guardian-succession-assent":
		traceGuardians(s, r)
	case "trace-03-delegation-pool-single-use":
		traceRows(s, r)
	default:
		r("trace type", s["suite"], "known suite")
	}
}
func traceOrigin(s obj) obj {
	b := obj{"origin": traceObj(s["origin"]), "origin_anchor_txid": s["origin_anchor_txid"], "name_binding": traceObj(s["name_binding"]), "name_binding_txid": s["name_binding_txid"]}
	if v := s["guardian_records"]; v != nil {
		b["guardian_records"] = traceDocs(v)
		b["guardian_assents"] = traceDocs(s["guardian_assents"])
		b["initial_guardian_disclosures"] = s["initial_guardian_disclosures"]
	} else {
		for _, k := range []string{"stage_0_initial_activation", "stage_1_appointment"} {
			stage := object(s[k])
			b["guardian_records"] = append(list(b["guardian_records"]), traceObj(stage["guardian_record"]))
			b["guardian_assents"] = append(list(b["guardian_assents"]), traceObj(stage["guardian_assent"]))
		}
		b["roster_records"] = []any{traceObj(object(s["roster_transition"])["roster_record"])}
		d := object(s["initial_guardian_1_disclosure"])
		b["initial_guardian_disclosures"] = obj{"1": obj{"salt_hex": d["salt_hex"]}}
		m := object(s["majority_disclosure"])
		b["majority_salt_hex"] = m["salt_hex"]
		b["opened_majority_unix"] = object(m["majority_obj"])["majority_unix"]
	}
	return b
}
func traceSteps(s obj, r traceRecord) {
	chain := object(s["initial_chain_state"])
	j := object(s["initial_journal_state"])
	ledger := object(s["ledger_state"])
	base := obj{"chain": chain, "journal": j, "executor_cfg": s["executor_config"], "enabled_modules": []any{"core"}, "trusted_origin_issuer_pins": s["trusted_origin_issuer_pins"]}
	for _, v := range list(s["steps"]) {
		step := object(v)
		id := fmt.Sprintf("step-%d", num(step["step"]))
		tracePatch(chain, object(step["chain_patch"]))
		in := shallow(base)
		grant := traceObj(s["grant"])
		b := obj{}
		if ref := str(step["grant_ref"]); ref != "" {
			grant = traceObj(s[ref])
			b["origin_bundle"] = traceOrigin(s)
			in["raw_message_hex"] = hex.EncodeToString([]byte(str(s["raw_message_utf8"])))
		} else {
			b["recipient_auth_proof"] = ledger["recipient_auth_proof"]
			b["recipient_manifest"] = traceObj(ledger["recipient_manifest"])
			b["manifests"] = chain["manifests"]
			in["raw_message_hex"] = ledger["mime_bytes_hex"]
		}
		b["grants"] = []any{grant}
		in["bundle"] = b
		in["actual_message_meta"] = step["actual_message_meta"]
		if rec := step["invocation"]; rec != nil {
			in["invocation"] = traceObj(rec)
			actual := safeExecute("invocation", in)
			r(id+"/verdict", actual, traceVerdict(step))
			if receipt := traceObj(step["receipt"]); receipt != nil {
				signed := payload(receipt)
				result := traceObj(step["result_object"])
				r(id+"/receipt-signature", wireCheck(receipt, in, "seallink-receipt/1"), "")
				r(id+"/receipt-invocation", digest(wireJCS(payload(object(in["invocation"])))), signed["invocation_id"])
				if result != nil {
					r(id+"/result-digest", digest(wireJCS(result)), signed["result_sha256"])
					if result["mime_sha256"] != nil {
						r(id+"/message-digest", digest(decodeHex(ledger["mime_bytes_hex"])), result["mime_sha256"])
					}
				}
			}
			if step["settlement_journal_write"] != nil {
				r(id+"/commit", stateCommit(in, j, traceObj(step["receipt"])), "")
				r(id+"/reservation", lastJournal(j, "reservation"), traceObj(object(step["journal_write"])["entry"]))
				r(id+"/receipt-settlement", lastJournal(j, "settlement"), traceObj(object(step["settlement_journal_write"])["entry"]))
			}
			if step["verified_slots"] != nil {
				var slots, names []any
				if actual == "ADMIT" {
					for _, v := range list(grant["guardian_approvals"]) {
						a := object(v)
						slots = append(slots, a["slot"])
						names = append(names, a["guardian_name"])
					}
				}
				r(id+"/verified-authority", slots, step["verified_slots"])
				r(id+"/verified-guardians", names, step["verified_guardians"])
				r(id+"/event-class", schemaAction(str(payload(object(in["invocation"]))["action"]))["guardian_event_class"], step["derived_event_class"])
			}
			if step["dropped_before_model_context"] == true {
				r(id+"/pre-admission-drop", actual == "WIRE_SIGNATURE", true)
			}
		} else {
			in["seal"] = object(payload(grant)["revocation"])["seal"]
			verdict := safeExecute("seal", in)
			r(id+"/seal", verdict, step["expected_seal_refusal"])
			if verdict == "SEAL_SPENT" {
				seal := object(in["seal"])
				out := contractOutput(in, seal)
				spend := out["mempool_spent_by"]
				if spend == nil {
					spend = out["spent_by_txid"]
				}
				body := obj{"cause": "SEAL_SPENT", "subject": obj{"subject_kind": "grant", "subject_id": digest(wireJCS(payload(grant)))}, "observed_at": chain["now"], "observed_height": chain["tip_height"]}
				if spend != nil {
					body["spend_txid"] = spend
				}
				r(id+"/closure-append", stateRecordClosure(in, j, body), "")
			}
			r(id+"/closure", lastJournal(j, "closure"), traceObj(object(step["journal_write"])["entry"]))
		}
	}
}
func lastJournal(j obj, kind string) any {
	entries := list(j["entries"])
	for i := len(entries) - 1; i >= 0; i-- {
		e := object(entries[i])
		if e["kind"] == kind {
			return e
		}
	}
	return nil
}
func traceJournalCompare(prefix string, j obj, wants any, r traceRecord) {
	entries := list(j["entries"])
	r(prefix+"/entries", len(entries), len(list(wants)))
	for n, w := range list(wants) {
		var got any
		if n < len(entries) {
			got = entries[n]
		}
		r(fmt.Sprintf("%s/entry/%d", prefix, n), got, traceObj(object(w)["entry"]))
	}
}
func traceRows(s obj, r traceRecord) {
	root := traceObj(s["parent_grant"])
	p := payload(root)
	totals, code := poolTotals(p)
	agg := object(s["r85_aggregate_budget"])
	r("r85/pass", code == "", agg["passed"])
	rawTotals := obj{}
	for k, v := range totals {
		rawTotals[strings.Join([]string{k.kind, k.resource, k.unit, k.window}, "|")] = jNumber(v.Uint64())
	}
	r("r85/totals", rawTotals, agg["computed_totals"])
	poolBytes, poolCalls := uint64(0), uint64(0)
	for _, v := range list(object(p["delegate"])["pools"]) {
		q := object(v)
		n, ok := constraintUint(q["max"])
		if ok {
			switch q["kind"] {
			case "seallink/count":
				poolCalls += n
			case "seallink/bytes":
				poolBytes += n
			}
		}
	}
	r("r85/pool-bytes", jNumber(poolBytes), agg["pool_max_bytes"])
	r("r85/pool-calls", jNumber(poolCalls), agg["pool_max_calls"])
	for _, k := range []string{"r85_negative_parent", "r86_negative_parent"} {
		d := object(s[k])
		np := payload(object(d["object"]))
		var c string
		if k == "r85_negative_parent" {
			_, c = poolTotals(np)
		} else {
			_, c = rowRanges(np)
		}
		r(k, c, d["expected_refusal"])
	}
	chain := object(s["initial_chain_state"])
	child := object(s["child_1_trace"])
	grant := traceObj(s["child_1_single_use"])
	j := obj{"journal_id": s["station_a_journal_id"]}
	i := obj{"chain": chain, "bundle": obj{"grants": []any{root, grant}}, "executor_cfg": s["station_a_config"], "invocation": traceObj(child["invocation"]), "journal": j, "use_txid": child["use_txid_wrapper"], "enabled_modules": []any{"core"}}
	for _, k := range []string{"step_a_mempool_unconfirmed", "step_b_crash_in_effect_window", "step_c_confirmed_execute", "step_d_unauthenticated_replay_rejected", "step_e_authenticated_replay_same_invocation_id", "step_f_new_nonce_replay"} {
		d := object(child[k])
		if k == "step_b_crash_in_effect_window" {
			tracePatch(chain, object(s["confirm_use_tx_patch"]))
			cj := obj{"journal_id": s["station_a_crash_journal_id"]}
			crash := shallow(i)
			crash["journal"] = cj
			admission := safeExecute("invocation", crash)
			r(k+"/reservation-admission", admission, "ADMIT")
			restart, reason, supported := stateRestart(crash, cj)
			retry := reason
			if supported && reason == "" {
				crash["journal"] = restart
				retry = safeExecute("invocation", crash)
			} else if !supported {
				retry = "UNIMPLEMENTED"
			}
			r(k+"/verified-crash-replay", retry, d["expected_verdict_after_restart"])
			r(k+"/outcome", strings.ToLower(retry), d["expected_outcome"])
			body := object(object(lastJournal(cj, "reservation"))["body"])
			r(k+"/retained", body != nil && lastJournal(cj, "settlement") == nil, d["reservation_retained"])
			r(k+"/unsettled-lines", jNumber(uint64(len(list(body["reservations"])))), d["expected_unsettled_count"])
			r(k+"/no-second-effect", admission == "ADMIT" && retry == "UNCERTAIN" && len(list(restart["entries"])) == len(list(cj["entries"])), d["zero_second_effect"])
			traceJournalCompare(k+"/crash", cj, d["crash_journal_writes"], r)
			continue
		}
		tracePatch(chain, object(d["chain_patch"]))
		a := shallow(i)
		if v := d["invocation"]; v != nil {
			a["invocation"] = traceObj(v)
		}
		actual := safeExecute("invocation", a)
		r(k+"/verdict", actual, traceVerdict(d))
		if d["receipt"] != nil {
			a["actual_quota_usage"] = child["actual_quota_usage"]
			receipt := traceObj(d["receipt"])
			r(k+"/commit", stateCommit(a, j, receipt), "")
			r(k+"/signed-result", digest(wireJCS(traceObj(d["result_object"]))), payload(receipt)["result_sha256"])
			traceJournalCompare(k, j, d["journal_chain"], r)
		}
		if d["cached_receipt_content_addr"] != nil {
			r(k+"/cached-receipt", object(object(lastJournal(j, "settlement"))["body"])["receipt_sha256"], d["cached_receipt_content_addr"])
		}
		if d["expected_settled_balances"] != nil {
			balances := obj{}
			if used, ok := stateBalances(j); ok {
				for key, n := range used {
					balances[key.scope+"|"+key.quota] = jNumber(n)
				}
			}
			r(k+"/balances", balances, d["expected_settled_balances"])
		}
	}
	rv := object(s["child_2_issuer_revocation"])
	i["journal"] = obj{"journal_id": s["station_b_journal_id"]}
	i["executor_cfg"] = s["station_b_config"]
	i["bundle"] = obj{"grants": []any{root, traceObj(rv["grant"])}}
	for _, p := range [][2]string{{"first_invocation", "first_observation_refusal"}, {"subsequent_invocation", "subsequent_request_refusal"}} {
		i["invocation"] = traceObj(rv[p[0]])
		r("issuer-revocation/"+p[0], safeExecute("invocation", i), rv[p[1]])
	}
	r("issuer-revocation/closure", lastJournal(object(i["journal"]), "closure"), traceObj(object(rv["closure_journal_write"])["entry"]))
	rollback := object(s["atomic_quota_rollback"])
	j = obj{"journal_id": s["station_a_rollback_journal_id"]}
	i["journal"] = j
	i["executor_cfg"] = s["station_a_config"]
	i["bundle"] = obj{"grants": []any{root, traceObj(rollback["grant"])}}
	i["invocation"] = traceObj(rollback["invocation"])
	before := digest(wireJCS(j))
	actual := safeExecute("invocation", i)
	r("atomic-rollback/verdict", actual, traceVerdict(rollback))
	r("atomic-rollback/no-writes", jNumber(uint64(len(list(j["entries"])))), rollback["expected_journal_writes"])
	r("atomic-rollback/balances", reflect.DeepEqual(before, digest(wireJCS(j))), rollback["expected_balances_unchanged"])
}
