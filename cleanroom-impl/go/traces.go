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
			if step["receipt"] != nil && step["expected_verdict"] == "ADMIT" {
				r(id+"/reservation", lastJournal(j, "reservation"), traceObj(object(step["journal_write"])["entry"]))
				r(id+"/receipt-settlement", lastJournal(j, "settlement"), traceObj(object(step["settlement_journal_write"])["entry"]))
			}
			if step["verified_slots"] != nil {
				r(id+"/verified-authority", nil, step["verified_slots"])
			}
			if step["dropped_before_model_context"] == true {
				r(id+"/pre-admission-drop", actual == "WIRE_SIGNATURE", true)
			}
		} else {
			in["seal"] = object(payload(grant)["revocation"])["seal"]
			verdict := safeExecute("seal", in)
			r(id+"/seal", verdict, step["expected_seal_refusal"])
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
func traceGuardians(s obj, r traceRecord) {
	b := traceOrigin(s)
	base := obj{"origin_bundle": b, "chain": s["chain_state"], "contract": traceObj(s["contract"]), "enabled_modules": []any{"core"}, "trusted_origin_issuer_pins": s["trusted_origin_issuer_pins"]}
	for k, field := range map[string]string{"majority_disclosure": "majority_obj", "initial_guardian_1_disclosure": "name_pin", "machine_clause_0_disclosure": "clause"} {
		d := object(s[k])
		r(k, hex.EncodeToString(wireTag("seallink-clause/1", decodeHex(d["salt_hex"]), wireJCS(d[field]))), d["commitment_hex"])
	}
	for _, v := range list(s["assent_verdicts"]) {
		step := object(v)
		in := shallow(base)
		in["assent"] = traceObj(step["assent"])
		actual := safeExecute("assent", in)
		r("assent/"+str(step["id"]), actual, traceVerdict(step))
		if step["verified_slots"] != nil {
			r("assent/verified-slots", nil, step["verified_slots"])
		}
	}
	co := object(s["co_tenant_same_role_contract"])
	in := shallow(base)
	in["contract"] = traceObj(co["contract"])
	in["assents"] = traceDocs(co["assents"])
	r("co-tenant/verdict", safeExecute("contract_assents", in), traceVerdict(co))
	var parties []any
	for _, a := range list(in["assents"]) {
		parties = append(parties, payload(object(a))["party_id"])
	}
	sort.Slice(parties, func(i, j int) bool { return str(parties[i]) < str(parties[j]) })
	r("co-tenant/party-ids", parties, co["expected_covered_party_ids"])
	rec := object(s["name_recovery_positive_traces"])
	b = shallow(b)
	b["recovery_bindings"] = []any{traceObj(rec["candidate_b2"]), traceObj(rec["candidate_b3"])}
	for _, k := range []string{"branch_a_timely_0x10_cancel_restores_b1", "branch_b_post_delay_recovery_promotes_b3"} {
		z := object(rec[k])
		i := shallow(base)
		i["chain"] = z["chain_state"]
		i["origin_bundle"] = b
		// The origin evaluator currently exposes a verdict, but no derived recovery outpoint.
		actual := safeExecute("origin_status", i)
		r(k+"/status", actual, "ADMIT_WARD")
		r(k+"/binding", nil, z["expected_active_binding_id"])
		r(k+"/seal", nil, z["expected_active_recovery_seal"])
		key := "expected_cancelled_b2_refusal"
		candidate := "candidate_b2"
		if z[key] == nil {
			key = "expected_superseded_b1_refusal"
			candidate = ""
		}
		current := traceObj(s["name_binding"])
		if candidate != "" {
			current = traceObj(rec[candidate])
		}
		i["assert_binding_id"] = digest(wireJCS(payload(current)))
		r(k+"/obsolete", safeExecute("origin_status", i), z[key])
	}
	// Each historic stage requires authenticating the transition before its outpoint can be used.
	for _, k := range []string{"stage_0_initial_activation", "stage_1_appointment", "stage_2_activation", "roster_transition"} {
		stage := object(s[k])
		id := str(stage["activation_txid"])
		if id == "" {
			id = str(stage["anchor_txid"])
		}
		tx := object(object(object(s["chain_state"])["txs"])[id])
		r(k+"/anchor-frame", tx["opreturn_hex"], stage["opreturn_hex"])
		r(k+"/authenticated-transition", "UNIMPLEMENTED", "verified transition")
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
			r(k+"/verified-crash-replay", "UNIMPLEMENTED", d["expected_verdict_after_restart"])
			continue
		}
		tracePatch(chain, object(d["chain_patch"]))
		a := shallow(i)
		if v := d["invocation"]; v != nil {
			a["invocation"] = traceObj(v)
		}
		actual := safeExecute("invocation", a)
		r(k+"/verdict", actual, traceVerdict(d))
		if d["cached_receipt_content_addr"] != nil {
			r(k+"/cached-receipt", object(lastJournal(j, "settlement"))["receipt_sha256"], d["cached_receipt_content_addr"])
		}
		if d["expected_settled_balances"] != nil {
			r(k+"/balances", j["quotas_used"], d["expected_settled_balances"])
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
