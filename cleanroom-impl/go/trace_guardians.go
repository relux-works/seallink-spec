package main

import (
	"fmt"
	"sort"
)

// Trace-local framing is independent of the goldens and decoded on-chain
// frames. All reported hashes and outpoints derive from signed documents or
// predecessor outputs; authenticated state also needs active-chain evidence.
func traceGuardianFrame(action byte, commit string) string {
	return ledgerHex(ledgerJoin([]byte{0x6a, 5, 'S', 'L', 'N', 'K', action, 34, 1}, ledgerBytes(commit), []byte{0}))
}
func traceGuardianEvidence(in obj, id any) string {
	tx := contractTx(in, id)
	if tx == nil {
		return "missing transaction"
	}
	if len(list(tx["inputs"])) == 0 {
		return "missing transaction inputs"
	}
	depth, active := coreTxDepth(object(in["chain"]), tx)
	if !active || depth <= 0 {
		return "missing active-chain inclusion"
	}
	return "verified"
}
func traceRecoveryEvidence(in, b, origin obj) string {
	rec := object(origin["name_recovery"])
	seal := object(rec["recovery_seal"])
	out := contractOutput(in, seal)
	id := out["spent_by_txid"]
	if id == nil {
		return "missing recovery spender"
	}
	if e := traceGuardianEvidence(in, id); e != "verified" {
		return e
	}
	return "incomplete authenticated recovery"
}
func traceGuardians(s obj, r traceRecord) {
	b := traceOrigin(s)
	origin := traceObj(s["origin"])
	op := payload(origin)
	disc := object(s["initial_guardian_1_disclosure"])
	object(object(b["initial_guardian_disclosures"])["1"])["name_pin"] = disc["name_pin"]
	base := obj{"origin_bundle": b, "chain": s["chain_state"], "contract": traceObj(s["contract"]), "enabled_modules": []any{"core"}, "trusted_origin_issuer_pins": s["trusted_origin_issuer_pins"]}
	for _, x := range []struct{ k, field string }{{"majority_disclosure", "majority_obj"}, {"initial_guardian_1_disclosure", "name_pin"}, {"machine_clause_0_disclosure", "clause"}} {
		d := object(s[x.k])
		r(x.k, ledgerHex(wireTag("seallink-clause/1", ledgerBytes(d["salt_hex"]), wireJCS(d[x.field]))), d["commitment_hex"])
	}
	for _, v := range list(s["assent_verdicts"]) {
		step := object(v)
		in := shallow(base)
		doc := traceObj(step["assent"])
		in["assent"] = doc
		actual := safeExecute("assent", in)
		path := "assent/" + str(step["id"])
		r(path+"/verdict", actual, traceVerdict(step))
		if step["verified_slots"] != nil {
			var slots, names []any
			var revision any = actual
			if actual == "ADMIT" {
				for _, entry := range list(doc["guardian_approvals"]) {
					m := object(entry)
					slots = append(slots, m["slot"])
					names = append(names, m["guardian_name"])
				}
				revision = object(payload(doc)["guardian_context"])["revision"]
			}
			r(path+"/verified-slots", slots, step["verified_slots"])
			r(path+"/verified-guardians", names, step["verified_guardians"])
			r(path+"/verified-revision", revision, step["verified_revision"])
			var class string
			if payload(doc)["type"] == "seallink-assent/1" && payload(doc)["target_type"] == "seallink-contract/1" {
				class = "contract_assent"
			}
			r(path+"/event-class", class, step["derived_event_class"])
		}
	}
	co := object(s["co_tenant_same_role_contract"])
	in := shallow(base)
	in["contract"] = traceObj(co["contract"])
	in["assents"] = traceDocs(co["assents"])
	verdict := safeExecute("contract_assents", in)
	r("co-tenant/verdict", verdict, traceVerdict(co))
	var parties []any
	if verdict == "ADMIT" {
		for _, a := range list(in["assents"]) {
			parties = append(parties, payload(object(a))["party_id"])
		}
	}
	sort.Slice(parties, func(i, j int) bool { return str(parties[i]) < str(parties[j]) })
	r("co-tenant/party-ids", parties, co["expected_covered_party_ids"])
	for _, x := range []struct {
		key    string
		action byte
		commit string
		id     any
	}{{"origin", 9, coreAddr(origin), s["origin_anchor_txid"]}, {"name_binding", 12, coreAddr(traceObj(s["name_binding"])), s["name_binding_txid"]}} {
		r(x.key+"/frame", traceGuardianFrame(x.action, x.commit), s[x.key+"_opreturn_hex"])
		r(x.key+"/ledger-commitment", contractFrame(contractTx(base, x.id), fmt.Sprintf("0x%02x", x.action), x.commit), true)
	}
	guard := object(op["guardian_policy"])
	initial := object(s["stage_0_initial_activation"])
	appointment := object(s["stage_1_appointment"])
	activation := object(s["stage_2_activation"])
	revision := object(s["roster_transition"])
	g0 := traceObj(initial["guardian_record"])
	g1 := traceObj(appointment["guardian_record"])
	gr := traceObj(revision["roster_record"])
	first := object(contractSlot(guard, payload(g0)["slot"])["vacant_utxo"])
	id0 := contractOutput(base, first)["spent_by_txid"]
	out0 := contractPoint(id0, payload(g0)["active_vout"])
	halt := contractOutput(base, out0)["spent_by_txid"]
	vacant := contractPoint(halt, ledgerNumber(0))
	id1 := contractOutput(base, vacant)["spent_by_txid"]
	pending := contractPoint(id1, payload(g1)["pending_vout"])
	id2 := contractOutput(base, pending)["spent_by_txid"]
	out2 := contractPoint(id2, ledgerNumber(0))
	rosterSeal := object(guard["roster_seal"])
	rid := contractOutput(base, rosterSeal)["spent_by_txid"]
	for _, x := range []struct {
		key    string
		stage  obj
		id     any
		field  string
		action byte
		commit string
	}{{"initial", initial, id0, "activation_txid", 18, coreAddr(g0)}, {"appointment", appointment, id1, "anchor_txid", 13, coreAddr(g1)}, {"activation", activation, id2, "activation_txid", 14, coreAddr(payload(g1))}, {"roster", revision, rid, "anchor_txid", 15, coreAddr(gr)}} {
		r(x.key+"/spender-txid", x.id, x.stage[x.field])
		r(x.key+"/frame", traceGuardianFrame(x.action, x.commit), x.stage["opreturn_hex"])
		r(x.key+"/ledger-commitment", contractFrame(contractTx(base, x.id), fmt.Sprintf("0x%02x", x.action), x.commit), true)
		r(x.key+"/transaction-evidence", traceGuardianEvidence(base, x.id), "verified")
	}
	r("initial/active-outpoint", out0, initial["derived_active_outpoint"])
	r("initial/active-script", contractMatchesScript(contractOutput(base, out0), object(payload(g0)["active_policy"])), true)
	r("initial/halt-txid", halt, initial["halt_txid"])
	r("initial/vacant-outpoint", vacant, initial["vacant_after_halt"])
	r("initial/vacant-script", contractMatchesScript(contractOutput(base, vacant), object(rosterSeal["script_policy"])), true)
	r("appointment/prev-outpoint", coreSamePoint(object(payload(g1)["prev_outpoint"]), vacant), true)
	r("appointment/pending-outpoint", pending, appointment["derived_pending_outpoint"])
	r("appointment/pending-script", contractMatchesScript(contractOutput(base, pending), object(payload(g1)["pending_policy"])), true)
	r("activation/active-outpoint", out2, activation["derived_active_outpoint"])
	spk, _, c := ledgerCompile(object(payload(g1)["active_policy"]))
	r("activation/compiled-script", ledgerHex(spk), activation["active_script_pubkey_hex"])
	r("activation/ledger-script", c == "" && contractOutput(base, out2)["script_pubkey_hex"] == ledgerHex(spk), true)
	d := coreInt(payload(g1)["effective_delay_blocks"], -1)
	a := contractTx(base, id2)
	_, witness, _ := ledgerCompile(object(payload(g1)["pending_policy"]))
	csv := false
	for _, v := range list(a["inputs"]) {
		p := object(v)
		w := list(p["witness"])
		seq := coreInt(p["sequence"], -1)
		if p["prev_txid"] == id1 && coreEqual(p["prev_vout"], pending["vout"]) && seq >= 0 && seq&0x80400000 == 0 && (seq&65535) >= d && len(w) == 4 && coreDER(w[0]) && !contractCastBool(ledgerBytes(w[1])) && !contractCastBool(ledgerBytes(w[2])) && w[3] == ledgerHex(witness) {
			csv = true
		}
	}
	r("activation/csv-guardian-witness", csv && coreInt(a["confirmed_height"], -1) >= coreInt(contractTx(base, id1)["confirmed_height"], 0)+d, true)
	roster, _, _, e := contractRoster(base, b, op, coreInt(object(base["chain"])["tip_height"], -1))
	r("roster/effective-revision", e == "" && coreEqual(roster["revision"], payload(gr)["revision"]), true)
	rec := object(s["name_recovery_positive_traces"])
	b = shallow(b)
	b["recovery_bindings"] = []any{traceObj(rec["candidate_b2"]), traceObj(rec["candidate_b3"])}
	for _, k := range []string{"branch_a_timely_0x10_cancel_restores_b1", "branch_b_post_delay_recovery_promotes_b3"} {
		z := object(rec[k])
		i := shallow(base)
		i["origin_bundle"] = b
		i["chain"] = z["chain_state"]
		capture := obj{}
		i["__recovery_result"] = capture
		code, ok := coreRecovery(i, b, op, coreInt(object(i["chain"])["tip_height"], -1))
		status := safeExecute("origin_status", i)
		if status == "UNIMPLEMENTED" {
			status = traceRecoveryEvidence(i, b, op)
		}
		r(k+"/status", status, "ADMIT_WARD")
		var bind, seal any = capture["binding_id"], capture["seal"]
		if !ok || code != "" {
			if code == "" {
				code = traceRecoveryEvidence(i, b, op)
			}
			bind = code
			seal = code
		}
		r(k+"/binding", bind, z["expected_active_binding_id"])
		r(k+"/seal", seal, z["expected_active_recovery_seal"])
		current := traceObj(s["name_binding"])
		key := "expected_superseded_b1_refusal"
		if z["expected_cancelled_b2_refusal"] != nil {
			key = "expected_cancelled_b2_refusal"
			current = traceObj(rec["candidate_b2"])
		}
		i["assert_binding_id"] = coreAddr(current)
		result := safeExecute("origin_status", i)
		if result == "UNIMPLEMENTED" {
			result = traceRecoveryEvidence(i, b, op)
		}
		r(k+"/obsolete", result, z[key])
	}
}
