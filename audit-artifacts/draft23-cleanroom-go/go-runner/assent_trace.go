package seallink

import (
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"sort"
)

func traceCommitment(opening M, key string) (string, bool) {
	salt, e := hex.DecodeString(Str(opening["salt_hex"]))
	if e != nil || len(salt) != 32 {
		return "", false
	}
	value, e := Canonical(opening[key])
	if e != nil {
		return "", false
	}
	hash := hex.EncodeToString(taggedBytes("seallink-clause/1", salt, value))
	return hash, hash == opening["commitment_hex"]
}
func traceGuardFailure(step, why string) Result {
	return Result{Verdict: "FAIL", Detail: step + ": " + why}
}
func traceGuardAnchor(c *contractCheck, stage M, key, action string, pre bindingPoint, field string, doc M, unsigned bool) (M, Result) {
	hash := objectSHA(doc)
	if unsigned {
		hash = objectSHA(docPayload(doc))
	}
	txid := Str(stage[key])
	tx, code := c.anchor(txid, action, hash)
	if code != "" {
		return nil, refused(code)
	}
	if !originSpends(tx, pre) {
		return nil, refused("CHAIN_TX_CONSTRUCTION")
	}
	script, err := hex.DecodeString(Str(stage["opreturn_hex"]))
	if err != nil {
		return nil, refused("CHAIN_FRAME_INVALID")
	}
	annotated, code := DecodeFrame(script)
	actual, r := txFrame(tx)
	if code != "" || r != "" || !sameDoc(annotated, actual) {
		return nil, refused("CHAIN_FRAME_INVALID")
	}
	if field != "" && originPoint(stage[field]).Tx != txid {
		return nil, refused("CHAIN_FRAME_INVALID")
	}
	return tx, admitted()
}
func guardianStages(d M, b M, c *contractCheck) Result {
	// All certificates / assents are checked by VerifyOrigin. Independently
	// compare the trace's explicit derived outpoints and transition evidence.
	g := Obj(Obj(Obj(b["origin"])["payload"])["guardian_policy"])
	slots := Arr(g["slots"])
	if len(slots) == 0 {
		return traceGuardFailure("trace", "empty guardian roster")
	}
	a0, a1, a2, ro := Obj(d["stage_0_initial_activation"]), Obj(d["stage_1_appointment"]), Obj(d["stage_2_activation"]), Obj(d["roster_transition"])
	initial, app, roster := fixtureObject(a0["guardian_record"]), fixtureObject(a1["guardian_record"]), fixtureObject(ro["roster_record"])
	dst := docPayload(initial)
	pending := docPayload(app)
	rp := docPayload(roster)
	open := Obj(d["initial_guardian_1_disclosure"])
	guardHash, ok := traceCommitment(open, "name_pin")
	if !ok || guardHash != Obj(slots[0])["initial_guardian_commitment"] || !sameDoc(open["name_pin"], dst["guardian"]) {
		return traceGuardFailure("initial disclosure", "guardian NamePin commitment differs")
	}
	if h, ok := traceCommitment(Obj(d["majority_disclosure"]), "majority_obj"); !ok || h != Obj(Obj(Obj(b["origin"])["payload"])["claims"])["majority_commitment"] {
		return traceGuardFailure("majority disclosure", "opening differs")
	}
	active := originPoint(a0["derived_active_outpoint"])
	vacant := originPoint(a0["vacant_after_halt"])
	next := originPoint(a1["derived_pending_outpoint"])
	active2 := originPoint(a2["derived_active_outpoint"])
	slot0 := originPoint(Obj(slots[0])["vacant_utxo"])
	if slot0 != originPoint(dst["prev_outpoint"]) {
		return traceGuardFailure("initial activation", "spends wrong vacant slot")
	}
	if _, r := traceGuardAnchor(c, a0, "activation_txid", "0x12", slot0, "derived_active_outpoint", initial, false); r.Verdict != "ADMIT" {
		return traceFailure("initial activation", r, "ADMIT", "")
	}
	if active.N != Int(dst["active_vout"]) || originOutput(c.chain, active)["script_pubkey_hex"] != originScriptHex(dst["active_policy"]) {
		return traceGuardFailure("initial activation", "active output differs")
	}
	halt := Obj(Obj(c.chain["txs"])[Str(a0["halt_txid"])])
	if !activeRecord(c.chain, halt) || CheckWitness(c.chain, halt) != "" || !originSpends(halt, active) || vacant.Tx != a0["halt_txid"] || originOutput(c.chain, vacant)["script_pubkey_hex"] != originScriptHex(Obj(g["roster_seal"])["script_policy"]) {
		return traceGuardFailure("guardian halt", "vacant output or spend evidence differs")
	}
	if vacant != originPoint(pending["prev_outpoint"]) {
		return traceGuardFailure("appointment", "wrong incoming slot")
	}
	proposal, r := traceGuardAnchor(c, a1, "anchor_txid", "0x0d", vacant, "derived_pending_outpoint", app, false)
	if r.Verdict != "ADMIT" {
		return traceFailure("appointment", r, "ADMIT", "")
	}
	if next.N != Int(pending["pending_vout"]) || originOutput(c.chain, next)["script_pubkey_hex"] != originScriptHex(pending["pending_policy"]) {
		return traceGuardFailure("appointment", "pending script differs")
	}
	activate, r := traceGuardAnchor(c, a2, "activation_txid", "0x0e", next, "derived_active_outpoint", app, true)
	if r.Verdict != "ADMIT" {
		return traceFailure("successor activation", r, "ADMIT", "")
	}
	if active2.N != 0 || originOutput(c.chain, active2)["script_pubkey_hex"] != a2["active_script_pubkey_hex"] || originScriptHex(pending["active_policy"]) != a2["active_script_pubkey_hex"] || Int(activate["confirmed_height"])-Int(proposal["confirmed_height"]) < Int(pending["effective_delay_blocks"]) {
		return traceGuardFailure("successor activation", "output or CSV maturity differs")
	}
	validBranch := false
	for _, v := range Arr(activate["inputs"]) {
		i := Obj(v)
		if i["prev_txid"] != next.Tx || Int(i["prev_vout"]) != next.N {
			continue
		}
		seq := Int(i["sequence"])
		w := Arr(i["witness"])
		validBranch = seq&(1<<31|1<<22) == 0 && seq&65535 >= Int(pending["effective_delay_blocks"]) && len(w) == 4 && selectorIs(w[1], false) && selectorIs(w[2], false)
	}
	if !validBranch {
		return traceGuardFailure("successor activation", "CSV branch differs")
	}
	rt, r := traceGuardAnchor(c, ro, "anchor_txid", "0x0f", originPoint(g["roster_seal"]), "", roster, false)
	if r.Verdict != "ADMIT" {
		return traceFailure("roster transition", r, "ADMIT", "")
	}
	if Int(rt["confirmed_height"]) < Int(activate["confirmed_height"]) || rp["prev_revision"] != g["revision"] || Int(rp["revision"]) != Int(g["revision"])+1 || originOutput(c.chain, bindingPoint{Str(ro["anchor_txid"]), Int(rp["next_roster_vout"])})["script_pubkey_hex"] != originScriptHex(rp["next_roster_policy"]) {
		return traceGuardFailure("roster transition", "successor revision or output differs")
	}
	return admitted()
}

func runGuardianTrace(d M, mods []string, root string, t *traceSteps) Result {
	b := traceOrigin(d)
	ch := Obj(d["chain_state"])
	issuer := Obj(docPayload(Obj(b["origin"]))["issuer"])
	pins := []any{M{"name": issuer["name"], "registration": issuer["registration"]}}
	if !sameDoc(pins, d["trusted_origin_issuer_pins"]) {
		return journalFail("guardian trace issuer pin differs from the origin registration")
	}
	in := M{"chain": ch, "origin_bundle": b, "trusted_origin_issuer_pins": pins}
	initial, rpin := VerifyOrigin(in, mods, root)
	if initial.Verdict != "ADMIT_WARD" {
		return traceFailure("initial binding", initial, "ADMIT_WARD", "")
	}
	if initial.Verdict == "ADMIT_WARD" && !sameDoc(rpin["registration"], Obj(b["name_binding"])["registration"]) {
		return journalFail("origin: active registration differs")
	}
	c := contractCheck{in: in, chain: ch, modules: mods, root: root}
	stages := guardianStages(d, b, &c)
	if stages.Verdict != "ADMIT" {
		return traceFailure("roster", stages, "ADMIT", "")
	}
	contract := fixtureObject(d["contract"])
	opening := Obj(d["machine_clause_0_disclosure"])
	index := Int(opening["index"])
	clauses := Arr(contract["clause_commitments"])
	if h, ok := traceCommitment(opening, "clause"); !ok || index < 0 || index >= int64(len(clauses)) || h != clauses[index] {
		return journalFail("disclosed machine clause: commitment differs")
	}
	for _, v := range Arr(d["assent_verdicts"]) {
		step := Obj(v)
		env := fixtureObject(step["assent"])
		args := maps.Clone(in)
		args["contract"] = contract
		args["assent"] = env
		r, _ := contractRun("assent", args, mods, root)
		t.add(Str(step["id"]), r, Str(step["expected_verdict"]), Str(step["expected_refusal"]))
		if r.Verdict == "ADMIT" {
			gc := Obj(docPayload(env)["guardian_context"])
			if gc["revision"] != step["verified_revision"] || gc["event_class"] != step["derived_event_class"] {
				t.fail("authenticated guardian context differs")
			}
			var slots, names []any
			for _, v := range Arr(env["guardian_approvals"]) {
				approval := Obj(v)
				slots = append(slots, approval["slot"])
				names = append(names, approval["guardian_name"])
			}
			if !sameDoc(slots, step["verified_slots"]) || !sameDoc(names, step["verified_guardians"]) {
				t.fail("authenticated slots or signer names differ")
			}
		}
	}
	cot := Obj(d["co_tenant_same_role_contract"])
	args := maps.Clone(in)
	args["contract"] = fixtureObject(cot["contract"])
	args["assents"] = fixtureObjects(cot["assents"])
	delete(args, "origin_bundle")
	r, _ := contractRun("contract_assents", args, mods, root)
	t.add("co-tenant coverage", r, Str(cot["expected_verdict"]), "")
	var ids []string
	for _, v := range Arr(args["assents"]) {
		ids = append(ids, Str(docPayload(Obj(v))["party_id"]))
	}
	sort.Strings(ids)
	if !slices.Equal(ids, stringsIn(cot["expected_covered_party_ids"])) {
		t.fail("co-tenant party coverage: covered party IDs differ")
	}
	rec := Obj(d["name_recovery_positive_traces"])
	b2, b3 := fixtureObject(rec["candidate_b2"]), fixtureObject(rec["candidate_b3"])
	for _, branch := range []string{"branch_a_timely_0x10_cancel_restores_b1", "branch_b_post_delay_recovery_promotes_b3"} {
		v := Obj(rec[branch])
		ch := Obj(v["chain_state"])
		bundle := maps.Clone(b)
		bindings := []any{b2}
		obsolete := b2
		refusalField := "expected_cancelled_b2_refusal"
		if branch == "branch_b_post_delay_recovery_promotes_b3" {
			bindings = append(bindings, b3)
			obsolete = Obj(b["name_binding"])
			refusalField = "expected_superseded_b1_refusal"
		}
		bundle["recovery_bindings"] = bindings
		args := maps.Clone(in)
		args["chain"] = ch
		args["origin_bundle"] = bundle

		status, pin := VerifyOrigin(args, mods, root)
		t.add(branch+" active binding", status, Str(v["expected_verdict"]), "")
		if status.Verdict == "ADMIT_WARD" {
			state := newOriginWalk(ch, bundle, mods, root)
			start := Int(Obj(Obj(ch["txs"])[Str(b["name_binding_txid"])])["confirmed_height"])
			code := state.walk(start, Int(ch["tip_height"]), 1024)
			if code != "" {
				t.fail(branch + ": walk refused " + code)
			}
			if code == "" && (state.active.id != v["expected_active_binding_id"] || state.seal != originPoint(v["expected_active_recovery_seal"]) || pin["name"] != state.lines[state.active.reg].name) {
				t.fail(branch + ": active name, binding or continuation seal differs")
			}
		}
		args["assert_binding_id"] = objectSHA(obsolete)
		neg, _ := VerifyOrigin(args, mods, root)
		t.add(branch+" obsolete binding", neg, "REFUSE", Str(v[refusalField]))
	}
	return Result{Verdict: "PASS", Detail: fmt.Sprintf("%d ward assent cases, co-tenant coverage and two recovery branches", len(Arr(d["assent_verdicts"])))}
}
