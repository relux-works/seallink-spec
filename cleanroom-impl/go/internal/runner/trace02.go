package runner

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/contracts"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/vecutil"
	"seallink-cleanroom/internal/wire"
)

// trace-02 (RUNNERS.md §1): guardian succession + ward assent + name_recovery branches.
// SPEC-GAP: RUNNERS.md gives trace-02 only a one-line scope; there is no step list or
// per-check contract, so the checks below are derived from the fixture keys.
func trace02() Result {
	t := newTally("trace-02-guardian-succession-assent.json")
	d := vecutil.Load("vectors/trace-02-guardian-succession-assent.json").(map[string]any)
	ch := mp(d["chain_state"])
	v := chain.New(ch)
	pins := arrOf(d["trusted_origin_issuer_pins"])

	// 1. fixture integrity: canonical_jcs / object_id / content_addr of every fixture
	var fixtures []string
	var walk func(path string, x any)
	walk = func(path string, x any) {
		switch m := x.(type) {
		case map[string]any:
			if cj, ok := m["canonical_jcs"].(string); ok {
				fixtures = append(fixtures, path)
				obj := mp(m["object"])
				ok := string(jcs.MustCanonical(obj)) == cj
				if id := chain.S(m, "object_id"); ok && id != "" {
					ok = id == hex.EncodeToString(wire.ObjectID(obj))
				}
				if ca := chain.S(m, "content_addr"); ok && ca != "" {
					ok = ca == hex.EncodeToString(wire.ContentAddr(obj))
				}
				if sd := chain.S(m, "signing_digest"); ok && sd != "" {
					ok = sd == hex.EncodeToString(wire.Digest(mp(obj["payload"])))
				}
				if sc := chain.S(m, "schema"); ok && sc != "" {
					r := wire.VerifyObject(obj, nil)
					ok = r.Code == ""
				}
				t.check("fixtures", path, ok, "fixture integrity")
				return
			}
			ks := make([]string, 0, len(m))
			for k := range m {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			for _, k := range ks {
				if k == "chain_state" {
					continue
				}
				walk(path+"."+k, m[k])
			}
		case []any:
			for i, e := range m {
				walk(fmt.Sprintf("%s[%d]", path, i), e)
			}
		}
	}
	walk("$", d)

	// 2. on-chain anchors: each SLNK frame is in its anchor tx and commits the fixture
	frame := func(name, txid, opHex string, action byte, commit ...string) {
		ok, detail := false, ""
		b, _ := hex.DecodeString(opHex)
		f, err := ledger.DecodeOpReturn(b)
		if err != nil || f.Action != action {
			detail = "decode"
		} else {
			tx := v.Tx(txid)
			for _, o := range chain.TxOpReturns(tx) {
				if hex.EncodeToString(o.Script) == opHex {
					ok = true
				}
			}
			if !ok {
				detail = "frame not in anchor tx"
			}
			cm := hex.EncodeToString(f.Commitment)
			hit := false
			for _, c := range commit {
				hit = hit || c == cm
			}
			if ok && !hit {
				ok, detail = false, "commitment "+cm
			}
		}
		t.check("anchors", name, ok, detail)
	}
	idOf := func(x any) string { return chain.S(mp(x), "object_id") }
	caOf := func(x any) string { return chain.S(mp(x), "content_addr") }
	frame("origin_0x09", chain.S(d, "origin_anchor_txid"), chain.S(d, "origin_opreturn_hex"), 0x09, idOf(d["origin"]), caOf(d["origin"]))
	frame("binding_0x0c", chain.S(d, "name_binding_txid"), chain.S(d, "name_binding_opreturn_hex"), 0x0c, idOf(d["name_binding"]), caOf(d["name_binding"]))
	s0, s1, s2, rt := mp(d["stage_0_initial_activation"]), mp(d["stage_1_appointment"]), mp(d["stage_2_activation"]), mp(d["roster_transition"])
	frame("stage0_0x12", chain.S(s0, "activation_txid"), chain.S(s0, "opreturn_hex"), 0x12, idOf(s0["guardian_record"]), caOf(s0["guardian_record"]))
	frame("stage1_0x0d", chain.S(s1, "anchor_txid"), chain.S(s1, "opreturn_hex"), 0x0d, idOf(s1["guardian_record"]), caOf(s1["guardian_record"]))
	frame("stage2_0x0e", chain.S(s2, "activation_txid"), chain.S(s2, "opreturn_hex"), 0x0e, idOf(s1["guardian_record"]), caOf(s1["guardian_record"]))
	frame("roster_0x0f", chain.S(rt, "anchor_txid"), chain.S(rt, "opreturn_hex"), 0x0f, idOf(rt["roster_record"]), caOf(rt["roster_record"]))

	// 3. slot lineage: halt spends the stage-0 active output, stage 1 spends the vacant output,
	// stage 2 spends the pending output; the stage-2 output script is the appointed policy.
	spends := func(name string, spender string, op map[string]any) {
		txid, vout := chain.S(op, "txid"), int64(0)
		vout, _ = chain.I(op, "vout")
		sp, ok := v.SpendOf(txid, vout)
		t.check("slot_lineage", name, ok && sp.Txid == spender, "spend")
	}
	act0 := mp(s0["derived_active_outpoint"])
	t.check("slot_lineage", "stage0_derived_active_outpoint", chain.S(act0, "txid") == chain.S(s0, "activation_txid") &&
		jnum(act0["vout"]) == jnum(chain.Mp(fx(s0["guardian_record"]), "payload")["active_vout"]), "derived")
	spends("halt_spends_stage0_active", chain.S(s0, "halt_txid"), act0)
	spends("stage1_spends_vacant_after_halt", chain.S(s1, "anchor_txid"), mp(s0["vacant_after_halt"]))
	spends("stage2_spends_pending", chain.S(s2, "activation_txid"), mp(s1["derived_pending_outpoint"]))
	a2 := mp(s2["derived_active_outpoint"])
	vo2, _ := chain.I(a2, "vout")
	spk, okSpk := v.OutputScript(chain.S(a2, "txid"), vo2)
	want, _, err := ledger.CompilePolicy(chain.Mp(chain.Mp(fx(s1["guardian_record"]), "payload"), "active_policy"))
	t.check("slot_lineage", "stage2_active_script", okSpk && err == nil && hex.EncodeToString(spk) == chain.S(s2, "active_script_pubkey_hex") &&
		hex.EncodeToString(want) == chain.S(s2, "active_script_pubkey_hex"), "script")

	// 4. origin status after succession + roster transition
	disc := mp(d["initial_guardian_1_disclosure"])
	maj := mp(d["majority_disclosure"])
	bundle := map[string]any{
		"origin": fx(d["origin"]), "origin_anchor_txid": d["origin_anchor_txid"],
		"name_binding": fx(d["name_binding"]), "name_binding_txid": d["name_binding_txid"],
		"guardian_records":             []any{fx(s0["guardian_record"]), fx(s1["guardian_record"])},
		"guardian_assents":             []any{fx(s0["guardian_assent"]), fx(s1["guardian_assent"])},
		"roster_records":               []any{fx(rt["roster_record"])},
		"initial_guardian_disclosures": map[string]any{"1": map[string]any{"salt_hex": disc["salt_hex"]}},
		"opened_majority_unix":         chain.Mp(maj, "majority_obj")["majority_unix"],
		"majority_salt_hex":            maj["salt_hex"],
	}
	gopts := origin.GateOpts{TrustedPins: pins, OperatorMinDepth: 1, MaxAutomatonSteps: 1024, MaxHistorySteps: 4096}
	ctx, code := origin.Run(v, bundle, gopts)
	slot1 := (*origin.SlotState)(nil)
	if ctx != nil {
		slot1 = ctx.Slots[1]
	}
	okSt := code == "" && ctx.St.Ward && ctx.Revision == 2 && slot1 != nil && slot1.State == "active" &&
		chain.S(slot1.Guardian, "name") == "id/guardian-carol" &&
		fmt.Sprint(slot1.Outpoint[0]) == chain.S(a2, "txid") && jnum(slot1.Outpoint[1]) == vo2
	detail := code
	if ctx != nil && slot1 != nil {
		detail += fmt.Sprintf(" ward=%v rev=%d slot1=%s %v %v", ctx.St.Ward, ctx.Revision, slot1.State, slot1.Guardian["name"], slot1.Outpoint)
	}
	t.check("origin_status", "post_succession_ward_rev2", okSt, detail)

	// 5. ward contract assents
	env := &contracts.Env{V: v, TrustedPins: pins, OperatorMinDepth: 1, MaxHistorySteps: 4096, MaxAutomatonSteps: 1024, RequireWriter: true, Bundle: bundle}
	ct := fx(d["contract"])
	for _, x := range arrOf(d["assent_verdicts"]) {
		av := mp(x)
		as := fx(av["assent"])
		r := contracts.VerifyAssent(env, ct, as, contracts.AssentOpts{})
		ok := outcomeEq(r.Code, chain.S(av, "expected_verdict"), chain.S(av, "expected_refusal"))
		det := r.Code
		if ok && chain.S(av, "expected_verdict") == "ADMIT" {
			gc := chain.Mp(chain.Mp(as, "payload"), "guardian_context")
			if ec := chain.S(av, "derived_event_class"); ec != "" && ec != chain.S(gc, "event_class") {
				ok, det = false, "event_class"
			}
			if rv, okr := chain.I(av, "verified_revision"); okr && (ctx == nil || rv != ctx.Revision) {
				ok, det = false, "revision"
			}
			var gs, ss []string
			for _, e := range chain.A(as, "guardian_approvals") {
				em := mp(e)
				sl, _ := chain.I(em, "slot")
				if ctx == nil || ctx.Slots[sl] == nil || chain.S(ctx.Slots[sl].Guardian, "name") != chain.S(em, "guardian_name") {
					ok, det = false, "slot guardian"
				}
				gs = append(gs, chain.S(em, "guardian_name"))
				ss = append(ss, fmt.Sprint(sl))
			}
			if strs(av["verified_guardians"]) != strings.Join(gs, ",") || strs(av["verified_slots"]) != strings.Join(ss, ",") {
				ok, det = false, "verified sets"
			}
		}
		t.check("assent_verdicts", chain.S(av, "id"), ok, det)
	}
	co := mp(d["co_tenant_same_role_contract"])
	var cas []any
	var pids []string
	for _, a := range arrOf(co["assents"]) {
		cas = append(cas, fx(a))
		pids = append(pids, chain.S(chain.Mp(fx(a), "payload"), "party_id"))
	}
	sort.Strings(pids)
	cc := contracts.VerifyContractAssents(env, fx(co["contract"]), cas, contracts.AssentOpts{}, nil)
	t.check("co_tenant", "same_role_party_id_coverage", outcomeEq(cc, chain.S(co, "expected_verdict"), "") && strings.Join(pids, ",") == strs(co["expected_covered_party_ids"]), cc)

	// 6. name_recovery continuation branches
	nr := mp(d["name_recovery_positive_traces"])
	rb := []any{fx(nr["candidate_b2"]), fx(nr["candidate_b3"])}
	for _, br := range []string{"branch_a_timely_0x10_cancel_restores_b1", "branch_b_post_delay_recovery_promotes_b3"} {
		b := mp(nr[br])
		bv := chain.New(mp(b["chain_state"]))
		bb := map[string]any{}
		for k, x := range bundle {
			bb[k] = x
		}
		bb["recovery_bindings"] = rb
		bc, code := origin.Run(bv, bb, gopts)
		ok := code == "" && bc.ActiveBindingID == chain.S(b, "expected_active_binding_id")
		det := code
		if bc != nil {
			det += " active=" + bc.ActiveBindingID + fmt.Sprint(" seal=", bc.RecoverySeal)
			ers := mp(b["expected_active_recovery_seal"])
			if ok && (fmt.Sprint(bc.RecoverySeal["txid"]) != chain.S(ers, "txid") || jnum(bc.RecoverySeal["vout"]) != jnum(ers["vout"])) {
				ok = false
			}
		}
		t.check("name_recovery", br+"/active", ok, det)
		for k, assert := range map[string]string{"expected_cancelled_b2_refusal": idOf(nr["candidate_b2"]), "expected_superseded_b1_refusal": idOf(d["name_binding"])} {
			want := chain.S(b, k)
			if want == "" {
				continue
			}
			o := gopts
			o.AssertBindingID = assert
			_, code := origin.Run(bv, bb, o)
			t.check("name_recovery", br+"/"+k, code == want, code)
		}
	}
	return t.res
}

func outcomeEq(code, verdict, refusal string) bool {
	if verdict == "ADMIT" || strings.HasPrefix(verdict, "ADMIT") {
		return code == ""
	}
	return code != "" && code == refusal
}

func jnum(x any) int64 {
	n, _ := chain.I(map[string]any{"x": x}, "x")
	return n
}

func strs(x any) string {
	var out []string
	for _, e := range arrOf(x) {
		out = append(out, fmt.Sprint(e))
	}
	return strings.Join(out, ",")
}

func init() {
	DirectSuites = append(DirectSuites, Suite{Name: "trace-02-guardian-succession-assent.json", Direct: trace02})
}
