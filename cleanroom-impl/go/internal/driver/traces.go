package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"seallink.audit/go/internal/domain"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"sort"
	"strings"
)

// Trace inputs are copied before patching. Golden journal records are assertions, never state.
type obj = map[string]any

func m(v any) obj                 { return protocol.Map(v) }
func arr(v any) []any             { return protocol.Array(v) }
func str(v any) string            { return protocol.String(v) }
func field(v any, key string) any { return m(v)[key] }
func record(v any) any            { return field(v, "object") }
func overlay(a, b obj) obj {
	out := obj{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		if sub, ok := v.(obj); ok && m(out[k]) != nil {
			out[k] = overlay(m(out[k]), sub)
		} else {
			out[k] = v
		}
	}
	return out
}
func digest(bytes []byte) string { h := sha256.Sum256(bytes); return hex.EncodeToString(h[:]) }

type traceChecks struct {
	passed int
	fail   []string
}

func (c *traceChecks) check(name string, ok bool, detail string) {
	if ok {
		c.passed++
	} else {
		c.fail = append(c.fail, name+": "+detail)
	}
}
func (c *traceChecks) decision(name string, o protocol.Observation, want, refusal string) {
	c.check(name, o.Incomplete == "" && o.Verdict == want && o.Code == refusal, fmt.Sprintf("expected %s/%s; got %s/%s %s", want, refusal, o.Verdict, o.Code, o.Incomplete))
}
func (c *traceChecks) artifacts(x any, path string) {
	switch a := x.(type) {
	case []any:
		for i, v := range a {
			c.artifacts(v, fmt.Sprintf("%s/%d", path, i))
		}
	case obj:
		if o, ok := a["object"]; ok && a["canonical_jcs"] != nil {
			raw, e := wire.Canonical(o)
			c.check(path+"/canonical", e == nil && string(raw) == str(a["canonical_jcs"]), "canonical byte mismatch")
			if want, ok := a["content_addr"]; ok {
				c.check(path+"/signed_hash", e == nil && digest(raw) == str(want), "signed-envelope address differs")
			}
			p := o
			if payload, ok := m(o)["payload"]; ok {
				p = payload
			}
			body, e := wire.Canonical(p)
			if want, ok := a["object_id"]; ok {
				c.check(path+"/object_id", e == nil && digest(body) == str(want), "payload hash differs")
			}
			if want, ok := a["signing_digest"]; ok {
				tag := sha256.Sum256([]byte(str(field(p, "type"))))
				pre := append([]byte{}, tag[:]...)
				pre = append(pre, tag[:]...)
				pre = append(pre, body...)
				c.check(path+"/signing_digest", e == nil && digest(pre) == str(want), "typed digest differs")
			}
			return
		}
		ks := make([]string, 0, len(a))
		for k := range a {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			c.artifacts(a[k], path+"/"+k)
		}
	}
}
func originBundle(d obj) obj {
	b := obj{"origin": record(d["origin"]), "origin_anchor_txid": d["origin_anchor_txid"], "name_binding": record(d["name_binding"]), "name_binding_txid": d["name_binding_txid"]}
	if v := m(d["initial_guardian_disclosures"]); v != nil {
		b["initial_guardian_disclosures"] = v
	}
	if s := m(d["initial_guardian_1_disclosure"]); s != nil {
		b["initial_guardian_disclosures"] = obj{"1": obj{"salt_hex": s["salt_hex"]}}
	}
	if s := m(d["majority_disclosure"]); s != nil {
		b["opened_majority_unix"] = field(s["majority_obj"], "majority_unix")
		b["majority_salt_hex"] = s["salt_hex"]
	}
	for _, k := range []string{"guardian_records", "guardian_assents", "roster_records"} {
		var rows []any
		for _, s := range arr(d[k]) {
			rows = append(rows, record(s))
		}
		b[k] = rows
	}
	for _, k := range []string{"stage_0_initial_activation", "stage_1_appointment"} {
		s := m(d[k])
		if s != nil {
			b["guardian_records"] = append(arr(b["guardian_records"]), record(s["guardian_record"]))
			b["guardian_assents"] = append(arr(b["guardian_assents"]), record(s["guardian_assent"]))
		}
	}
	if s := m(d["roster_transition"]); s != nil {
		b["roster_records"] = append(arr(b["roster_records"]), record(s["roster_record"]))
	}
	return b
}
func addGrantInputs(d, step, chain, journal obj) obj {
	l := m(d["ledger_state"])
	g := d["grant"]
	if k := str(step["grant_ref"]); k != "" {
		g = d[k]
	}
	bundle := obj{"grants": []any{record(g)}, "manifests": chain["manifests"]}
	if l != nil {
		bundle["recipient_auth_proof"] = l["recipient_auth_proof"]
		bundle["recipient_manifest"] = record(l["recipient_manifest"])
	}
	if d["origin"] != nil {
		bundle["origin_bundle"] = originBundle(d)
	}
	req := obj{"bundle": bundle, "chain": chain, "journal": journal, "executor_cfg": d["executor_config"], "invocation": record(step["invocation"])}
	if v, ok := d["trusted_origin_issuer_pins"]; ok {
		req["trusted_origin_issuer_pins"] = v
	}
	if v, ok := step["actual_message_meta"]; ok {
		req["actual_message_meta"] = v
	}
	if s, ok := d["raw_message_utf8"].(string); ok {
		req["raw_message_hex"] = hex.EncodeToString([]byte(s))
	}
	return req
}
func runTraceOperation(root, op string, input obj) protocol.Observation {
	return dispatch(root, op, input, Config("core", input))
}

// Compare the journal entry actually appended by the verifier, including the
// before and after commitments. The golden record is never used in Open/Append.
func (c *traceChecks) journalWrite(n string, before, after, want obj) {
	old, next := arr(before["entries"]), arr(after["entries"])
	if len(next) != len(old)+1 {
		c.check(n, false, "no unique new journal entry")
		return
	}
	entry := next[len(old)]
	c.check(n+"/entry", equal(entry, record(want["entry"])), "journal entry bytes differ")
	c.check(n+"/before", equal(field(entry, "prev_commitment"), want["c_before"]), "prior commitment differs")
	c.check(n+"/after", equal(after["commitment"], want["c_after"]), "resulting commitment differs")
}
func (c *traceChecks) mailOrAgent(root string, d obj) {
	chain, j := m(d["initial_chain_state"]), m(d["initial_journal_state"])
	for _, v := range arr(d["steps"]) {
		step := m(v)
		n := str(step["name"])
		chain = overlay(chain, m(step["chain_patch"]))
		input := addGrantInputs(d, step, chain, j)
		before := j
		var obs protocol.Observation
		if step["invocation"] != nil {
			obs = runTraceOperation(root, "invocation", input)
			c.decision(n, obs, str(step["expected_verdict"]), str(step["expected_refusal"]))
		} else {
			rev := field(field(record(d["grant"]), "payload"), "revocation")
			obs = runTraceOperation(root, "seal", obj{"chain": chain, "journal": j, "seal": field(rev, "seal")})
			c.decision(n, obs, "REFUSE", str(step["expected_seal_refusal"]))
		}
		if actual := m(obs.Effects["journal"]); actual != nil {
			j = actual
		}
		if want := m(step["journal_write"]); want != nil {
			c.journalWrite(n+"/journal_write", before, j, want)
		}
		for _, k := range []string{"verified_guardians", "verified_slots", "derived_event_class", "dropped_before_model_context"} {
			if want, ok := step[k]; ok {
				actual, present := obs.Effects[k]
				c.check(n+"/"+k, present && equal(actual, want), "observable not established")
			}
		}
		if want := m(step["settlement_journal_write"]); want != nil {
			before = j
			if obs.Verdict == "ADMIT" && obs.Incomplete == "" {
				req := overlay(input, obj{"receipt_env": record(step["receipt"]), "journal": j})
				settle := runTraceOperation(root, "commit_result", req)
				c.decision(n+"/receipt", settle, "ADMIT", "")
				if actual := m(settle.Effects["journal"]); actual != nil {
					j = actual
				}
			}
			c.journalWrite(n+"/settlement", before, j, want)
		}
	}
}
func (c *traceChecks) guardian(root string, d obj) {
	// These are separate checks of the observed transaction, not admissions based
	// on the transcript's expected script or its supplied future guardian state.
	stageAnchors := []struct {
		label       string
		txid, frame any
	}{
		{"origin", d["origin_anchor_txid"], d["origin_opreturn_hex"]},
		{"name binding", d["name_binding_txid"], d["name_binding_opreturn_hex"]},
	}
	for _, v := range [][2]string{{"stage_0_initial_activation", "activation_txid"}, {"stage_1_appointment", "anchor_txid"}, {"stage_2_activation", "activation_txid"}, {"roster_transition", "anchor_txid"}} {
		stage := m(d[v[0]])
		stageAnchors = append(stageAnchors, struct {
			label       string
			txid, frame any
		}{v[0], stage[v[1]], stage["opreturn_hex"]})
	}
	for _, r := range stageAnchors {
		b, err := hex.DecodeString(str(r.frame))
		frame, dec := ledger.Frame(b)
		if err != nil || dec != nil || frame == nil {
			c.check(r.label+"/anchor", false, "invalid expected frame")
			continue
		}
		_, reason := domain.Anchor(m(d["chain_state"]), str(r.txid), str(frame["action"]), str(frame["commitment"]), 1)
		c.check(r.label+"/anchor", reason == "", "could not authenticate observed frame: "+reason)
	}

	// Validate each opening against both the advertised disclosure and the original committed slot.
	originPayload := m(field(record(d["origin"]), "payload"))
	slots := arr(field(originPayload["guardian_policy"], "slots"))
	var initial any
	for _, slot := range slots {
		if index, _ := protocol.Uint(field(slot, "slot")); index == 1 {
			initial = field(slot, "initial_guardian_commitment")
		}
	}
	cls := arr(field(record(d["contract"]), "clause_commitments"))
	var machine any
	if len(cls) > 0 {
		machine = cls[0]
	}
	for _, v := range []struct {
		name, key string
		comm      any
	}{{"majority_disclosure", "majority_obj", field(originPayload["claims"], "majority_commitment")}, {"machine_clause_0_disclosure", "clause", machine}, {"initial_guardian_1_disclosure", "name_pin", initial}} {
		opening := m(d[v.name])
		salt, err := hex.DecodeString(str(opening["salt_hex"]))
		plain, err2 := wire.Canonical(opening[v.key])
		got := hex.EncodeToString(wire.CryptoDigest("seallink-clause/1", append(salt, plain...)))
		c.check(v.name, err == nil && err2 == nil && len(salt) == 32 && got == str(opening["commitment_hex"]) && got == str(v.comm), "opening differs from committed field")
	}
	b := originBundle(d)
	common := obj{"chain": d["chain_state"], "contract": record(d["contract"]), "origin_bundle": b, "trusted_origin_issuer_pins": d["trusted_origin_issuer_pins"]}
	for _, v := range arr(d["assent_verdicts"]) {
		s := m(v)
		n := str(s["id"])
		o := runTraceOperation(root, "assent", overlay(common, obj{"assent": record(s["assent"])}))
		c.decision(n, o, str(s["expected_verdict"]), str(s["expected_refusal"]))
		for _, k := range []string{"verified_guardians", "verified_slots", "derived_event_class", "verified_revision"} {
			if w, ok := s[k]; ok {
				c.check(n+"/"+k, equal(o.Effects[k], w), "observable not established")
			}
		}
	}
	t := m(d["co_tenant_same_role_contract"])
	var assents []any
	for _, s := range arr(t["assents"]) {
		assents = append(assents, record(s))
	}
	o := runTraceOperation(root, "contract_assents", overlay(common, obj{"contract": record(t["contract"]), "assents": assents}))
	c.decision("co_tenant", o, str(t["expected_verdict"]), "")
	c.check("party coverage", equal(o.Effects["covered_party_ids"], t["expected_covered_party_ids"]), "no exact verified party set")
	n := m(d["name_recovery_positive_traces"])
	for _, branch := range []string{"branch_a_timely_0x10_cancel_restores_b1", "branch_b_post_delay_recovery_promotes_b3"} {
		s := m(n[branch])
		bb := overlay(b, obj{"recovery_bindings": []any{record(n["candidate_b2"]), record(n["candidate_b3"])}})
		i := overlay(common, obj{"chain": s["chain_state"], "origin_bundle": bb})
		o := runTraceOperation(root, "origin_status", i)
		for _, pair := range [][2]string{{"expected_active_binding_id", "binding_id"}, {"expected_active_recovery_seal", "active_recovery_seal"}} {
			c.check(branch+"/"+pair[1], o.Incomplete == "" && o.Code == "" && equal(o.Effects[pair[1]], s[pair[0]]), "binding or recovery seal not authenticated")
		}
		for _, p := range [][2]string{{"expected_cancelled_b2_refusal", "candidate_b2"}, {"expected_superseded_b1_refusal", ""}} {
			if s[p[0]] != nil {
				claimed := d["name_binding"]
				if p[1] != "" {
					claimed = n[p[1]]
				}
				req := overlay(i, obj{"assert_binding_id": field(claimed, "object_id")})
				o = runTraceOperation(root, "origin_status", req)
				c.decision(branch+"/"+p[0], o, "REFUSE", str(s[p[0]]))
			}
		}
	}
}
func (c *traceChecks) pool(root string, d obj) {
	budget := runTraceOperation(root, "delegation_budget", obj{"grant": record(d["parent_grant"])})
	c.decision("aggregate delegation budget", budget, "ADMIT", "")
	ref := m(d["r85_aggregate_budget"])
	c.check("exact pool totals", equal(budget.Effects["computed_totals"], ref["computed_totals"]), "independently computed allocation differs or is unavailable")
	base := m(d["initial_chain_state"])
	j := obj{"journal_id": d["station_a_journal_id"]}
	tr := m(d["child_1_trace"])
	inv := record(tr["invocation"])
	bundle := obj{"grants": []any{record(d["parent_grant"]), record(d["child_1_single_use"])}}
	i := obj{"chain": base, "journal": j, "executor_cfg": d["station_a_config"], "bundle": bundle, "invocation": inv, "actual_quota_usage": tr["actual_quota_usage"], "use_txid": tr["use_txid_wrapper"]}
	confirmed := overlay(base, m(d["confirm_use_tx_patch"]))
	for _, key := range []string{"step_a_mempool_unconfirmed", "step_b_crash_in_effect_window", "step_c_confirmed_execute", "step_d_unauthenticated_replay_rejected", "step_e_authenticated_replay_same_invocation_id", "step_f_new_nonce_replay"} {
		step := m(tr[key])
		if key == "step_c_confirmed_execute" {
			i["chain"] = confirmed
		}
		i["chain"] = overlay(m(i["chain"]), m(step["chain_patch"]))
		req := overlay(i, nil)
		if step["invocation"] != nil {
			req["invocation"] = record(step["invocation"])
		}
		var o protocol.Observation
		if key == "step_b_crash_in_effect_window" {
			crash := obj{"journal_id": d["station_a_crash_journal_id"]}
			req["chain"] = confirmed
			first := callState(root, "admit_and_reserve", req, Config("core", req), &crash)
			if first.Verdict == "ADMIT" {
				rr := callState(root, "replay_restart", req, Config("core", req), &crash)
				if rr.Verdict == "ADMIT" {
					o = callState(root, "invocation", req, Config("core", req), &crash)
				} else {
					o = rr
				}
			} else {
				o = first
			}
		} else {
			o = callState(root, "invocation", req, Config("core", req), &j)
			i["journal"] = j
			if key == "step_c_confirmed_execute" && o.Verdict == "ADMIT" {
				req["receipt_env"] = record(step["receipt"])
				o = callState(root, "commit_result", req, Config("core", req), &j)
				i["journal"] = j
			}
		}
		want := str(step["expected_verdict"])
		if want == "" {
			want = str(step["expected_verdict_after_restart"])
		}
		c.decision(key, o, want, str(step["expected_refusal"]))
		for _, p := range [][2]string{{"expected_settled_balances", "settled_balances"}, {"expected_unsettled_count", "unsettled_count"}, {"cached_receipt_content_addr", "cached_receipt_ca"}, {"reservation_retained", "reservation_retained"}, {"zero_second_effect", "zero_writes"}} {
			if w, ok := step[p[0]]; ok {
				c.check(key+"/"+p[1], equal(o.Effects[p[1]], w), "state not reproduced")
			}
		}
	}
	other := m(d["child_2_issuer_revocation"])
	req := overlay(i, obj{"chain": base, "executor_cfg": d["station_b_config"], "bundle": obj{"grants": []any{record(d["parent_grant"]), record(other["grant"])}}, "journal": obj{"journal_id": d["station_b_journal_id"]}})
	for _, p := range [][2]string{{"first_invocation", "first_observation_refusal"}, {"subsequent_invocation", "subsequent_request_refusal"}} {
		req["invocation"] = record(other[p[0]])
		o := runTraceOperation(root, "invocation", req)
		if x := m(o.Effects["journal"]); x != nil {
			req["journal"] = x
		}
		c.decision("second child/"+p[0], o, "REFUSE", str(other[p[1]]))
	}
	roll := m(d["atomic_quota_rollback"])
	req = overlay(i, obj{"chain": base, "journal": obj{"journal_id": d["station_a_rollback_journal_id"]}, "bundle": obj{"grants": []any{record(roll["grant"])}}, "invocation": record(roll["invocation"])})
	o := runTraceOperation(root, "invocation", req)
	c.decision("atomic quota rollback", o, str(roll["expected_verdict"]), str(roll["expected_refusal"]))
	c.check("atomic balance/position", equal(o.Effects["balances_unchanged"], roll["expected_balances_unchanged"]) && equal(o.Effects["journal_writes"], roll["expected_journal_writes"]), "unverified rollback")
	for _, k := range []string{"r85_negative_parent", "r86_negative_parent"} {
		v := m(d[k])
		o := runTraceOperation(root, "delegation_budget", obj{"grant": v["object"], "chain": base})
		c.decision(k, o, "REFUSE", str(v["expected_refusal"]))
	}
}
func Traces(root, name string, d obj) []protocol.Check {
	c := traceChecks{}
	c.artifacts(d, "")
	switch {
	case strings.HasPrefix(name, "trace-01"), strings.HasPrefix(name, "trace-04"):
		c.mailOrAgent(root, d)
	case strings.HasPrefix(name, "trace-02"):
		c.guardian(root, d)
	case strings.HasPrefix(name, "trace-03"):
		c.pool(root, d)
	default:
		c.check(name, false, "unknown sequential trace")
	}
	var e error
	if len(c.fail) > 0 {
		e = fmt.Errorf("%d/%d assertions matched; %s", c.passed, c.passed+len(c.fail), strings.Join(c.fail, "; "))
	}
	return []protocol.Check{{ID: name, Err: e}}
}
