package seallink

import (
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// cloneJSON preserves null-valued members inside arrays, where an object is
// replacement data rather than a recursive merge instruction.
func cloneJSON(value any) any {
	switch v := value.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = cloneJSON(item)
		}
		return out
	case M:
		out := make(M, len(v))
		for key, item := range v {
			out[key] = cloneJSON(item)
		}
		return out
	default:
		return v
	}
}

// mergePatch applies RFC 7396. Nested arrays replace their predecessors in full.
func mergePatch(target, patch any) any {
	m, ok := patch.(map[string]any)
	if !ok {
		return cloneJSON(patch)
	}
	out := maps.Clone(Obj(target))
	if out == nil {
		out = M{}
	}
	for k, v := range m {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = mergePatch(out[k], v)
		}
	}
	return out
}
func fixtureObject(v any) M { return Obj(Obj(v)["object"]) }
func fixtureObjects(v any) []any {
	var objs []any
	for _, w := range Arr(v) {
		objs = append(objs, fixtureObject(w))
	}
	return objs
}
func traceFailure(step string, r Result, want, code string) Result {
	if r.Verdict == "UNIMPLEMENTED" {
		return incomplete(step + ": " + r.Detail)
	}
	return Result{Verdict: "FAIL", Detail: fmt.Sprintf("%s: expected %s %s, observed %s %s", step, want, code, r.Verdict, r.Refusal)}
}
func traceOrigin(d M) M {
	o := M{}
	for _, k := range []string{"origin", "name_binding"} {
		o[k] = fixtureObject(d[k])
	}
	for _, k := range []string{"origin_anchor_txid", "name_binding_txid", "initial_guardian_disclosures", "guardian_assent_anchors"} {
		if v, ok := d[k]; ok {
			o[k] = v
		}
	}
	for _, k := range []string{"guardian_records", "guardian_assents"} {
		if v, ok := d[k]; ok {
			o[k] = fixtureObjects(v)
		}
	}
	if a := Obj(d["stage_0_initial_activation"]); a != nil {
		b := Obj(d["stage_1_appointment"])
		o["guardian_records"] = []any{fixtureObject(a["guardian_record"]), fixtureObject(b["guardian_record"])}
		o["guardian_assents"] = []any{fixtureObject(a["guardian_assent"]), fixtureObject(b["guardian_assent"])}
		o["roster_records"] = []any{fixtureObject(Obj(d["roster_transition"])["roster_record"])}
		dis := maps.Clone(Obj(d["initial_guardian_1_disclosure"]))
		delete(dis, "commitment_hex")
		o["initial_guardian_disclosures"] = M{"1": dis}
	}
	if x := Obj(d["majority_disclosure"]); x != nil {
		o["opened_majority_unix"] = Obj(x["majority_obj"])["majority_unix"]
		o["majority_salt_hex"] = x["salt_hex"]
	}
	return o
}

// traceSteps records evaluated domain decisions. Owners of aggregate fixture
// assertions attach those assertions to the decision that produced the state.
type traceSteps struct {
	name string
	rows []CaseReport
}

func (t *traceSteps) add(step string, r Result, want, code string) {
	id := fmt.Sprintf("%s#step-%d", strings.SplitN(t.name, "-", 3)[0]+"-"+strings.SplitN(t.name, "-", 3)[1], len(t.rows)+1)
	row := report(t.name, id, "trace", r, want, code)
	if row.Detail == "" {
		row.Detail = step
	}
	t.rows = append(t.rows, row)
}
func (t *traceSteps) fail(detail string) {
	if len(t.rows) > 0 {
		i := len(t.rows) - 1
		t.rows[i].Status = "fail"
		t.rows[i].Detail = detail
	}
}
func runTraceSteps(name string, d M, root string) []CaseReport {
	t := traceSteps{name: name}
	if r := executeTrace(name, d, root, &t); r.Verdict != "PASS" {
		if len(t.rows) == 0 {
			t.add("trace setup", r, "ADMIT", "")
		}
		t.fail(r.Detail)
	}
	return t.rows
}
func runTrace(name string, d M, root string) Result {
	t := traceSteps{name: name}
	r := executeTrace(name, d, root, &t)
	if r.Verdict != "PASS" {
		return r
	}
	for _, step := range t.rows {
		if step.Status != "pass" {
			return Result{Verdict: "FAIL", Detail: step.ID + ": " + step.Detail}
		}
	}
	return r
}
func executeTrace(name string, d M, root string, t *traceSteps) Result {
	mods := []string{"core"}
	initial := d["initial_chain_state"]
	if initial == nil {
		initial = d["chain_state"]
	}
	if code := ValidateSchema(root, "conformance/schemas/chainview.schema.json", initial); code != "" {
		return Result{Verdict: "INVALID_FIXTURE", Detail: "initial ChainView: " + code}
	}
	for _, slot := range []struct{ key, schema string }{
		{"initial_journal_state", "JournalSeed"}, {"executor_config", "ExecutorCfg"}, {"station_a_config", "ExecutorCfg"}, {"station_b_config", "ExecutorCfg"},
	} {
		if v, present := d[slot.key]; present {
			if code := ValidateSchema(root, "schemas/runner-contract.schema.json#/$defs/"+slot.schema, v); code != "" {
				return Result{Verdict: "INVALID_FIXTURE", Detail: slot.key + ": " + code}
			}
		}
	}
	switch name {
	case "trace-02-guardian-succession-assent":
		return runGuardianTrace(d, mods, root, t)
	case "trace-03-delegation-pool-single-use":
		return runDelegationTrace(d, mods, root, t)
	}
	ch := Obj(d["initial_chain_state"])
	scope := journalRunnerScope(nil)
	j, c := JournalFromSeed(Obj(d["initial_journal_state"]), scope, root, mods...)
	if c != "" {
		return traceFailure("initialize journal", refused(c), "ADMIT", "")
	}
	cfg := Obj(d["executor_config"])
	ledger := Obj(d["ledger_state"])
	mail := name == "trace-01-mail-offline-revoke"
	steps := Arr(d["steps"])
	if len(steps) != 4 {
		return Result{Verdict: "FAIL", Detail: "expected four ordered trace steps"}
	}
	for index, v := range steps {
		step := Obj(v)
		id := Str(step["name"])
		if id == "" || Int(step["step"]) != int64(index+1) {
			return Result{Verdict: "FAIL", Detail: "missing or unordered trace step"}
		}
		if patch, ok := step["chain_patch"]; ok {
			ch = Obj(mergePatch(ch, patch))
			if code := ValidateSchema(root, "conformance/schemas/chainview.schema.json", ch); code != "" {
				return Result{Verdict: "INVALID_FIXTURE", Detail: id + " patched ChainView: " + code}
			}
		}
		grant := fixtureObject(d["grant"])
		bundle := M{}
		rawMessage := Str(ledger["mime_bytes_hex"])
		if mail {
			bundle["recipient_auth_proof"] = ledger["recipient_auth_proof"]
			bundle["recipient_manifest"] = fixtureObject(ledger["recipient_manifest"])
			manifests := M{}
			for _, k := range []string{"recipient_manifest", "alice_manifest", "host_manifest"} {
				m := fixtureObject(ledger[k])
				if m != nil {
					manifests[contentID(m)] = m
				}
			}
			bundle["manifests"] = manifests
		} else {
			grant = fixtureObject(d[Str(step["grant_ref"])])
			bundle["origin_bundle"] = traceOrigin(d)
			rawMessage = hex.EncodeToString([]byte(Str(d["raw_message_utf8"])))
		}
		bundle["grants"] = []any{grant}
		p := docPayload(grant)
		in := M{"chain": ch, "executor_cfg": cfg, "bundle": bundle, "invocation": fixtureObject(step["invocation"]), "actual_message_meta": step["actual_message_meta"], "raw_message_hex": rawMessage, "trusted_origin_issuer_pins": d["trusted_origin_issuer_pins"]}
		if path, ok := step["profile_args_schema"].(string); ok {
			if code := ValidateSchema(root, path, docPayload(Obj(in["invocation"]))["arguments"]); code != "" {
				return Result{Verdict: "INVALID_FIXTURE", Detail: id + " profile arguments: " + code}
			}
		}
		var r Result
		delivered := false
		if _, isSealObservation := step["spend_txid"]; isSealObservation {
			want := Str(step["expected_seal_refusal"])
			in["seal"] = Obj(p["revocation"])["seal"]
			code := sealCode(in, false)
			r = ledgerVerdict(code)
			t.add(id, r, "REFUSE", want)
			if code == "" {
				continue
			}
			seal := originPoint(in["seal"])
			spend := Str(originOutput(ch, seal)["spent_by_txid"])
			if spend != step["spend_txid"] || spend == "" || !originSpends(Obj(Obj(ch["txs"])[spend]), seal) {
				return Result{Verdict: "FAIL", Detail: id + " observed spend differs"}
			}
			if c := j.RecordClosure(scope, M{"subject": M{"subject_kind": "grant", "subject_id": contentID(p)}, "cause": code, "observed_at": ch["now"], "observed_height": ch["tip_height"], "spend_txid": spend}, root); c != "" {
				return traceFailure(id, refused(c), "ADMIT", "")
			}
		} else {
			r = invocation(in, mods, root, j)
			t.add(id, r, Str(step["expected_verdict"]), Str(step["expected_refusal"]))
			if r.Verdict != step["expected_verdict"] || r.Refusal != Str(step["expected_refusal"]) {
				continue
			}
		}
		if w := Obj(step["journal_write"]); w != nil {
			if r := traceJournalHead(j, w, id); r.Verdict != "PASS" {
				return r
			}
		}
		if rv := fixtureObject(step["receipt"]); rv != nil {
			rec, c := checkedDoc(root, rv, "seallink-receipt/1", mods, in)
			if c != "" {
				return traceFailure(id, refused(c), "valid receipt", "")
			}
			if c := CryptoEnvelope(rec, CryptoOptions{ExpectedPolicy: expectedSigner("bip340", Str(cfg["key"]), "")}); c != "" {
				return traceFailure(id, refused(c), "valid receipt", "")
			}
			receipt := docPayload(rec)
			inv := docPayload(Obj(in["invocation"]))
			if receipt["invocation_id"] != contentID(inv) || receipt["grant_id"] != contentID(p) || receipt["action"] != inv["action"] || receipt["executor_name"] != cfg["name"] || !scoped(receipt, scope) || receipt["tip_hash"] != ch["tip_hash"] || Int(receipt["tip_height"]) != Int(ch["tip_height"]) || Int(receipt["recorded_at"]) != Int(ch["now"]) {
				return Result{Verdict: "FAIL", Detail: id + " receipt bindings differ"}
			}
			if r.Verdict == "REFUSE" && (receipt["outcome"] != "refused" || receipt["refusal_code"] != r.Refusal) || r.Verdict == "ADMIT" && receipt["outcome"] != "executed" {
				return Result{Verdict: "FAIL", Detail: id + " receipt decision differs"}
			}
			if r.Verdict == "ADMIT" {
				result := fixtureObject(step["result_object"])
				if contentID(result) != docPayload(rec)["result_sha256"] {
					return Result{Verdict: "FAIL", Detail: id + ": result hash"}
				}
				if mail {
					raw, err := hex.DecodeString(rawMessage)
					meta := Obj(step["actual_message_meta"])
					args := Obj(inv["arguments"])
					if result["message_id"] != args["message_id"] || result["folder"] != args["folder"] || result["folder"] != meta["folder"] || result["sender_domain"] != meta["sender_domain"] || result["size_bytes"] != meta["size_bytes"] {
						return Result{Verdict: "FAIL", Detail: id + " MIME result metadata differs"}
					}
					if err != nil || result["mime_sha256"] != hex.EncodeToString(compactHash(raw)) || result["size_bytes"] != strconv.Itoa(len(raw)) {
						return Result{Verdict: "FAIL", Detail: id + ": MIME digest or length"}
					}
				} else {
					inv := docPayload(Obj(in["invocation"]))
					args := Obj(inv["arguments"])
					raw, err := hex.DecodeString(rawMessage)
					if err != nil || hex.EncodeToString(compactHash(raw)) != args["message_sha256"] {
						return Result{Verdict: "FAIL", Detail: id + ": raw guardian message digest"}
					}
					// The parent grant reached ADMIT and all of its approvals have been authenticated.
					var slots, names []any
					for _, a := range Arr(grant["guardian_approvals"]) {
						slots = append(slots, Obj(a)["slot"])
						names = append(names, Obj(a)["guardian_name"])
					}
					if !sameDoc(slots, step["verified_slots"]) || !sameDoc(names, step["verified_guardians"]) || step["derived_event_class"] != wardEvent(p, root) {
						return Result{Verdict: "FAIL", Detail: id + " guardian decision metadata differs"}
					}
					frame := M{"grant_id": contentID(p), "invocation_id": contentID(inv), "recorded_at": ch["now"], "verified_slots": slots, "verified_guardians": names}
					for _, key := range []string{"origin_id", "subject_ward_name", "revision", "channel", "message_sha256"} {
						frame[key] = args[key]
					}
					actual := M{"delivered": true, "recorded_at": ch["now"], "message_sha256": args["message_sha256"], "verified_slots": slots, "verified_guardians": names, "frame_sha256": contentID(frame)}
					if ValidateSchema(root, "schemas/profile-agent.schema.json#/$defs/AuthorityFrame", frame) != "" || !sameDoc(result, actual) {
						return Result{Verdict: "FAIL", Detail: id + ": Authority Frame or delivery result"}
					}
					delivered = true

				}
				if c := j.CommitResult(scope, cfg, contentID(docPayload(Obj(in["invocation"]))), contentID(p), rec, nil, root); c != "" {
					return traceFailure(id, refused(c), "ADMIT", "")
				}
				if r := traceJournalHead(j, Obj(step["settlement_journal_write"]), id+" settlement"); r.Verdict != "PASS" {
					return r
				}
			}
		}
		if drop, ok := step["dropped_before_model_context"]; ok {
			if drop != (!delivered && r.Verdict == "REFUSE") {
				return Result{Verdict: "FAIL", Detail: id + " model delivery observation differs"}
			}
		}
	}
	if !slices.Contains([]string{"trace-01-mail-offline-revoke", "trace-04-agent-guardian-intake"}, name) {
		return incomplete("unknown sequential trace")
	}
	return Result{Verdict: "PASS", Evidence: M{"journal_commitment": j.Coordinate().Commitment, "journal_pos": j.Coordinate().Pos}}
}

func traceJournalHead(j *FencedJournal, w M, step string) Result {
	if len(j.entries) > 0 {
		entry := journalDecode(j.entries[len(j.entries)-1])
		if sameDoc(fixtureObject(w["entry"]), entry) && w["c_before"] == entry["prev_commitment"] && w["c_after"] == j.Coordinate().Commitment {
			return Result{Verdict: "PASS"}
		}
	}
	return Result{Verdict: "FAIL", Detail: step + " journal entry or commitment differs at position " + strconv.FormatInt(j.Coordinate().Pos, 10)}
}
