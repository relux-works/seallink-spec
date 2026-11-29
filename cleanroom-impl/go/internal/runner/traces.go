package runner

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/vecutil"
	"seallink-cleanroom/internal/wire"
)

// fx unwraps a trace fixture {canonical_jcs, object, ...} to its object.
func fx(v any) map[string]any {
	m := mp(v)
	if o, ok := m["object"].(map[string]any); ok {
		if _, has := m["canonical_jcs"]; has {
			return o
		}
	}
	return m
}

func deepCopy(v any) any {
	b, _ := json.Marshal(v)
	return vecutil.Decode(b)
}

// applyPatch deep-merges a trace chain_patch into the chain view (SPEC-GAP: trace patch
// semantics are undocumented; trace-04 step downgraded_routine_read_event_class_refused adds
// nested txs entries, which a shallow replace would drop).
func applyPatch(ch map[string]any, patch map[string]any) {
	for k, v := range patch {
		if pm, ok := v.(map[string]any); ok {
			if dm, ok := ch[k].(map[string]any); ok {
				applyPatch(dm, pm)
				continue
			}
		}
		ch[k] = v
	}
}

// checkJW compares a journal write expectation {c_before, c_after, entry} to the journal tail.
func checkJW(j *journal.Journal, jw map[string]any, before []byte) string {
	if jw == nil {
		return ""
	}
	if s := chain.S(jw, "c_before"); s != "" && s != hex.EncodeToString(before) {
		return "c_before " + hex.EncodeToString(before)
	}
	if len(j.Entries) == 0 {
		return "no entry"
	}
	got := jcs.MustCanonical(j.Entries[len(j.Entries)-1])
	want := fx(jw["entry"])
	if string(got) != string(jcs.MustCanonical(want)) {
		return "entry mismatch: " + string(got)
	}
	if s := chain.S(jw, "c_after"); s != "" && s != hex.EncodeToString(j.Commit) {
		return "c_after"
	}
	return ""
}

func traceReq(ch map[string]any, j *journal.Journal, cfg, bundle, inv map[string]any, meta map[string]any) *exec.Request {
	g := NewCfg(&Case{Inputs: map[string]any{}})
	r := &exec.Request{V: chain.New(ch), J: j, O: execOpts(&Case{Inputs: map[string]any{}}, g), Cfg: cfg, Bundle: bundle, Inv: inv}
	if meta != nil {
		r.ActualMeta, r.HasMeta = meta, true
	}
	return r
}

func trace01() Result {
	t := newTally("trace-01-mail-offline-revoke.json")
	d := vecutil.Load("vectors/trace-01-mail-offline-revoke.json").(map[string]any)
	ch := deepCopy(d["initial_chain_state"]).(map[string]any)
	j := journal.New(chain.S(mp(d["initial_journal_state"]), "journal_id"))
	ls := mp(d["ledger_state"])
	grant := fx(d["grant"])
	bundle := map[string]any{"grants": []any{grant}, "manifests": mp(ch["manifests"]), "recipient_auth_proof": fx(ls["recipient_auth_proof"]), "recipient_manifest": fx(ls["recipient_manifest"])}
	cfg := mp(d["executor_config"])
	for _, x := range arrOf(d["steps"]) {
		st := mp(x)
		name := chain.S(st, "name")
		applyPatch(ch, mp(st["chain_patch"]))
		before := append([]byte{}, j.Commit...)
		if inv := st["invocation"]; inv != nil {
			r := exec.Verify(traceReq(ch, j, cfg, bundle, fx(inv), mp(st["actual_message_meta"])))
			ok := r.Verdict == chain.S(st, "expected_verdict") && (r.Verdict != "REFUSE" || r.Code == chain.S(st, "expected_refusal"))
			detail := r.Verdict + " " + r.Code
			if ok && r.Verdict == "ADMIT" {
				if d := checkJW(j, mp(st["journal_write"]), before); d != "" {
					ok, detail = false, "reservation "+d
				}
				rc := fx(st["receipt"])
				if res := fx(st["result_object"]); res != nil {
					if chain.S(mp(rc["payload"]), "result_sha256") != hex.EncodeToString(hashes.SHA256(jcs.MustCanonical(res))) {
						ok, detail = false, "result_sha256"
					}
					if mb, _ := hex.DecodeString(chain.S(ls, "mime_bytes_hex")); chain.S(res, "mime_sha256") != "" && chain.S(res, "mime_sha256") != hex.EncodeToString(hashes.SHA256(mb)) {
						ok, detail = false, "mime_sha256"
					}
				}
				before2 := append([]byte{}, j.Commit...)
				v := chain.New(ch)
				if vd, code := exec.CommitResult(j, rc, exec.CommitOpts{ExecutorName: chain.S(cfg, "name"), ExecutorKey: chain.S(cfg, "key"), Network: v.Network(), Genesis: v.Genesis()}); vd != "ADMIT" {
					ok, detail = false, "commit "+code
				} else if d := checkJW(j, mp(st["settlement_journal_write"]), before2); d != "" {
					ok, detail = false, "settlement "+d
				}
			} else if ok {
				if rc := fx(st["receipt"]); rc != nil {
					if w := wire.VerifyObject(rc, nil); w.Code != "" || chain.S(w.Payload, "refusal_code") != r.Code {
						ok, detail = false, "refusal receipt"
					}
				}
			}
			t.check("steps", name, ok, detail)
			continue
		}
		if want := chain.S(st, "expected_seal_refusal"); want != "" {
			v := chain.New(ch)
			seal := chain.Mp(chain.Mp(chain.Mp(grant, "payload"), "revocation"), "seal")
			res := v.EvaluateSeal(seal, 1)
			ok := res.Code == want && res.Closing
			if ok {
				extra := map[string]any{"observed_height": journal.Num(v.TipHeight())}
				if res.Spend != nil && res.Spend.Txid != "" {
					extra["spend_txid"] = res.Spend.Txid
				}
				gid := hex.EncodeToString(wire.ObjectID(grant))
				j.AddClosure(map[string]any{"subject_kind": "grant", "subject_id": gid}, "SEAL_SPENT", v.Now(), extra)
			}
			detail := res.Code
			if d := checkJW(j, mp(st["journal_write"]), before); ok && d != "" {
				ok, detail = false, d
			}
			t.check("steps", name, ok, detail)
		}
	}
	return t.res
}

func trace04() Result {
	t := newTally("trace-04-agent-guardian-intake.json")
	d := vecutil.Load("vectors/trace-04-agent-guardian-intake.json").(map[string]any)
	ch := deepCopy(d["initial_chain_state"]).(map[string]any)
	j := journal.New(chain.S(mp(d["initial_journal_state"]), "journal_id"))
	var grs, gas []any
	for _, x := range arrOf(d["guardian_records"]) {
		grs = append(grs, fx(x))
	}
	for _, x := range arrOf(d["guardian_assents"]) {
		gas = append(gas, fx(x))
	}
	disc := map[string]any{}
	for k, v := range mp(d["initial_guardian_disclosures"]) {
		disc[k] = map[string]any{"salt_hex": chain.S(mp(v), "salt_hex"), "name_pin": mp(v)["name_pin"]}
	}
	ob := map[string]any{"origin": fx(d["origin"]), "origin_anchor_txid": d["origin_anchor_txid"], "name_binding": fx(d["name_binding"]), "name_binding_txid": d["name_binding_txid"],
		"guardian_records": grs, "guardian_assents": gas, "initial_guardian_disclosures": disc}
	cfg := mp(d["executor_config"])
	raw := []byte(chain.S(d, "raw_message_utf8"))
	for _, x := range arrOf(d["steps"]) {
		st := mp(x)
		applyPatch(ch, mp(st["chain_patch"]))
		grant := fx(d[chain.S(st, "grant_ref")])
		bundle := map[string]any{"grants": []any{grant}, "origin_bundle": ob}
		req := traceReq(ch, j, cfg, bundle, fx(st["invocation"]), nil)
		req.O.TrustedPins = arrOf(d["trusted_origin_issuer_pins"])
		req.RawMessage, req.HasRaw = raw, true
		before := append([]byte{}, j.Commit...)
		r := exec.Verify(req)
		ok := r.Verdict == chain.S(st, "expected_verdict") && (r.Verdict != "REFUSE" || r.Code == chain.S(st, "expected_refusal"))
		detail := fmt.Sprintf("%s %s", r.Verdict, r.Code)
		if ok && r.Verdict == "ADMIT" {
			if dd := checkJW(j, mp(st["journal_write"]), before); dd != "" {
				ok, detail = false, dd
			}
		}
		t.check("steps", chain.S(st, "name"), ok, detail)
	}
	return t.res
}

func init() {
	DirectSuites = append(DirectSuites,
		Suite{Name: "trace-01-mail-offline-revoke.json", Direct: trace01},
		Suite{Name: "trace-04-agent-guardian-intake.json", Direct: trace04},
	)
}
