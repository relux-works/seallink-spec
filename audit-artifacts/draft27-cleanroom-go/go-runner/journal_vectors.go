package seallink

import (
	"encoding/json"
	"fmt"
	"slices"
)

func journalVerdict(code string) Result {
	if code != "" {
		return refused(code)
	}
	return Result{Verdict: "ADMIT"}
}

func JournalDirect(section string, value any, root string) ([]Result, bool) {
	if section != "journal_commit_vectors" {
		return nil, false
	}
	doc := Obj(value)
	j, code := NewFencedJournal(Str(doc["journal_id"]), ChainScope{Str(doc["network"]), Str(doc["genesis"])})
	if code != "" {
		return []Result{{ID: section, Verdict: "FAIL", Detail: code}}, true
	}
	golden := func(id, got, want string) Result {
		if got == want {
			return Result{ID: id, Verdict: "PASS", Evidence: M{"journal_commitment": got}}
		}
		return Result{ID: id, Verdict: "FAIL", Detail: fmt.Sprintf("actual %s, expected %s", got, want)}
	}
	rs := []Result{golden("init", j.head.Commitment, Str(doc["c0"]))}
	commitment := j.head.Commitment
	for n, v := range Arr(doc["steps"]) {
		step := Obj(v)
		raw, err := Canonical(step["entry"])
		id := Str(step["id"])
		if err != nil {
			rs = append(rs, Result{ID: id, Verdict: "FAIL", Detail: err.Error()})
			continue
		}
		// RUNNERS §5.1 tests the commitment primitive on the supplied JCS bytes.
		entry := Obj(step["entry"])
		if entry["journal_id"] != doc["journal_id"] || Int(entry["pos"]) != int64(n+1) || entry["prev_commitment"] != commitment {
			rs = append(rs, Result{ID: id, Verdict: "FAIL", Detail: "invalid commitment chain coordinates"})
			continue
		}
		prior, _ := journalDigest(commitment)
		commitment = journalStep(prior, raw)
		rs = append(rs, golden(id, commitment, Str(step["c_after"])))
	}
	return rs, true
}

func JournalRun(runner string, in M, modules []string, root string) (Result, bool) {
	scope := journalRunnerScope(in)
	switch runner {
	case "continuity":
		_, code := JournalFromSeed(Obj(in["journal"]), scope, root, modules...)
		return journalVerdict(code), true
	case "journal_cas_fence":
		return journalVerdict(journalCAS(in, scope, root, modules...)), true
	case "journal_entry_wire":
		j, code := NewFencedJournal(Str(in["journal_id"]), scope, modules...)
		if code != "" {
			return journalVerdict(code), true
		}

		code = j.Append(scope, Str(in["kind"]), Obj(in["body"]), root)
		if code == "" {
			size := int64(len(j.entries[0]))
			if n, ok := in["expect_exact_bytes"]; ok && size != Int(n) || in["expect_gt_16384"] == true && size <= 16384 {
				return Result{Verdict: "FAIL", Detail: fmt.Sprintf("journal entry has %d bytes", size)}, true
			}
		}
		return journalVerdict(code), true
	case "replay_journal_tamper":
		id := Str(in["journal_id"])
		// A live verifier pin is not evidence that a restored store was bound
		// to that partition. SPEC-06 §6 requires the persisted scope separately.
		s := ChainScope{Str(in["network"]), Str(in["genesis"])}
		if raw, explicit := in["chain_scope"]; explicit {
			a := Arr(raw)
			if len(a) != 2 {
				return refused("JOURNAL_LOST"), true
			}
			observed := ChainScope{Str(a[0]), Str(a[1])}
			if s.Network != "" && s.Network != observed.Network || s.Genesis != "" && s.Genesis != observed.Genesis {
				return refused("CHAIN_MISMATCH"), true
			}
			s = observed
		}
		entries := []json.RawMessage{}
		for _, v := range Arr(in["entries"]) {
			b, err := Canonical(v)
			if err != nil {
				return refused("JOURNAL_LOST"), true
			}
			entries = append(entries, b)
		}
		snapshot := journalSnapshot{Scope: s, ID: id, Token: 1, Entries: entries, Receipts: Obj(in["receipt_store"])}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			return refused("JOURNAL_LOST"), true
		}
		var w JournalWitness
		if in["witness_pos"] != nil && in["witness_commitment"] != nil {
			w = &CASWitness{head: JournalCoordinate{id, s, Int(in["witness_pos"]), Str(in["witness_commitment"]), 1}}
			if in["write_token_active"] == false {
				w.(*CASWitness).Fence()
			}
		}
		j, code := RestoreJournal(raw, scope, w, root, modules...)
		if code == "" {
			for sid, digest := range Obj(in["session_token_map"]) {
				_, state := j.sessionEntry(sid)
				if state == nil || state["op"] == "close" || state["token_sha256"] != digest {
					return refused("JOURNAL_LOST"), true
				}
			}
		}
		return journalVerdict(code), true
	case "two_phase_commit", "commit_edge":
		return journalTwoPhase(runner, in, modules, root), true
	case "restart_recovery", "sibling_rows_replay", "single_use_anti_dos":
		return journalInvocations(runner, in, modules, root), true
	case "multi_step_journal":
		return journalSteps(in, modules, root), true
	default:
		return Result{}, false
	}
}

func journalSteps(in M, modules []string, root string) Result {
	scope := journalRunnerScope(in)
	j, code := JournalFromSeed(Obj(in["journal"]), scope, root, modules...)
	if code != "" {
		return refused(code)
	}
	for i, v := range Arr(in["steps"]) {
		step := journalClone(Obj(v))
		kind := Str(step["kind"])
		for _, key := range []string{"pinned_genesis", "pinned_network", "operator_min_depth", "trusted_origin_issuer_pins"} {
			if _, ok := step[key]; !ok && in[key] != nil {
				step[key] = in[key]
			}
		}
		start := j.head.Pos
		closures := len(j.closures)
		got := Result{Verdict: "ADMIT"}
		switch kind {
		case "record_closure":
			body := M{}
			for _, key := range []string{"cause", "subject", "spend_txid", "observed_height", "observed_at"} {
				if val, ok := step[key]; ok {
					body[key] = val
				}
			}
			got = journalVerdict(j.RecordClosure(scope, body, root))
		case "replay_restart":
			s, err := j.Snapshot()
			if err != nil {
				return refused("JOURNAL_LOST")
			}
			restored, code := RestoreJournal(s, scope, j.witness, root, modules...)
			if code != "" {
				got = refused(code)
			} else {
				j = restored
			}
		case "log_checkpoint":
			var ok bool
			got, ok = VerifyLogCheckpoint(step, modules, root, j)
			if !ok {
				return incomplete("multi-step log_checkpoint")
			}
		case "manifest":
			step["check_manifest"] = true
			var ok bool
			got, ok = ResolveName(step, modules, root, j)
			if !ok {
				return incomplete("multi-step manifest")
			}
		case "invocation":
			got = invocation(step, modules, root, j)
		case "origin_status":
			got, _ = VerifyOriginJournal(step, modules, root, j)
		case "credential":
			got = logDocumentRun(logDocuments["credential"], step, modules, root, j)
		case "owner_command", "statement":
			got = identityEnvelope(kind, step, modules, root, j)
		case "recovery":

			got = journalVerdict(attendedRecoveryStep(j, step, Obj(in["journal"]), root))
		case "session_open", "bearer_session":
			if !slices.Contains(modules, "bearer-sessions") {
				got = refused("ACTION_UNSUPPORTED")
				break
			}
			view := moduleView{inputs: step, chain: Obj(step["chain"]), modules: modules, root: root, journal: j, scope: scope}
			if kind == "session_open" {
				got, _ = view.sessionOpen(step, "")
			} else {
				got = view.bearer()
			}
		case "migration", "federation":
			mod := "service-migration"
			if kind == "federation" {
				mod = "federated-screening"
			}
			if !slices.Contains(modules, mod) {
				got = refused("ACTION_UNSUPPORTED")
				break
			}
			v := moduleView{inputs: step, chain: Obj(step["chain"]), modules: modules, root: root, journal: j, scope: scope}
			if kind == "migration" {
				got = v.migration()
			} else {
				got = v.federation()
			}
		case "auth_challenge", "auth_upgrade":
			got = authWithJournal(kind, step, modules, root, j)
		default:
			return incomplete("multi-step operation " + kind)
		}
		if got.Verdict == "UNIMPLEMENTED" {
			return got
		}
		want := Str(step["want_verdict"])
		if want == "" {
			want = "ADMIT"
		}
		if got.Verdict != want || got.Refusal != Str(step["want_refusal"]) {
			return assertFailed(got, fmt.Sprintf("step %d (%s): actual %s %s; expected %s %s", i+1, kind, got.Verdict, got.Refusal, want, Str(step["want_refusal"])))
		}
		if step["expect_peaks_len"] != nil || step["expect_cumulative_entries_count"] != nil || step["expect_root_log_id"] != nil {
			lid := Str(Obj(Obj(step["checkpoint"])["payload"])["log_id"])
			head := j.LogHead(lid)
			if head == nil {
				return assertFailed(got, fmt.Sprintf("step %d: missing persisted log head", i+1))
			}
			if id, ok := step["expect_root_log_id"]; ok && head["root_log_id"] != id {
				return assertFailed(got, fmt.Sprintf("step %d: stored root log ID differs", i+1))
			}
			if n, ok := step["expect_peaks_len"]; ok && int64(len(Arr(head["checkpoints_peaks"]))) != Int(n) {
				return assertFailed(got, fmt.Sprintf("step %d: stored peak count differs", i+1))
			}
			if n, ok := step["expect_cumulative_entries_count"]; ok && Int(head["cumulative_entries_count"]) != Int(n) {
				return assertFailed(got, fmt.Sprintf("step %d: stored cumulative entry count differs", i+1))
			}
		}
		if n, ok := step["expect_entries_delta"]; ok && j.head.Pos-start != Int(n) {
			return assertFailed(got, fmt.Sprintf("step %d: journal advanced by %d", i+1, j.head.Pos-start))
		}
		if n, ok := step["expect_closures_delta"]; ok && int64(len(j.closures)-closures) != Int(n) {
			return assertFailed(got, fmt.Sprintf("step %d: closure count changed by %d", i+1, len(j.closures)-closures))
		}
	}
	if want, ok := in["expect_head_commitment"]; ok && j.head.Commitment != Str(want) {
		return assertFailed(admitted(), "final commitment mismatch: "+j.head.Commitment)
	}
	return Result{Verdict: "ADMIT", Evidence: M{"journal_commitment": j.head.Commitment}}
}

// A replica's local continuity record can be intact while the independent
// CAS writer has advanced. Only a real append races that external register.
type replicaWitness struct{ local, external *CASWitness }

func (w *replicaWitness) Read() JournalCoordinate { return w.local.Read() }
func (w *replicaWitness) Advance(from JournalCoordinate, commitment string) string {
	if c := w.external.Advance(from, commitment); c != "" {
		return c
	}
	return w.local.Advance(from, commitment)
}
func journalCAS(in M, scope ChainScope, root string, modules ...string) string {
	if v, ok := in["chain_scope"]; ok && v == nil {
		return "JOURNAL_LOST"
	}
	seed := moduleInputs(in)
	x, present := seed["external_witness"]
	if x != nil {
		delete(seed, "external_witness")
	}
	j, code := JournalFromSeed(seed, scope, root, modules...)
	if code != "" && !(j != nil && code == "JOURNAL_FENCED" && (in["append_kind"] == "recovery" || in["append_kind"] == "boundary")) {
		return code
	}

	op := Obj(in["replica_b_advance"])
	local := j.witness.(*CASWitness)
	w := &CASWitness{head: local.Read()}
	if witness := Obj(x); witness != nil {
		w.head = JournalCoordinate{Str(witness["journal_id"]), ChainScope{Str(witness["network"]), Str(witness["genesis"])}, Int(witness["pos"]), Str(witness["commitment"]), Int(witness["active_write_token"])}
	}
	if x != nil || !present {
		j.witness = &replicaWitness{local: local, external: w}
	} else if op != nil {
		return "JOURNAL_LOST"
	}
	if op != nil {
		before, err := j.Snapshot()
		if err != nil {
			return "JOURNAL_LOST"
		}
		other, code := RestoreJournal(before, scope, w, root, modules...)
		if code != "" {
			return code
		}
		current := w.Read()
		if Int(op["new_write_token"]) <= current.Token {
			return "JOURNAL_FENCED"
		}
		w.mu.Lock()
		w.head.Token = Int(op["new_write_token"])
		other.head.Token = w.head.Token
		w.mu.Unlock()
		if code := other.Append(scope, Str(op["append_kind"]), Obj(op["append_body"]), root); code != "" {
			return code
		}
	}
	kind, body := Str(in["append_kind"]), Obj(in["append_body"])

	if in["use_closure_helper"] == true {
		return j.RecordClosure(scope, body, root)
	}
	return j.Append(scope, kind, body, root, Obj(in["chain"]))
}
