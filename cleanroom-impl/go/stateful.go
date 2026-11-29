package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
)

func stateMerge(base, step obj) obj {
	m := shallow(base)
	for k, v := range step {
		m[k] = v
	}
	return m
}
func stateField(o obj, key string) obj {
	if m := object(o[key]); m != nil {
		return m
	}
	m := obj{}
	o[key] = m
	return m
}
func stateCopy(o obj) obj {
	data, _ := json.Marshal(o)
	var m obj
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if d.Decode(&m) != nil {
		return nil
	}
	return m
}
func stateClosureKey(subject obj, cause string) string {
	switch str(subject["subject_kind"]) {
	case "seal":
		return "seal:" + coreRegKey(object(subject["outpoint"]))
	case "role":
		return strings.Join([]string{"role", str(subject["name"]), coreRegKey(object(subject["registration"])), str(subject["role"]), str(subject["policy_sha256"]), cause}, ":")
	case "row":
		return "row:" + str(subject["grant_id"]) + ":" + strconv.FormatUint(num(subject["ordinal"]), 10)
	case "log":
		return "log:" + str(subject["log_id"]) + ":" + str(subject["role"])
	case "guardian_slot":
		return "guardian_slot:" + str(subject["origin_id"]) + ":" + strconv.FormatUint(num(subject["slot"]), 10) + ":" + coreRegKey(object(subject["outpoint"]))
	default:
		return str(subject["subject_kind"]) + ":" + str(subject["subject_id"])
	}
}
func stateRecordClosure(in, j, b obj) string {
	sub := object(b["subject"])
	key := stateClosureKey(sub, str(b["cause"]))
	closures := object(j["closures"])
	if prev := object(closures[key]); prev != nil {
		old := object(prev["subject"])
		if sub["subject_kind"] != "role" || b["cause"] == "CRED_ISSUER_CLOSED" && num(sub["cutoff_height"]) >= num(old["cutoff_height"]) || b["cause"] == "NAME_ROLE_CHANGED" && num(sub["retired_before_height"]) <= num(old["retired_before_height"]) {
			return ""
		}
	}
	if code := appendJournal(in, j, "closure", b); code != "" {
		return code
	}
	stateField(j, "closures")[key] = b
	return ""
}
func stateStored(j obj, kind, id string) obj {
	entries := list(j["entries"])
	for i := len(entries) - 1; i >= 0; i-- {
		e := object(entries[i])
		b := object(e["body"])
		if e["kind"] == kind && b["invocation_id"] == id {
			return b
		}
	}
	return nil
}
func stateQKey(l obj) string {
	k := str(l["quota_kind"])
	if k == "" {
		k = str(l["kind"])
	}
	return strings.Join([]string{k, str(l["resource"]), str(l["unit"]), str(l["window"])}, "|")
}

type settlementKey struct {
	account, kind, resource, unit, window string
	ordinal                               uint64
}

func stateSetKey(l obj) settlementKey {
	k := str(l["quota_kind"])
	if k == "" {
		k = str(l["kind"])
	}
	return settlementKey{str(l["account"]), k, str(l["resource"]), str(l["unit"]), str(l["window"]), num(l["row_ordinal"])}
}
func stateReconcile(receipt, reserve obj, usage obj) ([]any, string) {
	reserved := map[settlementKey]obj{}
	for _, x := range list(reserve["reservations"]) {
		l := object(x)
		k := stateSetKey(l)
		if reserved[k] != nil {
			return nil, "WIRE_MEMBER"
		}
		reserved[k] = l
	}
	input := list(receipt["settlements"])
	if len(input) != len(reserved) {
		return nil, "WIRE_MEMBER"
	}
	seen := map[settlementKey]bool{}
	meters := map[string]uint64{}
	displayKeys := map[string][4]string{}
	for _, x := range input {
		l := object(x)
		k := stateSetKey(l)
		r := reserved[k]
		if r == nil || seen[k] {
			return nil, "WIRE_MEMBER"
		}
		seen[k] = true
		n, ok := constraintUint(r["amount"])
		if !ok {
			return nil, "WIRE_MEMBER"
		}
		key := stateQKey(r)
		tuple := [4]string{k.kind, k.resource, k.unit, k.window}
		if identity, found := displayKeys[key]; found && identity != tuple {
			return nil, "INVALID_FIXTURE"
		}
		displayKeys[key] = tuple
		if old, found := meters[key]; !found || n < old {
			meters[key] = n
		}
	}
	for _, x := range input {
		l := object(x)
		r := reserved[stateSetKey(l)]
		n, _ := constraintUint(r["amount"])
		actual, _ := constraintUint(l["settled"])
		if actual > n {
			return nil, "QUOTA_EXCEEDED"
		}
	}
	for k, v := range usage {
		n, ok := uintVal(v)
		if !ok {
			n, ok = constraintUint(v)
		}
		if limit, found := meters[k]; found && (!ok || n > limit) {
			return nil, "QUOTA_EXCEEDED"
		}
	}
	for k := range usage {
		if _, found := meters[k]; !found {
			return nil, "WIRE_MEMBER"
		}
	}
	var out = []any{}
	seenUse := map[string]uint64{}
	for _, x := range input {
		l := object(x)
		r := reserved[stateSetKey(l)]
		n, _ := constraintUint(r["amount"])
		declared, _ := constraintUint(l["reserved"])
		actual, _ := constraintUint(l["settled"])
		released, _ := constraintUint(l["released"])
		k := stateQKey(l)
		if declared != n || released != n-actual || receipt["outcome"] == "uncertain" && released != 0 {
			return nil, "WIRE_MEMBER"
		}
		if prev, found := seenUse[k]; found && prev != actual {
			return nil, "WIRE_MEMBER"
		}
		seenUse[k] = actual
		if val, found := usage[k]; found {
			m, ok := uintVal(val)
			if !ok {
				m, ok = constraintUint(val)
			}
			if !ok || m != actual {
				return nil, "WIRE_MEMBER"
			}
		}
		row := shallow(r)
		delete(row, "amount")
		row["settled"] = l["settled"]
		row["released"] = l["released"]
		out = append(out, row)
	}
	return out, ""
}
func stateCommit(in, j, receipt obj) string {
	p := payload(receipt)
	id := str(p["invocation_id"])
	r := stateStored(j, "reservation", id)
	if r == nil {
		return "INVOKE_REPLAY"
	}
	ca := digest(wireJCS(receipt))
	prev := stateStored(j, "settlement", id)
	if prev != nil {
		if prev["receipt_sha256"] == ca {
			return ""
		}
		if prev["outcome"] != "uncertain" || p["outcome"] == "uncertain" {
			return "INVOKE_REPLAY"
		}
	}
	if c := wireCheck(receipt, in, "seallink-receipt/1"); c != "" {
		return c
	}
	cfg := object(in["executor_cfg"])
	chain := object(in["chain"])
	if p["genesis"] != chain["genesis"] || p["network"] != chain["network"] {
		return "CHAIN_MISMATCH"
	}
	if p["executor_name"] != cfg["name"] {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	if !reflect.DeepEqual(object(receipt["signatures"])["policy"], obj{"m": jNumber(1), "pks": []any{cfg["key"]}}) {
		return "WIRE_SIGNATURE"
	}
	if p["grant_id"] != r["grant_id"] || p["action"] != r["action"] || in["override_grant_id"] != nil && p["grant_id"] != in["override_grant_id"] {
		return "WIRE_MEMBER"
	}
	lines, c := stateReconcile(p, r, object(in["actual_quota_usage"]))
	if c != "" {
		return c
	}
	body := obj{"invocation_id": id, "grant_id": r["grant_id"], "outcome": p["outcome"], "receipt_sha256": ca, "recorded_at": p["recorded_at"], "settlements": lines}
	if r["single_use"] == true && prev == nil {
		body["single_use_consumed"] = true
		body["use_txid"] = r["use_txid"]
		body["closes_grant_id"] = r["grant_id"]
	}
	stateField(j, "receipt_store")[ca] = receipt
	if c := appendJournal(in, j, "settlement", body); c != "" {
		return c
	}
	if body["single_use_consumed"] == true {
		stateField(j, "closures")["grant:"+str(r["grant_id"])] = obj{"cause": "SINGLE_USE_CONSUMED"}
	}
	return ""
}

// Rebuild from serialized entries and content-addressed receipts. The witness
// head and position are snapshotted independently from the replay accumulator.
func stateRestart(in, j obj) (obj, string, bool) {
	old := stateCopy(j)
	if old == nil {
		return nil, "JOURNAL_LOST", true
	}
	id := str(old["journal_id"])
	re := obj{"journal_id": id}
	head := genesisCommit(id)
	var pos uint64
	re["receipt_store"] = old["receipt_store"]
	// Issuance metadata belongs to the local challenge issuer; consumption is
	// restored independently from persisted nonce entries.
	if issued := object(old["auth_nonces"]); issued != nil {
		seeds := obj{}
		for nonce, raw := range issued {
			entry := shallow(object(raw))
			entry["used"] = false
			seeds[nonce] = entry
		}
		re["auth_nonces"] = seeds
	}
	marks := obj{}
	re["quota_watermarks"] = marks
	for _, x := range list(old["entries"]) {
		e := object(x)
		pos++
		if e["journal_id"] != id || num(e["pos"]) != pos || e["prev_commitment"] != head || wireCheck(e, in, "seallink-journal-entry/1") != "" {
			return nil, "JOURNAL_LOST", true
		}
		b := object(e["body"])
		switch e["kind"] {
		case "session-use", "session-state":
			if !sessionReplay(re, str(e["kind"]), b) {
				return nil, "JOURNAL_LOST", true
			}
		case "closure":
			stateField(re, "closures")[stateClosureKey(object(b["subject"]), str(b["cause"]))] = b
		case "nonce":
			if n := object(object(re["auth_nonces"])[str(b["nonce"])]); n != nil && b["scope"] == "auth" {
				n["used"] = true
			}
		case "recovery", "boundary":
		case "manifest-head":
			headEntry := shallow(b)
			headEntry["reg_key"] = coreRegKey(object(b["registration"]))
			headEntry["sha256"] = b["manifest_sha256"]
			re["manifest_heads"] = append(list(re["manifest_heads"]), headEntry)
		case "reservation":
			for _, item := range list(b["reservations"]) {
				line := object(item)
				if strings.HasPrefix(str(line["window"]), "seconds:") {
					key := stateQKey(line)
					if num(b["recorded_at"]) > num(marks[key]) {
						marks[key] = b["recorded_at"]
					}
				}
			}
			if stateStored(re, "reservation", str(b["invocation_id"])) != nil {
				return nil, "JOURNAL_LOST", true
			}
		case "settlement":
			ca := str(b["receipt_sha256"])
			rx := object(object(old["receipt_store"])[ca])
			if rx == nil || ca != digest(wireJCS(rx)) {
				return nil, "INVOKE_REPLAY", true
			}
			if wireCheck(rx, in, "seallink-receipt/1") != "" {
				return nil, "JOURNAL_LOST", true
			}
			r := stateStored(re, "reservation", str(b["invocation_id"]))
			p := payload(rx)
			if r == nil || p["invocation_id"] != b["invocation_id"] || p["grant_id"] != b["grant_id"] || p["outcome"] != b["outcome"] || p["recorded_at"] != b["recorded_at"] {
				return nil, "JOURNAL_LOST", true
			}
			lines, c := stateReconcile(p, r, nil)
			if b["single_use_consumed"] == true {
				if !reflect.DeepEqual(r["use_txid"], b["use_txid"]) || r["single_use"] != true || b["closes_grant_id"] != r["grant_id"] {
					return nil, "JOURNAL_LOST", true
				}
				stateField(re, "closures")["grant:"+str(r["grant_id"])] = obj{"cause": "SINGLE_USE_CONSUMED"}
			}
			if c != "" || !reflect.DeepEqual(b["settlements"], lines) {
				return nil, "JOURNAL_LOST", true
			}
		default:
			return nil, "", false
		}
		re["entries"] = append(list(re["entries"]), e)
		re["prev_commitment"] = head
		head = nextCommit(head, e)
	}
	if pos != num(old["witness_pos"]) || old["witness_commitment"] != head {
		return nil, "JOURNAL_LOST", true
	}
	re["pos"], re["witness_pos"], re["commitment"], re["witness_commitment"] = jNumber(pos), jNumber(pos), head, head
	if c := continuity(re); c != "" {
		return nil, c, true
	}
	return re, "", true
}

// Call only after early recipient authentication (SPEC-06 §4 steps 3c or 11a).
func stateCached(j obj, id, nonce string) (string, bool) {
	p := stateStored(j, "settlement", id)
	if p != nil {
		stored := object(object(j["receipt_store"])[str(p["receipt_sha256"])])
		if stored == nil || digest(wireJCS(stored)) != p["receipt_sha256"] {
			return "INVOKE_REPLAY", true
		}
		if p["outcome"] == "uncertain" {
			return "UNCERTAIN", true
		}
		return "ADMIT", true
	}
	if stateStored(j, "reservation", id) != nil {
		return "UNCERTAIN", true
	}
	for _, x := range list(j["entries"]) {
		e := object(x)
		b := object(e["body"])
		if e["kind"] == "reservation" && b["nonce"] == nonce && b["invocation_id"] != id {
			return "INVOKE_REPLAY", true
		}
	}
	return "", false
}
func stateRetry(in, j, inv obj) (string, bool) {
	id := digest(wireJCS(payload(inv)))
	args := shallow(in)
	args["journal"] = j
	args["invocation"] = inv
	code, ok := invocationRun(args)
	if ok && code == "ADMIT" && stateStored(j, "reservation", id) == nil {
		return "", false
	}
	return code, ok
}
func stateStepMatch(code string, s obj) bool {
	if s["want_verdict"] == nil {
		return code == "ADMIT"
	}
	got := outcome(code)
	return got.Verdict == s["want_verdict"] && got.Refusal == s["want_refusal"]
}

// Persist the manifest watermark only after the writer-verified name walk.
func stateManifest(in, j obj) (string, bool) {
	m := shallow(in)
	m["check_manifest"] = true
	name := str(m["name"])
	line := object(object(object(m["chain"])["names"])[name])
	updates := list(line["updates"])
	if len(updates) == 0 {
		return coreResult("NAME_NOT_FOUND")
	}
	active := map[string]bool{}
	for _, x := range updates {
		active[str(object(x)["txid"])] = true
	}
	p := object(line["registration"])
	reg := coreRegKey(p)
	removed := obj{}
	var current obj
	var watermarks []any
	for _, x := range list(j["manifest_heads"]) {
		h := object(x)
		if h["name"] != name || h["reg_key"] != reg {
			continue
		}
		for k, v := range object(h["removed_sets"]) {
			if num(v) > num(removed[k]) {
				removed[k] = v
			}
		}
		if active[str(h["anchoring_txid"])] {
			current = h
		}
	}
	if current != nil {
		entry := shallow(current)
		entry["removed_sets"] = removed
		watermarks = append(watermarks, entry)
	}
	local := shallow(j)
	local["manifest_heads"] = watermarks
	m["journal"] = local
	val, code := coreName(m)
	if code != "" {
		return code, true
	}
	pin := object(val["m"])
	h := str(pin["h"])
	manifest := object(object(m["manifests"])[h])
	if manifest == nil {
		manifest = object(object(object(m["chain"])["manifests"])[h])
	}
	if code := wireCheck(manifest, m, "seallink-manifest/1"); code != "" {
		return code, true
	}
	sets := object(manifest["sets"])
	for k, v := range sets {
		if num(object(v)["seq"]) <= num(removed[k]) {
			return "MANIFEST_ROLLBACK", true
		}
	}
	for k, v := range object(current["sets"]) {
		if sets[k] == nil && num(object(v)["seq"]) > num(removed[k]) {
			removed[k] = object(v)["seq"]
		}
	}
	anchor := object(updates[len(updates)-1])["txid"]
	if current != nil && current["sha256"] == h && current["anchoring_txid"] == anchor {
		return "ADMIT", true
	}
	body := obj{"name": name, "registration": p, "seq": manifest["seq"], "manifest_sha256": h, "anchoring_txid": anchor}
	if len(sets) > 0 {
		body["sets"] = sets
	}
	if len(removed) > 0 {
		body["removed_sets"] = removed
	}
	if c := appendJournal(in, j, "manifest-head", body); c != "" {
		return c, true
	}
	idx := shallow(body)
	idx["sha256"] = h
	idx["reg_key"] = reg
	j["manifest_heads"] = append(list(j["manifest_heads"]), idx)
	return "ADMIT", true
}
func stateRunSteps(in, j obj, steps []any, defaultKind string) (obj, string, bool) {
	for _, v := range steps {
		s := object(v)
		m := stateMerge(in, s)
		m["journal"] = j
		pos := num(j["pos"])
		start := len(object(j["closures"]))
		kind := str(s["kind"])
		if kind == "" {
			kind = defaultKind
		}
		var code string
		var ok bool
		switch kind {
		case "record_closure":
			b := obj{}
			for _, k := range []string{"subject", "cause", "observed_at", "observed_height", "spend_txid"} {
				if v, exists := s[k]; exists {
					b[k] = v
				}
			}
			code, ok = coreResult(stateRecordClosure(m, j, b))
		case "replay_restart":
			fresh, c, done := stateRestart(m, j)
			if !done {
				return j, "", false
			}
			code, ok = coreResult(c)
			if c == "" {
				j = fresh
			}
		case "invocation":
			code, ok = stateRetry(m, j, object(m["invocation"]))
			if code == "ADMIT" && ok && m["receipt_env"] != nil {
				code, ok = coreResult(stateCommit(m, j, object(m["receipt_env"])))
			}
		case "manifest":
			code, ok = stateManifest(m, j)
		case "credential", "federation", "auth_challenge", "auth_upgrade", "owner_command", "statement", "origin_status":
			code, ok = execute(kind, m)
		default:
			return j, "", false
		}
		if !ok {
			return j, "", false
		}
		if !stateStepMatch(code, s) {
			return j, "ASSERTION_FAILED", true
		}
		delta := num(j["pos"]) - pos
		if n, exists := uintVal(s["expect_entries_delta"]); exists && n != delta || s["expect_zero_writes"] == true && delta != 0 {
			return j, "ASSERTION_FAILED", true
		}
		if n, exists := uintVal(s["expect_closures_delta"]); exists && int(n) != len(object(j["closures"]))-start {
			return j, "ASSERTION_FAILED", true
		}
		if ca, yes := s["expect_cached_receipt_ca"]; yes {
			b := stateStored(j, "settlement", digest(wireJCS(payload(object(m["invocation"])))))
			if b["receipt_sha256"] != ca {
				return j, "ASSERTION_FAILED", true
			}
		}
	}
	return j, "ADMIT", true
}

type stateAccount struct{ scope, quota, bucket string }

func stateBalances(j obj) (map[stateAccount]uint64, bool) {
	out := map[stateAccount]uint64{}
	for _, x := range list(j["entries"]) {
		e := object(x)
		b := object(e["body"])
		k := ""
		field := ""
		switch e["kind"] {
		case "session-use":
			k, field = "debits", "amount"
		case "reservation":
			k, field = "reservations", "amount"
		case "settlement":
			k, field = "settlements", "released"
		default:
			continue
		}
		for _, x := range list(b[k]) {
			row := object(x)
			scope := str(row["account"]) + ":" + str(row["grant_id"])
			if row["account"] == "session" {
				scope = "session:" + str(b["session_id"])
			}
			if row["account"] == "row" {
				scope += ":" + strconv.FormatUint(num(row["row_ordinal"]), 10)
			}
			key := stateAccount{scope, stateQKey(row), str(row["bucket_id"])}
			n, ok := constraintUint(row[field])
			v := out[key]
			if !ok {
				return nil, false
			}
			if k != "settlements" {
				if ^uint64(0)-v < n {
					return nil, false
				}
				out[key] = v + n
			} else {
				if n > v {
					return nil, false
				}
				out[key] = v - n
			}
		}
	}
	return out, true
}
func stateCheckBalances(j obj, checks any) bool {
	amounts, ok := stateBalances(j)
	if !ok {
		return false
	}
	for _, x := range list(checks) {
		c := object(x)
		if amounts[stateAccount{str(c["scope"]), str(c["qkey"]), str(c["bucket_id"])}] != num(c["expected"]) {
			return false
		}
	}
	return true
}
func stateCommitRunner(runner string, in, j obj) (string, bool) {
	inv := object(in["invocation"])
	if in["skip_phase1"] != true {
		code, ok := stateRetry(in, j, inv)
		if !ok || code != "ADMIT" {
			return code, ok
		}
	}
	if in["self_contained_restart"] == true {
		fresh, c, ok := stateRestart(in, j)
		if c != "" || !ok {
			return c, ok
		}
		j = fresh
	}
	if in["retry_before_commit"] == true {
		return stateRetry(in, j, inv)
	}
	env := object(in["receipt_env"])
	if c := stateCommit(in, j, env); c != "" {
		return c, true
	}
	id := str(payload(env)["invocation_id"])
	body := stateStored(j, "settlement", id)
	if n, present := uintVal(in["expect_total_entries"]); present && num(j["pos"]) != n {
		return "ASSERTION_FAILED", true
	}
	if h, present := in["expect_head_commitment"]; present && j["commitment"] != h {
		return "ASSERTION_FAILED", true
	}
	if t, ok := in["expect_settlement_recorded_at"]; ok && t != body["recorded_at"] {
		return "ASSERTION_FAILED", true
	}
	if want, ok := in["expect_settlement_order"]; ok {
		var got []any
		for _, x := range list(body["settlements"]) {
			v := object(x)
			s := ""
			if n, ok := uintVal(v["row_ordinal"]); ok {
				s = strconv.FormatUint(n, 10)
			}
			got = append(got, strings.Join([]string{str(v["account"]), s, str(v["quota_kind"]), str(v["unit"])}, ":"))
		}
		if !reflect.DeepEqual(want, got) {
			return "ASSERTION_FAILED", true
		}
	}
	if want := object(in["admit_replay_after_p2"]); want != nil {
		before := num(j["pos"])
		v, ok := stateRetry(in, j, inv)
		if !ok {
			return "", false
		}
		if !stateStepMatch(v, want) || before != num(j["pos"]) {
			return "ASSERTION_FAILED", true
		}
	}
	if second := object(in["second_receipt_env"]); second != nil {
		before := num(j["pos"])
		if c := stateCommit(in, j, second); c != "" {
			return c, true
		}
		if reflect.DeepEqual(second, env) && num(j["pos"]) != before {
			return "ASSERTION_FAILED", true
		}
	}
	for _, x := range list(in["extra_commits"]) {
		s := object(x)
		if s["restart_before"] == true {
			fresh, c, ok := stateRestart(in, j)
			if c != "" || !ok {
				return c, ok
			}
			j = fresh
		}
		before := num(j["pos"])
		c, _ := coreResult(stateCommit(stateMerge(in, s), j, object(s["receipt_env"])))
		if !stateStepMatch(c, s) || s["expect_zero_writes"] == true && num(j["pos"]) != before || !stateCheckBalances(j, s["check_balances"]) {
			return "ASSERTION_FAILED", true
		}
		if n, yes := uintVal(s["expect_pos"]); yes && n != num(j["pos"]) {
			return "ASSERTION_FAILED", true
		}
	}
	if count, ok := uintVal(in["expect_single_use_closure_count"]); ok {
		var n uint64
		for _, x := range list(j["entries"]) {
			if object(object(x)["body"])["single_use_consumed"] == true {
				n++
			}
		}
		if n != count {
			return "ASSERTION_FAILED", true
		}
	}
	if runner == "two_phase_commit" || in["post_restart_new_invocation"] != nil {
		if in["drop_receipt_blob_on_restart"] == true {
			delete(object(j["receipt_store"]), str(body["receipt_sha256"]))
		}
		fresh, c, ok := stateRestart(in, j)
		if c != "" || !ok {
			return c, ok
		}
		j = fresh
		if post := object(in["post_restart_new_invocation"]); post != nil {
			return stateRetry(in, j, post)
		}
		before := num(j["pos"])
		v, ok := stateRetry(in, j, inv)
		if !ok || v != "ADMIT" {
			return v, ok
		}
		if before != num(j["pos"]) {
			return "ASSERTION_FAILED", true
		}
		if ca, yes := in["expect_cached_receipt_ca"]; yes && stateStored(j, "settlement", id)["receipt_sha256"] != ca {
			return "ASSERTION_FAILED", true
		}
	}
	return "ADMIT", true
}
func statefulRunner(runner string, in obj) (string, bool) {
	j := object(in["journal"])
	if j == nil {
		j = obj{"journal_id": in["journal_id"]}
	}
	switch runner {
	case "commit_edge", "two_phase_commit":
		return stateCommitRunner(runner, in, j)
	case "single_use_anti_dos":
		args := shallow(in)
		args["use_txid"] = in["foreign_use_txid"]
		before := num(j["pos"])
		v, ok := stateRetry(args, j, object(in["foreign_invocation"]))
		if !ok {
			return "", false
		}
		if v != "SEAL_SPENT" || before != num(j["pos"]) {
			return "ASSERTION_FAILED", true
		}
		args["use_txid"] = in["good_use_txid"]
		return stateRetry(args, j, object(in["good_invocation"]))
	case "restart_recovery":
		j, c, ok := stateRunSteps(in, j, list(in["pre_restart_steps"]), "invocation")
		if !ok || c != "ADMIT" {
			return c, ok
		}
		fresh, c, ok := stateRestart(in, j)
		if !ok || c != "" {
			return c, ok
		}
		oldBalances, a := stateBalances(j)
		newBalances, b := stateBalances(fresh)
		if !a || !b || !reflect.DeepEqual(oldBalances, newBalances) || !reflect.DeepEqual(j["receipt_store"], fresh["receipt_store"]) {
			return "ASSERTION_FAILED", true
		}
		_, c, ok = stateRunSteps(in, fresh, list(in["post_restart_steps"]), "invocation")
		return c, ok
	case "multi_step_journal", "sibling_rows_replay":
		j, c, ok := stateRunSteps(in, j, list(in["steps"]), "invocation")
		if !ok || c != "ADMIT" {
			return c, ok
		}
		if want, present := in["expect_head_commitment"]; present && j["commitment"] != want {
			return "ASSERTION_FAILED", true
		}
		if runner == "sibling_rows_replay" {
			if !stateCheckBalances(j, in["check_balances"]) {
				return "ASSERTION_FAILED", true
			}
			fresh, c, ok := stateRestart(in, j)
			if !ok || c != "" {
				return c, ok
			}
			if !stateCheckBalances(fresh, in["check_balances"]) {
				return "ASSERTION_FAILED", true
			}
		}
		return "ADMIT", true
	}
	return "", false
}
