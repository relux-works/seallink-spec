package seallink

import (
	"encoding/json"
	"strconv"
	"strings"
)

const journalMainGenesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"

func journalRunnerScope(in M) ChainScope {
	s := ChainScope{"main", journalMainGenesis}
	if v, ok := in["pinned_network"]; ok {
		s.Network = Str(v)
	}
	if v, ok := in["pinned_genesis"]; ok {
		s.Genesis = Str(v)
	}
	return s
}

// JournalFromSeed is the vector harness constructor. Missing scope in persisted
// snapshots is handled by RestoreJournal, separately from the runner defaults.
func JournalFromSeed(seed M, scope ChainScope, root string) (*FencedJournal, string) {
	bound := scope
	if v, ok := seed["network"]; ok {
		bound.Network = Str(v)
	}
	if v, ok := seed["genesis"]; ok {
		bound.Genesis = Str(v)
	}
	if v, explicit := seed["chain_scope"]; explicit && v == nil {
		w := Obj(seed["external_witness"])
		if Int(seed["pos"]) != 0 || len(Arr(seed["initial_entries"])) > 0 || Int(seed["witness_pos"]) != 0 || seed["witness_commitment"] != nil ||
			w["network"] != nil && w["network"] != scope.Network || w["genesis"] != nil && w["genesis"] != scope.Genesis {
			return nil, "CHAIN_MISMATCH"
		}
	} else if explicit {
		a := Arr(v)
		if len(a) != 2 {
			return nil, "JOURNAL_LOST"
		}
		s := ChainScope{Str(a[0]), Str(a[1])}
		if (seed["network"] != nil && s.Network != bound.Network) || (seed["genesis"] != nil && s.Genesis != bound.Genesis) {
			return nil, "JOURNAL_LOST"
		}
		bound = s
	}
	if seed["chain_bound"] == false {
		return nil, "JOURNAL_LOST"
	}
	j, code := NewFencedJournal(Str(seed["journal_id"]), bound)
	if code != "" {
		return nil, code
	}
	// An explicit null selects the local-only witness; the default witness
	// supplied by the runner models an independently observed CAS head.
	external, specified := seed["external_witness"]
	j.externalCAS = !specified || external != nil
	if bound != scope {
		return nil, "CHAIN_MISMATCH"
	}
	if rec := Obj(seed["recovery_epoch_cutoff"]); rec != nil {
		j.applyRecoveryBoundary(Int(rec["fenced_at"]), Int(rec["boundary_height"]), Int(rec["boundary_header_time"]))
		j.seededIndexes = true
	}
	if receipts := Obj(seed["receipt_store"]); receipts != nil {
		j.receiptStore = journalClone(receipts)
	}
	for _, v := range Arr(seed["initial_entries"]) {
		e := Obj(v)
		if len(e) == 2 && e["kind"] != nil && e["body"] != nil {
			code = j.Append(scope, Str(e["kind"]), Obj(e["body"]), root)
		} else {
			raw, err := Canonical(e)
			if err != nil {
				return nil, "JOURNAL_LOST"
			}
			code = j.applyEntry(raw, root, true)
		}
		if code != "" {
			return nil, code
		}
	}
	// A nonce alone does not identify a grant. Accept independently scoped
	// values; an unscoped legacy snapshot cannot establish a replay for an
	// unrelated grant. It cannot grant authority or supply a cached receipt.
	for key, v := range Obj(seed["nonces"]) {
		b := Obj(v)
		sc := Str(b["scope"])
		if sc == "" {
			sc = Str(b["grant_id"])
		}
		n := Str(b["nonce"])
		if n == "" {
			n = key
		}
		if sc != "" {
			j.nonces[[2]string{sc, n}] = journalClone(b)
			j.seededIndexes = true
		} else {
			j.unscopedNonceSeed = true
			j.seededIndexes = true
		}
	}
	if len(Arr(seed["nonces"])) != 0 {
		j.unscopedNonceSeed = true
		j.seededIndexes = true
	}
	if code := j.seedStatementHeads(seed, root); code != "" {
		return nil, code
	}
	for k, v := range Obj(seed["log_heads"]) {
		if _, ok := journalDigest(k); !ok || !validLogHeadSeed(Obj(v), root) {
			return nil, "JOURNAL_LOST"
		}
		j.logHeads[k] = journalClone(Obj(v))
		j.indexLogHead(k, j.logHeads[k])
	}
	for _, v := range Arr(seed["manifest_heads"]) {
		body := journalClone(Obj(v))
		split := strings.Split(Str(body["reg_key"]), ":")
		if len(split) != 2 {
			return nil, "JOURNAL_LOST"
		}
		if _, ok := journalDigest(split[0]); !ok {
			return nil, "JOURNAL_LOST"
		}
		n, err := strconv.ParseUint(split[1], 10, 32)
		if err != nil {
			return nil, "JOURNAL_LOST"
		}
		reg := M{"txid": split[0], "vout": json.Number(strconv.FormatUint(n, 10))}
		body["registration"] = reg
		body["manifest_sha256"] = body["sha256"]
		j.manifests[journalManifestKey(Str(body["name"]), reg)] = body
	}
	for k, v := range Obj(seed["closures"]) {
		body := journalClone(Obj(v))
		sub := Obj(body["subject"])
		cause := Str(body["cause"])
		if cause == "" {
			cause = Str(body["reason"])
		}
		if sub == nil {
			p := strings.Split(k, ":")
			switch {
			case len(p) == 1:
				sub = M{"subject_kind": "grant", "subject_id": k}
			case len(p) == 2 && cause == "GRANT_ROW_STOPPED":
				sub = M{"subject_kind": "row", "grant_id": p[0], "ordinal": json.Number(p[1])}
			case len(p) == 2 && cause == "SEAL_SPENT":
				sub = M{"subject_kind": "seal", "outpoint": M{"txid": p[0], "vout": json.Number(p[1])}}
			default:
				return nil, "JOURNAL_LOST"
			}
		}
		body["subject"] = sub
		body["cause"] = cause
		j.closures[journalClosureKey(cause, sub)] = body
		j.indexLogClosure(body)
	}
	// Service-issued challenges are outside the journal. A restart may
	// discard unused challenges (fail closed); consumption is rebuilt
	// only from a witnessed nonce entry.
	for k, v := range Obj(seed["auth_nonces"]) {
		key := [2]string{"auth", k}
		record := journalClone(Obj(v))
		if record == nil {
			return nil, "JOURNAL_LOST"
		}
		if _, spent := Obj(seed["nonces"])[k]; spent || j.nonces[key] != nil {
			record["used"] = true
		}
		j.nonces[key] = record
	}
	for k, v := range Obj(seed["sessions"]) {
		record := journalClone(Obj(v))
		if record == nil || record["token_sha256"] != nil && record["token_sha256"] != k {
			return nil, "JOURNAL_LOST"
		}
		record["token_sha256"] = k
		j.sessions[k] = record
	}
	for id, v := range Obj(seed["migrations_applied"]) {
		b := journalClone(Obj(v))
		if b == nil {
			return nil, "JOURNAL_LOST"
		}
		if b["migration_id"] == nil {
			b["migration_id"] = id
		}
		if id != b["migration_id"] || j.migrationConflicts(b) {
			return nil, "JOURNAL_LOST"
		}
		j.migrations[id] = b
	}
	for _, v := range Arr(seed["migrations_applied"]) {
		b := Obj(v)
		if b == nil {
			b = M{"migration_id": v}
		}
		if ValidateSchema(root, "schemas/runner-contract.schema.json#/$defs/MigrationAppliedSeed", b) != "" || j.migrationConflicts(b) {
			return nil, "JOURNAL_LOST"
		}
		j.migrations[Str(b["migration_id"])] = journalClone(b)
	}
	for _, v := range Arr(seed["quotas_used"]) {
		q := Obj(v)
		k, ok := fixtureBalanceKey(q["scope"], q["quota_key"], q["bucket_id"])
		if !ok {
			return nil, "JOURNAL_LOST"
		}
		used, ok := quotaMeterInt(q["used"])
		if !ok {
			return nil, "JOURNAL_LOST"
		}
		if _, dup := j.quotas[k]; dup {
			return nil, "JOURNAL_LOST"
		}
		j.quotas[k] = used
	}
	for _, k := range []string{"log_heads", "manifest_heads", "statement_heads", "closures", "sessions", "migrations_applied", "quotas_used", "quota_watermarks"} {
		if len(Arr(seed[k])) > 0 || len(Obj(seed[k])) > 0 {
			j.seededIndexes = true
		}
	}
	for _, item := range Arr(seed["quota_watermarks"]) {
		value := Obj(item)
		key, ok := fixtureQuotaTuple(value["qkey"])
		mark, valid := quotaMeterInt(value["watermark"])
		if !ok || !valid || mark > (1<<53)-1 || !strings.HasPrefix(key.Window, "seconds:") {
			return nil, "JOURNAL_LOST"
		}
		j.watermarks[key] = max(j.watermarks[key], int64(mark))
	}

	w := &j.witness.(*CASWitness).head
	if v, exists := seed["commitment"]; exists {
		j.head.Commitment = Str(v)
	}
	if v, exists := seed["witness_commitment"]; exists {
		w.Commitment = Str(v)
	}
	if v, exists := seed["pos"]; exists {
		j.head.Pos = Int(v)
		if j.head.Pos != int64(len(j.entries)) {
			seed = moduleInputs(seed)
			seed["store_readable"] = false
		}
	}
	if v, exists := seed["witness_pos"]; exists {
		w.Pos = Int(v)
	}
	if v, exists := seed["witness_journal_id"]; exists {
		w.JournalID = Str(v)
	}
	if v, exists := seed["write_token"]; exists {
		j.head.Token = Int(v)
		// A fresh local witness binds the configured writer. An explicit
		// independently seeded external head may supersede this token below.
		w.Token = j.head.Token
	}
	if x := Obj(seed["external_witness"]); x != nil {
		j.externalCAS = true
		// A contradicting external witness is a continuity failure (step 2).
		// Step 1 already verified the independently configured local partition.
		if v := x["journal_id"]; v != nil {
			w.JournalID = Str(v)
		}
		if v := x["network"]; v != nil {
			w.Scope.Network = Str(v)
		}
		if v := x["genesis"]; v != nil {
			w.Scope.Genesis = Str(v)
		}
		for _, k := range []string{"pos", "witness_pos"} {
			if v := x[k]; v != nil {
				w.Pos = Int(v)
			}
		}
		for _, k := range []string{"commitment", "witness_commitment"} {
			if v := x[k]; v != nil {
				w.Commitment = Str(v)
			}
		}
		if v := x["active_write_token"]; v != nil {
			w.Token = Int(v)
		}
	}
	if seed["write_token_active"] == false {
		j.witness.(*CASWitness).Fence()
	}
	if seed["witness_readable"] == false || seed["store_readable"] == false {
		j.witness = nil
	}
	j.fault = Str(seed["continuity_error"])
	return j, j.Check(scope)
}
