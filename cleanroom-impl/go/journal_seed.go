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
	if seed["chain_bound"] == false {
		return nil, "JOURNAL_LOST"
	}
	j, code := NewFencedJournal(Str(seed["journal_id"]), bound)
	if code != "" {
		return nil, code
	}
	if bound != scope {
		return nil, "CHAIN_MISMATCH"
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
	for k, v := range Obj(seed["log_heads"]) {
		j.logHeads[k] = journalClone(Obj(v))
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
	}
	for k, v := range Obj(seed["auth_nonces"]) {
		j.nonces[[2]string{"auth", k}] = journalClone(Obj(v))
	}
	for k, v := range Obj(seed["sessions"]) {
		j.sessions[k] = journalClone(Obj(v))
	}
	for _, v := range Arr(seed["migrations_applied"]) {
		j.migrations[Str(v)] = M{"migration_id": v}
	}
	for _, v := range Arr(seed["quotas_used"]) {
		q := Obj(v)
		k := strings.Split(Str(q["quota_key"]), "|")
		a := strings.Split(Str(q["scope"]), ":")
		// A legacy key with extra separators cannot be decoded injectively.
		if len(k) != 4 || len(a) != 2 || a[0] != "own" {
			return nil, "JOURNAL_LOST"
		}
		used := Int(q["used"])
		if used < 0 {
			return nil, "JOURNAL_LOST"
		}
		j.quotas[BalanceKey{QuotaAccount{"", a[0], a[1], 0, QuotaKey{k[0], k[1], k[2], k[3]}}, Str(q["bucket_id"])}] = uint64(used)
	}
	for _, k := range []string{"log_heads", "manifest_heads", "closures", "auth_nonces", "sessions", "migrations_applied", "quotas_used", "quota_watermarks"} {
		if len(Arr(seed[k])) > 0 || len(Obj(seed[k])) > 0 {
			j.seededIndexes = true
		}
	}
	if m := seed["quota_watermarks"]; len(Arr(m)) > 0 || len(Obj(m)) > 0 {
		return nil, "JOURNAL_LOST"
	}
	w := &j.witness.(*CASWitness).head
	if v, exists := seed["pos"]; exists {
		j.head.Pos = Int(v)
	}
	if v, exists := seed["witness_pos"]; exists {
		w.Pos = Int(v)
	}
	if v, exists := seed["witness_journal_id"]; exists {
		w.JournalID = Str(v)
	}
	if v, exists := seed["write_token"]; exists {
		j.head.Token = Int(v)
	}
	if x := Obj(seed["external_witness"]); x != nil {
		w.Pos = Int(x["witness_pos"])
		w.Commitment = Str(x["witness_commitment"])
		w.Token = Int(x["active_write_token"])
	}
	if seed["write_token_active"] == false {
		j.witness.(*CASWitness).Fence()
	}
	if seed["witness_readable"] == false {
		j.witness = nil
	}
	j.fault = Str(seed["continuity_error"])
	return j, j.Check(scope)
}
