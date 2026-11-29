// Package journal implements the (network, genesis)-partitioned anti-rollback
// FencedJournal (SPEC-06 §6, SL-GRNT-014).
package journal

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/wire"
)

// Closure is one durable closure record.
type Closure struct {
	Key     string
	Cause   string
	Subject map[string]any
}

// Witness is the external CAS register.
type Witness struct {
	JournalID  string
	Pos        int64
	Commitment string
	WriteToken int64
	Readable   bool
}

// Journal is a FencedJournal.
type Journal struct {
	ID            string
	Network       string
	Genesis       string
	Pos           int64
	Commit        []byte
	Entries       []map[string]any
	Witness       *Witness
	MyToken       int64
	TokenActive   bool
	StoreReadable bool

	Closures      []Closure
	Nonces        map[string]string // nonce -> invocation_id (all scopes)
	NonceScopes   map[string]string
	AuthNonces    map[string]map[string]any
	Sessions      map[string]map[string]any
	Migrations    []map[string]any
	ManifestHeads []map[string]any
	LogHeads      map[string]map[string]any
	Quotas        map[string]*QuotaBal // key: scope|quota_key|bucket
	QuotaWM       map[string]int64
	Reservations  map[string]map[string]any // invocation_id -> reservation body
	Settlements   map[string]map[string]any // invocation_id -> first settlement body
	Receipts      map[string]map[string]any // receipt_sha256 -> receipt env
	SingleUse     map[string]string         // grant_id -> invocation_id consumed
	Writes        int                       // number of entries appended in this session
}

// QuotaBal tracks reserved/settled amounts.
type QuotaBal struct {
	Used int64
}

// C0 returns c(0) = H_tag("seallink-journal/1", journal_id).
func C0(id string) []byte {
	b, _ := hex.DecodeString(id)
	return hashes.Tagged("seallink-journal/1", b)
}

// Next returns c(n) = H_tag("seallink-journal/1", c(n-1) || JCS(entry)).
func Next(prev []byte, entry map[string]any) []byte {
	return hashes.Tagged("seallink-journal/1", prev, jcs.MustCanonical(entry))
}

// New creates an empty journal with an in-sync external witness.
func New(id string) *Journal {
	j := &Journal{ID: id, Commit: C0(id), TokenActive: true, StoreReadable: true, MyToken: 1,
		Nonces: map[string]string{}, NonceScopes: map[string]string{}, AuthNonces: map[string]map[string]any{}, Sessions: map[string]map[string]any{},
		LogHeads: map[string]map[string]any{}, Quotas: map[string]*QuotaBal{}, QuotaWM: map[string]int64{},
		Reservations: map[string]map[string]any{}, Settlements: map[string]map[string]any{}, Receipts: map[string]map[string]any{},
		SingleUse: map[string]string{}}
	j.Witness = &Witness{JournalID: id, Pos: 0, Commitment: hex.EncodeToString(j.Commit), WriteToken: 1, Readable: true}
	return j
}

func num(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func str(v any) string { s, _ := v.(string); return s }

// FromDict reconstructs a journal from the runner `journal` dict.
func FromDict(d map[string]any) *Journal {
	if d == nil {
		return nil
	}
	j := New(str(d["journal_id"]))
	j.Network = str(d["network"])
	j.Genesis = str(d["genesis"])
	for _, e := range arr(d["initial_entries"]) {
		em, _ := e.(map[string]any)
		j.Append(str(em["kind"]), mapOf(em["body"]))
	}
	if wid, ok := d["witness_journal_id"].(string); ok {
		j.Witness.JournalID = wid
	}
	if p, ok := num(d["pos"]); ok {
		j.Pos = p
	}
	if p, ok := num(d["witness_pos"]); ok {
		j.Witness.Pos = p
	} else if _, ok := num(d["pos"]); ok {
		j.Witness.Pos = j.Pos
	}
	if b, ok := d["witness_readable"].(bool); ok {
		j.Witness.Readable = b
	}
	if b, ok := d["store_readable"].(bool); ok {
		j.StoreReadable = b
	}
	if b, ok := d["write_token_active"].(bool); ok {
		j.TokenActive = b
	}
	for k, v := range mapOf(d["closures"]) {
		vm, _ := v.(map[string]any)
		c := Closure{Key: k, Cause: str(vm["cause"]), Subject: mapOf(vm["subject"])}
		if c.Cause == "" {
			c.Cause = str(vm["reason"])
		}
		if c.Subject == nil && vm["subject_kind"] != nil {
			c.Subject = vm
		}
		j.Closures = append(j.Closures, c)
	}
	for k, v := range mapOf(d["nonces"]) {
		j.Nonces[k] = str(v)
	}
	for k, v := range mapOf(d["auth_nonces"]) {
		j.AuthNonces[k], _ = v.(map[string]any)
	}
	for k, v := range mapOf(d["sessions"]) {
		j.Sessions[k], _ = v.(map[string]any)
	}
	for _, v := range arr(d["migrations_applied"]) {
		if m, ok := v.(map[string]any); ok {
			j.Migrations = append(j.Migrations, m)
		} else if s, ok := v.(string); ok {
			j.Migrations = append(j.Migrations, map[string]any{"migration_id": s})
		}
	}
	for _, v := range arr(d["manifest_heads"]) {
		if m, ok := v.(map[string]any); ok {
			j.ManifestHeads = append(j.ManifestHeads, m)
		}
	}
	for k, v := range mapOf(d["log_heads"]) {
		j.LogHeads[k], _ = v.(map[string]any)
	}
	for _, v := range arr(d["quotas_used"]) {
		m, _ := v.(map[string]any)
		u, _ := num(m["used"])
		if u == 0 {
			if s, ok := m["used"].(string); ok {
				u, _ = strconv.ParseInt(s, 10, 64)
			}
		}
		k := str(m["scope"]) + "|" + str(m["quota_key"]) + "|" + str(m["bucket_id"])
		j.Quotas[k] = &QuotaBal{Used: u}
	}
	for k, v := range mapOf(d["quota_watermarks"]) {
		n, _ := num(v)
		j.QuotaWM[k] = n
	}
	j.Writes = 0
	return j
}

func arr(v any) []any            { a, _ := v.([]any); return a }
func mapOf(v any) map[string]any { m, _ := v.(map[string]any); return m }

// CheckContinuity implements SPEC-06 §6 item 4.
func (j *Journal) CheckContinuity() string {
	if j == nil {
		return "JOURNAL_LOST"
	}
	if j.Witness == nil || !j.Witness.Readable {
		return "JOURNAL_LOST"
	}
	if !j.StoreReadable {
		return "JOURNAL_LOST"
	}
	if j.Witness.JournalID != j.ID {
		return "JOURNAL_LOST"
	}
	if !j.TokenActive || j.Witness.WriteToken != j.MyToken {
		return "JOURNAL_FENCED"
	}
	if j.Pos == j.Witness.Pos {
		if j.Witness.Commitment != "" && len(j.Entries) > 0 && j.Witness.Commitment != hex.EncodeToString(j.Commit) {
			return "JOURNAL_LOST"
		}
		return ""
	}
	if j.Pos == j.Witness.Pos+1 {
		return ""
	}
	return "JOURNAL_LOST"
}

// BuildEntry assembles the canonical entry for (kind, body) at the next position.
func (j *Journal) BuildEntry(kind string, body map[string]any) map[string]any {
	return map[string]any{
		"type":            "seallink-journal-entry/1",
		"journal_id":      j.ID,
		"pos":             json.Number(strconv.FormatInt(j.Pos+1, 10)),
		"prev_commitment": hex.EncodeToString(j.Commit),
		"kind":            kind,
		"body":            body,
	}
}

// Append validates and appends one entry (write order: continuity -> wire -> local -> CAS).
func (j *Journal) Append(kind string, body map[string]any) (map[string]any, string) {
	if c := j.CheckContinuity(); c != "" {
		return nil, c
	}
	e := j.BuildEntry(kind, body)
	if r := wire.VerifyObject(e, &wire.Options{ExpectedType: "seallink-journal-entry/1"}); r.Code != "" {
		return nil, r.Code
	}
	if j.Witness.WriteToken != j.MyToken {
		return nil, "JOURNAL_FENCED"
	}
	j.apply(e)
	j.Writes++
	j.Witness.Pos = j.Pos
	j.Witness.Commitment = hex.EncodeToString(j.Commit)
	return e, ""
}

func (j *Journal) apply(e map[string]any) {
	j.Commit = Next(j.Commit, e)
	j.Pos++
	j.Entries = append(j.Entries, e)
	body := mapOf(e["body"])
	switch str(e["kind"]) {
	case "closure":
		j.Closures = append(j.Closures, Closure{Key: "", Cause: str(body["cause"]), Subject: mapOf(body["subject"])})
	case "nonce":
		j.Nonces[str(body["nonce"])] = str(body["invocation_id"])
		j.NonceScopes[str(body["nonce"])] = str(body["scope"])
	case "reservation":
		id := str(body["invocation_id"])
		j.Reservations[id] = body
		j.Nonces[str(body["nonce"])] = id
		ra, _ := num(body["recorded_at"])
		for _, r := range arr(body["reservations"]) {
			rm := mapOf(r)
			if w := str(rm["window"]); strings.HasPrefix(w, "seconds:") {
				qk := str(rm["quota_kind"]) + "|" + str(rm["resource"]) + "|" + str(rm["unit"]) + "|" + w
				if ra > j.QuotaWM[qk] {
					j.QuotaWM[qk] = ra
				}
			}
			k := LineKey(rm)
			if j.Quotas[k] == nil {
				j.Quotas[k] = &QuotaBal{}
			}
			a, _ := strconv.ParseInt(str(rm["amount"]), 10, 64)
			j.Quotas[k].Used += a
		}
	case "settlement":
		id := str(body["invocation_id"])
		if _, ok := j.Settlements[id]; !ok || str(j.Settlements[id]["outcome"]) == "uncertain" {
			j.Settlements[id] = body
		}
		for _, s := range arr(body["settlements"]) {
			sm := mapOf(s)
			k := LineKey(sm)
			if j.Quotas[k] == nil {
				j.Quotas[k] = &QuotaBal{}
			}
			rl, _ := strconv.ParseInt(str(sm["released"]), 10, 64)
			j.Quotas[k].Used -= rl
		}
		if b, _ := body["single_use_consumed"].(bool); b {
			j.SingleUse[str(body["closes_grant_id"])] = id
		}
	case "session-state":
		j.Sessions[str(body["session_id"])] = body
	case "migration-applied":
		j.Migrations = append(j.Migrations, body)
	case "manifest-head":
		j.ManifestHeads = append(j.ManifestHeads, body)
	case "log-head":
		j.LogHeads[str(body["log_id"])] = body
	case "session-use":
		for _, d := range arr(body["debits"]) {
			dm := mapOf(d)
			k := LineKey(dm)
			if j.Quotas[k] == nil {
				j.Quotas[k] = &QuotaBal{}
			}
			a, _ := strconv.ParseInt(str(dm["amount"]), 10, 64)
			j.Quotas[k].Used += a
		}
	}
}

// LineKey identifies a quota account bucket line.
func LineKey(m map[string]any) string {
	acct := str(m["account"])
	scope := acct + ":" + str(m["grant_id"])
	if acct == "row" {
		o, _ := num(m["row_ordinal"])
		scope += ":" + strconv.FormatInt(o, 10)
	}
	if acct == "session" {
		scope = "session:" + str(m["session_id"])
	}
	qk := str(m["quota_kind"]) + "|" + str(m["resource"]) + "|" + str(m["unit"]) + "|" + str(m["window"])
	return scope + "|" + qk + "|" + str(m["bucket_id"])
}

// ReplayPersisted reconstructs a journal from persisted entries, verifying each entry's wire
// form and hash chain, then the external witness head (SPEC-06 §6 item 6).
func ReplayPersisted(id string, entries []any, requireWitness bool, witnessPos *int64, witnessCommit string, writeTokenActive bool) (*Journal, string) {
	j := New(id)
	for i, x := range entries {
		e := mapOf(x)
		if e == nil {
			return nil, "JOURNAL_LOST"
		}
		if r := wire.VerifyObject(e, &wire.Options{ExpectedType: "seallink-journal-entry/1"}); r.Code != "" {
			return nil, "JOURNAL_LOST"
		}
		p, _ := num(e["pos"])
		if str(e["journal_id"]) != id || p != int64(i+1) || str(e["prev_commitment"]) != hex.EncodeToString(j.Commit) {
			return nil, "JOURNAL_LOST"
		}
		j.apply(e)
	}
	if requireWitness {
		if witnessPos == nil || witnessCommit == "" {
			return nil, "JOURNAL_LOST"
		}
	}
	if !writeTokenActive {
		return nil, "JOURNAL_FENCED"
	}
	if witnessPos != nil {
		if *witnessPos != j.Pos {
			if *witnessPos > j.Pos {
				return nil, "JOURNAL_LOST"
			}
			return nil, "JOURNAL_FENCED"
		}
		if witnessCommit != "" && witnessCommit != hex.EncodeToString(j.Commit) {
			return nil, "JOURNAL_LOST"
		}
	}
	j.Witness.Pos = j.Pos
	j.Witness.Commitment = hex.EncodeToString(j.Commit)
	j.Writes = 0
	return j, ""
}

// ---- closure queries ----

func (c Closure) kind() string {
	if c.Subject != nil {
		return str(c.Subject["subject_kind"])
	}
	if i := strings.IndexByte(c.Key, ':'); i > 0 && !isHex(c.Key[:i]) {
		return c.Key[:i]
	}
	return ""
}

func isHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (c Closure) ids() []string {
	var out []string
	if c.Subject != nil {
		for _, k := range []string{"subject_id", "grant_id", "log_id", "origin_id"} {
			if s := str(c.Subject[k]); s != "" {
				out = append(out, s)
			}
		}
	}
	k := c.Key
	if i := strings.IndexByte(k, ':'); i > 0 && !isHex(k[:i]) {
		k = k[i+1:]
	}
	if i := strings.IndexByte(k, ':'); i > 0 {
		out = append(out, k[:i])
	} else if k != "" {
		out = append(out, k)
	}
	return out
}

// Closed reports a closure for subject kind/id (kind "" matches any).
func (j *Journal) Closed(kind, id string) (string, bool) {
	if j == nil {
		return "", false
	}
	for _, c := range j.Closures {
		k := c.kind()
		if k != "" && kind != "" && k != kind {
			continue
		}
		for _, x := range c.ids() {
			if x == id {
				return c.Cause, true
			}
		}
	}
	return "", false
}

// SealClosed reports a durable closure on a seal outpoint.
func (j *Journal) SealClosed(txid string, vout int64) bool {
	if j == nil {
		return false
	}
	op := txid + ":" + strconv.FormatInt(vout, 10)
	for _, c := range j.Closures {
		if c.Subject != nil && str(c.Subject["subject_kind"]) == "seal" {
			o := mapOf(c.Subject["outpoint"])
			v, _ := num(o["vout"])
			if str(o["txid"]) == txid && v == vout {
				return true
			}
			continue
		}
		k := strings.TrimPrefix(c.Key, "seal:")
		if k == op {
			return true
		}
	}
	return false
}

// RowStopped reports GRANT_ROW_STOPPED for (grant_id, ordinal).
func (j *Journal) RowStopped(grantID string, ordinal int64) bool {
	if j == nil {
		return false
	}
	want := grantID + ":" + strconv.FormatInt(ordinal, 10)
	for _, c := range j.Closures {
		if c.Cause != "GRANT_ROW_STOPPED" {
			continue
		}
		if c.Subject != nil {
			o, _ := num(c.Subject["ordinal"])
			if str(c.Subject["grant_id"]) == grantID && o == ordinal {
				return true
			}
		}
		if strings.TrimPrefix(c.Key, "row:") == want {
			return true
		}
	}
	return false
}

// AddClosure appends a durable closure entry.
func (j *Journal) AddClosure(subject map[string]any, cause string, observedAt int64, extra map[string]any) string {
	if j == nil {
		return ""
	}
	// idempotent: an identical (subject, cause) closure is never re-journaled
	sk, _ := jcs.CanonicalLenient(subject)
	for _, c := range j.Closures {
		if c.Cause != cause || c.Subject == nil {
			continue
		}
		if ck, _ := jcs.CanonicalLenient(c.Subject); string(ck) == string(sk) {
			return ""
		}
	}
	body := map[string]any{"subject": subject, "cause": cause, "observed_at": json.Number(strconv.FormatInt(observedAt, 10))}
	for k, v := range extra {
		body[k] = v
	}
	_, code := j.Append("closure", body)
	return code
}

// Num is a helper to build json.Number values.
func Num(i int64) json.Number { return json.Number(strconv.FormatInt(i, 10)) }

// Restart serializes entries + receipt store and replays them into a fresh journal,
// verifying against this journal's external witness (SPEC-06 §6 item 6).
func (j *Journal) Restart(keepReceipts bool) (*Journal, string) {
	var entries []any
	for _, e := range j.Entries {
		entries = append(entries, e)
	}
	wp := j.Witness.Pos
	n, code := ReplayPersisted(j.ID, entries, true, &wp, j.Witness.Commitment, j.TokenActive)
	if code != "" {
		return nil, code
	}
	n.Network, n.Genesis = j.Network, j.Genesis
	if keepReceipts {
		for k, v := range j.Receipts {
			n.Receipts[k] = v
		}
	}
	return n, ""
}
