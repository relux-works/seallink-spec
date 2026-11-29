// Package journal models local persisted bytes and an independent CAS register.
// The witness is shared by replica handles, never reconstructed from a local backup.
package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"reflect"

	"strconv"
	"strings"
	"sync"

	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
)

type M = map[string]any

var m = protocol.Map
var a = protocol.Array
var s = protocol.String

func n(v any) uint64 {
	if x, ok := v.(int64); ok && x >= 0 {
		return uint64(x)
	}
	if u, ok := protocol.Uint(v); ok {
		return u
	}
	u, _ := strconv.ParseUint(s(v), 10, 64)
	return u
}
func fail(s string) error { return errors.New(s) }
func clone(v any) any {
	switch x := v.(type) {
	case M:
		o := M{}
		for k, y := range x {
			o[k] = clone(y)
		}
		return o
	case []any:
		o := make([]any, len(x))
		for i, y := range x {
			o[i] = clone(y)
		}
		return o
	case []byte:
		return append([]byte{}, x...)
	}
	return v
}
func mapClone(v M) M              { return m(clone(v)) }
func number(u uint64) json.Number { return json.Number(strconv.FormatUint(u, 10)) }
func enc(x []byte) string         { return hex.EncodeToString(x) }
func hash(entry []byte, prev string) string {
	p, e := hex.DecodeString(prev)
	if e != nil {
		return ""
	}
	return enc(wire.CryptoDigest("seallink-journal/1", append(p, entry...)))
}
func dict(o M, key string) M {
	v := m(o[key])
	if v == nil {
		v = M{}
		o[key] = v
	}
	return v
}

type witness struct {
	mu                     sync.Mutex
	id, head               string
	pos, token, generation uint64
	readable               bool
}
type Journal struct {
	mu                sync.Mutex
	root              string
	cfg, state        M
	w                 *witness
	token, generation uint64
}

func base(root, id string, cfg M) (*Journal, error) {
	raw, e := hex.DecodeString(id)
	if e != nil || len(raw) != 32 || strings.ToLower(id) != id {
		return nil, fail("JOURNAL_LOST")
	}
	head := enc(wire.CryptoDigest("seallink-journal/1", raw))
	w := &witness{id: id, head: head, token: 1, readable: true}
	state := M{"journal_id": id, "commitment": head, "pos": number(0), "entries": []any{}, "store_readable": true}
	j := &Journal{root: root, cfg: mapClone(cfg), state: state, w: w, token: 1}
	return j, nil
}

// Open consumes a vector fixture or local snapshot and checks its registered witness.
func Open(root string, state, cfg M) (*Journal, error) {
	j, e := base(root, s(state["journal_id"]), cfg)
	if e != nil {
		return nil, e
	}
	for _, k := range []string{"network", "genesis"} {
		if state[k] != nil && cfg["pinned_"+k] != nil && state[k] != cfg["pinned_"+k] {
			return nil, fail("CHAIN_MISMATCH")
		}
	}
	if state["entries"] != nil {
		return Replay(root, state, cfg)
	}
	for k, v := range state {
		if k != "initial_entries" && k != "entries" {
			j.state[k] = clone(v)
		}
	}
	if v := state["witness_journal_id"]; v != nil {
		j.w.id = s(v)
	}
	if v := state["witness_pos"]; v != nil {
		j.w.pos = n(v)
	}
	if v := state["witness_commitment"]; v != nil {
		j.w.head = s(v)
	}
	j.w.readable = state["witness_readable"] != false
	if v := state["write_token"]; v != nil {
		j.token = n(v)
		j.w.token = j.token
	}
	if v := state["active_write_token"]; v != nil {
		j.w.token = n(v)
	}
	if state["write_token_active"] == false {
		j.w.token = j.token + 1
	}
	if e = j.Continuity(); e != nil {
		return nil, e
	}
	for _, x := range a(state["initial_entries"]) {
		o := m(x)
		if e = j.Append(s(o["kind"]), m(o["body"])); e != nil {
			return nil, e
		}
	}
	return j, nil
}
func (j *Journal) continuity() error {
	st, w := j.state, j.w
	if !w.readable || st["store_readable"] == false || st["local_readable"] == false || s(st["journal_id"]) != w.id {
		return fail("JOURNAL_LOST")
	}
	if j.token != w.token {
		return fail("JOURNAL_FENCED")
	}
	pos := n(st["pos"])
	if pos == w.pos && s(st["commitment"]) == w.head {
		return nil
	}
	if pos == w.pos+1 {
		entries := a(st["entries"])
		if len(entries) > 0 {
			last := m(entries[len(entries)-1])
			if s(last["prev_commitment"]) == w.head && n(last["pos"]) == pos {
				b, e := wire.Canonical(last)
				if e == nil && hash(b, w.head) == s(st["commitment"]) {
					w.pos = pos
					w.head = s(st["commitment"])
					return nil
				}
			}
		}
	}
	return fail("JOURNAL_LOST")
}
func (j *Journal) Continuity() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.w.mu.Lock()
	defer j.w.mu.Unlock()
	return j.continuity()
}

// Replica has its own local copy but shares the same external witness register.
func (j *Journal) Replica() *Journal {
	j.mu.Lock()
	defer j.mu.Unlock()
	return &Journal{root: j.root, cfg: mapClone(j.cfg), state: mapClone(j.state), w: j.w, token: j.token, generation: j.generation}
}
func (j *Journal) Fence() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.w.mu.Lock()
	defer j.w.mu.Unlock()
	j.w.token++
	j.token = j.w.token
}
func (j *Journal) Snapshot() M {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.w.mu.Lock()
	defer j.w.mu.Unlock()
	o := mapClone(j.state)
	o["witness_pos"] = number(j.w.pos)
	o["witness_commitment"] = j.w.head
	o["witness_journal_id"] = j.w.id
	o["write_token_active"] = j.w.token == j.token
	o["write_token"] = number(j.token)
	return o
}
func (j *Journal) Append(kind string, body M) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.w.mu.Lock()
	defer j.w.mu.Unlock()
	return j.appendLocked(kind, body)
}
func (j *Journal) appendLocked(kind string, body M) error {
	if j.w.readable && j.state["store_readable"] != false && j.w.id == j.state["journal_id"] && j.w.generation != j.generation {
		return fail("JOURNAL_FENCED")
	}

	if e := j.continuity(); e != nil {
		return e
	}
	st := j.state
	pos := n(st["pos"]) + 1
	prev := s(st["commitment"])
	en := M{"type": "seallink-journal-entry/1", "journal_id": st["journal_id"], "pos": number(pos), "prev_commitment": prev, "kind": kind, "body": mapClone(body)}
	next, e := j.apply(st, en)
	if e != nil {
		return e
	}
	// Local append precedes witness advance. The register lock excludes concurrent token/head changes.
	j.state = next
	j.w.pos = pos
	j.w.head = s(next["commitment"])
	j.w.generation++
	j.generation = j.w.generation
	return nil
}
func (j *Journal) apply(st, en M) (M, error) {
	if en["journal_id"] != st["journal_id"] || n(en["pos"]) != n(st["pos"])+1 || en["prev_commitment"] != st["commitment"] {
		return nil, fail("JOURNAL_LOST")
	}
	b, e := wire.Canonical(en)
	if e != nil {
		return nil, e
	}
	if e = wire.Verify(j.root, b, j.cfg); e != nil {
		return nil, e
	}
	next := mapClone(st)
	if e = j.fold(next, s(en["kind"]), m(en["body"])); e != nil {
		return nil, e
	}
	next["commitment"] = hash(b, s(st["commitment"]))
	next["pos"] = en["pos"]
	next["entries"] = append(a(next["entries"]), clone(en))
	return next, nil
}
func (j *Journal) StoreReceipt(en M) (string, error) {
	b, e := wire.Canonical(en)
	if e != nil {
		return "", e
	}
	if m(en["payload"])["type"] != "seallink-receipt/1" {
		return "", fail("WIRE_TYPE")
	}
	if e = wire.Verify(j.root, b, j.cfg); e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	ca := enc(h[:])
	j.mu.Lock()
	defer j.mu.Unlock()
	dict(j.state, "receipt_store")[ca] = clone(en)
	return ca, nil
}
func Replay(root string, input, cfg M) (*Journal, error) {
	j, e := base(root, s(input["journal_id"]), cfg)
	if e != nil {
		return nil, e
	}
	if input["witness_readable"] == false || input["store_readable"] == false || input["witness_journal_id"] != nil && input["witness_journal_id"] != input["journal_id"] {
		return nil, fail("JOURNAL_LOST")
	}
	required := input["require_witness"] != false
	if required && (input["witness_pos"] == nil || input["witness_commitment"] == nil) {
		return nil, fail("JOURNAL_LOST")
	}
	if input["write_token_active"] == false {
		return nil, fail("JOURNAL_FENCED")
	}
	if store := m(input["receipt_store"]); store != nil {
		j.state["receipt_store"] = clone(store)
	}
	for _, x := range a(input["entries"]) {
		j.state, e = j.apply(j.state, m(x))
		if e != nil {
			return nil, fail("JOURNAL_LOST")
		}
	}
	if required && (n(j.state["pos"]) != n(input["witness_pos"]) || j.state["commitment"] != input["witness_commitment"]) {
		return nil, fail("JOURNAL_LOST")
	}
	j.w.pos = n(j.state["pos"])
	j.w.head = s(j.state["commitment"])
	if token := n(input["write_token"]); token > 0 {
		j.token = token
		j.w.token = token
	}
	return j, nil
}
func closureKey(o M) string {
	kind := s(o["subject_kind"])
	end := func(v any) string { p := m(v); return fmt.Sprintf("%s:%d", s(p["txid"]), n(p["vout"])) }
	switch kind {
	case "grant":
		return s(o["subject_id"])
	case "contract", "credential", "origin":
		return kind + ":" + s(o["subject_id"])
	case "seal":
		return kind + ":" + end(o["outpoint"])
	case "row":
		return fmt.Sprintf("%s:%d", s(o["grant_id"]), n(o["ordinal"]))
	case "log":
		return "log:" + s(o["log_id"]) + ":" + s(o["role"])
	case "guardian_slot":
		return fmt.Sprintf("%s:%s:%d:%s", kind, s(o["origin_id"]), n(o["slot"]), end(o["outpoint"]))
	case "role":
		return strings.Join([]string{kind, s(o["name"]), end(o["registration"]), s(o["role"]), s(o["policy_sha256"])}, ":")
	}
	return ""
}
func qtuple(q M) [4]string {
	return [4]string{s(q["quota_kind"]), s(q["resource"]), s(q["unit"]), s(q["window"])}
}
func qscope(q M, session string) string {
	switch q["account"] {
	case "session":
		return "session:" + session
	case "row":
		return fmt.Sprintf("row:%s:%d", s(q["grant_id"]), n(q["row_ordinal"]))
	default:
		return "own:" + s(q["grant_id"])
	}
}
func adjust(st, q M, session string, amount uint64, debit bool, at uint64) error {
	scope := qscope(q, session)
	parts := qtuple(q)
	key := strings.Join(parts[:], "|")
	bucket := s(q["bucket_id"])
	rows := a(st["quotas_used"])
	var row M
	for _, r := range rows {
		o := m(r)
		if o["scope"] == scope && o["quota_key"] == key && o["bucket_id"] == bucket {
			row = o
			break
		}
	}
	if row == nil {
		row = M{"scope": scope, "quota_key": key, "bucket_id": bucket}
		st["quotas_used"] = append(rows, row)
	}
	used := n(row["used"])
	if debit {
		newValue, c := bits.Add64(used, amount, 0)
		if c != 0 {
			return fail("QUOTA_EXCEEDED")
		}
		row["used"] = number(newValue)
	} else {
		if used < amount {
			return fail("WIRE_MEMBER")
		}
		row["used"] = number(used - amount)
	}
	if strings.HasPrefix(parts[3], "seconds:") {
		w := dict(st, "quota_watermarks")
		if at > n(w[key]) {
			w[key] = number(at)
		}
	}
	return nil
}
func receiptObject(v any) M {
	if o := m(v); o != nil {
		return o
	}
	if str := s(v); str != "" {
		b, e := hex.DecodeString(str)
		if e != nil {
			b = []byte(str)
		}
		o, _ := wire.Parse(b)
		return o
	}
	return nil
}
func (j *Journal) fold(st M, kind string, body M) error {
	inv := s(body["invocation_id"])
	switch kind {
	case "closure":
		key := closureKey(m(body["subject"]))
		if m(body["subject"])["subject_kind"] == "role" {
			key += ":" + s(body["cause"])
		}
		c := dict(st, "closures")
		c[key] = clone(body)
	case "nonce":
		dict(st, "nonces")[s(body["nonce"])] = clone(body)
		if body["scope"] == "auth" {
			if issued := m(dict(st, "auth_nonces")[s(body["nonce"])]); issued != nil {
				issued["used"] = true
			}
		}
	case "reservation":
		reservations := dict(st, "reservations")
		if reservations[inv] != nil {
			return fail("INVOKE_REPLAY")
		}
		nonces := dict(st, "nonces")
		if old := m(nonces[s(body["nonce"])]); old != nil && old["invocation_id"] != inv {
			return fail("INVOKE_REPLAY")
		}
		nonces[s(body["nonce"])] = M{"invocation_id": inv, "expires_at": body["expires_at"]}
		for _, r := range a(body["reservations"]) {
			q := m(r)
			if e := adjust(st, q, "", n(q["amount"]), true, n(body["recorded_at"])); e != nil {
				return e
			}
		}
		reservations[inv] = clone(body)
	case "settlement":
		for _, r := range a(body["settlements"]) {
			if body["outcome"] == "uncertain" && n(m(r)["released"]) != 0 {
				return fail("WIRE_MEMBER")
			}
		}
		res := m(dict(st, "reservations")[inv])
		if res == nil {
			return fail("INVOKE_REPLAY")
		}
		if res["grant_id"] != body["grant_id"] {
			return fail("WIRE_MEMBER")
		}
		ca := s(body["receipt_sha256"])
		en := receiptObject(dict(st, "receipt_store")[ca])
		if en == nil {
			return fail("INVOKE_REPLAY")
		}
		rb, e := wire.Canonical(en)
		if e != nil {
			return e
		}
		h := sha256.Sum256(rb)
		if enc(h[:]) != ca || wire.Verify(j.root, rb, j.cfg) != nil {
			return fail("INVOKE_REPLAY")
		}
		p := m(en["payload"])
		if p["type"] != "seallink-receipt/1" || p["invocation_id"] != inv || p["grant_id"] != body["grant_id"] || p["outcome"] != body["outcome"] || n(p["recorded_at"]) != n(body["recorded_at"]) {
			return fail("WIRE_MEMBER")
		}
		if old := m(dict(st, "receipts")[inv]); old != nil && m(old["payload"])["outcome"] != "uncertain" {
			return fail("INVOKE_REPLAY")
		}
		settled, receiptLines, reserved := a(body["settlements"]), a(p["settlements"]), a(res["reservations"])
		if len(settled) != len(receiptLines) || len(settled) != len(reserved) {
			return fail("WIRE_MEMBER")
		}
		type lineKey struct {
			account, kind, res, unit, win string
			ordinal                       uint64
		}
		key := func(q M, kind string) lineKey {
			return lineKey{s(q["account"]), s(q[kind]), s(q["resource"]), s(q["unit"]), s(q["window"]), n(q["row_ordinal"])}
		}
		table := map[lineKey]M{}
		for _, r := range reserved {
			q := m(r)
			k := key(q, "quota_kind")
			if table[k] != nil {
				return fail("WIRE_MEMBER")
			}
			table[k] = q
		}
		for idx, r := range settled {
			q := m(r)
			rr := m(receiptLines[idx])
			k := key(q, "quota_kind")
			rs := table[k]
			if rs == nil || key(rr, "kind") != k || q["grant_id"] != rs["grant_id"] || q["bucket_id"] != rs["bucket_id"] || q["settled"] != rr["settled"] || q["released"] != rr["released"] || rr["reserved"] != rs["amount"] {
				return fail("WIRE_MEMBER")
			}
			delete(table, k)
			if n(q["settled"]) > n(rs["amount"]) {
				return fail("QUOTA_EXCEEDED")
			}
			sum, c := bits.Add64(n(q["settled"]), n(q["released"]), 0)
			if c != 0 || sum != n(rs["amount"]) {
				return fail("WIRE_MEMBER")
			}
			if e := adjust(st, q, "", n(q["released"]), false, n(body["recorded_at"])); e != nil {
				return e
			}
		}
		dict(st, "receipts")[inv] = clone(en)
		if body["single_use_consumed"] == true {
			if res["use_txid"] != body["use_txid"] || body["closes_grant_id"] != body["grant_id"] {
				return fail("WIRE_MEMBER")
			}
			dict(st, "single_use_consumed")[s(body["closes_grant_id"])] = body["use_txid"]
			dict(st, "closures")[s(body["closes_grant_id"])] = M{"cause": "SINGLE_USE_CONSUMED", "spend_txid": body["use_txid"]}
		}
	case "manifest-head":
		heads := a(st["manifest_heads"])
		reg := m(body["registration"])
		rk := fmt.Sprintf("%s:%d", s(reg["txid"]), n(reg["vout"]))
		row := mapClone(body)
		row["reg_key"] = rk
		row["sha256"] = body["manifest_sha256"]
		found := false
		for i, r := range heads {
			if q := m(r); q["name"] == row["name"] && q["reg_key"] == rk {
				heads[i] = row
				found = true
			}
		}
		if !found {
			heads = append(heads, row)
		}
		st["manifest_heads"] = heads
	case "log-head":
		dict(st, "log_heads")[s(body["log_id"])] = clone(body)
	case "session-state":
		if nonce := s(body["nonce"]); nonce != "" {
			dict(st, "nonces")[nonce] = M{"scope": "session-open", "session_id": body["session_id"], "expires_at": body["expires_at"]}
		}
		sessions := dict(st, "sessions")
		id := s(body["session_id"])
		row := m(sessions[id])
		if row == nil {
			row = M{}
		}
		for k, v := range body {
			row[k] = clone(v)
		}
		row["closed"] = body["op"] == "close"
		row["exp"] = body["expires_at"]
		sessions[id] = row
	case "session-use":
		for _, r := range a(body["debits"]) {
			q := m(r)
			if e := adjust(st, q, s(body["session_id"]), n(q["amount"]), true, n(body["recorded_at"])); e != nil {
				return e
			}
		}
	case "migration-applied":
		st["migrations_applied"] = append(a(st["migrations_applied"]), body["migration_id"])
	case "recovery":
		st["fenced_at"] = body["fenced_at"]
	case "boundary":
		if fenced := n(st["fenced_at"]); fenced > 0 && n(body["header_time"]) <= fenced+7200 {
			return fail("JOURNAL_LOST")
		}
		st["boundary"] = clone(body)
	}
	return nil
}
func (j *Journal) Restart() (*Journal, error) { return Replay(j.root, j.Snapshot(), j.cfg) }

// EquivalentState compares the derived indexes as well as the byte commitment after replay.
func EquivalentState(a, b M) bool {
	for _, key := range []string{"commitment", "pos", "quotas_used", "quota_watermarks", "receipts", "closures", "nonces", "reservations", "sessions", "migrations_applied", "manifest_heads", "log_heads", "single_use_consumed"} {
		if !reflect.DeepEqual(a[key], b[key]) {
			return false
		}
	}
	return true
}

// Balance is intended for postcondition assertions that refer to RUNNERS §4.6 account tuples.
func (j *Journal) Balance(scope, qkey, bucket string) uint64 {
	var out uint64
	for _, r := range a(j.Snapshot()["quotas_used"]) {
		q := m(r)
		if q["scope"] == scope && q["quota_key"] == qkey && q["bucket_id"] == bucket {
			out = n(q["used"])
		}
	}
	return out
}

// RecordClosure persists a new fact or a strictly stronger cutoff/retirement watermark.
func (j *Journal) RecordClosure(body M) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.w.mu.Lock()
	defer j.w.mu.Unlock()
	st := j.state
	if e := j.continuity(); e != nil {
		return e
	}
	subj := m(body["subject"])
	key := closureKey(subj)
	if subj["subject_kind"] == "role" {
		key += ":" + s(body["cause"])
	}
	prior := m(m(st["closures"])[key])
	if prior != nil {
		old := m(prior["subject"])
		switch body["cause"] {
		case "CRED_ISSUER_CLOSED":
			if n(subj["cutoff_height"]) >= n(old["cutoff_height"]) {
				return nil
			}
		case "NAME_ROLE_CHANGED":
			if n(subj["retired_before_height"]) <= n(old["retired_before_height"]) {
				return nil
			}
		default:
			return nil
		}
	}
	return j.appendLocked("closure", body)
}
