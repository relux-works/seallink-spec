package seallink

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"regexp"

	"strconv"
	"strings"
	"sync"
)

// ChainScope identifies one ledger history. Both fields are persisted at creation.
type ChainScope struct {
	Network string `json:"network"`
	Genesis string `json:"genesis"`
}

var journalNetwork = regexp.MustCompile("^(main|regtest|[a-z][a-z0-9-]{1,31}:[a-z0-9][a-z0-9._-]{0,31})$")

func journalDigest(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	return b, err == nil && len(b) == 32 && s == strings.ToLower(s)
}
func (s ChainScope) valid() bool {
	_, ok := journalDigest(s.Genesis)
	return ok && journalNetwork.MatchString(s.Network)
}

func journalStep(prev, entry []byte) string {
	return hex.EncodeToString(taggedBytes("seallink-journal-step/1", prev, entry))
}

type JournalCoordinate struct {
	JournalID  string
	Scope      ChainScope
	Pos        int64
	Commitment string
	Token      int64
}

// CASWitness models a witness outside the journal's backup domain. RestoreJournal
// requires the caller to supply it independently from the local snapshot.
type JournalWitness interface {
	Read() JournalCoordinate
	Advance(from JournalCoordinate, commitment string) string
}

type CASWitness struct {
	mu   sync.Mutex
	head JournalCoordinate
}

func (w *CASWitness) Read() JournalCoordinate { w.mu.Lock(); defer w.mu.Unlock(); return w.head }
func (w *CASWitness) Fence()                  { w.mu.Lock(); defer w.mu.Unlock(); w.head.Token++ }
func (w *CASWitness) Advance(from JournalCoordinate, commitment string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.head.JournalID != from.JournalID || w.head.Scope != from.Scope {
		return "JOURNAL_LOST"
	}
	if w.head.Token != from.Token || w.head.Pos != from.Pos {
		return "JOURNAL_FENCED"
	}
	if w.head.Commitment != from.Commitment {
		return "JOURNAL_LOST"
	}
	w.head.Pos++
	w.head.Commitment = commitment
	return ""
}

type QuotaKey struct{ Kind, Resource, Unit, Window string }
type QuotaAccount struct {
	SessionID        string
	Account, GrantID string
	RowOrdinal       int64
	Key              QuotaKey
}
type BalanceKey struct {
	Account QuotaAccount
	Bucket  string
}
type manifestKey struct {
	Name, Txid string
	Vout       int64
}

type FencedJournal struct {
	statementMu    sync.Mutex
	statementHeads map[statementLocation]statementWatermark
	mu             sync.Mutex
	head           JournalCoordinate
	seededIndexes  bool
	entries        []json.RawMessage
	witness        JournalWitness
	persist        func([]byte) error
	fault          string
	lastFence      int64
	fencedAt       *int64
	cutoffHeight   int64
	cutoffTime     int64
	burned         map[string]bool
	quotas         map[BalanceKey]uint64
	watermarks     map[QuotaKey]int64
	closures       map[string]M
	manifests      map[manifestKey]M
	logHeads       map[string]M
	logIndex       logLineageIndex
	reservations   map[string]M
	outcomes       map[string]string
	receipts       map[string]M
	receiptStore   M
	singleUses     map[string]string
	nonces         map[[2]string]M
	sessions       map[string]M
	migrations     map[string]M
	enabledModules []string
	recoveryToken  int64
	haltCounts     map[haltAccount]uint64
}

func NewFencedJournal(id string, scope ChainScope, modules ...string) (*FencedJournal, string) {
	_, ok := journalDigest(id)
	if !ok || !scope.valid() {
		return nil, "JOURNAL_LOST"
	}
	scopeBytes, err := Canonical(M{"genesis": scope.Genesis, "network": scope.Network, "journal_id": id})
	if err != nil {
		return nil, "JOURNAL_LOST"
	}
	initial := hex.EncodeToString(taggedBytes("seallink-journal-init/1", scopeBytes))
	h := JournalCoordinate{id, scope, 0, initial, 1}
	j := &FencedJournal{head: h, enabledModules: modules, haltCounts: map[haltAccount]uint64{}, burned: map[string]bool{}, witness: &CASWitness{head: h}, quotas: map[BalanceKey]uint64{},
		watermarks: map[QuotaKey]int64{}, closures: map[string]M{}, manifests: map[manifestKey]M{}, logHeads: map[string]M{}, reservations: map[string]M{}, outcomes: map[string]string{}, receipts: map[string]M{}, receiptStore: M{}, singleUses: map[string]string{}, nonces: map[[2]string]M{}, sessions: map[string]M{}, migrations: map[string]M{}}
	return j, ""
}

func (j *FencedJournal) Check(scope ChainScope) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.checkLocked(scope, nil)
}

func (j *FencedJournal) checkLocked(scope ChainScope, boundary M) string {
	if !j.head.Scope.valid() {
		return "JOURNAL_LOST"
	}
	if j.head.Scope != scope {
		return "CHAIN_MISMATCH"
	}
	if j.witness == nil {
		return "JOURNAL_LOST"
	}
	w := j.witness.Read()
	if _, valid := journalDigest(w.Commitment); !valid || w.Pos < 0 || w.Token <= 0 || w.Scope != scope || w.JournalID != j.head.JournalID {
		return "JOURNAL_LOST"
	}
	if j.fault != "" {
		return j.fault
	}
	if w.Token != j.head.Token {
		return "JOURNAL_FENCED"
	}
	// Finish the locally staged entry before enforcing its recovery wait.
	if j.head.Pos == w.Pos+1 && int64(len(j.entries)) == j.head.Pos {
		last := journalDecode(j.entries[len(j.entries)-1])
		prev, valid := journalDigest(w.Commitment)
		if valid && last["journal_id"] == j.head.JournalID && Int(last["pos"]) == j.head.Pos && Str(last["prev_commitment"]) == w.Commitment && journalStep(prev, j.entries[len(j.entries)-1]) == j.head.Commitment {
			if c := j.witness.Advance(w, j.head.Commitment); c != "" {
				return c
			}
			w = j.witness.Read()
		}
	}
	if j.fencedAt != nil && boundary == nil {
		return "JOURNAL_FENCED"
	}
	if w.Pos > j.head.Pos {
		return "JOURNAL_FENCED"
	}
	if w == j.head {
		return ""
	}
	return "JOURNAL_LOST"
}

func journalDecode(raw []byte) M {
	var m M
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&m) != nil {
		return nil
	}
	return m
}
func journalClone(m M) M {
	if m == nil {
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	return journalDecode(b)
}

func (j *FencedJournal) Append(scope ChainScope, kind string, body M, root string, chain ...M) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.appendLocked(scope, kind, body, root, chain...)
}
func (j *FencedJournal) appendLocked(scope ChainScope, kind string, body M, root string, chain ...M) string {
	var boundary M
	if kind == "boundary" || kind == "recovery" {
		boundary = body
	}
	if code := j.checkLocked(scope, boundary); code != "" {
		return code
	}
	e := M{"type": "seallink-journal-entry/1", "journal_id": j.head.JournalID, "pos": json.Number(strconv.FormatInt(j.head.Pos+1, 10)), "prev_commitment": j.head.Commitment, "kind": kind, "body": body}
	b, err := Canonical(e)
	if err != nil {
		return "WIRE_MEMBER"
	}
	return j.applyEntry(b, root, true, false, chain...)
}

// applyEntry checks the entire wire record and computes the index change before
// advancing either journal. Indexes are private until the CAS succeeds.
func (j *FencedJournal) applyEntry(b []byte, root string, advance, rebuilding bool, chain ...M) string {
	if len(b) > 65536 {
		return "WIRE_SIZE"
	}
	if code := ValidateWire(root, b, "seallink-journal-entry/1", j.enabledModules); code != "" {
		return code
	}
	e := journalDecode(b)
	if Str(e["journal_id"]) != j.head.JournalID || Str(e["prev_commitment"]) != j.head.Commitment || Int(e["pos"]) != j.head.Pos+1 {
		return "JOURNAL_LOST"
	}
	apply, code := j.plan(Str(e["kind"]), Obj(e["body"]), rebuilding)
	if code != "" {
		return code
	}
	if !rebuilding {
		if c := j.recoveryProof(Str(e["kind"]), Obj(e["body"]), chain...); c != "" {
			return c
		}
	}
	from := j.head
	prev, _ := journalDigest(from.Commitment)
	commitment := journalStep(prev, b)
	entries := append(j.entries, bytes.Clone(b))
	if advance {
		if code := j.persistEntriesLocked(entries); code != "" {
			return code
		}
		if code = j.witness.Advance(from, commitment); code != "" {
			// The external CAS rejected the staged record. Restore the
			// durable prefix. Live state was never advanced.
			if rollback := j.persistLocked(); rollback != "" {
				return rollback
			}
			j.fault = code
			return code
		}
	}
	j.head.Commitment = commitment
	j.head.Pos++
	j.entries = entries
	apply()
	return ""
}

func quotaBalanceKey(line M) BalanceKey {
	key := QuotaKey{Str(line["quota_kind"]), Str(line["resource"]), Str(line["unit"]), Str(line["window"])}
	return BalanceKey{QuotaAccount{"", Str(line["account"]), Str(line["grant_id"]), Int(line["row_ordinal"]), key}, Str(line["bucket_id"])}
}

func (j *FencedJournal) plan(kind string, body M, rebuilding bool) (func(), string) {
	id := Str(body["invocation_id"])
	if j.fencedAt != nil && kind != "boundary" && kind != "recovery" {
		return nil, "JOURNAL_FENCED"
	}

	switch kind {
	case "closure":
		key := journalClosureKey(Str(body["cause"]), Obj(body["subject"]))
		return func() { j.closures[key] = body; j.indexLogClosure(body) }, ""
	case "nonce":
		key := [2]string{Str(body["scope"]), Str(body["nonce"])}
		if existing := j.nonces[key]; existing != nil && (key[0] != "auth" || existing["used"] == true) {
			if key[0] == "auth" {
				return nil, "AUTH_CHALLENGE_INVALID"
			}
			return nil, "INVOKE_REPLAY"
		}
		record := journalClone(j.nonces[key])
		if record == nil {
			record = M{}
		}
		for field, value := range body {
			record[field] = value
		}
		record["used"] = true
		return func() { j.nonces[key] = record }, ""
	case "manifest-head":
		key := journalManifestKey(Str(body["name"]), Obj(body["registration"]))
		// Raw append and replay must enforce the same durable invariant
		// as the verified resolver, including across orphaned anchors.
		previous := Obj(j.manifests[key]["removed_sets"])
		current := Obj(body["removed_sets"])
		for kind, seq := range previous {
			n, ok := current[kind]
			if !ok || Int(n) < Int(seq) {
				return nil, "MANIFEST_ROLLBACK"
			}
		}
		for kind, v := range Obj(body["sets"]) {
			if mark, ok := current[kind]; ok && Int(Obj(v)["seq"]) <= Int(mark) {
				return nil, "MANIFEST_ROLLBACK"
			}
		}
		return func() { j.manifests[key] = body }, ""
	case "statement-head":
		return j.planStatementHead(body)
	case "log-head":
		if code := journalLogHeadCode(body); code != "" {
			return nil, code
		}
		return func() { id := Str(body["log_id"]); j.logHeads[id] = body; j.indexLogHead(id, body) }, ""
	case "migration-applied":
		if j.migrationConflicts(body) {
			return nil, badMigration
		}
		return func() { j.migrations[Str(body["migration_id"])] = body }, ""
	case "session-state":
		sid := Str(body["session_id"])
		index, prev := j.sessionEntry(sid)
		session := journalClone(prev)
		if session == nil {
			session = M{}
		}
		for k, v := range body {
			session[k] = v
		}
		key := [2]string{Str(body["grant_id"]), Str(body["nonce"])}
		if j.nonces[key] != nil {
			return nil, "INVOKE_REPLAY"
		}
		if body["op"] == "open" {
			if prev != nil || body["request_id"] != sid {
				return nil, "SESSION_INVALID"
			}
			digest := Str(body["token_sha256"])
			for _, record := range j.sessions {
				if record["token_sha256"] == digest || containsString(Arr(record["superseded_token_sha256s"]), digest) {
					return nil, "SESSION_INVALID"
				}
			}
		} else if prev == nil || prev["op"] == "close" || prev["closed"] == true || prev["grant_id"] != body["grant_id"] || prev["slot_binding"] != body["slot_binding"] {
			return nil, "SESSION_INVALID"
		} else if seal, ok := body["opener_auth_seal"]; ok && !sameDoc(seal, prev["opener_auth_seal"]) {
			return nil, "SESSION_INVALID"
		} else if digest, ok := body["token_sha256"]; ok && digest != prev["token_sha256"] {
			if body["op"] != "extend" {
				return nil, "SESSION_INVALID"
			}
			for _, rec := range j.sessions {
				if rec["token_sha256"] == digest || containsString(Arr(rec["superseded_token_sha256s"]), Str(digest)) {
					return nil, "SESSION_INVALID"
				}
			}
			old := Str(prev["token_sha256"])
			if old == "" && index != sid {
				old = index
			}
			if old != "" {
				session["superseded_token_sha256s"] = append(Arr(session["superseded_token_sha256s"]), old)
			}

		}
		return func() {
			if index != sid {
				delete(j.sessions, index)
			}
			j.sessions[sid] = session
			j.nonces[key] = M{"used": true, "request_id": body["request_id"], "session_id": sid}
		}, ""
	case "recovery":
		t := Int(body["fenced_at"])
		if t < j.lastFence || Int(body["new_write_token"]) <= Int(body["prev_write_token"]) || Int(body["new_write_token"]) <= j.recoveryToken {
			return nil, "WIRE_INTEGER"
		}
		return func() {
			j.recoveryToken = Int(body["new_write_token"])
			j.applyRecoveryBoundary(t, Int(body["boundary_height"]), Int(body["boundary_header_time"]))
			for id, res := range j.reservations {
				outcome := j.outcomes[id]
				if outcome != "" && outcome != "uncertain" {
					continue
				}
				j.burned[id] = true
				j.outcomes[id] = "uncertain"
				if res["single_use"] == true {
					j.singleUses[Str(res["grant_id"])] = Str(res["use_txid"])
				}
			}
		}, ""
	case "boundary":
		if j.fencedAt == nil {
			return nil, "JOURNAL_FENCED"
		}
		return func() { j.applyRecoveryBoundary(*j.fencedAt, Int(body["block_height"]), Int(body["header_time"])) }, ""

	case "reservation", "session-use", "settlement":
		return j.planQuota(kind, id, body, rebuilding)
	}
	return nil, "WIRE_MEMBER"
}

func (j *FencedJournal) planQuota(kind, id string, body M, rebuilding bool) (func(), string) {
	field := "reservations"
	amount := "amount"
	time := Int(body["recorded_at"])
	balances := map[BalanceKey]uint64{}
	clocks := map[QuotaKey]int64{}
	var receipt M
	if kind == "reservation" && body["single_use"] == true && j.pendingOtherSingleUse(Str(body["grant_id"]), id) {
		return nil, "INVOKE_REPLAY"
	}
	if kind == "reservation" && (j.reservations[id] != nil || j.nonces[[2]string{Str(body["grant_id"]), Str(body["nonce"])}] != nil) {
		return nil, "INVOKE_REPLAY"
	}
	if kind == "session-use" {
		field = "debits"
	}
	reserved := map[BalanceKey]uint64{}
	if kind == "settlement" {
		field = "settlements"
		amount = "released"
		res := j.reservations[id]
		if res == nil || j.burned[id] || (j.outcomes[id] != "" && j.outcomes[id] != "uncertain") {
			return nil, "INVOKE_REPLAY"
		}
		for _, v := range Arr(res["reservations"]) {
			line := Obj(v)
			val, err := strconv.ParseUint(Str(line["amount"]), 10, 64)
			if err != nil {
				return nil, "WIRE_MEMBER"
			}
			reserved[quotaBalanceKey(line)] = val
		}
		if Str(res["grant_id"]) != Str(body["grant_id"]) {
			return nil, "WIRE_MEMBER"
		}
		receipt = Obj(j.receiptStore[Str(body["receipt_sha256"])])
		raw, err := Canonical(receipt)
		hash := sha256.Sum256(raw)
		if receipt == nil || err != nil || hex.EncodeToString(hash[:]) != Str(body["receipt_sha256"]) {
			// The independently witnessed settlement still commits the balance and
			// terminal outcome. SPEC-06 §2.2(5) denies cached replay of this ID
			// when its receipt blob is unavailable; other requests remain independent.
			if !rebuilding {
				return nil, "INVOKE_REPLAY"
			}
			receipt = nil
		}
	}
	for _, v := range Arr(body[field]) {
		line := Obj(v)
		k := quotaBalanceKey(line)
		if _, suffix, found := strings.Cut(k.Bucket, ":"); found {
			num, err := strconv.ParseUint(suffix, 10, 53)
			if err != nil || strconv.FormatUint(num, 10) != suffix {
				return nil, "WIRE_MEMBER"
			}
		}
		if k.Account.Account == "session" {
			k.Account.SessionID = Str(body["session_id"])
		}
		if _, dup := balances[k]; dup {
			return nil, "WIRE_MEMBER"
		}
		n, err := strconv.ParseUint(Str(line[amount]), 10, 64)
		if err != nil {
			return nil, "WIRE_MEMBER"
		}
		old := j.quotas[k]
		if kind == "settlement" {
			r, ok := reserved[k]
			settled, err := strconv.ParseUint(Str(line["settled"]), 10, 64)
			if !ok || err != nil || n > r || settled != r-n || n > old {
				return nil, "WIRE_MEMBER"
			}
			delete(reserved, k)
			balances[k] = old - n
		} else {
			if n > math.MaxUint64-old {
				return nil, "QUOTA_EXCEEDED"
			}
			balances[k] = old + n
		}
		if strings.HasPrefix(k.Account.Key.Window, "seconds:") {
			if kind != "settlement" && time < j.watermarks[k.Account.Key] {
				return nil, "QUOTA_CLOCK_REGRESSION"
			}
			clocks[k.Account.Key] = max(time, j.watermarks[k.Account.Key])
		}
	}
	if len(reserved) != 0 {
		return nil, "WIRE_MEMBER"
	}
	return func() {
		if kind == "reservation" || kind == "session-use" {
			j.adjustHalts(body, field, true)
		} else if kind == "settlement" && body["outcome"] == "refused" {
			j.adjustHalts(j.reservations[id], "reservations", false)
		}
		for k, v := range balances {
			j.quotas[k] = v
		}
		for k, v := range clocks {
			j.watermarks[k] = v
		}
		if kind == "reservation" {
			j.reservations[id] = body
			j.nonces[[2]string{Str(body["grant_id"]), Str(body["nonce"])}] = body
		}
		if kind == "settlement" {
			if receipt != nil {
				j.receipts[id] = receipt
			} else {
				delete(j.receipts, id)
			}
			j.outcomes[id] = Str(body["outcome"])
			if body["single_use_consumed"] == true {
				j.singleUses[Str(body["closes_grant_id"])] = Str(body["use_txid"])
			}
		}
	}, ""
}

type journalSnapshot struct {
	Scope    ChainScope        `json:"chain_scope"`
	ID       string            `json:"journal_id"`
	Token    int64             `json:"write_token"`
	Entries  []json.RawMessage `json:"entries"`
	Receipts M                 `json:"receipt_store"`
}

func (j *FencedJournal) Snapshot() ([]byte, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.snapshotLocked()
}
func (j *FencedJournal) snapshotLocked() ([]byte, error) {
	return j.encodeSnapshot(j.entries)
}
func (j *FencedJournal) encodeSnapshot(entries []json.RawMessage) ([]byte, error) {
	if j.seededIndexes {
		return nil, errors.New("seed contains durable indexes without a reconstructible entry prefix")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(journalSnapshot{j.head.Scope, j.head.JournalID, j.head.Token, entries, j.receiptStore})
	return buf.Bytes(), err
}

func RestoreJournal(snapshot []byte, scope ChainScope, w JournalWitness, root string, modules ...string) (*FencedJournal, string) {
	var s journalSnapshot
	d := json.NewDecoder(bytes.NewReader(snapshot))
	d.UseNumber()
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || !s.Scope.valid() || w == nil {
		return nil, "JOURNAL_LOST"
	}
	if s.Scope != scope {
		return nil, "CHAIN_MISMATCH"
	}
	j, code := NewFencedJournal(s.ID, s.Scope, modules...)
	if code != "" {
		return nil, code
	}
	h := w.Read()
	if h.Scope != scope || h.JournalID != s.ID {
		return nil, "JOURNAL_LOST"
	}
	if s.Token != h.Token {
		return nil, "JOURNAL_FENCED"
	}
	j.witness = w
	j.head.Token = s.Token
	if s.Receipts != nil {
		j.receiptStore = s.Receipts
	}
	for _, b := range s.Entries {
		if code := j.applyEntry(b, root, false, true); code != "" {
			return nil, "JOURNAL_LOST"
		}
	}
	if code := j.Check(scope); code != "" {
		// An intact recovery journal must be openable so the operator can
		// append the qualifying boundary. All effect entrypoints still Check.
		if code != "JOURNAL_FENCED" || j.fencedAt == nil || j.Coordinate() != w.Read() {
			return nil, code
		}
	}
	return j, ""
}

func (j *FencedJournal) LogHead(id string) M {
	j.mu.Lock()
	defer j.mu.Unlock()
	return journalClone(j.logHeads[id])
}
func (j *FencedJournal) Coordinate() JournalCoordinate {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.head
}
func (j *FencedJournal) Balance(k BalanceKey) uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.quotas[k]
}

func (j *FencedJournal) Nonce(scope, nonce string) M {
	j.mu.Lock()
	defer j.mu.Unlock()
	return journalClone(j.nonces[[2]string{scope, nonce}])
}

// OpenDurableJournal restores a local store with an independently configured
// CAS service. An empty (nil) snapshot creates only at the matching genesis
// witness. Save must return success only after the replacement is durable.
func OpenDurableJournal(id string, scope ChainScope, snapshot []byte, witness JournalWitness, save func([]byte) error, root string, modules ...string) (*FencedJournal, string) {
	if witness == nil || save == nil || witness.Read().JournalID != id {
		return nil, "JOURNAL_LOST"
	}
	var j *FencedJournal
	var code string
	if snapshot == nil {
		j, code = NewFencedJournal(id, scope, modules...)
		if code != "" {
			return nil, code
		}
		if witness.Read() != j.head {
			return nil, "JOURNAL_LOST"
		}
		j.witness = witness
	} else {
		j, code = RestoreJournal(snapshot, scope, witness, root, modules...)
		if code != "" {
			return nil, code
		}
		if j.head.JournalID != id {
			return nil, "JOURNAL_LOST"
		}
	}
	j.persist = save
	if snapshot == nil {
		if code := j.persistLocked(); code != "" {
			return nil, code
		}
	}
	return j, ""
}
func (j *FencedJournal) persistLocked() string {
	return j.persistEntriesLocked(j.entries)
}
func (j *FencedJournal) persistEntriesLocked(entries []json.RawMessage) string {
	if j.persist == nil {
		return ""
	}
	b, e := j.encodeSnapshot(entries)
	if e != nil || j.persist(b) != nil {
		j.fault = "JOURNAL_LOST"
		return j.fault
	}
	return ""
}

// sessionEntry reads under j.mu. Runner seeds can index a session by the
// bearer token's digest, while journal records index it by session_id.
func (j *FencedJournal) sessionEntry(sid string) (string, M) {
	if sid == "" {
		return "", nil
	}
	if s := j.sessions[sid]; s != nil {
		return sid, s
	}
	for k, v := range j.sessions {
		if v["session_id"] == sid {
			return k, v
		}
	}
	return "", nil
}
func (j *FencedJournal) sessionUnchanged(sid string, expected M) bool {
	_, current := j.sessionEntry(sid)
	if expected == nil {
		return current == nil
	}
	if current == nil && expected["token_sha256"] != nil {
		current = j.sessions[Str(expected["token_sha256"])]
	}
	return current != nil && sameDoc(current, expected)
}

// AppendSessionState commits the exact session snapshot used for the
// authorization decision. A nil snapshot is a create-only operation.
func (j *FencedJournal) AppendSessionState(scope ChainScope, body, expectedSession M, root string, issuedAt ...int64) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if code := j.checkLocked(scope, nil); code != "" {
		return code
	}
	if len(issuedAt) > 0 && issuedAt[0] < j.cutoffTime {
		return "INVOKE_REPLAY"
	}
	if !j.sessionUnchanged(Str(body["session_id"]), expectedSession) {
		return "SESSION_INVALID"
	}
	return j.appendLocked(scope, "session-state", body, root)
}

func (j *FencedJournal) applyRecoveryBoundary(fencedAt, height, t int64) {
	j.lastFence = fencedAt
	j.cutoffHeight = max(j.cutoffHeight, height)
	j.cutoffTime = max(j.cutoffTime, t)
	j.fencedAt = nil
	if t <= fencedAt+7200 {
		j.fencedAt = &fencedAt
	}
}

func (j *FencedJournal) BeforeRecoveryTime(t int64) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return t < j.cutoffTime
}

func (j *FencedJournal) consumedBeforeRecovery(tx M) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.consumedBeforeRecoveryLocked(tx)
}

func (j *FencedJournal) consumedBeforeRecoveryLocked(tx M) bool {
	return tx["confirmed_height"] != nil && j.cutoffTime > 0 && Int(tx["confirmed_height"]) <= j.cutoffHeight
}

func (j *FencedJournal) migrationConflicts(body M) bool {
	if j.migrations[Str(body["migration_id"])] != nil {
		return true
	}
	for _, old := range j.migrations {
		if old["source_name"] == body["source_name"] && old["holder_name"] == body["holder_name"] && old["service_type"] == body["service_type"] && old["label"] == body["label"] && sameDoc(old["holder_registration"], body["holder_registration"]) && sameDoc(old["source_registration"], body["source_registration"]) && old["source_journal_pos"] != nil && Int(body["source_journal_pos"]) <= Int(old["source_journal_pos"]) {
			return true
		}
	}
	return false
}

// commandPreview snapshots the durable indexes and gives the transactional
// verifier a private witness. Appends remain isolated until authorization.
func (j *FencedJournal) commandPreview(scope ChainScope) (*FencedJournal, string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.commandPreviewLocked(scope)
}

func (j *FencedJournal) commandPreviewLocked(scope ChainScope) (*FencedJournal, string) {
	if c := j.checkLocked(scope, nil); c != "" {
		return nil, c
	}
	f, c := NewFencedJournal(j.head.JournalID, scope, j.enabledModules...)
	if c != "" {
		return nil, c
	}
	f.head = j.head
	f.witness = &CASWitness{head: j.head}
	f.cutoffTime, f.cutoffHeight = j.cutoffTime, j.cutoffHeight
	f.statementHeads = maps.Clone(j.statementHeads)
	f.haltCounts = maps.Clone(j.haltCounts)
	f.quotas = maps.Clone(j.quotas)
	f.watermarks = maps.Clone(j.watermarks)
	f.reservations = maps.Clone(j.reservations)
	f.outcomes = maps.Clone(j.outcomes)
	f.receipts = maps.Clone(j.receipts)
	f.receiptStore = maps.Clone(j.receiptStore)
	f.singleUses = maps.Clone(j.singleUses)
	f.burned = maps.Clone(j.burned)
	f.sessions = maps.Clone(j.sessions)
	f.migrations = maps.Clone(j.migrations)
	for id, head := range j.logHeads {
		f.logHeads[id] = head
		f.indexLogHead(id, head)
	}

	for k, v := range j.manifests {
		f.manifests[k] = journalClone(v)
	}
	for k, v := range j.closures {
		f.closures[k] = journalClone(v)
		f.indexLogClosure(f.closures[k])
	}
	for k, v := range j.nonces {
		f.nonces[k] = journalClone(v)
	}
	return f, ""
}
