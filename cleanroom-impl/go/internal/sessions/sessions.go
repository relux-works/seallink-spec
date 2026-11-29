// Package sessions implements the optional Bearer Sessions module (SPEC-06 §5, SL-GRNT-013):
// signed `seallink-session-open/1` lifecycle (open / extend / close) and per-use unsigned
// bearer-token verification with durable atomic `session-use` debits.
package sessions

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/constraints"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/registry"
)

// Module is the CONFORMANCE.md §1.1 module tag.
const Module = "bearer-sessions"

// MaxSessionSeconds is the SPEC-06 §5 lifetime ceiling (`exp <= now + 3600`).
const MaxSessionSeconds = 3600

var tokenRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TokenOK reports the strict 64-lowercase-hex bearer token format.
func TokenOK(t string) bool { return tokenRe.MatchString(t) }

// TokenHash returns hex(SHA256(UTF8(token))).
func TokenHash(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func num(i int64) json.Number { return json.Number(strconv.FormatInt(i, 10)) }

func pnum(m map[string]any, k string) int64 { i, _ := chain.I(m, k); return i }

func enabled(req *exec.Request) bool { return req != nil && req.O.Modules[Module] }

// actionReg returns the registry entry for action (or the executor_cfg.action_profiles
// local extension entry, SPEC-06 §4 Step 11b).
func actionReg(cfg map[string]any, action string) map[string]any {
	if r, ok := registry.Get().Actions[action]; ok {
		return r
	}
	return chain.Mp(chain.Mp(cfg, "action_profiles"), action)
}

func riskClass(reg map[string]any) int {
	if n, ok := chain.I(reg, "risk_class"); ok && n > 0 {
		return int(n)
	}
	return 1
}

// ---- persisted session table ----

// Session is the reconstructed state of one bearer session.
type Session struct {
	ID        string
	GrantID   string
	Slot      string
	TokenHash string
	Exp       int64
	Closed    bool
	Quotas    []any
	ProofPath []any
	RRH       int64
	HasRRH    bool
}

func (s *Session) apply(op string, b map[string]any) {
	if g := chain.S(b, "grant_id"); g != "" {
		s.GrantID = g
	}
	if sl := chain.S(b, "slot_binding"); sl != "" {
		s.Slot = sl
	}
	if th := chain.S(b, "token_sha256"); th != "" {
		s.TokenHash = th
	}
	if e, ok := chain.I(b, "expires_at"); ok {
		s.Exp = e
	} else if e, ok := chain.I(b, "exp"); ok {
		s.Exp = e
	}
	if q, ok := b["quotas"].([]any); ok {
		s.Quotas = q
	}
	if pp, ok := b["proof_path"].([]any); ok && len(pp) > 0 {
		s.ProofPath = pp
	}
	if h, ok := chain.I(b, "root_recent_height"); ok {
		s.RRH, s.HasRRH = h, true
	}
	switch op {
	case "close":
		s.Closed = true
	case "open", "extend":
		s.Closed = false
	}
	if c, ok := chain.B(b, "closed"); ok && c {
		s.Closed = true
	}
	if chain.S(b, "state") == "closed" {
		s.Closed = true
	}
}

// Table is the session table reconstructed from the fenced journal.
type Table struct {
	ByID   map[string]*Session
	Order  []*Session
	Nonces map[string]bool
}

// Load reconstructs the session table: journal `session-state` entries (authoritative, in
// order) plus sessions preloaded into journal.Sessions (runner `journal.sessions` dict,
// keyed by token_sha256 or session_id).
func Load(j *journal.Journal) *Table {
	t := &Table{ByID: map[string]*Session{}, Nonces: map[string]bool{}}
	if j == nil {
		return t
	}
	get := func(id string) *Session {
		if s, ok := t.ByID[id]; ok {
			return s
		}
		s := &Session{ID: id}
		t.ByID[id] = s
		t.Order = append(t.Order, s)
		return s
	}
	for _, e := range j.Entries {
		if chain.S(e, "kind") != "session-state" {
			continue
		}
		b := chain.Mp(e, "body")
		sid := chain.S(b, "session_id")
		if sid == "" {
			continue
		}
		get(sid).apply(chain.S(b, "op"), b)
		if n := chain.S(b, "nonce"); n != "" {
			t.Nonces[n] = true
		}
	}
	for key, rec := range j.Sessions {
		if rec == nil {
			continue
		}
		if n := chain.S(rec, "nonce"); n != "" {
			t.Nonces[n] = true
		}
		sid := chain.S(rec, "session_id")
		if sid == "" {
			sid = key
		}
		if _, ok := t.ByID[sid]; ok {
			continue // already reconstructed from journal entries
		}
		s := get(sid)
		s.apply(chain.S(rec, "op"), rec)
		if s.TokenHash == "" && chain.S(rec, "op") == "" {
			s.TokenHash = key // runner dict: journal.sessions keyed by token_sha256
		}
	}
	return t
}

// ByToken finds the session whose token_sha256 equals SHA256(UTF8(token)) (constant-time
// comparison against every candidate).
func (t *Table) ByToken(token string) *Session {
	want := []byte(TokenHash(token))
	var found *Session
	for _, s := range t.Order {
		if len(s.TokenHash) == len(want) && subtle.ConstantTimeCompare([]byte(s.TokenHash), want) == 1 {
			found = s
		}
	}
	return found
}

// ---- quota accounting ----

func qkey(kind, resource, unit, window string) string {
	return kind + "|" + resource + "|" + unit + "|" + window
}

func quotaQK(q map[string]any) string {
	return qkey(chain.S(q, "kind"), chain.S(q, "resource"), chain.S(q, "unit"), chain.S(q, "window"))
}

func lineQK(l map[string]any) string {
	return qkey(chain.S(l, "quota_kind"), chain.S(l, "resource"), chain.S(l, "unit"), chain.S(l, "window"))
}

func u64(v any) *big.Int {
	n, ok := constraints.Uint64Str(v)
	if !ok {
		return nil
	}
	return n
}

func parseAmt(v any) int64 {
	s, _ := v.(string)
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// SessionUsed returns the session-account balance of (session_id, quota key, bucket):
// sum of `session` debit lines of the session's `session-use` entries plus any preloaded
// runner `quotas_used` balance for scope `session:<session_id>`.
func SessionUsed(j *journal.Journal, sid, qk, bucket string) int64 {
	if j == nil {
		return 0
	}
	var used int64
	if b, ok := j.Quotas["session:"+sid+"|"+qk+"|"+bucket]; ok {
		used += b.Used
	}
	for _, e := range j.Entries {
		if chain.S(e, "kind") != "session-use" {
			continue
		}
		b := chain.Mp(e, "body")
		if chain.S(b, "session_id") != sid {
			continue
		}
		for _, d := range chain.A(b, "debits") {
			dm, _ := d.(map[string]any)
			if chain.S(dm, "account") == "session" && lineQK(dm) == qk && chain.S(dm, "bucket_id") == bucket {
				used += parseAmt(dm["amount"])
			}
		}
	}
	return used
}

// AccountUsed returns the own/row balance of a debit line (reservations + settlements +
// session-use debits, as tracked by the fenced journal).
func AccountUsed(j *journal.Journal, line map[string]any) int64 {
	if j == nil {
		return 0
	}
	if b, ok := j.Quotas[journal.LineKey(line)]; ok {
		return b.Used
	}
	return 0
}

// Watermark returns the durable per-quota seconds-window clock watermark: max recorded_at
// over reservations (journal.QuotaWM) and `session-use` entries debiting qk.
func Watermark(j *journal.Journal, qk string) (int64, bool) {
	if j == nil {
		return 0, false
	}
	wm, ok := j.QuotaWM[qk]
	for _, e := range j.Entries {
		if chain.S(e, "kind") != "session-use" {
			continue
		}
		b := chain.Mp(e, "body")
		ra, has := chain.I(b, "recorded_at")
		if !has {
			continue
		}
		for _, d := range chain.A(b, "debits") {
			dm, _ := d.(map[string]any)
			if lineQK(dm) == qk {
				if !ok || ra > wm {
					wm, ok = ra, true
				}
				break
			}
		}
	}
	return wm, ok
}

// Balance implements runner check_balances lookups (scope|qkey|bucket_id) with session scopes
// resolved per session_id.
func Balance(j *journal.Journal, scope, qk, bucket string) int64 {
	if strings.HasPrefix(scope, "session:") {
		return SessionUsed(j, strings.TrimPrefix(scope, "session:"), qk, bucket)
	}
	if j == nil {
		return 0
	}
	if b, ok := j.Quotas[scope+"|"+qk+"|"+bucket]; ok {
		return b.Used
	}
	return 0
}

// bucketID derives the bucket of a quota window (registry/constraints.json quota_windows).
func bucketID(window string, anchorH, tip, now int64) string {
	switch {
	case strings.HasPrefix(window, "blocks:"):
		n, _ := strconv.ParseInt(strings.TrimPrefix(window, "blocks:"), 10, 64)
		if n <= 0 {
			return "term"
		}
		k := (tip - anchorH) / n
		if tip < anchorH {
			k = 0
		}
		return "blk:" + strconv.FormatInt(anchorH+k*n, 10)
	case strings.HasPrefix(window, "seconds:"):
		n, _ := strconv.ParseInt(strings.TrimPrefix(window, "seconds:"), 10, 64)
		if n <= 0 {
			return "term"
		}
		return "sec:" + strconv.FormatInt((now/n)*n, 10)
	}
	return "term"
}

// reserveAmount evaluates the registry/constraints.json reserve_formula of a quota kind.
func reserveAmount(kind, unit, action string, args map[string]any) (*big.Int, bool) {
	pick := func(keys ...string) (*big.Int, bool) {
		for _, k := range keys {
			if v, has := args[k]; has {
				n := u64(v)
				return n, n != nil
			}
		}
		return big.NewInt(1), true
	}
	must := func(k string) (*big.Int, bool) {
		n := u64(args[k])
		return n, n != nil
	}
	switch kind {
	case "seallink/count":
		if action == "agent/session" && unit == "starts" {
			if op := chain.S(args, "op"); op == "checkpoint" || op == "halt" {
				return big.NewInt(0), true
			}
		}
		return big.NewInt(1), true
	case "seallink/bytes":
		return pick("size_bytes", "max_output_bytes", "max_bytes")
	case "seallink/duration":
		return pick("max_duration_sec", "max_wall_sec")
	case "seallink/coins":
		return must("amount")
	case "seallink/cost":
		return must("max_cost")
	case "seallink/tokens":
		return must("max_tokens")
	}
	return nil, false
}

// ---- quota ceilings ----

// grantQuotas indexes the leaf grant's capability quotas by quota key.
func grantQuotas(leaf map[string]any) map[string][]*big.Int {
	out := map[string][]*big.Int{}
	for _, c := range chain.A(leaf, "capabilities") {
		cm, _ := c.(map[string]any)
		for _, q := range chain.A(cm, "quotas") {
			qm, _ := q.(map[string]any)
			out[quotaQK(qm)] = append(out[quotaQK(qm)], u64(qm["max"]))
		}
	}
	return out
}

// quotasBounded enforces `session.quotas[i].max <= backing grant matching quota.max`
// (a session quota must match at least one quota of the backing grant).
func quotasBounded(sq []any, leaf map[string]any) bool {
	gq := grantQuotas(leaf)
	for _, q := range sq {
		qm, _ := q.(map[string]any)
		m := u64(qm["max"])
		maxes, ok := gq[quotaQK(qm)]
		if !ok || m == nil {
			return false
		}
		for _, gm := range maxes {
			if gm == nil || m.Cmp(gm) > 0 {
				return false
			}
		}
	}
	return true
}

// nonWidening enforces that every current session quota is retained with max <= current.
func nonWidening(cur, next []any) bool {
	nm := map[string]*big.Int{}
	for _, q := range next {
		qm, _ := q.(map[string]any)
		nm[quotaQK(qm)] = u64(qm["max"])
	}
	for _, q := range cur {
		qm, _ := q.(map[string]any)
		n, ok := nm[quotaQK(qm)]
		c := u64(qm["max"])
		if !ok || n == nil || c == nil || n.Cmp(c) > 0 {
			return false
		}
	}
	return true
}

// requiredQuotasPresent checks every registry `required_quotas` entry of action against both
// the capability and the session quotas with exact `resource == target`.
func requiredQuotasPresent(reg map[string]any, target string, capQuotas, sessQuotas []any) bool {
	has := func(list []any, kind, unit, res string) bool {
		for _, q := range list {
			qm, _ := q.(map[string]any)
			if chain.S(qm, "kind") == kind && chain.S(qm, "unit") == unit && chain.S(qm, "resource") == res {
				return true
			}
		}
		return false
	}
	for _, rq := range chain.A(reg, "required_quotas") {
		rqm, _ := rq.(map[string]any)
		res := chain.S(rqm, "resource")
		if res == "{target}" {
			res = target
		}
		kind, unit := chain.S(rqm, "kind"), chain.S(rqm, "unit")
		if !has(capQuotas, kind, unit, res) || !has(sessQuotas, kind, unit, res) {
			return false
		}
	}
	return true
}
