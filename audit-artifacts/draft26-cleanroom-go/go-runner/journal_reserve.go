package seallink

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Reserve atomically checks Phase-1 balances before adding one reservation.
func (j *FencedJournal) Reserve(scope ChainScope, body M, limits map[QuotaAccount]uint64, root string) string {
	return j.reserveChecked(scope, "reservation", "reservations", body, func(k BalanceKey) (uint64, bool) { v, ok := limits[k.Account]; return v, ok }, "", root, nil)
}
func (j *FencedJournal) ReserveSessionUse(scope ChainScope, body M, limits map[BalanceKey]uint64, root string, expectedSession ...M) string {
	return j.reserveChecked(scope, "session-use", "debits", body, func(k BalanceKey) (uint64, bool) { v, ok := limits[k]; return v, ok }, "", root, nil, expectedSession...)
}
func (j *FencedJournal) reserveChecked(scope ChainScope, kind, field string, body M, limitFor func(BalanceKey) (uint64, bool), fault, root string, recoveryCheck func() string, expectedSession ...M) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if code := j.checkLocked(scope, nil); code != "" {
		return code
	}
	if recoveryCheck != nil {
		if code := recoveryCheck(); code != "" {
			return code
		}
	}
	if len(expectedSession) > 0 && !j.sessionUnchanged(Str(body["session_id"]), expectedSession[0]) {
		return "SESSION_INVALID"
	}
	lines := Arr(body[field])
	now := Int(body["recorded_at"])
	keyFor := func(line M) BalanceKey {
		k := quotaBalanceKey(line)
		if k.Account.Account == "session" {
			k.Account.SessionID = Str(body["session_id"])
		}
		return k
	}
	for _, raw := range lines {
		acc := keyFor(Obj(raw)).Account
		if strings.HasPrefix(acc.Key.Window, "seconds:") && now < j.watermarks[acc.Key] {
			return "QUOTA_CLOCK_REGRESSION"
		}
	}
	for _, raw := range lines {
		l := Obj(raw)
		k := keyFor(l)
		limit, ok := limitFor(k)
		debit, e := strconv.ParseUint(Str(l["amount"]), 10, 64)
		used := j.quotas[k]
		if !ok || e != nil || used > limit || debit > limit-used {
			return "QUOTA_EXCEEDED"
		}
	}
	if body["action"] == "agent/session" && body["op"] == "halt" && j.haltBudgetExceeded(body, lines, limitFor) {
		return "QUOTA_EXCEEDED"
	}
	switch fault {
	case "value_err", "oversized_entry":
		body = journalClone(body)
		body["nonce"] = strings.Repeat("0", 65537)
	case "":
	default:
		return "WIRE_MEMBER"
	}
	return j.appendLocked(scope, kind, body, root)
}

// Every halt consumes one slot per distinct account and resource bucket. A
// reservation and a bearer use draw on the same grant/row accounting index.
type haltAccount struct {
	Account, Grant, Session, Resource, Window, Bucket string
	Ordinal                                           int64
}

func zeroHaltKey(body, line M) (haltAccount, bool) {
	k := quotaBalanceKey(line)
	g := haltAccount{Account: k.Account.Account, Grant: k.Account.GrantID, Ordinal: k.Account.RowOrdinal, Resource: k.Account.Key.Resource, Window: k.Account.Key.Window, Bucket: k.Bucket}
	if g.Account == "session" {
		g.Session = Str(body["session_id"])
	}
	return g, line["amount"] == "0" && (k.Account.Key.Kind == "seallink/duration" || k.Account.Key.Kind == "seallink/count" && k.Account.Key.Unit == "starts")
}
func (j *FencedJournal) adjustHalts(body M, field string, add bool) {
	if body["action"] != "agent/session" || body["op"] != "halt" {
		return
	}
	seen := map[haltAccount]bool{}
	for _, v := range Arr(body[field]) {
		g, ok := zeroHaltKey(body, Obj(v))
		if !ok || seen[g] {
			continue
		}
		seen[g] = true
		if add {
			j.haltCounts[g]++
		} else if j.haltCounts[g] > 0 {
			j.haltCounts[g]--
		}
	}
}
func (j *FencedJournal) haltBudgetExceeded(body M, lines []any, limitFor func(BalanceKey) (uint64, bool)) bool {
	bounds := map[haltAccount]uint64{}
	for _, v := range lines {
		l := Obj(v)
		g, ok := zeroHaltKey(body, l)
		if !ok {
			continue
		}
		n := uint64(1)
		if l["quota_kind"] == "seallink/count" {
			bk := quotaBalanceKey(l)
			bk.Account.SessionID = g.Session
			ceiling, _ := limitFor(bk)
			n = max(n, ceiling)
		}
		bounds[g] = max(bounds[g], n)
	}
	for g, n := range bounds {
		if j.haltCounts[g] >= n {
			return true
		}
	}
	return false
}
func quotaMeterInt(v any) (uint64, bool) {
	var s string
	switch n := v.(type) {
	case string:
		s = n
	case json.Number:
		s = n.String()
	case int:
		s = strconv.Itoa(n)
	case int64:
		s = strconv.FormatInt(n, 10)
	default:
		return 0, false
	}
	if len(s) == 0 || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	n, e := strconv.ParseUint(s, 10, 64)
	return n, e == nil
}
func quotaDebit(q QuotaKey, action string, args, meta M) (uint64, bool) {
	var argsNames []string
	switch q.Kind {
	case "seallink/count":
		if action == "agent/session" && q.Unit == "starts" && args["op"] == "halt" {
			return 0, true
		}
		return 1, true
	case "seallink/bytes":
		argsNames = []string{"size_bytes", "max_output_bytes", "max_bytes"}
	case "seallink/duration":
		if action == "agent/session" && args["op"] == "halt" {
			return 0, true
		}
		argsNames = []string{"max_duration_sec", "max_wall_sec"}
	case "seallink/tokens":
		argsNames = []string{"max_tokens"}
	case "seallink/cost":
		argsNames = []string{"max_cost"}
	case "seallink/coins":
		argsNames = []string{"amount"}
	default:
		return 0, false
	}
	for _, field := range argsNames {
		if v, ok := args[field]; ok {
			n, ok := quotaMeterInt(v)
			if !ok {
				return 0, false
			}
			if q.Kind == "seallink/bytes" {
				if v, ok := meta["size_bytes"]; ok {
					actual, ok := quotaMeterInt(v)
					if !ok || n < actual {
						return 0, false
					}
				}
			}
			return n, true
		}
	}
	return 0, false
}
func quotaBucket(window string, anchor, height, now int64) (string, bool) {
	if window == "term" {
		return "term", true
	}
	p := strings.Split(window, ":")
	if len(p) != 2 {
		return "", false
	}
	n, e := strconv.ParseInt(p[1], 10, 64)
	if e != nil || n <= 0 {
		return "", false
	}
	switch p[0] {
	case "blocks":
		if height < anchor {
			return "", false
		}
		return "blk:" + strconv.FormatInt(anchor+(height-anchor)/n*n, 10), true
	case "seconds":
		if now < 0 {
			return "", false
		}
		return "sec:" + strconv.FormatInt(now/n*n, 10), true
	}
	return "", false
}
func quotaCaps(entries any) (map[QuotaKey]uint64, bool) {
	m := map[QuotaKey]uint64{}
	for _, v := range Arr(entries) {
		q := Obj(v)
		n, ok := quotaMeterInt(q["max"])
		k := signedQuotaKey(q)
		if _, dup := m[k]; !ok || dup {
			return nil, false
		}
		m[k] = n
	}
	return m, true
}
func requiredQuotaKeys(requirements any, caps map[QuotaKey]uint64, target string) bool {
	for _, v := range Arr(requirements) {
		r := Obj(v)
		rs := Str(r["resource"])
		if rs == "{target}" {
			rs = target
		}
		found := false
		for key := range caps {
			if key.Kind == Str(r["kind"]) && key.Unit == Str(r["unit"]) && key.Resource == rs {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (j *FencedJournal) ReserveInvocation(scope ChainScope, inv, leaf, parent, ownCap, rowCap, profile, chain, in M, root string) Result {
	own, ok := quotaCaps(ownCap["quotas"])
	if !ok || !requiredQuotaKeys(profile["required_quotas"], own, Str(inv["target"])) {
		return refused("QUOTA_EXCEEDED")
	}
	row, ok := quotaCaps(rowCap["quotas"])
	if !ok || parent != nil && !requiredQuotaKeys(profile["required_quotas"], row, Str(inv["target"])) {
		return refused("QUOTA_EXCEEDED")
	}
	pool, ok := quotaCaps(Obj(leaf["delegate"])["pools"])
	if !ok {
		return refused("GRANT_CHILD_WIDER")
	}
	id := journalHash(leaf)
	ordinal := Int(Obj(leaf["parent"])["ordinal"])
	parentID := journalHash(parent)
	now := Int(chain["now"])
	tip := Int(chain["tip_height"])
	lines := []any{}
	limits := map[QuotaAccount]uint64{}
	for _, v := range Arr(ownCap["quotas"]) {
		key := signedQuotaKey(Obj(v))
		debit, ok := quotaDebit(key, Str(inv["action"]), Obj(inv["arguments"]), Obj(in["actual_message_meta"]))
		if !ok {
			return refused("QUOTA_EXCEEDED")
		}
		for _, account := range []string{"own", "row"} {
			if account == "row" && parent == nil {
				continue
			}
			grant := leaf
			gid := id
			maxDebit := own[key]
			if account == "row" {
				grant = parent
				gid = parentID
				var found bool
				maxDebit, found = row[key]
				if !found {
					continue // A stricter child-only quota debits its own account.
				}
			} else if n := pool[key]; n >= maxDebit {
				maxDebit = 0
			} else {
				maxDebit -= n
			}
			bkt, ok := quotaBucket(key.Window, Int(grant["not_before_height"]), tip, now)
			if !ok {
				return refused("QUOTA_EXCEEDED")
			}
			line := M{"account": account, "grant_id": gid, "quota_kind": key.Kind, "resource": key.Resource, "unit": key.Unit, "window": key.Window, "bucket_id": bkt, "amount": strconv.FormatUint(debit, 10)}
			if account == "row" {
				line["row_ordinal"] = ordinal
			}
			lines = append(lines, line)
			limits[quotaBalanceKey(line).Account] = maxDebit
		}
	}
	body := M{"invocation_id": journalHash(inv), "grant_id": id, "action": inv["action"], "nonce": inv["nonce"], "expires_at": inv["exp"], "recorded_at": now, "reservations": lines}
	if inv["action"] == "agent/session" && Obj(inv["arguments"])["op"] == "halt" {
		body["op"] = "halt"
	}
	if Obj(leaf["revocation"])["kind"] == "single_use" {
		if _, ok := journalDigest(Str(in["use_txid"])); !ok {
			return refused("CHAIN_TX_CONSTRUCTION")
		}
		body["single_use"] = true
		body["use_txid"] = in["use_txid"]
	}
	return journalVerdict(j.reserveChecked(scope, "reservation", "reservations", body, func(k BalanceKey) (uint64, bool) { v, ok := limits[k.Account]; return v, ok }, Str(in["write_race"]), root, func() string {
		if Int(inv["iat"]) < j.cutoffTime || j.singleUses[id] != "" {
			return "INVOKE_REPLAY"
		}
		if body["single_use"] == true && j.consumedBeforeRecoveryLocked(Obj(Obj(chain["txs"])[Str(body["use_txid"])])) {
			return "INVOKE_REPLAY"
		}
		return ""
	}))
}

type journalRaceWitness struct {
	*CASWitness
	fault string
}

func (w *journalRaceWitness) Advance(from JournalCoordinate, commitment string) string {
	if w.fault == "fence" {
		w.Fence()
	} else {
		w.mu.Lock()
		w.head.Commitment = journalHash(w.head.Commitment)
		w.mu.Unlock()
	}
	return w.CASWitness.Advance(from, commitment)
}
