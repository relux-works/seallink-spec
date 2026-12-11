package seallink

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

type settlementKey struct {
	Account string
	Ordinal int64
	Key     QuotaKey
}

func journalHash(v any) string {
	b, err := Canonical(v)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

var meterInteger = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// Meter names are fixture labels. All accounting identities originate in
// structured reservation lines or independently computed delegation totals.
func journalMeters(m M, known []QuotaKey) (map[QuotaKey]json.Number, string) {
	out := make(map[QuotaKey]json.Number, len(m))
	if len(m) == 0 {
		return out, ""
	}
	labels := make(map[string]QuotaKey, len(known))
	for _, key := range known {
		fields := []string{key.Kind, key.Resource, key.Unit, key.Window}
		valid := true
		for _, field := range fields {
			if field == "" || strings.Contains(field, "|") {
				valid = false
				break
			}
		}
		// Such a tuple remains valid internally but cannot be metered by
		// the fixture's unescaped outer label.
		if !valid {
			continue
		}
		label := strings.Join(fields, "|")
		if old, exists := labels[label]; exists && old != key {
			return nil, "WIRE_MEMBER"
		}
		labels[label] = key
	}
	for label, value := range m {
		key, exists := labels[label]
		n, ok := value.(json.Number)
		if !exists || !ok || !meterInteger.MatchString(n.String()) {
			return nil, "WIRE_MEMBER"
		}
		out[key] = n
	}
	return out, ""
}

func reservationQuotaKeys(res M) []QuotaKey {
	var keys []QuotaKey
	for _, raw := range Arr(res["reservations"]) {
		keys = append(keys, quotaBalanceKey(Obj(raw)).Account.Key)
	}
	return keys
}

// Reconciliation makes the specified three refusal passes over all lines.
// All balance and meter keys are tuples even if the runner supplied legacy keys.
func reconcileSettlement(res, p M, actual map[QuotaKey]json.Number) ([]any, string) {
	reserved := map[settlementKey]M{}
	quotaKeys := map[QuotaKey]bool{}
	for _, v := range Arr(res["reservations"]) {
		l := Obj(v)
		q := quotaBalanceKey(l).Account
		key := settlementKey{q.Account, q.RowOrdinal, q.Key}
		if _, ok := reserved[key]; ok {
			return nil, "WIRE_MEMBER"
		}
		reserved[key] = l
		quotaKeys[q.Key] = true
	}
	for k := range actual {
		if !quotaKeys[k] {
			return nil, "WIRE_MEMBER"
		}
	}
	ss := Arr(p["settlements"])
	if len(ss) != len(reserved) {
		return nil, "WIRE_MEMBER"
	}
	keys := make([]settlementKey, len(ss))
	seen := map[settlementKey]bool{}
	for i, v := range ss {
		l := Obj(v)
		key := settlementKey{Str(l["account"]), Int(l["row_ordinal"]), signedQuotaKey(l)}
		if _, ok := reserved[key]; !ok || seen[key] {
			return nil, "WIRE_MEMBER"
		}
		keys[i] = key
		seen[key] = true
	}
	for i, k := range keys {
		r, err := strconv.ParseUint(Str(reserved[k]["amount"]), 10, 64)
		if err != nil {
			return nil, "WIRE_MEMBER"
		}
		set, err := strconv.ParseUint(Str(Obj(ss[i])["settled"]), 10, 64)
		if err != nil || set > r {
			return nil, "QUOTA_EXCEEDED"
		}
		if val, ok := actual[k.Key]; ok {
			if strings.ContainsAny(val.String(), ".eE+") {
				return nil, "WIRE_MEMBER"
			}
			n, err := strconv.ParseUint(val.String(), 10, 64)
			if err != nil || n > r {
				return nil, "QUOTA_EXCEEDED"
			}
		}
	}
	settledByQuota := map[QuotaKey]string{}
	out := make([]any, 0, len(ss))
	for i, k := range keys {
		receipt := Obj(ss[i])
		line := journalClone(reserved[k])
		r, _ := strconv.ParseUint(Str(line["amount"]), 10, 64)
		settled, _ := strconv.ParseUint(Str(receipt["settled"]), 10, 64)
		released, err := strconv.ParseUint(Str(receipt["released"]), 10, 64)
		if err != nil || receipt["reserved"] != line["amount"] || released != r-settled || p["outcome"] == "uncertain" && released != 0 {
			return nil, "WIRE_MEMBER"
		}
		if val, ok := actual[k.Key]; ok && val.String() != Str(receipt["settled"]) {
			return nil, "WIRE_MEMBER"
		}
		if k.Account == "own" || k.Account == "row" {
			if prev, ok := settledByQuota[k.Key]; ok && prev != Str(receipt["settled"]) {
				return nil, "WIRE_MEMBER"
			}
			settledByQuota[k.Key] = Str(receipt["settled"])
		}
		delete(line, "amount")
		line["settled"] = receipt["settled"]
		line["released"] = receipt["released"]
		out = append(out, line)
	}
	return out, ""
}

// CommitResult consumes the signed receipt for an already-admitted operation.
// scope and executor are pinned verifier inputs, independent of the receipt.
func (j *FencedJournal) CommitResult(scope ChainScope, executor M, invocationID, grantID string, receipt M, actual map[QuotaKey]json.Number, root string) string {
	return j.commitResult(scope, executor, invocationID, grantID, receipt, actual, nil, root)
}

func (j *FencedJournal) commitResult(scope ChainScope, executor M, invocationID, grantID string, receipt M, actual map[QuotaKey]json.Number, fixtureLabels M, root string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if code := j.checkLocked(scope, nil); code != "" {
		return code
	}
	res := j.reservations[invocationID]
	if res == nil || j.burned[invocationID] {
		return "INVOKE_REPLAY"
	}
	p := Obj(receipt["payload"])
	ca := journalHash(receipt)
	if j.outcomes[invocationID] != "" && j.receipts[invocationID] == nil {
		return "INVOKE_REPLAY"
	}
	if old := j.receipts[invocationID]; old != nil {
		if ca == journalHash(old) {
			if journalHash(j.receiptStore[ca]) != ca {
				return "INVOKE_REPLAY"
			}
			return ""
		}
		if j.outcomes[invocationID] != "uncertain" || p["outcome"] == "uncertain" {
			return "INVOKE_REPLAY"
		}
	}
	b, err := Canonical(receipt)
	if err != nil {
		return "WIRE_MEMBER"
	}
	if code := ValidateWire(root, b, "seallink-receipt/1", j.enabledModules); code != "" {
		return code
	}
	if p["network"] != scope.Network || p["genesis"] != scope.Genesis {
		return "CHAIN_MISMATCH"
	}
	if p["executor_name"] != executor["name"] {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	policy := Obj(Obj(receipt["signatures"])["policy"])
	pks := Arr(policy["pks"])
	if Int(policy["m"]) != 1 || len(pks) != 1 || pks[0] != executor["key"] {
		return "WIRE_SIGNATURE"
	}
	if p["invocation_id"] != invocationID || p["grant_id"] != grantID || res["grant_id"] != grantID || p["action"] != res["action"] {
		return "WIRE_MEMBER"
	}
	if fixtureLabels != nil {
		var code string
		actual, code = journalMeters(fixtureLabels, reservationQuotaKeys(res))
		if code != "" {
			return code
		}
	}
	lines, code := reconcileSettlement(res, p, actual)
	if code != "" {
		return code
	}
	body := M{"invocation_id": invocationID, "grant_id": grantID, "outcome": p["outcome"], "receipt_sha256": ca, "recorded_at": p["recorded_at"], "settlements": lines}
	if res["single_use"] == true && j.singleUses[grantID] == "" {
		body["single_use_consumed"] = true
		body["use_txid"] = res["use_txid"]
		body["closes_grant_id"] = grantID
	}
	j.receiptStore[ca] = journalClone(receipt)
	if code := j.persistLocked(); code != "" {
		return code
	}
	return j.appendLocked(scope, "settlement", body, root)
}

func (j *FencedJournal) InvocationReplay(grantID, invocationID, nonce string, allowCached bool) (Result, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if res := j.reservations[invocationID]; res != nil {
		if res["grant_id"] != grantID || res["nonce"] != nonce {
			return refused("INVOKE_REPLAY"), true
		}
		if j.burned[invocationID] {
			return refused("INVOKE_REPLAY"), true
		}
		outcome := j.outcomes[invocationID]
		if outcome == "" || outcome == "uncertain" {
			return Result{Verdict: "UNCERTAIN"}, true
		}
		receipt := j.receipts[invocationID]
		ca := journalHash(receipt)
		if !allowCached || receipt == nil || j.receiptStore[ca] == nil || journalHash(j.receiptStore[ca]) != ca {
			return refused("INVOKE_REPLAY"), true
		}
		return Result{Verdict: "ADMIT", Evidence: M{"receipt": journalClone(receipt)}}, true
	}
	if j.nonces[[2]string{grantID, nonce}] != nil || j.singleUses[grantID] != "" || j.pendingOtherSingleUse(grantID, invocationID) {
		return refused("INVOKE_REPLAY"), true
	}
	return Result{}, false
}

// Caller holds the journal mutex. A different unsettled invocation cannot
// claim the same single-use grant even when its nonce has never been seen.
func (j *FencedJournal) pendingOtherSingleUse(grantID, invID string) bool {
	for id, b := range j.reservations {
		if id != invID && b["single_use"] == true && b["grant_id"] == grantID && (j.outcomes[id] == "" || j.outcomes[id] == "uncertain") {
			return true
		}
	}
	return false
}
