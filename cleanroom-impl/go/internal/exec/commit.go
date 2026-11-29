package exec

import (
	"encoding/hex"
	"math/big"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

// CommitOpts configures commit_result.
type CommitOpts struct {
	ExecutorName   string
	ExecutorKey    string
	Network        string
	Genesis        string
	ActualUsage    map[string]any // "kind|resource|unit|window" -> integer
	OverrideGrant  string
}

func lineQKey(m map[string]any, kindKey string) string {
	return chain.S(m, kindKey) + "|" + chain.S(m, "resource") + "|" + chain.S(m, "unit") + "|" + chain.S(m, "window")
}

func pairKey(m map[string]any, kindKey string) string {
	k := chain.S(m, "account") + "|" + lineQKey(m, kindKey)
	if o, ok := chain.I(m, "row_ordinal"); ok {
		k += "|" + jnum(o).String()
	}
	return k
}

func bigNum(v any) *big.Int {
	switch t := v.(type) {
	case string:
		n, ok := new(big.Int).SetString(t, 10)
		if ok {
			return n
		}
	default:
		if i, ok := chain.I(map[string]any{"x": v}, "x"); ok {
			return big.NewInt(i)
		}
	}
	return nil
}

// CommitResult implements Phase 2 (SPEC-06 §2.2 item 3). Returns (verdict, code).
func CommitResult(j *journal.Journal, env map[string]any, o CommitOpts) (string, string) {
	if j == nil {
		return "REFUSE", "JOURNAL_LOST"
	}
	w := wire.VerifyObject(env, &wire.Options{ExpectedType: "seallink-receipt/1"})
	if w.Code != "" {
		return "REFUSE", w.Code
	}
	p := w.Payload
	invID := chain.S(p, "invocation_id")
	res, ok := j.Reservations[invID]
	if !ok {
		return "REFUSE", "INVOKE_REPLAY"
	}
	if chain.S(p, "network") != o.Network || chain.S(p, "genesis") != o.Genesis {
		return "REFUSE", "CHAIN_MISMATCH"
	}
	if chain.S(p, "executor_name") != o.ExecutorName {
		return "REFUSE", "GRANT_EXECUTOR_MISMATCH"
	}
	sigs := chain.Mp(env, "signatures")
	want := map[string]any{"m": jnum(1), "pks": []any{o.ExecutorKey}}
	if !names.SamePolicy(chain.Mp(sigs, "policy"), want) {
		return "REFUSE", "WIRE_SIGNATURE"
	}
	if chain.S(p, "grant_id") != chain.S(res, "grant_id") || (o.OverrideGrant != "" && o.OverrideGrant != chain.S(res, "grant_id")) {
		return "REFUSE", "WIRE_MEMBER"
	}
	if chain.S(p, "action") != chain.S(res, "action") {
		return "REFUSE", "WIRE_MEMBER"
	}
	ca := hex.EncodeToString(wire.ContentAddr(env))
	outcome := chain.S(p, "outcome")
	if prev, ok := j.Settlements[invID]; ok {
		if chain.S(prev, "receipt_sha256") == ca {
			return "ADMIT", ""
		}
		if chain.S(prev, "outcome") != "uncertain" || outcome == "uncertain" {
			return "REFUSE", "INVOKE_REPLAY"
		}
	}
	// Pass 0: structural 1-to-1 pairing
	lines := chain.A(res, "reservations")
	sets := chain.A(p, "settlements")
	if len(sets) != len(lines) {
		return "REFUSE", "WIRE_MEMBER"
	}
	byKey := map[string]map[string]any{}
	for _, l := range lines {
		lm, _ := l.(map[string]any)
		byKey[pairKey(lm, "quota_kind")] = lm
	}
	paired := map[string]bool{}
	for _, x := range sets {
		sm, _ := x.(map[string]any)
		k := pairKey(sm, "kind")
		if _, ok := byKey[k]; !ok || paired[k] {
			return "REFUSE", "WIRE_MEMBER"
		}
		paired[k] = true
	}
	for k := range o.ActualUsage {
		found := false
		for _, x := range sets {
			if lineQKey(x.(map[string]any), "kind") == k {
				found = true
			}
		}
		if !found {
			return "REFUSE", "WIRE_MEMBER"
		}
	}
	// Pass 1: overruns (global)
	for _, x := range sets {
		sm, _ := x.(map[string]any)
		lm := byKey[pairKey(sm, "kind")]
		amt := bigNum(lm["amount"])
		if bigNum(sm["settled"]).Cmp(amt) > 0 {
			return "REFUSE", "QUOTA_EXCEEDED"
		}
		if a, ok := o.ActualUsage[lineQKey(sm, "kind")]; ok {
			if av := bigNum(a); av == nil || av.Cmp(amt) > 0 || av.Sign() < 0 {
				return "REFUSE", "QUOTA_EXCEEDED"
			}
		}
	}
	// Pass 2: exact arithmetic & meter conservation
	settledBy := map[string]*big.Int{}
	for _, x := range sets {
		sm, _ := x.(map[string]any)
		lm := byKey[pairKey(sm, "kind")]
		amt := bigNum(lm["amount"])
		rsv, st, rl := bigNum(sm["reserved"]), bigNum(sm["settled"]), bigNum(sm["released"])
		if rsv.Cmp(amt) != 0 || new(big.Int).Add(st, rl).Cmp(rsv) != 0 {
			return "REFUSE", "WIRE_MEMBER"
		}
		if outcome == "uncertain" && rl.Sign() != 0 {
			return "REFUSE", "WIRE_MEMBER"
		}
		qk := lineQKey(sm, "kind")
		if a, ok := o.ActualUsage[qk]; ok && bigNum(a).Cmp(st) != 0 {
			return "REFUSE", "WIRE_MEMBER"
		}
		if prev, ok := settledBy[qk]; ok && prev.Cmp(st) != 0 {
			return "REFUSE", "WIRE_MEMBER"
		}
		settledBy[qk] = st
	}
	// receipt-first persistence, then ONE atomic terminal settlement entry
	j.Receipts[ca] = env
	var out []any
	for _, x := range sets {
		sm, _ := x.(map[string]any)
		lm := byKey[pairKey(sm, "kind")]
		line := map[string]any{"account": sm["account"], "grant_id": lm["grant_id"], "quota_kind": sm["kind"], "resource": sm["resource"], "unit": sm["unit"], "window": sm["window"],
			"bucket_id": lm["bucket_id"], "settled": sm["settled"], "released": sm["released"]}
		if o, ok := sm["row_ordinal"]; ok {
			line["row_ordinal"] = o
		}
		out = append(out, line)
	}
	if out == nil {
		out = []any{}
	}
	body := map[string]any{"invocation_id": invID, "grant_id": res["grant_id"], "outcome": outcome, "receipt_sha256": ca, "recorded_at": p["recorded_at"], "settlements": out}
	if su, _ := res["single_use"].(bool); su && outcome != "uncertain" {
		already := false
		for _, s := range j.Settlements {
			if chain.S(s, "invocation_id") == invID {
				if b, _ := s["single_use_consumed"].(bool); b {
					already = true
				}
			}
		}
		if !already {
			body["single_use_consumed"] = true
			body["use_txid"] = res["use_txid"]
			body["closes_grant_id"] = res["grant_id"]
		}
	}
	if _, code := j.Append("settlement", body); code != "" {
		delete(j.Receipts, ca)
		return "REFUSE", code
	}
	return "ADMIT", ""
}
