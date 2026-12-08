package seallink

import (
	"maps"
	"math"
	"sort"
	"strconv"
)

func signedQuotaKey(q M) QuotaKey {
	return QuotaKey{Str(q["kind"]), Str(q["resource"]), Str(q["unit"]), Str(q["window"])}
}

type coinInterval struct {
	txid       string
	first, end uint64
}

// DelegationBudget checks the entire signed parent, including groups unrelated
// to a presented child. Ranges use half-open intervals without expanding coins.
func DelegationBudget(parent M) string {
	return delegationBudgetTotals(parent, map[QuotaKey]uint64{})
}
func delegationBudgetTotals(parent M, totals map[QuotaKey]uint64) string {
	delegate := Obj(parent["delegate"])
	if delegate == nil {
		return ""
	}
	var coins []coinInterval
	add := func(tx any, first, count int64) bool {
		if _, ok := journalDigest(Str(tx)); !ok || first < 0 || first > math.MaxUint32 || count <= 0 || count > 1<<32-first {
			return false
		}
		coins = append(coins, coinInterval{Str(tx), uint64(first), uint64(first + count)})
		return true
	}
	if seal := Obj(Obj(parent["revocation"])["seal"]); seal != nil {
		if !add(seal["txid"], Int(seal["vout"]), 2) {
			return "GRANT_ROW_INVALID"
		}
	}
	pools := map[QuotaKey]uint64{}
	for _, raw := range Arr(delegate["pools"]) {
		q := Obj(raw)
		k := signedQuotaKey(q)
		n, err := strconv.ParseUint(Str(q["max"]), 10, 64)
		if _, dup := pools[k]; dup || err != nil {
			return "GRANT_CHILD_WIDER"
		}
		pools[k] = n
	}
	for _, g := range Arr(delegate["groups"]) {
		group := Obj(g)
		var rows uint64
		for _, r := range Arr(group["ranges"]) {
			rg := Obj(r)
			count := Int(rg["count"])
			if !add(rg["txid"], Int(rg["first"]), count) {
				return "GRANT_ROW_INVALID"
			}
			if rg["stop_txid"] != nil && !add(rg["stop_txid"], Int(rg["stop_first"]), count) {
				return "GRANT_ROW_INVALID"
			}
			rows += uint64(count)
		}
		for _, c := range Arr(Obj(group["template"])["capabilities"]) {
			for _, raw := range Arr(Obj(c)["quotas"]) {
				q := Obj(raw)
				k := signedQuotaKey(q)
				n, err := strconv.ParseUint(Str(q["max"]), 10, 64)
				if err != nil || rows == 0 || n > (math.MaxUint64-totals[k])/rows {
					return "GRANT_CHILD_WIDER"
				}
				totals[k] += n * rows
			}
		}
	}
	for k, sum := range totals {
		p, ok := pools[k]
		if !ok || sum > p {
			return "GRANT_CHILD_WIDER"
		}
	}
	if !conservesQuotaWindows(delegate, Arr(parent["capabilities"])) {
		return "GRANT_CHILD_WIDER"
	}
	sort.Slice(coins, func(i, j int) bool {
		if coins[i].txid != coins[j].txid {
			return coins[i].txid < coins[j].txid
		}
		return coins[i].first < coins[j].first
	})
	for i := 1; i < len(coins); i++ {
		if coins[i].txid == coins[i-1].txid && coins[i].first < coins[i-1].end {
			return "GRANT_ROW_INVALID"
		}
	}
	return ""
}

// SPEC-06 §3 R8.5 permits overlapping parent capabilities. A candidate
// that looks valid in isolation may exhaust a ceiling needed by a later
// template, so assigning the first matching parent greedily is incorrect.
func conservesQuotaWindows(delegate M, parents []any) bool {
	pools, ok := quotaCaps(delegate["pools"])
	if !ok {
		return false
	}
	type budget struct {
		ceiling, remaining map[QuotaKey]uint64
		used               bool
	}
	budgets := make([]budget, len(parents))
	for i, p := range parents {
		qs, ok := quotaCaps(Obj(p)["quotas"])
		if !ok {
			return false
		}
		for q := range qs {
			if _, ok := pools[q]; !ok {
				return false
			}
		}
		budgets[i] = budget{ceiling: qs, remaining: maps.Clone(qs)}
	}
	type allocation struct {
		cost       map[QuotaKey]uint64
		candidates []int
	}
	var demands []allocation
	usedPool := map[QuotaKey]bool{}
	for _, g := range Arr(delegate["groups"]) {
		group := Obj(g)
		var rows uint64
		for _, r := range Arr(group["ranges"]) {
			n := Int(Obj(r)["count"])
			if n <= 0 || math.MaxUint64-rows < uint64(n) {
				return false
			}
			rows += uint64(n)
		}
		for _, raw := range Arr(Obj(group["template"])["capabilities"]) {
			child := Obj(raw)
			qs, ok := quotaCaps(child["quotas"])
			if !ok {
				return false
			}
			a := allocation{cost: qs}
			for q, n := range qs {
				if n > 0 && rows > math.MaxUint64/n {
					return false
				}
				qs[q] = n * rows
				usedPool[q] = true
			}
			for i, p := range parents {
				if !capNarrows(child, Obj(p)) {
					continue
				}
				eligible := true
				for q, n := range budgets[i].ceiling {
					if a.cost[q] > n {
						eligible = false
						break
					}
				}
				if eligible {
					a.candidates = append(a.candidates, i)
				}
			}
			if len(a.candidates) == 0 {
				return false
			}
			demands = append(demands, a)
		}
	}
	sort.SliceStable(demands, func(i, j int) bool { return len(demands[i].candidates) < len(demands[j].candidates) })
	covers := func() bool {
		for q, pool := range pools {
			left := pool
			covered := false
			for _, b := range budgets {
				if usedPool[q] && !b.used {
					continue
				}
				n, ok := b.ceiling[q]
				if !ok {
					continue
				}
				if !usedPool[q] {
					// Orphan quotas must retain every other window of the
					// covering parent's meter in the delegating pools.
					complete := true
					for k := range b.ceiling {
						if k.Kind == q.Kind && k.Resource == q.Resource && k.Unit == q.Unit {
							if _, ok := pools[k]; !ok {
								complete = false
								break
							}
						}
					}
					if !complete {
						continue
					}
				}
				covered = true
				if n >= left {
					left = 0
					break
				}
				left -= n
			}
			if !covered || left > 0 {
				return false
			}
		}
		return true
	}
	var assign func(int) bool
	assign = func(idx int) bool {
		if idx == len(demands) {
			return covers()
		}
		a := demands[idx]
		for _, i := range a.candidates {
			b := &budgets[i]
			fits := true
			for q, n := range b.remaining {
				if a.cost[q] > n {
					fits = false
					break
				}
			}
			if !fits {
				continue
			}
			for q := range b.remaining {
				b.remaining[q] -= a.cost[q]
			}
			previous := b.used
			b.used = true
			if assign(idx + 1) {
				return true
			}
			b.used = previous
			for q := range b.remaining {
				b.remaining[q] += a.cost[q]
			}
		}
		return false
	}
	return assign(0)
}
