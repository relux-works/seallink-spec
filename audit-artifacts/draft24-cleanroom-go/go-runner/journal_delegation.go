package seallink

import (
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

// A term ceiling and a periodic ceiling both constrain a delegated meter. For
// each signed group capability that uses the meter, require every root window.
func conservesQuotaWindows(delegate M, ceilings []any) bool {
	type meter struct{ kind, resource, unit string }
	byMeter := map[meter]map[string]uint64{}
	for _, raw := range ceilings {
		caps, ok := quotaCaps(Obj(raw)["quotas"])
		if !ok {
			return false
		}
		for q, limit := range caps {
			m := meter{q.Kind, q.Resource, q.Unit}
			if byMeter[m] == nil {
				byMeter[m] = map[string]uint64{}
			}
			if old, exists := byMeter[m][q.Window]; !exists || old > limit {
				byMeter[m][q.Window] = limit
			}
		}
	}
	pools, ok := quotaCaps(delegate["pools"])
	if !ok {
		return false
	}
	for q := range pools {
		for window, ceiling := range byMeter[meter{q.Kind, q.Resource, q.Unit}] {
			want := q
			want.Window = window
			if lim, exists := pools[want]; !exists || lim > ceiling {
				return false
			}
		}
	}
	for _, group := range Arr(delegate["groups"]) {
		for _, raw := range Arr(Obj(Obj(group)["template"])["capabilities"]) {
			caps, ok := quotaCaps(Obj(raw)["quotas"])
			if !ok {
				return false
			}
			for q := range caps {
				for window := range byMeter[meter{q.Kind, q.Resource, q.Unit}] {
					want := q
					want.Window = window
					if _, found := caps[want]; !found {
						return false
					}
				}
			}
		}
	}
	return true
}
