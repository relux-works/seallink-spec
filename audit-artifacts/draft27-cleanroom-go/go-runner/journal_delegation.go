package seallink

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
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
	return actionRules{}.delegationBudget(parent)
}
func (rules actionRules) delegationBudget(parent M) string {
	return rules.delegationBudgetTotals(parent, map[QuotaKey]uint64{})
}
func (rules actionRules) delegationBudgetTotals(parent M, totals map[QuotaKey]uint64) string {
	delegate := Obj(parent["delegate"])
	if delegate == nil {
		return ""
	}
	if !rules.allocateQuotaWindows(delegate, Arr(parent["capabilities"]), totals) {
		return "GRANT_CHILD_WIDER"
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
	for _, g := range Arr(delegate["groups"]) {
		group := Obj(g)
		for _, r := range Arr(group["ranges"]) {
			rg := Obj(r)
			count := Int(rg["count"])
			if !add(rg["txid"], Int(rg["first"]), count) {
				return "GRANT_ROW_INVALID"
			}
			if rg["stop_txid"] != nil && !add(rg["stop_txid"], Int(rg["stop_first"]), count) {
				return "GRANT_ROW_INVALID"
			}
		}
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

// R8.5 ignores a parent's undeclared quota axes when assigning costs.
type quotaBudget struct {
	ceiling, remaining map[QuotaKey]uint64
	used               bool
}
type quotaClass struct {
	cost       map[QuotaKey]uint64
	candidates []int
	rows       uint64
	qtuple     []quotaTuple
}
type quotaTuple struct {
	Key QuotaKey
	Max uint64
}

func compareQuotaKey(a, b QuotaKey) int {
	return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Resource, b.Resource), strings.Compare(a.Unit, b.Unit), strings.Compare(a.Window, b.Window))
}
func sortedQuotaKeys(qs map[QuotaKey]uint64) []QuotaKey {
	keys := slices.Collect(maps.Keys(qs))
	slices.SortFunc(keys, compareQuotaKey)
	return keys
}
func quotaTuples(qs map[QuotaKey]uint64) []quotaTuple {
	var list []quotaTuple
	for _, q := range sortedQuotaKeys(qs) {
		list = append(list, quotaTuple{q, qs[q]})
	}
	return list
}
func compareQuotaTuple(a, b quotaTuple) int {
	return cmp.Or(compareQuotaKey(a.Key, b.Key), cmp.Compare(a.Max, b.Max))
}
func (c quotaClass) fits(b quotaBudget) bool {
	for q, cap := range b.remaining {
		if c.cost[q] != 0 && c.rows > cap/c.cost[q] {
			return false
		}
	}
	return true
}
func (c quotaClass) bind(b *quotaBudget) {
	for q := range b.remaining {
		b.remaining[q] -= c.cost[q] * c.rows
	}
	b.used = true
}
func sameQuotaAxis(a, b QuotaKey) bool {
	return a.Kind == b.Kind && a.Resource == b.Resource && a.Unit == b.Unit
}
func matchedBudgetsCover(pools map[QuotaKey]uint64, budgets []quotaBudget) bool {
	for q, pool := range pools {
		var exact, axis, otherWindowCover bool
		var ceiling uint64
		for _, b := range budgets {
			if !b.used {
				continue
			}
			n, has := b.ceiling[q]
			if has {
				exact = true
				ceiling = max(ceiling, n)
			}
			declares, covered := false, true
			for k, cap := range b.ceiling {
				if !sameQuotaAxis(q, k) {
					continue
				}
				declares, axis = true, true
				v, ok := pools[k]
				if has && !ok {
					return false
				}
				if !ok || v > cap {
					covered = false
				}
			}
			otherWindowCover = otherWindowCover || declares && covered
		}
		if exact && pool > ceiling || !exact && axis && !otherWindowCover {
			return false
		}
	}
	return true
}
func (rules actionRules) conservesQuotaWindows(delegate M, parents []any) bool {
	return rules.allocateQuotaWindows(delegate, parents, map[QuotaKey]uint64{})
}
func (rules actionRules) allocateQuotaWindows(delegate M, parents []any, totals map[QuotaKey]uint64) bool {
	pools, ok := quotaCaps(delegate["pools"])
	if !ok {
		return false
	}
	budgets := make([]quotaBudget, len(parents))
	for i, p := range parents {
		qs, ok := quotaCaps(Obj(p)["quotas"])
		if !ok {
			return false
		}
		budgets[i] = quotaBudget{ceiling: qs, remaining: maps.Clone(qs)}
	}
	var classes []*quotaClass
	byKey := map[string]*quotaClass{}

	for _, g := range Arr(delegate["groups"]) {
		group := Obj(g)
		var rows uint64
		for _, r := range Arr(group["ranges"]) {
			n := lNum(Obj(r)["count"])
			if n < 1 || uint64(n) > math.MaxUint64-rows {
				return false
			}
			rows += uint64(n)
		}
		if rows == 0 {
			return false
		}
		for _, raw := range Arr(Obj(group["template"])["capabilities"]) {
			cap := Obj(raw)
			qs, ok := quotaCaps(cap["quotas"])
			if !ok {
				return false
			}
			for q, n := range qs {
				if n > (math.MaxUint64-totals[q])/rows {
					return false
				}
				totals[q] += n * rows
				bound, found := pools[q]
				if !found || totals[q] > bound {
					return false
				}
			}
			c := quotaClass{cost: qs, rows: rows, qtuple: quotaTuples(qs)}
			for i, p := range parents {
				if rules.capNarrows(cap, Obj(p)) && c.fits(budgets[i]) {
					c.candidates = append(c.candidates, i)
				}
			}
			if len(c.candidates) == 0 {
				return false
			}
			tuple, _ := json.Marshal([2]any{c.qtuple, c.candidates})
			key := string(tuple)
			if old := byKey[key]; old != nil {
				if rows > math.MaxUint64-old.rows {
					return false
				}
				old.rows += rows
			} else {
				classes = append(classes, &c)
				byKey[key] = &c
			}
		}
	}
	if len(totals) != len(pools) {
		return false
	}
	// First bind original singletons. Each subsequent round filters all classes
	// against the same residual snapshot before any forced binding takes effect.
	for initial := true; ; initial = false {
		var forced, next []*quotaClass
		for _, c := range classes {
			if !initial {
				c.candidates = slices.DeleteFunc(c.candidates, func(j int) bool { return !c.fits(budgets[j]) })
			}
			switch len(c.candidates) {
			case 0:
				return false
			case 1:
				forced = append(forced, c)
			default:
				next = append(next, c)
			}
		}
		for _, c := range forced {
			b := &budgets[c.candidates[0]]
			if !c.fits(*b) {
				return false
			}
			c.bind(b)
		}
		classes = next
		if len(forced) == 0 && !initial {
			break
		}
	}
	if len(classes) > 8 {
		return false
	}
	slices.SortFunc(classes, func(a, b *quotaClass) int {
		if n := len(a.candidates) - len(b.candidates); n != 0 {
			return n
		}
		if n := slices.Compare(a.candidates, b.candidates); n != 0 {
			return n
		}
		if n := slices.CompareFunc(a.qtuple, b.qtuple, compareQuotaTuple); n != 0 {
			return n
		}
		return cmp.Compare(a.rows, b.rows)
	})
	// Candidate eligibility is part of each residual bucket's identity. Equal
	// capacities alone do not make parents interchangeable for later classes.
	keys := sortedQuotaKeys(pools)
	eligibility := make([]byte, len(budgets))
	for i, c := range classes {
		for _, j := range c.candidates {
			eligibility[j] |= 1 << i
		}
	}
	bucket := func(j, i int) string {
		b := budgets[j]
		buf := []byte{eligibility[j] >> i, 0}
		if b.used {
			buf[1] = 1
		}
		for _, q := range keys {
			n, ok := b.ceiling[q]
			if !ok {
				buf = append(buf, 0)
				continue
			}
			buf = append(buf, 1)
			buf = binary.AppendUvarint(buf, n)
			buf = binary.AppendUvarint(buf, b.remaining[q])
		}
		return string(buf)
	}
	// A candidate parent cannot declare keys absent from the template class,
	// since capNarrows requires all of its quotas. Thus its complete ceiling
	// is represented by the sorted pool keys.
	memo := map[string]bool{}
	var assign func(int) bool
	assign = func(i int) bool {
		if i == len(classes) {
			return matchedBudgetsCover(pools, budgets)
		}
		state := make([]string, 0, len(budgets))
		for j := range budgets {
			if eligibility[j]>>i != 0 || budgets[j].used {
				state = append(state, bucket(j, i))
			}
		}
		slices.Sort(state)
		key := []byte{byte(i)}
		for _, b := range state {
			key = binary.AppendUvarint(key, uint64(len(b)))
			key = append(key, b...)
		}
		if memo[string(key)] {
			return false
		}
		seen := map[string]bool{}
		c := classes[i]
		for _, j := range c.candidates {
			b := &budgets[j]
			if !c.fits(*b) {
				continue
			}
			k := bucket(j, i)
			if seen[k] {
				continue
			}
			seen[k] = true
			saved := b.used
			c.bind(b)
			if assign(i + 1) {
				return true
			}
			for q := range b.remaining {
				b.remaining[q] += c.cost[q] * c.rows
			}
			b.used = saved
		}
		memo[string(key)] = true
		return false
	}
	return assign(0)
}
