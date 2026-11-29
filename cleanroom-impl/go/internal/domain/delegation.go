package domain

import (
	"math"
	"math/bits"
	"sort"
)

type voutSpan struct {
	txid   string
	lo, hi int64
}

func sumU(a, b uint64) (uint64, bool) { v, carry := bits.Add64(a, b, 0); return v, carry == 0 }

// Budget checks the signed parent structure and exact finite allocations. It
// does not claim any row coin is confirmed, live, or spent by a given child.
func (e env) budget(en M) (M, string) {
	if c := e.wire(en, "seallink-grant/1"); c != "" {
		return nil, c
	}
	p := obj(en["payload"])
	d := obj(p["delegate"])
	if d == nil {
		return nil, "GRANT_NOT_DELEGABLE"
	}
	pool, root, totals := map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
	for _, rec := range arr(d["pools"]) {
		q := obj(rec)
		k := quotaKey(q, "kind")
		v, ok := u64(q["max"])
		if !ok {
			return nil, "GRANT_CHILD_WIDER"
		}
		if _, exists := pool[k]; exists {
			return nil, "GRANT_CHILD_WIDER"
		}
		pool[k] = v
	}
	for _, v := range arr(p["capabilities"]) {
		for _, w := range arr(obj(v)["quotas"]) {
			q := obj(w)
			k := quotaKey(q, "kind")
			m, ok := u64(q["max"])
			if !ok {
				return nil, "GRANT_CHILD_WIDER"
			}
			root[k], ok = sumU(root[k], m)
			if !ok {
				return nil, "GRANT_CHILD_WIDER"
			}
		}
	}
	var spans []voutSpan
	totalRows := uint64(0)
	seal := obj(obj(p["revocation"])["seal"])
	if seal != nil {
		v := n(seal["vout"], -1)
		if v < 0 || v == math.MaxUint32 {
			return nil, "GRANT_ROW_INVALID"
		}
		spans = append(spans, voutSpan{s(seal["txid"]), v, v + 2})
	}
	for _, gv := range arr(d["groups"]) {
		g := obj(gv)
		rows := uint64(0)
		for _, r := range arr(g["ranges"]) {
			rr := obj(r)
			count, first := n(rr["count"], 0), n(rr["first"], -1)
			if count < 1 || first < 0 || first+count > 1<<32 {
				return nil, "GRANT_ROW_INVALID"
			}
			rows += uint64(count)
			spans = append(spans, voutSpan{s(rr["txid"]), first, first + count})
			if rr["stop_txid"] != nil {
				sf := n(rr["stop_first"], -1)
				if sf < 0 || sf+count > 1<<32 {
					return nil, "GRANT_ROW_INVALID"
				}
				spans = append(spans, voutSpan{s(rr["stop_txid"]), sf, sf + count})
			}
		}
		group := map[string]uint64{}
		for _, cv := range arr(obj(g["template"])["capabilities"]) {
			for _, qv := range arr(obj(cv)["quotas"]) {
				q := obj(qv)
				k := quotaKey(q, "kind")
				m, ok := u64(q["max"])
				if !ok {
					return nil, "GRANT_CHILD_WIDER"
				}
				group[k], ok = sumU(group[k], m)
				if !ok {
					return nil, "GRANT_CHILD_WIDER"
				}
			}
		}
		for k, max := range group {
			hi, lo := bits.Mul64(rows, max)
			if hi != 0 {
				return nil, "GRANT_CHILD_WIDER"
			}
			s, ok := sumU(totals[k], lo)
			if !ok {
				return nil, "GRANT_CHILD_WIDER"
			}
			totals[k] = s
		}
		totalRows += rows
	}
	for k, x := range totals {
		p, exists := pool[k]
		if !exists || x > p {
			return nil, "GRANT_CHILD_WIDER"
		}
		if m, ok := root[k]; ok && p > m {
			return nil, "GRANT_CHILD_WIDER"
		}
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].txid != spans[j].txid {
			return spans[i].txid < spans[j].txid
		}
		return spans[i].lo < spans[j].lo
	})
	for j := 1; j < len(spans); j++ {
		if spans[j].txid == spans[j-1].txid && spans[j].lo < spans[j-1].hi {
			return nil, "GRANT_ROW_INVALID"
		}
	}
	totalsMap, poolsMap := M{}, M{}
	for k, v := range totals {
		totalsMap[k] = v
	}
	for k, v := range pool {
		poolsMap[k] = v
	}
	return M{"computed_totals": totalsMap, "pools": poolsMap, "row_count": totalRows, "passed": true, "zero_writes": true, "zero_closures": true}, ""
}
