package domain

import (
	"seallink.audit/go/internal/journal"
	"strconv"
	"strings"
)

func u64(v any) (uint64, bool) {
	x, ok := v.(string)
	if !ok || x == "" || len(x) > 1 && x[0] == '0' {
		return 0, false
	}
	u, er := strconv.ParseUint(x, 10, 64)
	return u, er == nil
}
func quotaKey(q M, kind string) string {
	return s(q[kind]) + "|" + s(q["resource"]) + "|" + s(q["unit"]) + "|" + s(q["window"])
}
func (e env) reserve(j *journal.Journal, p, grant, action, cap M, now int64) (M, string) {
	gid := ca(grant)
	target := s(p["target"])
	qs := arr(cap["quotas"])
	for _, v := range arr(action["required_quotas"]) {
		req := obj(v)
		ok := false
		res := s(req["resource"])
		if res == "{target}" {
			res = target
		}
		for _, x := range qs {
			q := obj(x)
			if q["kind"] == req["kind"] && q["unit"] == req["unit"] && q["resource"] == res {
				ok = true
			}
		}
		if !ok {
			return nil, "QUOTA_EXCEEDED"
		}
	}
	lines := []any{}
	seen := map[string]bool{}
	for _, v := range qs {
		q := obj(v)
		k := quotaKey(q, "kind")
		if seen[k] {
			return nil, "WIRE_MEMBER"
		}
		seen[k] = true
		var amount uint64
		var ok bool
		switch q["kind"] {
		case "seallink/bytes", "seallink/duration":
			keys := []string{"size_bytes", "max_output_bytes", "max_bytes"}
			if q["kind"] == "seallink/duration" {
				keys = []string{"max_duration_sec", "max_wall_sec"}
			}
			amount = 1
			for _, key := range keys {
				if v, exists := obj(p["arguments"])[key]; exists {
					amount, ok = u64(v)
					if !ok {
						return nil, "QUOTA_EXCEEDED"
					}
					break
				}
			}
		case "seallink/count":
			amount = 1
		case "seallink/tokens", "seallink/coins", "seallink/cost":
			arg := map[string]string{"seallink/tokens": "max_tokens", "seallink/coins": "amount", "seallink/cost": "max_cost"}[s(q["kind"])]
			amount, ok = u64(obj(p["arguments"])[arg])
			if !ok {
				return nil, "QUOTA_EXCEEDED"
			}
		default:
			return nil, incomplete + "unhandled quota kind"
		}
		win := s(q["window"])
		bucket := "term"
		if win != "term" {
			parts := strings.Split(win, ":")
			if len(parts) != 2 {
				return nil, "WIRE_MEMBER"
			}
			period, er := strconv.ParseInt(parts[1], 10, 64)
			if er != nil || period <= 0 {
				return nil, "WIRE_MEMBER"
			}
			switch parts[0] {
			case "seconds":
				if n(obj(j.Snapshot()["quota_watermarks"])[k], 0) > now {
					return nil, "QUOTA_CLOCK_REGRESSION"
				}
				bucket = "sec:" + strconv.FormatInt(now/period*period, 10)
			case "blocks":
				a := n(grant["not_before_height"], 0)
				h := n(e.c["tip_height"], -1)
				bucket = "blk:" + strconv.FormatInt(a+(h-a)/period*period, 10)
			default:
				return nil, "WIRE_MEMBER"
			}
		}
		ceiling, ok := u64(q["max"])
		if !ok {
			return nil, "WIRE_MEMBER"
		}
		used := j.Balance("own:"+gid, k, bucket)
		if used > ceiling || amount > ceiling-used {
			return nil, "QUOTA_EXCEEDED"
		}
		lines = append(lines, M{"account": "own", "grant_id": gid, "quota_kind": q["kind"], "resource": q["resource"], "unit": q["unit"], "window": win, "bucket_id": bucket, "amount": strconv.FormatUint(amount, 10)})
	}
	body := M{"invocation_id": ca(p), "grant_id": gid, "action": p["action"], "nonce": p["nonce"], "expires_at": p["exp"], "recorded_at": int(now), "reservations": lines}
	if er := j.Append("reservation", body); er != nil {
		return nil, er.Error()
	}
	return M{"journal": j.Snapshot(), "journal_writes": 1, "zero_writes": false, "zero_closures": true, "reservation": body}, ""
}
func (e env) commit() (M, string) {
	doc := obj(e.i["receipt_env"])
	p := obj(doc["payload"])
	id := s(p["invocation_id"])
	j, c := e.openJ()
	if c != "" {
		return nil, c
	}
	snapshot := j.Snapshot()
	rv := obj(obj(snapshot["reservations"])[id])
	if rv == nil {
		return nil, "INVOKE_REPLAY"
	}
	if c = e.wire(doc, "seallink-receipt/1"); c != "" {
		return nil, c
	}
	cfg := obj(e.i["executor_cfg"])
	if !eq(obj(doc["signatures"])["policy"], single(cfg["key"])) {
		return nil, "WIRE_SIGNATURE"
	}
	if c = e.network(p); c != "" {
		return nil, c
	}
	if p["executor_name"] != cfg["name"] || p["grant_id"] != rv["grant_id"] || p["action"] != rv["action"] {
		return nil, "WIRE_MEMBER"
	}
	if o := e.i["override_grant_id"]; o != nil && o != rv["grant_id"] {
		return nil, "WIRE_MEMBER"
	}
	old := obj(obj(snapshot["receipts"])[id])
	if old != nil {
		if ca(old) == ca(doc) {
			return M{"journal": snapshot, "journal_writes": 0, "zero_writes": true, "zero_closures": true, "cached_receipt_ca": ca(doc)}, ""
		}
		if obj(old["payload"])["outcome"] != "uncertain" || p["outcome"] == "uncertain" {
			return nil, "INVOKE_REPLAY"
		}
	}
	reserved, settle := arr(rv["reservations"]), arr(p["settlements"])
	if len(reserved) != len(settle) {
		return nil, "WIRE_MEMBER"
	}
	key := func(x M, k string) string {
		return s(x["account"]) + ":" + strconv.FormatInt(n(x["row_ordinal"], 0), 10) + ":" + quotaKey(x, k)
	}
	indexed := map[string]M{}
	for _, v := range reserved {
		x := obj(v)
		k := key(x, "quota_kind")
		if indexed[k] != nil {
			return nil, "WIRE_MEMBER"
		}
		indexed[k] = x
	}
	seen := map[string]bool{}
	for _, v := range settle {
		x := obj(v)
		k := key(x, "kind")
		if seen[k] || indexed[k] == nil {
			return nil, "WIRE_MEMBER"
		}
		seen[k] = true
	}
	usage := obj(e.i["actual_quota_usage"])
	for _, v := range settle {
		x := obj(v)
		res := indexed[key(x, "kind")]
		max, ok := u64(res["amount"])
		settled, ok2 := u64(x["settled"])
		if !ok || !ok2 {
			return nil, "WIRE_MEMBER"
		}
		if settled > max {
			return nil, "QUOTA_EXCEEDED"
		}
		if actual, exists := usage[quotaKey(x, "kind")]; exists {
			a, k := u64(actual)
			if !k {
				intVal := n(actual, -1)
				if intVal < 0 {
					return nil, "QUOTA_EXCEEDED"
				}
				a = uint64(intVal)
			}
			if a > max {
				return nil, "QUOTA_EXCEEDED"
			}
		}
	}
	lines := []any{}
	for _, v := range settle {
		x := obj(v)
		res := indexed[key(x, "kind")]
		reserved, _ := u64(res["amount"])
		r, valid := u64(x["reserved"])
		d, _ := u64(x["settled"])
		released, ok := u64(x["released"])
		if !valid || !ok || r != reserved || released != reserved-d || p["outcome"] == "uncertain" && released != 0 {
			return nil, "WIRE_MEMBER"
		}
		if actual, exists := usage[quotaKey(x, "kind")]; exists {
			a, ok := u64(actual)
			if !ok {
				a = uint64(n(actual, 0))
			}
			if d != a {
				return nil, "WIRE_MEMBER"
			}
		}
		line := copyM(res)
		delete(line, "amount")
		line["settled"] = x["settled"]
		line["released"] = x["released"]
		lines = append(lines, line)
	}
	// Reject unpaired usage keys, so a meter cannot inject a new quota.
	for k := range usage {
		found := false
		for _, v := range settle {
			if quotaKey(obj(v), "kind") == k {
				found = true
			}
		}
		if !found {
			return nil, "WIRE_MEMBER"
		}
	}
	addr, er := j.StoreReceipt(doc)
	if er != nil {
		return nil, er.Error()
	}
	body := M{"invocation_id": id, "grant_id": p["grant_id"], "receipt_sha256": addr, "outcome": p["outcome"], "recorded_at": p["recorded_at"], "settlements": lines}
	if rv["single_use"] == true && old == nil {
		body["single_use_consumed"] = true
		body["use_txid"] = rv["use_txid"]
		body["closes_grant_id"] = rv["grant_id"]
	}
	if er = j.Append("settlement", body); er != nil {
		return nil, er.Error()
	}
	return M{"journal": j.Snapshot(), "journal_writes": 1, "zero_writes": false, "zero_closures": body["single_use_consumed"] != true, "cached_receipt_ca": addr, "settlement": body}, ""
}
