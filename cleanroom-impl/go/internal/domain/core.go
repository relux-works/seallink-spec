// Package domain evaluates immutable ledger observations supplied by a local,
// trusted adapter. It never opens a network connection or requests a signature.
package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"strconv"
	"strings"
)

type M = map[string]any

func obj(x any) M     { v, _ := x.(map[string]any); return v }
func arr(x any) []any { v, _ := x.([]any); return v }
func s(x any) string  { v, _ := x.(string); return v }
func num(x any) (int64, bool) {
	var n int64
	var e error
	switch v := x.(type) {
	case json.Number:
		n, e = v.Int64()
	case int:
		n = int64(v)
	case uint64:
		if v > 9007199254740991 {
			return 0, false
		}
		n = int64(v)
	case int64:
		n = v
	default:
		return 0, false
	}
	return n, e == nil && n >= 0 && n <= 9007199254740991
}
func n(x any, otherwise int64) int64 {
	v, ok := num(x)
	if ok {
		return v
	}
	return otherwise
}
func eq(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	a1, e1 := wire.Canonical(a)
	b1, e2 := wire.Canonical(b)
	return e1 == nil && e2 == nil && bytes.Equal(a1, b1)
}
func copyM(src M) M {
	out := M{}
	for k, v := range src {
		out[k] = v
	}
	return out
}
func validHex(x any, l int) bool {
	a, ok := x.(string)
	if !ok || len(a) != l || strings.ToLower(a) != a {
		return false
	}
	_, e := hex.DecodeString(a)
	return e == nil
}
func hexBytes(x any) []byte { b, _ := hex.DecodeString(s(x)); return b }
func hash(b []byte) string  { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func ca(x any) string {
	b, e := wire.Canonical(x)
	if e != nil {
		return ""
	}
	return hash(b)
}
func tag(t string, b []byte) []byte {
	h := sha256.Sum256([]byte(t))
	d := sha256.New()
	d.Write(h[:])
	d.Write(h[:])
	d.Write(b)
	return d.Sum(nil)
}
func tagObj(x any) string {
	b, e := wire.Canonical(x)
	if e != nil {
		return ""
	}
	return hex.EncodeToString(tag(s(obj(x)["type"]), b))
}
func refuse(c string) protocol.Observation  { return protocol.Observation{Verdict: "REFUSE", Code: c} }
func admit() protocol.Observation           { return protocol.Observation{Verdict: "ADMIT"} }
func pending(c string) protocol.Observation { return protocol.Observation{Incomplete: c} }

type env struct {
	root      string
	i, cfg, c M
}

func (e env) opt(k string, def any) any {
	if v, ok := e.i[k]; ok {
		return v
	}
	if v, ok := e.cfg[k]; ok {
		return v
	}
	return def
}
func (e env) depth() int64 {
	return max(int64(1), n(e.opt("operator_min_depth", 1), 1), n(e.opt("required_depth", 1), 1))
}
func index(x any, ix int64) M { return obj(obj(x)[strconv.FormatInt(ix, 10)]) }
func sameOut(u, r M) bool {
	return u != nil && r != nil && validHex(u["txid"], 64) && s(u["txid"]) == s(r["txid"]) && n(u["vout"], -1) >= 0 && n(u["vout"], -1) == n(r["vout"], -2)
}
func (e env) wire(x any, typ string) string {
	if x == nil {
		return "WIRE_MEMBER"
	}
	b, er := wire.Canonical(x)
	if er != nil {
		return er.Error()
	}
	cfg := copyM(e.cfg)
	for _, k := range []string{"enabled_modules", "allowed_fido2_origins"} {
		if v, ok := e.i[k]; ok {
			cfg[k] = v
		}
	}
	if typ != "" {
		cfg["expected_type"] = typ
	}
	if er = wire.Verify(e.root, b, cfg); er != nil {
		return er.Error()
	}
	return ""
}
func (e env) tx(id any) M { return obj(obj(e.c["txs"])[s(id)]) }
func (e env) confirmed(tx M) bool {
	h, ok := num(tx["confirmed_height"])
	return ok && h <= n(e.c["tip_height"], -1) && validHex(tx["block_hash"], 64) && n(obj(e.c["blocks"])[s(tx["block_hash"])], -1) == h
}
func (e env) observation(refreshed bool) string {
	c := e.c
	H, ok := num(c["tip_height"])
	if !ok || !validHex(c["tip_hash"], 64) {
		return "CHAIN_UNHEALTHY"
	}
	matchTip := func(x any) bool {
		v := obj(x)
		return v != nil && s(v["hash"]) == s(c["tip_hash"]) && n(v["height"], -1) == H
	}
	ob := obj(c["observation_bracket"])
	rt := obj(c["rebracket_tip"])
	if ob != nil || e.opt("require_observation_bracket", true) != false {
		if ob["consistent"] != true || !matchTip(ob["start"]) || !matchTip(ob["end"]) {
			return "CHAIN_OBSERVATION_VOID"
		}
	}
	if v, ok := c["rebracket_tip"]; ok && obj(v) == nil {
		return "CHAIN_OBSERVATION_VOID"
	}
	if rt != nil && !matchTip(rt) {
		return "CHAIN_OBSERVATION_VOID"
	}
	if c["network"] != e.opt("pinned_network", "main") || c["genesis"] != e.opt("pinned_genesis", "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770") || !(c["network"] == "main" || c["network"] == "regtest") {
		return "CHAIN_MISMATCH"
	}
	best, ok := num(c["best_header_height"])
	if !ok || best-H > 1 || c["node_reachable"] != true || c["in_ibd"] != false || c["txindex"] != true {
		return "CHAIN_UNHEALTHY"
	}
	healthy := 0
	for _, v := range arr(c["comparison_peers"]) {
		p := obj(v)
		if p["healthy"] != true {
			continue
		}
		if _, ok := num(p["height"]); !ok || !validHex(p["hash_at_tip"], 64) || s(p["id"]) == "" {
			return "CHAIN_UNHEALTHY"
		}
		healthy++
		if n(p["height"], 0) > H || p["hash_at_tip"] != c["tip_hash"] {
			return "CHAIN_NODE_DISAGREEMENT"
		}
	}
	if healthy == 0 {
		return "CHAIN_UNHEALTHY"
	}
	if c["network"] != "regtest" && c["clock_source"] == "regtest_deterministic" {
		return "CHAIN_CLOCK_ERROR"
	}
	now, okN := num(c["now"])
	water, wOK := num(c["clock_watermark"])
	hdr, hOK := num(c["tip_header_time"])
	first, fOK := num(c["tip_first_sight"])
	if !(okN && wOK && hOK && fOK) || now < water || hdr-now > 600 {
		return "CHAIN_CLOCK_ERROR"
	}
	bound := int64(3600)
	if n(e.opt("risk_class", 1), 1) == 2 {
		bound = 5400
	}
	age := func(t, h, f int64) bool { return max(t-h, t-f) > bound }
	if age(now, hdr, first) {
		return "CHAIN_TIP_STALE"
	}
	if refreshed {
		if ob != nil {
			for _, k := range []string{"pre_effect_start", "pre_effect_end", "pre_effect_tip"} {
				if v, ok := ob[k]; ok && !matchTip(v) {
					return "CHAIN_OBSERVATION_VOID"
				}
			}
			if v, ok := ob["pre_effect_rechecked"]; ok && v != true {
				return "CHAIN_OBSERVATION_VOID"
			}
		}
		if rt != nil {
			t := n(rt["now"], now)
			h := n(rt["header_time"], hdr)
			f := n(rt["first_sight"], first)
			if t < now || h-t > 600 {
				return "CHAIN_CLOCK_ERROR"
			}
			if age(t, h, f) {
				return "CHAIN_TIP_STALE"
			}
		}
	}
	return ""
}
func result(c string) protocol.Observation {
	if c != "" {
		return refuse(c)
	}
	return admit()
}
